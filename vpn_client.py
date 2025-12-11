import socket
import threading
import struct
import sys
import time
from tap_device import TapDevice
from security_utils import SecurityUtils

SERVER_PORT = 5555

class VPNClient:
    def __init__(self, server_ip, virtual_ip, username, password):
        self.server_ip = server_ip
        self.virtual_ip = virtual_ip
        self.username = username
        self.password = password
        self.running = True
        self.sock = None
        self.tap = None
        self.sec = SecurityUtils() # Client's ephemeral keys
        self.udp_sock = None
        self.udp_active = False

    def start(self):
        # 1. Setup TAP
        try:
            self.tap = TapDevice()
            self.tap.open_sync()
            print(f"TAP Device opened. Configuring IP {self.virtual_ip}...")
            self.configure_ip_windows(self.tap.name or "Ethernet", self.virtual_ip)
            self.tap.configure(self.virtual_ip, "255.255.255.0")
        except Exception as e:
            print(f"TAP setup error: {e}")
            return

        # 2. Connect to Server (TCP)
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((self.server_ip, SERVER_PORT))
            print(f"Connected to {self.server_ip} (TCP). Authenticating...")
            
            # --- Handshake Phase 1: Auth ---
            auth_msg = f"AUTH:{self.username}:{self.password}".encode('utf-8')
            packet = struct.pack('!H', len(auth_msg)) + auth_msg
            self.sock.sendall(packet)
            
            response = self.sock.recv(2) # Expect OK or NO
            if response == b'OK':
                print("Authentication SUCCESS. Negotiating Encryption...")
            else:
                print("Authentication FAILED. Check username/password.")
                self.sock.close()
                return

            # --- Handshake Phase 2: Key Exchange (ECDH) ---
            # 1. Receive Server Public Key
            header = self.recv_all(self.sock, 2)
            if not header: return
            length = struct.unpack('!H', header)[0]
            server_pub_bytes = self.recv_all(self.sock, length)
            
            # 2. Derive Shared Key
            self.sec.derive_shared_key(server_pub_bytes)
            
            # 3. Send Client Public Key
            my_pub = self.sec.get_public_bytes()
            packet = struct.pack('!H', len(my_pub)) + my_pub
            self.sock.sendall(packet)
            
            print("AES-256-GCM Established.")

            # --- Phase 3: UDP Setup ---
            # Receive UDP Token (Encrypted)
            header = self.recv_all(self.sock, 2)
            if header:
                length = struct.unpack('!H', header)[0]
                enc_token = self.recv_all(self.sock, length)
                token_msg = self.sec.decrypt(enc_token).decode('utf-8')
                
                if token_msg.startswith("UDP_TOKEN:"):
                    token = token_msg.split(":")[1]
                    print(f"Received UDP Token: {token}")
                    
                    self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    # Bind to random port
                    
                    # Send Hello
                    hello = f"UDP_HELLO:{token}".encode('utf-8')
                    self.udp_sock.sendto(hello, (self.server_ip, SERVER_PORT))
                    
                    # Wait for OK
                    self.udp_sock.settimeout(2.0)
                    try:
                        data, _ = self.udp_sock.recvfrom(1024)
                        if data == b"UDP_OK":
                            print("UDP Data Channel ESTABLISHED. Switching to UDP.")
                            self.udp_active = True
                            self.udp_sock.settimeout(None)
                    except Exception as e:
                        print(f"UDP Setup Failed ({e}). Falling back to TCP.")
                        self.udp_active = False

        except Exception as e:
            print(f"Connection error: {e}")
            return

        # 3. Start Threads
        t_tap = threading.Thread(target=self.tap_to_net)
        t_net_tcp = threading.Thread(target=self.net_to_tap_tcp)
        
        t_tap.start()
        t_net_tcp.start()
        
        if self.udp_active:
             t_net_udp = threading.Thread(target=self.net_to_tap_udp)
             t_net_udp.start()
        
        try:
            t_tap.join()
            t_net_tcp.join()
        except KeyboardInterrupt:
            self.running = False
            self.sock.close()
            if self.udp_sock: self.udp_sock.close()
            self.tap.close()

    def configure_ip_windows(self, interface_name_guess, ip):
        # ... (Same as before) ...
        import winreg
        try:
            key_path = f"SYSTEM\\CurrentControlSet\\Control\\Network\\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\\{self.tap.guid}\\Connection"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                name = winreg.QueryValueEx(key, "Name")[0]
                print(f"Found Adapter Name: {name}")
                
                import subprocess
                cmd = f'netsh interface ip set address "{name}" static {ip} 255.255.255.0'
                print(f"Running: {cmd}")
                subprocess.run(cmd, shell=True)
        except Exception as e:
            print(f"Could not auto-configure IP (might need Admin): {e}")

    def tap_to_net(self):
        while self.running:
            frame = self.tap.read_frame()
            if frame:
                try:
                    enc_frame = self.sec.encrypt(frame)
                    
                    if self.udp_active:
                        # Send UDP
                        self.udp_sock.sendto(enc_frame, (self.server_ip, SERVER_PORT))
                    else:
                        # Send TCP
                        packet = struct.pack('!H', len(enc_frame)) + enc_frame
                        self.sock.sendall(packet)
                except Exception as e:
                    print(f"Send error: {e}")
                    self.running = False
                    break

    def net_to_tap_tcp(self):
        while self.running:
            try:
                header = self.recv_all(self.sock, 2)
                if not header: break
                length = struct.unpack('!H', header)[0]
                enc_frame = self.recv_all(self.sock, length)
                if not enc_frame: break
                    
                frame = self.sec.decrypt(enc_frame)
                self.tap.write_frame(frame)
            except Exception as e:
                print(f"TCP Recv error: {e}")
                self.running = False
                break
    
    def net_to_tap_udp(self):
        while self.running:
            try:
                data, _ = self.udp_sock.recvfrom(4096)
                frame = self.sec.decrypt(data)
                self.tap.write_frame(frame)
            except Exception as e:
                print(f"UDP Recv Error: {e}")
                break
    
    def recv_all(self, sock, n):
        data = b''
        while len(data) < n:
            try:
                packet = sock.recv(n - len(data))
                if not packet:
                    return None
                data += packet
            except:
                return None
        return data
    def __init__(self, server_ip, virtual_ip, username, password):
        self.server_ip = server_ip
        self.virtual_ip = virtual_ip
        self.username = username
        self.password = password
        self.running = True
        self.sock = None
        self.tap = None

    def start(self):
        # 1. Setup TAP
        try:
            self.tap = TapDevice()
            self.tap.open_sync()
            print(f"TAP Device opened. Configuring IP {self.virtual_ip}...")
            self.configure_ip_windows(self.tap.name or "Ethernet", self.virtual_ip)
            self.tap.configure(self.virtual_ip, "255.255.255.0")
        except Exception as e:
            print(f"TAP setup error: {e}")
            return

        # 2. Connect to Server
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((self.server_ip, SERVER_PORT))
            print(f"Connected to {self.server_ip}. Authenticating as {self.username}...")
            
            # Handshake
            auth_msg = f"AUTH:{self.username}:{self.password}".encode('utf-8')
            packet = struct.pack('!H', len(auth_msg)) + auth_msg
            self.sock.sendall(packet)
            
            response = self.sock.recv(2) # Expect OK or NO
            if response == b'OK':
                print("Authentication SUCCESS.")
            else:
                print("Authentication FAILED. Check username/password.")
                self.sock.close()
                return

        except Exception as e:
            print(f"Connection error: {e}")
            return

        # 3. Start Threads
        t_tap = threading.Thread(target=self.tap_to_net)
        t_net = threading.Thread(target=self.net_to_tap)
        
        t_tap.start()
        t_net.start()
        
        try:
            t_tap.join()
            t_net.join()
        except KeyboardInterrupt:
            self.running = False
            self.sock.close()
            self.tap.close()

    def configure_ip_windows(self, interface_name_guess, ip):
        # This is tricky because we need the actual Network Connection Name (e.g., "Local Area Connection 2")
        # matching the TAP adapter GUID.
        # Our TapDevice class finds GUID.
        # We need to find the friendly name from Registry to run netsh.
        # Check HKLM\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\{GUID}\Connection -> Name
        import winreg
        try:
            key_path = f"SYSTEM\\CurrentControlSet\\Control\\Network\\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\\{self.tap.guid}\\Connection"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                name = winreg.QueryValueEx(key, "Name")[0]
                print(f"Found Adapter Name: {name}")
                
                # Run netsh
                import subprocess
                # netsh interface ip set address "Name" static IP mask gateway
                # We won't set gateway to avoid breaking internet, just IP/Mask
                cmd = f'netsh interface ip set address "{name}" static {ip} 255.255.255.0'
                print(f"Running: {cmd}")
                subprocess.run(cmd, shell=True)
        except Exception as e:
            print(f"Could not auto-configure IP (might need Admin): {e}")

    def tap_to_net(self):
        while self.running:
            frame = self.tap.read_frame()
            if frame:
                try:
                    # Send Length + Frame
                    packet = struct.pack('!H', len(frame)) + frame
                    self.sock.sendall(packet)
                except Exception as e:
                    print(f"Send error: {e}")
                    self.running = False
                    break

    def net_to_tap(self):
        while self.running:
            try:
                # Read Length
                header = self.recv_all(self.sock, 2)
                if not header:
                    break
                length = struct.unpack('!H', header)[0]
                
                # Read Frame
                frame = self.recv_all(self.sock, length)
                if not frame:
                    break
                    
                # Write to TAP
                self.tap.write_frame(frame)
            except Exception as e:
                print(f"Recv error: {e}")
                self.running = False
                break
    
    def recv_all(self, sock, n):
        data = b''
        while len(data) < n:
            try:
                packet = sock.recv(n - len(data))
                if not packet:
                    return None
                data += packet
            except:
                return None
        return data

if __name__ == "__main__":
    if len(sys.argv) < 5:
        print("Usage: python vpn_client.py <SERVER_IP> <VIRTUAL_IP> <USERNAME> <PASSWORD>")
        sys.exit(1)
    
    server_ip = sys.argv[1]
    virtual_ip = sys.argv[2]
    username = sys.argv[3]
    password = sys.argv[4]
    
    client = VPNClient(server_ip, virtual_ip, username, password)
    client.start()

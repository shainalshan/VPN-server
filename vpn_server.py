from collections import deque
import socket
import threading
import struct
import time
from flask import Flask, render_template, jsonify
from flask import Flask, render_template, jsonify, session, redirect, url_for, flash
from flask import request
import uuid
import sys
import traceback
import traceback
from vpn_manager import Session, User, add_user, revoke_user, verify_user, check_admin, reset_admin_password
from security_utils import SecurityUtils
from tap_device import TapDevice
import winreg
import subprocess

SERVER_PORT = 5555
WEB_PORT = 5000
BUFFER_SIZE = 4096
MASTER_KEY = "Shalu7sha"
SERVER_VIP = "10.0.0.1"

app = Flask(__name__)
app.secret_key = 'super_secret_vpn_key_change_me' # Required for session
vpn_server_instance = None

# ... (Auth Routes Skipped for Brevity - Keeping them unchanged) ...

# ... (DPI Logic Skipped for Brevity) ...

class VPNServer:
    def __init__(self, host='0.0.0.0', port=SERVER_PORT):
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((host, port))
        
        # UDP
        self.udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_socket.bind((host, port))
        self.udp_map = {} # {udp_addr: tcp_sock}

        # TAP
        self.tap = None

        # client dict: {socket: {id, addr, vip, bytes_in, bytes_out, logs, security: SecurityUtils, udp_addr: (ip, port)}}
        self.clients = {} 
        self.lock = threading.Lock()
        self.running = True
        self.start_time = time.time()

    def configure_ip_windows(self, interface_name_guess, ip):
        try:
            key_path = f"SYSTEM\\CurrentControlSet\\Control\\Network\\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\\{self.tap.guid}\\Connection"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                name = winreg.QueryValueEx(key, "Name")[0]
                print(f"Found Server Adapter Name: {name}")
                cmd = f'netsh interface ip set address "{name}" static {ip} 255.255.255.0'
                print(f"Configuring Server IP: {cmd}")
                subprocess.run(cmd, shell=True)
        except Exception as e:
            print(f"Server IP Config Error: {e}")

    def start(self):
        # Setup Server TAP
        try:
            self.tap = TapDevice()
            self.tap.open_sync()
            self.configure_ip_windows(self.tap.name or "Ethernet", SERVER_VIP)
            self.tap.configure(SERVER_VIP, "255.255.255.0")
            print(f"VPN Server TAP Adapter Active at {SERVER_VIP}")
        except Exception as e:
            print(f"FATAL: Could not open Server TAP: {e}")
            return

        self.server_socket.listen(5)
        print(f"VPN Server started on port {SERVER_PORT} (TCP/UDP)...", flush=True)
        print(f"Web Admin Dashboard on http://localhost:{WEB_PORT}", flush=True)
        
        # Start Threads
        t_udp = threading.Thread(target=self.udp_listener)
        t_udp.daemon = True
        t_udp.start()

        t_tap = threading.Thread(target=self.tap_listener)
        t_tap.daemon = True
        t_tap.start()
        
        while self.running:
            try:
                client_sock, addr = self.server_socket.accept()
                print(f"New connection from {addr}", flush=True)
                
                client_id = str(uuid.uuid4())
                with self.lock:
                    idx = len(self.clients) + 2
                    vip = f"10.0.0.{idx}"
                    self.clients[client_sock] = {
                        'id': client_id,
                        'address': f"{addr[0]}:{addr[1]}",
                        'vip': vip,
                        'bytes_in': 0,
                        'bytes_out': 0,
                        'socket': client_sock,
                        'logs': deque(maxlen=50),
                        'security': None # Will be set after auth
                    }
                
                # Start handling client
                t = threading.Thread(target=self.handle_client, args=(client_sock, addr))
                t.daemon = True
                t.start()
            except Exception as e:
                if self.running:
                    print(f"Accept error: {e}", flush=True)

    def udp_listener(self):
        print(f"UDP Listener started on {SERVER_PORT}...", flush=True)
        while self.running:
            try:
                data, addr = self.udp_socket.recvfrom(BUFFER_SIZE)
                
                # Check known UDP sessions
                client_sock = self.udp_map.get(addr)
                
                if client_sock:
                    # Existing Session: Data Packet
                    # [Nonce(12)][Ciphertext]
                    # We need the Security Context
                    with self.lock:
                        if client_sock not in self.clients:
                            continue
                        info = self.clients[client_sock]
                        sec = info['security']
                    
                    if sec:
                        try:
                            frame = sec.decrypt(data)
                            # DPI & Stats
                            # info['bytes_in'] += len(data) # Update stats
                            # Relay
                            self.broadcast(frame, sender_sock=client_sock)
                        except Exception as e:
                            # print(f"UDP Decrypt Fail {addr}: {e}")
                            pass
                else:
                    # New UDP Packet (maybe Handshake)
                     msg = data.decode('utf-8', errors='ignore')
                     if msg.startswith("UDP_HELLO:"):
                         token = msg.split(":")[1].strip()
                         # Find client with this ID
                         found = False
                         with self.lock:
                             for cs, info in self.clients.items():
                                 if info['id'] == token:
                                     self.udp_map[addr] = cs
                                     info['udp_addr'] = addr
                                     print(f"UDP Session Linked: {info['username']} -> {addr}", flush=True)
                                     # Send ACK
                                     self.udp_socket.sendto(b"UDP_OK", addr)
                                     found = True
                                     break
                         if not found:
                             print(f"UDP Hello Unknown Token: {token} from {addr}")

            except Exception as e:
                if self.running:
                    print(f"UDP Recv Error: {e}", flush=True)

    def handle_client(self, client_sock, addr):
        username = "Guest"
        sec = SecurityUtils() # Server's ephemeral keys
        
        try:
            # --- Handshake Phase 1: Authentication ---
            header = self.recv_all(client_sock, 2)
            if not header: return
            length = struct.unpack('!H', header)[0]
            auth_packet = self.recv_all(client_sock, length)
            if not auth_packet: return
            
            auth_str = auth_packet.decode('utf-8', errors='ignore')
            if auth_str.startswith("AUTH:"):
                parts = auth_str.split(":")
                if len(parts) >= 3:
                     username = parts[1].strip()
                     password = parts[2].strip()
                     if not verify_user(username, password):
                         client_sock.sendall(b"NO")
                         client_sock.close()
                         return
                else:
                     client_sock.sendall(b"NO")
                     client_sock.close()
                     return
                
                # Send OK
                client_sock.sendall(b"OK")
            else:
                client_sock.close()
                return

            print(f"Auth Success: {username}. Starting Encryption Handshake...", flush=True)

            # --- Handshake Phase 2: Key Exchange (ECDH) ---
            # 1. Send Server Public Key
            pub_bytes = sec.get_public_bytes()
            packet = struct.pack('!H', len(pub_bytes)) + pub_bytes
            client_sock.sendall(packet)
            
            # 2. Receive Client Public Key
            header = self.recv_all(client_sock, 2)
            if not header: return
            length = struct.unpack('!H', header)[0]
            client_pub_bytes = self.recv_all(client_sock, length)
            
            # 3. Derive Shared Secret
            sec.derive_shared_key(client_pub_bytes)
            print(f"Encrypted Session Established with {username}", flush=True)

            # Update Client Dict with Security Context
            client_id = str(uuid.uuid4()) # Generate ID now or use existing logic?
            # Wait, `client_id` was generated in `start`? 
            # In `start`, we generated `client_id` and put it in `clients`.
            # We need to retrieve it to send to client for UDP Token.
            
            my_info = None
            with self.lock:
                if client_sock in self.clients:
                    self.clients[client_sock]['username'] = username
                    self.clients[client_sock]['security'] = sec
                    my_info = self.clients[client_sock]
            
            if my_info:
                # Send UDP Token
                token_msg = f"UDP_TOKEN:{my_info['id']}".encode('utf-8')
                # Needs to be encrypted?
                # The channel is now encrypted? No, we just established keys.
                # No, we haven't switched to encrypted stream yet?
                # The logic below expects "Encrypted Frame".
                # But we can send Token via TCP.
                
                # Let's send it Encrypted via TCP just to be consistent?
                # Or just send it. Let's send cleartext for now inside the TCP stream (it's protected by the fact that traffic is encrypted... wait, no. The TCP stream is just 'length+frame'.)
                # If I send `UDP_TOKEN:...` as a "frame", the loop will try to Decrypt it?
                # No, the loop starts AFTER this.
                
                # Send Token via TCP (Encrypted with new key)
                token_enc = sec.encrypt(token_msg)
                packet = struct.pack('!H', len(token_enc)) + token_enc
                client_sock.sendall(packet)
                print(f"Sent UDP Token to {username}")

            # --- Traffic Loop (Encrypted) ---
            while True:
                # Protocol: Length (2 bytes) + Encrypted_Frame
                header = self.recv_all(client_sock, 2)
                if not header: break
                
                length = struct.unpack('!H', header)[0]
                enc_frame = self.recv_all(client_sock, length)
                if not enc_frame: break
                
                # DECRYPT TCP FRAME (Fallback/Control)
                # Client might still send via TCP.
                try:
                    frame = sec.decrypt(enc_frame)
                    # DPI & Relay
                    self.broadcast(frame, sender_sock=client_sock)
                except Exception as e:
                    print(f"TCP Decrypt Error: {e}")
                    break

        except Exception as e:
            # print(f"Client {username} error: {e}")
            pass
        finally:
            print(f"Client {username} disconnected.", flush=True)
            self.disconnect_client(client_sock)

    def disconnect_client(self, sock):
        with self.lock:
            if sock in self.clients:
                del self.clients[sock]
        try:
            sock.close()
        except:
            pass

    def kick_client_by_id(self, client_id):
        target_sock = None
        with self.lock:
            for sock, info in self.clients.items():
                if info['id'] == client_id:
                    target_sock = sock
                    break
        
        if target_sock:
            try:
                target_sock.shutdown(socket.SHUT_RDWR)
            except:
                pass
            target_sock.close()
            return True
        return False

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

    def tap_listener(self):
        print("Server TAP Listener started...", flush=True)
        while self.running:
            frame = self.tap.read_frame()
            if frame:
                # Packet from OS (Internet/Local) -> Clients
                # Info: We don't know exactly which client this is for unless we parse ARP/IP.
                # However, our 'broadcast' logic can handle it if we modify it to "send to relevant client or broadcast".
                # For now, simplistic HUB behavior: Broadcast to all connected clients.
                # (Ideally, we would parse Dest MAC and route specifically).
                
                # Check Dest MAC to avoid flooding? 
                # Ethernet Frame: [Dest(6)][Src(6)]...
                # If Dest is Broadcast (FF:FF:FF:FF:FF:FF), send to all.
                # If Dest is specific Client MAC, send to that client.
                # Since we don't track MACs explicitly in 'clients' dict yet (we only use IP/VIP), 
                # we will just Broadcast to ALL clients for now. 
                # This works but is inefficient (HUB mode).
                if len(frame) >= 14:
                    self.broadcast(frame, sender_sock=None) # Sender is Server

    def broadcast(self, raw_frame, sender_sock):
        # 1. Inspect Destination MAC from raw_frame
        # If dest is Server TAP (or Multicast), we might need to write it to TAP.
        # If dest is a Client, send to Client.
        
        # We need to bridge Client <-> Server TAP.
        
        # Logic:
        # If sender is Client:  Write to TAP (so OS gets it) AND Broadcast to other Clients.
        # If sender is Server:  Broadcast to all Clients.
        
        if sender_sock is not None:
             # Comes from a Client. Write to Server TAP so server can route it (NAT/Internet).
             try:
                 self.tap.write_frame(raw_frame)
             except:
                 pass

        with self.lock:
            for c, info in list(self.clients.items()):
                if c != sender_sock:
                    try:
                        sec = info.get('security')
                        if sec:
                            enc_frame = sec.encrypt(raw_frame)
                            udp_addr = info.get('udp_addr')
                            
                            if udp_addr:
                                self.udp_socket.sendto(enc_frame, udp_addr)
                            else:
                                packet = struct.pack('!H', len(enc_frame)) + enc_frame
                                c.sendall(packet)
                            
                            info['bytes_out'] += len(enc_frame)
                    except:
                        pass # Dead socket

# --- Auth Decorator/Check ---
def is_logged_in():
    return session.get('logged_in')

@app.before_request
def require_login():
    allowed_routes = ['login', 'reset_password', 'static']
    if request.endpoint not in allowed_routes and not is_logged_in():
        # APIs return 401, Pages redirect
        if request.path.startswith('/api'):
            return jsonify({'error': 'Unauthorized'}), 401
        return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if check_admin(username, password):
            session['logged_in'] = True
            return redirect(url_for('index'))
        else:
            flash('Invalid credentials')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))

@app.route('/reset', methods=['GET', 'POST'])
def reset_password():
    if request.method == 'POST':
        key = request.form.get('master_key')
        new_pass = request.form.get('new_password')
        
        if key == MASTER_KEY:
            reset_admin_password(new_pass)
            flash('Password reset successfully. Please login.')
            return redirect(url_for('login'))
        else:
            flash('Invalid Master Key')
            
    return render_template('reset.html')

def parse_packet(frame):
    # Basic DPI: Ethernet Frame Analysis
    # Frame structure: [Dest MAC (6)] [Src MAC (6)] [EtherType (2)] [Payload]
    try:
        if len(frame) < 14:
            return None
            
        ethertype = struct.unpack('!H', frame[12:14])[0]
        if ethertype == 0x0800: # IPv4
            # IPv4 Header starts at byte 14
            if len(frame) < 34: # 14 + 20 bytes min IPv4 header
                return None
            
            ip_header = frame[14:34]
            proto = ip_header[9]
            src_ip = socket.inet_ntoa(ip_header[12:16])
            dst_ip = socket.inet_ntoa(ip_header[16:20])
            
            proto_name = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(proto, f'Unknown({proto})')
            
            return {
                'time': time.strftime('%H:%M:%S'),
                'type': 'IPv4',
                'proto': proto_name,
                'src': src_ip,
                'dst': dst_ip,
                'size': len(frame)
            }
        elif ethertype == 0x0806:
            return {'time': time.strftime('%H:%M:%S'), 'type': 'ARP', 'proto': 'ARP', 'src': 'MAC', 'dst': 'MAC', 'size': len(frame)}
    except Exception as e:
        # print(f"DPI Error: {e}", flush=True) 
        pass
    return None

class VPNServer:
    def __init__(self, host='0.0.0.0', port=SERVER_PORT):
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((host, port))
        # client dict: {socket: {id, addr, virtual_ip, bytes_in, bytes_out, logs}}
        self.clients = {} 
        self.lock = threading.Lock()
        self.running = True
        self.start_time = time.time()

    def start(self):
        self.server_socket.listen(5)
        print(f"VPN Server started on port {SERVER_PORT}...", flush=True)
        print(f"Web Admin Dashboard on http://localhost:{WEB_PORT}", flush=True)
        
        while self.running:
            try:
                client_sock, addr = self.server_socket.accept()
                print(f"New connection from {addr}", flush=True)
                
                client_id = str(uuid.uuid4())
                with self.lock:
                    idx = len(self.clients) + 2
                    vip = f"10.0.0.{idx}"
                    self.clients[client_sock] = {
                        'id': client_id,
                        'address': f"{addr[0]}:{addr[1]}",
                        'vip': vip,
                        'bytes_in': 0,
                        'bytes_out': 0,
                        'socket': client_sock,
                        'logs': deque(maxlen=50) # Circular buffer
                    }
                
                # Start handling client
                t = threading.Thread(target=self.handle_client, args=(client_sock, addr))
                t.daemon = True
                t.start()
            except Exception as e:
                if self.running:
                    print(f"Accept error: {e}", flush=True)

    def handle_client(self, client_sock, addr):
        username = "Guest"
        try:
            # --- Handshake Phase ---
            # Expect "AUTH:<username>:<password>" packet
            header = self.recv_all(client_sock, 2)
            if not header: return
            length = struct.unpack('!H', header)[0]
            auth_packet = self.recv_all(client_sock, length)
            
            if not auth_packet: return
            
            auth_str = auth_packet.decode('utf-8', errors='ignore')
            if auth_str.startswith("AUTH:"):
                parts = auth_str.split(":")
                if len(parts) >= 3:
                     username = parts[1].strip()
                     password = parts[2].strip()
                     
                     if not verify_user(username, password):
                         print(f"Auth failed (bad pass) for {username} from {addr}", flush=True)
                         client_sock.sendall(b"NO")
                         client_sock.close()
                         return
                else:
                    # Legacy or Malformed
                     print(f"Auth failed (format) from {addr}", flush=True)
                     client_sock.sendall(b"NO")
                     client_sock.close()
                     return

                print(f"Auth success: {username}", flush=True)
                client_sock.sendall(b"OK")
            else:
                print(f"Invalid handshake from {addr}", flush=True)
                client_sock.close()
                return

            # --- Registration Phase ---
            client_id = str(uuid.uuid4())
            with self.lock:
                idx = len(self.clients) + 2
                vip = f"10.0.0.{idx}"
                self.clients[client_sock] = {
                    'id': client_id,
                    'username': username,
                    'address': f"{addr[0]}:{addr[1]}",
                    'vip': vip,
                    'bytes_in': 0,
                    'bytes_out': 0,
                    'socket': client_sock,
                    'logs': deque(maxlen=50)
                }
            
            # --- Traffic Loop ---
            while True:
                # Protocol: Length (2 bytes) + Frame
                header = self.recv_all(client_sock, 2)
                if not header: break
                
                length = struct.unpack('!H', header)[0]
                frame = self.recv_all(client_sock, length)
                if not frame: break
                
                # DPI & Logging
                info = parse_packet(frame)
                if info:
                    with self.lock:
                        if client_sock in self.clients:
                            self.clients[client_sock]['logs'].append(info)
                            self.clients[client_sock]['bytes_in'] += (2 + length)

                # Relay
                self.broadcast(frame, sender_sock=client_sock)
                
        except Exception as e:
            print(f"Client {username}@{addr} error: {e}", flush=True)
            # traceback.print_exc()
        finally:
            print(f"Client {username}@{addr} disconnected.", flush=True)
            self.disconnect_client(client_sock)

    def disconnect_client(self, sock):
        with self.lock:
            if sock in self.clients:
                del self.clients[sock]
        try:
            sock.close()
        except:
            pass

    def kick_client_by_id(self, client_id):
        target_sock = None
        with self.lock:
            for sock, info in self.clients.items():
                if info['id'] == client_id:
                    target_sock = sock
                    break
        
        if target_sock:
            print(f"Kicking client {client_id}", flush=True)
            try:
                target_sock.shutdown(socket.SHUT_RDWR)
            except:
                pass
            target_sock.close()
            return True
        return False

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

    def broadcast(self, frame, sender_sock):
        packet = struct.pack('!H', len(frame)) + frame
        with self.lock:
            for c, info in list(self.clients.items()):
                if c != sender_sock:
                    try:
                        c.sendall(packet)
                        info['bytes_out'] += len(packet)
                    except:
                        pass # Dead socket

# --- Flask Routes ---
@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/api/clients')
def api_clients():
    if not vpn_server_instance:
        return jsonify([])
    
    cl_list = []
    with vpn_server_instance.lock:
        for sock, info in vpn_server_instance.clients.items():
            cl_list.append({
                'id': info['id'],
                'username': info.get('username', 'Guest'),
                'address': info['address'],
                'vip': info['vip'],
                'bytes_in': info['bytes_in'],
                'bytes_out': info['bytes_out']
            })
    return jsonify(cl_list)

@app.route('/api/client/<client_id>')
def api_client_details(client_id):
    if not vpn_server_instance: return jsonify({})
    
    with vpn_server_instance.lock:
        for sock, info in vpn_server_instance.clients.items():
            if info['id'] == client_id:
                return jsonify({
                    'id': info['id'],
                    'address': info['address'],
                    'vip': info['vip'],
                    'logs': list(info['logs'])
                })
    return jsonify({'error': 'Not found'}), 404

@app.route('/api/kick/<client_id>', methods=['POST'])
def api_kick(client_id):
    if vpn_server_instance:
        vpn_server_instance.kick_client_by_id(client_id)
    return jsonify({'status': 'ok'})

# --- Database Management Routes ---
@app.route('/api/db/users')
def api_db_users():
    session = Session()
    users = session.query(User).all()
    user_list = []
    for u in users:
        user_list.append({
            'id': u.id,
            'username': u.username,
            'is_active': u.is_active,
            'created_at': u.created_at.strftime("%Y-%m-%d %H:%M:%S")
        })
    session.close()
    return jsonify(user_list)

@app.route('/api/db/add', methods=['POST'])
def api_db_add():
    data = request.json
    username = data.get('username')
    password = data.get('password')
    
    if username and password:
        session = Session()
        if session.query(User).filter_by(username=username).first():
            session.close()
            return jsonify({'error': 'User exists'}), 400
        session.close()
        
        add_user(username, password)
        return jsonify({'status': 'ok'})
    return jsonify({'error': 'Missing user/pass'}), 400

@app.route('/api/db/revoke/<username>', methods=['POST'])
def api_db_revoke(username):
    revoke_user(username)
    return jsonify({'status': 'ok'})

@app.route('/api/stats')
def api_stats():
    if vpn_server_instance:
        uptime = time.time() - vpn_server_instance.start_time
        return jsonify({
            'uptime': uptime,
            'start_time': vpn_server_instance.start_time
        })
    return jsonify({'uptime': 0})

def start_flask():
    app.run(host='0.0.0.0', port=WEB_PORT, debug=False, use_reloader=False)

if __name__ == "__main__":
    # Create server
    vpn_server_instance = VPNServer()
    
    # Run Flask in a separate thread
    t_web = threading.Thread(target=start_flask)
    t_web.daemon = True
    t_web.start()
    
    # Run VPN Server in main thread (blocks)
    vpn_server_instance.start()

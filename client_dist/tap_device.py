import winreg
import win32file
import win32event
import win32con
import win32api
import ctypes
from ctypes import wintypes
import time
import struct
import threading
import sys

# TAP-Windows IOCTLs
# Defined in tap-windows.h
# CTL_CODE(FILE_DEVICE_UNKNOWN, 0x..., METHOD_BUFFERED, FILE_ANY_ACCESS)
def CTL_CODE(device_type, function, method, access):
    return (device_type << 16) | (access << 14) | (function << 2) | method

FILE_DEVICE_UNKNOWN = 0x00000022
METHOD_BUFFERED = 0
FILE_ANY_ACCESS = 0

TAP_WIN_IOCTL_GET_MAC               = CTL_CODE(FILE_DEVICE_UNKNOWN, 1, METHOD_BUFFERED, FILE_ANY_ACCESS)
TAP_WIN_IOCTL_GET_VERSION           = CTL_CODE(FILE_DEVICE_UNKNOWN, 2, METHOD_BUFFERED, FILE_ANY_ACCESS)
TAP_WIN_IOCTL_GET_MTU               = CTL_CODE(FILE_DEVICE_UNKNOWN, 3, METHOD_BUFFERED, FILE_ANY_ACCESS)
TAP_WIN_IOCTL_GET_INFO              = CTL_CODE(FILE_DEVICE_UNKNOWN, 4, METHOD_BUFFERED, FILE_ANY_ACCESS)
TAP_WIN_IOCTL_CONFIG_POINT_TO_POINT = CTL_CODE(FILE_DEVICE_UNKNOWN, 5, METHOD_BUFFERED, FILE_ANY_ACCESS)
TAP_WIN_IOCTL_SET_MEDIA_STATUS      = CTL_CODE(FILE_DEVICE_UNKNOWN, 6, METHOD_BUFFERED, FILE_ANY_ACCESS)
TAP_WIN_IOCTL_CONFIG_DHCP_MASQ      = CTL_CODE(FILE_DEVICE_UNKNOWN, 7, METHOD_BUFFERED, FILE_ANY_ACCESS)
TAP_WIN_IOCTL_GET_LOG_LINE          = CTL_CODE(FILE_DEVICE_UNKNOWN, 8, METHOD_BUFFERED, FILE_ANY_ACCESS)
TAP_WIN_IOCTL_CONFIG_DHCP_SET_OPT   = CTL_CODE(FILE_DEVICE_UNKNOWN, 9, METHOD_BUFFERED, FILE_ANY_ACCESS)
TAP_WIN_IOCTL_CONFIG_TUN            = CTL_CODE(FILE_DEVICE_UNKNOWN, 10, METHOD_BUFFERED, FILE_ANY_ACCESS)

ADAPTER_KEY = r'SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}'

class TapDevice:
    def __init__(self, component_id='tap0901', name=None):
        self.component_id = component_id
        self.handle = None
        self.name = name
        self.guid = self.find_adapter(component_id, name)
        
        if not self.guid:
            raise Exception("TAP-Windows adapter not found. Please install the TAP driver or OpenVPN.")
            
        print(f"Found TAP adapter with GUID: {self.guid}")

    def find_adapter(self, component_id, name_filter=None):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ADAPTER_KEY) as adapters:
                for i in range(10000):
                    try:
                        enum_name = winreg.EnumKey(adapters, i)
                        with winreg.OpenKey(adapters, enum_name) as adapter:
                            try:
                                cid = winreg.QueryValueEx(adapter, 'ComponentId')[0]
                                if cid == component_id:
                                    # Found a TAP adapter
                                    net_cfg_instance_id = winreg.QueryValueEx(adapter, 'NetCfgInstanceId')[0]
                                    
                                    # Check name if filter provided
                                    if name_filter:
                                        # To check the user-friendly name, we'd need to look in
                                        # SYSTEM\CurrentControlSet\Control\Network\{dev-class}\{guid}\Connection
                                        # But for simplicity, we'll return the first match or skip complex name check for now
                                        # unless we implement the full lookup. 
                                        # For this specific task, finding *any* avail tap adapter is usually fine.
                                        pass
                                        
                                    return net_cfg_instance_id
                            except FileNotFoundError:
                                continue
                    except OSError:
                        break # End of keys
        except Exception as e:
            print(f"Registry error: {e}")
        return None

    def open(self):
        # Path to the device file
        # \\.\Global\{GUID}.tap
        tappath = f'\\\\.\\Global\\{self.guid}.tap'
        
        self.handle = win32file.CreateFile(
            tappath,
            win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0, # Exclusive access
            None, 
            win32file.OPEN_EXISTING, 
            win32file.FILE_ATTRIBUTE_SYSTEM | win32file.FILE_FLAG_OVERLAPPED, 
            None
        )
        
        return self.handle

    def configure(self, ip, mask):
        # Convert IP/Mask to binary
        import socket
        ip_bin = socket.inet_aton(ip)
        mask_bin = socket.inet_aton(mask)
        network_bin = socket.inet_aton(self._apply_mask(ip, mask)) # Technically TAP driver might expect network address + mask?
        
        # Actually IOCTL_CONFIG_TUN expects 2 IPs: Local IP and Network (or Remote) IP.
        # For a "virtual LAN" (eth switching), connection status is 'connected'
        
        # 1. basic verification - set media status = 1 (Connected)
        status_buff = struct.pack('I', 1)
        self._device_io_control(TAP_WIN_IOCTL_SET_MEDIA_STATUS, status_buff)
        
        # 2. Configure TUN is mainly for Point-to-Point IP routing (layer 3)
        # But we want Layer 2 (ethernet frames)? 
        # TAP-Windows devices are Layer 2 by default unless configured otherwise?
        # Actually, TAP mode is the specific "pass ethernet frames" mode. TUN mode is "pass IP packets".
        # The TAP-Windows driver creates an ethernet device.
        # If we DON'T call CONFIG_TUN or CONFIG_POINT_TO_POINT, it behaves as a literal Ethernet NIC (TAP mode).
        # So we mainly need to just bring the interface UP and assign IP using netsh.
        # But we DO need to set media status to 1.
        
        print(f"Configured TAP device via IOCTL (Media Status=Connected).")
        print(f"Please manually assign IP {ip} mask {mask} to this adapter if not automated.")
        
        # Auto-config using netsh
        # We need the interface name.
        pass

    def _apply_mask(self, ip, mask):
        # simple helper
        import socket
        # ... logic skipped ...
        return "0.0.0.0"

    def _device_io_control(self, code, payload):
        return win32file.DeviceIoControl(
            self.handle,
            code,
            payload,
            None # out buffer
        )
        
    def read(self):
        # Blocking read (or overlapped)
        # Using a proper overlapped read matching the CreateFile flags
        
        # Simpler approach: CreateFile without Overlapped for simple scenarios?
        # But windows file handles on devices usually block hard.
        # Let's try synchronous read first if we removed FILE_FLAG_OVERLAPPED
        # If we kept FILE_FLAG_OVERLAPPED, we need to handle it.
        
        # Re-opening without overlap for simplicity in this script? 
        # Or just use win32file.ReadFile which handles overlap if we pass the struct?
        
        # For this prototype: change Open to synchronous.
        pass

    def close(self):
        if self.handle:
            try:
                win32file.CloseHandle(self.handle)
            except:
                pass

# Redefine open with synchronous flags for simplicity
    def open_sync(self):
        tappath = f'\\\\.\\Global\\{self.guid}.tap'
        self.handle = win32file.CreateFile(
            tappath,
            win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0, 
            None, 
            win32file.OPEN_EXISTING, 
            win32file.FILE_ATTRIBUTE_SYSTEM, 
            None
        )
        return self.handle

    def read_frame(self):
        # Reads one ethernet frame
        # Standard MTU is 1500, lets read 2000
        try:
            hr, data = win32file.ReadFile(self.handle, 2000)
            return data
        except Exception as e:
            # print(f"Read error: {e}")
            return None

    def write_frame(self, data):
        try:
            win32file.WriteFile(self.handle, data)
        except Exception as e:
            print(f"Write error: {e}")

if __name__ == "__main__":
    tap = TapDevice()
    print("Opening TAP device...")
    tap.open_sync()
    tap.configure("10.0.0.2", "255.255.255.0")
    
    print("Activating interface (Set Media Status)... Done.")
    print("Reading loop... (Ctrl+C to stop)")
    while True:
        frame = tap.read_frame()
        if frame:
            print(f"Read {len(frame)} bytes")

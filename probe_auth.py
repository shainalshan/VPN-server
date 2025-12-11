import socket
import struct
import time
import sys

def test_auth():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(('127.0.0.1', 5555))
        print("Connected!")
        
        # correct auth
        auth_msg = b"AUTH:shainal:12345"
        packet = struct.pack('!H', len(auth_msg)) + auth_msg
        s.sendall(packet)
        print(f"Sent: {auth_msg}")
        
        resp = s.recv(2)
        print(f"Response: {resp}")
        
        s.close()
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    test_auth()

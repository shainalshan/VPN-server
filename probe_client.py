import socket
import struct
import time
import sys

def test_server():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(('127.0.0.1', 5555))
        print("Connected!")
        
        # Send fake ethernet frame
        # dest(6) src(6) type(2) payload
        frame = b'\xff'*6 + b'\x00'*6 + b'\x08\x00' + b'HELLO'
        packet = struct.pack('!H', len(frame)) + frame
        
        s.sendall(packet)
        print("Sent packet.")
        
        # Expect echo (broadcast)
        header = s.recv(2)
        if header:
            print(f"Received header: {header}")
        else:
            print("Server closed connection.")
            
        time.sleep(1)
        s.close()
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    test_server()

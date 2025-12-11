import os
import re

def kill_port_owner(port):
    print(f"Finding process on port {port}...")
    # Run netstat
    with os.popen(f'netstat -ano | findstr :{port}') as f:
        output = f.read()
    
    # Parse lines
    pids = set()
    for line in output.splitlines():
        if f':{port}' in line and 'LISTENING' in line:
            parts = line.split()
            # Last part is PID
            pid = parts[-1]
            pids.add(pid)
            
    if not pids:
        print("No process found.")
        return

    for pid in pids:
        print(f"Killing PID {pid}...")
        os.system(f'taskkill /F /PID {pid}')

if __name__ == "__main__":
    kill_port_owner(5555)

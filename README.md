# Custom Python VPN Server (Enterprise Edition)

**A High-Performance, Secure, Hybrid TCP/UDP VPN implementation in Python.**

## Features
*   **Military-Grade Security:** AES-256-GCM Encryption + ECDH Key Exchange (SECP384R1).
*   **Hybrid Transport:**
    *   **TCP (Control/Auth):** 100% Reliable Handshake.
    *   **UDP (Data):** High-speed packet transport (Gaming/Streaming).
*   **Admin Dashboard:** Web-based UI (`http://localhost:5000`) for managing users, monitoring traffic, and "Kill Switch".
*   **Traffic Analysis:** Deep Packet Inspection (DPI) logging.
*   **User Management:** SQLite-backed user database with Password Hashing.
*   **Cross-Platform:** Server runs on Windows/Linux. Client runs on Windows (using TAP-Windows V9).

## Quick Start (Server)
1.  **Install Requirements:**
    ```bash
    pip install -r requirements.txt
    ```
    *(Requires TAP-Windows Adapter on Windows)*

2.  **Run Server:**
    ```bash
    # Run as Administrator
    python vpn_server.py
    ```
    *Server listens on Port 5555 (TCP+UDP) and Port 5000 (Web).*

3.  **Access Dashboard:**
    *   URL: `http://localhost:5000`
    *   Default Admin: `admin` / `admin12345`

## Quick Start (Client)
1.  **Client Script:** Use `client_dist/vpn_client.py`.
2.  **Connect:**
    ```bash
    python vpn_client.py <SERVER_IP> <VIP> <USERNAME> <PASSWORD>
    # Example:
    python vpn_client.py 192.168.1.50 10.0.0.2 alice secret123
    ```

## Architecture
*   `vpn_server.py`: Core logic (Socket handling, Encryption, TAP Interface).
*   `vpn_client.py`: Client logic.
*   `vpn_manager.py`: Database CLI tool.
*   `security_utils.py`: Cryptography module (Shared).

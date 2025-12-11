HOW TO USE THE VPN CLIENT
========================

1. INSTALL DEPENDENCIES
   You need Python and the 'pywin32' library.
   Run this command in Admin Terminal:
   
   pip install pywin32

2. INSTALL TAP DRIVER
   Ensure you have the "TAP-Windows Adapter V9" driver installed.

3. CONNECT
   Run the client script as Administrator.
   Now you must provide Username AND Password.

   Syntax:
   python vpn_client.py <SERVER_IP> <YOUR_VIRTUAL_IP> <USERNAME> <PASSWORD>

   Example:
   python vpn_client.py 127.0.0.1 10.0.0.2 shalu mysecretpass

   If login fails, connection will be refused.

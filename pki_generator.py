import os
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

OUTPUT_DIR = "openvpn_config"

from cryptography.hazmat.primitives.asymmetric import ec

def generate_key():
    # Enterprise Grade: SECP384R1 (High performance, High Security)
    return ec.generate_private_key(ec.SECP384R1())

def generate_ca(key):
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, u"VPN CA"),
    ])
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=3650)
    ).add_extension(
        x509.BasicConstraints(ca=True, path_length=None), critical=True,
    ).sign(key, hashes.SHA256())
    return cert

def generate_cert(key, ca_cert, ca_key, common_name, server=False):
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    builder = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        ca_cert.subject
    ).public_key(
        key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=3650)
    )
    
    if server:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        ).add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        ).add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True,
        )

    return builder.sign(ca_key, hashes.SHA256())

def save_key(key, filename):
    with open(filename, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))

def save_cert(cert, filename):
    with open(filename, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

def get_pem(obj, is_key=False):
    if is_key:
        return obj.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode()
    return obj.public_bytes(serialization.Encoding.PEM).decode()

def create_ovpn_file(filename, ca, cert, key, is_server=True):
    # Enterprise Config: Performance & Security Tuned
    if is_server:
        config = f"""
port 1194
proto udp
dev tun
topology subnet
server 10.8.0.0 255.255.255.0

# --- PERFORMANCE TUNING ---
tun-mtu 1400
mssfix 1360
sndbuf 524288
rcvbuf 524288
txqueuelen 1000
fast-io
compress lz4-v2
push "compress lz4-v2"

# --- SECURITY ---
cipher AES-256-GCM
auth SHA256
tls-version-min 1.2
tls-cipher TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384
client-to-client
keepalive 10 120
persist-key
persist-tun
status openvpn-status.log
verb 3
explicit-exit-notify 1
"""
    else:
        config = f"""
client
dev tun
proto udp
remote YOUR_SERVER_IP_HERE 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server

# --- PERFORMANCE & SECURITY ---
cipher AES-256-GCM
auth SHA256
tun-mtu 1400
mssfix 1360
sndbuf 524288
rcvbuf 524288
compress lz4-v2
verb 3
"""

    # Embed Keys
    config += f"\n<ca>\n{get_pem(ca)}\n</ca>\n"
    config += f"<cert>\n{get_pem(cert)}\n</cert>\n"
    config += f"<key>\n{get_pem(key, is_key=True)}\n</key>\n"
    
    with open(filename, "w") as f:
        f.write(config)

def main():
    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)
        
    print("Generating CA...")
    ca_key = generate_key()
    ca_cert = generate_ca(ca_key)
    
    print("Generating Server Key/Cert...")
    server_key = generate_key()
    server_cert = generate_cert(server_key, ca_cert, ca_key, u"server", server=True)
    
    print("Generating Client Key/Cert...")
    client_key = generate_key()
    client_cert = generate_cert(client_key, ca_cert, ca_key, u"client1", server=False)
    
    print("Creating Config Files...")
    create_ovpn_file(os.path.join(OUTPUT_DIR, "server.ovpn"), ca_cert, server_cert, server_key, is_server=True)
    create_ovpn_file(os.path.join(OUTPUT_DIR, "client.ovpn"), ca_cert, client_cert, client_key, is_server=False)
    
    print(f"Done! Files saved to {OUTPUT_DIR}/")

if __name__ == "__main__":
    main()

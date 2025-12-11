import os
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class SecurityUtils:
    def __init__(self):
        self.private_key = ec.generate_private_key(ec.SECP384R1())
        self.shared_key = None
        self.aes = None

    def get_public_bytes(self):
        """Export public key to bytes to send to peer."""
        return self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def derive_shared_key(self, peer_public_bytes):
        """Derive AES-256 key from Peer's Public Key."""
        peer_public_key = serialization.load_pem_public_key(peer_public_bytes)
        shared_secret = self.private_key.exchange(ec.ECDH(), peer_public_key)
        
        # Derive a 32-byte AES key using HKDF
        self.shared_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'vpn-session-key',
        ).derive(shared_secret)
        
        self.aes = AESGCM(self.shared_key)
        # print("Secure Session Established. Key Derived.")

    def encrypt(self, data):
        """Encrypts data using AES-GCM. Returns Nonce + Ciphertext + Tag."""
        if not self.aes: raise Exception("No Session Key")
        nonce = os.urandom(12)
        ciphertext = self.aes.encrypt(nonce, data, None) # Tag is appended usually
        return nonce + ciphertext

    def decrypt(self, data):
        """Decrypts data (Nonce + Ciphertext)."""
        if not self.aes: raise Exception("No Session Key")
        nonce = data[:12]
        ciphertext = data[12:]
        return self.aes.decrypt(nonce, ciphertext, None)

import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
import os
import secrets
import base64

from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers import modes

from cryptography.hazmat.primitives import padding

from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives import hashes


def generate_rsa_keys():

    if not os.path.exists("keys"):
        os.makedirs("keys")

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    with open("keys/private.pem", "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
        )

    with open("keys/public.pem", "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )

    print("RSA Keys Generated Successfully")

def load_public_key():

    with open("keys/public.pem", "rb") as f:

        public_key = serialization.load_pem_public_key(
            f.read(),
            backend=default_backend()
        )

    return public_key

def load_private_key():

    with open("keys/private.pem", "rb") as f:

        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None,
            backend=default_backend()
        )

    return private_key

def generate_aes_key():

    aes_key = secrets.token_bytes(32)

    return aes_key

def encrypt_aadhaar(aadhaar, aes_key):

    iv = secrets.token_bytes(16)

    cipher = Cipher(
        algorithms.AES(aes_key),
        modes.CBC(iv)
    )

    encryptor = cipher.encryptor()

    padder = padding.PKCS7(128).padder()

    padded_data = padder.update(aadhaar.encode()) + padder.finalize()

    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    encrypted = base64.b64encode(iv + ciphertext).decode()

    return encrypted

def decrypt_aadhaar(encrypted_data, aes_key):

    encrypted_data = base64.b64decode(encrypted_data)

    iv = encrypted_data[:16]

    ciphertext = encrypted_data[16:]

    cipher = Cipher(
        algorithms.AES(aes_key),
        modes.CBC(iv)
    )

    decryptor = cipher.decryptor()

    padded_data = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()

    data = unpadder.update(padded_data) + unpadder.finalize()

    return data.decode()

def encrypt_aes_key(aes_key):

    public_key = load_public_key()

    encrypted_key = public_key.encrypt(
        aes_key,
        rsa_padding.OAEP(
            mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return base64.b64encode(encrypted_key).decode()

def decrypt_aes_key(encrypted_key):

    private_key = load_private_key()

    encrypted_key = base64.b64decode(encrypted_key)

    decrypted_key = private_key.decrypt(
        encrypted_key,
        rsa_padding.OAEP(
            mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return decrypted_key

def generate_hash(data):

    if isinstance(data, str):
        data = data.encode()

    return hashlib.sha256(data).hexdigest()

'''if __name__ == "__main__":

    encrypted = "Sample Encrypted Aadhaar1"

    hash_value = generate_hash(encrypted)

    print("Encrypted Data:", encrypted)
    print("SHA-256 Hash :", hash_value)
'''
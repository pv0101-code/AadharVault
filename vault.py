import secrets
from datetime import datetime

from crypto_utils import (
    generate_aes_key,
    encrypt_aadhaar,
    encrypt_aes_key,
    generate_hash
)

from database import insert_vault_record
from crypto_utils import (
    decrypt_aadhaar,
    decrypt_aes_key
)

from database import get_vault_record

def generate_token():
    return "AV-" + secrets.token_hex(6).upper()


def store_aadhaar(name, aadhaar):

    token = generate_token()

    aes_key = generate_aes_key()

    encrypted_aadhaar = encrypt_aadhaar(
        aadhaar,
        aes_key
    )

    encrypted_aes_key = encrypt_aes_key(
        aes_key
    )

    integrity_hash = generate_hash(
        encrypted_aadhaar
    )

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    insert_vault_record(
        token,
        name,
        encrypted_aadhaar,
        encrypted_aes_key,
        integrity_hash,
        timestamp
    )

    return token



def retrieve_aadhaar(token):

    record = get_vault_record(token)

    if record is None:
        return None

    current_hash = generate_hash(
        record["encrypted_aadhaar"]
    )

    if current_hash != record["integrity_hash"]:
        return "Data Integrity Check Failed!"

    aes_key = decrypt_aes_key(
        record["encrypted_aes_key"]
    )

    aadhaar = decrypt_aadhaar(
        record["encrypted_aadhaar"],
        aes_key
    )

    return {
        "name": record["name"],
        "aadhaar": aadhaar,
        "timestamp": record["timestamp"]
    }

if __name__ == "__main__":

    token = store_aadhaar(
        "Poorvi",
        "123456789012"
    )

    print("Generated Token:", token)
    print()

    result = retrieve_aadhaar(token)

    print(result)
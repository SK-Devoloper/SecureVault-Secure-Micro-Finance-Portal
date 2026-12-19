
import sqlite3
import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# Project folder and database paths
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "securevault.db"
KEY_PATH = BASE_DIR / "securevault.key"

NONCE_SIZE = 12


# Generate or load AES-256 encryption key
def generate_key():
    if KEY_PATH.exists():
        return KEY_PATH.read_bytes()

    key = AESGCM.generate_key(bit_length=256)
    KEY_PATH.write_bytes(key)
    return key


# Encrypt customer data
def encrypt_data(plaintext, key, customer_id):
    aes = AESGCM(key)
    nonce = os.urandom(NONCE_SIZE)

    ciphertext = aes.encrypt(
        nonce,
        plaintext.encode(),
        customer_id.encode()
    )

    return nonce, ciphertext


# Decrypt customer data
def decrypt_data(nonce, ciphertext, key, customer_id):
    aes = AESGCM(key)

    try:
        plaintext = aes.decrypt(
            nonce,
            ciphertext,
            customer_id.encode()
        )
        return plaintext.decode()

    except InvalidTag:
        raise ValueError(
            "Decryption failed: data was modified or key is incorrect."
        )


# Save encrypted customer record
def save_encrypted_record(customer_id, nonce, ciphertext):
    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS encrypted_customers (
            customer_id TEXT PRIMARY KEY,
            nonce BLOB NOT NULL,
            encrypted_data BLOB NOT NULL
        )
    """)

    cursor.execute("""
        INSERT OR REPLACE INTO encrypted_customers
        (customer_id, nonce, encrypted_data)
        VALUES (?, ?, ?)
    """, (customer_id, nonce, ciphertext))

    connection.commit()
    connection.close()


# Retrieve encrypted customer record
def get_encrypted_record(customer_id):
    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT nonce, encrypted_data
        FROM encrypted_customers
        WHERE customer_id = ?
    """, (customer_id,))

    record = cursor.fetchone()
    connection.close()

    return record


# Main program
if __name__ == "__main__":

    print("===== SecureVault Data Encryption =====")

    key = generate_key()

    customer_id = "TEST-001"

    customer_data = (
        "Customer: Test User | "
        "Income: 50000 | "
        "Loan Amount: 100000"
    )

    # Encryption
    stored_nonce, stored_ciphertext = encrypt_data(
        customer_data,
        key,
        customer_id
    )

    print("\nOriginal customer data:")
    print(customer_data)

    print("\nEncrypted data:")
    print(stored_ciphertext.hex())

    # Save encrypted data
    save_encrypted_record(
        customer_id,
        stored_nonce,
        stored_ciphertext
    )

    print("\nEncrypted record saved successfully!")

    # Retrieve encrypted data
    record = get_encrypted_record(customer_id)

    if record:
        stored_nonce, stored_ciphertext = record

        # Decryption
        decrypted_data = decrypt_data(
            stored_nonce,
            stored_ciphertext,
            key,
            customer_id
        )

        print("\nDecrypted customer data:")
        print(decrypted_data)

        print("\nAES-256-GCM encryption and decryption completed!")

    else:
        print("Record not found!")

    # Tampering detection test
    print("\n===== Tampering Detection Test =====")

    tampered_ciphertext = bytearray(stored_ciphertext)

    # Modify encrypted data
    tampered_ciphertext[0] ^= 1

    try:
        decrypt_data(
            stored_nonce,
            bytes(tampered_ciphertext),
            key,
            customer_id
        )

        print("Warning: Tampering was not detected!")

    except ValueError as error:
        print("Tampering detected successfully!")
        print(error)

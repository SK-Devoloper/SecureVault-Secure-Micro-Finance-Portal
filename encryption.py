
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from database import database_connection, initialize_database

# The existing key location is preserved.  Phase 1 never overwrites it.
BASE_DIR = Path(__file__).resolve().parent
KEY_PATH = BASE_DIR / "securevault.key"


def get_key_path() -> Path:
    """Return the configured key path without exposing key material."""

    configured = os.environ.get("SECUREVAULT_ENCRYPTION_KEY_PATH", "").strip()
    if not configured:
        return KEY_PATH
    path = Path(configured).expanduser()
    return path if path.is_absolute() else BASE_DIR / path

NONCE_SIZE = 12


# Generate or load AES-256 encryption key
def generate_key():
    key_path = get_key_path()
    if key_path.exists():
        key = key_path.read_bytes()
        if len(key) != 32:
            raise ValueError(
                "Existing securevault.key is not a 32-byte AES-256 key. "
                "It has not been overwritten; restore the correct key."
            )
        return key

    key = AESGCM.generate_key(bit_length=256)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    # "xb" creates a new file only; it cannot overwrite an existing key.
    with key_path.open("xb") as key_file:
        key_file.write(key)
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
    initialize_database()
    with database_connection() as connection:
        connection.execute("""
            INSERT OR REPLACE INTO encrypted_customers
            (customer_id, nonce, encrypted_data)
            VALUES (?, ?, ?)
        """, (customer_id, nonce, ciphertext))


# Retrieve encrypted customer record
def get_encrypted_record(customer_id):
    initialize_database()
    with database_connection() as connection:
        return connection.execute("""
            SELECT nonce, encrypted_data
            FROM encrypted_customers
            WHERE customer_id = ?
        """, (customer_id,)).fetchone()


def get_or_create_key():
    """Load the existing AES-256 key or create it once, never overwriting."""

    return generate_key()


def key_status() -> dict:
    """Return safe key metadata for the admin system page (never the key)."""

    path = get_key_path()
    if not path.exists():
        return {"exists": False, "valid_length": False, "path_name": path.name}
    return {
        "exists": True,
        "valid_length": len(path.read_bytes()) == 32,
        "path_name": path.name,
    }


def encrypt_sensitive_json(data: dict, associated_data: str):
    """Encrypt a small JSON object containing sensitive customer fields."""

    key = get_or_create_key()
    return encrypt_data(json.dumps(data, sort_keys=True), key, associated_data)


def decrypt_sensitive_json(nonce, ciphertext, associated_data: str) -> dict:
    key = get_or_create_key()
    return json.loads(decrypt_data(nonce, ciphertext, key, associated_data))


def encrypt_mfa_secret(secret: str, username: str) -> str:
    """Encrypt a TOTP secret for storage; legacy plaintext is migrated later."""

    nonce, ciphertext = encrypt_data(
        secret, get_or_create_key(), f"mfa-secret:{username}"
    )
    return "enc:v1:{}:{}".format(
        base64.urlsafe_b64encode(nonce).decode("ascii"),
        base64.urlsafe_b64encode(ciphertext).decode("ascii"),
    )


def decrypt_mfa_secret(stored_secret: str, username: str) -> str:
    """Decrypt a stored TOTP secret, accepting legacy plaintext for migration."""

    if not stored_secret or not stored_secret.startswith("enc:v1:"):
        return stored_secret
    _, _, nonce_text, ciphertext_text = stored_secret.split(":", 3)
    nonce = base64.urlsafe_b64decode(nonce_text.encode("ascii"))
    ciphertext = base64.urlsafe_b64decode(ciphertext_text.encode("ascii"))
    return decrypt_data(
        nonce, ciphertext, get_or_create_key(), f"mfa-secret:{username}"
    )


def integrity_hmac(message: str) -> str:
    """Create a domain-separated HMAC for loan-decision integrity."""

    derived_key = hashlib.sha256(
        b"SecureVault loan-decision integrity v1\0" + get_or_create_key()
    ).digest()
    return hmac.new(
        derived_key, message.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def verify_integrity_hmac(message: str, expected: str) -> bool:
    return bool(expected) and hmac.compare_digest(
        integrity_hmac(message), expected
    )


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

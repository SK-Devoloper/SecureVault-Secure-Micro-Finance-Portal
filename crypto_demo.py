"""Safe cryptography demonstration for SecureVault.

Uses throwaway in-memory keys and dummy data only.  It never reads the real
database, encryption key, or signing key, and never prints a private key.
Run:  python crypto_demo.py
"""

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption import decrypt_data, encrypt_data


def main() -> None:
    print("== AES-256-GCM (dummy data, throwaway key) ==")
    key = AESGCM.generate_key(bit_length=256)
    nonce, ciphertext = encrypt_data(
        "Dummy customer income: PKR 50000", key, "customer-profile:demo"
    )
    print("Ciphertext (hex):", ciphertext.hex())
    print("Decrypted:", decrypt_data(nonce, ciphertext, key, "customer-profile:demo"))

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1
    try:
        decrypt_data(nonce, bytes(tampered), key, "customer-profile:demo")
        print("ERROR: tampering was not detected")
    except ValueError:
        print("Tampered ciphertext rejected: yes")

    try:
        decrypt_data(nonce, ciphertext, key, "customer-profile:someone-else")
        print("ERROR: wrong associated data was accepted")
    except ValueError:
        print("Wrong associated data rejected: yes")

    print("\n== Ed25519 loan-decision signature (throwaway key) ==")
    private_key = Ed25519PrivateKey.generate()
    message = b"SecureVault loan decision v1\nloan=1|status=approved|reviewer=officer1"
    signature = private_key.sign(message)
    private_key.public_key().verify(signature, message)
    print("Valid signature verified: yes")
    try:
        private_key.public_key().verify(
            signature, message.replace(b"approved", b"rejected")
        )
        print("ERROR: altered decision was accepted")
    except Exception:
        print("Altered decision rejected: yes")


if __name__ == "__main__":
    main()

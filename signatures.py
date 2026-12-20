"""Ed25519 digital signatures for SecureVault loan decisions.

WHY a signature as well as an HMAC?  An HMAC proves a record was not changed
by someone who does not know the shared key.  A digital signature also lets
an auditor verify a decision with the *public* key, without giving the
auditor the private signing key.  The private key is generated locally on
first use, stored outside Git, and is never printed or packaged.
"""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SIGNING_KEY_PATH = BASE_DIR / "instance" / "keys" / "loan_signing_key.pem"


def get_signing_key_path() -> Path:
    """Return the configured private-key path without exposing key material."""

    configured = os.environ.get("SECUREVAULT_SIGNING_KEY_PATH", "").strip()
    if not configured:
        return DEFAULT_SIGNING_KEY_PATH
    path = Path(configured).expanduser()
    return path if path.is_absolute() else BASE_DIR / path


def _load_or_create_private_key() -> Ed25519PrivateKey:
    """Load the local signing key, creating it once and never overwriting it."""

    path = get_signing_key_path()
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(
                "Existing loan signing key is not Ed25519. It has not been "
                "overwritten; restore the correct key or move it aside only "
                "after backing up the database."
            )
        return key

    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    # WHY "xb": exclusive creation prevents two first-run processes, or a
    # later setup run, from silently replacing the key that signed old loans.
    with path.open("xb") as key_file:
        key_file.write(pem)
    try:
        path.chmod(0o600)
    except OSError:
        # Windows ACLs are managed by the operator; see README.  Do not fail
        # the loan decision merely because POSIX permissions are unavailable.
        pass
    return key


def _public_key_text(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.urlsafe_b64encode(raw).decode("ascii")


def sign_message(message: str) -> tuple[str, str]:
    """Sign canonical text; return (base64 signature, base64 public key)."""

    private_key = _load_or_create_private_key()
    signature = private_key.sign(message.encode("utf-8"))
    return (
        base64.urlsafe_b64encode(signature).decode("ascii"),
        _public_key_text(private_key.public_key()),
    )


def verify_signature(message: str, signature_text: str | None,
                     public_key_text: str | None) -> bool:
    """Verify a stored signature.  Missing/malformed data is never valid."""

    if not signature_text or not public_key_text:
        return False
    try:
        signature = base64.urlsafe_b64decode(signature_text.encode("ascii"))
        raw_public_key = base64.urlsafe_b64decode(public_key_text.encode("ascii"))
        Ed25519PublicKey.from_public_bytes(raw_public_key).verify(
            signature, message.encode("utf-8")
        )
    except (ValueError, InvalidSignature):
        return False
    return True


def signing_key_status() -> dict:
    """Safe metadata for the admin page; never returns private-key material."""

    path = get_signing_key_path()
    if not path.exists():
        return {"exists": False, "valid": False, "path_name": path.name,
                "fingerprint": ""}
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("not Ed25519")
        raw = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return {
            "exists": True,
            "valid": True,
            "path_name": path.name,
            "fingerprint": hashlib.sha256(raw).hexdigest()[:16],
        }
    except Exception:
        return {"exists": True, "valid": False, "path_name": path.name,
                "fingerprint": ""}

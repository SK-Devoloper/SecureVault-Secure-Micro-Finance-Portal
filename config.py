"""Environment-based configuration for SecureVault.

Phase 1 deliberately avoids adding a new dependency.  Values may be supplied
through real environment variables or through a local ``.env`` file that must
never be committed.  Real environment variables take precedence.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off", ""}


def _load_dotenv(path: Path = ENV_FILE) -> dict[str, str]:
    """Read simple KEY=VALUE pairs without executing the file as code."""

    values: dict[str, str] = {}
    if not path.exists():
        return values

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            values[key] = value
    return values


def _setting(name: str, dotenv_values: dict[str, str], default: str = "") -> str:
    return os.environ.get(name, dotenv_values.get(name, default)).strip()


def _as_bool(name: str, value: str) -> bool:
    normalised = value.strip().lower()
    if normalised in _TRUE_VALUES:
        return True
    if normalised in _FALSE_VALUES:
        return False
    raise ValueError(f"{name} must be true or false, not {value!r}.")


@dataclass(frozen=True)
class SecureVaultConfig:
    secret_key: str
    debug: bool
    cookie_secure: bool
    host: str
    port: int
    ssl_cert_file: str = ""
    ssl_key_file: str = ""
    secret_is_ephemeral: bool = False


def load_config() -> SecureVaultConfig:
    dotenv_values = _load_dotenv()

    debug = _as_bool(
        "SECUREVAULT_DEBUG",
        _setting("SECUREVAULT_DEBUG", dotenv_values, "false"),
    )
    cookie_secure = _as_bool(
        "SECUREVAULT_COOKIE_SECURE",
        _setting("SECUREVAULT_COOKIE_SECURE", dotenv_values, "false"),
    )

    secret_key = _setting("SECUREVAULT_SECRET_KEY", dotenv_values)
    secret_is_ephemeral = False

    if not secret_key:
        if not debug:
            raise RuntimeError(
                "SECUREVAULT_SECRET_KEY is not set. Generate a long random "
                "value and set it in your environment or local .env file "
                "before starting SecureVault. See .env.example and README.md."
            )
        # Development convenience only: sessions stop working after restart,
        # but no known/shared secret is ever used.
        secret_key = secrets.token_urlsafe(48)
        secret_is_ephemeral = True

    if len(secret_key) < 32:
        raise RuntimeError(
            "SECUREVAULT_SECRET_KEY is too short; use at least 32 characters."
        )

    port_text = _setting("SECUREVAULT_PORT", dotenv_values, "5000")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise RuntimeError("SECUREVAULT_PORT must be a whole number.") from exc
    if not 1 <= port <= 65535:
        raise RuntimeError("SECUREVAULT_PORT must be between 1 and 65535.")

    return SecureVaultConfig(
        secret_key=secret_key,
        debug=debug,
        cookie_secure=cookie_secure,
        host=_setting("SECUREVAULT_HOST", dotenv_values, "127.0.0.1"),
        port=port,
        ssl_cert_file=_setting("SECUREVAULT_SSL_CERT_FILE", dotenv_values),
        ssl_key_file=_setting("SECUREVAULT_SSL_KEY_FILE", dotenv_values),
        secret_is_ephemeral=secret_is_ephemeral,
    )

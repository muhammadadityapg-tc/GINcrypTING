import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# Configuration
KEY_LENGTH = 32
SALT_LENGTH = 16
ITERATIONS = 600_000


def generate_salt() -> bytes:
    """Generate a cryptographically secure random salt."""
    return secrets.token_bytes(SALT_LENGTH)


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit encryption key from a password."""

    if not password:
        raise ValueError("Password cannot be empty.")

    if len(salt) != SALT_LENGTH:
        raise ValueError("Invalid salt length.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=ITERATIONS,
    )

    return kdf.derive(password.encode("utf-8"))

import json
import struct


MAGIC = b"GINC"

VERSION_V1 = 1
VERSION_V2 = 2

# Keep the existing version constant for backward compatibility.
VERSION = VERSION_V1

SALT_LENGTH = 16
NONCE_LENGTH_V1 = 12
NONCE_PREFIX_LENGTH = 8

DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB

MAX_HEADER_LENGTH = 65536


def _build_header(metadata: dict) -> bytes:
    """Serialize metadata into a GINcrypTING file header."""

    metadata_bytes = json.dumps(
        metadata,
        separators=(",", ":")
    ).encode("utf-8")

    if len(metadata_bytes) > MAX_HEADER_LENGTH:
        raise ValueError("File metadata is too large.")

    return (
        MAGIC
        + struct.pack(">I", len(metadata_bytes))
        + metadata_bytes
    )


def _read_header(data: bytes):
    """Extract and validate the common file header."""

    if len(data) < 8:
        raise ValueError("Invalid encrypted file.")

    if data[:4] != MAGIC:
        raise ValueError("Not a GINcrypTING encrypted file.")

    header_length = struct.unpack(">I", data[4:8])[0]

    if header_length == 0 or header_length > MAX_HEADER_LENGTH:
        raise ValueError("Invalid file header.")

    if len(data) < 8 + header_length:
        raise ValueError("Incomplete file header.")

    header = data[:8 + header_length]

    try:
        metadata = json.loads(
            data[8:8 + header_length].decode("utf-8")
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Invalid file metadata.")

    if not isinstance(metadata, dict):
        raise ValueError("Invalid file metadata.")

    return header, metadata


def create_file_header(salt: bytes, nonce: bytes) -> bytes:
    """
    Create a Version 1 header.

    Retained for compatibility with the original encryption engine.
    """

    if len(salt) != SALT_LENGTH:
        raise ValueError("Invalid salt length.")

    if len(nonce) != NONCE_LENGTH_V1:
        raise ValueError("Invalid nonce length.")

    metadata = {
        "version": VERSION_V1,
        "salt": salt.hex(),
        "nonce": nonce.hex()
    }

    return _build_header(metadata)


def create_v2_header(
    salt: bytes,
    nonce_prefix: bytes,
    chunk_size: int = DEFAULT_CHUNK_SIZE
) -> bytes:
    """Create a Version 2 header for chunk-based encryption."""

    if len(salt) != SALT_LENGTH:
        raise ValueError("Invalid salt length.")

    if len(nonce_prefix) != NONCE_PREFIX_LENGTH:
        raise ValueError("Invalid nonce prefix length.")

    if not isinstance(chunk_size, int) or not 4096 <= chunk_size <= 16 * 1024 * 1024:
        raise ValueError("Invalid chunk size.")

    metadata = {
        "version": VERSION_V2,
        "salt": salt.hex(),
        "nonce_prefix": nonce_prefix.hex(),
        "chunk_size": chunk_size
    }

    return _build_header(metadata)


def parse_file_header(data: bytes):
    """
    Parse a Version 1 encrypted file.

    Returns:
        header, salt, nonce, ciphertext
    """

    header, metadata = _read_header(data)

    if metadata.get("version") != VERSION_V1:
        raise ValueError("This is not a Version 1 encrypted file.")

    try:
        salt = bytes.fromhex(metadata["salt"])
        nonce = bytes.fromhex(metadata["nonce"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("Invalid cryptographic metadata.")

    if len(salt) != SALT_LENGTH or len(nonce) != NONCE_LENGTH_V1:
        raise ValueError("Invalid cryptographic metadata.")

    ciphertext = data[len(header):]

    return header, salt, nonce, ciphertext


def parse_v2_header(data: bytes):
    """
    Parse a Version 2 header.

    Returns:
        header, salt, nonce_prefix, chunk_size
    """

    header, metadata = _read_header(data)

    if metadata.get("version") != VERSION_V2:
        raise ValueError("This is not a Version 2 encrypted file.")

    try:
        salt = bytes.fromhex(metadata["salt"])
        nonce_prefix = bytes.fromhex(metadata["nonce_prefix"])
        chunk_size = metadata["chunk_size"]
    except (KeyError, TypeError, ValueError):
        raise ValueError("Invalid cryptographic metadata.")

    if len(salt) != SALT_LENGTH:
        raise ValueError("Invalid salt length.")

    if len(nonce_prefix) != NONCE_PREFIX_LENGTH:
        raise ValueError("Invalid nonce prefix length.")

    if (
        type(chunk_size) is not int
        or not 4096 <= chunk_size <= 16 * 1024 * 1024
    ):
        raise ValueError("Invalid chunk size.")

    return header, salt, nonce_prefix, chunk_size
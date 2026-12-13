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
MAX_FILENAME_LENGTH = 255


def _build_header(metadata: dict) -> bytes:
    """Serialize metadata into a GINcrypTING file header."""

    metadata_bytes = json.dumps(
        metadata,
        separators=(",", ":"),
        ensure_ascii=False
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


def _validate_original_filename(filename):
    """Validate optional original filename metadata."""

    if filename is None:
        return

    if not isinstance(filename, str):
        raise ValueError("Invalid original filename.")

    if not filename or len(filename) > MAX_FILENAME_LENGTH:
        raise ValueError("Invalid original filename.")

    if "\x00" in filename:
        raise ValueError("Invalid original filename.")

    # Only a filename is allowed, not a directory path.
    if "/" in filename or "\\" in filename:
        raise ValueError("Invalid original filename.")

    if filename in (".", ".."):
        raise ValueError("Invalid original filename.")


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
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    original_filename: str = None
) -> bytes:
    """Create a Version 2 header for chunk-based encryption."""

    if len(salt) != SALT_LENGTH:
        raise ValueError("Invalid salt length.")

    if len(nonce_prefix) != NONCE_PREFIX_LENGTH:
        raise ValueError("Invalid nonce prefix length.")

    if (
        type(chunk_size) is not int
        or not 4096 <= chunk_size <= 16 * 1024 * 1024
    ):
        raise ValueError("Invalid chunk size.")

    _validate_original_filename(original_filename)

    metadata = {
        "version": VERSION_V2,
        "salt": salt.hex(),
        "nonce_prefix": nonce_prefix.hex(),
        "chunk_size": chunk_size
    }

    # Optional field keeps older V2 files compatible.
    if original_filename is not None:
        metadata["original_filename"] = original_filename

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

    original_filename = metadata.get("original_filename")

    if original_filename is not None:
        _validate_original_filename(original_filename)

    return header, salt, nonce_prefix, chunk_size


def get_original_filename(data: bytes):
    """
    Extract the original filename from a Version 2 header.

    Returns None for older V2 files without filename metadata.
    """

    header, metadata = _read_header(data)

    if metadata.get("version") != VERSION_V2:
        return None

    original_filename = metadata.get("original_filename")

    if original_filename is not None:
        _validate_original_filename(original_filename)

    return original_filename
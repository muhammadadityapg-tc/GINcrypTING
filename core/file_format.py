import json
import struct


MAGIC = b"GINC"
VERSION = 1


def create_file_header(salt: bytes, nonce: bytes) -> bytes:
    """Create metadata header for encrypted files."""

    metadata = {
        "version": VERSION,
        "salt": salt.hex(),
        "nonce": nonce.hex()
    }

    metadata_bytes = json.dumps(metadata).encode("utf-8")

    return MAGIC + struct.pack(">I", len(metadata_bytes)) + metadata_bytes


def parse_file_header(data: bytes):
    """Read and validate encrypted file header."""

    if len(data) < 8:
        raise ValueError("Invalid encrypted file.")

    if data[:4] != MAGIC:
        raise ValueError("Not a GINcrypTING encrypted file.")

    header_length = struct.unpack(">I", data[4:8])[0]

    if header_length > 65536 or len(data) < 8 + header_length:
        raise ValueError("Invalid file header.")

    header = data[:8 + header_length]

    metadata = json.loads(data[8:8 + header_length].decode("utf-8"))

    if metadata.get("version") != VERSION:
        raise ValueError("Unsupported file version.")

    salt = bytes.fromhex(metadata["salt"])
    nonce = bytes.fromhex(metadata["nonce"])

    if len(salt) != 16 or len(nonce) != 12:
        raise ValueError("Invalid cryptographic metadata.")

    ciphertext = data[8 + header_length:]

    return header, salt, nonce, ciphertext
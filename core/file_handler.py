import os
import struct
import tempfile
import secrets
import json

from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.key_derivation import generate_salt, derive_key
from core.encryption import decrypt_data
from core.file_format import (
    create_v2_header,
    parse_file_header,
    parse_v2_header,
    get_original_filename,
    DEFAULT_CHUNK_SIZE,
    MAGIC,
)


NONCE_PREFIX_LENGTH = 8
NONCE_INDEX_LENGTH = 4
TAG_LENGTH = 16

MAX_CHUNK_INDEX = (2 ** 32) - 1


def _create_nonce(nonce_prefix: bytes, index: int) -> bytes:
    """Create a unique 12-byte nonce for each chunk."""

    if not 0 <= index <= MAX_CHUNK_INDEX:
        raise ValueError("Maximum chunk limit exceeded.")

    return nonce_prefix + index.to_bytes(NONCE_INDEX_LENGTH, "big")


def _create_chunk_aad(
    header: bytes,
    index: int,
    plaintext_length: int
) -> bytes:
    """Create authenticated metadata for a data chunk."""

    return (
        header
        + b"DATA"
        + index.to_bytes(4, "big")
        + plaintext_length.to_bytes(4, "big")
    )


def _create_final_aad(header: bytes, index: int) -> bytes:
    """Create authenticated metadata for the final marker."""

    return (
        header
        + b"FINAL"
        + index.to_bytes(4, "big")
    )


def _write_record(file, ciphertext: bytes):
    """Write a length-prefixed encrypted record."""

    file.write(struct.pack(">I", len(ciphertext)))
    file.write(ciphertext)


def _read_exact(file, length: int) -> bytes:
    """Read exactly the requested number of bytes."""

    data = file.read(length)

    if len(data) != length:
        raise ValueError("Encrypted file is incomplete or corrupted.")

    return data


def _read_v2_header(file):
    """Read and parse a Version 2 header from a file stream."""

    prefix = _read_exact(file, 8)

    if prefix[:4] != MAGIC:
        raise ValueError("Not a GINcrypTING encrypted file.")

    header_length = struct.unpack(">I", prefix[4:8])[0]

    if not 0 < header_length <= 65536:
        raise ValueError("Invalid file header.")

    metadata_bytes = _read_exact(file, header_length)

    header = prefix + metadata_bytes

    parsed_header, salt, nonce_prefix, chunk_size = (
        parse_v2_header(header)
    )

    return parsed_header, salt, nonce_prefix, chunk_size


def get_original_filename_from_file(input_path: str):
    """
    Read the original filename stored in an encrypted file.

    Returns None for V1 files and older V2 files without filename metadata.
    """

    input_file = Path(input_path)

    if not input_file.is_file():
        raise FileNotFoundError("Encrypted file not found.")

    with input_file.open("rb") as source:

        prefix = _read_exact(source, 8)

        if prefix[:4] != MAGIC:
            raise ValueError("Not a GINcrypTING encrypted file.")

        header_length = struct.unpack(">I", prefix[4:8])[0]

        if not 0 < header_length <= 65536:
            raise ValueError("Invalid file header.")

        metadata_bytes = _read_exact(source, header_length)

        header = prefix + metadata_bytes

        try:
            metadata = json.loads(metadata_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Invalid file metadata.")

        if not isinstance(metadata, dict):
            raise ValueError("Invalid file metadata.")

        version = metadata.get("version")

        if version == 1:
            return None

        if version != 2:
            raise ValueError("Unsupported file version.")

        # Validate the complete V2 header.
        parse_v2_header(header)

        return get_original_filename(header)


def _atomic_write(output_file: Path, writer):
    """
    Write output to a temporary file.

    Replace the destination only after successful completion.
    """

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=output_file.parent,
            prefix=f".{output_file.name}.",
            suffix=".tmp",
            delete=False
        ) as temp_file:

            temp_path = Path(temp_file.name)

            writer(temp_file)

        os.replace(temp_path, output_file)
        temp_path = None

    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


def encrypt_file(
    input_path: str,
    output_path: str,
    password: str,
    progress_callback=None
):
    """Encrypt a file using chunk-based AES-256-GCM."""

    input_file = Path(input_path)
    output_file = Path(output_path)

    if not input_file.is_file():
        raise FileNotFoundError("Input file not found.")

    if input_file.resolve() == output_file.resolve():
        raise ValueError("Input and output files must be different.")

    if not password:
        raise ValueError("Password cannot be empty.")

    file_size = input_file.stat().st_size

    salt = generate_salt()
    key = derive_key(password, salt)

    nonce_prefix = secrets.token_bytes(NONCE_PREFIX_LENGTH)

    header = create_v2_header(
        salt,
        nonce_prefix,
        DEFAULT_CHUNK_SIZE,
        original_filename=input_file.name
    )

    aesgcm = AESGCM(key)

    def write_encrypted_file(output):

        output.write(header)

        index = 0
        processed = 0

        with input_file.open("rb") as source:

            while True:

                plaintext = source.read(DEFAULT_CHUNK_SIZE)

                if not plaintext:
                    break

                if index >= MAX_CHUNK_INDEX:
                    raise ValueError("Maximum chunk limit exceeded.")

                nonce = _create_nonce(nonce_prefix, index)

                aad = _create_chunk_aad(
                    header,
                    index,
                    len(plaintext)
                )

                ciphertext = aesgcm.encrypt(
                    nonce,
                    plaintext,
                    aad
                )

                _write_record(output, ciphertext)

                processed += len(plaintext)
                index += 1

                if progress_callback:
                    progress_callback(
                        int(processed / max(file_size, 1) * 100)
                    )

        # Authenticated final marker.
        # This also handles empty files.

        final_nonce = _create_nonce(nonce_prefix, index)

        final_aad = _create_final_aad(header, index)

        final_marker = aesgcm.encrypt(
            final_nonce,
            b"",
            final_aad
        )

        _write_record(output, final_marker)

        if progress_callback:
            progress_callback(100)

    _atomic_write(output_file, write_encrypted_file)


def _decrypt_v1(input_file: Path, output_file: Path, password: str):
    """Decrypt an older Version 1 encrypted file."""

    encrypted_data = input_file.read_bytes()

    header, salt, nonce, ciphertext = parse_file_header(
        encrypted_data
    )

    key = derive_key(password, salt)

    plaintext = decrypt_data(
        ciphertext,
        key,
        nonce,
        associated_data=header
    )

    def write_plaintext(output):
        output.write(plaintext)

    _atomic_write(output_file, write_plaintext)


def _decrypt_v2(
    input_file: Path,
    output_file: Path,
    password: str,
    progress_callback=None
):
    """Decrypt a Version 2 chunk-based encrypted file."""

    with input_file.open("rb") as source:

        header, salt, nonce_prefix, chunk_size = (
            _read_v2_header(source)
        )

        key = derive_key(password, salt)

        aesgcm = AESGCM(key)

        file_size = input_file.stat().st_size

        def write_decrypted_file(output):

            index = 0
            processed = 0
            final_marker_found = False
            partial_chunk_found = False

            while True:

                record_length_data = source.read(4)

                if len(record_length_data) == 0:
                    raise ValueError(
                        "Encrypted file is missing its final marker."
                    )

                if len(record_length_data) != 4:
                    raise ValueError(
                        "Invalid encrypted record."
                    )

                record_length = struct.unpack(
                    ">I",
                    record_length_data
                )[0]

                # A 16-byte record represents the final marker.
                if record_length == TAG_LENGTH:

                    final_marker = _read_exact(
                        source,
                        TAG_LENGTH
                    )

                    final_nonce = _create_nonce(
                        nonce_prefix,
                        index
                    )

                    final_aad = _create_final_aad(
                        header,
                        index
                    )

                    plaintext = aesgcm.decrypt(
                        final_nonce,
                        final_marker,
                        final_aad
                    )

                    if plaintext != b"":
                        raise ValueError(
                            "Invalid final marker."
                        )

                    final_marker_found = True

                    break

                # Data records must contain ciphertext and an
                # authentication tag.
                if not TAG_LENGTH < record_length <= chunk_size + TAG_LENGTH:
                    raise ValueError(
                        "Invalid encrypted chunk size."
                    )

                if partial_chunk_found:
                    raise ValueError(
                        "Invalid chunk sequence."
                    )

                if index >= MAX_CHUNK_INDEX:
                    raise ValueError(
                        "Maximum chunk limit exceeded."
                    )

                ciphertext = _read_exact(
                    source,
                    record_length
                )

                plaintext_length = record_length - TAG_LENGTH

                if plaintext_length < chunk_size:
                    partial_chunk_found = True

                nonce = _create_nonce(
                    nonce_prefix,
                    index
                )

                aad = _create_chunk_aad(
                    header,
                    index,
                    plaintext_length
                )

                plaintext = aesgcm.decrypt(
                    nonce,
                    ciphertext,
                    aad
                )

                if len(plaintext) != plaintext_length:
                    raise ValueError(
                        "Invalid decrypted chunk."
                    )

                output.write(plaintext)

                processed += len(plaintext)
                index += 1

                if progress_callback:
                    progress = min(
                        int(processed / max(file_size, 1) * 100),
                        99
                    )

                    progress_callback(progress)

            if not final_marker_found:
                raise ValueError(
                    "Encrypted file is incomplete."
                )

            # Reject additional data after the authenticated
            # final marker.
            if source.read(1):
                raise ValueError(
                    "Unexpected data after final marker."
                )

            if progress_callback:
                progress_callback(100)

        _atomic_write(output_file, write_decrypted_file)


def decrypt_file(
    input_path: str,
    output_path: str,
    password: str,
    progress_callback=None
):
    """Decrypt a GINcrypTING encrypted file."""

    input_file = Path(input_path)
    output_file = Path(output_path)

    if not input_file.is_file():
        raise FileNotFoundError("Encrypted file not found.")

    if input_file.resolve() == output_file.resolve():
        raise ValueError("Input and output files must be different.")

    if not password:
        raise ValueError("Password cannot be empty.")

    with input_file.open("rb") as source:
        prefix = _read_exact(source, 8)

        if prefix[:4] != MAGIC:
            raise ValueError(
                "Not a GINcrypTING encrypted file."
            )

        header_length = struct.unpack(">I", prefix[4:8])[0]

        if not 0 < header_length <= 65536:
            raise ValueError("Invalid file header.")

        metadata_bytes = _read_exact(source, header_length)

        try:
            metadata = json.loads(
                metadata_bytes.decode("utf-8")
            )
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Invalid file metadata.")

        if not isinstance(metadata, dict):
            raise ValueError("Invalid file metadata.")

        version = metadata.get("version")

    if version == 1:

        _decrypt_v1(
            input_file,
            output_file,
            password
        )

        if progress_callback:
            progress_callback(100)

    elif version == 2:

        _decrypt_v2(
            input_file,
            output_file,
            password,
            progress_callback
        )

    else:
        raise ValueError("Unsupported file version.")
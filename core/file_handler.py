from pathlib import Path
import secrets

from core.key_derivation import generate_salt, derive_key
from core.encryption import encrypt_data, decrypt_data
from core.file_format import create_file_header, parse_file_header


def encrypt_file(input_path: str, output_path: str, password: str):
    """Encrypt a file using AES-256-GCM."""

    input_file = Path(input_path)
    output_file = Path(output_path)

    if not input_file.is_file():
        raise FileNotFoundError("Input file not found.")

    if input_file.resolve() == output_file.resolve():
        raise ValueError("Input and output files must be different.")

    if not password:
        raise ValueError("Password cannot be empty.")

    plaintext = input_file.read_bytes()

    salt = generate_salt()
    key = derive_key(password, salt)
    nonce = secrets.token_bytes(12)

    header = create_file_header(salt, nonce)

    _, ciphertext = encrypt_data(
        plaintext,
        key,
        nonce=nonce,
        associated_data=header
    )

    output_file.write_bytes(header + ciphertext)


def decrypt_file(input_path: str, output_path: str, password: str):
    """Decrypt a GINcrypTING encrypted file."""

    input_file = Path(input_path)
    output_file = Path(output_path)

    if not input_file.is_file():
        raise FileNotFoundError("Encrypted file not found.")

    if input_file.resolve() == output_file.resolve():
        raise ValueError("Input and output files must be different.")

    if not password:
        raise ValueError("Password cannot be empty.")

    encrypted_data = input_file.read_bytes()

    header, salt, nonce, ciphertext = parse_file_header(encrypted_data)

    key = derive_key(password, salt)

    plaintext = decrypt_data(
        ciphertext,
        key,
        nonce,
        associated_data=header
    )

    output_file.write_bytes(plaintext)
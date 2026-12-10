import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


NONCE_LENGTH = 12


def encrypt_data(
    plaintext: bytes,
    key: bytes,
    nonce: bytes = None,
    associated_data: bytes = None
) -> tuple[bytes, bytes]:

    if nonce is None:
        nonce = secrets.token_bytes(NONCE_LENGTH)

    if len(nonce) != NONCE_LENGTH:
        raise ValueError("Invalid nonce length.")

    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext,
        associated_data
    )

    return nonce, ciphertext


def decrypt_data(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes,
    associated_data: bytes = None
) -> bytes:

    aesgcm = AESGCM(key)

    return aesgcm.decrypt(
        nonce,
        ciphertext,
        associated_data
    )
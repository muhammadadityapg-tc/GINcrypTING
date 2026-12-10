from cryptography.exceptions import InvalidTag

from core.key_derivation import generate_salt, derive_key
from core.encryption import encrypt_data, decrypt_data


# Prepare test data
password = "GINcrypTING_Test123!"
salt = generate_salt()
key = derive_key(password, salt)

original = b"GINcrypTING Security Test"

# Encrypt
nonce, ciphertext = encrypt_data(original, key)

# Test 1: Wrong key
wrong_key = derive_key("WrongPassword123!", salt)

try:
    decrypt_data(ciphertext, wrong_key, nonce)
    print("Wrong key test: FAILED")
except InvalidTag:
    print("Wrong key test: PASSED")

# Test 2: Tampered ciphertext
tampered = bytearray(ciphertext)
tampered[0] ^= 1

try:
    decrypt_data(bytes(tampered), key, nonce)
    print("Tampering test: FAILED")
except InvalidTag:
    print("Tampering test: PASSED")
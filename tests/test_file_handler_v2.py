from core.key_derivation import generate_salt, derive_key
from core.encryption import encrypt_data
from core.file_format import create_file_header
import secrets
import unittest
import tempfile
import struct

from pathlib import Path

from cryptography.exceptions import InvalidTag

from core.file_handler import encrypt_file, decrypt_file
from core.file_format import DEFAULT_CHUNK_SIZE


class TestFileHandlerV2(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.folder = Path(self.temp_dir.name)

        self.input_file = self.folder / "original.txt"
        self.encrypted_file = self.folder / "encrypted.enc"
        self.decrypted_file = self.folder / "decrypted.txt"

        self.password = "GINcrypTING_Test_2026!"

    def tearDown(self):
        self.temp_dir.cleanup()

    def encrypt_data(self, data):
        self.input_file.write_bytes(data)

        encrypt_file(
            str(self.input_file),
            str(self.encrypted_file),
            self.password
        )

    def decrypt_data(self, password=None):
        decrypt_file(
            str(self.encrypted_file),
            str(self.decrypted_file),
            password or self.password
        )

    def test_empty_file(self):
        self.encrypt_data(b"")

        self.decrypt_data()

        self.assertEqual(
            self.decrypted_file.read_bytes(),
            b""
        )

    def test_small_file(self):
        data = b"GINcrypTING small file test."

        self.encrypt_data(data)
        self.decrypt_data()

        self.assertEqual(
            self.decrypted_file.read_bytes(),
            data
        )

    def test_exact_chunk_size(self):
        data = b"A" * DEFAULT_CHUNK_SIZE

        self.encrypt_data(data)
        self.decrypt_data()

        self.assertEqual(
            self.decrypted_file.read_bytes(),
            data
        )

    def test_multiple_chunks(self):
        data = b"B" * (DEFAULT_CHUNK_SIZE * 3 + 500)

        self.encrypt_data(data)
        self.decrypt_data()

        self.assertEqual(
            self.decrypted_file.read_bytes(),
            data
        )

    def test_wrong_password(self):
        self.encrypt_data(b"Secret data")

        with self.assertRaises(InvalidTag):
            self.decrypt_data("WrongPassword123!")

        self.assertFalse(
            self.decrypted_file.exists()
        )

    def test_tampered_ciphertext(self):
        self.encrypt_data(b"Important secret data")

        encrypted = bytearray(
            self.encrypted_file.read_bytes()
        )

        header_length = struct.unpack(
            ">I",
            encrypted[4:8]
        )[0]

        first_record_offset = 8 + header_length + 4

        encrypted[first_record_offset] ^= 0x01

        self.encrypted_file.write_bytes(encrypted)

        with self.assertRaises(InvalidTag):
            self.decrypt_data()

        self.assertFalse(
            self.decrypted_file.exists()
        )

    def test_missing_final_marker(self):
        self.encrypt_data(b"Testing final marker")

        encrypted = self.encrypted_file.read_bytes()

        # Remove the final record:
        # 4-byte length + 16-byte authentication tag.
        self.encrypted_file.write_bytes(
            encrypted[:-20]
        )

        with self.assertRaises(ValueError):
            self.decrypt_data()

        self.assertFalse(
            self.decrypted_file.exists()
        )

    def test_extra_data_after_final_marker(self):
        self.encrypt_data(b"Testing additional data")

        with self.encrypted_file.open("ab") as file:
            file.write(b"EXTRA_DATA")

        with self.assertRaises(ValueError):
            self.decrypt_data()

        self.assertFalse(
            self.decrypted_file.exists()
        )

    def test_chunk_reordering(self):
        # Create two full chunks with different contents.
        data = (
            b"A" * DEFAULT_CHUNK_SIZE
            + b"B" * DEFAULT_CHUNK_SIZE
        )

        self.encrypt_data(data)

        encrypted = self.encrypted_file.read_bytes()

        header_length = struct.unpack(
            ">I",
            encrypted[4:8]
        )[0]

        offset = 8 + header_length

        # Read first record.
        length1 = struct.unpack(
            ">I",
            encrypted[offset:offset + 4]
        )[0]

        record1 = encrypted[
            offset:offset + 4 + length1
        ]

        offset += 4 + length1

        # Read second record.
        length2 = struct.unpack(
            ">I",
            encrypted[offset:offset + 4]
        )[0]

        record2 = encrypted[
            offset:offset + 4 + length2
        ]

        # Swap the two records.
        reordered = (
            encrypted[:8 + header_length]
            + record2
            + record1
            + encrypted[offset + 4 + length2:]
        )

        self.encrypted_file.write_bytes(reordered)

        with self.assertRaises(InvalidTag):
            self.decrypt_data()

        self.assertFalse(
            self.decrypted_file.exists()
        )

    def test_v1_backward_compatibility(self):
        data = b"GINcrypTING Version 1 compatibility test."

        salt = generate_salt()
        nonce = secrets.token_bytes(12)

        key = derive_key(self.password, salt)

        header = create_file_header(salt, nonce)

        _, ciphertext = encrypt_data(
            data,
            key,
            nonce=nonce,
            associated_data=header
        )

        self.encrypted_file.write_bytes(
            header + ciphertext
        )

        self.decrypt_data()

        self.assertEqual(
            self.decrypted_file.read_bytes(),
            data
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
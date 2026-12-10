import unittest
import tempfile

from pathlib import Path
from cryptography.exceptions import InvalidTag

from core.file_handler import encrypt_file, decrypt_file


class TestFileHandler(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.folder = Path(self.temp_dir.name)

        self.original_file = self.folder / "original.txt"
        self.encrypted_file = self.folder / "original.txt.enc"
        self.decrypted_file = self.folder / "decrypted.txt"

        self.password = "GINcrypTING_Test123!"

        self.original_data = (
            b"GINcrypTING - Secure File Encryption System"
        )

        self.original_file.write_bytes(self.original_data)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_file_encryption_and_decryption(self):

        encrypt_file(
            str(self.original_file),
            str(self.encrypted_file),
            self.password
        )

        self.assertTrue(self.encrypted_file.exists())

        decrypt_file(
            str(self.encrypted_file),
            str(self.decrypted_file),
            self.password
        )

        self.assertEqual(
            self.original_data,
            self.decrypted_file.read_bytes()
        )

    def test_wrong_password(self):

        encrypt_file(
            str(self.original_file),
            str(self.encrypted_file),
            self.password
        )

        with self.assertRaises(InvalidTag):
            decrypt_file(
                str(self.encrypted_file),
                str(self.decrypted_file),
                "WrongPassword123!"
            )

        self.assertFalse(self.decrypted_file.exists())

    def test_tampered_file(self):

        encrypt_file(
            str(self.original_file),
            str(self.encrypted_file),
            self.password
        )

        encrypted_data = bytearray(
            self.encrypted_file.read_bytes()
        )

        encrypted_data[-1] ^= 1

        self.encrypted_file.write_bytes(encrypted_data)

        with self.assertRaises(InvalidTag):
            decrypt_file(
                str(self.encrypted_file),
                str(self.decrypted_file),
                self.password
            )

        self.assertFalse(self.decrypted_file.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
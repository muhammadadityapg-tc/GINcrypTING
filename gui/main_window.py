from pathlib import Path

from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QFrame,
    QMessageBox,
    QFileDialog,
    QInputDialog,
    QLineEdit,
)

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont

from cryptography.exceptions import InvalidTag

from core.file_handler import encrypt_file, decrypt_file


class MainWindow(QMainWindow):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("GINcrypTING")
        self.setMinimumSize(900, 600)
        self.resize(1100, 720)

        self.setStyleSheet("""
            QMainWindow {
                background-color: #080A0B;
            }

            QWidget#appBackground {
                background: qlineargradient(
                    x1: 0, y1: 0,
                    x2: 1, y2: 1,
                    stop: 0 #050607,
                    stop: 0.5 #15191B,
                    stop: 1 #080A0B
                );
            }

            QLabel {
                color: #FFFFFF;
                background: transparent;
            }

            QPushButton {
                background: qlineargradient(
                    x1: 0, y1: 0,
                    x2: 0, y2: 1,
                    stop: 0 #00E6D0,
                    stop: 1 #00AFA3
                );
                color: #031110;
                border: 1px solid #25E5D3;
                border-radius: 6px;
                padding: 14px;
                font-size: 13px;
                font-weight: bold;
            }

            QPushButton:hover {
                background: qlineargradient(
                    x1: 0, y1: 0,
                    x2: 0, y2: 1,
                    stop: 0 #65FFF0,
                    stop: 1 #00D2BE
                );
                border: 1px solid #FFFFFF;
            }

            QPushButton:pressed {
                background: #008F85;
            }

            QFrame#card {
                background: qlineargradient(
                    x1: 0, y1: 0,
                    x2: 1, y2: 1,
                    stop: 0 #303638,
                    stop: 0.35 #202527,
                    stop: 1 #111516
                );
                border: 1px solid #454D4F;
                border-radius: 10px;
            }

            QFrame#headerLine {
                background: qlineargradient(
                    x1: 0, y1: 0,
                    x2: 1, y2: 0,
                    stop: 0 #007F78,
                    stop: 0.3 #00D2BE,
                    stop: 0.7 #00E6D0,
                    stop: 1 #007F78
                );
                border: none;
            }

            QFrame#separator {
                background-color: #454B4D;
                border: none;
            }
        """)

        self.setup_ui()

    # ==========================================
    # MAIN INTERFACE
    # ==========================================

    def setup_ui(self):

        central_widget = QWidget()
        central_widget.setObjectName("appBackground")

        self.setCentralWidget(central_widget)

        main_layout = QVBoxLayout(central_widget)

        main_layout.setContentsMargins(35, 25, 35, 25)
        main_layout.setSpacing(25)

        # HEADER

        header = QHBoxLayout()

        logo = QLabel("GINcrypTING")
        logo.setFont(
            QFont("Arial", 21, QFont.Weight.Bold)
        )

        subtitle = QLabel(
            "SECURE FILE ENCRYPTION SYSTEM"
        )

        subtitle.setStyleSheet("""
            color: #00D2BE;
            font-size: 10px;
            letter-spacing: 2px;
        """)

        brand_layout = QVBoxLayout()
        brand_layout.setSpacing(7)

        brand_layout.addWidget(logo)
        brand_layout.addWidget(subtitle)

        header.addLayout(brand_layout)
        header.addStretch()

        dashboard_btn = QPushButton("DASHBOARD")
        dashboard_btn.setFixedSize(140, 48)

        settings_btn = QPushButton("SETTINGS")
        settings_btn.setFixedSize(120, 48)

        header.addWidget(dashboard_btn)
        header.addWidget(settings_btn)

        main_layout.addLayout(header)

        # HEADER LINE

        header_line = QFrame()
        header_line.setObjectName("headerLine")
        header_line.setFixedHeight(3)

        main_layout.addWidget(header_line)

        # HERO SECTION

        hero = QVBoxLayout()
        hero.setSpacing(12)

        title = QLabel(
            "YOUR FILES. YOUR KEYS.\nYOUR PRIVACY."
        )

        title.setFont(
            QFont("Arial", 31, QFont.Weight.Bold)
        )

        title.setStyleSheet("color: #00D2BE;")

        description = QLabel(
            "Protect what matters. Secure your files with "
            "modern cryptographic technology."
        )

        description.setStyleSheet("""
            color: #B1B8B9;
            font-size: 14px;
        """)

        description.setWordWrap(True)

        hero.addSpacing(20)
        hero.addWidget(title)
        hero.addWidget(description)
        hero.addSpacing(20)

        main_layout.addLayout(hero)

        # ENCRYPTION AND DECRYPTION CARDS

        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(20)

        encrypt_card = self.create_card(
            "01 / ENCRYPTION",
            "Encrypt File",
            "Protect your files using AES-256-GCM.",
            "ENCRYPT FILE",
            self.handle_encrypt
        )

        decrypt_card = self.create_card(
            "02 / DECRYPTION",
            "Decrypt File",
            "Restore your encrypted files securely.",
            "DECRYPT FILE",
            self.handle_decrypt
        )

        cards_layout.addWidget(encrypt_card)
        cards_layout.addWidget(decrypt_card)

        main_layout.addLayout(cards_layout)

        main_layout.addStretch()

        # FOOTER SEPARATOR

        separator = QFrame()
        separator.setObjectName("separator")
        separator.setFixedHeight(1)

        main_layout.addWidget(separator)

        # SYSTEM STATUS

        status_layout = QHBoxLayout()

        status_title = QLabel("SYSTEM STATUS")

        status_title.setStyleSheet("""
            color: #929B9D;
            font-size: 11px;
        """)

        status_value = QLabel("● READY")

        status_value.setStyleSheet("""
            color: #00D2BE;
            font-weight: bold;
        """)

        algorithm = QLabel(
            "AES-256-GCM  |  PBKDF2-SHA256"
        )

        algorithm.setStyleSheet("""
            color: #929B9D;
            font-size: 11px;
        """)

        status_layout.addWidget(status_title)
        status_layout.addSpacing(20)
        status_layout.addWidget(status_value)
        status_layout.addStretch()
        status_layout.addWidget(algorithm)

        main_layout.addLayout(status_layout)

    # ==========================================
    # CARD COMPONENT
    # ==========================================

    def create_card(
        self,
        number,
        title,
        description,
        button_text,
        callback
    ):

        card = QFrame()
        card.setObjectName("card")

        layout = QVBoxLayout(card)

        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(15)

        number_label = QLabel(number)

        number_label.setStyleSheet("""
            color: #00D2BE;
            font-size: 11px;
            letter-spacing: 1px;
        """)

        title_label = QLabel(title)

        title_label.setFont(
            QFont("Arial", 19, QFont.Weight.Bold)
        )

        description_label = QLabel(description)

        description_label.setStyleSheet("""
            color: #AAB2B3;
            font-size: 12px;
        """)

        description_label.setWordWrap(True)

        action_button = QPushButton(button_text)
        action_button.clicked.connect(callback)

        layout.addWidget(number_label)
        layout.addWidget(title_label)
        layout.addWidget(description_label)
        layout.addStretch()
        layout.addWidget(action_button)

        return card

    # ==========================================
    # ENCRYPT FILE
    # ==========================================

    def handle_encrypt(self):

        input_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select File to Encrypt",
            "",
            "All Files (*.*)"
        )

        if not input_path:
            return

        output_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Encrypted File",
            input_path + ".enc",
            "GINcrypTING Files (*.enc)"
        )

        if not output_path:
            return

        if not output_path.lower().endswith(".enc"):
            output_path += ".enc"

        if Path(input_path).resolve() == Path(output_path).resolve():
            QMessageBox.warning(
                self,
                "Invalid Destination",
                "Input and output files must be different."
            )
            return

        password, ok = QInputDialog.getText(
            self,
            "Encryption Password",
            "Enter your password:",
            QLineEdit.EchoMode.Password
        )

        if not ok:
            return

        if not password:
            QMessageBox.warning(
                self,
                "Invalid Password",
                "Password cannot be empty."
            )
            return

        confirmation, ok = QInputDialog.getText(
            self,
            "Confirm Password",
            "Re-enter your password:",
            QLineEdit.EchoMode.Password
        )

        if not ok:
            return

        if password != confirmation:
            QMessageBox.warning(
                self,
                "Password Mismatch",
                "The passwords do not match."
            )
            return

        try:

            encrypt_file(
                input_path,
                output_path,
                password
            )

            QMessageBox.information(
                self,
                "Encryption Successful",
                "Your file has been encrypted successfully.\n\n"
                f"Saved to:\n{output_path}"
            )

        except (OSError, ValueError) as error:

            QMessageBox.critical(
                self,
                "Encryption Failed",
                str(error)
            )

    # ==========================================
    # DECRYPT FILE
    # ==========================================

    def handle_decrypt(self):

        input_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Encrypted File",
            "",
            "GINcrypTING Files (*.enc)"
        )

        if not input_path:
            return

        input_file = Path(input_path)

        default_output = str(
            input_file.with_suffix("")
        )

        output_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Decrypted File",
            default_output,
            "All Files (*.*)"
        )

        if not output_path:
            return

        if input_file.resolve() == Path(output_path).resolve():
            QMessageBox.warning(
                self,
                "Invalid Destination",
                "Input and output files must be different."
            )
            return

        password, ok = QInputDialog.getText(
            self,
            "Decryption Password",
            "Enter your password:",
            QLineEdit.EchoMode.Password
        )

        if not ok or not password:
            return

        try:

            decrypt_file(
                input_path,
                output_path,
                password
            )

            QMessageBox.information(
                self,
                "Decryption Successful",
                "Your file has been decrypted successfully.\n\n"
                f"Saved to:\n{output_path}"
            )

        except InvalidTag:

            QMessageBox.critical(
                self,
                "Decryption Failed",
                "Incorrect password or encrypted file "
                "has been modified."
            )

        except (OSError, ValueError) as error:

            QMessageBox.critical(
                self,
                "Decryption Failed",
                str(error)
            )
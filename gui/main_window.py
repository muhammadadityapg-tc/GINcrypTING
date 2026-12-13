from pathlib import Path
from PySide6.QtGui import QIcon
import threading

from PySide6.QtCore import Qt, QThread, Signal, QTimer, QEvent
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from cryptography.exceptions import InvalidTag

from core.file_handler import (
    decrypt_file,
    encrypt_file,
    get_original_filename_from_file,
)


class OperationCancelled(Exception):
    """Raised when an operation is cancelled by the user."""


class PasswordDialog(QDialog):
    def __init__(self, title, confirm_password=False, parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setFixedWidth(390)
        self.setModal(True)
        self.setStyleSheet("""
            QDialog { background: #15191B; }
            QLabel { color: #E8EEEE; background: transparent; }
            QLineEdit {
                background: #090C0D; color: #F3F7F7;
                border: 1px solid #454D4F; border-radius: 5px;
                padding: 10px 12px; selection-background-color: #00BFAF;
            }
            QLineEdit:focus { border: 1px solid #00CBBB; }
            QCheckBox { color: #AAB2B3; spacing: 8px; }
            QPushButton {
                background: #00CBBB; color: #061211; border: 0;
                border-radius: 5px; padding: 10px 16px; font-weight: 600;
            }
            QPushButton:hover { background: #00E0CE; }
            QPushButton#mutedButton { background: #303638; color: #E8EEEE; }
            QPushButton#mutedButton:hover { background: #41494B; }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 24)
        layout.setSpacing(13)

        note = QLabel("Enter the password used for this file.")
        note.setStyleSheet("color: #AAB2B3;")
        layout.addWidget(note)

        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Password")
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_input.returnPressed.connect(self.accept)
        layout.addWidget(self.password_input)

        self.confirm_input = None
        if confirm_password:
            self.confirm_input = QLineEdit()
            self.confirm_input.setPlaceholderText("Confirm password")
            self.confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
            self.confirm_input.returnPressed.connect(self.accept)
            layout.addWidget(self.confirm_input)

        show_password = QCheckBox("Show password")
        show_password.toggled.connect(self._toggle_visibility)
        layout.addWidget(show_password)

        buttons = QHBoxLayout()
        buttons.addStretch()
        cancel = QPushButton("Cancel")
        cancel.setObjectName("mutedButton")
        cancel.clicked.connect(self.reject)
        proceed = QPushButton("Continue")
        proceed.clicked.connect(self.accept)
        buttons.addWidget(cancel)
        buttons.addWidget(proceed)
        layout.addLayout(buttons)

        self.password_input.setFocus()

    def _toggle_visibility(self, visible):
        mode = QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        self.password_input.setEchoMode(mode)
        if self.confirm_input is not None:
            self.confirm_input.setEchoMode(mode)

    def get_password(self):
        return self.password_input.text()

    def get_confirmation(self):
        return self.confirm_input.text() if self.confirm_input else None


class FileOperationThread(QThread):
    """Runs file processing outside the GUI thread."""

    progress = Signal(int)
    completed = Signal(str, str)

    def __init__(self, operation, input_path, output_path, password, cancel_event, parent=None):
        super().__init__(parent)
        self.operation = operation
        self.input_path = input_path
        self.output_path = output_path
        self.password = password
        self.cancel_event = cancel_event

    def _report_progress(self, value):
        if self.cancel_event.is_set():
            raise OperationCancelled()
        self.progress.emit(value)

    def run(self):
        try:
            if self.cancel_event.is_set():
                raise OperationCancelled()

            if self.operation == "encrypt":
                encrypt_file(
                    self.input_path,
                    self.output_path,
                    self.password,
                    progress_callback=self._report_progress,
                )
            elif self.operation == "decrypt":
                decrypt_file(
                    self.input_path,
                    self.output_path,
                    self.password,
                    progress_callback=self._report_progress,
                )
            else:
                raise ValueError("Unknown file operation.")

            self.completed.emit("success", self.output_path)
        except OperationCancelled:
            self.completed.emit("cancelled", "The operation was cancelled.")
        except InvalidTag:
            self.completed.emit(
                "invalid_tag",
                "The password is incorrect, or the encrypted file has been modified.",
            )
        except Exception as error:
            self.completed.emit("error", str(error) or error.__class__.__name__)


class FileDropWidget(QWidget):
    """Central widget that accepts a single local file via drag and drop."""

    fileDropped = Signal(str)

    def dragEnterEvent(self, event):
        urls = event.mimeData().urls()
        if len(urls) == 1 and urls[0].isLocalFile():
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragMoveEvent(self, event):
        urls = event.mimeData().urls()
        if len(urls) == 1 and urls[0].isLocalFile():
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event):
        urls = event.mimeData().urls()
        if len(urls) != 1 or not urls[0].isLocalFile():
            event.ignore()
            return

        self.fileDropped.emit(urls[0].toLocalFile())
        event.acceptProposedAction()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        icon_path = Path(__file__).resolve().parent.parent / "assets" / "gincrypting.ico"
        self.setWindowIcon(QIcon(str(icon_path)))
        self.setWindowTitle("GINcrypTING")
        self.setMinimumSize(880, 650)
        self.resize(1020, 720)

        self.operation_thread = None
        self.cancel_event = None
        self._retry_decryption = False
        self._decrypt_retry_details = None

        self._apply_style()
        self._build_interface()

        # Accept file drops over the entire interface, including cards and buttons.
        self.setAcceptDrops(True)
        for widget in self.findChildren(QWidget):
            widget.setAcceptDrops(True)
            widget.installEventFilter(self)

    def _apply_style(self):
        self.setFont(QFont("Segoe UI", 10))
        self.setStyleSheet("""
            QMainWindow { background: #080A0B; }
            QWidget#appBackground {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                    stop:0 #080A0B, stop:0.55 #15191B, stop:1 #090C0D);
            }
            QLabel { color: #E9EEEE; background: transparent; }
            QPushButton {
                background: #00CBBB; color: #061211;
                border: 1px solid #00CBBB; border-radius: 5px;
                padding: 11px 16px; font-weight: 600;
            }
            QPushButton:hover { background: #00E0CE; border-color: #00E0CE; }
            QPushButton:disabled {
                background: #303638; color: #858D8F; border-color: #454D4F;
            }
            QPushButton#secondaryButton {
                background: #303638; color: #E8EEEE; border-color: #454D4F;
            }
            QPushButton#secondaryButton:hover { background: #41494B; }
            QFrame#card {
                background: rgba(28, 34, 36, 235);
                border: 1px solid #3D4648; border-radius: 8px;
            }
            QFrame#accentLine { background: #00CBBB; border: 0; }
            QFrame#divider { background: #394143; border: 0; }
            QProgressBar {
                background: #090C0D; color: #E9EEEE;
                border: 1px solid #454D4F; border-radius: 4px;
                text-align: center; height: 17px;
            }
            QProgressBar::chunk { background: #00BFAF; border-radius: 3px; }
        """)

    def _build_interface(self):
        background = FileDropWidget()
        background.setObjectName("appBackground")
        background.fileDropped.connect(self.handle_dropped_file)
        self.setCentralWidget(background)

        root = QVBoxLayout(background)
        root.setContentsMargins(38, 28, 38, 25)
        root.setSpacing(22)

        # Brand header
        header = QHBoxLayout()
        brand = QVBoxLayout()
        brand.setSpacing(3)
        logo = QLabel("GINcrypTING")
        logo.setFont(QFont("Segoe UI Semibold", 21))
        tagline = QLabel("SECURE FILE ENCRYPTION")
        tagline.setStyleSheet("color: #00CBBB; font-size: 9px; letter-spacing: 2px;")
        brand.addWidget(logo)
        brand.addWidget(tagline)
        header.addLayout(brand)
        header.addStretch()
        header_note = QLabel("LOCAL FILE PROTECTION")
        header_note.setStyleSheet("color: #7F8A8C; font-size: 10px; letter-spacing: 1px;")
        header.addWidget(header_note, alignment=Qt.AlignmentFlag.AlignVCenter)
        root.addLayout(header)

        accent = QFrame()
        accent.setObjectName("accentLine")
        accent.setFixedHeight(2)
        root.addWidget(accent)

        # Intro
        intro = QVBoxLayout()
        intro.setSpacing(8)
        heading = QLabel("Keep your files private.")
        heading.setFont(QFont("Segoe UI Semibold", 25))
        heading.setStyleSheet("color: #00D2BE;")
        intro.addWidget(heading)
        subheading = QLabel(
            "Encrypt a file before storing or sharing it. Decrypt it again whenever you need access.\nYou can also drag and drop one file anywhere in this window."
        )
        subheading.setWordWrap(True)
        subheading.setStyleSheet("color: #AAB2B3; font-size: 12px;")
        intro.addWidget(subheading)
        root.addLayout(intro)

        # Main actions
        cards = QHBoxLayout()
        cards.setSpacing(18)
        cards.addWidget(self._create_action_card(
            "01", "Encrypt a file",
            "Create an encrypted .enc file protected by your password.",
            "Choose file to encrypt", self.handle_encrypt,
        ))
        cards.addWidget(self._create_action_card(
            "02", "Decrypt a file",
            "Restore the original file using the password that was set during encryption.",
            "Choose file to decrypt", self.handle_decrypt,
        ))
        root.addLayout(cards)
        root.addStretch(1)

        # Activity panel
        monitor = QFrame()
        monitor.setObjectName("card")
        monitor_layout = QVBoxLayout(monitor)
        monitor_layout.setContentsMargins(20, 17, 20, 18)
        monitor_layout.setSpacing(12)

        monitor_header = QHBoxLayout()
        monitor_title = QLabel("Activity")
        monitor_title.setFont(QFont("Segoe UI Semibold", 12))
        monitor_title.setStyleSheet("color: #00D2BE;")
        self.progress_label = QLabel("Ready for a file")
        self.progress_label.setStyleSheet("color: #AAB2B3; font-size: 11px;")
        monitor_header.addWidget(monitor_title)
        monitor_header.addStretch()
        monitor_header.addWidget(self.progress_label)
        monitor_layout.addLayout(monitor_header)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setFormat("%p%")
        monitor_layout.addWidget(self.progress_bar)

        monitor_actions = QHBoxLayout()
        self.activity_detail = QLabel("No operation is running.")
        self.activity_detail.setStyleSheet("color: #7F8A8C; font-size: 10px;")
        monitor_actions.addWidget(self.activity_detail)
        monitor_actions.addStretch()
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setObjectName("secondaryButton")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel_operation)
        monitor_actions.addWidget(self.cancel_button)
        monitor_layout.addLayout(monitor_actions)
        root.addWidget(monitor)

        divider = QFrame()
        divider.setObjectName("divider")
        divider.setFixedHeight(1)
        root.addWidget(divider)

        footer = QHBoxLayout()
        self.status_value = QLabel("●  Ready")
        self.status_value.setStyleSheet("color: #00D2BE; font-size: 10px; font-weight: 600;")
        algorithms = QLabel("AES-256-GCM   ·   PBKDF2-HMAC-SHA256")
        algorithms.setStyleSheet("color: #7F8A8C; font-size: 10px;")
        footer.addWidget(self.status_value)
        footer.addStretch()
        footer.addWidget(algorithms)
        root.addLayout(footer)

    def _create_action_card(self, number, title, description, button_text, callback):
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(23, 22, 23, 22)
        layout.setSpacing(12)

        index = QLabel(number)
        index.setStyleSheet("color: #00CBBB; font-size: 10px; letter-spacing: 1px;")
        name = QLabel(title)
        name.setFont(QFont("Segoe UI Semibold", 17))
        detail = QLabel(description)
        detail.setWordWrap(True)
        detail.setMinimumHeight(48)
        detail.setStyleSheet("color: #AAB2B3; font-size: 11px; line-height: 1.4;")
        button = QPushButton(button_text)
        button.setMinimumHeight(42)
        button.clicked.connect(callback)

        layout.addWidget(index)
        layout.addWidget(name)
        layout.addWidget(detail)
        layout.addStretch(1)
        layout.addWidget(button)
        return card

    def _request_password(self, title, confirm=False):
        dialog = PasswordDialog(title, confirm_password=confirm, parent=self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None

        password = dialog.get_password()
        if not password:
            QMessageBox.warning(self, "Password required", "Please enter a password.")
            return None

        if confirm and password != dialog.get_confirmation():
            QMessageBox.warning(self, "Passwords do not match", "Please enter the same password in both fields.")
            return None
        return password

    def _confirm_overwrite(self, output_path):
        if not Path(output_path).exists():
            return True
        answer = QMessageBox.question(
            self,
            "Replace existing file?",
            f"This file already exists:\n\n{output_path}\n\nReplace it?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return answer == QMessageBox.StandardButton.Yes

    def handle_encrypt(self):
        input_path, _ = QFileDialog.getOpenFileName(
            self, "Choose a file to encrypt", "", "All files (*.*)"
        )
        if not input_path:
            return

        self._encrypt_selected_file(input_path)

    def _encrypt_selected_file(self, input_path):
        input_file = Path(input_path)
        suggested_name = input_file.name + ".enc"

        output_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save encrypted file",
            str(input_file.with_name(suggested_name)),
            "GINcrypTING files (*.enc);;All files (*.*)",
        )
        if not output_path:
            return

        if not output_path.lower().endswith(".enc"):
            output_path += ".enc"

        if Path(input_path).resolve() == Path(output_path).resolve():
            QMessageBox.warning(
                self,
                "Invalid destination",
                "Choose a different location or filename for the encrypted file.",
            )
            return

        if not self._confirm_overwrite(output_path):
            return

        password = self._request_password("Set encryption password", confirm=True)
        if password is None:
            return

        self._start_operation("encrypt", input_path, output_path, password)

    def handle_decrypt(self):
        input_path, _ = QFileDialog.getOpenFileName(
            self,
            "Choose an encrypted file",
            "",
            "GINcrypTING files (*.enc);;All files (*.*)",
        )
        if not input_path:
            return

        self._decrypt_selected_file(input_path)

    def _decrypt_selected_file(self, input_path):
        input_file = Path(input_path)

        try:
            original_filename = get_original_filename_from_file(input_path)
        except Exception as error:
            QMessageBox.warning(self, "Invalid encrypted file", str(error))
            return

        if original_filename:
            suggested_output = input_file.with_name(original_filename)
        elif input_file.suffix.lower() == ".enc":
            suggested_output = input_file.with_suffix("")
        else:
            suggested_output = input_file.with_name(input_file.name + ".decrypted")

        output_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save decrypted file",
            str(suggested_output),
            "All files (*.*)",
        )
        if not output_path:
            return

        if input_file.resolve() == Path(output_path).resolve():
            QMessageBox.warning(
                self,
                "Invalid destination",
                "The decrypted file must be saved under a different name or location.",
            )
            return

        if not self._confirm_overwrite(output_path):
            return

        password = self._request_password("Enter decryption password")
        if password is None:
            return

        self._start_operation("decrypt", input_path, output_path, password)

    def eventFilter(self, watched, event):
        event_type = event.type()

        if event_type in (QEvent.Type.DragEnter, QEvent.Type.DragMove):
            urls = event.mimeData().urls()
            if len(urls) == 1 and urls[0].isLocalFile():
                event.acceptProposedAction()
                return True
            event.ignore()
            return True

        if event_type == QEvent.Type.Drop:
            urls = event.mimeData().urls()
            if len(urls) == 1 and urls[0].isLocalFile():
                self.handle_dropped_file(urls[0].toLocalFile())
                event.acceptProposedAction()
            else:
                QMessageBox.warning(
                    self,
                    "Invalid selection",
                    "Please drop one local file at a time.",
                )
                event.ignore()
            return True

        return super().eventFilter(watched, event)

    def handle_dropped_file(self, input_path):
        if self.operation_thread is not None and self.operation_thread.isRunning():
            QMessageBox.information(
                self,
                "Operation in progress",
                "Please wait for the current operation to finish.",
            )
            return

        input_file = Path(input_path)
        if not input_file.is_file():
            QMessageBox.warning(
                self, "Invalid file", "The dropped item is not a valid local file."
            )
            return

        # A .enc file is offered for decryption; other files for encryption.
        if input_file.suffix.lower() == ".enc":
            self._decrypt_selected_file(input_path)
        else:
            self._encrypt_selected_file(input_path)

    def _start_operation(self, operation, input_path, output_path, password):
        if self.operation_thread is not None and self.operation_thread.isRunning():
            QMessageBox.information(self, "Operation in progress", "Please wait for the current operation to finish.")
            return

        self.cancel_event = threading.Event()
        self.operation_thread = FileOperationThread(
            operation, input_path, output_path, password, self.cancel_event, self
        )
        self.operation_thread.progress.connect(self._update_progress)
        self.operation_thread.completed.connect(self._operation_completed)
        self.operation_thread.finished.connect(self._operation_finished)

        self.progress_bar.setValue(0)
        label = "Encrypting" if operation == "encrypt" else "Decrypting"
        self.progress_label.setText(f"{label}…")
        self.activity_detail.setText(Path(input_path).name)
        self.status_value.setText("●  Processing")
        self.status_value.setStyleSheet("color: #00D2BE; font-size: 10px; font-weight: 600;")
        self.cancel_button.setEnabled(True)

        # Start only after the interface has been updated.
        self.operation_thread.start()

    def _update_progress(self, value):
        self.progress_bar.setValue(value)
        self.progress_label.setText(f"Processing… {value}%")

    def cancel_operation(self):
        if self.cancel_event is None or self.operation_thread is None:
            return
        self.cancel_event.set()
        self.cancel_button.setEnabled(False)
        self.progress_label.setText("Cancelling…")
        self.status_value.setText("●  Cancelling")

    def _operation_completed(self, status, message):
        if status == "success":
            self.progress_bar.setValue(100)
            self.progress_label.setText("Completed")
            self.activity_detail.setText("File saved successfully.")
            self.status_value.setText("●  Ready")
            QMessageBox.information(self, "Finished", f"Your file is ready:\n\n{message}")
        elif status == "cancelled":
            self.progress_bar.setValue(0)
            self.progress_label.setText("Cancelled")
            self.activity_detail.setText("The operation was cancelled. No incomplete output was saved.")
            self.status_value.setText("●  Ready")
            QMessageBox.information(self, "Cancelled", "The operation was cancelled.")
        elif status == "invalid_tag":
            # Retry only after the worker thread has fully stopped.
            self._retry_decryption = True
            if self.operation_thread is not None:
                self._decrypt_retry_details = (
                    self.operation_thread.input_path,
                    self.operation_thread.output_path,
                )
            self.progress_label.setText("Password not accepted")
            self.activity_detail.setText("Enter the correct password to try again.")
            self.status_value.setText("●  Waiting for password")
        else:
            self.progress_label.setText("Operation failed")
            self.activity_detail.setText(message)
            self.status_value.setText("●  Ready")
            QMessageBox.critical(self, "Operation failed", message)

    def _operation_finished(self):
        self.cancel_button.setEnabled(False)
        self.status_value.setText("●  Ready")
        self.status_value.setStyleSheet("color: #00D2BE; font-size: 10px; font-weight: 600;")
        thread = self.operation_thread
        self.operation_thread = None
        self.cancel_event = None
        if thread is not None:
            thread.deleteLater()

        if self._retry_decryption:
            self._retry_decryption = False
            QTimer.singleShot(0, self._ask_decryption_password_again)

    def _ask_decryption_password_again(self):
        details = self._decrypt_retry_details
        self._decrypt_retry_details = None
        if details is None:
            return

        QMessageBox.warning(
            self,
            "Incorrect password",
            "The password is incorrect, or the encrypted file "
            "has been modified.\\n\\n"
            "You can try entering the password again.",
        )

        input_path, output_path = details
        password = self._request_password("Try decryption again")
        if password is None:
            self.progress_label.setText("Ready for a file")
            self.activity_detail.setText("Decryption was not retried.")
            self.status_value.setText("●  Ready")
            return

        self._start_operation("decrypt", input_path, output_path, password)

    def closeEvent(self, event):
        if self.operation_thread is not None and self.operation_thread.isRunning():
            QMessageBox.warning(
                self,
                "Operation still running",
                "Wait for the current operation to finish or cancel it before closing GINcrypTING.",
            )
            event.ignore()
            return
        event.accept()

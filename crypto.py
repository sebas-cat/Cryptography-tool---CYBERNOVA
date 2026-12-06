import sys
import os
import json
import hashlib
import csv
from datetime import datetime
 
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QTextEdit, QFileDialog, QLineEdit,
    QTableWidget, QTableWidgetItem, QHeaderView, QMessageBox,
    QStackedWidget, QFrame, QInputDialog
)
from PyQt6.QtCore import Qt, QPropertyAnimation, QRect, QEasingCurve
 
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
 
 
AUDIT_FILE = "crypto_audit_log.json"
RSA_PRIVATE_FILE = "rsa_private_key.pem"
RSA_PUBLIC_FILE = "rsa_public_key.pem"
 
 
USERS = {
    "user": {"password": "user123", "role": "normal"},
    "admin": {"password": "admin123", "role": "admin"},
}
 
 
def init_audit_log():
    if not os.path.exists(AUDIT_FILE):
        with open(AUDIT_FILE, "w", encoding="utf8") as f:
            json.dump([], f, indent=4)
 
 
def load_audit_log():
    init_audit_log()
    with open(AUDIT_FILE, "r", encoding="utf8") as f:
        return json.load(f)
 
 
def save_audit_log(log):
    with open(AUDIT_FILE, "w", encoding="utf8") as f:
        json.dump(log, f, indent=4)
 
 
def log_event(action, detail):
    log = load_audit_log()
    entry = {
        "timestamp": datetime.utcnow().isoformat(),
        "action": action,
        "detail": detail
    }
    log.append(entry)
    save_audit_log(log)
 
 
def export_audit_to_csv(path):
    log = load_audit_log()
    if not log:
        return
    fieldnames = ["timestamp", "action", "detail"]
    with open(path, "w", newline="", encoding="utf8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for entry in log:
            writer.writerow(entry)
 
 
def generate_symmetric_key():
    key = Fernet.generate_key()
    return key.decode("utf8")
 
 
def get_fernet(key_str):
    return Fernet(key_str.encode("utf8"))
 
 
def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()
 
 
def ensure_rsa_keys():
    if os.path.exists(RSA_PRIVATE_FILE) and os.path.exists(RSA_PUBLIC_FILE):
        return
 
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
 
    with open(RSA_PRIVATE_FILE, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            )
        )
 
    with open(RSA_PUBLIC_FILE, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
 
    log_event("RSA_KEYS_CREATED", "New RSA keys were generated for digital signing.")
 
 
def load_rsa_private_key():
    ensure_rsa_keys()
    with open(RSA_PRIVATE_FILE, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)
 
 
def load_rsa_public_key():
    ensure_rsa_keys()
    with open(RSA_PUBLIC_FILE, "rb") as f:
        return serialization.load_pem_public_key(f.read())
 
 
def rsa_sign_text(text):
    private_key = load_rsa_private_key()
    signature = private_key.sign(
        text.encode("utf8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    log_event("SIGN", "A text was digitally signed.")
    return signature.hex()
 
 
def rsa_verify_text(text, signature_hex):
    public_key = load_rsa_public_key()
    signature = bytes.fromhex(signature_hex)
    try:
        public_key.verify(
            signature,
            text.encode("utf8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False
 
 
class DashboardPage(QWidget):
    def __init__(self):
        super().__init__()
        layout = QVBoxLayout()
        layout.setAlignment(Qt.AlignmentFlag.AlignTop)
 
        self.title = QLabel("Security Dashboard")
        self.title.setStyleSheet(
            "font-size: 24px; font-weight: bold; color: #60a5fa;"
        )
        layout.addWidget(self.title)
 
        self.label_stats = QLabel("")
        self.label_stats.setStyleSheet("font-size: 14px; color: #e5e7eb;")
        self.label_stats.setWordWrap(True)
        layout.addWidget(self.label_stats)
 
        self.setLayout(layout)
        self.refresh_stats()
 
    def refresh_stats(self):
        log = load_audit_log()
        total = len(log)
        enc = len([e for e in log if "ENC" in e["action"]])
        dec = len([e for e in log if "DEC" in e["action"]])
        sign = len([e for e in log if "SIGN" in e["action"]])
 
        texto = (
            f"Events recorded in the audit log: {total}\n"
            f"Encryptions performed: {enc}\n"
            f"Decryptions performed: {dec}\n"
            f"Digital signatures generated: {sign}\n\n"
            "This panel summarizes the cryptographic activity performed in the system."
        )
        self.label_stats.setText(texto)
 
 
class EncryptPage(QWidget):
    def __init__(self):
        super().__init__()
 
        main_layout = QVBoxLayout()
        main_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
 
        title = QLabel("Symmetric Encryption Module")
        title.setStyleSheet(
            "font-size: 20px; font-weight: bold; color: #a5b4fc;"
        )
        main_layout.addWidget(title)
 
        key_layout = QHBoxLayout()
        self.key_edit = QLineEdit()
        self.key_edit.setPlaceholderText("Fernet key (base64). You can generate a new one.")
        btn_gen_key = QPushButton("Generate key")
        btn_gen_key.clicked.connect(self.generate_key)
        key_layout.addWidget(self.key_edit)
        key_layout.addWidget(btn_gen_key)
        main_layout.addLayout(key_layout)
 
        file_layout = QHBoxLayout()
        self.file_path_edit = QLineEdit()
        self.file_path_edit.setPlaceholderText("Select a file to encrypt or decrypt")
        btn_browse = QPushButton("Browse")
        btn_browse.clicked.connect(self.browse_file)
        file_layout.addWidget(self.file_path_edit)
        file_layout.addWidget(btn_browse)
        main_layout.addLayout(file_layout)
 
        btns_layout = QHBoxLayout()
        btn_encrypt = QPushButton("Encrypt file")
        btn_decrypt = QPushButton("Decrypt file")
        btn_encrypt.clicked.connect(self.encrypt_file)
        btn_decrypt.clicked.connect(self.decrypt_file)
        btns_layout.addWidget(btn_encrypt)
        btns_layout.addWidget(btn_decrypt)
        main_layout.addLayout(btns_layout)
 
        self.output_label = QLabel("")
        self.output_label.setStyleSheet("font-size: 13px; color: #e5e7eb;")
        self.output_label.setWordWrap(True)
        main_layout.addWidget(self.output_label)
 
        self.setLayout(main_layout)
 
    def generate_key(self):
        new_key = generate_symmetric_key()
        self.key_edit.setText(new_key)
        QMessageBox.information(
            self,
            "Key generated",
            "A new symmetric key was generated.\nStore it in a safe place."
        )
 
    def browse_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select file", "", "All (*.*)")
        if path:
            self.file_path_edit.setText(path)
 
    def encrypt_file(self):
        key_str = self.key_edit.text().strip()
        path = self.file_path_edit.text().strip()
        if not key_str or not path:
            QMessageBox.warning(self, "Incomplete data", "You must provide a key and a file.")
            return
        if not os.path.exists(path):
            QMessageBox.critical(self, "File", "The specified file does not exist.")
            return
 
        try:
            fernet = get_fernet(key_str)
        except Exception:
            QMessageBox.critical(self, "Invalid key", "The Fernet key does not have the correct format.")
            return
 
        with open(path, "rb") as f:
            data = f.read()
        encrypted = fernet.encrypt(data)
 
        out_path = path + ".enc"
        with open(out_path, "wb") as f:
            f.write(encrypted)
 
        h = sha256_of_file(out_path)
        log_event("ENC_FILE", f"Encrypted file: {os.path.basename(path)}")
 
        self.output_label.setText(
            f"File encrypted successfully.\nOutput: {out_path}\nSHA 256 hash: {h}"
        )
        QMessageBox.information(self, "Encryption successful", "The file was encrypted successfully.")
 
    def decrypt_file(self):
        key_str = self.key_edit.text().strip()
        path = self.file_path_edit.text().strip()
        if not key_str or not path:
            QMessageBox.warning(self, "Incomplete data", "You must provide a key and a file.")
            return
        if not os.path.exists(path):
            QMessageBox.critical(self, "File", "The specified file does not exist.")
            return
 
        try:
            fernet = get_fernet(key_str)
        except Exception:
            QMessageBox.critical(self, "Invalid key", "The Fernet key does not have the correct format.")
            return
 
        with open(path, "rb") as f:
            data = f.read()
 
        try:
            decrypted = fernet.decrypt(data)
        except Exception:
            QMessageBox.critical(self, "Error", "Could not decrypt the file. Check the key.")
            return
 
        out_path = path.replace(".enc", "") + ".dec"
        with open(out_path, "wb") as f:
            f.write(decrypted)
 
        log_event("DEC_FILE", f"Decrypted file: {os.path.basename(path)}")
 
        self.output_label.setText(
            f"File decrypted successfully.\nOutput: {out_path}"
        )
        QMessageBox.information(self, "Decryption successful", "The file was decrypted successfully.")
 
 
class SignPage(QWidget):
    def __init__(self):
        super().__init__()
        ensure_rsa_keys()
 
        layout = QVBoxLayout()
        layout.setAlignment(Qt.AlignmentFlag.AlignTop)
 
        title = QLabel("RSA Digital Message Signing")
        title.setStyleSheet(
            "font-size: 20px; font-weight: bold; color: #f97316;"
        )
        layout.addWidget(title)
 
        self.text_edit = QTextEdit()
        self.text_edit.setPlaceholderText("Enter the message to sign or verify")
        layout.addWidget(self.text_edit)
 
        btns = QHBoxLayout()
        btn_sign = QPushButton("Sign message")
        btn_verify = QPushButton("Verify signature")
        btn_sign.clicked.connect(self.sign_message)
        btn_verify.clicked.connect(self.verify_message)
        btns.addWidget(btn_sign)
        btns.addWidget(btn_verify)
        layout.addLayout(btns)
 
        self.signature_edit = QTextEdit()
        self.signature_edit.setPlaceholderText("The signature will be shown here in hex.\nYou can also paste a signature to verify it.")
        layout.addWidget(self.signature_edit)
 
        self.status_label = QLabel("")
        self.status_label.setStyleSheet("font-size: 13px; color: #e5e7eb;")
        layout.addWidget(self.status_label)
 
        self.setLayout(layout)
 
    def sign_message(self):
        text = self.text_edit.toPlainText().strip()
        if not text:
            QMessageBox.warning(self, "Empty message", "You must enter a message.")
            return
        signature_hex = rsa_sign_text(text)
        self.signature_edit.setPlainText(signature_hex)
        self.status_label.setText("Signature generated and recorded in the audit log.")
        QMessageBox.information(self, "Digital signature", "Message signed successfully with RSA.")
 
    def verify_message(self):
        text = self.text_edit.toPlainText().strip()
        signature_hex = self.signature_edit.toPlainText().strip()
        if not text or not signature_hex:
            QMessageBox.warning(self, "Incomplete data", "You must provide a message and a signature.")
            return
        ok = rsa_verify_text(text, signature_hex)
        if ok:
            self.status_label.setText("The signature is valid for this message.")
            QMessageBox.information(self, "Verification", "The digital signature is valid.")
        else:
            self.status_label.setText("The signature is NOT valid for this message.")
            QMessageBox.critical(self, "Verification", "The signature does not match the message.")
 
 
class AuditPage(QWidget):
    def __init__(self):
        super().__init__()
 
        layout = QVBoxLayout()
        layout.setAlignment(Qt.AlignmentFlag.AlignTop)
 
        title = QLabel("Cryptographic Audit Log")
        title.setStyleSheet(
            "font-size: 20px; font-weight: bold; color: #34d399;"
        )
        layout.addWidget(title)
 
        self.table = QTableWidget()
        self.table.setColumnCount(3)
        self.table.setHorizontalHeaderLabels(["UTC Date", "Action", "Detail"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table)
 
        btns = QHBoxLayout()
        btn_refresh = QPushButton("Refresh")
        btn_export = QPushButton("Export CSV report")
        btn_refresh.clicked.connect(self.refresh)
        btn_export.clicked.connect(self.export_report)
        btns.addWidget(btn_refresh)
        btns.addWidget(btn_export)
        layout.addLayout(btns)
 
        self.setLayout(layout)
        self.refresh()
 
    def refresh(self):
        log = load_audit_log()
        self.table.setRowCount(len(log))
        for row, entry in enumerate(log):
            self.table.setItem(row, 0, QTableWidgetItem(entry["timestamp"]))
            self.table.setItem(row, 1, QTableWidgetItem(entry["action"]))
            self.table.setItem(row, 2, QTableWidgetItem(entry["detail"]))
 
    def export_report(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save CSV report", "audit_report.csv", "CSV (*.csv)")
        if not path:
            return
        export_audit_to_csv(path)
        QMessageBox.information(self, "Report exported", f"The report was saved to:\n{path}")
 
 
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
 
        init_audit_log()
        ensure_rsa_keys()
 
        self.setWindowTitle("Crypto Security Dashboard")
        self.resize(1100, 650)
 
        self.central = QWidget()
        self.setCentralWidget(self.central)
 
        main_layout = QHBoxLayout()
        self.central.setLayout(main_layout)
 
        
        self.sidebar = QFrame()
        self.sidebar.setFixedWidth(220)
        self.sidebar.setStyleSheet(
            "QFrame { background-color: #020617; border-right: 1px solid #1f2937; }"
        )
        side_layout = QVBoxLayout()
        side_layout.setContentsMargins(0, 0, 0, 0)
        side_layout.setSpacing(10)
        self.sidebar.setLayout(side_layout)
 
        logo = QLabel("CYBERNOVA")
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo.setStyleSheet("font-size: 18px; font-weight: bold; color: #38bdf8;")
        side_layout.addWidget(logo)
 
        self.btn_dashboard = QPushButton("Dashboard")
        self.btn_encrypt = QPushButton("Encryption")
        self.btn_sign = QPushButton("Digital signature")
        self.btn_audit = QPushButton("Audit")
        self.btn_exit = QPushButton("Exit")  
 
        for b in [self.btn_dashboard, self.btn_encrypt, self.btn_sign, self.btn_audit, self.btn_exit]:
            b.setStyleSheet(
                "QPushButton {"
                " background-color: transparent; color: #e5e7eb; text-align: left;"
                " padding: 10px 16px; border-radius: 0; font-size: 14px; }"
                "QPushButton:hover { background-color: #0f172a; }"
            )
            side_layout.addWidget(b)
 
        side_layout.addStretch()
 
        self.indicator = QFrame(self.sidebar)
        self.indicator.setGeometry(QRect(0, 70, 4, 36))
        self.indicator.setStyleSheet("background-color: #38bdf8;")
        self.anim = QPropertyAnimation(self.indicator, b"geometry")
        self.anim.setDuration(250)
        self.anim.setEasingCurve(QEasingCurve.Type.OutCubic)
 
       
        self.pages = QStackedWidget()
        self.page_dashboard = DashboardPage()
        self.page_encrypt = EncryptPage()
        self.page_sign = SignPage()
        self.page_audit = AuditPage()
 
        self.pages.addWidget(self.page_dashboard)
        self.pages.addWidget(self.page_encrypt)
        self.pages.addWidget(self.page_sign)
        self.pages.addWidget(self.page_audit)
 
        main_layout.addWidget(self.sidebar)
        main_layout.addWidget(self.pages)
 
        # Button connections
        self.btn_dashboard.clicked.connect(lambda: self.switch_page(0, self.btn_dashboard))
        self.btn_encrypt.clicked.connect(lambda: self.switch_page(1, self.btn_encrypt))
        self.btn_sign.clicked.connect(lambda: self.switch_page(2, self.btn_sign))
        self.btn_audit.clicked.connect(lambda: self.switch_page(3, self.btn_audit))
        self.btn_exit.clicked.connect(lambda: sys.exit())  # <-- exit button action
 
        self.switch_page(0, self.btn_dashboard)
 
    def switch_page(self, index, button):
        self.pages.setCurrentIndex(index)
        if index == 0:
            self.page_dashboard.refresh_stats()
        elif index == 3:
            self.page_audit.refresh()
 
        top = button.pos().y() + 10
        self.anim.stop()
        self.anim.setStartValue(self.indicator.geometry())
        self.anim.setEndValue(QRect(0, top, 4, 36))
        self.anim.start()
 
 
class AdminWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Administration Panel - Crypto Security")
        self.resize(900, 600)
 
        init_audit_log()
 
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout()
        central.setLayout(layout)
 
        title = QLabel("Administration Panel")
        title.setStyleSheet("font-size: 22px; font-weight: bold; color: #f97316;")
        layout.addWidget(title)
 
        subtitle = QLabel(
            "Here you can edit or delete audit log events, clear the log, and reset the application."
        )
        subtitle.setStyleSheet("font-size: 13px; color: #e5e7eb;")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)
 
        self.table = QTableWidget()
        self.table.setColumnCount(3)
        self.table.setHorizontalHeaderLabels(["UTC Date", "Action", "Detail"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table)
 
        btn_row = QHBoxLayout()
 
        btn_refresh = QPushButton("Refresh")
        btn_edit = QPushButton("Edit detail")
        btn_delete = QPushButton("Delete event")
        btn_clear_all = QPushButton("Clear entire audit log")
        btn_reset_exit = QPushButton("Reset and close app")
 
        btn_refresh.clicked.connect(self.refresh)
        btn_edit.clicked.connect(self.edit_entry)
        btn_delete.clicked.connect(self.delete_entry)
        btn_clear_all.clicked.connect(self.clear_all)
        btn_reset_exit.clicked.connect(self.reset_and_exit)
 
        btn_row.addWidget(btn_refresh)
        btn_row.addWidget(btn_edit)
        btn_row.addWidget(btn_delete)
        btn_row.addWidget(btn_clear_all)
        btn_row.addWidget(btn_reset_exit)
 
        layout.addLayout(btn_row)
 
        self.log_cache = []
        self.refresh()
 
    def refresh(self):
        self.log_cache = load_audit_log()
        self.table.setRowCount(len(self.log_cache))
        for row, entry in enumerate(self.log_cache):
            self.table.setItem(row, 0, QTableWidgetItem(entry["timestamp"]))
            self.table.setItem(row, 1, QTableWidgetItem(entry["action"]))
            self.table.setItem(row, 2, QTableWidgetItem(entry["detail"]))
 
    def _selected_row(self):
        selected = self.table.currentRow()
        if selected < 0 or selected >= len(self.log_cache):
            QMessageBox.warning(self, "Selection", "You must select an event in the table.")
            return None
        return selected
 
    def edit_entry(self):
        row = self._selected_row()
        if row is None:
            return
        current_detail = self.log_cache[row]["detail"]
        new_detail, ok = QInputDialog.getText(
            self,
            "Edit detail",
            "New event detail:",
            text=current_detail
        )
        if not ok:
            return
        self.log_cache[row]["detail"] = new_detail
        save_audit_log(self.log_cache)
        QMessageBox.information(self, "Edited", "The event was updated.")
        self.refresh()
 
    def delete_entry(self):
        row = self._selected_row()
        if row is None:
            return
        resp = QMessageBox.question(
            self,
            "Delete event",
            "Are you sure you want to delete this event?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if resp != QMessageBox.StandardButton.Yes:
            return
        del self.log_cache[row]
        save_audit_log(self.log_cache)
        QMessageBox.information(self, "Deleted", "The event was deleted.")
        self.refresh()
 
    def clear_all(self):
        if not self.log_cache:
            QMessageBox.information(self, "Empty audit log", "There are no events to delete.")
            return
        resp = QMessageBox.question(
            self,
            "Clear audit log",
            "This will delete all audit records. Do you want to continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if resp != QMessageBox.StandardButton.Yes:
            return
        self.log_cache = []
        save_audit_log(self.log_cache)
        QMessageBox.information(self, "Audit log cleared", "All events were deleted.")
        self.refresh()
 
    def reset_and_exit(self):
        resp = QMessageBox.question(
            self,
            "Reset and close",
            "The audit log and RSA keys will be deleted, and the application will close.\n"
            "Are you sure?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if resp != QMessageBox.StandardButton.Yes:
            return
 
        
        try:
            if os.path.exists(AUDIT_FILE):
                os.remove(AUDIT_FILE)
            if os.path.exists(RSA_PRIVATE_FILE):
                os.remove(RSA_PRIVATE_FILE)
            if os.path.exists(RSA_PUBLIC_FILE):
                os.remove(RSA_PUBLIC_FILE)
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Could not delete all files:\n{e}")
 
        
        os._exit(0)
 
 
class LoginWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Login - Crypto Security")
        self.resize(400, 250)
 
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout()
        central.setLayout(layout)
 
        title = QLabel("System Login")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet("font-size: 20px; font-weight: bold; color: #38bdf8;")
        layout.addWidget(title)
 
        self.user_edit = QLineEdit()
        self.user_edit.setPlaceholderText("Username")
        layout.addWidget(self.user_edit)
 
        self.pass_edit = QLineEdit()
        self.pass_edit.setPlaceholderText("Password")
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.pass_edit)
 
        btn_login = QPushButton("Log in")
        btn_login.clicked.connect(self.do_login)
        layout.addWidget(btn_login)
 
        layout.addStretch()
 
    def do_login(self):
        username = self.user_edit.text().strip()
        password = self.pass_edit.text().strip()
 
        user_data = USERS.get(username)
        if not user_data or user_data["password"] != password:
            QMessageBox.critical(self, "Login error", "Incorrect username or password.")
            return
 
        role = user_data["role"]
        if role == "normal":
            self.main_window = MainWindow()
            self.main_window.show()
        elif role == "admin":
            self.main_window = AdminWindow()
            self.main_window.show()
        else:
            QMessageBox.critical(self, "Error", "Invalid user role.")
            return
 
        self.close()
 
 
def main():
    app = QApplication(sys.argv)
 
    init_audit_log()
    ensure_rsa_keys()
 
    login = LoginWindow()
    login.show()
 
    sys.exit(app.exec())
 
 
if __name__ == "__main__":
    main()
 
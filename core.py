"""Non-GUI logic shared by the desktop app (crypto.py) and the API (api.py). No Qt imports."""
import os
import json
import hashlib
import csv
from datetime import datetime, timezone

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

AUDIT_FILE = "crypto_audit_log.json"
RSA_PRIVATE_FILE = "rsa_private_key.pem"
RSA_PUBLIC_FILE = "rsa_public_key.pem"

_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


# ---------- pure helpers (used by the API, no disk access) ----------
def generate_symmetric_key():
    return Fernet.generate_key().decode("utf8")


def get_fernet(key_str):
    return Fernet(key_str.encode("utf8"))


def sha256_of_bytes(data):
    return hashlib.sha256(data).hexdigest()


def generate_rsa_private_pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key(pem):
    return serialization.load_pem_private_key(pem, password=None)


def sign_text(private_key, text):
    return private_key.sign(text.encode("utf8"), _PSS, hashes.SHA256()).hex()


def verify_text(public_key, text, signature_hex):
    try:
        public_key.verify(bytes.fromhex(signature_hex), text.encode("utf8"), _PSS, hashes.SHA256())
        return True
    except Exception:  # bad hex (ValueError) or InvalidSignature
        return False


# ---------- file-based helpers (used by the desktop app only) ----------
def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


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
    log.append({
        "timestamp": datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
        "action": action,
        "detail": detail,
    })
    save_audit_log(log)


def export_audit_to_csv(path):
    log = load_audit_log()
    if not log:
        return
    with open(path, "w", newline="", encoding="utf8") as f:
        writer = csv.DictWriter(f, fieldnames=["timestamp", "action", "detail"])
        writer.writeheader()
        writer.writerows(log)


def ensure_rsa_keys():
    if os.path.exists(RSA_PRIVATE_FILE) and os.path.exists(RSA_PUBLIC_FILE):
        return
    pem = generate_rsa_private_pem()
    with open(RSA_PRIVATE_FILE, "wb") as f:
        f.write(pem)
    public_pem = load_private_key(pem).public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(RSA_PUBLIC_FILE, "wb") as f:
        f.write(public_pem)
    log_event("RSA_KEYS_CREATED", "New RSA keys were generated for digital signing.")


def rsa_sign_text(text):
    ensure_rsa_keys()
    with open(RSA_PRIVATE_FILE, "rb") as f:
        signature = sign_text(load_private_key(f.read()), text)
    log_event("SIGN", "A text was digitally signed.")
    return signature


def rsa_verify_text(text, signature_hex):
    ensure_rsa_keys()
    with open(RSA_PUBLIC_FILE, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    return verify_text(public_key, text, signature_hex)

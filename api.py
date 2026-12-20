import csv
import io
import logging
import os
from contextlib import asynccontextmanager
from functools import lru_cache

import bcrypt
from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.exc import OperationalError

import core
from db import AuditEvent, SessionLocal, User, init_db

log = logging.getLogger("cybernova")
MAX_UPLOAD = 10 * 1024 * 1024  # 10 MB; files are processed in memory


@asynccontextmanager
async def lifespan(app):
    try:
        init_db()
    except OperationalError as e:
        # Fail fast with a readable message instead of a 40-line traceback at import time.
        raise RuntimeError(f"Cannot reach the database (check DB_HOST/DB_PORT/DB_PASSWORD/DB_SSLMODE): {e.orig}") from e
    yield


app = FastAPI(title="CYBERNOVA Crypto API", lifespan=lifespan)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def audit(db, action, detail):
    db.add(AuditEvent(action=action, detail=detail))
    db.commit()


@lru_cache
def private_key():
    # RSA_PRIVATE_KEY holds the PEM (Secrets Manager -> env var on App Runner).
    pem = os.environ.get("RSA_PRIVATE_KEY")
    if pem:
        return core.load_private_key(pem.encode("utf8"))
    log.warning("RSA_PRIVATE_KEY not set: using an ephemeral key, signatures die on restart")
    return core.load_private_key(core.generate_rsa_private_pem())


async def read_upload(file: UploadFile):
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "File too large (max 10 MB)")
    return data


def fernet_or_400(key):
    try:
        return core.get_fernet(key)
    except Exception:
        raise HTTPException(400, "Invalid Fernet key")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/keys/generate")
def generate_key():
    return {"key": core.generate_symmetric_key()}


class SignRequest(BaseModel):
    text: str = Field(min_length=1)


class VerifyRequest(SignRequest):
    signature: str


@app.post("/sign")
def sign(req: SignRequest, db=Depends(get_db)):
    signature = core.sign_text(private_key(), req.text)
    audit(db, "SIGN", "A text was digitally signed.")
    return {"signature": signature}


@app.post("/verify")
def verify(req: VerifyRequest, db=Depends(get_db)):
    valid = core.verify_text(private_key().public_key(), req.text, req.signature)
    audit(db, "VERIFY", f"Signature verification: {'valid' if valid else 'invalid'}")
    return {"valid": valid}


@app.post("/files/encrypt")
async def encrypt_file(file: UploadFile = File(...), key: str = Form(...), db=Depends(get_db)):
    fernet = fernet_or_400(key)
    encrypted = fernet.encrypt(await read_upload(file))
    audit(db, "ENC_FILE", f"Encrypted file: {file.filename}")
    return Response(encrypted, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{os.path.basename(file.filename or "file")}.enc"',
        "X-SHA256": core.sha256_of_bytes(encrypted),
    })


@app.post("/files/decrypt")
async def decrypt_file(file: UploadFile = File(...), key: str = Form(...), db=Depends(get_db)):
    fernet = fernet_or_400(key)
    try:
        decrypted = fernet.decrypt(await read_upload(file))
    except Exception:
        raise HTTPException(400, "Could not decrypt the file. Check the key.")
    audit(db, "DEC_FILE", f"Decrypted file: {file.filename}")
    name = os.path.basename(file.filename or "file").removesuffix(".enc")
    return Response(decrypted, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{name}.dec"',
    })


@app.post("/files/sha256")
async def sha256_file(file: UploadFile = File(...), db=Depends(get_db)):
    digest = core.sha256_of_bytes(await read_upload(file))
    audit(db, "SHA256", f"Hashed file: {file.filename}")
    return {"sha256": digest}


class Credentials(BaseModel):
    username: str = Field(min_length=1)
    password: str = Field(min_length=1)


def check_password_length(password):
    # bcrypt only looks at the first 72 bytes; newer versions raise instead of truncating silently.
    if len(password.encode("utf8")) > 72:
        raise HTTPException(422, "Password too long (max 72 bytes)")


@app.post("/register", status_code=201)
def register(req: Credentials, db=Depends(get_db)):
    check_password_length(req.password)
    if db.query(User).filter(User.username == req.username).first():
        raise HTTPException(409, "Username already exists")
    hashed = bcrypt.hashpw(req.password.encode("utf8"), bcrypt.gensalt()).decode("utf8")
    db.add(User(username=req.username, hashed_password=hashed))
    db.commit()
    audit(db, "REGISTER", f"User registered: {req.username}")
    return {"message": "user registered"}


@app.post("/login")
def login(req: Credentials, db=Depends(get_db)):
    check_password_length(req.password)
    user = db.query(User).filter(User.username == req.username).first()
    if not user or not bcrypt.checkpw(req.password.encode("utf8"), user.hashed_password.encode("utf8")):
        audit(db, "LOGIN_FAIL", f"Failed login for: {req.username}")
        raise HTTPException(401, "Invalid username or password")
    audit(db, "LOGIN", f"User logged in: {req.username}")
    return {"success": True, "role": user.role}


def _events(db):
    rows = db.query(AuditEvent).order_by(AuditEvent.id).all()
    return [{"timestamp": r.timestamp.isoformat(), "action": r.action, "detail": r.detail} for r in rows]


@app.get("/audit-log")
def audit_log(db=Depends(get_db)):
    return _events(db)


@app.get("/audit-log/csv")
def audit_log_csv(db=Depends(get_db)):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["timestamp", "action", "detail"])
    writer.writeheader()
    writer.writerows(_events(db))
    return Response(buf.getvalue(), media_type="text/csv")

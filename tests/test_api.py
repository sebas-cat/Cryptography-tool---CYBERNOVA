"""Needs a reachable Postgres: set DB_HOST/DB_PASSWORD/DB_SSLMODE=disable (see README)."""
import uuid
from fastapi.testclient import TestClient
from api import app

def test_flow():
    with TestClient(app) as c:
        assert c.get("/health").json() == {"status": "ok"}
        key = c.post("/keys/generate").json()["key"]

        sig = c.post("/sign", json={"text": "hola"}).json()["signature"]
        assert c.post("/verify", json={"text": "hola", "signature": sig}).json()["valid"]
        assert not c.post("/verify", json={"text": "otro", "signature": sig}).json()["valid"]
        assert not c.post("/verify", json={"text": "hola", "signature": "zz"}).json()["valid"]

        u = "u" + uuid.uuid4().hex[:8]
        assert c.post("/register", json={"username": u, "password": "pw12345"}).status_code == 201
        assert c.post("/register", json={"username": u, "password": "pw12345"}).status_code == 409
        r = c.post("/login", json={"username": u, "password": "pw12345"})
        assert r.status_code == 200 and r.json()["role"] == "normal"
        assert c.post("/login", json={"username": u, "password": "bad"}).status_code == 401
        assert c.post("/register", json={"username": u + "x", "password": "a" * 73}).status_code == 422

        enc = c.post("/files/encrypt", files={"file": ("a.txt", b"secret")}, data={"key": key})
        assert enc.status_code == 200 and enc.headers["X-SHA256"]
        dec = c.post("/files/decrypt", files={"file": ("a.txt.enc", enc.content)}, data={"key": key})
        assert dec.content == b"secret"
        other = c.post("/keys/generate").json()["key"]
        assert c.post("/files/decrypt", files={"file": ("a.enc", enc.content)}, data={"key": other}).status_code == 400
        assert c.post("/files/encrypt", files={"file": ("a", b"x")}, data={"key": "nope"}).status_code == 400
        h = c.post("/files/sha256", files={"file": ("a", b"abc")}).json()["sha256"]
        assert h == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

        actions = {e["action"] for e in c.get("/audit-log").json()}
        assert {"SIGN", "VERIFY", "REGISTER", "LOGIN", "LOGIN_FAIL", "ENC_FILE", "DEC_FILE", "SHA256"} <= actions
        assert c.get("/audit-log/csv").text.startswith("timestamp,action,detail")

def test_db_down_message():
    import os, pytest
    # lifespan should raise a readable RuntimeError, not crash at import
    import db
    from sqlalchemy import create_engine
    old = db.engine
    db.engine = create_engine("postgresql+psycopg2://x:y@127.0.0.1:1/z", connect_args={"connect_timeout": 2})
    try:
        with pytest.raises(RuntimeError, match="Cannot reach the database"):
            with TestClient(app):
                pass
    finally:
        db.engine = old

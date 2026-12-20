# CYBERNOVA - Cryptography Tool

File encryption, SHA-256 hashing, RSA digital signatures, user accounts and audit logging, in Python. Two front ends share one core:

- **Desktop GUI** (`crypto.py`, PyQt6): the original app, with a file-based audit log.
- **HTTP API** (`api.py`, FastAPI): the part being deployed to AWS, with users and audit events in PostgreSQL.

> **Status:** the API, database layer, tests and Docker setup exist and run locally. The AWS deployment (Terraform, ECR, App Runner, RDS, GitHub Actions) is planned and not yet in the repository.

## Architecture

```
core.py   non-GUI logic: Fernet, SHA-256, RSA sign/verify, GUI audit file
db.py     SQLAlchemy engine and tables (users, audit_events); config from DB_* env vars
api.py    FastAPI endpoints
crypto.py PyQt6 GUI, imports core.py

Planned: GitHub Actions -> Amazon ECR -> AWS App Runner -> RDS PostgreSQL (private), Terraform in infra/, region us-east-2
```

## Desktop GUI features

- **Login with roles.** Two sample accounts decide which window opens: `normal` gets the dashboard, `admin` gets the administration panel.
- **File encryption and decryption.** Fernet keys generated in the app. Encrypting `report.pdf` writes `report.pdf.enc` and shows its SHA-256; decrypting writes a `.dec` file.
- **RSA digital signatures.** RSA-2048, PSS padding, SHA-256; the key pair is generated on first run.
- **Audit log.** Events with UTC timestamps in a JSON file, viewable and exportable to CSV.
- **Dashboard** with event counts, and an **admin panel** to view, edit, delete or clear events, or reset everything.

### Sample accounts (GUI only)

| Username | Password   | Role   |
|----------|------------|--------|
| `user`   | `user123`  | normal |
| `admin`  | `admin123` | admin  |

Hardcoded for demonstration only. The API uses real accounts stored in PostgreSQL.

### Files the GUI creates at runtime

| File                    | Purpose                                 |
|-------------------------|-----------------------------------------|
| `crypto_audit_log.json` | Audit log                               |
| `rsa_private_key.pem`   | RSA private key, stored **unencrypted** |
| `rsa_public_key.pem`    | RSA public key                          |

All are gitignored. Never commit them.

Run the GUI: `pip install -r requirements-gui.txt`, then `python crypto.py`.

## API endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness check (used by App Runner) |
| POST | `/keys/generate` | New Fernet key |
| POST | `/sign`, `/verify` | RSA signature over JSON `{text}` / `{text, signature}` |
| POST | `/register` | Create user (201, or 409 if taken; password max 72 bytes) |
| POST | `/login` | 200 `{success, role}` or 401 |
| POST | `/files/encrypt`, `/files/decrypt` | Multipart `file` and `key`; 10 MB cap |
| POST | `/files/sha256` | Multipart `file`; returns the digest |
| GET | `/audit-log`, `/audit-log/csv` | Audit events from the database |

Interactive docs at `/docs` when the server is running.

## Configuration (environment variables)

| Var | Default | Notes |
|---|---|---|
| `DB_HOST` | `localhost` | |
| `DB_PORT` | `5432` | |
| `DB_NAME` | `cybernova` | |
| `DB_USER` | `postgres` | |
| `DB_PASSWORD` | none | Required. Never put it in code or committed files. |
| `DB_SSLMODE` | `require` | Use `disable` for local Docker Postgres. |
| `RSA_PRIVATE_KEY` | ephemeral key | PEM text. If unset, a throwaway key is generated per process and signatures die on restart. |

## Run the API locally

PowerShell, from the repo root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:DB_PASSWORD = "choose-something-local"
$env:DB_SSLMODE = "disable"
docker compose up -d db
python -m pytest -q tests
uvicorn api:app --reload
```

Or run everything in containers with `docker compose up --build` (needs `DB_PASSWORD` set in your shell). The API is then at http://localhost:8000/docs.

## Project structure

```
Cryptography-tool---CYBERNOVA/
├── api.py                 FastAPI app
├── core.py                crypto and audit helpers (no GUI, no DB)
├── db.py                  SQLAlchemy models and engine
├── crypto.py              PyQt6 desktop app
├── tests/test_api.py      API tests (need Postgres)
├── Dockerfile             API image (python:3.13-slim, non-root)
├── docker-compose.yml     local API + Postgres
├── requirements.txt       API dependencies
├── requirements-gui.txt   GUI dependencies
└── README.md
```

## Known limitations

- Endpoints other than `/register` and `/login` are unauthenticated, and login returns no token.
- The RSA key and the audit log are shared by all callers.
- The audit log is not tamper-proof and has no admin-only access yet; `/audit-log` is public.
- The GUI stores its RSA private key unencrypted and uses hardcoded accounts.
- Files are processed in memory (10 MB cap); no rate limiting.
- `requirements.txt` still includes test packages (pytest, httpx).

## Planned

- Terraform in `infra/`: ECR, RDS PostgreSQL (private), Secrets Manager, App Runner, GitHub OIDC role, AWS Budget alert.
- GitHub Actions: build, push to ECR and deploy on every push to `main`; `terraform fmt`, `validate` and `plan` on pull requests.
- Apply/destroy instructions and cost notes (what bills while idle) will be added here once the infrastructure exists.
- Hardening: token authentication, admin-only audit access, tamper-evident audit log.

## License

No license has been chosen yet.

# CYBERNOVA - Cryptography Tool

A desktop application for file encryption, digital signatures and audit logging, built with Python and PyQt6. The whole application currently lives in a single file, `crypto.py`. The interface text is in Spanish.

> **Status:** `crypto.py` is the only part of the project that exists today. Everything under [Future additions](#future-additions) is planned and not yet in the repository.

## Features

All of the following is implemented in `crypto.py`.

- **Login with roles.** Two sample accounts decide which window opens: a `normal` user gets the main dashboard, an `admin` gets the administration panel.
- **File encryption and decryption.** Symmetric encryption with Fernet (from the `cryptography` library). You can generate a key in the app, pick a file, and encrypt or decrypt it. Encrypting `report.pdf` writes `report.pdf.enc` and shows the SHA-256 hash of the encrypted file. Decrypting writes a `.dec` file next to it.
- **RSA digital signatures.** Sign a text message with an RSA-2048 key (PSS padding, SHA-256) and verify a message against a pasted signature (hex). The key pair is generated automatically on first run.
- **Audit log.** Encryption, decryption and signing events are recorded with a UTC timestamp in a JSON file. The audit page shows the log and can export it to CSV.
- **Dashboard.** Summary counts of logged events, encryptions, decryptions and signatures.
- **Admin panel.** View the audit log, edit an event's detail, delete one event, clear the whole log, or reset everything (deletes the log and the RSA keys, then closes the app).

## Requirements

- Python 3.10 or newer
- [PyQt6](https://pypi.org/project/PyQt6/)
- [cryptography](https://pypi.org/project/cryptography/)

## Installation and usage

```bash
git clone https://github.com/<your-username>/Cryptography-tool---CYBERNOVA.git
cd Cryptography-tool---CYBERNOVA

python -m venv venv
# Windows (PowerShell):
.\venv\Scripts\Activate.ps1
# macOS / Linux:
source venv/bin/activate

pip install PyQt6 cryptography
python crypto.py
```

### Sample accounts

| Username | Password   | Role   | Opens            |
|----------|------------|--------|------------------|
| `user`   | `user123`  | normal | Main dashboard   |
| `admin`  | `admin123` | admin  | Admin panel      |

These credentials are hardcoded in the source for demonstration only.

## Files created at runtime

The app creates these files in the folder where you run it:

| File                    | Purpose                                      |
|-------------------------|----------------------------------------------|
| `crypto_audit_log.json` | Audit log (list of timestamped events)       |
| `rsa_private_key.pem`   | RSA private key, stored **unencrypted**      |
| `rsa_public_key.pem`    | RSA public key                               |

Never commit these files. Add them to `.gitignore`:

```gitignore
venv/
__pycache__/
*.pem
crypto_audit_log.json
```

## Project structure

```
Cryptography-tool---CYBERNOVA/
├── crypto.py     # the whole application (crypto helpers + PyQt6 windows)
└── README.md
```

Inside `crypto.py`:

- **Crypto and audit helpers:** audit log read/write/export, Fernet key generation, file hashing, RSA key creation, signing and verification.
- **Pages:** `DashboardPage`, `EncryptPage`, `SignPage`, `AuditPage`.
- **Windows:** `LoginWindow`, `MainWindow` (sidebar with the pages above), `AdminWindow`.
- **Entry point:** `main()`.

## Known limitations

- Credentials are hardcoded and stored in plain text in the source.
- The RSA private key is saved to disk without a password.
- The audit log is a plain JSON file that an admin can edit or delete, so it is not tamper-proof.
- Signature verification is not written to the audit log.
- Everything runs locally and there are no automated tests.

## Future additions

None of the following exists in the repository yet.

- **REST API (FastAPI)** that exposes the crypto and audit logic without the desktop UI, so the project can be deployed as a service. This would also mean moving the non-GUI logic out of `crypto.py` into its own module.
- **Real user accounts:** registration and login with hashed passwords stored in a PostgreSQL database, replacing the hardcoded users.
- **Docker:** a `Dockerfile` for the API.
- **AWS deployment:** container image in Amazon ECR, running on AWS App Runner, with an RDS PostgreSQL database.
- **Infrastructure as code:** all AWS resources provisioned with Terraform.
- **CI/CD:** a GitHub Actions workflow that builds the image, pushes it to ECR and deploys on every push to `main`.
- **Hardening:** token-based authentication on the API, role-based access for admin endpoints, secrets in AWS Secrets Manager, and automated tests.

## License

No license has been chosen yet.

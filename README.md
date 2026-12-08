<div align="center">

# 🔐 CipherVault

**File Encryption & Decryption Suite — Chunked AES-256-GCM, RSA-2048 Hybrid Sharing, Zero-Knowledge Password Vault & Branded CipherQR**

[![Live Demo](https://img.shields.io/badge/Live_Demo-ciphervault--encryption--tool.onrender.com-10b981?style=for-the-badge&logo=render&logoColor=white)](https://ciphervault-encryption-tool.onrender.com)

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.1%2B-000000?style=flat-square&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Encryption](https://img.shields.io/badge/Crypto-AES--256--GCM%20%7C%20RSA--2048-0ea5e9?style=flat-square&logo=letsencrypt&logoColor=white)](#5-cryptographic-architecture)
[![Tests](https://img.shields.io/badge/Tests-29%20Passing-22c55e?style=flat-square&logo=pytest&logoColor=white)](#9-running-the-security-test-suite)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white)](Dockerfile)

[🚀 Live App](https://ciphervault-encryption-tool.onrender.com) · [✨ Features](#2-key-features) · [🖼️ Screenshots](#3-screenshots) · [🎬 Demo & Deck](#11-live-deployment--presentation-materials) · [⚡ Quick Start](#6-local-installation)

</div>

---

> [!TIP]
> **Try CipherVault Live:** **[https://ciphervault-encryption-tool.onrender.com](https://ciphervault-encryption-tool.onrender.com)**
> *(Hosted on Render's free tier — the first request after inactivity may take 30–50 seconds while the container wakes up. Free-tier storage is ephemeral and resets on redeploy/sleep.)*

![CipherVault Dashboard](static/screenshots/dashboard.png)

---

## 1. Overview & Problem Statement

In everyday digital workflows, people store and share sensitive documents—financial records, academic certificates, private keys, and personal backups. Storing or sending them in plaintext exposes users to:
- Unauthorized local or remote access if a device or drive is lost or compromised.
- Interception when files travel across untrusted channels.
- Silent tampering or corruption when unauthenticated encryption modes are used.

**CipherVault** is a Python & Flask cybersecurity web application that solves these risks with **authenticated streaming encryption (AES-256-GCM)**, **passwordless RSA-2048 hybrid sharing**, a **zero-knowledge Password Vault**, **branded CipherQR key transfer**, multi-user isolation, and SQLite audit logging.

---

## 2. Key Features

- **Chunked AES-256-GCM Authenticated Encryption:** Streams small, empty (0-byte), and multi-megabyte files in constant-memory 64 KiB chunks into authenticated `.enc` containers.
- **PBKDF2-HMAC-SHA256 Key Derivation:** Derives a unique 256-bit AES key per file from user passwords using a fresh cryptographically random 16-byte salt and 200,000 iterations.
- **Per-Chunk Nonce & Header Integrity:** Generates a fresh 12-byte base nonce XORed with each chunk index and binds the container header, chunk sequence, and final-chunk flag into GCM Additional Authenticated Data (AAD).
- **Tamper & Failure Protection:** Automatically rejects wrong passwords, flipped ciphertext bits, truncated files, or trailing bytes—and guarantees **no partial decrypted file** is ever left on disk on failure.
- **RSA-2048 + AES-256-GCM Hybrid Encryption (`/rsa`):** Generates RSA-2048 PEM keypairs in memory (private keys are never stored on the server), wraps random 256-bit AES session keys with RSA-OAEP-SHA256, and stream-encrypts files into `.henc` containers for passwordless recipient sharing.
- **Creative Branded CipherQR Key Transfer:** Locally renders high-error-correction (Level H, 30%) artistic QR codes with gradient rounded/diamond modules, stylized finder eyes, and a centered CipherVault shield emblem in 3 themes (**Emerald Cyber**, **Cobalt Blueprint**, **Stealth Gold**) plus a procedural **Surprise Remix** mode with custom mascots and witty security captions—with zero external API calls.
- **Password Generator & Zero-Knowledge Password Vault (`/passwords`):** Generates customizable random passwords (8–64 chars, character-set controls, ambiguous-character filter) and Diceware-style passphrases with live Shannon entropy calculations, paired with an AES-256-GCM encrypted Password Vault unlocked only in memory via a separate **Master Vault Passphrase**.
- **Multi-User Auth & Isolation:** Salted credential hashing (`werkzeug.security`) with strict per-user isolation on activity logs and downloads (`403 Forbidden` on unauthorized access).
- **OWASP Security Hardening:** Per-session CSRF synchronizer tokens, strict `Content-Security-Policy` (zero inline JS), `HSTS`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, brute-force IP rate limiting (`429`), `0` Bandit High/Medium issues, and `0` `pip-audit` CVEs.
- **Obsidian Dark & Swiss Light Themes:** Persistent per-user UI preferences saved in SQLite (`application_settings`), plus an interactive activity dashboard with search and status filters.

---

## 3. Screenshots

| RSA-2048 Hybrid Encryption Studio (`/rsa`) | Zero-Knowledge Password Vault & CipherQR (`/passwords`) |
| :---: | :---: |
| ![CipherVault RSA Hybrid](static/screenshots/rsa_hybrid.png) | ![CipherVault CipherQR](static/screenshots/passwords_cipherqr.png) |

| File Encryption Workflow (`/encrypt`) | Activity History — Swiss Light Mode (`/history`) |
| :---: | :---: |
| ![CipherVault Encrypt](static/screenshots/encrypt.png) | ![CipherVault History Light Mode](static/screenshots/history_light.png) |

---

## 4. Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Language** | Python 3.10+ |
| **Web Framework** | Flask 3.1+, Werkzeug 3.1+, Gunicorn |
| **Cryptography** | `cryptography` (AES-256-GCM, PBKDF2-HMAC-SHA256, RSA-2048-OAEP-SHA256) |
| **QR & Graphics** | `qrcode`, `Pillow` (local procedural CipherQR rendering) |
| **Database** | SQLite + Flask-SQLAlchemy |
| **Frontend** | HTML5, CSS3, Bootstrap 5, Vanilla JavaScript (zero inline JS) |
| **Testing & Audit** | `pytest` (29 tests), Bandit, `pip-audit` |
| **Deployment** | Docker, Render Blueprint (`render.yaml`), `Procfile` |

---

## 5. Cryptographic Architecture

### Password-Based File Encryption (`.enc`) — `encryption/encrypt.py` & `encryption/decrypt.py`
1. **Key Derivation:** Generates a fresh 16-byte random salt and 12-byte base nonce, then derives a 256-bit key via **PBKDF2-HMAC-SHA256** (200,000 iterations).
2. **Binary Container Header:** Writes `AENC` magic bytes, format version, iteration count, chunk size, salt, base nonce, and UTF-8 original filename.
3. **Authenticated Chunk Streaming:** Streams the file in 64 KiB chunks with unique per-chunk nonces (`base_nonce XOR chunk_index`) and `(header || chunk_index || is_final)` bound as GCM AAD.
4. **Atomic Verification on Decrypt:** Verifies every chunk's 16-byte GCM tag into a hidden temporary file. Any wrong password, bit flip, truncation, or trailing byte immediately deletes the temp file and raises `AuthenticationError`.

### Hybrid Asymmetric Encryption (`.henc`) — `encryption/rsa_hybrid.py`
1. **Keypair Generation:** Generates RSA-2048 PEM keypairs in memory—private keys are delivered directly to the user and never persisted on disk or in the database.
2. **Session Key Wrapping:** Encrypts a freshly generated 256-bit AES session key using the recipient's RSA public key with **OAEP-SHA256**.
3. **Chunked Payload:** Encrypts the file payload using the same authenticated chunked **AES-256-GCM** stream, allowing passwordless multi-recipient sharing.

---

## 6. Local Installation

### Prerequisites
- Python 3.10 or later
- Git

### Setup & Run

```bash
# 1. Clone the repository
git clone https://github.com/100Psycho007/file-encryption-tool.git
cd file-encryption-tool

# 2. Create and activate a virtual environment
# Windows (PowerShell):
python -m venv venv
.\venv\Scripts\Activate.ps1

# Linux / macOS:
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
python app.py
```

Open your browser and visit `http://127.0.0.1:5000`.

### Run with Docker

```bash
docker build -t ciphervault .
docker run -p 5000:5000 -e SECRET_KEY=replace-with-strong-secret ciphervault
```

---

## 7. Project Structure

```text
file-encryption-tool/
├── app.py                         # Flask application, routes, auth, CSRF, rate limiting
├── config.py                      # App configuration, upload limits, allowed extensions
├── requirements.txt               # Python dependencies
├── Dockerfile                     # Production container image (Gunicorn)
├── render.yaml                    # Render Blueprint for one-click cloud deploy
├── Procfile                       # Process command for PaaS deployments
├── pytest.ini                     # Pytest configuration
│
├── encryption/
│   ├── __init__.py
│   ├── encrypt.py                 # Chunked AES-256-GCM encryption & PBKDF2 KDF
│   ├── decrypt.py                 # Authenticated decryption & tamper verification
│   ├── rsa_hybrid.py              # RSA-2048-OAEP + AES-256-GCM hybrid engine (.henc)
│   ├── vault.py                   # Zero-knowledge Password Vault crypto & entropy utils
│   └── qr_art.py                  # Branded CipherQR & Surprise Remix generator
│
├── database/
│   ├── __init__.py
│   └── models.py                  # SQLAlchemy models (users, operations, vault, settings)
│
├── templates/
│   ├── base.html                  # Shared sidebar layout, theme switcher, CSRF meta
│   ├── index.html                 # Security dashboard & metrics
│   ├── encrypt.html               # File encryption interface
│   ├── decrypt.html               # File decryption & verification interface
│   ├── rsa.html                   # RSA-2048 hybrid keygen, encrypt & decrypt studio
│   ├── passwords.html             # Password generator, zero-knowledge vault & CipherQR
│   ├── history.html               # Searchable & filterable operation audit log
│   ├── settings.html              # Per-user theme & preferences
│   ├── login.html                 # Sign-in page
│   └── register.html              # Account registration page
│
├── static/
│   ├── css/style.css              # Obsidian Dark & Swiss Light design system
│   ├── js/script.js               # Drag-and-drop, strength meter, generator, CipherQR UI
│   └── screenshots/               # UI screenshots
│
├── tests/
│   ├── test_encryption.py         # Unit & route tests for AES-256-GCM encryption
│   ├── test_decryption.py         # Tamper detection, wrong-password & auth isolation tests
│   ├── test_rsa_and_qr.py         # RSA hybrid encryption & CipherQR tests
│   ├── test_passwords.py          # Password generator & zero-knowledge vault tests
│   └── test_security_audit.py     # OWASP headers, CSRF & brute-force rate limit tests
│
├── docs/
│   ├── CipherVault_Demo_Captioned.mp4   # 720p captioned walkthrough video
│   ├── CipherVault_Demo_Captions.srt    # SubRip captions
│   ├── CipherVault_Presentation.pptx    # 10-slide editable presentation deck
│   ├── presentation_script.md           # Speaker notes & demo script
│   └── enhancements-design.md           # Architecture & design decisions
│
└── README.md
```

---

## 8. How to Use

1. **Create an Account:** Open `/register` (or try the [live deployment](https://ciphervault-encryption-tool.onrender.com/register)) to create your personal vault account.
2. **Encrypt & Decrypt Files (`/encrypt`, `/decrypt`):** Drag and drop any supported file (TXT, PDF, images, archives, etc.), set a strong password (or generate one), and download your `.enc` container. Upload the `.enc` file later with the same password to restore the exact original bytes.
3. **Passwordless RSA Hybrid Sharing (`/rsa`):** Generate an RSA-2048 keypair, share the public key with a sender to encrypt a `.henc` file, and decrypt it locally with your private key.
4. **Password Vault & CipherQR (`/passwords`):** Generate high-entropy passwords/passphrases, store credentials in your Master-Passphrase-encrypted vault, and export branded CipherQR cards (or hit **Surprise Remix**).
5. **Audit & Customize (`/history`, `/settings`):** Filter past operations by status or search query, and switch between Obsidian Dark and Swiss Light themes.

---

## 9. Running the Security Test Suite

```bash
pytest -v
```

The automated test suite (**29 tests**) verifies:
- Encrypting & decrypting TXT, PDF, image, empty (0-byte), and multi-megabyte chunked files with byte-for-byte restoration
- Authentication failure and zero partial output files on wrong passwords, flipped bytes, truncated files, and trailing bytes
- Distinct ciphertexts when encrypting the same file twice (fresh salt & nonce)
- RSA-2048 + AES-256-GCM hybrid round-trip encryption/decryption and tamper rejection
- Branded CipherQR and Surprise Remix PNG generation
- Zero-knowledge Password Vault encryption, wrong master passphrase rejection, and entropy calculations
- Cross-user download isolation (`403 Forbidden`), CSRF protection, OWASP security headers, and login brute-force rate limiting (`429`)

---

## 10. Security Considerations

- **Zero Password/Key Storage:** File encryption passwords, derived AES keys, Master Vault passphrases, and generated RSA private keys exist only in memory during the operation and are never written to SQLite or logs.
- **Hashed Login Credentials:** Account passwords are stored exclusively as salted hashes via `werkzeug.security`.
- **Path-Traversal Protection:** Uploaded filenames are sanitized with `secure_filename`, prefixed with random UUIDs, and validated with `os.path.commonpath` before serving downloads.
- **Per-User Authorization:** `/download/<id>` enforces strict ownership checks on every request.
- **Automatic Temp Cleanup:** Plaintext uploads are deleted in `finally:` blocks immediately after processing.

---

## 11. Live Deployment & Presentation Materials

- **Live Web App (Render):** [https://ciphervault-encryption-tool.onrender.com](https://ciphervault-encryption-tool.onrender.com)
- **Health Check Endpoint:** `https://ciphervault-encryption-tool.onrender.com/health`
- **One-Click Blueprint Deploy:** Fork this repo → [Render](https://render.com) → **New + → Blueprint** (auto-detects `render.yaml` and `Dockerfile`).
- **Demo Walkthrough Video (720p Captioned):** [`docs/CipherVault_Demo_Captioned.mp4`](docs/CipherVault_Demo_Captioned.mp4) ([Captions `.srt`](docs/CipherVault_Demo_Captions.srt))
- **Presentation Slide Deck (10 Slides):** [`docs/CipherVault_Presentation.pptx`](docs/CipherVault_Presentation.pptx)
- **Speaker Notes & Demo Script:** [`docs/presentation_script.md`](docs/presentation_script.md)
- **Design Decisions:** [`docs/enhancements-design.md`](docs/enhancements-design.md)

---

## 12. Future Enhancements

- Encrypted cloud storage sync (Amazon S3 / Google Drive / Cloudflare R2) for persistent multi-device backups.
- Argon2id key derivation option alongside PBKDF2-HMAC-SHA256.
- Optional client-side WebCrypto end-to-end encryption mode before upload.
- WebAuthn / passkey two-factor authentication for vault login.

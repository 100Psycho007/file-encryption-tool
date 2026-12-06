# CipherVault — File Encryption and Decryption Tool

A Python & Flask cybersecurity web application for protecting confidential files using **chunked AES-256-GCM authenticated encryption**, **PBKDF2-HMAC-SHA256** password-based key derivation, multi-user authentication, and SQLite audit logging.

---

## 1. Project Introduction

In everyday digital workflows, people regularly store and share sensitive files such as personal documents, financial records, academic certificates, and private backups. **CipherVault** converts readable files into authenticated `.enc` ciphertext containers so that only someone with the exact original password can restore the file—without altering a single byte.

---

## 2. Problem Statement

Storing confidential files in plaintext exposes users to several risks:
- Unauthorized local or remote access to sensitive documents.
- Data exposure if a laptop, USB drive, or external backup is lost or stolen.
- Interception when files are shared over untrusted channels.
- Silent tampering or corruption of stored files when unauthenticated encryption modes are used.

**Solution:** CipherVault provides an accessible web dashboard that encrypts any supported file with **AES-256-GCM**, derives a unique 256-bit key per file with **PBKDF2-HMAC-SHA256**, verifies integrity on every chunk before decryption, and maintains a per-user activity history in SQLite.

---

## 3. Features

- **Chunked AES-256-GCM Authenticated Encryption:** Encrypts both small/empty files and large multi-megabyte files in streaming 64 KiB chunks with constant memory usage.
- **PBKDF2-HMAC-SHA256 Key Derivation:** Converts user passwords into 256-bit keys using a fresh cryptographically random 16-byte salt and 200,000 iterations.
- **Per-Chunk Nonce & Header Integrity:** Uses a fresh 12-byte base nonce XORed with each chunk index and binds the container header, chunk sequence, and final-chunk flag into GCM Additional Authenticated Data (AAD).
- **Tamper & Failure Protection:** Automatically rejects wrong passwords, flipped ciphertext bits, truncated files, or trailing bytes—and guarantees **no partial decrypted file** is ever left on disk on failure.
- **Multi-User Authentication & Isolation:** Supports user registration and login with salted password hashes (`werkzeug.security`), isolating activity logs and downloads per user (`403 Forbidden` on unauthorized access).
- **RSA-2048 + AES-256-GCM Hybrid Encryption (`/rsa`):** Generate RSA-2048 PEM keypairs in memory (private keys never stored on server), wrap random 256-bit AES session keys with RSA-OAEP-SHA256, and stream-encrypt files into `.henc` containers for passwordless recipient sharing.
- **Creative Branded CipherQR Key Transfer:** Locally rendered high-error-correction (Level H, 30%) artistic QR codes with gradient rounded/diamond modules, stylized finder eyes, and a centered CipherVault shield emblem in 3 themes (**Emerald Cyber**, **Cobalt Blueprint**, **Stealth Gold**) — zero external API calls.
- **Built-in Password Generator & Zero-Knowledge Password Vault (`/passwords`):** Generates customizable random passwords (8–64 chars, character-set controls, ambiguous-character filter) and Diceware-style passphrases with live Shannon entropy calculations, plus an AES-256-GCM encrypted Password Vault unlocked only in memory via a separate **Master Vault Passphrase**.
- **OWASP Security Hardening:** Per-session CSRF synchronizer tokens, strict `Content-Security-Policy` (zero inline JS), `HSTS`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, brute-force IP rate limiting (`429`), `0` Bandit High/Medium issues, and `0` `pip-audit` CVEs.
- **Portable Live Web Deployment:** Includes `Dockerfile`, `render.yaml` Blueprint, `Procfile`, `gunicorn`, and a `/health` endpoint for one-click deployment on Render, Railway, or Fly.io.
- **Activity History & Dashboard:** Tracks files encrypted, files decrypted, total data processed, and failed/blocked attempts with search and status filters.
- **Persistent Dark / Light Theme:** Per-user preferences saved in SQLite (`application_settings`).

---

## 4. Technology Stack

| Component | Technology |
| :--- | :--- |
| Programming Language | Python 3.10+ |
| Web Backend | Flask 3 |
| Cryptography Library | `cryptography` (AES-256-GCM, PBKDF2-HMAC-SHA256) |
| Database | SQLite + Flask-SQLAlchemy |
| Frontend | HTML5, CSS3, Bootstrap 5, Vanilla JavaScript |
| Testing | `pytest` |
| Version Control | Git & GitHub |

---

## 5. How Encryption & Decryption Work

### Encryption Flow (`encryption/encrypt.py`)
1. Accepts an input file and user password (rejecting empty passwords).
2. Generates a fresh 16-byte random **salt** and 12-byte random **base nonce**.
3. Derives a 256-bit AES key using **PBKDF2-HMAC-SHA256** (200,000 iterations).
4. Writes a binary container header (`AENC` magic bytes, version, iteration count, chunk size, salt, base nonce, and UTF-8 original filename).
5. Streams the file in 64 KiB chunks, deriving a unique nonce per chunk (`base_nonce XOR chunk_index`) and encrypting with `AESGCM` using `(header || chunk_index || is_final)` as AAD.
6. Atomically writes the `.enc` output file and deletes the temporary upload.

### Decryption Flow (`encryption/decrypt.py`)
1. Parses and validates the `AENC` header, format version, and KDF/chunk bounds.
2. Re-derives the 256-bit key using PBKDF2-HMAC-SHA256 and the header's salt.
3. Decrypts and verifies each chunk's 16-byte GCM authentication tag into a hidden temporary file.
4. If the password is wrong, any byte is modified, or the file is truncated, immediately deletes the temporary file and raises `AuthenticationError`.
5. Only after all chunks authenticate and EOF is confirmed does it atomically expose the restored original file.

---

## 6. Installation Instructions

### Prerequisites
- Python 3.10 or later
- Git

### Setup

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

Open your browser and navigate to `http://127.0.0.1:5000`.

---

## 7. Project Structure

```text
file-encryption-tool/
├── app.py                     # Main Flask application, routes, and auth
├── config.py                  # Configuration, upload limits, allowed extensions
├── requirements.txt           # Python dependencies
├── pytest.ini                 # Pytest configuration
│
├── encryption/
│   ├── __init__.py
│   ├── encrypt.py             # Chunked AES-256-GCM encryption & PBKDF2 KDF
│   └── decrypt.py             # Authenticated decryption & tamper verification
│
├── database/
│   ├── __init__.py
│   └── models.py              # SQLAlchemy models (users, file_operations, application_settings)
│
├── templates/
│   ├── base.html              # Shared layout, navbar, theme toggle
│   ├── index.html             # Security dashboard
│   ├── encrypt.html           # File encryption interface
│   ├── decrypt.html           # File decryption interface
│   ├── history.html           # Filterable operation audit log
│   ├── settings.html          # Per-user theme & output preferences
│   ├── login.html             # Sign-in page
│   └── register.html          # Account registration page
│
├── static/
│   ├── css/style.css          # Dark & Light theme design system
│   ├── js/script.js           # Drag-and-drop, strength meter, password generator
│   └── screenshots/           # Application screenshots
│
├── uploads/                   # Temporary staging (auto-cleaned after processing)
├── encrypted_files/           # Stored .enc output files
├── decrypted_files/           # Stored restored output files
├── instance/                  # Local SQLite database (gitignored)
│
├── tests/
│   ├── test_encryption.py     # Unit & route tests for encryption
│   └── test_decryption.py     # Unit & route tests for decryption & authorization
│
└── README.md
```

---

## 8. Screenshots

### Security Dashboard (Obsidian Dark Sidebar)
![CipherVault Dashboard](static/screenshots/dashboard.png)

### RSA-2048 + AES-256-GCM Hybrid Encryption Studio (`/rsa`)
![CipherVault RSA Hybrid](static/screenshots/rsa_hybrid.png)

### Zero-Knowledge Password Vault & Creative CipherQR (`/passwords`)
![CipherVault CipherQR](static/screenshots/passwords_cipherqr.png)

### Activity History (Swiss Editorial Light Mode)
![CipherVault History Light Mode](static/screenshots/history_light.png)

---

## 9. How to Use the Application

1. **Create an Account:** Visit `/register` to create your personal vault account.
2. **Encrypt a File:** Go to **Encrypt**, drag and drop a file (TXT, PDF, image, archive, etc.), enter a strong password (or click **Generate strong password**), and click **Encrypt file**. Download your `.enc` file immediately or later from **History**.
3. **Decrypt a File:** Go to **Decrypt**, upload a `.enc` file, enter the original password, and click **Decrypt and verify file** to restore the original document.
4. **Review History & Settings:** Filter past operations on **History** or switch between Dark and Light themes in the navbar or **Settings**.

---

## 10. Running the Security Test Suite

```bash
pytest -v
```

The automated test suite (`27` tests) verifies:
- Encrypting & decrypting TXT, PDF, image, empty (0-byte), and multi-megabyte chunked files
- Exact byte-for-byte restoration with the correct password
- Authentication failure and zero partial output files on wrong passwords
- Detection of modified ciphertext, truncated files, and appended trailing bytes
- Distinct ciphertexts when encrypting the same file twice (fresh salt & nonce)
- Rejection of unsupported file extensions and empty passwords
- Cross-user download isolation (`403 Forbidden`)
- Confirmation that encryption passwords are never persisted in SQLite

---

## 11. Security Considerations

- **Zero Password/Key Storage:** File encryption passwords and derived AES keys exist only in memory during the operation and are never written to SQLite or logs.
- **Hashed Login Credentials:** Account login passwords are stored exclusively as salted password hashes via `werkzeug.security`.
- **Path-Traversal Protection:** Filenames are sanitized with `secure_filename`, prefixed with random UUIDs, and verified with `os.path.commonpath` prior to serving downloads.
- **Per-User Authorization:** `/download/<id>` strictly enforces that the requesting user owns the operation record.
- **Temporary Upload Cleanup:** Raw plaintext uploads are deleted in `finally:` blocks immediately after encryption.

---

## 12. Live Web Deployment & Presentation Materials

### Deploy Live on Render (One-Click Blueprint)
1. Fork or connect `https://github.com/100Psycho007/file-encryption-tool` in [Render](https://render.com) → **New + → Blueprint**.
2. Render automatically detects `render.yaml` and `Dockerfile`, generates a secure `SECRET_KEY`, and exposes the app over HTTPS with `/health` monitoring.
3. *(Note: Free-tier containers use ephemeral local storage that resets on redeploy/sleep; attach a persistent disk or configure `DATABASE_URL` for long-term cloud persistence.)*

### Run Locally with Docker
```bash
docker build -t ciphervault .
docker run -p 5000:5000 -e SECRET_KEY=change-me ciphervault
```

### Presentation & Demo Video Script
- **Editable PowerPoint Deck:** `docs/CipherVault_Presentation.pptx` (10 slides with architecture, crypto format, embedded UI screenshots, and security testing summary)
- **Speaker Notes & Demo Video Script:** `docs/presentation_script.md`
- **Design Decisions Doc:** `docs/enhancements-design.md`

---

## 13. Future Enhancements

- Asymmetric RSA/ECDH key exchange for passwordless multi-recipient file sharing.
- Encrypted cloud storage synchronization (S3 / Google Drive).
- QR-code based secure key sharing for mobile companions.
- Argon2id key derivation option alongside PBKDF2-HMAC-SHA256.

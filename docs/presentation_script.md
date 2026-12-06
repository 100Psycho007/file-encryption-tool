# CipherVault — Presentation Speaker Notes & Demo Video Script

Use this script alongside `docs/CipherVault_Presentation.pptx` for your academic/internship presentation and your Step 10 demonstration video (~3–4 minutes).

---

## Slide-by-Slide Speaker Notes

### Slide 1 — Title: CipherVault
> "Hello everyone. Today I'm presenting **CipherVault**, a Python and Flask cybersecurity web application for authenticated file encryption, decryption, and zero-knowledge password management, built with AES-256-GCM, PBKDF2-HMAC-SHA256, and SQLite."

### Slide 2 — Problem Statement & Objectives
> "People routinely store sensitive PDFs, financial records, and backups on laptops or USB drives in plaintext. If a device is lost or accessed without authorization, those files are immediately exposed. CipherVault solves this by converting any supported file into an authenticated `.enc` container that can only be restored with the original password—while tracking every operation in an audit log."

### Slide 3 — System Architecture & Tech Stack
> "The application follows a four-layer architecture: a responsive Bootstrap 5 dark/light frontend, a Flask backend handling validation and multi-user authentication, a dedicated cryptography engine using Python's `cryptography` library alongside SQLite via Flask-SQLAlchemy, and isolated local or containerized file storage."

### Slide 4 — Cryptographic Design (AES-256-GCM + PBKDF2)
> "Rather than basic unauthenticated encryption, CipherVault uses **AES-256-GCM** in streaming 64 KiB chunks. Every encryption generates a fresh 16-byte random salt and 12-byte base nonce, derives a 256-bit key using 200,000 iterations of PBKDF2-HMAC-SHA256, and binds the container header, chunk sequence number, and final-chunk flag into GCM Additional Authenticated Data. If even a single bit is tampered with—or the wrong password is used—decryption fails immediately and deletes its temporary buffer so no partial output file is ever created."

### Slide 5 — Database Design & Zero-Knowledge Security
> "SQLite stores four tables: `users`, `file_operations`, `application_settings`, and `password_vault_entries`. Crucially, we never store plaintext file encryption passwords, Master Vault Passphrases, or raw cryptographic keys in the database. Login credentials use salted Werkzeug password hashes, and downloads enforce strict per-user authorization."

### Slide 6 & 7 — Redesigned UI, RSA Hybrid & Creative CipherQR
> "Here is the redesigned CipherVault interface with a clean 240px Obsidian Dark sidebar and Swiss Editorial Light mode. On `/rsa`, users generate 2048-bit RSA keypairs in memory—private keys never touch the server—and encrypt files into `.henc` containers for any recipient's public key. On `/passwords`, users can share keys via **CipherQR**—custom locally-rendered gradient QR art with a centered CipherVault shield emblem and 30% error correction."

### Slide 8 — Asymmetric RSA Hybrid & Zero-Knowledge Vault
> "In real-world systems like HTTPS and PGP, RSA and AES work together: AES-256-GCM encrypts large files at high speed, while RSA-OAEP-SHA256 wraps the random 32-byte AES session key so no shared password ever needs to be transmitted. Alongside this, the `/passwords` workspace provides a customizable password/passphrase generator and a zero-knowledge AES-256-GCM vault unlocked only by a separate Master Vault Passphrase."

### Slide 9 — Automated Security Testing
> "Security projects are only as strong as their verification. I wrote an automated `pytest` suite covering TXT, PDF, image, empty, and multi-megabyte chunked files, wrong-password rejection, flipped ciphertext bits, truncated and appended files, distinct outputs when encrypting the same file twice, cross-user `403` download isolation, and zero-knowledge vault tamper checks."

### Slide 10 — Deployment & Future Enhancements
> "Finally, CipherVault ships with a `Dockerfile`, `render.yaml` Blueprint, and `gunicorn` configuration so it deploys cleanly to Render, Railway, or Fly.io with one click. Future enhancements include asymmetric RSA key exchange for multi-recipient sharing and encrypted cloud storage sync. Thank you—I'm happy to take questions."

---

## Step 10 Demo Video Recording Checklist (2–3 Minutes)

1. **Start the app** (`python app.py`) and open `http://127.0.0.1:5000`.
2. **Sign in / Register** to show multi-user session isolation and the **Dashboard** stats.
3. **Encrypt a PDF or TXT file** on `/encrypt`:
   - Click **Generate strong password** (show the strength meter turning green).
   - Copy the password, upload a sample file, click **Encrypt file**, and download the `.enc` file.
4. **Demonstrate Tamper / Wrong Password Protection** on `/decrypt`:
   - Upload the `.enc` file with an **incorrect password** -> show the authentication error banner.
   - Retry with the **correct password** -> show successful verification and download the restored original file.
5. **Show `/rsa` (RSA-2048 Hybrid Encryption):**
   - Click **Generate RSA-2048 Keypair**, show the SHA-256 fingerprint, click **Fill Forms Below**, encrypt a file into `.henc`, and decrypt it with the Private Key.
6. **Show `/passwords` + Creative CipherQR:**
   - Generate a 5-word passphrase, click **Show as CipherQR**, switch between **Emerald Cyber**, **Cobalt Blueprint**, and **Stealth Gold**, save an entry with a Master Vault Passphrase, and click **Unlock**.
7. **Show `/history`, Theme Toggle & Easter Eggs:**
   - Toggle Dark/Light mode in the sidebar, press `Ctrl+K` for the Command Palette (or click the shield logo 5× / type `matrix` for Cipher Rain!), and run `pytest -v` (`27 passed`).

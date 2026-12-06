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

### Slide 6 & 7 — Live Application Interface
> "Here is the live web interface: the Dashboard displays real-time encryption statistics and recent activity; the Encryptor provides drag-and-drop uploads, a strength meter, and one-click strong password generation; the Decryptor verifies integrity before restoring the original filename; and the History view supports filtering and instant Dark/Light theme switching."

### Slide 8 — Zero-Knowledge Password Generator & Vault
> "Going beyond the base specification, I built a dedicated `/passwords` workspace. It generates customizable random passwords or Diceware-style passphrases with live Shannon entropy calculations, and lets users lock credentials into an encrypted vault using a separate Master Vault Passphrase—storing only AES-256-GCM ciphertext, salt, and nonce in SQLite."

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
5. **Show `/passwords`**:
   - Generate a 5-word passphrase, save an entry using a Master Vault Passphrase, then click **Unlock** to decrypt it in memory.
6. **Show `/history` & Theme Toggle**:
   - Toggle Dark/Light mode in the navbar and show the recorded Success/Failed audit trail.
7. **Run `pytest -v`** briefly in the terminal to show all automated security tests passing.

# CipherVault Enhancements Design

This document captures the locked design for adding three enhancements to CipherVault (`file-encryption-tool/`): a zero-knowledge AES-256-GCM Password Vault & Advanced Password Generator at `/passwords`, portable live web deployment (`Dockerfile`, `render.yaml`, `Procfile`, and `gunicorn`), and an editable PowerPoint presentation (`.pptx`) paired with a Markdown demo video speaker script (`docs/presentation_script.md`).

## Terms

- **Master Vault Passphrase**: A user-supplied secret used only in memory to derive the AES-256-GCM key for encrypting or unlocking saved password entries; never stored in SQLite. *Avoid: login password, plaintext key.*
- **CipherVault**: The Flask + AES-256-GCM file encryption and decryption web application built in `file-encryption-tool/`. *Avoid: the script.*

## Why

The user wants to extend the completed CipherVault internship project with a practical Password Generator and Password Manager from Section 12 (*Future Enhancements*), make the Flask web app deployable live on the web, and prepare the Section 11 presentation deck and Step 10 demonstration video script.

## Locked decisions

### Q1: Zero-knowledge AES-256-GCM Password Vault + Advanced Password Generator (`/passwords`)

**Decision:** **Option A** — Dedicated `/passwords` workspace with an advanced Password Generator (length, character sets, passphrase mode, entropy bits) PLUS a zero-knowledge AES-256-GCM Password Vault unlocked by a separate Master Vault Passphrase (only ciphertext + salt/nonce stored in SQLite).

| Option | User experience | Technical correctness | Risk | Cost |
| :--- | :--- | :--- | :--- | :--- |
| **A: Advanced Generator + Zero-knowledge AES-256-GCM Vault** | mixed | good | good | good |
| B: Advanced Generator only (no DB storage) | good | good | good | good |
| C: Vault unlocked by account login password | good | mixed | mixed | good |

**Why rejected options lost:**
- **Option B** avoids the extra passphrase UX step, but omits persistent credential storage requested by the user ("password manager or generator").
- **Option C** couples vault encryption to the account login password, which weakens isolation and forces full vault re-encryption whenever the user changes their login password.
- **Trade-off accepted for Option A:** Its weakest axis is user experience because users must remember their Master Vault Passphrase (it is never stored or recoverable by the server).

### Q2: Portable Live Web Deployment (`Dockerfile` + `render.yaml` + `gunicorn`)

**Decision:** **Option B** — Docker + Render Blueprint (`Dockerfile` + `render.yaml` + `gunicorn` + `Procfile`) so the same container deploys cleanly to Render, Railway, Fly.io, or any VPS.

| Option | User experience | Technical correctness | Risk | Cost |
| :--- | :--- | :--- | :--- | :--- |
| A: Render Blueprint only | good | good | mixed | good |
| **B: Docker + Render Blueprint + gunicorn** | good | good | good | good |
| C: PythonAnywhere WSGI + manual guide | mixed | good | mixed | good |

**Why rejected options lost:**
- **Option A** ties deployment configuration to Render's native buildpack.
- **Option C** requires manual console pulls rather than automated GitHub deployment.
- **Trade-off accepted for Option B:** Best on every axis; costs nothing extra at runtime while avoiding host lock-in.

## Routine choices

- **Q3 (Presentation format):** **Option C** — Generate both an editable PowerPoint deck (`docs/CipherVault_Presentation.pptx`) via `python-pptx` and a Markdown speaker notes & demo video script (`docs/presentation_script.md`).

## Verified facts

- The Google Doc (`Sections 1–13`) does not require live web hosting; local Flask + SQLite + GitHub fulfills the base specification, and cloud/web deployment is an optional enhancement.
- Existing `encryption/encrypt.py` already provides `derive_key` (PBKDF2-HMAC-SHA256, 200,000 iterations) and `AESGCM`, which can be reused cleanly for per-entry Password Vault encryption.

## Risks

- **Forgotten Master Vault Passphrase:** Because CipherVault never stores the Master Vault Passphrase, forgetting it makes previously saved vault entries unrecoverable by design. The UI will clearly communicate this zero-knowledge guarantee.
- **Ephemeral free-tier storage on Render:** Free Render containers reset local SQLite and uploaded files on redeploy/sleep; the README will document this clearly and note that attaching a persistent disk or `DATABASE_URL` resolves it for production use.

## Deferred

- None.

## Open threads

- None.

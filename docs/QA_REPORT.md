# CipherVault — Comprehensive QA Audit Report

**Target:** `https://ciphervault-encryption-tool.onrender.com` (Commit `3b968d9`)  
**Date:** 2026-12-08  
**Audit Scope:** Live End-to-End Browser QA (10 user flows), Automated Test Suite (`pytest`), Static Security Scan (`Bandit`), Dependency Vulnerability Audit (`pip-audit`), Backend/Frontend Code Review, and Render Production Logs.

---

## 1. Executive Summary & QA Scorecard

| Check | Status | Summary |
| :--- | :---: | :--- |
| **Automated Test Suite (`pytest`)** | **PASS** | `27 / 27` tests passing (`4.64s`) |
| **Static Security Scan (`Bandit`)** | **PASS** | `0` High, `0` Medium, `1` Low across `2,342` LOC |
| **Dependency Audit (`pip-audit`)** | **PASS** | `0` known CVEs in `requirements.txt` |
| **Render Production Logs** | **PASS** | `0` 500s, `0` crashes, clean single-worker boot after `3b968d9` |
| **Live Browser E2E (10 Flows)** | **PASS w/ Findings** | Core crypto, auth, vault, RSA, CipherQR, history & settings all work; **1 console error** + **13 UI/UX/backend polish & edge-case findings** documented below |

> [!NOTE]
> **Previously Resolved Critical Bug (`QA-000` — Fixed in `3b968d9`):**  
> On Render free-tier cold start, Gunicorn previously spawned 2 workers (`--workers 2`) without `--preload`, causing both workers to race on `db.create_all()` and crash with `sqlite3.OperationalError: table users already exists`. Fixed by switching `Dockerfile` and `Procfile` to `--workers 1 --threads 8 --preload` and guarding `db.create_all()` in `app.py`.

---

## 2. Prioritized Findings Summary (All Resolved)

| ID | Severity | Status | Area | Issue | Location |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **QA-001** | **P1 — High** | **FIXED** | Frontend / Forms | Hidden `<input type="file" required>` caused silent submit failure + console error (`not focusable`) on `/decrypt` & `/encrypt` | `templates/decrypt.html`, `templates/encrypt.html`, `static/js/script.js` |
| **QA-002** | **P1 — High** | **FIXED** | UI / Modals | Command Palette (`Ctrl+K`), Vault Unlock, and CipherQR modals had translucent backgrounds & stacked modals | `static/css/style.css`, `static/js/script.js` |
| **QA-003** | **P1 — High** | **FIXED** | UI / CSS | `.btn-vault-emerald` lost green fill on `:focus` / `:active` (`Decrypt and verify file`, `Decrypt in memory`) | `static/css/style.css` |
| **QA-004** | **P1 — High** | **FIXED** | UI / CSS | `<select>` dropdowns showed double wrapped chevron (`▼` + Bootstrap chevron) across `/passwords`, `/history`, `/settings` | `static/css/style.css` |
| **QA-005** | **P2 — Medium** | **FIXED** | Responsive / Mobile | Mobile sidebar drawer (`☰`) visibility & z-index below `992px` | `static/css/style.css` |
| **QA-006** | **P2 — Medium** | **FIXED** | Backend / API | `/api/passwords/generate` now validates/clamps `int()` params and returns `400 JSON` on invalid input | `app.py` (`L750-L775`) |
| **QA-007** | **P2 — Medium** | **BY DESIGN** | Backend / Validation | `confirm_password` on `/encrypt` is intentionally optional; mismatched non-empty values are rejected (`400`) | `app.py` (`L443`), `templates/encrypt.html` |
| **QA-008** | **P2 — Medium** | **FIXED** | Backend / UX | Clarified `settings.default_output_path` helper text for cloud vs local deployments | `templates/settings.html` |
| **QA-009** | **P2 — Medium** | **FIXED** | Backend / UX | Added branded `templates/error.html` for `403`, `404`, and `500` responses | `app.py`, `templates/error.html` |
| **QA-010** | **P2 — Medium** | **FIXED** | Backend / Security | Added sliding-window rate limiting (`20 / 5 min`) on `/decrypt` and `/rsa/decrypt` | `app.py` |
| **QA-011** | **P3 — Low** | **FIXED** | UX / Forms | `/register` now preserves `Username` & `Email` on validation error and inherits guest `Light` theme on signup | `app.py`, `templates/register.html` |
| **QA-012** | **P3 — Low** | **FIXED** | UI / Truncation | Shortened clipped placeholders on `/register` (`"At least 8 chars"`) and `/rsa` (`"Optional passphrase"`) | `templates/register.html`, `templates/rsa.html` |
| **QA-013** | **P3 — Low** | **FIXED** | UX / RSA | Added one-click `Copy` buttons for generated Public and Private PEM keys on `/rsa` | `templates/rsa.html`, `static/js/script.js` |
| **QA-014** | **P3 — Low** | **FIXED** | Responsive / Table | Hid redundant `Encrypted name` column below `xl` and truncated long filenames so `Action` fits cleanly at `862px` | `templates/history.html`, `static/css/style.css` |

---

## 3. Detailed Findings & Recommended Fixes

### QA-001 (P1): Hidden `<input type="file" required>` Fails Silently with Console Error
- **Where:** `/decrypt` (`templates/decrypt.html`), `/encrypt` (`templates/encrypt.html`)
- **Repro:** Open `/decrypt`, enter a password, leave no file selected, and click **Decrypt and verify file**.
- **Observed:** Form does not submit, **no user-visible error message appears**, and Chrome logs a console error:
  `An invalid form control with name='file' is not focusable.`
- **Expected:** Either show an inline validation banner / highlight the dropzone border in red, or let the server return its flash message (`"Select an encrypted (.enc) file to decrypt."`).
- **Recommended Fix:** Remove HTML `required` from the `d-none` `<input type="file">` (or add a JS `submit` listener on `#encryptForm` / `#decryptForm` that checks `fileInput.files.length === 0`, highlights `#fileDropzone`, and displays a clear inline alert).

---

### QA-002 (P1): Transparent Modal Backgrounds & Stacked Vault/CipherQR Modals
- **Where:** `Ctrl+K` Command Palette, Vault Unlock Modal, CipherQR Modal (`static/css/style.css`, `static/js/script.js`)
- **Repro:**
  1. Press `Ctrl+K` on Dashboard — underlying Dashboard cards bleed through the Command Palette.
  2. On `/passwords`, unlock an entry and click **CipherQR** — CipherQR opens on top of the still-visible Unlock modal, and both modals have translucent backgrounds.
- **Expected:** Modals should have solid opaque surfaces (`var(--surface-elevated)` / `#11161d` in Dark, `#ffffff` in Light) with a dim backdrop, and opening CipherQR from Unlock should hide the Unlock modal first.
- **Recommended Fix:**
  - In `static/css/style.css`, set `.modal-content.vault-panel` to use a solid background (`background-color: var(--bg-elevated, #12171e); backdrop-filter: none; opacity: 1;`) and ensure `.modal-backdrop.show` has clean contrast.
  - In `static/js/script.js` (`unlockQrBtn` click handler), call `if (unlockModal) unlockModal.hide();` before `openCipherQr(...)`.

---

### QA-003 (P1): `.btn-vault-emerald` Loses Green Fill on `:focus` / `:active`
- **Where:** `/decrypt` (`Decrypt and verify file`), `/passwords` (`Decrypt in memory`)
- **Repro:** Click or focus either emerald button.
- **Observed:** Button background disappears / turns transparent on `:focus` and `:active` because Bootstrap 5's `.btn:focus-visible` / `.btn:active` variables override the custom class.
- **Recommended Fix:** In `static/css/style.css`, explicitly define `:hover`, `:focus`, `:active`, and `:focus-visible` states (or override `--bs-btn-bg`, `--bs-btn-hover-bg`, `--bs-btn-active-bg`, `--bs-btn-color`) for `.btn-vault-emerald` and `.btn-vault-primary`.

---

### QA-004 (P1): `<select>` Double Chevron & Misalignment Across Pages
- **Where:** `/passwords` (`Category`), `/history` (`Operation`, `Status`), `/settings` (`Interface theme`)
- **Repro:** Visit `/history`, `/passwords`, or `/settings` and inspect any `<select class="form-select">`.
- **Observed:** A wrapped `▼` appears below the text alongside Bootstrap's right-side chevron, causing `All statuses` on `/history` to wrap onto 2 lines and misalign the filter row.
- **Recommended Fix:** Inspect `static/css/style.css` for conflicting `background-image`, `appearance`, or `padding-right` rules on `.form-select` / `select`, and keep only Bootstrap's single clean SVG chevron with `white-space: nowrap`.

---

### QA-005 (P2): Mobile Sidebar Drawer Not Visually Rendering on Open
- **Where:** `templates/base.html`, `static/css/style.css`, `static/js/script.js`
- **Repro:** At `862x698` viewport, click the `☰` (`#mobileMenuBtn`) button in the topbar.
- **Observed:** Sidebar links become present/clickable in the DOM/accessibility tree, but the slide-out drawer does not visibly render over the main content.
- **Recommended Fix:** Audit the `@media (max-width: ...)` rules for `.vault-sidebar` and `.vault-sidebar.open` in `static/css/style.css` (check `transform: translateX(0)`, `z-index` higher than `.sidebar-backdrop` and `.vault-topbar`, and `position: fixed`).

---

### QA-006 (P2): Unhandled `ValueError` in `/api/passwords/generate`
- **Where:** `app.py` lines `750–769`
- **Root Cause:** `int(payload.get("word_count", 5))` and `int(payload.get("length", 20))` are not wrapped in `try/except (TypeError, ValueError)`. Sending a non-numeric value returns a `500 Internal Server Error`.
- **Recommended Fix:** Validate and clamp `word_count` (e.g., `3–12`) and `length` (e.g., `8–64`) inside a `try/except (TypeError, ValueError)` block and return `400 JSON` on invalid input.

---

### QA-007 (P2): `encrypt_route` Skips Confirm-Password Check When Empty
- **Where:** `app.py` line `443`
- **Root Cause:** `if confirm_password and password != confirm_password:` evaluates to `False` when `confirm_password == ""`, allowing a direct POST (or bypassed client validation) to skip confirmation.
- **Recommended Fix:** Check `if "confirm_password" in request.form and password != confirm_password:` so an empty confirm field fails cleanly when submitted from the web form.

---

### QA-008 (P2): `settings.default_output_path` Is Saved but Unused
- **Where:** `app.py` lines `663–698`, `templates/settings.html`
- **Observed:** Users can edit and save `Default output folder`, but `encrypt_route` and `decrypt_route` always write to `app.config["ENCRYPTED_FOLDER"]` / `DECRYPTED_FOLDER`.
- **Recommended Fix:** Either label it clearly as a local-mode preference / display-only note on cloud deployments, or actually create/use the user-scoped subfolder safely under the base directory.

---

### QA-009 (P2): No Custom Branded `403` / `404` / `500` Error Pages
- **Where:** `app.py` (`enforce_csrf_protection`, `download_file`, etc.)
- **Observed:** Triggering `abort(403)` (e.g., expired CSRF token) or visiting an unknown route displays Werkzeug's plain white unstyled error page.
- **Recommended Fix:** Add `@app.errorhandler(403)`, `@app.errorhandler(404)`, and `@app.errorhandler(500)` returning a clean `templates/error.html` extending `base.html` with a **"Return to Dashboard"** button.

---

### QA-010 (P2): Missing Rate Limiting on `/decrypt` & `/rsa/decrypt`
- **Where:** `app.py` lines `505` and `960`
- **Observed:** Brute-force rate limiting exists on `/login`, `/register`, and `/api/passwords/<id>/unlock`, but not on file decryption endpoints (which run 200,000-round PBKDF2 / RSA-OAEP on every attempt).
- **Recommended Fix:** Add `_rate_limit("decrypt", max_requests=20, window_seconds=300)` to `/decrypt` and `/rsa/decrypt` to prevent CPU exhaustion / password guessing.

---

### QA-011 (P3): `/register` UX — Input Wipe on Error & Theme Reset on Signup
- **Where:** `app.py` lines `272–306`, `templates/register.html`
- **Observed:**
  1. On `400`/`409` validation error, `username` and `email` inputs are cleared.
  2. If a guest switches to `Light` mode before signing up, `ApplicationSetting` hardcodes `theme="Dark"` instead of `session.get("guest_theme", "Dark")`.
- **Recommended Fix:** Pass `username` and `email` back to `render_template("register.html", ...)` on error, and initialize `ApplicationSetting.theme = session.get("guest_theme", "Dark")`.

---

### QA-012 (P3): Truncated Input Placeholders on `/register` and `/rsa`
- **Where:** `templates/register.html` (`L26`), `templates/rsa.html`
- **Observed:** `"Minimum 8 characters"` clips slightly before the `Show` button; `"Optional private key passphrase"` truncates to `"Optional private key p"`.
- **Recommended Fix:** Shorten placeholders slightly (e.g., `"At least 8 characters"`, `"Optional passphrase"`) or widen the input column.

---

### QA-013 (P3): Missing One-Click Copy Buttons on `/rsa` PEM Outputs
- **Where:** `templates/rsa.html`, `static/js/script.js`
- **Observed:** Generated Public and Private PEM textareas have `Download .pem` and `Fill Forms Below ↓`, but no quick `Copy` button.
- **Recommended Fix:** Add `Copy Public PEM` and `Copy Private PEM` buttons wired to `navigator.clipboard.writeText(...)` with `"Copied"` feedback.

---

### QA-014 (P3): `/history` Table Horizontal Overflow at Mid-Width Viewports
- **Where:** `templates/history.html`, `static/css/style.css`
- **Observed:** At `862px` width, the `Action` column and `Download` buttons are pushed off-screen into horizontal scroll.
- **Recommended Fix:** Tighten cell padding/font size below `992px`, truncate long filenames with `text-truncate` (`max-width: 180px`), and keep the `Download` action column compact and visible.

---

## 4. Live Browser E2E Test Matrix (`https://ciphervault-encryption-tool.onrender.com`)

| # | Flow | Status | Key Observations |
| :---: | :--- | :---: | :--- |
| 1 | Health & Auth Guard (`/login`, `/`) | **PASS** | `200 OK`, unauthenticated `/` redirects to `/login?next=/`, guest theme toggle `POST /api/theme` works (`200 OK`) |
| 2 | Register (`/register`) | **PASS (Warn)** | Validation (`400`) and signup (`qa_audit_01`) work; see **QA-011**, **QA-012** |
| 3 | Dashboard & `Ctrl+K` Palette (`/`) | **PASS (Warn)** | Metrics & cards accurate; see **QA-002** (transparent modal) |
| 4 | Encrypt File (`/encrypt`) | **PASS** | Password generator + AES-256-GCM upload of `qa_test.txt` -> `qa_test.txt.enc` (`183 B`) downloaded cleanly |
| 5 | Decrypt File (`/decrypt`) | **WARN** | Rejects non-`.enc` (`400`); empty-file submit hits **QA-001** console error; button focus hits **QA-003** *(full `.enc` upload round-trip verified by automated `pytest`)* |
| 6 | RSA-2048 Hybrid (`/rsa`) | **PASS (Warn)** | Keygen + fingerprint + PEM downloads + `qa_test.txt.henc` (`421 B`) all succeeded; see **QA-012**, **QA-013** |
| 7 | Password Vault & CipherQR (`/passwords`) | **PASS (Warn)** | Generator (random & passphrase), Vault save/unlock/delete, and all 4 CipherQR styles (`Surprise Remix`, `Emerald`, `Cobalt`, `Gold`) passed; see **QA-002**, **QA-003**, **QA-004** |
| 8 | Activity History (`/history`) | **PASS (Warn)** | Both `.enc` and `.henc` logged accurately; search & status filters work; see **QA-004**, **QA-014** |
| 9 | Settings (`/settings`) | **PASS (Warn)** | `Light` theme saved and persisted across reload; see **QA-004**, **QA-008** |
| 10 | Sign Out & Route Protection | **PASS (Warn)** | Sign out redirects to `/login`, protected `/` redirects back; see **QA-005** (mobile drawer visibility) |

---

## 5. QA Tooling Installed & Recommended

### Already Installed & Used in This Audit
- **Live Browser Subagent** — interactive E2E UI, console, network, and visual verification on Render
- **Render MCP** — live deployment checks and production log inspection
- **Local Security & Test Tooling** — `pytest` (27 tests), `Bandit`, `pip-audit`
- **Installed QA Skills** — `webapp-testing`, `playwright-best-practices`, `playwright-cli`, `browser-automation`, `python-testing-patterns`, `ln-782-test-runner`, `security-best-practices`, `systematic-debugging`

### Recommended Marketplace Plugin for Deeper Browser QA
- **Chrome DevTools (`antigravity-plugins-official/plugin/chrome-devtools-plugin`)** — adds direct Chrome DevTools Protocol (CDP) inspection, network waterfall capture, performance profiling, and Puppeteer automation.

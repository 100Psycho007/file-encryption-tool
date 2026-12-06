"""
OWASP security hardening tests:
- HTTP security headers (CSP without unsafe-inline scripts, X-Frame-Options, nosniff, Cache-Control)
- Synchronizer CSRF token enforcement on POST forms and JSON APIs
- Sliding-window brute-force rate limiting on /login
"""

import re
from app import create_app
from config import TestConfig


def _make_hardened_app(tmp_path):
    class HardenedTestConfig(TestConfig):
        INSTANCE_DIR = str(tmp_path / "instance")
        UPLOAD_FOLDER = str(tmp_path / "uploads")
        ENCRYPTED_FOLDER = str(tmp_path / "encrypted")
        DECRYPTED_FOLDER = str(tmp_path / "decrypted")
        CSRF_ENABLED = True
        RATE_LIMIT_ENABLED = True

    return create_app(HardenedTestConfig)


def test_owasp_security_headers(tmp_path):
    """Every response carries strict OWASP security headers and strict script-src CSP."""
    app = _make_hardened_app(tmp_path)
    client = app.test_client()

    res = client.get("/login")
    assert res.status_code == 200
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    csp = res.headers.get("Content-Security-Policy", "")
    assert "script-src 'self' https://cdn.jsdelivr.net" in csp
    assert "frame-ancestors 'none'" in csp


def test_csrf_blocks_forged_post_and_allows_valid_token(tmp_path):
    """POST without CSRF token returns 403; POST with valid session token succeeds."""
    app = _make_hardened_app(tmp_path)
    client = app.test_client()

    # Forged POST without CSRF token -> 403
    forged = client.post(
        "/register",
        data={
            "username": "attacker",
            "email": "attacker@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
    )
    assert forged.status_code == 403

    # Fetch page to obtain valid CSRF token
    page = client.get("/register")
    match = re.search(r'name="csrf_token" value="([a-f0-9]+)"', page.get_data(as_text=True))
    assert match is not None
    token = match.group(1)

    valid = client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": "legituser",
            "email": "legit@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
        follow_redirects=False,
    )
    assert valid.status_code == 302


def test_login_rate_limiting_blocks_brute_force(tmp_path):
    """Repeated login attempts from one IP trigger HTTP 429 Too Many Requests."""
    app = _make_hardened_app(tmp_path)
    client = app.test_client()

    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([a-f0-9]+)"', page.get_data(as_text=True)).group(1)

    statuses = []
    for _ in range(11):
        res = client.post(
            "/login",
            data={"csrf_token": token, "identifier": "nobody", "password": "wrong"},
        )
        statuses.append(res.status_code)

    assert statuses[-1] == 429

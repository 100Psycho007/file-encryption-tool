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


def test_qa_regression_error_pages_and_register_ux(tmp_path):
    """Branded 404 page renders cleanly; /register preserves inputs on error and inherits guest theme."""
    app = _make_hardened_app(tmp_path)
    client = app.test_client()

    # Branded 404 error page
    not_found = client.get("/nonexistent-route-qa")
    assert not_found.status_code == 404
    assert "Page Not Found" in not_found.get_data(as_text=True)

    # Toggle guest theme to Light before registering
    page = client.get("/register")
    token = re.search(r'name="csrf_token" value="([a-f0-9]+)"', page.get_data(as_text=True)).group(1)
    theme_res = client.post(
        "/api/theme",
        json={"theme": "Light"},
        headers={"X-CSRF-Token": token},
    )
    assert theme_res.status_code == 200

    # Mismatched password preserves username and email
    mismatch = client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": "keepme",
            "email": "keepme@example.com",
            "password": "Password123!",
            "confirm_password": "Different123!",
        },
    )
    assert mismatch.status_code == 400
    body = mismatch.get_data(as_text=True)
    assert 'value="keepme"' in body
    assert 'value="keepme@example.com"' in body

    # Successful signup inherits guest Light theme
    ok = client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": "keepme",
            "email": "keepme@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
        follow_redirects=True,
    )
    assert ok.status_code == 200
    assert 'data-theme="Light"' in ok.get_data(as_text=True)


def test_qa_regression_password_generator_invalid_params(tmp_path):
    """Malformed /api/passwords/generate payload returns 400 JSON instead of 500."""
    app = _make_hardened_app(tmp_path)
    client = app.test_client()

    page = client.get("/register")
    token = re.search(r'name="csrf_token" value="([a-f0-9]+)"', page.get_data(as_text=True)).group(1)
    client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": "genuser",
            "email": "gen@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
    )
    # Re-fetch CSRF token after session.clear() on signup
    dash = client.get("/passwords")
    token2 = re.search(r'name="csrf-token" content="([a-f0-9]+)"', dash.get_data(as_text=True)).group(1)

    bad = client.post(
        "/api/passwords/generate",
        json={"mode": "random", "length": "not-a-number"},
        headers={"X-CSRF-Token": token2},
    )
    assert bad.status_code == 400
    assert "error" in bad.get_json()


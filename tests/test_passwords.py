"""
Tests for the customizable Password / Passphrase Generator, Zero-Knowledge
AES-256-GCM Password Vault (/passwords), and /health deployment endpoint.
"""

import pytest

from app import create_app
from config import TestConfig
from database.models import PasswordVaultEntry, db
from encryption import (
    AuthenticationError,
    decrypt_vault_payload,
    encrypt_vault_payload,
    generate_custom_password,
    generate_passphrase,
)


@pytest.fixture
def vault_app(tmp_path):
    """Isolated Flask app for Password Vault testing."""
    class LocalTestConfig(TestConfig):
        INSTANCE_DIR = str(tmp_path / "instance")
        UPLOAD_FOLDER = str(tmp_path / "uploads")
        ENCRYPTED_FOLDER = str(tmp_path / "encrypted")
        DECRYPTED_FOLDER = str(tmp_path / "decrypted")

    return create_app(LocalTestConfig)


def test_custom_password_and_passphrase_generators():
    """Verify random password and Diceware passphrase generators + entropy."""
    res_pw = generate_custom_password(
        length=24,
        use_upper=True,
        use_lower=True,
        use_digits=True,
        use_symbols=True,
        exclude_ambiguous=True,
    )
    assert len(res_pw["password"]) == 24
    assert res_pw["entropy_bits"] > 100
    assert res_pw["strength"] == "Very Strong"
    for ch in "Il1O0":
        assert ch not in res_pw["password"]

    res_pp = generate_passphrase(word_count=5, separator="-", capitalize=True, include_number=True)
    parts = res_pp["password"].split("-")
    assert len(parts) == 6  # 5 words + 3-digit number
    assert res_pp["entropy_bits"] > 40


def test_vault_payload_crypto_and_tamper_detection():
    """AES-256-GCM vault payload encrypts, decrypts, and rejects wrong passphrase or tampering."""
    enc = encrypt_vault_payload(
        secret_password="SuperSecretFileKey#99",
        notes="Used for tax_2026.pdf.enc",
        master_passphrase="MyMasterVaultPass!2026",
        aad_context="vault:1:Tax PDF",
    )
    assert "SuperSecretFileKey" not in enc["ciphertext_b64"]

    dec = decrypt_vault_payload(
        ciphertext_b64=enc["ciphertext_b64"],
        salt_b64=enc["salt_b64"],
        nonce_b64=enc["nonce_b64"],
        master_passphrase="MyMasterVaultPass!2026",
        aad_context="vault:1:Tax PDF",
        iterations=enc["iterations"],
    )
    assert dec["secret"] == "SuperSecretFileKey#99"
    assert dec["notes"] == "Used for tax_2026.pdf.enc"

    # Wrong master passphrase fails
    with pytest.raises(AuthenticationError):
        decrypt_vault_payload(
            ciphertext_b64=enc["ciphertext_b64"],
            salt_b64=enc["salt_b64"],
            nonce_b64=enc["nonce_b64"],
            master_passphrase="WrongMasterPass!",
            aad_context="vault:1:Tax PDF",
            iterations=enc["iterations"],
        )

    # Mismatched AAD context fails
    with pytest.raises(AuthenticationError):
        decrypt_vault_payload(
            ciphertext_b64=enc["ciphertext_b64"],
            salt_b64=enc["salt_b64"],
            nonce_b64=enc["nonce_b64"],
            master_passphrase="MyMasterVaultPass!2026",
            aad_context="vault:2:Tax PDF",
            iterations=enc["iterations"],
        )


def test_web_password_vault_zero_knowledge_and_isolation(vault_app):
    """Web /passwords flow stores only ciphertext and blocks cross-user unlock."""
    app = vault_app
    client_a = app.test_client()
    client_b = app.test_client()

    # Health check for Docker / Render
    health = client_a.get("/health")
    assert health.status_code == 200
    assert health.get_json() == {"status": "ok"}

    # Register two users
    client_a.post(
        "/register",
        data={
            "username": "vault_a",
            "email": "va@example.com",
            "password": "LoginPassA123!",
            "confirm_password": "LoginPassA123!",
        },
    )
    client_b.post(
        "/register",
        data={
            "username": "vault_b",
            "email": "vb@example.com",
            "password": "LoginPassB123!",
            "confirm_password": "LoginPassB123!",
        },
    )

    # Generate via JSON API
    gen_res = client_a.post(
        "/api/passwords/generate",
        json={"mode": "passphrase", "word_count": 4},
    )
    assert gen_res.status_code == 200
    generated_secret = gen_res.get_json()["password"]

    # Save encrypted entry
    master = "MasterVaultKey!2026"
    save_res = client_a.post(
        "/passwords/save",
        data={
            "label": "Backup Archive Key",
            "category": "File Key",
            "username_hint": "backup.zip.enc",
            "secret_password": generated_secret,
            "notes": "USB drive copy",
            "master_passphrase": master,
        },
        follow_redirects=True,
    )
    assert save_res.status_code == 200
    assert b"Backup Archive Key" in save_res.data

    with app.app_context():
        entry = PasswordVaultEntry.query.first()
        assert entry is not None
        entry_id = entry.id
        # Neither plaintext secret nor master passphrase may appear in DB
        assert generated_secret not in entry.ciphertext_b64
        assert master not in repr(entry.__dict__)

    # User B cannot unlock User A's vault entry -> 403
    forbidden = client_b.post(
        f"/api/passwords/{entry_id}/unlock",
        json={"master_passphrase": master},
    )
    assert forbidden.status_code == 403

    # User A with wrong master passphrase -> 401
    wrong = client_a.post(
        f"/api/passwords/{entry_id}/unlock",
        json={"master_passphrase": "NotTheRightMaster"},
    )
    assert wrong.status_code == 401

    # User A with correct master passphrase -> 200 & exact secret restored
    unlocked = client_a.post(
        f"/api/passwords/{entry_id}/unlock",
        json={"master_passphrase": master},
    )
    assert unlocked.status_code == 200
    assert unlocked.get_json()["secret"] == generated_secret
    assert unlocked.get_json()["notes"] == "USB drive copy"

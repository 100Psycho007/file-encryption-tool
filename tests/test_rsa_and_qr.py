"""
Tests for RSA-2048 + AES-256-GCM Hybrid Encryption (.henc) and
Creative Branded CipherQR key-sharing PNG generation.
"""

import io
import os
import pytest

from app import create_app
from config import TestConfig
from database.models import FileOperation
from encryption import (
    AuthenticationError,
    generate_rsa_keypair,
    render_creative_qr_png,
    rsa_hybrid_decrypt_file,
    rsa_hybrid_encrypt_file,
)


@pytest.fixture
def rsa_app(tmp_path):
    class LocalTestConfig(TestConfig):
        INSTANCE_DIR = str(tmp_path / "instance")
        UPLOAD_FOLDER = str(tmp_path / "uploads")
        ENCRYPTED_FOLDER = str(tmp_path / "encrypted")
        DECRYPTED_FOLDER = str(tmp_path / "decrypted")

    return create_app(LocalTestConfig)


def test_rsa_hybrid_encrypt_decrypt_and_tamper_protection(tmp_path):
    """RSA-2048 + AES-256-GCM roundtrip restores bytes and blocks wrong keys or tampering."""
    alice = generate_rsa_keypair(passphrase="AliceKeyPass!2026")
    bob = generate_rsa_keypair()

    src = tmp_path / "confidential.pdf"
    enc = tmp_path / "confidential.pdf.henc"
    dec = tmp_path / "restored_confidential.pdf"
    payload = b"%PDF-1.7\n" + os.urandom(140_000) + b"\n%%EOF"
    src.write_bytes(payload)

    meta = rsa_hybrid_encrypt_file(str(src), str(enc), alice["public_pem"])
    assert meta["algorithm"] == "RSA-2048 + AES-256-GCM"
    assert enc.read_bytes().startswith(b"HENC")

    # Wrong recipient's private key fails cleanly with no partial file
    with pytest.raises(AuthenticationError):
        rsa_hybrid_decrypt_file(str(enc), str(dec), bob["private_pem"])
    assert not dec.exists()

    # Correct private key + passphrase restores exact bytes
    dec_meta = rsa_hybrid_decrypt_file(
        str(enc), str(dec), alice["private_pem"], passphrase="AliceKeyPass!2026"
    )
    assert dec.read_bytes() == payload
    assert dec_meta["original_filename"] == "confidential.pdf"

    # Tampered ciphertext fails authentication
    tampered = bytearray(enc.read_bytes())
    tampered[-8] ^= 0xFF
    enc.write_bytes(bytes(tampered))
    dec2 = tmp_path / "tampered_out.pdf"
    with pytest.raises(AuthenticationError):
        rsa_hybrid_decrypt_file(
            str(enc), str(dec2), alice["private_pem"], passphrase="AliceKeyPass!2026"
        )
    assert not dec2.exists()


def test_creative_qr_styles_and_generative_remix():
    """All fixed themes AND procedural Surprise Remix render valid, diverse PNGs."""
    for style in ("emerald", "cobalt", "gold"):
        png_bytes, name, _cap = render_creative_qr_png(
            data="StrongKey!2026#CipherVault",
            style_key=style,
            caption="CIPHERVAULT TEST KEY",
        )
        assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
        assert len(png_bytes) > 2000
        assert name

    # Procedural remix produces varied creative outputs across multiple calls
    remixes = {
        render_creative_qr_png(data="SameKey!2026", style_key="remix")[0]
        for _ in range(4)
    }
    assert len(remixes) >= 2


def test_web_rsa_and_qr_routes(rsa_app):
    """End-to-end Flask test for /api/rsa/generate-keys, /rsa/encrypt, /rsa/decrypt, /api/qr/render."""
    app = rsa_app
    client = app.test_client()

    client.post(
        "/register",
        data={
            "username": "rsa_user",
            "email": "rsa@example.com",
            "password": "StrongLogin123!",
            "confirm_password": "StrongLogin123!",
        },
    )

    # 1. Generate keypair via API
    key_res = client.post("/api/rsa/generate-keys", json={"passphrase": ""})
    assert key_res.status_code == 200
    keys = key_res.get_json()
    assert "BEGIN PUBLIC KEY" in keys["public_pem"]

    # 2. Render CipherQR via API
    qr_res = client.post(
        "/api/qr/render",
        json={"data": keys["public_pem"], "style": "gold", "caption": "RSA PUBLIC KEY"},
    )
    assert qr_res.status_code == 200
    assert qr_res.get_json()["data_uri"].startswith("data:image/png;base64,")

    # 3. Hybrid encrypt + download + decrypt
    content = b"Zero-password RSA hybrid payload!"
    enc_res = client.post(
        "/rsa/encrypt",
        data={
            "file": (io.BytesIO(content), "memo.txt"),
            "public_pem": keys["public_pem"],
        },
        content_type="multipart/form-data",
    )
    assert enc_res.status_code == 200

    with app.app_context():
        op = FileOperation.query.filter_by(algorithm="RSA-2048 + AES-256-GCM").first()
        op_id = op.id

    henc_bytes = client.get(f"/download/{op_id}").data
    dec_res = client.post(
        "/rsa/decrypt",
        data={
            "file": (io.BytesIO(henc_bytes), "memo.txt.henc"),
            "private_pem": keys["private_pem"],
        },
        content_type="multipart/form-data",
    )
    assert dec_res.status_code == 200

    with app.app_context():
        dec_op = FileOperation.query.filter_by(
            operation_type="Decrypt", algorithm="RSA-2048 + AES-256-GCM"
        ).first()
        dec_id = dec_op.id

    assert client.get(f"/download/{dec_id}").data == content

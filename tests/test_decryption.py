"""
Security and functional tests for file decryption, tamper detection,
and multi-user download authorization.

Covers required scenarios from Project Documentation Step 9:
- Decrypt TXT, PDF, image, empty, and large multi-chunk files with correct password
- Decrypt with incorrect password -> AuthenticationError, no partial output file
- Decrypt modified ciphertext / truncated file / trailing bytes -> AuthenticationError
- Unsupported file format rejected
- Cross-user download blocked with HTTP 403
"""

import io
import os
import pytest

from app import create_app
from config import TestConfig
from database.models import FileOperation
from encryption import (
    AuthenticationError,
    DecryptionError,
    InvalidFileFormatError,
    decrypt_file,
    encrypt_file,
)


@pytest.fixture
def two_user_app(tmp_path):
    """Create an isolated Flask test app for testing web decryption & authorization."""
    class LocalTestConfig(TestConfig):
        INSTANCE_DIR = str(tmp_path / "instance")
        UPLOAD_FOLDER = str(tmp_path / "uploads")
        ENCRYPTED_FOLDER = str(tmp_path / "encrypted")
        DECRYPTED_FOLDER = str(tmp_path / "decrypted")

    app = create_app(LocalTestConfig)
    return app


def test_decrypt_restores_exact_bytes_for_txt_pdf_image(tmp_path):
    """Correct password restores TXT, PDF, and image files byte-for-byte."""
    samples = [
        ("notes.txt", b"Hello AES-256-GCM!\nLine 2\n"),
        ("doc.pdf", b"%PDF-1.7\n" + os.urandom(2048) + b"\n%%EOF"),
        ("pic.jpg", b"\xff\xd8\xff\xe0" + os.urandom(8192) + b"\xff\xd9"),
    ]
    password = "CorrectHorseBatteryStaple!2026"

    for name, content in samples:
        src = tmp_path / name
        enc = tmp_path / f"{name}.enc"
        dec = tmp_path / f"restored_{name}"
        src.write_bytes(content)

        encrypt_file(str(src), str(enc), password)
        meta = decrypt_file(str(enc), str(dec), password)

        assert dec.read_bytes() == content
        assert meta["original_filename"] == name
        assert meta["plaintext_size"] == len(content)


def test_decrypt_empty_file(tmp_path):
    """Empty (0-byte) encrypted files decrypt cleanly back to 0 bytes."""
    src = tmp_path / "blank.txt"
    enc = tmp_path / "blank.txt.enc"
    dec = tmp_path / "restored_blank.txt"
    src.write_bytes(b"")

    encrypt_file(str(src), str(enc), "ZeroBytePass!1")
    meta = decrypt_file(str(enc), str(dec), "ZeroBytePass!1")

    assert dec.is_file()
    assert dec.read_bytes() == b""
    assert meta["plaintext_size"] == 0


def test_decrypt_large_multi_chunk_file(tmp_path):
    """Multi-megabyte chunked files decrypt back to identical original bytes."""
    src = tmp_path / "dataset.csv"
    enc = tmp_path / "dataset.csv.enc"
    dec = tmp_path / "restored_dataset.csv"
    payload = os.urandom(3 * 1024 * 1024 + 511)
    src.write_bytes(payload)

    encrypt_file(str(src), str(enc), "BigChunkPass!77")
    decrypt_file(str(enc), str(dec), "BigChunkPass!77")

    assert dec.read_bytes() == payload


def test_decrypt_incorrect_password_no_partial_file(tmp_path):
    """Wrong password raises AuthenticationError and creates NO output file."""
    src = tmp_path / "private.txt"
    enc = tmp_path / "private.txt.enc"
    dec = tmp_path / "should_not_exist.txt"
    src.write_bytes(b"Confidential financial data" * 5000)

    encrypt_file(str(src), str(enc), "RightPassword!1")

    with pytest.raises(AuthenticationError):
        decrypt_file(str(enc), str(dec), "WrongPassword!2")

    assert not dec.exists()
    # Ensure no leftover temp files remain
    assert not list(tmp_path.glob("should_not_exist.txt.tmp.*"))


def test_decrypt_modified_ciphertext_fails_authentication(tmp_path):
    """Flipping a single bit in ciphertext triggers GCM AuthenticationError."""
    src = tmp_path / "contract.pdf"
    enc = tmp_path / "contract.pdf.enc"
    dec = tmp_path / "restored_contract.pdf"
    src.write_bytes(b"Signed legal agreement content.")

    encrypt_file(str(src), str(enc), "IntegrityPass!9")

    tampered = bytearray(enc.read_bytes())
    tampered[-10] ^= 0x01  # Flip 1 bit inside ciphertext/tag
    enc.write_bytes(bytes(tampered))

    with pytest.raises(AuthenticationError):
        decrypt_file(str(enc), str(dec), "IntegrityPass!9")

    assert not dec.exists()


def test_decrypt_truncated_and_trailing_bytes_fail(tmp_path):
    """Truncating or appending bytes to a valid .enc file fails authentication."""
    src = tmp_path / "multi.txt"
    enc = tmp_path / "multi.txt.enc"
    dec = tmp_path / "restored_multi.txt"
    src.write_bytes(os.urandom(150_000))  # 3 chunks

    encrypt_file(str(src), str(enc), "ChunkGuard!2026")
    valid_bytes = enc.read_bytes()

    # Case 1: Truncated ciphertext
    trunc = tmp_path / "trunc.enc"
    trunc.write_bytes(valid_bytes[:-20])
    with pytest.raises(AuthenticationError):
        decrypt_file(str(trunc), str(dec), "ChunkGuard!2026")
    assert not dec.exists()

    # Case 2: Trailing unauthenticated bytes appended
    trailing = tmp_path / "trailing.enc"
    trailing.write_bytes(valid_bytes + b"EXTRA")
    with pytest.raises(AuthenticationError):
        decrypt_file(str(trailing), str(dec), "ChunkGuard!2026")
    assert not dec.exists()


def test_decrypt_invalid_format_and_empty_password(tmp_path):
    """Non-AENC files and empty passwords are rejected cleanly."""
    fake = tmp_path / "fake.enc"
    dec = tmp_path / "out.txt"
    fake.write_bytes(b"This is definitely not an encrypted file.")

    with pytest.raises(InvalidFileFormatError):
        decrypt_file(str(fake), str(dec), "SomePassword!1")

    with pytest.raises(DecryptionError):
        decrypt_file(str(fake), str(dec), "")

    assert not dec.exists()


def test_web_roundtrip_and_cross_user_download_blocked(two_user_app):
    """End-to-end web encrypt -> download -> decrypt, plus 403 for another user."""
    app = two_user_app
    client_a = app.test_client()
    client_b = app.test_client()

    # Register User A
    client_a.post(
        "/register",
        data={
            "username": "user_a",
            "email": "a@example.com",
            "password": "UserAPass123!",
            "confirm_password": "UserAPass123!",
        },
    )

    # Register User B
    client_b.post(
        "/register",
        data={
            "username": "user_b",
            "email": "b@example.com",
            "password": "UserBPass123!",
            "confirm_password": "UserBPass123!",
        },
    )

    # User A encrypts a file
    original_data = b"Private salary sheet for User A"
    enc_res = client_a.post(
        "/encrypt",
        data={
            "file": (io.BytesIO(original_data), "salary.txt"),
            "password": "FileSecret#2026",
        },
        content_type="multipart/form-data",
    )
    assert enc_res.status_code == 200

    with app.app_context():
        op = FileOperation.query.filter_by(operation_type="Encrypt").first()
        op_id = op.id

    # User B must be blocked (403) from downloading User A's file
    forbidden = client_b.get(f"/download/{op_id}")
    assert forbidden.status_code == 403

    # User A downloads the .enc file
    dl_enc = client_a.get(f"/download/{op_id}")
    assert dl_enc.status_code == 200
    enc_bytes = dl_enc.data
    assert b"Private salary" not in enc_bytes

    # User A tries decrypting with wrong password -> 400
    bad_dec = client_a.post(
        "/decrypt",
        data={
            "file": (io.BytesIO(enc_bytes), "salary.txt.enc"),
            "password": "WrongPassword!",
        },
        content_type="multipart/form-data",
    )
    assert bad_dec.status_code == 400

    # User A decrypts with correct password -> 200 & exact content restored
    good_dec = client_a.post(
        "/decrypt",
        data={
            "file": (io.BytesIO(enc_bytes), "salary.txt.enc"),
            "password": "FileSecret#2026",
        },
        content_type="multipart/form-data",
    )
    assert good_dec.status_code == 200

    with app.app_context():
        dec_op = FileOperation.query.filter_by(
            operation_type="Decrypt", operation_status="Success"
        ).first()
        dec_id = dec_op.id

    dl_dec = client_a.get(f"/download/{dec_id}")
    assert dl_dec.status_code == 200
    assert dl_dec.data == original_data

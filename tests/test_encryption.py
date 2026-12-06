"""
Security and functional tests for file encryption (unit + Flask route tests).

Covers required scenarios from Project Documentation Step 9:
- Encrypt TXT, PDF, and image files
- Empty file encryption
- Empty password rejection
- Encrypting the same file twice produces distinct ciphertexts (fresh salt/nonce)
- Very large multi-chunk file encryption
- Unsupported file type rejection via Flask route
- Strong password generator validation
"""

import io
import os
import pytest

from app import create_app
from config import TestConfig
from database.models import FileOperation, User, db
from encryption import (
    EncryptionError,
    encrypt_file,
    generate_strong_password,
    inspect_encrypted_header,
)


@pytest.fixture
def app_client(tmp_path):
    """Create an isolated Flask test app with temporary storage directories."""
    class LocalTestConfig(TestConfig):
        INSTANCE_DIR = str(tmp_path / "instance")
        UPLOAD_FOLDER = str(tmp_path / "uploads")
        ENCRYPTED_FOLDER = str(tmp_path / "encrypted")
        DECRYPTED_FOLDER = str(tmp_path / "decrypted")

    app = create_app(LocalTestConfig)
    with app.test_client() as client:
        # Register and authenticate a test user
        res = client.post(
            "/register",
            data={
                "username": "alice",
                "email": "alice@example.com",
                "password": "AccountPassword123!",
                "confirm_password": "AccountPassword123!",
            },
            follow_redirects=True,
        )
        assert res.status_code == 200
        yield app, client


def test_encrypt_txt_file(tmp_path):
    """Encrypting a TXT file produces a valid unreadable .enc container."""
    src = tmp_path / "student_record.txt"
    dst = tmp_path / "student_record.txt.enc"
    plaintext = b"Student Name: Rahul\nRoll Number: 101\n"
    src.write_bytes(plaintext)

    meta = encrypt_file(str(src), str(dst), "StrongPass!2026")
    assert dst.is_file()
    assert meta["algorithm"] == "AES-256-GCM"
    assert meta["plaintext_size"] == len(plaintext)

    ciphertext = dst.read_bytes()
    assert b"Rahul" not in ciphertext
    assert ciphertext.startswith(b"AENC")


def test_encrypt_pdf_file(tmp_path):
    """Encrypting a PDF binary file succeeds and hides plaintext headers."""
    src = tmp_path / "certificate.pdf"
    dst = tmp_path / "certificate.pdf.enc"
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    src.write_bytes(pdf_bytes)

    meta = encrypt_file(str(src), str(dst), "PdfSecret#99")
    assert dst.is_file()
    assert meta["plaintext_size"] == len(pdf_bytes)
    assert b"%PDF-1.4" not in dst.read_bytes()


def test_encrypt_image_file(tmp_path):
    """Encrypting an image file (PNG signature + payload) succeeds."""
    src = tmp_path / "photo.png"
    dst = tmp_path / "photo.png.enc"
    png_bytes = b"\x89PNG\r\n\x1a\n" + os.urandom(4096)
    src.write_bytes(png_bytes)

    meta = encrypt_file(str(src), str(dst), "ImagePass$42")
    assert dst.is_file()
    assert meta["plaintext_size"] == len(png_bytes)
    header = inspect_encrypted_header(str(dst))
    assert header["original_filename"] == "photo.png"


def test_encrypt_empty_file(tmp_path):
    """Empty (0-byte) files are encrypted cleanly with an authenticated GCM tag."""
    src = tmp_path / "empty.txt"
    dst = tmp_path / "empty.txt.enc"
    src.write_bytes(b"")

    meta = encrypt_file(str(src), str(dst), "EmptyFilePass!1")
    assert dst.is_file()
    assert meta["plaintext_size"] == 0
    assert meta["chunks"] == 1


def test_encrypt_empty_password_rejected(tmp_path):
    """Empty or whitespace-only passwords raise EncryptionError."""
    src = tmp_path / "secret.txt"
    dst = tmp_path / "secret.txt.enc"
    src.write_bytes(b"top secret")

    with pytest.raises(EncryptionError):
        encrypt_file(str(src), str(dst), "")
    with pytest.raises(EncryptionError):
        encrypt_file(str(src), str(dst), "   ")
    assert not dst.exists()


def test_encrypt_same_file_twice_different_outputs(tmp_path):
    """Encrypting the same file twice with the same password produces different ciphertexts."""
    src = tmp_path / "repeat.txt"
    dst1 = tmp_path / "repeat1.enc"
    dst2 = tmp_path / "repeat2.enc"
    src.write_bytes(b"Identical confidential document content.")

    encrypt_file(str(src), str(dst1), "SamePassword!123")
    encrypt_file(str(src), str(dst2), "SamePassword!123")

    assert dst1.read_bytes() != dst2.read_bytes()


def test_encrypt_large_file_chunked(tmp_path):
    """A multi-megabyte file is encrypted safely across multiple 64 KiB chunks."""
    src = tmp_path / "large_archive.zip"
    dst = tmp_path / "large_archive.zip.enc"
    payload = os.urandom(3 * 1024 * 1024 + 137)  # ~3 MB (49 chunks)
    src.write_bytes(payload)

    meta = encrypt_file(str(src), str(dst), "LargeFilePass!88")
    assert meta["plaintext_size"] == len(payload)
    assert meta["chunks"] > 40
    assert dst.is_file()


def test_web_encrypt_unsupported_file_and_empty_password(app_client):
    """Flask /encrypt route rejects unsupported file types and empty passwords."""
    _app, client = app_client

    # Unsupported executable extension
    res = client.post(
        "/encrypt",
        data={
            "file": (io.BytesIO(b"MZ..."), "malware.exe"),
            "password": "ValidPassword123!",
        },
        content_type="multipart/form-data",
    )
    assert res.status_code == 400
    assert b"Unsupported file type" in res.data

    # Empty password
    res2 = client.post(
        "/encrypt",
        data={
            "file": (io.BytesIO(b"hello world"), "notes.txt"),
            "password": "",
        },
        content_type="multipart/form-data",
    )
    assert res2.status_code == 400
    assert b"Enter an encryption password" in res2.data


def test_web_encrypt_records_metadata_without_password(app_client):
    """Successful web encryption stores only metadata in SQLite, never the password."""
    app, client = app_client
    secret_pwd = "NeverStoreThisPassword!99"

    res = client.post(
        "/encrypt",
        data={
            "file": (io.BytesIO(b"Confidential report"), "report.txt"),
            "password": secret_pwd,
            "confirm_password": secret_pwd,
        },
        content_type="multipart/form-data",
    )
    assert res.status_code == 200
    assert b"Encryption complete" in res.data

    with app.app_context():
        op = FileOperation.query.first()
        assert op is not None
        assert op.original_filename == "report.txt"
        assert op.encrypted_filename == "report.txt.enc"
        assert op.operation_type == "Encrypt"
        assert op.operation_status == "Success"
        # Ensure password never appears in any DB column
        assert secret_pwd not in repr(op.__dict__)


def test_generate_strong_password():
    """Password generator returns diverse cryptographically random strings."""
    p1 = generate_strong_password(20)
    p2 = generate_strong_password(20)
    assert len(p1) == 20
    assert p1 != p2
    assert any(c.isupper() for c in p1)
    assert any(c.islower() for c in p1)
    assert any(c.isdigit() for c in p1)

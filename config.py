"""
Configuration module for the File Encryption and Decryption Tool.

Defines storage directories, SQLite database URI, upload limits,
allowed file extensions, and cryptographic defaults.
"""

import os
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    """Default application configuration."""

    # Secret key for Flask session signing (override via SECRET_KEY env var in production)
    SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32).hex()

    # SQLite database stored inside the instance/ folder
    INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
    SQLALCHEMY_DATABASE_URI = (
        os.environ.get("DATABASE_URL")
        or f"sqlite:///{os.path.join(INSTANCE_DIR, 'database.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # File storage directories
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    ENCRYPTED_FOLDER = os.path.join(BASE_DIR, "encrypted_files")
    DECRYPTED_FOLDER = os.path.join(BASE_DIR, "decrypted_files")

    # Maximum upload size: 100 MB (safely handled via chunked AES-256-GCM)
    MAX_CONTENT_LENGTH = 100 * 1024 * 1024

    # Allowed file extensions for encryption (blocks executable/script uploads by default)
    ALLOWED_ENCRYPT_EXTENSIONS = {
        "txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv",
        "json", "xml", "md", "rtf", "odt",
        "png", "jpg", "jpeg", "gif", "bmp", "webp", "svg", "ico",
        "zip", "tar", "gz", "7z", "rar",
        "mp3", "wav", "mp4", "mov", "avi",
        "key", "pem", "crt", "log", "sql", "yaml", "yml",
    }

    # Allowed file extension for decryption
    ALLOWED_DECRYPT_EXTENSIONS = {"enc"}

    # Session cookie & CSRF hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = bool(
        os.environ.get("RENDER")
        or os.environ.get("RAILWAY_ENVIRONMENT")
        or os.environ.get("SESSION_COOKIE_SECURE") == "1"
    )
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    CSRF_ENABLED = True
    RATE_LIMIT_ENABLED = True


class TestConfig(Config):
    """Isolated configuration used by the automated pytest suite."""

    TESTING = True
    SECRET_KEY = "test-secret-key-not-for-production"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SESSION_COOKIE_SECURE = False
    CSRF_ENABLED = False
    RATE_LIMIT_ENABLED = False

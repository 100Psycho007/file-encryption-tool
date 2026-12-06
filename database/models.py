"""
SQLite database models for the File Encryption and Decryption Tool.

Tables:
- users: Application user accounts (stores hashed login passwords only).
- file_operations: Metadata and audit trail of encryption/decryption operations.
- application_settings: Per-user preferences (theme, default output path).

Security policy:
- Never store file encryption passwords or raw cryptographic keys.
- Never store plaintext or encrypted file contents in SQLite.
"""

from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


def _utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(db.Model):
    """Application user account."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False, index=True)
    email = db.Column(db.String(150), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=_utcnow, nullable=False)

    # Relationships: one user -> many file operations and settings
    file_operations = db.relationship(
        "FileOperation",
        backref="user",
        lazy=True,
        cascade="all, delete-orphan",
    )
    settings = db.relationship(
        "ApplicationSetting",
        backref="user",
        uselist=False,
        lazy=True,
        cascade="all, delete-orphan",
    )
    vault_entries = db.relationship(
        "PasswordVaultEntry",
        backref="user",
        lazy=True,
        cascade="all, delete-orphan",
    )

    def set_password(self, raw_password: str) -> None:
        """Hash and store the user's application login password."""
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        """Verify a candidate login password against the stored hash."""
        return check_password_hash(self.password_hash, raw_password)

    def __repr__(self) -> str:
        return f"<User {self.username}>"


class FileOperation(db.Model):
    """Audit log of file encryption and decryption activities."""

    __tablename__ = "file_operations"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False,
        index=True,
    )
    original_filename = db.Column(db.String(255), nullable=False)
    encrypted_filename = db.Column(db.String(255), nullable=False)
    # Stored filename on disk inside encrypted_files/ or decrypted_files/
    stored_filename = db.Column(db.String(255), nullable=True)
    operation_type = db.Column(db.String(20), nullable=False)   # "Encrypt" or "Decrypt"
    algorithm = db.Column(db.String(50), nullable=False, default="AES-256-GCM")
    file_size = db.Column(db.BigInteger, nullable=False, default=0)
    operation_status = db.Column(db.String(30), nullable=False)  # "Success" or "Failed"
    created_at = db.Column(db.DateTime, default=_utcnow, nullable=False, index=True)

    @property
    def human_size(self) -> str:
        """Return a human-readable file size string."""
        size = float(self.file_size or 0)
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024.0 or unit == "GB":
                return f"{int(size)} {unit}" if unit == "B" else f"{size:.2f} {unit}"
            size /= 1024.0
        return f"{self.file_size} B"

    def __repr__(self) -> str:
        return f"<FileOperation {self.id} {self.operation_type} {self.operation_status}>"


class ApplicationSetting(db.Model):
    """User preferences and application settings."""

    __tablename__ = "application_settings"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False,
        unique=True,
        index=True,
    )
    default_output_path = db.Column(db.Text, nullable=False, default="encrypted_files")
    theme = db.Column(db.String(20), nullable=False, default="Dark")  # "Dark" or "Light"
    created_at = db.Column(db.DateTime, default=_utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=_utcnow, onupdate=_utcnow, nullable=False)

    def __repr__(self) -> str:
        return f"<ApplicationSetting user_id={self.user_id} theme={self.theme}>"


class PasswordVaultEntry(db.Model):
    """
    Zero-knowledge encrypted password entry.
    Stores ONLY AES-256-GCM ciphertext, random salt, and random nonce.
    Never stores plaintext passwords or the Master Vault Passphrase.
    """

    __tablename__ = "password_vault_entries"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False,
        index=True,
    )
    label = db.Column(db.String(120), nullable=False)
    username_hint = db.Column(db.String(150), nullable=True)
    category = db.Column(db.String(50), nullable=False, default="File Key")
    salt_b64 = db.Column(db.String(64), nullable=False)
    nonce_b64 = db.Column(db.String(64), nullable=False)
    ciphertext_b64 = db.Column(db.Text, nullable=False)
    iterations = db.Column(db.Integer, nullable=False, default=200_000)
    created_at = db.Column(db.DateTime, default=_utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=_utcnow, onupdate=_utcnow, nullable=False)

    def __repr__(self) -> str:
        return f"<PasswordVaultEntry {self.id} {self.label}>"

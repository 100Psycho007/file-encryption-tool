"""
Encryption package providing chunked AES-256-GCM authenticated encryption
and decryption with PBKDF2-HMAC-SHA256 password-based key derivation.
"""

from .encrypt import (
    MAGIC_HEADER,
    FORMAT_VERSION,
    SALT_SIZE,
    NONCE_SIZE,
    KEY_SIZE,
    PBKDF2_ITERATIONS,
    DEFAULT_CHUNK_SIZE,
    EncryptionError,
    derive_key,
    derive_chunk_nonce,
    encrypt_file,
    generate_strong_password,
)
from .decrypt import (
    DecryptionError,
    AuthenticationError,
    InvalidFileFormatError,
    decrypt_file,
    inspect_encrypted_header,
)
from .vault import (
    generate_custom_password,
    generate_passphrase,
    encrypt_vault_payload,
    decrypt_vault_payload,
)

__all__ = [
    "MAGIC_HEADER",
    "FORMAT_VERSION",
    "SALT_SIZE",
    "NONCE_SIZE",
    "KEY_SIZE",
    "PBKDF2_ITERATIONS",
    "DEFAULT_CHUNK_SIZE",
    "EncryptionError",
    "DecryptionError",
    "AuthenticationError",
    "InvalidFileFormatError",
    "derive_key",
    "derive_chunk_nonce",
    "encrypt_file",
    "decrypt_file",
    "inspect_encrypted_header",
    "generate_strong_password",
    "generate_custom_password",
    "generate_passphrase",
    "encrypt_vault_payload",
    "decrypt_vault_payload",
]

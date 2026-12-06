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
from .rsa_hybrid import (
    generate_rsa_keypair,
    rsa_hybrid_encrypt_file,
    rsa_hybrid_decrypt_file,
    inspect_henc_header,
)
from .qr_art import (
    QR_STYLES,
    render_creative_qr_png,
    render_creative_qr_data_uri,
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
    "generate_rsa_keypair",
    "rsa_hybrid_encrypt_file",
    "rsa_hybrid_decrypt_file",
    "inspect_henc_header",
    "QR_STYLES",
    "render_creative_qr_png",
    "render_creative_qr_data_uri",
]

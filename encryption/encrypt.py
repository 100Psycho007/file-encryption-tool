"""
File encryption module using chunked AES-256-GCM with PBKDF2-HMAC-SHA256.

Binary container format (.enc):
    [4 bytes]  Magic header: b"AENC"
    [1 byte ]  Format version: 0x01
    [4 bytes]  PBKDF2 iteration count (uint32 big-endian)
    [4 bytes]  Plaintext chunk size in bytes (uint32 big-endian)
    [16 bytes] Cryptographically random salt
    [12 bytes] Cryptographically random base nonce (96-bit)
    [2 bytes]  Original filename byte length (uint16 big-endian)
    [N bytes]  UTF-8 encoded original filename

Followed by one or more authenticated chunks:
    [4 bytes]  Encrypted chunk length including 16-byte GCM tag (uint32 big-endian)
    [M bytes]  AES-256-GCM ciphertext || 16-byte authentication tag

Security guarantees:
- Fresh random 128-bit salt and 96-bit base nonce on every encryption.
- Unique per-chunk nonce derived by XORing base_nonce with chunk_index.
- Additional Authenticated Data (AAD) binds the complete header, chunk index,
  and final-chunk flag to every GCM tag, preventing header tampering, chunk
  reordering, truncation, or trailing-byte injection.
- Constant memory footprint (~128 KiB) regardless of file size.
"""

import os
import secrets
import string
import struct
from typing import Dict, Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC_HEADER = b"AENC"
FORMAT_VERSION = 1
SALT_SIZE = 16          # 128-bit random salt
NONCE_SIZE = 12         # 96-bit AES-GCM standard nonce
KEY_SIZE = 32           # 256-bit AES key
PBKDF2_ITERATIONS = 200_000
DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KiB chunks for streaming large files


class EncryptionError(Exception):
    """Raised when file encryption fails due to invalid input or I/O errors."""


def derive_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    """
    Derive a 256-bit symmetric encryption key from a user password and salt
    using PBKDF2-HMAC-SHA256.
    """
    if not password:
        raise EncryptionError("Password must not be empty.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_SIZE:
        raise EncryptionError("Invalid salt length.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=bytes(salt),
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    """
    Derive a unique 12-byte nonce for each chunk by XORing the random base
    nonce with the 96-bit big-endian chunk index. Never reuses a nonce
    within the same AES-GCM key.
    """
    index_bytes = chunk_index.to_bytes(NONCE_SIZE, byteorder="big")
    return bytes(b ^ i for b, i in zip(base_nonce, index_bytes))


def build_chunk_aad(header_bytes: bytes, chunk_index: int, is_final: bool) -> bytes:
    """
    Build Additional Authenticated Data (AAD) binding the container header,
    chunk sequence number, and end-of-stream flag to the GCM tag.
    """
    return header_bytes + struct.pack(">QB", chunk_index, 1 if is_final else 0)


def generate_strong_password(length: int = 20) -> str:
    """
    Generate a cryptographically secure random password containing uppercase,
    lowercase, digits, and symbols.
    """
    length = max(12, min(int(length), 64))
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    symbols = "!@#$%^&*()-_=+[]{}?"
    alphabet = upper + lower + digits + symbols

    # Guarantee at least one character from each character class
    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    chars.extend(secrets.choice(alphabet) for _ in range(length - 4))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def encrypt_file(
    input_path: str,
    output_path: str,
    password: str,
    original_filename: str | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    iterations: int = PBKDF2_ITERATIONS,
) -> Dict[str, Any]:
    """
    Encrypt a file using chunked AES-256-GCM authenticated encryption.

    Args:
        input_path: Path to the plaintext file to encrypt.
        output_path: Destination path for the encrypted `.enc` file.
        password: User-supplied password (never persisted).
        original_filename: Optional original filename to embed in the
            authenticated header. Defaults to basename of `input_path`.
        chunk_size: Chunk size in bytes for streaming encryption.
        iterations: PBKDF2-HMAC-SHA256 iteration count.

    Returns:
        Dictionary containing metadata about the completed encryption.
    """
    if not password or not password.strip():
        raise EncryptionError("Encryption password cannot be empty.")

    if not os.path.isfile(input_path):
        raise EncryptionError("Input file does not exist.")

    if chunk_size < 1024:
        raise EncryptionError("Chunk size must be at least 1024 bytes.")

    # Ensure output directory exists
    output_dir = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(output_dir, exist_ok=True)

    # Encode original filename safely into header
    fname = os.path.basename(original_filename or input_path)
    fname_bytes = fname.encode("utf-8")
    if len(fname_bytes) > 65535:
        raise EncryptionError("Original filename is too long.")

    # Generate fresh random salt and base nonce for this encryption
    salt = os.urandom(SALT_SIZE)
    base_nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt, iterations=iterations)
    aesgcm = AESGCM(key)

    header_bytes = (
        MAGIC_HEADER
        + struct.pack(">BII", FORMAT_VERSION, iterations, chunk_size)
        + salt
        + base_nonce
        + struct.pack(">H", len(fname_bytes))
        + fname_bytes
    )

    temp_output = f"{output_path}.tmp.{secrets.token_hex(6)}"
    total_plaintext_bytes = 0
    chunk_count = 0

    try:
        with open(input_path, "rb") as fin, open(temp_output, "wb") as fout:
            fout.write(header_bytes)

            # Read-ahead one chunk so we know accurately when we hit EOF
            current_chunk = fin.read(chunk_size)
            while True:
                next_chunk = fin.read(chunk_size)
                is_final = len(next_chunk) == 0

                chunk_nonce = derive_chunk_nonce(base_nonce, chunk_count)
                aad = build_chunk_aad(header_bytes, chunk_count, is_final)
                ciphertext = aesgcm.encrypt(chunk_nonce, current_chunk, aad)

                fout.write(struct.pack(">I", len(ciphertext)))
                fout.write(ciphertext)

                total_plaintext_bytes += len(current_chunk)
                chunk_count += 1

                if is_final:
                    break
                current_chunk = next_chunk

        # Atomically move completed encrypted file into place
        os.replace(temp_output, output_path)
    except Exception as exc:
        if os.path.exists(temp_output):
            try:
                os.remove(temp_output)
            except OSError:
                pass
        if isinstance(exc, EncryptionError):
            raise
        raise EncryptionError(f"Failed to encrypt file: {exc}") from exc

    return {
        "algorithm": "AES-256-GCM",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "original_filename": fname,
        "plaintext_size": total_plaintext_bytes,
        "encrypted_size": os.path.getsize(output_path),
        "chunks": chunk_count,
    }

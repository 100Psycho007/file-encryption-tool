"""
File decryption module for chunked AES-256-GCM containers (.enc).

Security guarantees:
- Validates container magic header, version, KDF parameters, and chunk bounds.
- Re-derives the 256-bit key using PBKDF2-HMAC-SHA256 with the stored salt.
- Verifies every chunk's GCM authentication tag against the header, chunk index,
  and final-chunk flag before trusting any plaintext.
- Writes decrypted bytes to a hidden temporary file and deletes it immediately
  if authentication fails, ensuring NO partial output file is ever created on
  incorrect passwords or tampered ciphertext.
"""

import os
import secrets
import struct
from typing import Dict, Any, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .encrypt import (
    MAGIC_HEADER,
    FORMAT_VERSION,
    SALT_SIZE,
    NONCE_SIZE,
    derive_key,
    derive_chunk_nonce,
    build_chunk_aad,
)

# Fixed header prefix size: 4 (magic) + 1 (ver) + 4 (iters) + 4 (chunk) + 16 (salt) + 12 (nonce) + 2 (fname_len)
FIXED_HEADER_SIZE = 4 + 1 + 4 + 4 + SALT_SIZE + NONCE_SIZE + 2
GCM_TAG_SIZE = 16
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 5_000_000
MAX_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB safety cap per chunk


class DecryptionError(Exception):
    """Base exception for decryption failures."""


class InvalidFileFormatError(DecryptionError):
    """Raised when the input file is not a valid AENC encrypted container."""


class AuthenticationError(DecryptionError):
    """Raised when the password is incorrect or the ciphertext was modified."""


def _read_exact(stream, num_bytes: int) -> bytes:
    """Read exactly `num_bytes` from stream or return fewer bytes at EOF."""
    data = stream.read(num_bytes)
    return data


def _parse_header(fin) -> Tuple[bytes, Dict[str, Any]]:
    """Parse and validate the AENC binary header from an open file stream."""
    fixed = _read_exact(fin, FIXED_HEADER_SIZE)
    if len(fixed) < FIXED_HEADER_SIZE:
        raise InvalidFileFormatError(
            "Invalid encrypted file: file is too small or corrupted."
        )

    magic = fixed[:4]
    if magic != MAGIC_HEADER:
        raise InvalidFileFormatError(
            "Invalid encrypted file: unrecognized file signature."
        )

    version, iterations, chunk_size = struct.unpack(">BII", fixed[4:13])
    if version != FORMAT_VERSION:
        raise InvalidFileFormatError(
            f"Unsupported encrypted file version: {version}."
        )

    if not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
        raise InvalidFileFormatError(
            "Invalid encrypted file: KDF iteration count out of safe bounds."
        )

    if not (1024 <= chunk_size <= MAX_CHUNK_SIZE):
        raise InvalidFileFormatError(
            "Invalid encrypted file: chunk size out of safe bounds."
        )

    salt_start = 13
    nonce_start = salt_start + SALT_SIZE
    fname_len_start = nonce_start + NONCE_SIZE

    salt = fixed[salt_start:nonce_start]
    base_nonce = fixed[nonce_start:fname_len_start]
    (fname_len,) = struct.unpack(">H", fixed[fname_len_start:FIXED_HEADER_SIZE])

    fname_bytes = _read_exact(fin, fname_len)
    if len(fname_bytes) != fname_len:
        raise InvalidFileFormatError(
            "Invalid encrypted file: truncated filename header."
        )

    try:
        original_filename = fname_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidFileFormatError(
            "Invalid encrypted file: corrupted filename encoding."
        ) from exc

    header_bytes = fixed + fname_bytes
    meta = {
        "version": version,
        "iterations": iterations,
        "chunk_size": chunk_size,
        "salt": salt,
        "base_nonce": base_nonce,
        "original_filename": os.path.basename(original_filename) or "restored_file",
    }
    return header_bytes, meta


def inspect_encrypted_header(input_path: str) -> Dict[str, Any]:
    """
    Read non-secret metadata from an `.enc` file header without decrypting.
    Useful for recovering the original filename before decryption.
    """
    if not os.path.isfile(input_path):
        raise InvalidFileFormatError("Encrypted file does not exist.")
    with open(input_path, "rb") as fin:
        _, meta = _parse_header(fin)
    return {
        "version": meta["version"],
        "iterations": meta["iterations"],
        "chunk_size": meta["chunk_size"],
        "original_filename": meta["original_filename"],
    }


def decrypt_file(
    input_path: str,
    output_path: str,
    password: str,
) -> Dict[str, Any]:
    """
    Decrypt an `.enc` file using AES-256-GCM and verify full authentication.

    Args:
        input_path: Path to the encrypted `.enc` file.
        output_path: Destination path for the restored plaintext file.
        password: Password originally used to encrypt the file.

    Returns:
        Dictionary containing metadata about the completed decryption.

    Raises:
        DecryptionError / InvalidFileFormatError / AuthenticationError
    """
    if not password or not password.strip():
        raise DecryptionError("Decryption password cannot be empty.")

    if not os.path.isfile(input_path):
        raise DecryptionError("Encrypted file does not exist.")

    output_dir = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(output_dir, exist_ok=True)

    # Write decrypted output to a temporary file; delete on any error
    temp_output = f"{output_path}.tmp.{secrets.token_hex(6)}"
    total_plaintext_bytes = 0
    chunk_index = 0

    try:
        with open(input_path, "rb") as fin:
            header_bytes, meta = _parse_header(fin)

            key = derive_key(
                password,
                meta["salt"],
                iterations=meta["iterations"],
            )
            aesgcm = AESGCM(key)
            max_ct_len = meta["chunk_size"] + GCM_TAG_SIZE

            saw_final_chunk = False

            with open(temp_output, "wb") as fout:
                while True:
                    len_prefix = _read_exact(fin, 4)
                    if len(len_prefix) == 0:
                        break
                    if len(len_prefix) < 4:
                        raise AuthenticationError(
                            "Authentication failed: encrypted file is truncated or modified."
                        )

                    (ct_len,) = struct.unpack(">I", len_prefix)
                    if ct_len < GCM_TAG_SIZE or ct_len > max_ct_len:
                        raise AuthenticationError(
                            "Authentication failed: corrupted chunk length."
                        )

                    ciphertext = _read_exact(fin, ct_len)
                    if len(ciphertext) != ct_len:
                        raise AuthenticationError(
                            "Authentication failed: encrypted file is truncated or modified."
                        )

                    # Peek 1 byte ahead to determine if this is the final chunk
                    peek = fin.read(1)
                    is_final = len(peek) == 0
                    if not is_final:
                        fin.seek(-1, os.SEEK_CUR)

                    chunk_nonce = derive_chunk_nonce(meta["base_nonce"], chunk_index)
                    aad = build_chunk_aad(header_bytes, chunk_index, is_final)

                    try:
                        plaintext = aesgcm.decrypt(chunk_nonce, ciphertext, aad)
                    except InvalidTag as exc:
                        raise AuthenticationError(
                            "Decryption failed: incorrect password or file has been modified."
                        ) from exc

                    fout.write(plaintext)
                    total_plaintext_bytes += len(plaintext)
                    chunk_index += 1

                    if is_final:
                        saw_final_chunk = True
                        break

            if not saw_final_chunk:
                raise AuthenticationError(
                    "Authentication failed: encrypted file contains no valid data chunks."
                )

        # Only after ALL chunks authenticate do we expose the restored file
        os.replace(temp_output, output_path)
    except Exception as exc:
        if os.path.exists(temp_output):
            try:
                os.remove(temp_output)
            except OSError:
                pass
        if isinstance(exc, DecryptionError):
            raise
        raise DecryptionError(f"Failed to decrypt file: {exc}") from exc

    return {
        "algorithm": "AES-256-GCM",
        "original_filename": meta["original_filename"],
        "plaintext_size": total_plaintext_bytes,
        "chunks": chunk_index,
    }

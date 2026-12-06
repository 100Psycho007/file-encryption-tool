"""
RSA-2048 + AES-256-GCM Hybrid File Encryption and Decryption module.

How Hybrid Encryption works:
1. Generate a fresh 256-bit random AES session key per file.
2. Wrap (encrypt) the 32-byte AES key with the recipient's RSA Public Key
   using OAEP-SHA256 padding.
3. Stream-encrypt the file in 64 KiB chunks using AES-256-GCM with per-chunk
   derived nonces and full header + chunk index + is_final AAD binding.
4. Only the holder of the matching RSA Private Key can unwrap the AES session
   key and authenticate/decrypt the file.

Binary container format (.henc):
    [4 bytes]  Magic header: b"HENC"
    [1 byte ]  Format version: 0x01
    [4 bytes]  Chunk size in bytes (uint32 big-endian)
    [12 bytes] Random 96-bit base nonce
    [2 bytes]  Wrapped AES key length (uint16 big-endian)
    [K bytes]  RSA-OAEP-SHA256 encrypted 32-byte AES session key
    [2 bytes]  Original filename length (uint16 big-endian)
    [N bytes]  UTF-8 original filename
Followed by chunked AES-256-GCM frames identical to AENC v1.
"""

import hashlib
import os
import secrets
import struct
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .decrypt import AuthenticationError, DecryptionError, InvalidFileFormatError
from .encrypt import (
    DEFAULT_CHUNK_SIZE,
    KEY_SIZE,
    NONCE_SIZE,
    EncryptionError,
    build_chunk_aad,
    derive_chunk_nonce,
)

HENC_MAGIC = b"HENC"
HENC_VERSION = 1
GCM_TAG_SIZE = 16


def generate_rsa_keypair(passphrase: Optional[str] = None) -> Dict[str, str]:
    """
    Generate a fresh RSA-2048 keypair in PEM format.
    Private keys are returned directly to the user and never stored on disk.
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()

    if passphrase and passphrase.strip():
        enc_algo = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        enc_algo = serialization.NoEncryption()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc_algo,
    ).decode("ascii")

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    fingerprint = hashlib.sha256(public_pem.encode("ascii")).hexdigest()[:24].upper()
    formatted_fp = ":".join(fingerprint[i : i + 4] for i in range(0, len(fingerprint), 4))

    return {
        "public_pem": public_pem,
        "private_pem": private_pem,
        "fingerprint": formatted_fp,
    }


def _load_public_key(public_pem: str):
    """Parse and validate an RSA public key PEM string."""
    if not public_pem or "PUBLIC KEY" not in public_pem:
        raise EncryptionError("Provide a valid RSA Public Key in PEM format.")
    try:
        key = serialization.load_pem_public_key(public_pem.encode("utf-8"))
    except Exception as exc:
        raise EncryptionError("Could not parse RSA Public Key PEM.") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise EncryptionError("Key must be an RSA Public Key.")
    if key.key_size < 2048:
        raise EncryptionError("RSA key size must be at least 2048 bits.")
    return key


def _load_private_key(private_pem: str, passphrase: Optional[str] = None):
    """Parse and validate an RSA private key PEM string."""
    if not private_pem or "PRIVATE KEY" not in private_pem:
        raise DecryptionError("Provide a valid RSA Private Key in PEM format.")
    pwd_bytes = passphrase.encode("utf-8") if passphrase else None
    try:
        key = serialization.load_pem_private_key(
            private_pem.encode("utf-8"),
            password=pwd_bytes,
        )
    except Exception as exc:
        raise AuthenticationError(
            "Could not load RSA Private Key. Check the PEM format or private key passphrase."
        ) from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise DecryptionError("Key must be an RSA Private Key.")
    return key


def rsa_hybrid_encrypt_file(
    input_path: str,
    output_path: str,
    public_pem: str,
    original_filename: Optional[str] = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Dict[str, Any]:
    """
    Encrypt a file using RSA-OAEP-SHA256 key wrapping + chunked AES-256-GCM.
    """
    if not os.path.isfile(input_path):
        raise EncryptionError("Input file does not exist.")

    public_key = _load_public_key(public_pem)
    fname = os.path.basename(original_filename or input_path)
    fname_bytes = fname.encode("utf-8")
    if len(fname_bytes) > 65535:
        raise EncryptionError("Original filename is too long.")

    # Generate random 256-bit AES session key and wrap with recipient's RSA public key
    aes_session_key = os.urandom(KEY_SIZE)
    base_nonce = os.urandom(NONCE_SIZE)
    wrapped_key = public_key.encrypt(
        aes_session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    header_bytes = (
        HENC_MAGIC
        + struct.pack(">BI", HENC_VERSION, chunk_size)
        + base_nonce
        + struct.pack(">H", len(wrapped_key))
        + wrapped_key
        + struct.pack(">H", len(fname_bytes))
        + fname_bytes
    )

    aesgcm = AESGCM(aes_session_key)
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    temp_output = f"{output_path}.tmp.{secrets.token_hex(6)}"
    total_plaintext_bytes = 0
    chunk_count = 0

    try:
        with open(input_path, "rb") as fin, open(temp_output, "wb") as fout:
            fout.write(header_bytes)
            current_chunk = fin.read(chunk_size)
            while True:
                next_chunk = fin.read(chunk_size)
                is_final = len(next_chunk) == 0
                chunk_nonce = derive_chunk_nonce(base_nonce, chunk_count)
                aad = build_chunk_aad(header_bytes, chunk_count, is_final)
                ct = aesgcm.encrypt(chunk_nonce, current_chunk, aad)
                fout.write(struct.pack(">I", len(ct)))
                fout.write(ct)
                total_plaintext_bytes += len(current_chunk)
                chunk_count += 1
                if is_final:
                    break
                current_chunk = next_chunk

        os.replace(temp_output, output_path)
    except Exception as exc:
        if os.path.exists(temp_output):
            try:
                os.remove(temp_output)
            except OSError:
                pass
        if isinstance(exc, EncryptionError):
            raise
        raise EncryptionError(f"RSA hybrid encryption failed: {exc}") from exc

    return {
        "algorithm": "RSA-2048 + AES-256-GCM",
        "original_filename": fname,
        "plaintext_size": total_plaintext_bytes,
        "encrypted_size": os.path.getsize(output_path),
        "chunks": chunk_count,
    }


def _parse_henc_header(fin):
    """Parse and validate a HENC v1 header."""
    prefix = fin.read(4 + 1 + 4 + NONCE_SIZE + 2)
    if len(prefix) < 23:
        raise InvalidFileFormatError("Invalid .henc file: too small or corrupted.")
    if prefix[:4] != HENC_MAGIC:
        raise InvalidFileFormatError("Invalid .henc file: unrecognized signature.")

    version, chunk_size = struct.unpack(">BI", prefix[4:9])
    if version != HENC_VERSION:
        raise InvalidFileFormatError(f"Unsupported .henc version: {version}.")
    if not (1024 <= chunk_size <= 16 * 1024 * 1024):
        raise InvalidFileFormatError("Invalid .henc chunk size.")

    base_nonce = prefix[9 : 9 + NONCE_SIZE]
    (wrapped_len,) = struct.unpack(">H", prefix[21:23])
    wrapped_key = fin.read(wrapped_len)
    if len(wrapped_key) != wrapped_len:
        raise InvalidFileFormatError("Invalid .henc file: truncated wrapped key.")

    fname_len_bytes = fin.read(2)
    if len(fname_len_bytes) < 2:
        raise InvalidFileFormatError("Invalid .henc file: missing filename header.")
    (fname_len,) = struct.unpack(">H", fname_len_bytes)
    fname_bytes = fin.read(fname_len)
    if len(fname_bytes) != fname_len:
        raise InvalidFileFormatError("Invalid .henc file: truncated filename.")

    header_bytes = prefix + wrapped_key + fname_len_bytes + fname_bytes
    original_filename = os.path.basename(fname_bytes.decode("utf-8")) or "restored_file"
    return header_bytes, {
        "chunk_size": chunk_size,
        "base_nonce": base_nonce,
        "wrapped_key": wrapped_key,
        "original_filename": original_filename,
    }


def inspect_henc_header(input_path: str) -> Dict[str, Any]:
    """Read non-secret metadata from a `.henc` container."""
    if not os.path.isfile(input_path):
        raise InvalidFileFormatError("Encrypted file does not exist.")
    with open(input_path, "rb") as fin:
        _, meta = _parse_henc_header(fin)
    return {"original_filename": meta["original_filename"], "chunk_size": meta["chunk_size"]}


def rsa_hybrid_decrypt_file(
    input_path: str,
    output_path: str,
    private_pem: str,
    passphrase: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Decrypt a `.henc` file using the recipient's RSA Private Key + AES-256-GCM.
    Never leaves a partial output file on authentication failure.
    """
    if not os.path.isfile(input_path):
        raise DecryptionError("Encrypted file does not exist.")

    private_key = _load_private_key(private_pem, passphrase=passphrase)
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    temp_output = f"{output_path}.tmp.{secrets.token_hex(6)}"
    total_plaintext_bytes = 0
    chunk_index = 0

    try:
        with open(input_path, "rb") as fin:
            header_bytes, meta = _parse_henc_header(fin)

            try:
                aes_session_key = private_key.decrypt(
                    meta["wrapped_key"],
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )
            except Exception as exc:
                raise AuthenticationError(
                    "RSA key unwrapping failed: wrong private key or modified file."
                ) from exc

            if len(aes_session_key) != KEY_SIZE:
                raise AuthenticationError("Unwrapped session key has invalid length.")

            aesgcm = AESGCM(aes_session_key)
            max_ct_len = meta["chunk_size"] + GCM_TAG_SIZE
            saw_final = False

            with open(temp_output, "wb") as fout:
                while True:
                    len_prefix = fin.read(4)
                    if len(len_prefix) == 0:
                        break
                    if len(len_prefix) < 4:
                        raise AuthenticationError("Truncated .henc file.")
                    (ct_len,) = struct.unpack(">I", len_prefix)
                    if ct_len < GCM_TAG_SIZE or ct_len > max_ct_len:
                        raise AuthenticationError("Corrupted chunk size in .henc file.")
                    ct = fin.read(ct_len)
                    if len(ct) != ct_len:
                        raise AuthenticationError("Truncated chunk in .henc file.")

                    peek = fin.read(1)
                    is_final = len(peek) == 0
                    if not is_final:
                        fin.seek(-1, os.SEEK_CUR)

                    chunk_nonce = derive_chunk_nonce(meta["base_nonce"], chunk_index)
                    aad = build_chunk_aad(header_bytes, chunk_index, is_final)
                    try:
                        pt = aesgcm.decrypt(chunk_nonce, ct, aad)
                    except InvalidTag as exc:
                        raise AuthenticationError(
                            "Authentication failed: .henc file has been tampered with."
                        ) from exc

                    fout.write(pt)
                    total_plaintext_bytes += len(pt)
                    chunk_index += 1
                    if is_final:
                        saw_final = True
                        break

            if not saw_final:
                raise AuthenticationError("No valid encrypted chunks found.")

        os.replace(temp_output, output_path)
    except Exception as exc:
        if os.path.exists(temp_output):
            try:
                os.remove(temp_output)
            except OSError:
                pass
        if isinstance(exc, DecryptionError):
            raise
        raise DecryptionError(f"RSA hybrid decryption failed: {exc}") from exc

    return {
        "algorithm": "RSA-2048 + AES-256-GCM",
        "original_filename": meta["original_filename"],
        "plaintext_size": total_plaintext_bytes,
        "chunks": chunk_index,
    }

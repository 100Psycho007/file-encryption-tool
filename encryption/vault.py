"""
Zero-knowledge Password Vault crypto helpers and customizable Password /
Passphrase Generator.

Reuses CipherVault's PBKDF2-HMAC-SHA256 + AES-256-GCM primitives so every
vault entry is encrypted with its own random 128-bit salt and 96-bit nonce.
Neither plaintext secrets nor the Master Vault Passphrase are ever stored.
"""

import base64
import json
import math
import os
import secrets
import string
from typing import Dict, Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .encrypt import (
    SALT_SIZE,
    NONCE_SIZE,
    PBKDF2_ITERATIONS,
    EncryptionError,
    derive_key,
)
from .decrypt import AuthenticationError

AMBIGUOUS_CHARS = set("Il1O0|`'\"")

# Curated high-clarity Diceware-style wordlist for memorable passphrases
PASSPHRASE_WORDS = [
    "anchor", "atlas", "aurora", "beacon", "boulder", "breeze", "canyon", "carbon",
    "cascade", "cedar", "cipher", "citadel", "cobalt", "comet", "compass", "copper",
    "coral", "cosmos", "crater", "crimson", "crystal", "current", "cypress", "delta",
    "drift", "dynamo", "eclipse", "ember", "emerald", "enigma", "equinox", "falcon",
    "fathom", "ferrite", "flint", "forest", "forge", "fossil", "fractal", "frost",
    "galaxy", "garnet", "geyser", "glacier", "granite", "harbor", "harvest", "helium",
    "horizon", "indigo", "iron", "island", "ivory", "jasper", "journey", "juniper",
    "kernel", "kestrel", "kinetic", "lagoon", "lantern", "lattice", "laurel", "ledger",
    "lotus", "lunar", "magnet", "marble", "meadow", "mercury", "meteor", "mirage",
    "monolith", "nebula", "nectar", "neutron", "nickel", "nimbus", "nomad", "nordic",
    "obsidian", "octave", "onyx", "opal", "oracle", "orbit", "orchid", "osprey",
    "oxygen", "paladin", "panther", "paradox", "pebble", "pelican", "pendulum", "phantom",
    "phoenix", "photon", "pioneer", "planet", "plasma", "platinum", "polar", "prism",
    "pulsar", "pyrite", "quantum", "quartz", "quiver", "radium", "rapids", "raven",
    "redwood", "relic", "ridge", "ripple", "river", "rocket", "rubicon", "saffron",
    "sapphire", "saturn", "scarlet", "scepter", "sequoia", "shadow", "shield", "signal",
    "silver", "solstice", "sonar", "spectrum", "sphinx", "spiral", "spruce", "starlight",
    "stellar", "storm", "strata", "summit", "sunrise", "talisman", "tempest", "terra",
    "thistle", "thunder", "timber", "titan", "topaz", "torrent", "trident", "tundra",
    "turbine", "twilight", "umber", "valiant", "valley", "vanguard", "vector", "velvet",
    "venture", "verdict", "vertex", "vesper", "vortex", "voyager", "warden", "whisper",
    "wildfire", "willow", "winter", "xenon", "zenith", "zephyr", "zircon", "zodiac",
]


def _strength_from_entropy(bits: float) -> str:
    """Classify password strength from estimated Shannon entropy in bits."""
    if bits < 45:
        return "Weak"
    if bits < 65:
        return "Moderate"
    if bits < 90:
        return "Strong"
    return "Very Strong"


def generate_custom_password(
    length: int = 20,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> Dict[str, Any]:
    """Generate a customizable cryptographically secure random password."""
    length = max(8, min(int(length), 64))

    pools = []
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{}?")

    if not pools:
        pools = [string.ascii_lowercase, string.digits]

    if exclude_ambiguous:
        pools = ["".join(c for c in p if c not in AMBIGUOUS_CHARS) for p in pools]
        pools = [p for p in pools if p]

    combined = "".join(pools)
    chars = [secrets.choice(pool) for pool in pools[:length]]
    chars.extend(secrets.choice(combined) for _ in range(max(0, length - len(chars))))
    secrets.SystemRandom().shuffle(chars)
    password = "".join(chars)

    entropy_bits = round(length * math.log2(len(set(combined))), 1)
    return {
        "password": password,
        "entropy_bits": entropy_bits,
        "strength": _strength_from_entropy(entropy_bits),
    }


def generate_passphrase(
    word_count: int = 5,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = True,
) -> Dict[str, Any]:
    """Generate a memorable Diceware-style passphrase with entropy estimate."""
    word_count = max(3, min(int(word_count), 10))
    sep = separator if separator in ("-", "_", ".", " ", "") else "-"

    words = [secrets.choice(PASSPHRASE_WORDS) for _ in range(word_count)]
    if capitalize:
        words = [w.capitalize() for w in words]

    extra_bits = 0.0
    if include_number:
        num = secrets.randbelow(900) + 100  # 100..999
        words.append(str(num))
        extra_bits = math.log2(900)

    passphrase = sep.join(words)
    entropy_bits = round(word_count * math.log2(len(PASSPHRASE_WORDS)) + extra_bits, 1)
    return {
        "password": passphrase,
        "entropy_bits": entropy_bits,
        "strength": _strength_from_entropy(entropy_bits),
    }


def encrypt_vault_payload(
    secret_password: str,
    notes: str,
    master_passphrase: str,
    aad_context: str,
    iterations: int = PBKDF2_ITERATIONS,
) -> Dict[str, Any]:
    """
    Encrypt a vault entry payload (`secret` + `notes`) using AES-256-GCM
    derived from the user's Master Vault Passphrase.
    """
    if not secret_password:
        raise EncryptionError("Secret password cannot be empty.")
    if not master_passphrase or len(master_passphrase.strip()) < 6:
        raise EncryptionError("Master Vault Passphrase must be at least 6 characters.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(master_passphrase, salt, iterations=iterations)
    aesgcm = AESGCM(key)

    payload_bytes = json.dumps(
        {"secret": secret_password, "notes": notes or ""},
        separators=(",", ":"),
    ).encode("utf-8")

    ciphertext = aesgcm.encrypt(nonce, payload_bytes, aad_context.encode("utf-8"))
    return {
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "iterations": iterations,
    }


def decrypt_vault_payload(
    ciphertext_b64: str,
    salt_b64: str,
    nonce_b64: str,
    master_passphrase: str,
    aad_context: str,
    iterations: int = PBKDF2_ITERATIONS,
) -> Dict[str, str]:
    """
    Decrypt a vault entry payload using the supplied Master Vault Passphrase.
    Raises AuthenticationError if the passphrase is wrong or data was modified.
    """
    if not master_passphrase:
        raise AuthenticationError("Enter your Master Vault Passphrase.")

    try:
        salt = base64.b64decode(salt_b64)
        nonce = base64.b64decode(nonce_b64)
        ciphertext = base64.b64decode(ciphertext_b64)
    except Exception as exc:
        raise AuthenticationError("Corrupted vault entry encoding.") from exc

    key = derive_key(master_passphrase, salt, iterations=iterations)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad_context.encode("utf-8"))
    except InvalidTag as exc:
        raise AuthenticationError(
            "Invalid Master Vault Passphrase or vault entry was tampered with."
        ) from exc

    data = json.loads(plaintext.decode("utf-8"))
    return {
        "secret": data.get("secret", ""),
        "notes": data.get("notes", ""),
    }

"""KMS integration interface (for Module 4) and simulated local KMS provider."""

import base64
import hashlib
import hmac
import secrets
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Dict, Tuple

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore

    _HAS_AESGCM = True
except ImportError:
    AESGCM = None
    _HAS_AESGCM = False


@dataclass(frozen=True)
class WrappedDataKey:
    """Data Encryption Key (DEK) paired with its KMS-wrapped representation."""

    kek_version: str
    plaintext_dek: bytes
    wrapped_dek_b64: str


class KMSProvider(ABC):
    """Abstract Key Management Service interface for Module 4 integration."""

    @property
    @abstractmethod
    def active_key_version(self) -> str:
        """Return the currently active Key Encryption Key (KEK) version."""

    @abstractmethod
    def generate_data_key(self, context: str) -> WrappedDataKey:
        """Generate a fresh 256-bit DEK and return both plaintext and wrapped DEK."""

    @abstractmethod
    def unwrap_data_key(self, kek_version: str, wrapped_dek_b64: str, context: str) -> bytes:
        """Unwrap a previously wrapped DEK using the specified KEK version."""

    @abstractmethod
    def rotate_kek(self) -> str:
        """Rotate to a new active KEK version while retaining older versions for decryption."""


def _derive_enc_mac_keys(key_32: bytes, purpose: str) -> Tuple[bytes, bytes]:
    enc_key = hmac.new(key_32, f"enc:{purpose}".encode("utf-8"), hashlib.sha256).digest()
    mac_key = hmac.new(key_32, f"mac:{purpose}".encode("utf-8"), hashlib.sha256).digest()
    return enc_key, mac_key


def aead_encrypt(key_32: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes, bytes]:
    """Authenticated encryption: AES-256-GCM when cryptography is installed, else OpenSSL AES-256-CBC + HMAC-SHA256."""
    if _HAS_AESGCM:
        iv = secrets.token_bytes(12)
        ct_and_tag = AESGCM(key_32).encrypt(iv, plaintext, aad)
        return iv, ct_and_tag[:-16], ct_and_tag[-16:]

    iv = secrets.token_bytes(16)
    enc_key, mac_key = _derive_enc_mac_keys(key_32, "aead")
    proc = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-K", enc_key.hex(), "-iv", iv.hex(), "-nopad" if False else "-e"],
        input=plaintext,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    ciphertext = proc.stdout
    tag = hmac.new(mac_key, aad + iv + ciphertext, hashlib.sha256).digest()
    return iv, ciphertext, tag


def aead_decrypt(key_32: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    """Authenticated decryption matching aead_encrypt; raises ValueError on tampering."""
    if _HAS_AESGCM:
        try:
            return AESGCM(key_32).decrypt(iv, ciphertext + tag, aad)
        except Exception as exc:
            raise ValueError("Authenticated decryption failed: tampered ciphertext or AAD") from exc

    enc_key, mac_key = _derive_enc_mac_keys(key_32, "aead")
    expected_tag = hmac.new(mac_key, aad + iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Authenticated decryption failed: invalid MAC tag or tampered AAD")

    proc = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-d", "-K", enc_key.hex(), "-iv", iv.hex()],
        input=ciphertext,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        raise ValueError("Authenticated decryption failed during AES-256-CBC decrypt")
    return proc.stdout


class LocalSimulatedKMSProvider(KMSProvider):
    """Simulated KMS for local/test use only. Never stores KEKs in DB or source code."""

    def __init__(self) -> None:
        self._counter = 1
        self._active_version = f"kek-v{self._counter}"
        self._keks: Dict[str, bytes] = {self._active_version: secrets.token_bytes(32)}

    @property
    def active_key_version(self) -> str:
        return self._active_version

    def rotate_kek(self) -> str:
        self._counter += 1
        new_ver = f"kek-v{self._counter}"
        self._keks[new_ver] = secrets.token_bytes(32)
        self._active_version = new_ver
        return new_ver

    def generate_data_key(self, context: str) -> WrappedDataKey:
        kek = self._keks[self._active_version]
        dek = secrets.token_bytes(32)
        iv, ct, tag = aead_encrypt(kek, dek, context.encode("utf-8"))
        blob = base64.b64encode(
            len(iv).to_bytes(1, "big") + iv + len(tag).to_bytes(1, "big") + tag + ct
        ).decode("ascii")
        return WrappedDataKey(
            kek_version=self._active_version,
            plaintext_dek=dek,
            wrapped_dek_b64=blob,
        )

    def unwrap_data_key(self, kek_version: str, wrapped_dek_b64: str, context: str) -> bytes:
        kek = self._keks.get(kek_version)
        if kek is None:
            raise ValueError(f"Unknown KEK version: {kek_version}")
        raw = base64.b64decode(wrapped_dek_b64)
        iv_len = raw[0]
        iv = raw[1 : 1 + iv_len]
        tag_len = raw[1 + iv_len]
        tag_start = 2 + iv_len
        tag = raw[tag_start : tag_start + tag_len]
        ct = raw[tag_start + tag_len :]
        return aead_decrypt(kek, iv, ct, tag, context.encode("utf-8"))

"""Envelope encryption for Ghost Paper question bank, paper packages, and backups."""

import base64
from dataclasses import dataclass

from .kms import KMSProvider, aead_decrypt, aead_encrypt


@dataclass(frozen=True)
class EncryptedEnvelope:
    """Self-contained encrypted record (contains wrapped DEK, never plaintext KEK)."""

    kek_version: str
    wrapped_dek_b64: str
    iv_b64: str
    ciphertext_b64: str
    auth_tag_b64: str


class EnvelopeCipher:
    """Encrypts and decrypts payloads using per-record DEKs wrapped by KMSProvider."""

    def __init__(self, kms: KMSProvider) -> None:
        self._kms = kms

    def encrypt(self, plaintext: bytes, aad_context: str) -> EncryptedEnvelope:
        wrapped = self._kms.generate_data_key(context=aad_context)
        iv, ct, tag = aead_encrypt(wrapped.plaintext_dek, plaintext, aad_context.encode("utf-8"))
        return EncryptedEnvelope(
            kek_version=wrapped.kek_version,
            wrapped_dek_b64=wrapped.wrapped_dek_b64,
            iv_b64=base64.b64encode(iv).decode("ascii"),
            ciphertext_b64=base64.b64encode(ct).decode("ascii"),
            auth_tag_b64=base64.b64encode(tag).decode("ascii"),
        )

    def decrypt(self, envelope: EncryptedEnvelope, aad_context: str) -> bytes:
        dek = self._kms.unwrap_data_key(
            kek_version=envelope.kek_version,
            wrapped_dek_b64=envelope.wrapped_dek_b64,
            context=aad_context,
        )
        return aead_decrypt(
            dek,
            base64.b64decode(envelope.iv_b64),
            base64.b64decode(envelope.ciphertext_b64),
            base64.b64decode(envelope.auth_tag_b64),
            aad_context.encode("utf-8"),
        )

"""Per-centre paper package AES-256-GCM encryption, Ed25519 signing, and offline provisioning."""

import base64
import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from auth_access import AccessController, SessionRecord, TokenClaims

from .kms import AdvancedKMSProvider
from .primitives import CryptoSecurityError, NonceGuard, aes_256_gcm_decrypt, aes_256_gcm_encrypt


@dataclass(frozen=True)
class SignedEncryptedPaperPackage:
    """Cryptographically bound and signed centre paper package."""

    paper_id: str
    centre_id: str
    version: str
    package_type: str  # e.g., "PAPER_A" or "PAPER_B"
    kek_version: str
    wrapped_dek_b64: str
    iv_b64: str
    ciphertext_b64: str
    auth_tag_b64: str
    fingerprint_sha256: str
    signing_key_id: str
    signature_b64: str


class PaperPackageCryptoService:
    """Handles independent AES-256-GCM paper packaging and Ed25519 verification."""

    DOMAIN_PACKAGE = "ghostpaper.paper.package.v1"

    def __init__(self, kms: AdvancedKMSProvider, access_controller: AccessController) -> None:
        self._kms = kms
        self._access = access_controller
        self._nonce_guard = NonceGuard()

    @staticmethod
    def _aad(paper_id: str, centre_id: str, version: str, package_type: str) -> bytes:
        return f"paper-pkg:{paper_id}:{centre_id}:{version}:{package_type}".encode("utf-8")

    @staticmethod
    def _sig_payload(
        paper_id: str,
        centre_id: str,
        version: str,
        package_type: str,
        fingerprint_sha256: str,
        ciphertext_b64: str,
        auth_tag_b64: str,
    ) -> bytes:
        return (
            f"{paper_id}|{centre_id}|{version}|{package_type}|{fingerprint_sha256}|{ciphertext_b64}|{auth_tag_b64}"
        ).encode("utf-8")

    def encrypt_paper_package(
        self,
        paper_id: str,
        centre_id: str,
        version: str,
        package_type: str,
        plaintext_paper: bytes,
        signing_key_id: str,
        signer_actor_id: str,
    ) -> SignedEncryptedPaperPackage:
        context = f"paper:{paper_id}:{centre_id}:{version}:{package_type}"
        wrapped = self._kms.generate_data_key(context=context)
        aad = self._aad(paper_id, centre_id, version, package_type)
        iv, ct, tag = aes_256_gcm_encrypt(
            wrapped.plaintext_dek,
            plaintext_paper,
            aad,
            nonce_guard=self._nonce_guard,
            key_id=f"{context}:{wrapped.kek_version}",
        )
        ct_b64 = base64.b64encode(ct).decode("ascii")
        tag_b64 = base64.b64encode(tag).decode("ascii")
        fingerprint = hashlib.sha256(
            f"{paper_id}|{centre_id}|{version}|{package_type}".encode("utf-8") + plaintext_paper
        ).hexdigest()

        sig_payload = self._sig_payload(
            paper_id, centre_id, version, package_type, fingerprint, ct_b64, tag_b64
        )
        sig = self._kms.sign(
            key_id=signing_key_id,
            actor_id=signer_actor_id,
            domain=self.DOMAIN_PACKAGE,
            message=sig_payload,
        )
        return SignedEncryptedPaperPackage(
            paper_id=paper_id,
            centre_id=centre_id,
            version=version,
            package_type=package_type,
            kek_version=wrapped.kek_version,
            wrapped_dek_b64=wrapped.wrapped_dek_b64,
            iv_b64=base64.b64encode(iv).decode("ascii"),
            ciphertext_b64=ct_b64,
            auth_tag_b64=tag_b64,
            fingerprint_sha256=fingerprint,
            signing_key_id=signing_key_id,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )

    def verify_and_decrypt_paper_package(
        self,
        claims: TokenClaims,
        session: Optional[SessionRecord],
        package: SignedEncryptedPaperPackage,
        nonce: str,
        counter: int,
        now: Optional[datetime] = None,
    ) -> bytes:
        # Enforce Module 2 centre binding, 3-of-5 quorum, time >= T, and anti-replay
        self._access.authorize_centre_paper_access(
            claims=claims,
            session=session,
            requested_centre_id=package.centre_id,
            requested_paper_id=package.paper_id,
            nonce=nonce,
            counter=counter,
            now=now,
        )

        # Verify Ed25519 package signature before decryption
        sig_payload = self._sig_payload(
            package.paper_id,
            package.centre_id,
            package.version,
            package.package_type,
            package.fingerprint_sha256,
            package.ciphertext_b64,
            package.auth_tag_b64,
        )
        try:
            sig = base64.b64decode(package.signature_b64)
        except Exception as exc:
            raise CryptoSecurityError("Invalid package signature encoding") from exc

        if not self._kms.verify(
            key_id=package.signing_key_id,
            domain=self.DOMAIN_PACKAGE,
            message=sig_payload,
            signature=sig,
        ):
            raise CryptoSecurityError("Paper package digital signature verification failed")

        context = f"paper:{package.paper_id}:{package.centre_id}:{package.version}:{package.package_type}"
        dek = self._kms.unwrap_data_key(
            kek_version=package.kek_version,
            wrapped_dek_b64=package.wrapped_dek_b64,
            context=context,
        )
        aad = self._aad(package.paper_id, package.centre_id, package.version, package.package_type)
        return aes_256_gcm_decrypt(
            dek,
            base64.b64decode(package.iv_b64),
            base64.b64decode(package.ciphertext_b64),
            base64.b64decode(package.auth_tag_b64),
            aad,
        )

"""Compact binary OfflineReleaseAuthorization (148 bytes <= 200-byte limit)."""

import hashlib
import struct
from dataclasses import dataclass

from crypto_security import AdvancedKMSProvider, CryptoSecurityError


_HEADER_STRUCT = struct.Struct("!B16s16sHQQ12sIB16s")
_FULL_STRUCT = struct.Struct("!B16s16sHQQ12sIB16s64s")
MAX_OFFLINE_AUTH_BYTES = 200
DOMAIN_OFFLINE_AUTH = "ghostpaper.offline.auth.v1"


def hash_id_16(identifier: str) -> bytes:
    """128-bit domain-hashed binding for centre_id, paper_id, or device_id."""
    return hashlib.sha256(identifier.encode("utf-8")).digest()[:16]


@dataclass(frozen=True)
class OfflineReleaseAuthorization:
    """148-byte signed offline release token bound to centre, paper, device, T, expiry, nonce, counter, and quorum."""

    version: int
    centre_id_hash: bytes
    paper_id_hash: bytes
    pkg_version_num: int
    release_time_t: int
    expires_at: int
    nonce: bytes
    counter: int
    quorum_count: int
    device_id_hash: bytes
    signature: bytes

    def header_bytes(self) -> bytes:
        return _HEADER_STRUCT.pack(
            self.version,
            self.centre_id_hash,
            self.paper_id_hash,
            self.pkg_version_num,
            self.release_time_t,
            self.expires_at,
            self.nonce,
            self.counter,
            self.quorum_count,
            self.device_id_hash,
        )

    def to_bytes(self) -> bytes:
        encoded = _FULL_STRUCT.pack(
            self.version,
            self.centre_id_hash,
            self.paper_id_hash,
            self.pkg_version_num,
            self.release_time_t,
            self.expires_at,
            self.nonce,
            self.counter,
            self.quorum_count,
            self.device_id_hash,
            self.signature,
        )
        if len(encoded) > MAX_OFFLINE_AUTH_BYTES:
            raise CryptoSecurityError(f"Offline authorisation exceeds {MAX_OFFLINE_AUTH_BYTES} bytes: {len(encoded)}")
        return encoded

    @classmethod
    def from_bytes(cls, raw: bytes) -> "OfflineReleaseAuthorization":
        if len(raw) != _FULL_STRUCT.size:
            raise CryptoSecurityError(f"Invalid offline authorisation length: {len(raw)}")
        unpacked = _FULL_STRUCT.unpack(raw)
        return cls(*unpacked)

    @classmethod
    def issue(
        cls,
        kms: AdvancedKMSProvider,
        signing_key_id: str,
        signer_actor_id: str,
        centre_id: str,
        paper_id: str,
        device_id: str,
        pkg_version_num: int,
        release_time_t: int,
        expires_at: int,
        nonce: bytes,
        counter: int,
        quorum_count: int,
    ) -> "OfflineReleaseAuthorization":
        if len(nonce) != 12:
            raise CryptoSecurityError("Offline authorisation nonce must be 12 bytes")
        if quorum_count < 3:
            raise CryptoSecurityError("Offline authorisation requires >= 3 distinct trustee approvals")

        header = _HEADER_STRUCT.pack(
            1,
            hash_id_16(centre_id),
            hash_id_16(paper_id),
            pkg_version_num,
            release_time_t,
            expires_at,
            nonce,
            counter,
            quorum_count,
            hash_id_16(device_id),
        )
        sig = kms.sign(
            key_id=signing_key_id,
            actor_id=signer_actor_id,
            domain=DOMAIN_OFFLINE_AUTH,
            message=header,
        )
        if len(sig) != 64:
            raise CryptoSecurityError(f"Expected 64-byte Ed25519 signature, got {len(sig)}")
        return cls(
            version=1,
            centre_id_hash=hash_id_16(centre_id),
            paper_id_hash=hash_id_16(paper_id),
            pkg_version_num=pkg_version_num,
            release_time_t=release_time_t,
            expires_at=expires_at,
            nonce=nonce,
            counter=counter,
            quorum_count=quorum_count,
            device_id_hash=hash_id_16(device_id),
            signature=sig,
        )

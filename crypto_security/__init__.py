"""Ghost Paper Module 4: Advanced Cryptography & Key Management."""

from .kms import (
    AdvancedKMSProvider,
    KeyVersionMetadata,
    LocalDevKMSProvider,
    ProductionHSMKMSAdapter,
)
from .paper_crypto import PaperPackageCryptoService, SignedEncryptedPaperPackage
from .primitives import (
    CryptoSecurityError,
    NonceGuard,
    aes_256_gcm_decrypt,
    aes_256_gcm_encrypt,
    ed25519_sign,
    ed25519_verify,
    generate_ed25519_keypair,
)
from .trustee_crypto import (
    SignedReleaseAuthorization,
    SignedTrusteeApproval,
    TrusteeCryptoService,
)

__all__ = [
    "AdvancedKMSProvider",
    "CryptoSecurityError",
    "KeyVersionMetadata",
    "LocalDevKMSProvider",
    "NonceGuard",
    "PaperPackageCryptoService",
    "ProductionHSMKMSAdapter",
    "SignedEncryptedPaperPackage",
    "SignedReleaseAuthorization",
    "SignedTrusteeApproval",
    "TrusteeCryptoService",
    "aes_256_gcm_decrypt",
    "aes_256_gcm_encrypt",
    "ed25519_sign",
    "ed25519_verify",
    "generate_ed25519_keypair",
]

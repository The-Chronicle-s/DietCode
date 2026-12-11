"""Ghost Paper Module 3: Database Security & Data Protection."""

from .backup import BackupError, BackupManager, BackupReceipt
from .encryption import EncryptedEnvelope, EnvelopeCipher
from .kms import KMSProvider, LocalSimulatedKMSProvider, WrappedDataKey
from .repository import DatabaseAccessError, SecureDataRepository

__all__ = [
    "BackupError",
    "BackupManager",
    "BackupReceipt",
    "DatabaseAccessError",
    "EncryptedEnvelope",
    "EnvelopeCipher",
    "KMSProvider",
    "LocalSimulatedKMSProvider",
    "SecureDataRepository",
    "WrappedDataKey",
]

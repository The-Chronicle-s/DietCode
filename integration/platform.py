"""Unified Ghost Paper platform orchestrator integrating Modules 1-9."""

import os
from typing import Optional

from auth_access import AuthService, AuthStateStore, TokenService
from crypto_security import (
    LocalDevKMSProvider,
    PaperPackageCryptoService,
    TrusteeCryptoService,
)
from data_protection import BackupManager, EnvelopeCipher, SecureDataRepository
from hardware_security import DeviceRegistry, OfflineProvisioningService
from insider_threat import AlertAndEvidenceManager, InsiderThreatDetector
from leak_forensics import ForensicInvestigationEngine
from network_security import RateLimitRule, SecurityConfig, SecurityGateway
from paper_generation import PaperGenerationService, PaperSelectionEngine
from security_monitoring import (
    GhostCommandEngine,
    LocalTestNotificationAdapter,
    TamperEvidentAuditStore,
)


class GhostPaperPlatform:
    """Wires Modules 1-9 into one integrated examination-security platform."""

    def __init__(
        self,
        work_dir: str,
        signing_key: str,
        admin_actor_id: str = "u-adm-1",
        redis_url: str = "",
    ) -> None:
        self.work_dir = work_dir
        self.db_path = os.path.join(work_dir, "ghostpaper_data.db")
        self.audit_db_path = os.path.join(work_dir, "ghost_command_audit.db")

        # Module 1: Network & API Gateway
        self.sec_config = SecurityConfig(
            default_rate_limit=RateLimitRule(max_requests=500, window_seconds=60),
            auth_rate_limit=RateLimitRule(max_requests=50, window_seconds=60),
            brute_force_max_failures=4,
            redis_url=redis_url,
        )
        self.gateway = SecurityGateway(config=self.sec_config)

        # Module 2: Authentication & RBAC
        self.auth_store = AuthStateStore(redis_url=redis_url)
        self.token_service = TokenService(signing_key)
        self.auth = AuthService(
            gateway=self.gateway,
            store=self.auth_store,
            token_service=self.token_service,
        )

        # Module 4: Cryptography & KMS (LocalDevKMSProvider for local testing)
        self.kms = LocalDevKMSProvider(gateway=self.gateway)
        self.kms.create_signing_key("k-evidence", owner_id=admin_actor_id, version="ev-v1")
        self.kms.create_signing_key("k-gen", owner_id=admin_actor_id, version="gen-v1")
        self.kms.create_signing_key("k-pkg-signer", owner_id=admin_actor_id, version="pkg-v1")
        self.kms.create_signing_key("k-offline-auth", owner_id=admin_actor_id, version="oa-v1")
        self.kms.create_signing_key("k-forensics", owner_id=admin_actor_id, version="for-v1")
        self.kms.create_signing_key("k-cmd", owner_id=admin_actor_id, version="cmd-v1")

        self.trustee_crypto = TrusteeCryptoService(self.kms, self.auth.access_controller)
        self.paper_crypto = PaperPackageCryptoService(self.kms, self.auth.access_controller)

        # Module 3: Database Security & Envelope Encryption
        self.cipher = EnvelopeCipher(self.kms)
        self.repo = SecureDataRepository(
            db_path=self.db_path,
            cipher=self.cipher,
            access_controller=self.auth.access_controller,
            gateway=self.gateway,
        )
        self.backup_mgr = BackupManager(
            cipher=self.cipher,
            access_controller=self.auth.access_controller,
            gateway=self.gateway,
        )

        # Module 5: Hardware & Offline Centre Protection
        self.device_registry = DeviceRegistry()
        self.offline_provisioner = OfflineProvisioningService(
            kms=self.kms,
            access_controller=self.auth.access_controller,
            paper_crypto=self.paper_crypto,
            device_registry=self.device_registry,
        )

        # Module 6: Insider Threat Detection
        self.threat_detector = InsiderThreatDetector()
        self.threat_mgr = AlertAndEvidenceManager(
            detector=self.threat_detector,
            gateway=self.gateway,
            access_controller=self.auth.access_controller,
            kms=self.kms,
            evidence_signing_key_id="k-evidence",
            evidence_signer_actor_id=admin_actor_id,
        )

        # Module 7: Paper Generation & Fairness
        self.selector = PaperSelectionEngine()
        self.paper_gen = PaperGenerationService(
            selector=self.selector,
            access_controller=self.auth.access_controller,
            kms=self.kms,
            gateway=self.gateway,
            threat_mgr=self.threat_mgr,
        )

        # Module 8: Leak Forensics
        self.forensics = ForensicInvestigationEngine(
            access_controller=self.auth.access_controller,
            kms=self.kms,
            gateway=self.gateway,
            threat_mgr=self.threat_mgr,
        )

        # Module 9: GHOST COMMAND Central Monitoring
        self.audit_store = TamperEvidentAuditStore(
            db_path=self.audit_db_path,
            kms=self.kms,
            signing_key_id="k-cmd",
            signer_actor_id=admin_actor_id,
        )
        self.notifier = LocalTestNotificationAdapter()
        self.command = GhostCommandEngine(
            audit_store=self.audit_store,
            access_controller=self.auth.access_controller,
            gateway=self.gateway,
            notifier=self.notifier,
        )

    def reopen_databases(self, admin_actor_id: str = "u-adm-1") -> None:
        """Simulate process/DB restart while preserving persisted state."""
        self.repo.close()
        self.audit_store.close()
        self.repo = SecureDataRepository(
            db_path=self.db_path,
            cipher=self.cipher,
            access_controller=self.auth.access_controller,
            gateway=self.gateway,
        )
        self.audit_store = TamperEvidentAuditStore(
            db_path=self.audit_db_path,
            kms=self.kms,
            signing_key_id="k-cmd",
            signer_actor_id=admin_actor_id,
        )
        self.command = GhostCommandEngine(
            audit_store=self.audit_store,
            access_controller=self.auth.access_controller,
            gateway=self.gateway,
            notifier=self.notifier,
        )

    def close(self) -> None:
        self.repo.close()
        self.audit_store.close()

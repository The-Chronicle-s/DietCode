"""GHOST ZERO Research-Grade Integration Orchestrator (Modules 1-9 + Passport + Threshold + ConfComp)."""

from typing import Optional

from .cryptographic_data_passport import CryptographicDataPassport
from .platform import GhostPaperPlatform
from .secure_execution_simulator import SecureExecutionSimulator
from .threshold_key_demo import SimulatedThresholdKeyService


class GhostZeroOrchestrator:
    """Combines GhostPaperPlatform (Modules 1-9) with GHOST ZERO research extensions."""

    def __init__(
        self,
        work_dir: str,
        signing_key: str,
        admin_actor_id: str = "u-adm-1",
        redis_url: str = "",
    ) -> None:
        self.platform = GhostPaperPlatform(
            work_dir=work_dir,
            signing_key=signing_key,
            admin_actor_id=admin_actor_id,
            redis_url=redis_url,
        )
        self.platform.kms.create_signing_key("k-passport", owner_id=admin_actor_id, version="psp-v1")
        self.passport = CryptographicDataPassport(
            kms=self.platform.kms,
            signing_key_id="k-passport",
            signer_actor_id=admin_actor_id,
            command_engine=self.platform.command,
        )
        self.threshold_keys = SimulatedThresholdKeyService(self.platform.auth.access_controller)
        self.secure_exec = SecureExecutionSimulator(
            device_registry=self.platform.device_registry,
            kms=self.platform.kms,
            auth_signing_key_id="k-offline-auth",
        )

    def close(self) -> None:
        self.platform.close()

"""Trusted-time verification and rollback detection (fails closed when unavailable)."""

from abc import ABC, abstractmethod
from datetime import datetime, timezone


class TrustedTimeError(Exception):
    """Raised when trusted time is unavailable or clock rollback/tampering is detected."""


class TrustedTimeSource(ABC):
    """Abstract interface for a trusted time source (hardware RTC/TPM or signed time)."""

    @abstractmethod
    def current_utc(self) -> datetime:
        """Return verified UTC time or raise TrustedTimeError (fail closed)."""


class SimulatedTrustedClock(TrustedTimeSource):
    """Software-simulated trusted clock with monotonic high-water mark rollback detection.

    LIMITATION: Software clocks alone cannot guarantee absolute time security on a
    physically compromised host without hardware RTC/TPM monotonic counters or
    signed external time (e.g., GNSS/Roughtime).
    """

    def __init__(self, initial_utc: datetime, available: bool = True) -> None:
        self._current = initial_utc.astimezone(timezone.utc)
        self._high_water_mark = self._current
        self._available = available

    def set_time(self, new_utc: datetime) -> None:
        self._current = new_utc.astimezone(timezone.utc)

    def set_available(self, available: bool) -> None:
        self._available = available

    def current_utc(self) -> datetime:
        if not self._available:
            raise TrustedTimeError("Trusted time source unavailable; failing closed")
        if self._current < self._high_water_mark:
            raise TrustedTimeError(
                f"Clock rollback detected: {self._current.isoformat()} < {self._high_water_mark.isoformat()}"
            )
        self._high_water_mark = self._current
        return self._current

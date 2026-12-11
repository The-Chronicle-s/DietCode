"""Controlled local cross-module penetration-testing helpers for Ghost Paper."""

from dataclasses import dataclass
from typing import Callable, List


@dataclass(frozen=True)
class AttackOutcome:
    """Recorded outcome of a controlled local penetration test."""

    category: str
    attack_name: str
    blocked: bool
    detail: str


class PenetrationTestSuite:
    """Executes controlled local attack probes against a GhostPaperPlatform instance."""

    def __init__(self) -> None:
        self.outcomes: List[AttackOutcome] = []

    def record_probe(self, category: str, attack_name: str, fn: Callable[[], bool], detail: str) -> AttackOutcome:
        blocked = bool(fn())
        outcome = AttackOutcome(category=category, attack_name=attack_name, blocked=blocked, detail=detail)
        self.outcomes.append(outcome)
        return outcome

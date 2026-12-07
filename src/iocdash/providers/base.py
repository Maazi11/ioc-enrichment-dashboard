from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..extract import Indicator

VERDICTS = ("malicious", "suspicious", "unknown", "benign")


@dataclass
class Evidence:
    source: str
    verdict: str          # malicious | suspicious | unknown | benign
    score: int            # 0-100, how strongly this source says "malicious"
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    mitre: list[str] = field(default_factory=list)
    link: str | None = None


class Provider:
    """A source of context about an indicator. Return None when it has nothing to say."""

    name = "provider"
    supports: tuple[str, ...] = ()
    online = False

    def lookup(self, indicator: Indicator) -> Evidence | None:  # pragma: no cover - interface
        raise NotImplementedError

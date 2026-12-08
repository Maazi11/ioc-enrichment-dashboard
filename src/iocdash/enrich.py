"""Combine evidence from all providers into one explainable verdict per indicator."""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .extract import Indicator, extract
from .providers.base import Evidence, Provider
from .providers.local import AllowlistProvider, HeuristicProvider, LocalFeedProvider
from .providers.online import all_online

ROOT = Path(__file__).resolve().parents[2]
RISK_ORDER = {"malicious": 0, "suspicious": 1, "unknown": 2, "benign": 3}


@dataclass
class Result:
    indicator: Indicator
    verdict: str
    score: int
    reason: str
    evidence: list[Evidence] = field(default_factory=list)

    @property
    def mitre(self) -> list[str]:
        return sorted({t for e in self.evidence for t in e.mitre})

    def to_dict(self) -> dict[str, Any]:
        return {"indicator": self.indicator.value, "defanged": self.indicator.defanged, "type": self.indicator.type,
                "verdict": self.verdict, "score": self.score, "reason": self.reason, "mitre": self.mitre,
                "evidence": [asdict(e) for e in self.evidence]}


def classify(evidence: list[Evidence]) -> tuple[str, int, str]:
    """Allow-list wins; otherwise the strongest source decides; two independent
    suspicious sources escalate to malicious."""
    if any(e.source == "allowlist" for e in evidence):
        return "benign", 0, "allow-listed"
    if not evidence:
        return "unknown", 0, "no source has information"
    top = max(evidence, key=lambda e: (e.score, -RISK_ORDER[e.verdict]))
    suspicious_sources = {e.source for e in evidence if e.verdict in ("malicious", "suspicious")}
    if top.verdict == "suspicious" and len(suspicious_sources) >= 2:
        return "malicious", max(70, top.score), f"{len(suspicious_sources)} independent sources flag it"
    if top.verdict == "unknown" and any(e.verdict == "benign" for e in evidence):
        top = next(e for e in evidence if e.verdict == "benign")
    return top.verdict, top.score, f"{top.source}: {top.summary}"


class Enricher:
    def __init__(self, providers: list[Provider]):
        self.providers = providers

    @classmethod
    def default(cls, feed_dir: str | Path | None = None, online: bool = False, fetch=None) -> "Enricher":
        feeds = Path(feed_dir or os.environ.get("IOCDASH_FEEDS") or ROOT / "feeds")
        providers: list[Provider] = [AllowlistProvider(feeds / "allowlist.txt"), LocalFeedProvider(feeds), HeuristicProvider()]
        if online:
            providers += [p for p in all_online(fetch) if p.available]
        return cls(providers)

    def enrich(self, indicator: Indicator) -> Result:
        evidence = [e for p in self.providers if indicator.type in p.supports for e in [p.lookup(indicator)] if e]
        verdict, score, reason = classify(evidence)
        return Result(indicator, verdict, score, reason, evidence)

    def run(self, text: str) -> list[Result]:
        results = [self.enrich(i) for i in extract(text)]
        return sorted(results, key=lambda r: (RISK_ORDER[r.verdict], -r.score))


def summary(results: list[Result]) -> dict[str, Any]:
    counts = {v: sum(1 for r in results if r.verdict == v) for v in RISK_ORDER}
    types: dict[str, int] = {}
    for r in results:
        types[r.indicator.type] = types.get(r.indicator.type, 0) + 1
    return {"total": len(results), "by_verdict": counts, "by_type": types,
            "mitre": sorted({t for r in results for t in r.mitre}),
            "sources": sorted({e.source for r in results for e in r.evidence})}

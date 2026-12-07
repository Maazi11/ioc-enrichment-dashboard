"""Offline providers: local threat feeds, an allow-list and built-in heuristics.

These make the tool useful without internet access or API keys, and keep the
test suite deterministic.
"""
from __future__ import annotations

import csv
import ipaddress
import math
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from ..extract import Indicator
from .base import Evidence, Provider

THREAT_MITRE = {
    "c2": ["T1071.001"], "botnet_cc": ["T1071.001"], "malware_download": ["T1105", "T1204.002"],
    "phishing": ["T1566.002"], "payload": ["T1204.002"], "scanner": ["T1595.001"], "bruteforce": ["T1110"],
}
SUSPICIOUS_TLDS = {"xyz", "top", "zip", "mov", "click", "gq", "tk", "ml", "cf", "work", "rest", "cam", "country"}
EMPTY_FILE_HASHES = {"d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}


def _host(indicator: Indicator) -> str | None:
    if indicator.type == "url":
        return (urlsplit(indicator.value).hostname or "").lower()
    if indicator.type == "domain":
        return indicator.value.lower()
    if indicator.type == "email":
        return indicator.value.rpartition("@")[2].lower()
    return None


class LocalFeedProvider(Provider):
    """Match indicators against CSV feeds: indicator,type,threat,malware,source,first_seen,confidence."""

    name = "local-feeds"
    supports = ("ipv4", "domain", "url", "email", "md5", "sha1", "sha256")

    def __init__(self, feed_dir: str | Path):
        self.entries: dict[str, dict[str, str]] = {}
        for path in sorted(Path(feed_dir).glob("*.csv")):
            if path.name.startswith("allowlist"):
                continue
            with open(path, encoding="utf-8") as fh:
                rows = (line for line in fh if not line.startswith("#"))
                for row in csv.DictReader(rows):
                    row["feed_file"] = path.name
                    self.entries[row["indicator"].strip().lower()] = row

    def lookup(self, indicator: Indicator) -> Evidence | None:
        candidates = [indicator.value.lower()]
        host = _host(indicator)
        if host and host not in candidates:
            candidates.append(host)
        for key in candidates:
            row = self.entries.get(key)
            if row:
                confidence = int(row.get("confidence") or 75)
                via = "" if key == indicator.value.lower() else f" (via host {key})"
                return Evidence(self.name, "malicious" if confidence >= 70 else "suspicious", confidence,
                                f"Listed in {row['source']} as {row['threat']}{' / ' + row['malware'] if row.get('malware') else ''}{via}",
                                {"feed": row["feed_file"], "first_seen": row.get("first_seen"), "threat": row["threat"]},
                                THREAT_MITRE.get(row["threat"], []))
        return None


class AllowlistProvider(Provider):
    name = "allowlist"
    supports = ("ipv4", "domain", "url", "email")

    def __init__(self, path: str | Path):
        self.domains: set[str] = set()
        self.networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        p = Path(path)
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.split("#", 1)[0].strip().lower()
                if not line:
                    continue
                try:
                    self.networks.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    self.domains.add(line)

    def lookup(self, indicator: Indicator) -> Evidence | None:
        if indicator.type == "ipv4":
            ip = ipaddress.ip_address(indicator.value)
            if any(ip in n for n in self.networks):
                return Evidence(self.name, "benign", 0, "In allow-listed network")
            return None
        host = _host(indicator)
        if host and any(host == d or host.endswith("." + d) for d in self.domains):
            return Evidence(self.name, "benign", 0, f"Allow-listed domain ({host})")
        return None


def _entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


class HeuristicProvider(Provider):
    """Context that needs no feed: address scope, suspicious TLDs, DGA-like names, known empty-file hashes."""

    name = "heuristics"
    supports = ("ipv4", "domain", "url", "md5", "sha1", "sha256")

    def lookup(self, indicator: Indicator) -> Evidence | None:
        if indicator.type == "ipv4":
            ip = ipaddress.ip_address(indicator.value)
            for net, label in (("192.0.2.0/24", "TEST-NET-1"), ("198.51.100.0/24", "TEST-NET-2"), ("203.0.113.0/24", "TEST-NET-3")):
                if ip in ipaddress.ip_network(net):
                    return Evidence(self.name, "unknown", 0, f"RFC 5737 documentation range ({label}); used for examples", {"scope": "documentation"})
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return Evidence(self.name, "benign", 0, "Private / internal address (RFC 1918 or loopback)", {"scope": "internal"})
            if ip.is_multicast or ip.is_reserved:
                return Evidence(self.name, "benign", 0, "Reserved / multicast address", {"scope": "reserved"})
            return None
        if indicator.type in ("md5", "sha1", "sha256"):
            if indicator.value.lower() in EMPTY_FILE_HASHES:
                return Evidence(self.name, "benign", 0, "Hash of an empty file")
            return None
        host = _host(indicator) or ""
        label = host.split(".")[0] if host.count(".") <= 1 else host.split(".")[-2]
        reasons, score = [], 0
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            reasons.append("frequently abused TLD")
            score += 25
        if len(label) >= 12 and _entropy(label) >= 3.5 and sum(ch.isdigit() for ch in label) >= 2:
            reasons.append(f"random-looking name (entropy {_entropy(label):.2f}), possible DGA")
            score += 35
        if indicator.type == "url" and urlsplit(indicator.value).scheme == "http":
            reasons.append("plain HTTP")
            score += 5
        if not reasons:
            return None
        return Evidence(self.name, "suspicious" if score >= 25 else "unknown", min(score, 60), "; ".join(reasons))

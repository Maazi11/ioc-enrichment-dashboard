"""Optional online providers. Each needs your own free API key in an environment
variable and is only used when you pass --online (CLI) or tick "online" (web).
Keys are never written to disk or to reports.

* AbuseIPDB  - ABUSEIPDB_API_KEY - https://docs.abuseipdb.com/
* VirusTotal - VT_API_KEY        - https://docs.virustotal.com/reference/overview (free tier: 4 req/min)
* URLhaus    - URLHAUS_AUTH_KEY  - https://urlhaus-api.abuse.ch/
"""
from __future__ import annotations

import base64
import json
import os
import urllib.parse
import urllib.request
from typing import Any, Callable

from ..extract import Indicator
from .base import Evidence, Provider

Fetcher = Callable[[urllib.request.Request], dict[str, Any]]


def _default_fetch(req: urllib.request.Request) -> dict[str, Any]:
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - fixed https endpoints
        return json.loads(resp.read().decode("utf-8"))


class _Online(Provider):
    online = True
    env_var = ""

    def __init__(self, api_key: str | None = None, fetch: Fetcher | None = None):
        self.api_key = api_key or os.environ.get(self.env_var)
        self.fetch = fetch or _default_fetch
        self._cache: dict[str, Evidence | None] = {}

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    def lookup(self, indicator: Indicator) -> Evidence | None:
        if not self.available or indicator.type not in self.supports:
            return None
        key = f"{indicator.type}:{indicator.value}"
        if key not in self._cache:
            try:
                self._cache[key] = self._lookup(indicator)
            except Exception as exc:  # network errors must never break an investigation
                self._cache[key] = Evidence(self.name, "unknown", 0, f"lookup failed: {type(exc).__name__}")
        return self._cache[key]

    def _lookup(self, indicator: Indicator) -> Evidence | None:  # pragma: no cover - interface
        raise NotImplementedError


class AbuseIPDBProvider(_Online):
    name = "abuseipdb"
    env_var = "ABUSEIPDB_API_KEY"
    supports = ("ipv4",)

    def _lookup(self, indicator: Indicator) -> Evidence | None:
        url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": indicator.value, "maxAgeInDays": 90})
        data = self.fetch(urllib.request.Request(url, headers={"Key": self.api_key, "Accept": "application/json"}))["data"]
        score = int(data.get("abuseConfidenceScore", 0))
        verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "unknown"
        return Evidence(self.name, verdict, score,
                        f"Abuse confidence {score}% from {data.get('totalReports', 0)} reports; {data.get('countryCode') or '?'} / {data.get('isp') or '?'}",
                        {"usage_type": data.get("usageType"), "is_tor": data.get("isTor")}, ["T1595"] if score >= 25 else [],
                        f"https://www.abuseipdb.com/check/{indicator.value}")


class VirusTotalProvider(_Online):
    name = "virustotal"
    env_var = "VT_API_KEY"
    supports = ("ipv4", "domain", "url", "md5", "sha1", "sha256")

    def _lookup(self, indicator: Indicator) -> Evidence | None:
        t = indicator.type
        if t == "ipv4":
            path = f"ip_addresses/{indicator.value}"
        elif t == "domain":
            path = f"domains/{indicator.value}"
        elif t == "url":
            path = "urls/" + base64.urlsafe_b64encode(indicator.value.encode()).decode().strip("=")
        else:
            path = f"files/{indicator.value}"
        data = self.fetch(urllib.request.Request(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": self.api_key}))
        stats = data["data"]["attributes"].get("last_analysis_stats", {})
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 1
        score = min(100, round(100 * (mal + 0.5 * sus) / total * 3))
        verdict = "malicious" if mal >= 5 else "suspicious" if mal + sus >= 1 else "unknown"
        return Evidence(self.name, verdict, score, f"{mal} malicious / {sus} suspicious of {total} engines", {"stats": stats})


class URLhausProvider(_Online):
    name = "urlhaus"
    env_var = "URLHAUS_AUTH_KEY"
    supports = ("url", "domain")

    def _lookup(self, indicator: Indicator) -> Evidence | None:
        endpoint, field = ("url", "url") if indicator.type == "url" else ("host", "host")
        body = urllib.parse.urlencode({field: indicator.value}).encode()
        req = urllib.request.Request(f"https://urlhaus-api.abuse.ch/v1/{endpoint}/", data=body, headers={"Auth-Key": self.api_key})
        data = self.fetch(req)
        if data.get("query_status") != "ok":
            return None
        status = data.get("url_status") or ("listed" if data.get("urls") else "not listed")
        return Evidence(self.name, "malicious", 90, f"Listed by URLhaus (status: {status})", {"threat": data.get("threat")},
                        ["T1105"], data.get("urlhaus_reference"))


def all_online(fetch: Fetcher | None = None) -> list[_Online]:
    return [AbuseIPDBProvider(fetch=fetch), VirusTotalProvider(fetch=fetch), URLhausProvider(fetch=fetch)]

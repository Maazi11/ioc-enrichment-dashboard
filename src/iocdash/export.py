"""CSV, JSON, Markdown and standalone HTML exports."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

from jinja2 import Environment, PackageLoader, select_autoescape

from . import __version__
from .enrich import Result, summary


def to_json(results: list[Result], case: str) -> str:
    return json.dumps({"case": case, "generated": _now(), "tool_version": __version__, "summary": summary(results),
                       "indicators": [r.to_dict() for r in results]}, indent=2)


def to_csv(results: list[Result]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["indicator_defanged", "type", "verdict", "score", "reason", "mitre", "sources"])
    for r in results:
        w.writerow([r.indicator.defanged, r.indicator.type, r.verdict, r.score, r.reason, ";".join(r.mitre),
                    ";".join(e.source for e in r.evidence)])
    return buf.getvalue()


def to_markdown(results: list[Result], case: str) -> str:
    s = summary(results)
    lines = [f"# IOC enrichment: {case}", "", f"Generated {_now()} · {s['total']} indicators · "
             + ", ".join(f"{k}: {v}" for k, v in s["by_verdict"].items() if v), "",
             "| Verdict | Score | Type | Indicator (defanged) | Reason | ATT&CK |", "|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r.verdict.upper()} | {r.score} | {r.indicator.type} | `{r.indicator.defanged}` | {r.reason.replace('|', '/')} | {', '.join(r.mitre)} |")
    lines += ["", "## Recommended actions", ""]
    mal = [r for r in results if r.verdict == "malicious"]
    if mal:
        lines.append("- Block malicious network indicators at firewall / proxy / DNS: " + ", ".join(f"`{r.indicator.defanged}`" for r in mal if r.indicator.type in ("ipv4", "domain", "url")))
        lines.append("- Hunt for these indicators in SIEM (proxy, DNS, firewall, EDR) for the last 30 days.")
        hashes = [r for r in mal if r.indicator.type in ("md5", "sha1", "sha256")]
        if hashes:
            lines.append("- Add file hashes to EDR blocklist and search endpoints: " + ", ".join(f"`{r.indicator.value}`" for r in hashes))
    lines.append("- Re-check *unknown* indicators with an online source before closing the case.")
    return "\n".join(lines) + "\n"


def to_html(results: list[Result], case: str) -> str:
    env = Environment(loader=PackageLoader("iocdash", "templates"), autoescape=select_autoescape(["html", "j2"]))
    return env.get_template("dashboard.html.j2").render(results=[r.to_dict() for r in results], summary=summary(results),
                                                         case=case, generated=_now(), version=__version__, static=True, text="", online_available=False)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

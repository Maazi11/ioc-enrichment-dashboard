"""Extract indicators of compromise from free text (analyst notes, alerts, emails).

Handles common defanging styles: hxxp://, [.], (.), {.}, [dot], [:], [@].
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

TYPES = ("ipv4", "domain", "url", "email", "md5", "sha1", "sha256")

# Tokens that look like domains but are almost always file names in notes.
FILE_EXTENSIONS = {"exe", "dll", "sys", "txt", "log", "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx",
                   "ps1", "bat", "cmd", "vbs", "js", "jse", "hta", "sh", "py", "json", "xml", "csv", "png", "jpg", "jpeg",
                   "gif", "html", "htm", "php", "aspx", "tmp", "dat", "bin", "lnk", "iso", "img", "msi", "evtx", "pcap"}

# Common generic TLDs plus every two-letter country code. A domain whose last label is
# not one of these (e.g. "a.weber", "config.yaml") is ignored to avoid false positives.
GENERIC_TLDS = {"com", "net", "org", "info", "biz", "edu", "gov", "mil", "int", "io", "ai", "app", "dev", "cloud", "online",
                "site", "xyz", "top", "club", "shop", "store", "tech", "live", "life", "link", "click", "zip", "mov", "work",
                "rest", "cam", "country", "support", "email", "news", "blog", "space", "website", "icu", "vip", "pro", "asia",
                "mobi", "name", "tel", "today", "world", "digital", "network", "services", "solutions", "systems", "berlin",
                "example", "test", "invalid", "local", "onion", "lol", "monster", "sbs", "cfd", "bond", "quest", "buzz"}

_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.I)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_DOMAIN = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{1,62}\b")
_HASHES = [("sha256", re.compile(r"\b[a-fA-F0-9]{64}\b")), ("sha1", re.compile(r"\b[a-fA-F0-9]{40}\b")),
           ("md5", re.compile(r"\b[a-fA-F0-9]{32}\b"))]


@dataclass(frozen=True)
class Indicator:
    value: str
    type: str

    @property
    def defanged(self) -> str:
        if self.type in ("md5", "sha1", "sha256"):
            return self.value
        v = self.value.replace("http", "hxxp", 1) if self.type == "url" else self.value
        v = v.replace(".", "[.]")
        return v.replace("@", "[@]") if self.type == "email" else v


def refang(text: str) -> str:
    t = re.sub(r"hxxp", "http", text, flags=re.I)
    t = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", t, flags=re.I)
    t = re.sub(r"\[:\]", ":", t)
    t = re.sub(r"\[@\]|\[at\]|\(at\)", "@", t, flags=re.I)
    t = t.replace("[://]", "://")
    return t


def extract(text: str) -> list[Indicator]:
    """Return unique indicators in order of first appearance."""
    text = refang(text)
    found: dict[tuple[str, str], Indicator] = {}

    def add(value: str, kind: str) -> None:
        key = (kind, value.lower() if kind != "url" else value)
        if key not in found:
            found[key] = Indicator(key[1], kind)

    spans: list[tuple[int, int]] = []
    for m in _URL.finditer(text):
        url = m.group(0).rstrip(".,;:)]}")
        add(url, "url")
        spans.append((m.start(), m.start() + len(url)))
    for m in _EMAIL.finditer(text):
        add(m.group(0), "email")
        spans.append(m.span())

    def inside(pos: int) -> bool:
        return any(a <= pos < b for a, b in spans)

    for kind, rx in _HASHES:
        for m in rx.finditer(text):
            if not inside(m.start()):
                add(m.group(0), kind)
                spans.append(m.span())
    for m in _IPV4.finditer(text):
        if not inside(m.start()):
            add(m.group(0), "ipv4")
            spans.append(m.span())
    for m in _DOMAIN.finditer(text):
        if inside(m.start()):
            continue
        value = m.group(0).rstrip(".")
        tld = value.rsplit(".", 1)[-1].lower()
        if tld in FILE_EXTENSIONS or not (tld in GENERIC_TLDS or (len(tld) == 2 and tld.isalpha())):
            continue
        try:
            ipaddress.ip_address(value)
            continue
        except ValueError:
            pass
        add(value, "domain")
    order = {t: i for i, t in enumerate(TYPES)}
    return sorted(found.values(), key=lambda i: order[i.type])

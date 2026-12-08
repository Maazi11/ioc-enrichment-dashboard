"""Command line.

    python -m iocdash enrich samples/incident-notes.txt --case "INC-2026-014" --out reports/
    python -m iocdash serve
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, export
from .enrich import Enricher, summary


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # legacy Windows consoles (cp1252/cp437) can't print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="iocdash", description="Extract, enrich and classify indicators of compromise.")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    en = sub.add_parser("enrich", help="enrich IOCs found in a text file (or - for stdin)")
    en.add_argument("file")
    en.add_argument("--case", default="untitled case")
    en.add_argument("--out", default="reports")
    en.add_argument("--feeds", help="directory with CSV feeds and allowlist.txt (default: bundled feeds/)")
    en.add_argument("--online", action="store_true", help="also query AbuseIPDB / VirusTotal / URLhaus if API keys are set")
    sv = sub.add_parser("serve", help="start the web dashboard (127.0.0.1 by default)")
    sv.add_argument("--port", type=int, default=5000)
    sv.add_argument("--host", default="127.0.0.1",
                    help="interface to bind; anything other than loopback exposes the dashboard to your network")
    args = ap.parse_args(argv)

    if args.cmd == "serve":
        from .web import serve
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            print(f"warning: binding to {args.host}; the dashboard has no authentication", file=sys.stderr)
        serve(host=args.host, port=args.port)
        return 0

    try:
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    results = Enricher.default(args.feeds, online=args.online).run(text)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "iocs.json").write_text(export.to_json(results, args.case), encoding="utf-8")
    (out / "iocs.csv").write_text(export.to_csv(results), encoding="utf-8")
    (out / "iocs.md").write_text(export.to_markdown(results, args.case), encoding="utf-8")
    (out / "iocs.html").write_text(export.to_html(results, args.case), encoding="utf-8")
    s = summary(results)
    print(f"{s['total']} indicators: " + ", ".join(f"{k}={v}" for k, v in s["by_verdict"].items()))
    for r in results:
        print(f"  [{r.verdict.upper():10}] {r.score:3}  {r.indicator.type:7} {r.indicator.defanged:55} {r.reason[:70]}")
    print(f"Reports written to {out}/ (iocs.html, .json, .csv, .md)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

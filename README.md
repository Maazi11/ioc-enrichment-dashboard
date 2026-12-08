# ioc-enrichment-dashboard

[![CI](https://github.com/Maazi11/ioc-enrichment-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/Maazi11/ioc-enrichment-dashboard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Flask](https://img.shields.io/badge/Flask-dashboard-black)
![License](https://img.shields.io/badge/license-MIT-green)

A threat-intelligence workbench for SOC analysts. Paste alert text, analyst
notes or email headers. It **extracts** IPs, domains, URLs, emails and file
hashes (defanged input is fine), **enriches** them from local threat feeds and
optionally **AbuseIPDB, VirusTotal and URLhaus**, **classifies** each one as
malicious / suspicious / unknown / benign with a stated reason, and exports the
case as CSV, JSON or a Markdown report for the ticket.

![Dashboard results](screenshots/dashboard-results.png)

## Why this project
Enriching indicators is one of the most repetitive Tier-1 tasks: copy an IP into
three websites, copy the answers back into the ticket. This tool does the
lookup-and-summarise loop, keeps an evidence trail per source, and makes the
verdict explainable ("listed in feed X as C2", "2 independent sources flag it",
"allow-listed").

## Features
- **Extraction:** IPv4, domains, URLs, emails, MD5/SHA-1/SHA-256; refangs `hxxp`, `[.]`, `(.)`, `[@]`, `[://]`; rejects file names and non-TLD tokens; de-duplicates.
- **Offline enrichment** (works with no internet and no keys):
  - local CSV feeds (format modelled on abuse.ch exports) matched directly or via the URL's/email's host
  - allow-list of your own domains and networks
  - heuristics: RFC 1918 / documentation / reserved ranges, abused TLDs, DGA-like random names, known empty-file hashes
- **Online enrichment (opt-in):** AbuseIPDB, VirusTotal v3 and URLhaus, using **your own free API keys** from environment variables; results cached; network errors never break a case.
- **Explainable classification:** allow-list wins; the strongest source decides; two independent *suspicious* sources escalate to *malicious*.
- **MITRE ATT&CK** hints from the threat type (C2 → T1071.001, malware download → T1105, phishing → T1566.002, brute force → T1110).
- **Dashboard:** verdict tiles that filter the table, type filter, free-text search, expandable per-source evidence, one-click exports.
- **CLI** for scripted use and a static HTML report.

## Architecture
```mermaid
flowchart LR
    T[Alert text / notes / headers] --> X[extract.py<br/>refang · regex · TLD check · dedupe]
    X --> E[enrich.py<br/>classify per indicator]
    subgraph Providers
      A[allow-list] 
      F[local CSV feeds]
      H[heuristics]
      O[AbuseIPDB · VirusTotal · URLhaus<br/>opt-in, API keys]
    end
    A & F & H & O --> E
    E --> W[Flask dashboard<br/>filters · search · evidence]
    E --> R[export.py<br/>CSV · JSON · Markdown · HTML]
```

## Quick start
```bash
git clone https://github.com/Maazi11/ioc-enrichment-dashboard.git
cd ioc-enrichment-dashboard
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

python -m iocdash serve                 # http://127.0.0.1:5000 (localhost only)
python -m iocdash enrich samples/incident-notes.txt --case INC-2026-014 --out reports/
```

### Optional online sources
```bash
export ABUSEIPDB_API_KEY=...   # https://www.abuseipdb.com/account/api (free tier)
export VT_API_KEY=...          # https://www.virustotal.com/gui/my-apikey (free: 4 requests/min)
export URLHAUS_AUTH_KEY=...    # https://auth.abuse.ch/
python -m iocdash enrich notes.txt --online
```
(PowerShell: `$env:VT_API_KEY="..."`.) Keys are read from the environment only
and never written to reports. Only the indicator itself is sent to each API.
Don't submit sensitive internal data to third-party services.

### Run it in a container
```bash
cp .env.example .env          # optional: add API keys, the file is git-ignored
docker compose up -d --build  # http://127.0.0.1:5000
curl http://127.0.0.1:5000/healthz
```
How the image is hardened, and why:

| Setting | Why |
|---|---|
| `python:3.12-slim`, `waitress` instead of Flask's dev server | small image, production WSGI server |
| runs as UID 10001, not root | a bug in the app doesn't give root in the container |
| published on `127.0.0.1:5000` only | the dashboard has no login, so it must not be reachable from the network |
| `read_only`, `tmpfs /tmp`, `cap_drop: ALL`, `no-new-privileges` | nothing to write, no Linux capabilities, no privilege escalation |
| no API keys in the image | keys come from `.env` at runtime |
| `HEALTHCHECK` on `/healthz` | Docker (and CI) can see if the app is up |
| `IOCDASH_FEEDS` | mount your own feed directory without rebuilding |

CI builds the image on every push, starts it with the same restrictions, checks `/healthz`,
runs the sample case through the HTTP API (17 indicators expected) and asserts the container user is not root.

## Results on the sample case
[`samples/incident-notes.txt`](samples/incident-notes.txt) is a **synthetic**
incident write-up that reuses indicators from my
[phishing-email-analyzer](https://github.com/Maazi11/phishing-email-analyzer) and
[auth-log-attack-detector](https://github.com/Maazi11/auth-log-attack-detector)
samples. The bundled feeds in [`feeds/`](feeds/) are synthetic too (RFC 5737 IPs,
fictitious domains), except the EICAR test-file MD5.

```
17 indicators: malicious=10, suspicious=1, unknown=1, benign=5
  [MALICIOUS ]  95  url     hxxp://198[.]51[.]100[.]200/gate[.]php     Listed in sample-urlhaus-style as botnet_cc
  [MALICIOUS ]  70  domain  fabrikam-invoices[.]top                    2 independent sources flag it
  [SUSPICIOUS]  60  domain  xk7qz9vbl2mfp4[.]top                       abused TLD; random-looking name (entropy 3.81), possible DGA
  [BENIGN    ]   0  domain  cdn[.]contoso[.]com                        allow-listed
  ...
```
Full output: [`examples/`](examples/) (CLI output, HTML, CSV, JSON, Markdown report).

| Input | Filtered to malicious |
|---|---|
| ![Input](screenshots/dashboard-input.png) | ![Filter](screenshots/dashboard-filter-malicious.png) |

## Using real threat feeds
Drop CSV files with the header
`indicator,type,threat,malware,source,first_seen,confidence` into a folder and
pass `--feeds <folder>`. Free sources you can convert: abuse.ch
[URLhaus](https://urlhaus.abuse.ch/), [ThreatFox](https://threatfox.abuse.ch/),
[Feodo Tracker](https://feodotracker.abuse.ch/), and
[MalwareBazaar](https://bazaar.abuse.ch/). Check each feed's terms of use.

## Testing
```bash
pytest -v
```
34 tests: extraction and false-positive rejection, refanging, each local
provider, **online providers against mocked API responses** (no keys or network
needed), caching and error containment, classification rules, the sample case
end-to-end, exports, CLI (incl. loopback-by-default serving), Flask routes incl. `/healthz`, feed-directory override, and HTML-injection escaping. The CI container job additionally tests the built image.

## Skills demonstrated
Threat-intelligence enrichment · IOC handling and defanging · working with security
APIs (AbuseIPDB, VirusTotal, URLhaus) · risk classification · MITRE ATT&CK ·
Flask web development · secure templating · testing with mocks · CI.

## Limitations
- Online providers are implemented against the documented APIs and tested with mocked responses; they have not yet been run with live keys in this repository.
- IPv6 indicators are not extracted yet.
- Domain validation uses a built-in TLD list (all two-letter ccTLDs plus common gTLDs), so rare gTLDs are skipped.
- The dashboard keeps no history; each analysis is stateless. Use the exports to keep records.
- Development server only. Run behind a proper WSGI server if it is ever shared beyond localhost.

## Roadmap
- [ ] Live-key validation run and rate-limit handling for VirusTotal's free tier
- [ ] IPv6 and CIDR indicators
- [ ] Feed downloader/converter for abuse.ch exports
- [ ] STIX 2.1 export and MISP import
- [ ] Case history (SQLite)
- [x] Container image with hardened compose file and CI smoke test

## References
- abuse.ch APIs: https://urlhaus-api.abuse.ch/ · AbuseIPDB API v2: https://docs.abuseipdb.com/ · VirusTotal API v3: https://docs.virustotal.com/
- Inspired by tools in [awesome-cyber-security](https://github.com/okhosting/awesome-cyber-security) and [awesome-threat-intelligence](https://github.com/hslatman/awesome-threat-intelligence). No code copied.

## License
MIT

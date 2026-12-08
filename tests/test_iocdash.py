import json
from pathlib import Path

import pytest

from iocdash import cli, export
from iocdash.enrich import Enricher, classify
from iocdash.extract import Indicator, extract, refang
from iocdash.providers.base import Evidence
from iocdash.providers.local import AllowlistProvider, HeuristicProvider, LocalFeedProvider
from iocdash.providers.online import AbuseIPDBProvider, URLhausProvider, VirusTotalProvider
from iocdash.web import create_app

ROOT = Path(__file__).resolve().parents[1]
FEEDS = ROOT / "feeds"
NOTES = (ROOT / "samples" / "incident-notes.txt").read_text()


def types(text):
    return {(i.type, i.value) for i in extract(text)}


# ------------------------------------------------------------------ extraction
def test_refang_variants():
    assert refang("hxxps://evil[.]com/a and bad(.)org and x[@]y[.]com and 1.2.3[.]4") == \
        "https://evil.com/a and bad.org and x@y.com and 1.2.3.4"


def test_extracts_each_type():
    text = ("visit hxxp://bad[.]example/x, mail a@b.example, host evil.xyz, ip 203.0.113.5, "
            "md5 44d88612fea8a8f36de82e1278abb02f sha1 " + "a" * 40 + " sha256 " + "b" * 64)
    got = types(text)
    assert ("url", "http://bad.example/x") in got
    assert ("email", "a@b.example") in got and ("domain", "evil.xyz") in got and ("ipv4", "203.0.113.5") in got
    assert {t for t, _ in got} >= {"md5", "sha1", "sha256"}


def test_no_duplicates_and_domains_inside_urls_or_emails_not_repeated():
    got = types("http://evil.xyz/a http://evil.xyz/a user@evil.xyz")
    assert ("domain", "evil.xyz") not in got
    assert len([g for g in got if g[0] == "url"]) == 1


@pytest.mark.parametrize("text", ["report.pdf", "Invoice_7781.pdf.exe", "config.yaml", "a.weber", "version 1.2.3", "999.1.1.1"])
def test_false_positives_rejected(text):
    assert extract(text) == []


def test_sha256_not_also_reported_as_md5():
    assert [i.type for i in extract("c" * 64)] == ["sha256"]


def test_defang():
    assert Indicator("http://evil.xyz/a", "url").defanged == "hxxp://evil[.]xyz/a"
    assert Indicator("a@b.com", "email").defanged == "a[@]b[.]com"


# ------------------------------------------------------------------ providers
def test_local_feed_match_direct_and_via_host():
    feed = LocalFeedProvider(FEEDS)
    direct = feed.lookup(Indicator("203.0.113.66", "ipv4"))
    assert direct.verdict == "malicious" and "T1566.002" in direct.mitre
    via = feed.lookup(Indicator("http://c0ntoso.com/login", "url"))
    assert via and "via host c0ntoso.com" in via.summary
    assert feed.lookup(Indicator("8.8.8.8", "ipv4")) is None


def test_allowlist_domains_and_networks():
    allow = AllowlistProvider(FEEDS / "allowlist.txt")
    assert allow.lookup(Indicator("cdn.contoso.com", "domain")).verdict == "benign"
    assert allow.lookup(Indicator("10.1.2.3", "ipv4")).verdict == "benign"
    assert allow.lookup(Indicator("notcontoso.com", "domain")) is None


@pytest.mark.parametrize("ind,verdict", [
    (Indicator("192.168.1.10", "ipv4"), "benign"),
    (Indicator("198.51.100.4", "ipv4"), "unknown"),
    (Indicator("d41d8cd98f00b204e9800998ecf8427e", "md5"), "benign"),
    (Indicator("xk7qz9vbl2mfp4.top", "domain"), "suspicious"),
])
def test_heuristics(ind, verdict):
    assert HeuristicProvider().lookup(ind).verdict == verdict


def test_heuristics_silent_for_normal_domain():
    assert HeuristicProvider().lookup(Indicator("wikipedia.org", "domain")) is None


# ------------------------------------------------------------------ online providers (mocked HTTP)
def test_abuseipdb_parsing_and_key_header():
    seen = {}

    def fake(req):
        seen["key"] = req.get_header("Key")
        seen["url"] = req.full_url
        return {"data": {"abuseConfidenceScore": 88, "totalReports": 41, "countryCode": "NL", "isp": "Example Hosting"}}
    ev = AbuseIPDBProvider(api_key="k", fetch=fake).lookup(Indicator("203.0.113.5", "ipv4"))
    assert ev.verdict == "malicious" and ev.score == 88 and "41 reports" in ev.summary
    assert seen["key"] == "k" and "ipAddress=203.0.113.5" in seen["url"]


def test_virustotal_url_id_and_verdict():
    def fake(req):
        assert req.full_url.startswith("https://www.virustotal.com/api/v3/urls/")
        assert "=" not in req.full_url.rsplit("/", 1)[1]
        return {"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 60, "undetected": 20}}}}
    ev = VirusTotalProvider(api_key="k", fetch=fake).lookup(Indicator("http://evil.xyz/a", "url"))
    assert ev.verdict == "malicious" and "7 malicious" in ev.summary


def test_urlhaus_not_listed_returns_none():
    assert URLhausProvider(api_key="k", fetch=lambda req: {"query_status": "no_results"}).lookup(Indicator("evil.xyz", "domain")) is None


def test_online_provider_without_key_is_skipped_and_errors_are_contained(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    assert VirusTotalProvider().lookup(Indicator("evil.xyz", "domain")) is None

    def boom(req):
        raise TimeoutError
    ev = VirusTotalProvider(api_key="k", fetch=boom).lookup(Indicator("evil.xyz", "domain"))
    assert ev.verdict == "unknown" and "TimeoutError" in ev.summary


def test_online_results_are_cached():
    calls = []

    def fake(req):
        calls.append(1)
        return {"data": {"abuseConfidenceScore": 0, "totalReports": 0}}
    p = AbuseIPDBProvider(api_key="k", fetch=fake)
    p.lookup(Indicator("203.0.113.5", "ipv4"))
    p.lookup(Indicator("203.0.113.5", "ipv4"))
    assert len(calls) == 1


# ------------------------------------------------------------------ classification
def test_classify_rules():
    mal = Evidence("a", "malicious", 90, "x")
    sus1, sus2 = Evidence("a", "suspicious", 40, "x"), Evidence("b", "suspicious", 30, "y")
    assert classify([])[0] == "unknown"
    assert classify([mal, Evidence("allowlist", "benign", 0, "ok")])[0] == "benign"
    assert classify([sus1])[0] == "suspicious"
    assert classify([sus1, sus2])[:2] == ("malicious", 70)
    assert classify([mal, sus1])[:2] == ("malicious", 90)


def test_end_to_end_incident_notes():
    results = {r.indicator.value: r for r in Enricher.default().run(NOTES)}
    assert results["http://198.51.100.200/gate.php"].verdict == "malicious"
    assert results["fabrikam-invoices.top"].reason == "2 independent sources flag it"
    assert results["xk7qz9vbl2mfp4.top"].verdict == "suspicious"
    assert results["cdn.contoso.com"].verdict == "benign"
    assert results["10.0.1.31"].verdict == "benign"
    assert "T1071.001" in results["update-check.northwind-cdn.example"].mitre
    assert len(results) == 17


def test_online_flag_uses_available_providers_only(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "k")
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
    names = [p.name for p in Enricher.default(online=True, fetch=lambda r: {}).providers]
    assert "abuseipdb" in names and "virustotal" not in names


# ------------------------------------------------------------------ exports, CLI, web
def test_exports(tmp_path):
    results = Enricher.default().run(NOTES)
    data = json.loads(export.to_json(results, "INC-1"))
    assert data["summary"]["by_verdict"]["malicious"] == 10
    csv_text = export.to_csv(results)
    assert csv_text.splitlines()[0].startswith("indicator_defanged") and "hxxp://198[.]51[.]100[.]200" in csv_text
    assert "Block malicious network indicators" in export.to_markdown(results, "INC-1")
    assert "<table" in export.to_html(results, "INC-1")


def test_cli(tmp_path, capsys):
    assert cli.main(["enrich", str(ROOT / "samples" / "incident-notes.txt"), "--case", "INC-2026-014", "--out", str(tmp_path)]) == 0
    assert {p.name for p in tmp_path.iterdir()} == {"iocs.json", "iocs.csv", "iocs.md", "iocs.html"}
    assert "17 indicators" in capsys.readouterr().out
    assert cli.main(["enrich", str(tmp_path / "missing.txt"), "--out", str(tmp_path)]) == 1


@pytest.fixture
def client():
    app = create_app()
    app.testing = True
    return app.test_client()


def test_web_index_and_analyze(client):
    assert client.get("/").status_code == 200
    r = client.post("/analyze", data={"text": NOTES, "case": "INC-2026-014"})
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "hxxp://198[.]51[.]100[.]200/gate[.]php" in html and "INC-2026-014" in html


def test_web_exports(client):
    r = client.post("/export/csv", data={"text": NOTES, "case": "INC 2026/014"})
    assert r.status_code == 200 and 'filename="ioc-inc-2026-014.csv"' in r.headers["Content-Disposition"]
    assert client.post("/export/json", data={"text": NOTES}).get_json()["summary"]["total"] == 17
    assert client.post("/export/exe", data={"text": NOTES}).status_code == 400


def test_web_escapes_user_input(client):
    html = client.post("/analyze", data={"text": "<script>alert(1)</script> evil.xyz", "case": "<b>x</b>"}).get_data(as_text=True)
    assert "<script>alert(1)" not in html and "&lt;script&gt;" in html and "<b>x</b>" not in html


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    body = r.get_json()
    assert body["status"] == "ok" and body["version"]


def test_cli_serve_defaults_to_loopback(monkeypatch, capsys):
    import iocdash.web as web
    from iocdash.cli import main
    seen = {}
    monkeypatch.setattr(web, "serve", lambda host, port: seen.update(host=host, port=port))
    assert main(["serve"]) == 0
    assert seen == {"host": "127.0.0.1", "port": 5000}
    assert "warning" not in capsys.readouterr().err
    assert main(["serve", "--host", "0.0.0.0", "--port", "8080"]) == 0
    assert seen == {"host": "0.0.0.0", "port": 8080}
    assert "no authentication" in capsys.readouterr().err


def test_feed_dir_from_environment(tmp_path, monkeypatch):
    from iocdash.enrich import Enricher
    (tmp_path / "allowlist.txt").write_text("", encoding="utf-8")
    (tmp_path / "custom.csv").write_text(
        "indicator,type,threat,malware,source,first_seen,confidence\n"
        "evil-feed-test.example,domain,c2,TestRAT,unit-test,2026-12-08,95\n", encoding="utf-8")
    monkeypatch.setenv("IOCDASH_FEEDS", str(tmp_path))
    (r,) = [x for x in Enricher.default().run("seen evil-feed-test[.]example today") if x.indicator.value == "evil-feed-test.example"]
    assert r.verdict == "malicious"

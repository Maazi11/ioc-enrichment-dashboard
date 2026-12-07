# IOC enrichment: INC-2026-014

Generated 2026-12-07 19:43 UTC · 17 indicators · malicious: 10, suspicious: 1, unknown: 1, benign: 5

| Verdict | Score | Type | Indicator (defanged) | Reason | ATT&CK |
|---|---|---|---|---|---|
| MALICIOUS | 100 | md5 | `44d88612fea8a8f36de82e1278abb02f` | local-feeds: Listed in eicar.org (test signature) as payload / EICAR-test-file | T1204.002 |
| MALICIOUS | 95 | url | `hxxp://198[.]51[.]100[.]200/gate[.]php` | local-feeds: Listed in sample-urlhaus-style as botnet_cc / QakBot-sim | T1071.001 |
| MALICIOUS | 90 | url | `hxxp://contoso[.]com[.]account-verify[.]xyz/login?user=a[.]weber` | local-feeds: Listed in sample-phish-feed as phishing (via host contoso.com.account-verify.xyz) | T1566.002 |
| MALICIOUS | 90 | email | `it-support[@]c0ntoso[.]com` | local-feeds: Listed in sample-phish-feed as phishing (via host c0ntoso.com) | T1566.002 |
| MALICIOUS | 90 | sha256 | `8e4d922bf0464c4793f52dfff7bb4dedde595c4652dba1731736ff472708345d` | local-feeds: Listed in sample-malware-bazaar-style as payload / Invoice-dropper-sim | T1204.002 |
| MALICIOUS | 85 | ipv4 | `203[.]0[.]113[.]99` | local-feeds: Listed in sample-honeypot as bruteforce | T1110 |
| MALICIOUS | 85 | domain | `update-check[.]northwind-cdn[.]example` | local-feeds: Listed in sample-c2-tracker as c2 / AsyncRAT-sim | T1071.001 |
| MALICIOUS | 80 | ipv4 | `203[.]0[.]113[.]66` | local-feeds: Listed in sample-phish-infra as phishing | T1566.002 |
| MALICIOUS | 75 | ipv4 | `192[.]0[.]2[.]77` | local-feeds: Listed in sample-honeypot as bruteforce | T1110 |
| MALICIOUS | 70 | domain | `fabrikam-invoices[.]top` | 2 independent sources flag it | T1105, T1204.002 |
| SUSPICIOUS | 60 | domain | `xk7qz9vbl2mfp4[.]top` | heuristics: frequently abused TLD; random-looking name (entropy 3.81), possible DGA |  |
| UNKNOWN | 0 | email | `helpdesk-reset[@]mail-collector[.]example` | no source has information |  |
| BENIGN | 0 | ipv4 | `10[.]0[.]0[.]25` | allow-listed |  |
| BENIGN | 0 | ipv4 | `10[.]0[.]1[.]31` | allow-listed |  |
| BENIGN | 0 | domain | `portal[.]contoso[.]com` | allow-listed |  |
| BENIGN | 0 | domain | `cdn[.]contoso[.]com` | allow-listed |  |
| BENIGN | 0 | md5 | `d41d8cd98f00b204e9800998ecf8427e` | heuristics: Hash of an empty file |  |

## Recommended actions

- Block malicious network indicators at firewall / proxy / DNS: `hxxp://198[.]51[.]100[.]200/gate[.]php`, `hxxp://contoso[.]com[.]account-verify[.]xyz/login?user=a[.]weber`, `203[.]0[.]113[.]99`, `update-check[.]northwind-cdn[.]example`, `203[.]0[.]113[.]66`, `192[.]0[.]2[.]77`, `fabrikam-invoices[.]top`
- Hunt for these indicators in SIEM (proxy, DNS, firewall, EDR) for the last 30 days.
- Add file hashes to EDR blocklist and search endpoints: `44d88612fea8a8f36de82e1278abb02f`, `8e4d922bf0464c4793f52dfff7bb4dedde595c4652dba1731736ff472708345d`
- Re-check *unknown* indicators with an online source before closing the case.

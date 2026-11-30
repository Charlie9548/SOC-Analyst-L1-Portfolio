# Project 3: Phishing Email Investigation

SOC Analyst L1 portfolio project. Triage and enrichment of two phishing_pot samples (`sample-10003.eml`, `sample-10005.eml`) using a custom Python script plus public threat-intelligence tools. Analysis date: **28 Nov 2026**.

Full write-up: [`Phishing_Investigation_Report.pdf`](Phishing_Investigation_Report.pdf)

## Verdicts

- **sample-10003**: Suspected brand-impersonation phishing (Ledger crypto-wallet lure). Confidence: moderate. Landing page unconfirmed.
- **sample-10005**: Suspected malicious spam/scam campaign (German-language radar-detector promotion). Confidence: moderate. Credential phishing not established; landing page unconfirmed.

## Key findings

### sample-10003
- Display name `[ LΕDGΕR ]` uses **two Greek Epsilon (U+0395)** characters instead of Latin "E" (flagged by the script).
- Sent via a legitimate bulk-mail platform (Rule): SPF, DKIM and DMARC all **pass**, sending IP `91[.]240[.]194[.]7` scores 0/92 on VirusTotal and 4% on AbuseIPDB. The malicious call rests on content, not reputation.
- Urgent subject ("Final Notice: Device Update Needed Immediately").
- All Rule click-tracking links now redirect to a 404 page, so the real destination could not be recovered.
- Open question: From domain is the platform's own domain (`rule[.]se`), which is unusual for ESP abuse.

### sample-10005
- DKIM signed by `suntlzynb[.]aeronovahq[.]co[.]uk`, which does **not align** with the From domain `naturespaints[.]com`; DMARC `bestguesspass` (no DMARC record).
- `aeronovahq[.]co[.]uk` was created **16 Jan 2026**, about 12 weeks before the email. `naturespaints[.]com` is an aged domain that is now unregistered.
- URLs use a **wildcard-DNS service** (`cloud-xip[.]com`) with random subdomains and per-recipient tokens, hosted on Azure IP `172[.]202[.]98[.]170` (9 AbuseIPDB reports starting 4 Mar 2026).
- urlscan.io could not scan any of the three submitted URLs.

### Lessons
- Authentication pass does not mean trustworthy.
- Reputation "clean" is not "benign", and "Unrated" is not "clean".
- Domain age and DKIM/From alignment add real signal.
- Capture landing pages at report time; tracking links expire.

## MITRE ATT&CK

- T1566.002 Phishing: Spearphishing Link (both; destination unconfirmed)
- T1656 Impersonation (10003)
- T1583.001 Acquire Infrastructure: Domains (10005)
- T1584.001 Compromise Infrastructure: Domains (10005, possible)

## Method

1. Parse the `.eml` with `eml_triage.py` (sender check, authentication, hops, defanged URLs, attachments).
2. Check sender identity, lookalike characters and SPF/DKIM/DMARC alignment.
3. Enrich IPs (VirusTotal, AbuseIPDB) and domains (who.is, VirusTotal).
4. Submit URLs to urlscan.io; confirm wildcard-DNS behaviour with a DNS lookup.
5. Assess, map to MITRE ATT&CK, recommend actions.

## Repository layout

- `Phishing_Investigation_Report.pdf`: full report with all 25 figures
- `triage-output/`: script output for both samples (UTF-8)
- `iocs/iocs.txt`: defanged indicators
- `screenshots/`: evidence, numbered Figure 1 to 25 as in the report
- `eml_triage.py`: Python script used to triage both samples (read-only, safe)

The sample `.eml` files are malicious artefacts and are not included. They come from the [phishing_pot](https://github.com/rf-peixoto/phishing_pot) repository.

## Evidence

![Figure 1: sample-10003 triage output](screenshots/fig01_output-10003-triage.png)

![Figure 2: sample-10005 triage output](screenshots/fig02_output-10005-triage.png)

Other figures: see the `screenshots/` folder (AbuseIPDB, VirusTotal, urlscan.io, who.is, DNS lookup).

## Limitations

- Landing pages were not recoverable (links dead about 7.5 months after the emails).
- Reputation, WHOIS and DNS data are point-in-time (28 Nov 2026).
- Hypotheses (Rule account abuse, hijacked `naturespaints[.]com`, cloud-VM sender) are unconfirmed.
- Two samples only; no sandbox detonation; public urlscan.io scans were used.

All indicators are defanged. Do not open them.

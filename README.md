# BEC & Phishing Watchtower

A zero-cost, serverless DevSecOps pipeline built on GitHub Actions and GitHub Pages to detect **Business Email Compromise (BEC) lookalike domains**, **Microsoft 365 / device-code phishing indicators**, and **active scam domains** that bypass standard SPF, DKIM, and DMARC checks.

- **Live Dashboard:** https://kugbere.github.io/phish-watchtower/
- **Plain Blocklist:** https://kugbere.github.io/phish-watchtower/blocklist.txt
- **HOSTS Blocklist (Pi-hole / DNS filters):** https://kugbere.github.io/phish-watchtower/hosts.txt
- **Adblock List (AdGuard / ABP):** https://kugbere.github.io/phish-watchtower/adblock.txt

## Architecture & Security Controls

- **Lookalike discovery:** `dnstwist` checks registered typosquatting and homoglyph permutations for published `MX` records (avoiding outbound port 25 probing).
- **Domain age enrichment:** ICANN RDAP (`rdap.org`) flags newly registered `MX`-enabled domains.
- **Threat intelligence:** Combines OpenPhish Community, Phishing.Database, and optional **abuse.ch ThreatFox & URLhaus** enrichment (`device-code-phishing`, `Microsoft365`, `aitm`, `bec`).
- **Automated triage:** Compares each scan against the previous published `report.json` and opens deduplicated GitHub Issues (`mx-lookalike`) with an incident response checklist when new `MX`-enabled lookalikes appear.
- **Least-privilege CI/CD:** Separate jobs isolate `ABUSECH_AUTH_KEY`, `pages: write`, and `issues: write`, backed by Python `unittest` quality gates and DOM-safe (`textContent`) rendering.

## Responsible Use & Legal Notice

1. **Authorized targets only:** Only configure `dnstwist` scanning in `brands.json` for domains you own or have explicit authorization to monitor. Do not use this repository for unauthorized reconnaissance, harassment, or offensive activity.
2. **Do not interact with flagged domains:** Never open flagged domains in a regular browser, download files from them, or enter credentials. Analyze indicators offline or inside properly isolated sandboxes.
3. **False positives:** A registered lookalike domain with an `MX` record may belong to a legitimate business or a defensive registration. Always verify ownership and review mail flow logs before blocking domains or filing takedown requests.
4. **Threat feed licensing:** OpenPhish Community is provided for non-commercial/personal use. Public threat feed data is attributed to OpenPhish, Phishing.Database, and abuse.ch (ThreatFox / URLhaus). Users are responsible for complying with each feed’s current terms of service.

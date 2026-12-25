import datetime as dt
import ipaddress
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHING_DB_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/refs/heads/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE1.txt"
)
THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_RECENT_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/"
USER_AGENT = "PhishWatchtower/1.1 (+https://github.com)"

LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DEFAULT_ABUSECH_TAGS = [
    "device-code-phishing",
    "microsoft365",
    "m365",
    "office365",
    "phishing",
    "aitm",
    "bec",
]
HIGH_PRIORITY_TAGS = {"device-code-phishing", "microsoft365", "m365", "office365", "aitm", "bec"}


def extract_domain(entry: str) -> str:
    value = str(entry).strip().lower()
    if not value or value.startswith("#"):
        return ""
    if "://" in value:
        parsed = urllib.parse.urlparse(value)
        host = parsed.hostname or ""
    else:
        host = value.split("/")[0].split("?")[0]
        # Strip port from host:port or ipv4:port while ignoring bracketed IPv6
        if ":" in host and not host.startswith("[") and host.count(":") == 1:
            host = host.split(":")[0]
    return host.strip(".").strip("[]")


def to_ascii_domain(domain: str) -> str:
    cleaned = domain.strip().lower().strip(".")
    if not cleaned:
        return ""
    try:
        return cleaned.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def is_valid_domain(domain: str) -> bool:
    ascii_domain = to_ascii_domain(domain)
    if not ascii_domain or len(ascii_domain) > 253 or "." not in ascii_domain:
        return False
    try:
        ipaddress.ip_address(ascii_domain)
        return False
    except ValueError:
        pass
    labels = ascii_domain.split(".")
    return all(LABEL_RE.match(label) for label in labels)


def fetch_lines(url: str, timeout: int = 20, max_lines: int = 100000) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
        return raw.splitlines()[:max_lines]
    except Exception as exc:
        print(f"WARN: could not fetch {url}: {exc}")
        return []


def fetch_json(
    url: str,
    method: str = "GET",
    payload: dict | None = None,
    headers: dict | None = None,
    timeout: int = 20,
) -> dict | None:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            print(f"WARN: HTTP {exc.code} from {url}")
        return None
    except Exception as exc:
        print(f"WARN: request failed for {url}: {exc}")
        return None


def parse_iso_date(value: str) -> dt.datetime | None:
    if not value:
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def get_domain_age_days(domain: str, now: dt.datetime | None = None) -> int | None:
    now = now or dt.datetime.now(dt.timezone.utc)
    url = f"https://rdap.org/domain/{urllib.parse.quote(domain)}"
    data = fetch_json(url, timeout=15)
    if not data:
        return None
    for event in data.get("events", []):
        if event.get("eventAction") == "registration":
            reg_dt = parse_iso_date(event.get("eventDate", ""))
            if reg_dt:
                return max((now - reg_dt).days, 0)
    return None


def _normalize_tags(raw_tags) -> list[str]:
    if isinstance(raw_tags, list):
        return [str(t).strip().lower() for t in raw_tags if t]
    if isinstance(raw_tags, str):
        return [t.strip().lower() for t in raw_tags.split(",") if t.strip()]
    return []


def parse_threatfox_iocs(
    payload: dict | None,
    keywords: set[str],
    target_tags: set[str],
) -> list[dict]:
    if not isinstance(payload, dict) or payload.get("query_status") != "ok":
        return []
    entries = payload.get("data")
    if not isinstance(entries, list):
        return []
    results = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        domain = to_ascii_domain(extract_domain(entry.get("ioc", "")))
        if not is_valid_domain(domain):
            continue
        tags = _normalize_tags(entry.get("tags"))
        tag_match = any(t in target_tags for t in tags)
        kw_match = any(k in domain for k in keywords if len(k) >= 4)
        if tag_match or kw_match:
            results.append({
                "domain": domain,
                "source": "threatfox",
                "tags": tags,
                "malware": str(entry.get("malware_printable") or ""),
                "threat_type": str(entry.get("threat_type") or ""),
            })
    return results


def parse_urlhaus_urls(
    payload: dict | None,
    keywords: set[str],
    target_tags: set[str],
) -> list[dict]:
    if not isinstance(payload, dict) or payload.get("query_status") != "ok":
        return []
    urls = payload.get("urls")
    if not isinstance(urls, list):
        return []
    results = []
    for item in urls:
        if not isinstance(item, dict):
            continue
        raw = item.get("host") or item.get("url") or ""
        domain = to_ascii_domain(extract_domain(raw))
        if not is_valid_domain(domain):
            continue
        tags = _normalize_tags(item.get("tags"))
        tag_match = any(t in target_tags for t in tags)
        kw_match = any(k in domain for k in keywords if len(k) >= 4)
        if tag_match or kw_match:
            results.append({
                "domain": domain,
                "source": "urlhaus",
                "tags": tags,
                "malware": str(item.get("threat") or ""),
                "threat_type": "url_distribution",
            })
    return results


def fetch_abusech_intel(
    auth_key: str,
    keywords: set[str],
    target_tags: set[str],
) -> dict[str, dict]:
    if not auth_key:
        print("INFO: ABUSECH_AUTH_KEY not set; skipping ThreatFox/URLhaus enrichment.")
        return {}

    headers = {"Auth-Key": auth_key}
    intel: dict[str, dict] = {}

    def merge(items: list[dict]) -> None:
        for item in items:
            d = item["domain"]
            rec = intel.setdefault(d, {"sources": set(), "tags": set(), "notes": set()})
            rec["sources"].add(item["source"])
            rec["tags"].update(item["tags"])
            if item.get("malware"):
                rec["notes"].add(item["malware"])

    queries = [
        {"query": "get_iocs", "days": 7},
        {"query": "taginfo", "tag": "device-code-phishing", "limit": 50},
        {"query": "taginfo", "tag": "Microsoft365", "limit": 50},
    ]
    for q in queries:
        resp = fetch_json(THREATFOX_API_URL, method="POST", payload=q, headers=headers)
        merge(parse_threatfox_iocs(resp, keywords, target_tags))
        time.sleep(0.5)

    urlhaus_resp = fetch_json(URLHAUS_RECENT_URL, method="GET", headers=headers)
    merge(parse_urlhaus_urls(urlhaus_resp, keywords, target_tags))

    print(f"INFO: abuse.ch enrichment matched {len(intel)} relevant domains.")
    return intel


def score_candidate(
    in_feed: bool,
    has_mx: bool,
    age_days: int | None,
    keyword_hit: bool,
    new_domain_days: int = 30,
    abusech_sources: set[str] | None = None,
    abusech_tags: set[str] | None = None,
) -> tuple[int, str, list[str]]:
    score = 0
    reasons = []
    sources = abusech_sources or set()
    tags = abusech_tags or set()

    if in_feed:
        score += 60
        reasons.append("active_phishing_feed")
    if keyword_hit and not in_feed:
        score += 50
        reasons.append("brand_keyword_in_feed")
    if "threatfox" in sources:
        score += 50
        reasons.append("abusech_threatfox")
    if "urlhaus" in sources:
        score += 40
        reasons.append("abusech_urlhaus")
    if tags & HIGH_PRIORITY_TAGS:
        score += 20
        reasons.append("m365_or_device_code_tag")
    if has_mx:
        score += 40
        reasons.append("mx_record_present")
    elif not in_feed and not keyword_hit and not sources:
        score += 20
        reasons.append("registered_lookalike")
    if age_days is not None and age_days <= new_domain_days:
        score += 30
        reasons.append(f"newly_registered_{age_days}d")

    if score >= 60:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"
    return score, level, reasons


def find_new_mx_lookalikes(
    current_findings: list[dict],
    previous_report: dict | None,
    max_issues: int = 5,
) -> list[dict]:
    excluded_fuzzers = {"feed_keyword_match", "abusech_intel"}
    prev_mx = {
        str(f.get("domain", "")).strip().lower()
        for f in (previous_report or {}).get("findings", [])
        if f.get("has_mx") and f.get("fuzzer") not in excluded_fuzzers
    }
    fresh = [
        {
            "domain": f["domain"],
            "brand": f["brand"],
            "score": f["score"],
            "level": f["level"],
            "age_days": f.get("age_days"),
            "mx_records": (f.get("mx_records") or [])[:3],
            "reasons": f.get("reasons") or [],
        }
        for f in current_findings
        if f.get("has_mx")
        and f.get("fuzzer") not in excluded_fuzzers
        and str(f.get("domain", "")).strip().lower() not in prev_mx
    ]
    fresh.sort(key=lambda x: (-x["score"], x["domain"]))
    return fresh[:max(max_issues, 0)]


def format_blocklists(domains: list[str], generated_at: str) -> tuple[str, str, str]:
    clean = sorted({to_ascii_domain(d) for d in domains if is_valid_domain(d)})
    plain = "\n".join(clean) + ("\n" if clean else "")
    hosts_lines = [
        f"# BEC & Phishing Watchtower HOSTS blocklist (updated {generated_at})",
        "# Defensive use only. Test before enforcing in production.",
    ] + [f"0.0.0.0 {d}" for d in clean]
    adblock_lines = [
        "! Title: BEC & Phishing Watchtower Blocklist",
        f"! Last modified: {generated_at}",
        "! Defensive use only. Compatible with Adblock-style DNS filters.",
    ] + [f"||{d}^" for d in clean]
    return plain, "\n".join(hosts_lines) + "\n", "\n".join(adblock_lines) + "\n"


def run_dnstwist(domain: str) -> list[dict]:
    cmd = ["dnstwist", "--registered", "--format", "json", domain]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            print(f"WARN: dnstwist failed for {domain}: {proc.stderr[:200]}")
            return []
        return json.loads(proc.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as exc:
        print(f"WARN: dnstwist error for {domain}: {exc}")
        return []


def build_html(report_filename: str = "report.json") -> str:
    return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>BEC &amp; Phishing Watchtower</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 960px; margin: 24px auto; padding: 0 16px; color: #1f2937; }
    h1 { font-size: 1.5rem; margin-bottom: 4px; }
    .meta { color: #6b7280; font-size: 0.9rem; margin-bottom: 12px; }
    .notice { background: #fef3c7; border: 1px solid #f59e0b; padding: 8px 12px; border-radius: 6px; font-size: 0.85rem; margin-bottom: 14px; }
    input { width: 100%; box-sizing: border-box; padding: 10px; font-size: 1rem; margin-bottom: 12px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid #e5e7eb; word-break: break-all; }
    .HIGH { color: #b91c1c; font-weight: 600; }
    .MEDIUM { color: #b45309; font-weight: 600; }
    .LOW { color: #374151; }
  </style>
</head>
<body>
  <h1>BEC &amp; Phishing Watchtower</h1>
  <div class="meta" id="meta">Loading latest threat report...</div>
  <div class="notice">Defensive monitoring only: do not open flagged domains in a regular browser or enter credentials.</div>
  <input id="search" type="search" placeholder="Check or filter a suspicious domain, tag, or brand...">
  <div id="status"></div>
  <table>
    <thead><tr><th>Domain</th><th>Risk</th><th>Score</th><th>Signals / Tags</th><th>Age (d)</th></tr></thead>
    <tbody id="rows"></tbody>
  </table>
  <p class="meta">
    Feeds: <a href="report.json">report.json</a> |
    <a href="blocklist.txt">blocklist.txt</a> (plain) |
    <a href="hosts.txt">hosts.txt</a> (Pi-hole/HOSTS) |
    <a href="adblock.txt">adblock.txt</a> (AdGuard/ABP)
  </p>
  <script>
    let allFindings = [];
    let feedSet = new Set();
    function render(items) {
      const tbody = document.getElementById('rows');
      tbody.textContent = '';
      items.slice(0, 250).forEach(f => {
        const tr = document.createElement('tr');
        const tdDomain = document.createElement('td'); tdDomain.textContent = f.domain;
        const tdLevel = document.createElement('td'); tdLevel.textContent = f.level; tdLevel.className = f.level;
        const tdScore = document.createElement('td'); tdScore.textContent = String(f.score);
        const info = [].concat(f.reasons || [], f.tags || []);
        const tdSignals = document.createElement('td'); tdSignals.textContent = info.join(', ');
        const tdAge = document.createElement('td'); tdAge.textContent = f.age_days == null ? '-' : String(f.age_days);
        tr.append(tdDomain, tdLevel, tdScore, tdSignals, tdAge);
        tbody.appendChild(tr);
      });
    }
    fetch('""" + report_filename + """').then(r => r.json()).then(data => {
      allFindings = data.findings || [];
      feedSet = new Set(data.blocklist_preview || []);
      document.getElementById('meta').textContent =
        'Updated ' + data.generated_at +
        ' | Feed domains: ' + data.feed_count +
        ' | abuse.ch matches: ' + (data.abusech_count || 0) +
        ' | High-risk: ' + data.high_risk_count +
        ' | New MX lookalikes: ' + (data.new_mx_count || 0);
      render(allFindings);
    });
    document.getElementById('search').addEventListener('input', e => {
      const q = e.target.value.trim().toLowerCase();
      const status = document.getElementById('status');
      if (!q) { status.textContent = ''; render(allFindings); return; }
      const filtered = allFindings.filter(f =>
        f.domain.includes(q) ||
        (f.brand || '').includes(q) ||
        (f.tags || []).some(t => t.includes(q))
      );
      render(filtered);
      if (feedSet.has(q)) {
        status.textContent = 'WARNING: Exact match found in active blocklist.';
        status.className = 'HIGH';
      } else {
        status.textContent = filtered.length ? '' : 'No match in indexed findings (always verify independently).';
        status.className = 'meta';
      }
    });
  </script>
</body>
</html>
"""


def main() -> None:
    cfg = json.loads(Path("brands.json").read_text(encoding="utf-8"))
    max_rdap = int(cfg.get("max_rdap_checks", 15))
    new_days = int(cfg.get("new_domain_days", 30))
    max_issues = int(cfg.get("max_issues_per_run", 5))
    target_tags = {t.strip().lower() for t in cfg.get("abusech_tags", DEFAULT_ABUSECH_TAGS)}

    all_keywords = {
        k.strip().lower()
        for b in cfg.get("brands", [])
        for k in b.get("keywords", [])
        if len(k.strip()) >= 4
    }

    openphish_domains = {to_ascii_domain(extract_domain(x)) for x in fetch_lines(OPENPHISH_URL)}
    phishdb_domains = {to_ascii_domain(extract_domain(x)) for x in fetch_lines(PHISHING_DB_URL)}
    feed_domains = {d for d in (openphish_domains | phishdb_domains) if is_valid_domain(d)}

    abusech_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    abusech_intel = fetch_abusech_intel(abusech_key, all_keywords, target_tags)

    prev_url = os.environ.get("PREV_REPORT_URL", "").strip()
    previous_report = fetch_json(prev_url, timeout=15) if prev_url else None
    if previous_report:
        print("INFO: loaded previous report.json for MX lookalike diff.")
    else:
        print("INFO: no previous report.json found; treating current MX lookalikes as initial baseline.")

    findings: list[dict] = []
    seen: set[str] = set()
    rdap_used = 0
    now = dt.datetime.now(dt.timezone.utc)
    generated_at = now.strftime("%Y-%m-%d %H:%M UTC")

    for brand in cfg.get("brands", []):
        base_domain = brand["domain"].strip().lower()
        keywords = [k.strip().lower() for k in brand.get("keywords", []) if len(k.strip()) >= 4]

        for entry in run_dnstwist(base_domain):
            candidate = to_ascii_domain(entry.get("domain", ""))
            fuzzer = entry.get("fuzzer", "")
            if not candidate or fuzzer == "*original" or candidate == base_domain or candidate in seen:
                continue
            seen.add(candidate)
            has_mx = bool(entry.get("dns_mx"))
            in_feed = candidate in feed_domains
            ac = abusech_intel.get(candidate)

            age_days = None
            if has_mx and rdap_used < max_rdap:
                age_days = get_domain_age_days(candidate, now=now)
                rdap_used += 1
                time.sleep(1.0)

            score, level, reasons = score_candidate(
                in_feed=in_feed,
                has_mx=has_mx,
                age_days=age_days,
                keyword_hit=False,
                new_domain_days=new_days,
                abusech_sources=ac["sources"] if ac else None,
                abusech_tags=ac["tags"] if ac else None,
            )
            findings.append({
                "brand": base_domain,
                "domain": candidate,
                "fuzzer": fuzzer,
                "has_mx": has_mx,
                "mx_records": entry.get("dns_mx", []),
                "ip_addresses": entry.get("dns_a", []),
                "age_days": age_days,
                "score": score,
                "level": level,
                "reasons": reasons,
                "tags": sorted(ac["tags"]) if ac else [],
            })

        kw_hits = 0
        for bad_domain in sorted(feed_domains):
            if bad_domain in seen or bad_domain == base_domain:
                continue
            if any(k in bad_domain for k in keywords):
                seen.add(bad_domain)
                ac = abusech_intel.get(bad_domain)
                score, level, reasons = score_candidate(
                    in_feed=True,
                    has_mx=False,
                    age_days=None,
                    keyword_hit=True,
                    new_domain_days=new_days,
                    abusech_sources=ac["sources"] if ac else None,
                    abusech_tags=ac["tags"] if ac else None,
                )
                findings.append({
                    "brand": base_domain,
                    "domain": bad_domain,
                    "fuzzer": "feed_keyword_match",
                    "has_mx": False,
                    "mx_records": [],
                    "ip_addresses": [],
                    "age_days": None,
                    "score": score,
                    "level": level,
                    "reasons": reasons,
                    "tags": sorted(ac["tags"]) if ac else [],
                })
                kw_hits += 1
                if kw_hits >= 100:
                    break

    # Surface standalone ThreatFox/URLhaus M365 and device-code-phishing domains
    ac_added = 0
    for domain in sorted(abusech_intel.keys()):
        if domain in seen:
            continue
        seen.add(domain)
        ac = abusech_intel[domain]
        in_feed = domain in feed_domains
        score, level, reasons = score_candidate(
            in_feed=in_feed,
            has_mx=False,
            age_days=None,
            keyword_hit=False,
            new_domain_days=new_days,
            abusech_sources=ac["sources"],
            abusech_tags=ac["tags"],
        )
        findings.append({
            "brand": "community-m365-intel",
            "domain": domain,
            "fuzzer": "abusech_intel",
            "has_mx": False,
            "mx_records": [],
            "ip_addresses": [],
            "age_days": None,
            "score": score,
            "level": level,
            "reasons": reasons,
            "tags": sorted(ac["tags"]),
        })
        ac_added += 1
        if ac_added >= 100:
            break

    findings.sort(key=lambda x: (-x["score"], x["domain"]))
    high_risk = [f for f in findings if f["level"] == "HIGH"]
    new_mx_lookalikes = find_new_mx_lookalikes(findings, previous_report, max_issues=max_issues)

    out_dir = Path("site")
    out_dir.mkdir(exist_ok=True)

    blocklist_candidates = (
        {f["domain"] for f in high_risk}
        | {d for d in openphish_domains if is_valid_domain(d)}
    )
    plain_txt, hosts_txt, adblock_txt = format_blocklists(list(blocklist_candidates), generated_at)
    (out_dir / "blocklist.txt").write_text(plain_txt, encoding="utf-8")
    (out_dir / "hosts.txt").write_text(hosts_txt, encoding="utf-8")
    (out_dir / "adblock.txt").write_text(adblock_txt, encoding="utf-8")

    clean_blocklist = [line for line in plain_txt.splitlines() if line]
    report = {
        "generated_at": generated_at,
        "feed_count": len(feed_domains),
        "abusech_count": len(abusech_intel),
        "high_risk_count": len(high_risk),
        "new_mx_count": len(new_mx_lookalikes),
        "findings": findings[:500],
        "blocklist_preview": clean_blocklist[:2000],
    }
    (out_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    frontend = Path("web/index.html")
    if frontend.exists():
        (out_dir / "index.html").write_text(frontend.read_text(encoding="utf-8"), encoding="utf-8")
    else:
        (out_dir / "index.html").write_text(build_html(), encoding="utf-8")
    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        compact_mx = json.dumps(new_mx_lookalikes, ensure_ascii=True, separators=(",", ":"))
        sample = ", ".join(f["domain"] for f in high_risk[:3])
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"high_count={len(high_risk)}\n")
            fh.write(f"sample_domains={sample}\n")
            fh.write(f"new_mx_count={len(new_mx_lookalikes)}\n")
            fh.write(f"new_mx_json={compact_mx}\n")

    print(
        f"Done: {len(findings)} findings ({len(high_risk)} HIGH), "
        f"{len(abusech_intel)} abuse.ch hits, {len(new_mx_lookalikes)} new MX lookalikes."
    )


if __name__ == "__main__":
    main()

import datetime as dt
import json
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHING_DB_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/"
    "Phishing.Database/refs/heads/master/phishing-domains-ACTIVE.txt"
)
USER_AGENT = "PhishWatchtower/1.0 (+https://github.com)"


def extract_domain(entry: str) -> str:
    value = entry.strip().lower()
    if not value or value.startswith("#"):
        return ""
    if "://" in value:
        parsed = urllib.parse.urlparse(value)
        host = parsed.hostname or ""
    else:
        host = value.split("/")[0].split(":")[0]
    return host.strip(".")


def fetch_lines(url: str, timeout: int = 20, max_lines: int = 100000) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
        return raw.splitlines()[:max_lines]
    except Exception as exc:
        print(f"WARN: could not fetch {url}: {exc}")
        return []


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
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                reg_dt = parse_iso_date(event.get("eventDate", ""))
                if reg_dt:
                    return max((now - reg_dt).days, 0)
    except (urllib.error.HTTPError, urllib.error.URLError, json.JSONDecodeError, TimeoutError):
        return None
    return None


def score_candidate(
    in_feed: bool,
    has_mx: bool,
    age_days: int | None,
    keyword_hit: bool,
    new_domain_days: int = 30,
) -> tuple[int, str, list[str]]:
    score = 0
    reasons = []
    if in_feed:
        score += 60
        reasons.append("active_phishing_feed")
    if keyword_hit and not in_feed:
        score += 50
        reasons.append("brand_keyword_in_feed")
    if has_mx:
        score += 40
        reasons.append("mx_record_present")
    elif not in_feed and not keyword_hit:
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
    body { font-family: system-ui, sans-serif; max-width: 900px; margin: 24px auto; padding: 0 16px; color: #1f2937; }
    h1 { font-size: 1.5rem; margin-bottom: 4px; }
    .meta { color: #6b7280; font-size: 0.9rem; margin-bottom: 16px; }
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
  <input id="search" type="search" placeholder="Check or filter a suspicious domain or brand...">
  <div id="status"></div>
  <table>
    <thead><tr><th>Domain</th><th>Risk</th><th>Score</th><th>Signals</th><th>Age (d)</th></tr></thead>
    <tbody id="rows"></tbody>
  </table>
  <p class="meta">Raw outputs: <a href="report.json">report.json</a> | <a href="blocklist.txt">blocklist.txt</a></p>
  <script>
    let allFindings = [];
    let feedSet = new Set();
    function render(items) {
      const tbody = document.getElementById('rows');
      tbody.textContent = '';
      items.slice(0, 200).forEach(f => {
        const tr = document.createElement('tr');
        const tdDomain = document.createElement('td'); tdDomain.textContent = f.domain;
        const tdLevel = document.createElement('td'); tdLevel.textContent = f.level; tdLevel.className = f.level;
        const tdScore = document.createElement('td'); tdScore.textContent = String(f.score);
        const tdSignals = document.createElement('td'); tdSignals.textContent = (f.reasons || []).join(', ');
        const tdAge = document.createElement('td'); tdAge.textContent = f.age_days == null ? '-' : String(f.age_days);
        tr.append(tdDomain, tdLevel, tdScore, tdSignals, tdAge);
        tbody.appendChild(tr);
      });
    }
    fetch('""" + report_filename + """').then(r => r.json()).then(data => {
      allFindings = data.findings || [];
      feedSet = new Set(data.blocklist_preview || []);
      document.getElementById('meta').textContent =
        'Updated ' + data.generated_at + ' | Feed domains indexed: ' + data.feed_count +
        ' | High-risk alerts: ' + data.high_risk_count;
      render(allFindings);
    });
    document.getElementById('search').addEventListener('input', e => {
      const q = e.target.value.trim().toLowerCase();
      const status = document.getElementById('status');
      if (!q) { status.textContent = ''; render(allFindings); return; }
      const filtered = allFindings.filter(f => f.domain.includes(q) || (f.brand || '').includes(q));
      render(filtered);
      if (feedSet.has(q)) {
        status.textContent = 'WARNING: Exact match found in active phishing blocklist.';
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

    openphish_domains = {extract_domain(x) for x in fetch_lines(OPENPHISH_URL)}
    phishdb_domains = {extract_domain(x) for x in fetch_lines(PHISHING_DB_URL)}
    feed_domains = {d for d in (openphish_domains | phishdb_domains) if d}

    findings: list[dict] = []
    seen: set[str] = set()
    rdap_used = 0
    now = dt.datetime.now(dt.timezone.utc)

    for brand in cfg.get("brands", []):
        base_domain = brand["domain"].strip().lower()
        keywords = [k.strip().lower() for k in brand.get("keywords", []) if len(k.strip()) >= 4]

        for entry in run_dnstwist(base_domain):
            candidate = entry.get("domain", "").strip().lower()
            fuzzer = entry.get("fuzzer", "")
            if not candidate or fuzzer == "*original" or candidate == base_domain or candidate in seen:
                continue
            seen.add(candidate)
            has_mx = bool(entry.get("dns_mx"))
            in_feed = candidate in feed_domains

            age_days = None
            if has_mx and rdap_used < max_rdap:
                age_days = get_domain_age_days(candidate, now=now)
                rdap_used += 1
                time.sleep(1.0)

            score, level, reasons = score_candidate(in_feed, has_mx, age_days, False, new_days)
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
            })

        # Flag active phishing feed domains containing protected brand keywords
        kw_hits = 0
        for bad_domain in sorted(feed_domains):
            if bad_domain in seen or bad_domain == base_domain:
                continue
            if any(k in bad_domain for k in keywords):
                seen.add(bad_domain)
                score, level, reasons = score_candidate(True, False, None, True, new_days)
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
                })
                kw_hits += 1
                if kw_hits >= 100:
                    break

    findings.sort(key=lambda x: (-x["score"], x["domain"]))
    high_risk = [f for f in findings if f["level"] == "HIGH"]

    out_dir = Path("site")
    out_dir.mkdir(exist_ok=True)

    # Keep blocklist capped cleanly for fast loading and manageable repo/Pages size
    blocklist_domains = sorted({f["domain"] for f in high_risk} | set(sorted(openphish_domains - {""})))
    (out_dir / "blocklist.txt").write_text("\n".join(blocklist_domains) + "\n", encoding="utf-8")

    report = {
        "generated_at": now.strftime("%Y-%m-%d %H:%M UTC"),
        "feed_count": len(feed_domains),
        "high_risk_count": len(high_risk),
        "findings": findings[:500],
        "blocklist_preview": blocklist_domains[:2000],
    }
    (out_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out_dir / "index.html").write_text(build_html(), encoding="utf-8")

    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"high_count={len(high_risk)}\n")
            sample = ", ".join(f["domain"] for f in high_risk[:3])
            fh.write(f"sample_domains={sample}\n")

    print(f"Done: {len(findings)} findings ({len(high_risk)} HIGH), {len(feed_domains)} feed domains.")


if __name__ == "__main__":
    main()

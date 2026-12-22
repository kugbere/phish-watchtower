import json
import os
import urllib.error
import urllib.request

API_BASE = "https://api.github.com"
API_VERSION = "2022-11-28"


def issue_title_for(domain: str, brand: str) -> str:
    return f"[MX Lookalike] {domain} ({brand})"


def has_existing_issue(existing_issues: list[dict], domain: str) -> bool:
    needle = f"[mx lookalike] {domain.strip().lower()}"
    for issue in existing_issues:
        title = str(issue.get("title", "")).strip().lower()
        if title == needle or title.startswith(f"{needle} ("):
            return True
    return False


def build_issue_body(item: dict) -> str:
    mx_list = item.get("mx_records") or []
    mx_text = ", ".join(f"`{m}`" for m in mx_list) if mx_list else "Present (details unavailable)"
    age_text = f"{item['age_days']} days" if item.get("age_days") is not None else "Unknown (RDAP unavailable or throttled)"
    reasons_text = ", ".join(item.get("reasons") or []) or "mx_record_present"

    return (
        f"### New MX-Enabled Lookalike Detected\n\n"
        f"| Field | Value |\n"
        f"|---|---|\n"
        f"| **Lookalike domain** | `{item['domain']}` |\n"
        f"| **Monitored brand** | `{item['brand']}` |\n"
        f"| **Risk** | **{item['level']}** (score {item['score']}) |\n"
        f"| **Domain age** | {age_text} |\n"
        f"| **MX records** | {mx_text} |\n"
        f"| **Signals** | `{reasons_text}` |\n\n"
        f"### Incident Triage Checklist\n"
        f"- [ ] Confirm whether `{item['domain']}` is an authorized/defensive registration or legitimate third party.\n"
        f"- [ ] Search Exchange Online / email logs (Message Trace) for inbound or outbound messages involving this domain.\n"
        f"- [ ] Check DMARC/SPF/DKIM anomalies or impersonation complaints referencing this domain.\n"
        f"- [ ] If malicious or unauthorized: add to tenant block lists, warn Finance/Exec staff, and initiate registrar takedown.\n"
        f"- [ ] Record final disposition (Benign / Monitoring / Blocked) before closing.\n\n"
        f"> **Safety note:** Do not open this domain in a regular browser or enter credentials on any page it hosts."
    )


def gh_request(method: str, url: str, token: str, payload: dict | None = None) -> tuple[int, object]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": "PhishWatchtower-IssueBot/1.0",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="ignore")
        print(f"WARN: GitHub API {exc.code} for {method} {url}: {body[:200]}")
        return exc.code, None


def list_existing_issues(repo: str, token: str) -> list[dict]:
    collected: list[dict] = []
    for page in range(1, 6):
        url = f"{API_BASE}/repos/{repo}/issues?state=all&labels=mx-lookalike&per_page=100&page={page}"
        status, data = gh_request("GET", url, token)
        if status != 200 or not isinstance(data, list) or not data:
            break
        collected.extend(data)
        if len(data) < 100:
            break
    return collected


def create_issue(repo: str, token: str, item: dict) -> bool:
    url = f"{API_BASE}/repos/{repo}/issues"
    payload = {
        "title": issue_title_for(item["domain"], item["brand"]),
        "body": build_issue_body(item),
        "labels": ["mx-lookalike", "triage"],
    }
    status, _ = gh_request("POST", url, token, payload)
    if status == 422:
        # Retry without labels if label creation is restricted
        payload.pop("labels", None)
        status, _ = gh_request("POST", url, token, payload)
    return 200 <= status < 300


def main() -> None:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    raw_payload = os.environ.get("NEW_MX_PAYLOAD", "[]").strip()

    if not token or not repo:
        print("WARN: GITHUB_TOKEN or GITHUB_REPOSITORY missing; skipping issue creation.")
        return

    try:
        items = json.loads(raw_payload) if raw_payload else []
    except json.JSONDecodeError as exc:
        print(f"WARN: invalid NEW_MX_PAYLOAD JSON: {exc}")
        return

    if not isinstance(items, list) or not items:
        print("INFO: no new MX-enabled lookalikes to open issues for.")
        return

    existing = list_existing_issues(repo, token)
    created = 0
    for item in items:
        domain = str(item.get("domain", "")).strip().lower()
        if not domain:
            continue
        if has_existing_issue(existing, domain):
            print(f"INFO: skipping duplicate issue for {domain}")
            continue
        if create_issue(repo, token, item):
            print(f"INFO: created triage issue for {domain}")
            existing.append({"title": issue_title_for(domain, item["brand"])})
            created += 1

    print(f"Done: created {created} new triage issue(s).")


if __name__ == "__main__":
    main()

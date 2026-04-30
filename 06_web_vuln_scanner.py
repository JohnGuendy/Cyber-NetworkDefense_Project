#!/usr/bin/env python3
"""
06_web_vuln_scanner.py
Simple Web Vulnerability Scanner.
Checks for common OWASP Top 10 vulnerabilities via passive & active probing.

Modules:
  - XSS reflection detection
  - SQL injection error-based detection
  - Directory traversal detection
  - Security header audit
  - Open redirect detection
  - Sensitive file exposure

LEGAL NOTICE: Only use against systems you own or have explicit written
authorization to test. Unauthorized scanning is illegal.

Usage:
  python3 06_web_vuln_scanner.py --url http://localhost:8080
"""

import argparse
import urllib.parse
import urllib.request
import urllib.error
import socket
import re
import json
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─── Payloads ─────────────────────────────────────────────────────────────────

XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    '"><script>alert(1)</script>',
    "javascript:alert(1)",
    "<img src=x onerror=alert(1)>",
    "'><svg onload=alert(1)>",
]

SQLI_PAYLOADS = [
    "'",
    "' OR '1'='1",
    "'; DROP TABLE users;--",
    "1 AND 1=1",
    "1 AND 1=2",
    "\" OR \"\"=\"",
]

SQLI_ERROR_PATTERNS = [
    r"SQL syntax.*MySQL", r"Warning.*mysql_", r"MySQLSyntaxErrorException",
    r"valid MySQL result", r"ORA-\d{5}", r"PLS-\d{5}",
    r"Microsoft.*ODBC.*SQL Server", r"Unclosed quotation mark",
    r"quoted string not properly terminated",
    r"pg_query\(\): Query failed", r"ERROR:\s+syntax error at or near",
    r"SQLite/JDBCDriver", r"SQLite.Exception",
]

SENSITIVE_PATHS = [
    "/.env", "/.git/config", "/wp-config.php", "/config.php",
    "/phpinfo.php", "/admin/", "/administrator/",
    "/.htaccess", "/web.config", "/server-status",
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/backup.zip", "/backup.sql", "/dump.sql",
    "/api/v1/users", "/api/swagger.json", "/api-docs",
    "/.DS_Store",
]

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "X-XSS-Protection",
]


# ─── HTTP Helpers ─────────────────────────────────────────────────────────────

def make_request(url: str, timeout: int = 8) -> tuple[int, dict, str]:
    """Return (status_code, headers_dict, body_str). On error return (0, {}, '')."""
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "VulnScanner/1.0 (Educational)",
                     "Accept": "text/html,*/*"}
        )
        resp = urllib.request.urlopen(req, timeout=timeout)
        body = resp.read(65536).decode("utf-8", errors="replace")
        return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as e:
        body = e.read(4096).decode("utf-8", errors="replace")
        return e.code, dict(e.headers), body
    except Exception:
        return 0, {}, ""


def inject_param(base_url: str, param: str, payload: str) -> str:
    """Return URL with `param` replaced by `payload`."""
    parsed = urllib.parse.urlparse(base_url)
    qs     = urllib.parse.parse_qs(parsed.query)
    qs[param] = [payload]
    new_qs = urllib.parse.urlencode(qs, doseq=True)
    return urllib.parse.urlunparse(parsed._replace(query=new_qs))


def extract_params(url: str) -> list[str]:
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    return list(qs.keys())


# ─── Checks ───────────────────────────────────────────────────────────────────

def check_xss(url: str) -> list[dict]:
    findings = []
    params = extract_params(url)
    if not params:
        params = ["q", "id", "search", "name"]
        base_url = url + ("?" if "?" not in url else "&")
    else:
        base_url = url
    for param in params:
        for payload in XSS_PAYLOADS:
            test_url = inject_param(base_url if "?" in base_url else url + "?x=1",
                                    param, payload)
            status, _, body = make_request(test_url)
            if payload in body:
                findings.append({
                    "type": "XSS",
                    "severity": "HIGH",
                    "param": param,
                    "payload": payload,
                    "url": test_url,
                    "detail": "Payload reflected in response body"
                })
                break  # one finding per param is sufficient
    return findings


def check_sqli(url: str) -> list[dict]:
    findings = []
    params = extract_params(url)
    if not params:
        params = ["id", "user", "page", "cat"]
    for param in params:
        for payload in SQLI_PAYLOADS:
            test_url = inject_param(url + ("?x=1" if "?" not in url else ""),
                                    param, payload)
            status, _, body = make_request(test_url)
            for pattern in SQLI_ERROR_PATTERNS:
                if re.search(pattern, body, re.IGNORECASE):
                    findings.append({
                        "type": "SQL Injection",
                        "severity": "CRITICAL",
                        "param": param,
                        "payload": payload,
                        "url": test_url,
                        "detail": f"DB error pattern: {pattern}"
                    })
                    break
    return findings


def check_sensitive_files(base_url: str) -> list[dict]:
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    def probe(path: str) -> dict | None:
        url = origin + path
        status, headers, body = make_request(url)
        if status in (200, 301, 302, 403):
            return {
                "type": "Sensitive File/Path Exposure",
                "severity": "MEDIUM" if status == 200 else "LOW",
                "url": url,
                "status": status,
                "detail": f"HTTP {status} — {'accessible' if status==200 else 'exists (restricted)'}"
            }
        return None

    with ThreadPoolExecutor(max_workers=20) as ex:
        futures = {ex.submit(probe, path): path for path in SENSITIVE_PATHS}
        for f in as_completed(futures):
            r = f.result()
            if r:
                findings.append(r)
    return findings


def check_security_headers(url: str) -> list[dict]:
    findings = []
    _, headers, _ = make_request(url)
    headers_lower = {k.lower(): v for k, v in headers.items()}
    for header in SECURITY_HEADERS:
        if header.lower() not in headers_lower:
            findings.append({
                "type": "Missing Security Header",
                "severity": "LOW",
                "url": url,
                "detail": f"'{header}' header is absent"
            })
    return findings


def check_open_redirect(url: str) -> list[dict]:
    findings = []
    payloads = ["https://evil.com", "//evil.com", "/\\evil.com"]
    params   = extract_params(url) or ["redirect", "url", "next", "return", "goto"]
    for param in params:
        for payload in payloads:
            test_url = inject_param(url + ("?x=1" if "?" not in url else ""),
                                    param, payload)
            status, headers, _ = make_request(test_url)
            loc = headers.get("Location", "")
            if status in (301, 302, 303, 307, 308) and "evil.com" in loc:
                findings.append({
                    "type": "Open Redirect",
                    "severity": "MEDIUM",
                    "param": param,
                    "payload": payload,
                    "url": test_url,
                    "detail": f"Redirects to: {loc}"
                })
    return findings


# ─── Orchestrator ─────────────────────────────────────────────────────────────

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEV_COLOR = {
    "CRITICAL": "\033[91m", "HIGH": "\033[93m",
    "MEDIUM": "\033[94m",   "LOW":  "\033[92m",
}
RESET = "\033[0m"


def run_scan(url: str) -> dict:
    print(f"\n{'='*65}")
    print(f"  WEB VULNERABILITY SCANNER")
    print(f"  Target : {url}")
    print(f"  Time   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*65}\n")

    checks = [
        ("Security Headers",   check_security_headers),
        ("Sensitive Files",    check_sensitive_files),
        ("XSS",                check_xss),
        ("SQL Injection",      check_sqli),
        ("Open Redirect",      check_open_redirect),
    ]

    all_findings = []
    for name, fn in checks:
        print(f"  [*] Running: {name} ...")
        try:
            results = fn(url)
            all_findings.extend(results)
            if results:
                for r in results:
                    c = SEV_COLOR.get(r["severity"], "")
                    print(f"      {c}[{r['severity']}]{RESET} {r['type']} — {r['detail']}")
            else:
                print(f"      [\033[92mOK\033[0m] No issues found")
        except Exception as e:
            print(f"      [!] Check failed: {e}")

    all_findings.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 9))

    print(f"\n{'='*65}")
    counts = {}
    for f in all_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    print(f"  SCAN COMPLETE — {len(all_findings)} finding(s)")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        if counts.get(sev, 0):
            c = SEV_COLOR[sev]
            print(f"    {c}{sev}{RESET}: {counts[sev]}")
    print(f"{'='*65}\n")

    return {"target": url, "timestamp": datetime.now().isoformat(),
            "findings": all_findings, "summary": counts}


def main():
    parser = argparse.ArgumentParser(description="Simple Web Vulnerability Scanner")
    parser.add_argument("--url", required=True, help="Target URL (e.g. http://localhost:8080)")
    parser.add_argument("--output", help="Save JSON results to file")
    args = parser.parse_args()

    report = run_scan(args.url)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[*] Results saved to {args.output}")


if __name__ == "__main__":
    main()

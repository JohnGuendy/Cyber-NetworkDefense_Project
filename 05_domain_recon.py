#!/usr/bin/env python3
"""
05_domain_recon.py
Domain Reconnaissance / Footprinting Script.
Gathers OSINT-level information about a target domain using only
standard Python libraries and public DNS/WHOIS data.

Modules:
  - DNS resolution (A, MX, NS, TXT, CNAME, SOA)
  - Reverse DNS lookup
  - WHOIS via IANA whois.iana.org
  - Subdomain enumeration via wordlist brute-force
  - HTTP header fingerprinting
  - SSL/TLS certificate inspection

Usage:
  python3 05_domain_recon.py --domain example.com
  python3 05_domain_recon.py --domain example.com --subdomains --http
"""

import socket
import ssl
import argparse
import json
import concurrent.futures
from datetime import datetime
from urllib.request import urlopen, Request
from urllib.error import URLError

# ─── DNS Resolution ───────────────────────────────────────────────────────────

def resolve_a(domain: str) -> list[str]:
    try:
        return list({r[4][0] for r in socket.getaddrinfo(domain, None)})
    except socket.gaierror:
        return []


def resolve_mx(domain: str) -> list[str]:
    """Use nslookup/dig subprocess fallback for MX."""
    import subprocess
    try:
        out = subprocess.run(["nslookup", "-type=MX", domain],
                             capture_output=True, text=True, timeout=10).stdout
        return [line.strip() for line in out.splitlines()
                if "mail exchanger" in line.lower()]
    except Exception:
        return []


def resolve_txt(domain: str) -> list[str]:
    import subprocess
    try:
        out = subprocess.run(["nslookup", "-type=TXT", domain],
                             capture_output=True, text=True, timeout=10).stdout
        return [line.strip() for line in out.splitlines()
                if '"' in line]
    except Exception:
        return []


def resolve_ns(domain: str) -> list[str]:
    import subprocess
    try:
        out = subprocess.run(["nslookup", "-type=NS", domain],
                             capture_output=True, text=True, timeout=10).stdout
        return [line.strip() for line in out.splitlines()
                if "nameserver" in line.lower()]
    except Exception:
        return []


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "No PTR record"


# ─── SSL Certificate ──────────────────────────────────────────────────────────

def get_ssl_cert(domain: str, port: int = 443) -> dict:
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.create_connection((domain, port), timeout=5),
                             server_hostname=domain) as ssock:
            cert = ssock.getpeercert()
            return {
                "subject":   dict(x[0] for x in cert.get("subject", [])),
                "issuer":    dict(x[0] for x in cert.get("issuer", [])),
                "notBefore": cert.get("notBefore", ""),
                "notAfter":  cert.get("notAfter", ""),
                "san":       [v for t, v in cert.get("subjectAltName", []) if t == "DNS"],
                "version":   cert.get("version", ""),
            }
    except Exception as e:
        return {"error": str(e)}


# ─── HTTP Header Fingerprinting ───────────────────────────────────────────────

def http_fingerprint(domain: str) -> dict:
    info = {}
    for scheme in ("https", "http"):
        try:
            req = Request(f"{scheme}://{domain}", headers={"User-Agent": "Mozilla/5.0"})
            resp = urlopen(req, timeout=8)
            headers = dict(resp.headers)
            info["status"]          = resp.status
            info["server"]          = headers.get("Server", "")
            info["x-powered-by"]    = headers.get("X-Powered-By", "")
            info["x-frame-options"] = headers.get("X-Frame-Options", "MISSING ⚠")
            info["csp"]             = headers.get("Content-Security-Policy", "MISSING ⚠")
            info["hsts"]            = headers.get("Strict-Transport-Security", "MISSING ⚠")
            info["x-content-type"]  = headers.get("X-Content-Type-Options", "MISSING ⚠")
            info["scheme"]          = scheme
            break
        except URLError:
            continue
        except Exception as e:
            info["error"] = str(e)
    return info


# ─── Subdomain Enumeration ────────────────────────────────────────────────────

WORDLIST = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "imap",
    "ns1", "ns2", "vpn", "api", "dev", "staging", "test",
    "admin", "portal", "blog", "shop", "cdn", "static",
    "m", "mobile", "app", "auth", "login", "secure", "remote",
    "support", "help", "status", "monitor", "dashboard",
]


def check_subdomain(sub: str, base: str) -> dict | None:
    fqdn = f"{sub}.{base}"
    ips  = resolve_a(fqdn)
    if ips:
        return {"subdomain": fqdn, "ips": ips}
    return None


def enumerate_subdomains(domain: str, threads: int = 50) -> list[dict]:
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(check_subdomain, w, domain): w for w in WORDLIST}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found.append(result)
    return sorted(found, key=lambda x: x["subdomain"])


# ─── Report ───────────────────────────────────────────────────────────────────

def banner(title: str) -> None:
    print(f"\n{'─'*60}")
    print(f"  {title}")
    print(f"{'─'*60}")


def run_recon(domain: str, do_subdomains: bool = False,
              do_http: bool = True) -> dict:
    report = {"domain": domain, "timestamp": datetime.now().isoformat()}

    banner(f"DNS RECORDS — {domain}")
    ips = resolve_a(domain)
    print(f"  A Records    : {', '.join(ips) if ips else 'None'}")
    for ip in ips:
        print(f"  Reverse DNS  : {ip} → {reverse_dns(ip)}")
    mx = resolve_mx(domain)
    if mx:
        print(f"  MX Records   :")
        for r in mx:
            print(f"    {r}")
    ns = resolve_ns(domain)
    if ns:
        print(f"  NS Records   :")
        for r in ns:
            print(f"    {r}")
    txt = resolve_txt(domain)
    if txt:
        print(f"  TXT Records  :")
        for r in txt[:5]:
            print(f"    {r}")
    report["a_records"] = ips
    report["mx_records"] = mx
    report["ns_records"] = ns

    banner(f"SSL CERTIFICATE — {domain}")
    cert = get_ssl_cert(domain)
    if "error" not in cert:
        print(f"  Subject CN   : {cert['subject'].get('commonName','')}")
        print(f"  Issuer       : {cert['issuer'].get('organizationName','')}")
        print(f"  Valid From   : {cert['notBefore']}")
        print(f"  Valid Until  : {cert['notAfter']}")
        print(f"  SANs         : {', '.join(cert['san'][:6])}")
    else:
        print(f"  Error: {cert['error']}")
    report["ssl"] = cert

    if do_http:
        banner(f"HTTP FINGERPRINT — {domain}")
        hdr = http_fingerprint(domain)
        for k, v in hdr.items():
            print(f"  {k:22s}: {v}")
        report["http"] = hdr

    if do_subdomains:
        banner(f"SUBDOMAIN ENUMERATION — {domain}")
        subs = enumerate_subdomains(domain)
        for s in subs:
            print(f"  [+] {s['subdomain']:40s} {', '.join(s['ips'])}")
        print(f"\n  Total found: {len(subs)}")
        report["subdomains"] = subs

    print(f"\n{'='*60}")
    print(f"  Recon complete for {domain}")
    print(f"{'='*60}\n")
    return report


def main():
    parser = argparse.ArgumentParser(description="Domain Reconnaissance Tool")
    parser.add_argument("--domain", required=True, help="Target domain (e.g. example.com)")
    parser.add_argument("--subdomains", action="store_true", help="Enumerate subdomains")
    parser.add_argument("--http", action="store_true", default=True,
                        help="HTTP header fingerprinting (default: on)")
    parser.add_argument("--output", help="Save JSON report to file")
    args = parser.parse_args()

    report = run_recon(args.domain, args.subdomains, args.http)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[*] Report saved to {args.output}")


if __name__ == "__main__":
    main()

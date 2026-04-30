#!/usr/bin/env python3
"""
01_port_scanner.py
Automated port scanning using Python sockets and subprocess (Nmap wrapper).
Demonstrates network reconnaissance techniques for authorized security assessments.

Usage: python3 01_port_scanner.py --target 127.0.0.1 --ports 1-1024
"""

import socket
import subprocess
import argparse
import concurrent.futures
import json
from datetime import datetime

COMMON_SERVICE_BANNERS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-Alt",
}


def grab_banner(host: str, port: int, timeout: float = 1.5) -> str:
    """Attempt to grab a service banner from an open port."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                banner = s.recv(1024).decode(errors="replace").strip()
                return banner[:80] if banner else COMMON_SERVICE_BANNERS.get(port, "Unknown")
            except Exception:
                return COMMON_SERVICE_BANNERS.get(port, "Unknown")
    except Exception:
        return ""


def scan_port(host: str, port: int, timeout: float = 0.75) -> dict | None:
    """Attempt TCP connection to a single port. Returns result dict or None."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            banner = grab_banner(host, port)
            return {
                "port": port,
                "state": "open",
                "service": COMMON_SERVICE_BANNERS.get(port, "unknown"),
                "banner": banner,
            }
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def parse_port_range(port_str: str) -> list[int]:
    """Parse port range string like '1-1024' or '22,80,443'."""
    ports = []
    for part in port_str.split(","):
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def nmap_scan(host: str, ports: str) -> str:
    """Run Nmap if available and return raw output."""
    try:
        result = subprocess.run(
            ["nmap", "-sV", "--open", "-p", ports, host],
            capture_output=True, text=True, timeout=60,
        )
        return result.stdout
    except FileNotFoundError:
        return "[Nmap not found — skipping Nmap scan]"
    except subprocess.TimeoutExpired:
        return "[Nmap scan timed out]"


def run_scan(host: str, port_range: str, threads: int = 200) -> dict:
    """Coordinate full port scan and return structured results."""
    ports = parse_port_range(port_range)
    open_ports = []

    print(f"\n[*] Starting scan on {host} ({len(ports)} ports) at {datetime.now().strftime('%H:%M:%S')}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, host, p): p for p in ports}
        for i, future in enumerate(concurrent.futures.as_completed(futures), 1):
            result = future.result()
            if result:
                open_ports.append(result)
                print(f"  [+] Port {result['port']:5d}/tcp  OPEN  {result['service']}")
            if i % 200 == 0:
                print(f"  [...] Progress: {i}/{len(ports)} ports scanned")

    open_ports.sort(key=lambda x: x["port"])

    print(f"\n[*] Python socket scan complete. {len(open_ports)} open port(s) found.")
    print("\n[*] Running Nmap service detection (requires nmap installed)...")
    nmap_output = nmap_scan(host, port_range)
    print(nmap_output)

    return {
        "target": host,
        "timestamp": datetime.now().isoformat(),
        "total_ports_scanned": len(ports),
        "open_ports": open_ports,
        "nmap_output": nmap_output,
    }


def main():
    parser = argparse.ArgumentParser(description="Automated Port Scanner")
    parser.add_argument("--target", default="127.0.0.1", help="Target IP or hostname")
    parser.add_argument("--ports", default="1-1024", help="Port range (e.g. 1-1024 or 22,80,443)")
    parser.add_argument("--threads", type=int, default=200, help="Concurrent threads")
    parser.add_argument("--output", help="Save JSON results to file")
    args = parser.parse_args()

    results = run_scan(args.target, args.ports, args.threads)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\n[*] Results saved to {args.output}")


if __name__ == "__main__":
    main()

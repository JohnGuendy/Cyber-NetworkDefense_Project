#!/usr/bin/env python3
"""
03_packet_sniffer.py
Simple TCP/UDP Packet Sniffer using raw sockets.
Demonstrates live traffic capture and protocol dissection.

Requires root/admin privileges for raw socket access.
For demo mode (no privileges needed), run with --demo flag.

Usage:
  sudo python3 03_packet_sniffer.py --iface eth0 --count 50
  python3 03_packet_sniffer.py --demo
"""

import socket
import struct
import argparse
import sys
import time
import random
from datetime import datetime
from collections import defaultdict


# ─── Protocol Dissection Helpers ─────────────────────────────────────────────

def parse_ethernet(raw: bytes) -> tuple[str, str, int, bytes]:
    """Parse 14-byte Ethernet II header."""
    dst_mac = ":".join(f"{b:02X}" for b in raw[0:6])
    src_mac = ":".join(f"{b:02X}" for b in raw[6:12])
    proto   = struct.unpack("!H", raw[12:14])[0]
    payload = raw[14:]
    return dst_mac, src_mac, proto, payload


def parse_ipv4(raw: bytes) -> dict:
    """Parse IPv4 header fields."""
    ihl = (raw[0] & 0x0F) * 4
    ttl, proto, src, dst = struct.unpack("!8xBB2x4s4s", raw[:20])
    return {
        "ihl": ihl,
        "ttl": ttl,
        "proto": proto,
        "src": socket.inet_ntoa(src),
        "dst": socket.inet_ntoa(dst),
        "payload": raw[ihl:],
    }


def parse_tcp(raw: bytes) -> dict:
    """Parse TCP header."""
    sport, dport, seq, ack, offset_flags = struct.unpack("!HHIIH", raw[:14])
    offset = ((offset_flags >> 12) & 0xF) * 4
    flags  = offset_flags & 0x3F
    flag_str = "".join([
        "U" if flags & 0x20 else ".",
        "A" if flags & 0x10 else ".",
        "P" if flags & 0x08 else ".",
        "R" if flags & 0x04 else ".",
        "S" if flags & 0x02 else ".",
        "F" if flags & 0x01 else ".",
    ])
    return {"sport": sport, "dport": dport, "seq": seq,
            "ack": ack, "flags": flag_str, "payload": raw[offset:]}


def parse_udp(raw: bytes) -> dict:
    """Parse UDP header."""
    sport, dport, length = struct.unpack("!HHH", raw[:6])
    return {"sport": sport, "dport": dport, "length": length, "payload": raw[8:]}


def format_packet(pkt: dict) -> str:
    """Format a parsed packet into a readable one-line summary."""
    ts  = pkt["timestamp"]
    src = pkt.get("src_ip", "?")
    dst = pkt.get("dst_ip", "?")
    sp  = pkt.get("sport", "")
    dp  = pkt.get("dport", "")
    proto = pkt.get("transport", pkt.get("proto_name", "?"))
    flags = pkt.get("flags", "")
    size  = pkt.get("size", 0)
    flag_info = f" [{flags}]" if flags else ""
    return (f"[{ts}] {proto:4s}  {src}:{sp} → {dst}:{dp}{flag_info}  {size}B")


# ─── Live Sniffing ────────────────────────────────────────────────────────────

PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP"}
WELL_KNOWN = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 3306: "MySQL", 3389: "RDP",
}


def live_sniff(iface: str, count: int, bpf_proto: str = "all") -> list[dict]:
    """Capture packets using a raw socket (Linux AF_PACKET)."""
    packets = []
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        if iface != "any":
            sock.bind((iface, 0))
    except PermissionError:
        print("[!] Raw socket requires root. Use --demo flag instead.")
        sys.exit(1)
    except OSError as e:
        print(f"[!] Socket error: {e}")
        sys.exit(1)

    print(f"[*] Sniffing on '{iface}' — capturing {count} packet(s). Ctrl+C to stop.\n")
    captured = 0
    try:
        while captured < count:
            raw, _ = sock.recvfrom(65535)
            dst_mac, src_mac, eth_proto, eth_payload = parse_ethernet(raw)
            if eth_proto != 0x0800:    # Only IPv4
                continue
            ip = parse_ipv4(eth_payload)
            transport = ip["proto"]
            pkt = {
                "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
                "src_ip": ip["src"],
                "dst_ip": ip["dst"],
                "ttl": ip["ttl"],
                "proto_name": PROTO_MAP.get(transport, str(transport)),
                "size": len(raw),
            }
            if transport == 6:    # TCP
                tcp = parse_tcp(ip["payload"])
                pkt.update({"transport": "TCP", "sport": tcp["sport"],
                            "dport": tcp["dport"], "flags": tcp["flags"]})
            elif transport == 17: # UDP
                udp = parse_udp(ip["payload"])
                pkt.update({"transport": "UDP", "sport": udp["sport"],
                            "dport": udp["dport"]})
            else:
                pkt["transport"] = PROTO_MAP.get(transport, "OTHER")

            print(format_packet(pkt))
            packets.append(pkt)
            captured += 1
    except KeyboardInterrupt:
        print("\n[*] Capture interrupted by user.")
    finally:
        sock.close()
    return packets


# ─── Demo Mode (no root needed) ──────────────────────────────────────────────

def demo_sniff(count: int = 20) -> list[dict]:
    """Generate synthetic packets to demonstrate parsing output."""
    print("[*] DEMO MODE — Simulated packet capture (no real traffic)\n")
    packets = []
    scenarios = [
        ("192.168.1.42", "8.8.8.8",     53,   12543, "UDP",  ""),
        ("192.168.1.42", "93.184.216.34",443,  54321, "TCP",  "..P..F"),
        ("192.168.1.42", "142.250.80.46",443,  54322, "TCP",  ".A...."),
        ("10.0.0.5",     "192.168.1.42", 80,   49123, "TCP",  "..P..."),
        ("192.168.1.42", "8.8.4.4",      53,   12544, "UDP",  ""),
        ("172.16.0.1",   "192.168.1.42", 22,   49200, "TCP",  "S....."),
    ]
    for i in range(count):
        src_ip, dst_ip, sport, dport, transport, flags = random.choice(scenarios)
        dport_v = dport + random.randint(0, 3)
        pkt = {
            "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "transport": transport,
            "sport": sport,
            "dport": dport_v,
            "flags": flags,
            "size": random.randint(54, 1500),
            "ttl": random.choice([64, 128, 255]),
        }
        print(format_packet(pkt))
        packets.append(pkt)
        time.sleep(0.05)
    return packets


# ─── Statistics Summary ───────────────────────────────────────────────────────

def print_stats(packets: list[dict]) -> None:
    print("\n" + "=" * 55)
    print("  CAPTURE SUMMARY")
    print("=" * 55)
    print(f"  Total packets : {len(packets)}")
    proto_counts: dict[str, int] = defaultdict(int)
    endpoint_counts: dict[str, int] = defaultdict(int)
    for p in packets:
        proto_counts[p.get("transport", "?")] += 1
        endpoint_counts[p.get("dst_ip", "?")] += 1
    print("  Protocol breakdown:")
    for proto, cnt in sorted(proto_counts.items(), key=lambda x: -x[1]):
        print(f"    {proto:8s} : {cnt}")
    print("  Top destination IPs:")
    for ip, cnt in sorted(endpoint_counts.items(), key=lambda x: -x[1])[:5]:
        print(f"    {ip:20s} : {cnt} packet(s)")
    print("=" * 55)


def main():
    parser = argparse.ArgumentParser(description="TCP/UDP Packet Sniffer")
    parser.add_argument("--iface", default="eth0", help="Network interface to sniff")
    parser.add_argument("--count", type=int, default=30, help="Number of packets to capture")
    parser.add_argument("--demo", action="store_true", help="Run in demo mode (no root required)")
    args = parser.parse_args()

    if args.demo:
        packets = demo_sniff(args.count)
    else:
        packets = live_sniff(args.iface, args.count)

    print_stats(packets)


if __name__ == "__main__":
    main()

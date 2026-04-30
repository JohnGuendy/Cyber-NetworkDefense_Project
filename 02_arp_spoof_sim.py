#!/usr/bin/env python3
"""
02_arp_spoof_sim.py
Man-in-the-Middle (MITM) Attack Simulation via ARP Spoofing.
FOR EDUCATIONAL USE IN ISOLATED LAB ENVIRONMENTS ONLY.

This script SIMULATES ARP spoofing logic — it constructs and displays the
packets that would be sent without transmitting them onto a live network,
making it safe to run for demonstration and learning purposes.

Real ARP spoofing requires scapy + root privileges on the same L2 segment.
"""

import struct
import binascii
import time
import argparse
from datetime import datetime


def mac_to_bytes(mac: str) -> bytes:
    """Convert MAC string 'AA:BB:CC:DD:EE:FF' to 6 raw bytes."""
    return bytes(int(x, 16) for x in mac.split(":"))


def ip_to_bytes(ip: str) -> bytes:
    """Convert dotted-decimal IP to 4 raw bytes."""
    return bytes(int(x) for x in ip.split("."))


def build_arp_reply(sender_mac: str, sender_ip: str,
                    target_mac: str, target_ip: str) -> bytes:
    """
    Craft a raw ARP reply (opcode=2) Ethernet frame.

    Frame layout:
      [Ethernet Header 14B][ARP Payload 28B] = 42 bytes total
    """
    # Ethernet header
    eth_dst  = mac_to_bytes(target_mac)
    eth_src  = mac_to_bytes(sender_mac)
    eth_type = b'\x08\x06'               # EtherType 0x0806 = ARP

    # ARP payload
    hw_type  = b'\x00\x01'              # Hardware type: Ethernet
    proto    = b'\x08\x00'              # Protocol: IPv4
    hw_size  = b'\x06'                  # MAC length
    proto_sz = b'\x04'                  # IP length
    opcode   = b'\x00\x02'             # Reply (2)
    s_mac    = mac_to_bytes(sender_mac)
    s_ip     = ip_to_bytes(sender_ip)
    t_mac    = mac_to_bytes(target_mac)
    t_ip     = ip_to_bytes(target_ip)

    frame = (eth_dst + eth_src + eth_type +
             hw_type + proto + hw_size + proto_sz + opcode +
             s_mac + s_ip + t_mac + t_ip)
    return frame


def hexdump(data: bytes, width: int = 16) -> str:
    """Render bytes as a formatted hexdump string."""
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {i:04X}  {hex_part:<{width*3}}  {asc_part}")
    return "\n".join(lines)


def simulate_arp_spoof(victim_ip: str, gateway_ip: str,
                       attacker_mac: str, victim_mac: str,
                       gateway_mac: str, count: int = 5,
                       interval: float = 2.0) -> None:
    """
    Simulate sending ARP poison packets every `interval` seconds.

    Two poison packets per cycle:
      1. Tell VICTIM  that GATEWAY is at ATTACKER_MAC
      2. Tell GATEWAY that VICTIM   is at ATTACKER_MAC
    """
    print("=" * 65)
    print("  ARP SPOOFING SIMULATION (no packets actually transmitted)")
    print("=" * 65)
    print(f"  Victim   IP : {victim_ip}   MAC: {victim_mac}")
    print(f"  Gateway  IP : {gateway_ip}   MAC: {gateway_mac}")
    print(f"  Attacker MAC: {attacker_mac}")
    print(f"  Sending {count} round(s) every {interval}s\n")

    for i in range(1, count + 1):
        ts = datetime.now().strftime("%H:%M:%S")

        # Packet 1 — poison victim's ARP cache
        pkt1 = build_arp_reply(attacker_mac, gateway_ip, victim_mac, victim_ip)
        # Packet 2 — poison gateway's ARP cache
        pkt2 = build_arp_reply(attacker_mac, victim_ip, gateway_mac, gateway_ip)

        print(f"[Round {i}/{count}] {ts}")
        print(f"  [→ Victim   ] ARP Reply: '{gateway_ip} is at {attacker_mac}'")
        print(f"     Frame ({len(pkt1)} bytes):")
        print(hexdump(pkt1))
        print(f"  [→ Gateway  ] ARP Reply: '{victim_ip} is at {attacker_mac}'")
        print(f"     Frame ({len(pkt2)} bytes):")
        print(hexdump(pkt2))

        if i < count:
            print(f"  [Sleeping {interval}s ...]\n")
            time.sleep(interval)

    print("\n[*] Simulation complete.")
    print("[!] REAL attack would require: scapy + root + same L2 network segment.")
    print("[!] Always obtain written authorization before testing on any network.")


def main():
    parser = argparse.ArgumentParser(
        description="ARP Spoofing MITM Simulation (educational, no live traffic)")
    parser.add_argument("--victim-ip",     default="192.168.1.10")
    parser.add_argument("--gateway-ip",    default="192.168.1.1")
    parser.add_argument("--attacker-mac",  default="AA:BB:CC:DD:EE:FF")
    parser.add_argument("--victim-mac",    default="11:22:33:44:55:66")
    parser.add_argument("--gateway-mac",   default="00:11:22:33:44:55")
    parser.add_argument("--count",         type=int,   default=3)
    parser.add_argument("--interval",      type=float, default=1.0)
    args = parser.parse_args()

    simulate_arp_spoof(
        args.victim_ip, args.gateway_ip,
        args.attacker_mac, args.victim_mac,
        args.gateway_mac, args.count, args.interval,
    )


if __name__ == "__main__":
    main()

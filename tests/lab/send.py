#!/usr/bin/env python3
"""Sends test packets out of a lab interface (veth in a test namespace/container).

Never point this at a real network: it can spoof source addresses.
"""
import argparse
import ipaddress
import time

from scapy.all import ICMP, IP, IPv6, TCP, UDP, Ether, Raw, sendp  # type: ignore


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", required=True)
    ap.add_argument("--src", required=True, help="first source address")
    ap.add_argument("--srcs", type=int, default=1, help="number of consecutive source addresses")
    ap.add_argument("--dst", required=True)
    ap.add_argument("--dmac", default="ff:ff:ff:ff:ff:ff")
    ap.add_argument("--proto", choices=["tcp", "udp", "icmp"], default="udp")
    ap.add_argument("--dport", type=int, default=53)
    ap.add_argument("--flags", default="S", help="TCP flags, scapy notation")
    ap.add_argument("--count", type=int, default=1)
    ap.add_argument("--pps", type=float, default=0, help="0 = as fast as possible")
    a = ap.parse_args()

    first = ipaddress.ip_address(a.src)
    v6 = first.version == 6
    pkts = []
    for i in range(a.count):
        src = str(first + (i % a.srcs) * (1 << 64 if v6 else 1))
        l3 = IPv6(src=src, dst=a.dst) if v6 else IP(src=src, dst=a.dst)
        if a.proto == "tcp":
            l4 = TCP(sport=40000 + i % 20000, dport=a.dport, flags=a.flags, seq=1000)
        elif a.proto == "udp":
            l4 = UDP(sport=40000 + i % 20000, dport=a.dport) / Raw(b"x" * 16)
        else:
            l4 = ICMP()
        pkts.append(Ether(dst=a.dmac) / l3 / l4)

    if a.pps > 0:
        gap = 1.0 / a.pps
        start = time.monotonic()
        for i, p in enumerate(pkts):
            sendp(p, iface=a.iface, verbose=False)
            delay = start + (i + 1) * gap - time.monotonic()
            if delay > 0:
                time.sleep(delay)
    else:
        sendp(pkts, iface=a.iface, verbose=False)


if __name__ == "__main__":
    main()

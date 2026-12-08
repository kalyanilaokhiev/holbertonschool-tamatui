#!/usr/bin/env python3
"""Packet sniffer with a terminal user interface (TUI).

How the pieces fit together:
  decode()   - turns a raw scapy packet into a simple PacketRecord
  Sniffer    - captures packets in the background and puts records on a queue
  tui.py     - reads the queue and draws the packets on screen (curses)

Run with admin rights:  sudo python3 stinkypackets.py
"""

import argparse
import curses
import os
import queue
import sys
import time
from dataclasses import dataclass
from datetime import datetime

from scapy.all import (
    ARP, ICMP, IP, TCP, UDP, AsyncSniffer, Ether, IPv6, conf, get_if_list,
)

from tui import tui

# dictionary of protocls
protocols = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}



# dataclass writes __init__ and __repr__ for us
@dataclass
class PacketRecord:
    """Simple summary of one captured packet."""

    # initialised required field that every packet has
    timestamp: float
    length: int

    # optional fields with defaults so missing layers don't crash
    src_mac: str | None = None
    dst_mac: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: str = "unknown"
    src_port: int | None = None
    dst_port: int | None = None
    summary: str = ""
    id: int = 0


def decode(packet) -> PacketRecord:
    """Function that turns a scapy packet into a PacketRecord, layer by layer."""
    # create new PacketRecord with fields every packet had
    record = PacketRecord(
        timestamp=float(packet.time),
        length=len(packet),
        summary=packet.summary(),
    )

    # Layer 2: Ethernet
    # physical interfaces (hardware): Ethernet layer holds MAC addr
    # virtual interfaces (VPNs, loopback): don't have this layer, so check if Ether exists before getting addr
    if packet.haslayer(Ether):
        record.src_mac = packet[Ether].src
        record.dst_mac = packet[Ether].dst

    # Layer 3: Network
    # gets IP addresses and turns the protocol number into a name
    if packet.haslayer(IP):
        ip = packet[IP]
        # grab IPv4 address
        record.src_ip, record.dst_ip = ip.src, ip.dst
        # convert protocol number into name from dict, fall back if number not in dict
        record.protocol = protocols.get(ip.proto, f"IP/{ip.proto}")
    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        record.src_ip, record.dst_ip = ip6.src, ip6.dst
        # look up IPv6 protocol name
        record.protocol = protocols.get(ip6.nh, f"IPv6/{ip6.nh}")
    elif packet.haslayer(ARP):
        arp = packet[ARP]
        record.src_ip, record.dst_ip = arp.psrc, arp.pdst
        # ARP has no number, just label it ARP
        record.protocol = "ARP"

    # Layer 4: Transport
    # grabs port numbers for TCP/UDP
    if packet.haslayer(TCP):
        record.src_port, record.dst_port = packet[TCP].sport, packet[TCP].dport
    elif packet.haslayer(UDP):
        record.src_port, record.dst_port = packet[UDP].sport, packet[UDP].dport
    elif packet.haslayer(ICMP):
        record.protocol = "ICMP"

    return record


class Sniffer:
    """Runs scapy in a background thread and adds PacketRecords on a queue."""

    def __init__(self, iface: str, bpf_filter: str | None = None):
        self.iface = iface
        self.records: queue.Queue[PacketRecord] = queue.Queue()
        self._next_id = 1
        self._sniffer = AsyncSniffer(
            iface=iface,
            filter=bpf_filter,
            prn=self.process_packet,
            store=False,  # don't store in memory
        )

    def process_packet(self, packet) -> None:
        """Decode one packet, number it and add it to the queue."""
        try:
            record = decode(packet)
            record.id = self._next_id
            self._next_id += 1
            self.records.put(record)
        except Exception as exc:  #bad packet doesn't break it
            print(f"decode error: {exc}", file=sys.stderr)

    def start(self) -> None:
        self._sniffer.start()
        time.sleep(0.5)  #time to fail (just incase)
        if not self._sniffer.thread.is_alive():
            raise RuntimeError(f"capture failed to start on {self.iface}")

    def stop(self) -> None:
        if self._sniffer.running:
            self._sniffer.stop()


# helpers
def is_admin() -> bool:
    """True if program has admin rights"""
    if hasattr(os, "geteuid"):  # Linux/macOS
        return os.geteuid() == 0
    try:  # Windows
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

# main
def main() -> int:
    if not is_admin():
        print("Packet capture needs permission\n"
              "Linux/macOS: sudo python3 stinkypackets.py\n"
              "Windows: run the terminal as Administrator (install Npcap).",
              file=sys.stderr)
        return 1

    # uses scapy's default network iface
    sniffer = Sniffer(str(conf.iface))
    try:
        curses.wrapper(tui, sniffer)
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
#!/usr/bin/env python3
"""Cross-platform packet sniffer using scapy (Linux, macOS, Windows).

Layers: PacketRecord (data) -> decode() (scapy -> record) ->
Sniffer (capture thread + queue) -> main loop.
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

IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


# data
@dataclass
class PacketRecord:
    timestamp: float
    length: int
    src_mac: str | None = None
    dst_mac: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: str = "unknown"
    src_port: int | None = None
    dst_port: int | None = None
    summary: str = ""
    id: int = 0


# decode
def decode(pkt) -> PacketRecord:
    """Scapy pkt into PacketRecord."""
    rec = PacketRecord(
        timestamp=float(pkt.time),
        length=len(pkt),
        summary=pkt.summary(),
    )

    # macOS loopback / VPN tunnels checker (no ethernet layer)
    if pkt.haslayer(Ether):
        rec.src_mac = pkt[Ether].src
        rec.dst_mac = pkt[Ether].dst

    if pkt.haslayer(IP):
        ip = pkt[IP]
        rec.src_ip, rec.dst_ip = ip.src, ip.dst
        rec.protocol = IP_PROTOCOLS.get(ip.proto, f"IP/{ip.proto}")
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        rec.src_ip, rec.dst_ip = ip6.src, ip6.dst
        rec.protocol = IP_PROTOCOLS.get(ip6.nh, f"IPv6/{ip6.nh}")
    elif pkt.haslayer(ARP):
        arp = pkt[ARP]
        rec.src_ip, rec.dst_ip = arp.psrc, arp.pdst
        rec.protocol = "ARP"

    # ports
    if pkt.haslayer(TCP):
        rec.src_port, rec.dst_port = pkt[TCP].sport, pkt[TCP].dport
    elif pkt.haslayer(UDP):
        rec.src_port, rec.dst_port = pkt[UDP].sport, pkt[UDP].dport
    elif pkt.haslayer(ICMP):
        rec.protocol = "ICMP"

    return rec


# capture
class Sniffer:
    """Runs scapy in a background thread and adds records on a queue."""

    def __init__(self, iface: str, bpf_filter: str | None = None):
        self.iface = iface
        self.records: queue.Queue[PacketRecord] = queue.Queue()
        self._next_id = 1
        self._sniffer = AsyncSniffer(
            iface=iface,
            filter=bpf_filter,
            prn=self._on_packet,
            store=False,  #dont store in memory
        )

    def _on_packet(self, pkt) -> None:
        try:
            rec = decode(pkt)
            rec.id = self._next_id
            self._next_id += 1
            self.records.put(rec)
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
    if hasattr(os, "geteuid"):  # Linux/macOS
        return os.geteuid() == 0
    try:  # Windows
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def format_record(r: PacketRecord) -> str:
    t = datetime.fromtimestamp(r.timestamp).strftime("%H:%M:%S")
    src = r.src_ip or r.src_mac or "?"
    dst = r.dst_ip or r.dst_mac or "?"
    if r.src_port is not None:
        src, dst = f"{src}:{r.src_port}", f"{dst}:{r.dst_port}"
    return f"{r.id:>4} {t} {r.protocol:<6} {src:<18}->{dst:<18} {r.length:>4}B"


# TUI
def tui(stdscr: curses.window, sniffer: Sniffer) -> None:
    curses.use_default_colors()
    curses.curs_set(0)
    stdscr.timeout(50)

    packets: list[PacketRecord] = []
    selected = 0
    scroll = 0

    sniffer.start()
    try:
        while True:
            while not sniffer.records.empty():
                packets.append(sniffer.records.get())

            # Handle keyboard input
            key = stdscr.getch()
            if key in (ord("q"), ord("Q")):
                break
            elif key == curses.KEY_UP and selected > 0:
                selected -= 1
            elif key == curses.KEY_DOWN and selected < len(packets) - 1:
                selected += 1

            # Calculate layout dimensions
            height, width = curses.LINES, curses.COLS
            list_width = int(width * 0.62)          # Left side: packet list
            box_width = width - list_width - 1      # Right side: MAC detail box
            visible_rows = height - 2               # Leave room for header/footer

            # Adjust scroll offset to keep selected item in view
            if selected < scroll:
                scroll = selected
            elif selected >= scroll + visible_rows:
                scroll = selected - visible_rows + 1

            stdscr.erase()

            # Draw header and footer
            header = f" Packets: {len(packets)} | [up/down] select  [q] quit"
            stdscr.addnstr(0, 0, header, width - 1, curses.A_BOLD)

            # Draw packet list on the left
            for row in range(visible_rows):
                idx = scroll + row
                if idx >= len(packets):
                    break

                # Use '>' marker and bold text for selection (no background fill)
                prefix = "> " if idx == selected else "  "
                line = prefix + format_record(packets[idx])
                stdscr.addnstr(row + 1, 0, line, list_width - 1)

            # Draw detail box on the right if a packet is selected
            if packets and box_width > 24 and height > 12:
                pkt = packets[selected]
                src_mac = pkt.src_mac or "No MAC address"
                dst_mac = pkt.dst_mac or "No MAC address"

                box_h = 11
                box_y = max(2, (height - box_h) // 2)
                inner_w = box_width - 4

                # Build the lines of the box directly as strings
                lines = [
                    "┌" + "─" * (box_width - 2) + "┐",
                    f"│ {'Input MAC:':<{inner_w}} │",
                    f"│ {src_mac[:inner_w]:<{inner_w}} │",
                    f"│ {'':<{inner_w}} │",
                    f"│ {'|':<{inner_w}} │",
                    f"│ {f'|[{pkt.protocol}]'[:inner_w]:<{inner_w}} │",
                    f"│ {'v':<{inner_w}} │",
                    f"│ {'':<{inner_w}} │",
                    f"│ {'Output MAC:':<{inner_w}} │",
                    f"│ {dst_mac[:inner_w]:<{inner_w}} │",
                    "└" + "─" * (box_width - 2) + "┘",
                ]

                # Draw each line directly onto stdscr
                for i, text in enumerate(lines):
                    stdscr.addnstr(box_y + i, list_width, text, box_width)

            stdscr.refresh()
    finally:
        sniffer.stop()

# main
def main() -> int:
    if not is_admin():
        print("Packet capture needs permission\n"
              "Linux/macOS: sudo python3 stinkypackets.py\n"
              "Windows: run the terminal as Administrator (install Npcap).",
              file=sys.stderr)
        return 1

    sniffer = Sniffer(str(conf.iface))
    try:
        curses.wrapper(tui, sniffer)
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
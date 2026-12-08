"""Terminal User Interface (curses) for displaying captured packets."""

import curses
from datetime import datetime
from typing import TYPE_CHECKING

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

            height, width = stdscr.getmaxyx()
            box_width = 24
            list_width = width - box_width - 1
            visible_rows = height - 2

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
            if packets and box_width >= 24 and height > 12:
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

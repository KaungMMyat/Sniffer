# SniffX

A Windows desktop network traffic viewer built with Python, Scapy, and Flet.
Select a network interface, capture packets, filter the displayed results,
inspect packet details, and export the capture as CSV or PCAP.

## Run

Install [Npcap](https://npcap.com/) and run the terminal as Administrator for
live packet capture. Then, from this directory:

```powershell
uv sync
uv run python app.py
```

If no interface appears, check that Npcap is installed and a physical network
adapter is available. The application currently targets Windows.

## Using the interface

The window opens on a welcome panel, not on an empty table: the packet
dashboard appears once something is really being listened to. What to listen
to is chosen in the **Capture interfaces** dialog, which opens on launch and
again from the router button on the welcome panel or in the toolbar — the way
Wireshark's *Capture > Interfaces* window does. Both carry the SniffX logo and
name, the dialog with *Capture interfaces* under it and the panel with the
tagline under it.

1. Select a **Network interface**. Each adapter carries a yellow bar graph of
   the packets Windows counted on it over the last few seconds; a flat line of
   bars means nothing is arriving, so an idle adapter never animates. Add an
   optional **Capture filter** in BPF syntax, such as `tcp` or `udp port 53`.
   This filter decides which packets are captured.
2. Select **Start capture**; the dialog closes, the table opens, and the status
   indicator confirms when capture is running. Select **Stop** before exporting
   or clearing packets. Stopping keeps the table on screen — the packets you
   were reading do not disappear.
3. Use **Display filter** to search captured packets by protocol, IP address,
   or port. Examples: `tcp`, `http`, `tls`, `ssh`, `dhcp`, `8.8.8.8`, `443`.
   Press Enter or select **Apply**. **Clear filter** restores the full list.
4. Select a row to inspect its details. This pauses automatic scrolling; use
   **Follow live** to resume it.
5. Choose CSV or PCAP and select **Export**. CSV contains packet metadata;
   PCAP contains the original captured packets for tools such as Wireshark.

**Open capture file…** in the dialog, or the folder button in the toolbar,
loads a saved `.pcap` / `.pcapng` into the same table; opening a file counts as
a capture and opens the dashboard too.

Use the **Dark mode** switch — in the dialog's title bar or the top-right of
the toolbar — to change appearance. The bars keep their yellow in both themes
(bright yellow on dark, a deeper gold on light, where plain yellow would
disappear into the white panel), and the logo swaps to the copy drawn on the
surface it is sitting on. The choice is saved on this device for the
next launch.

The table displays the latest 500 matching packets. The counters distinguish
the total captured packets, packets matching the display filter, and rows
currently visible. Export includes the complete capture, not only visible
rows.

## Recognised protocols

The parser decapsulates Ethernet, IPv4/IPv6, ARP, TCP, UDP, and ICMP, then
names the application protocol inside TCP/UDP payloads:

- HTTP (request line, path, Host header)
- TLS (Client Hello with SNI, encrypted application data)
- HTTPS/IMAPS/POP3S/SMTPS/LDAPS (TLS on their well-known ports)
- SSH (banner)
- DHCP (message type and client MAC)
- DNS (queried name)
- FTP, SMTP, Telnet, POP3, IMAP, SMB, MySQL, PostgreSQL, RDP, NTP, SNMP,
  SSDP, and QUIC

The table shows the application name (for example `TLS`) and the details pane
shows both the application protocol and its transport (`TLS` / `TCP`). The CSV
export includes a separate `app_protocol` column.

## Project structure

- `capture/`: interface discovery, per-adapter traffic counters, Scapy capture,
  packet parsing (including application-protocol detection), controller
- `models/`: packet data contract
- `ui/`: Flet layout, packet rows, details, visual tokens, and `brand.py` for
  the logo, wordmark and tagline
- `assets/`: the logo — `icon.png` on white, `icon_dark.png` on near-black,
  plus `icon.ico` for the window and `wordmark.png`, the drawn name used on
  the interface page; `icon.png` is the one a packaged build embeds
- `utils/`: display filtering and visible packet selection
- `exporters/`: CSV and PCAP output
- `app.py`: application state and UI event handlers

## Manual checks

The app opens on the **Capture interfaces** dialog over the welcome panel; the
packet table only appears once a capture starts or a file is opened. Choose an
interface, optionally set a BPF capture filter, then select **Start capture**.
An invalid filter leaves the dialog open and shows the libpcap error.

```powershell
# Bounded ICMP burst on your own LAN to exercise the flood detector
uv run python tools/icmp_flood_test.py
```

## Tests

The suite is plain `unittest`, so no extra tool is needed:

```powershell
uv run python -m unittest discover -s tools -t .
```

`tools/` holds nothing the app imports, so it is excluded from the packaged
build.

## Documentation

- `docs/PERFORMANCE.md` — what the capture-to-display path costs, what was
  changed to make it cheaper, and how to re-measure it.
- `docs/WINDOWS_EXE_GUIDE.md` — building this project into a Windows `.exe` with
  `flet build windows`, including Npcap, elevation, and distribution.

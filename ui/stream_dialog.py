"""Wireshark-style "Follow TCP stream" window, written for beginners.

Rendering is a pure function of a stream record, so the view can be asserted
on without a live Flet page. Payload is always shown as a hex dump: the byte
values in the middle, the same bytes as letters on the right. Visible wording
is plain English and the networking term for each idea lives in its tooltip.
"""

import flet as ft

from ui import theme

MAX_SEGMENTS_TO_DISPLAY = 512
MAX_PACKETS_TO_DISPLAY = 512
MAX_SEGMENT_TEXT_BYTES = 8192
BYTES_PER_HEX_LINE = 16
DIALOG_WIDTH = 1080
# Kept under a 768 px screen so the footer buttons are never clipped.
DIALOG_HEIGHT = 520

# Gap and truncation markers sit between the accent and error colours.
AMBER = "#B26A00"

HEX_LINE_CAPTION = (
    "Left: every byte as a number pair, with its position. Right: the same "
    "bytes as letters, so a dot means the byte was not a letter."
)
BYTES_COLUMN_LABEL = "POSITION AND BYTE VALUES"
TEXT_COLUMN_LABEL = "THE SAME BYTES AS TEXT"

# The technical state string mapped to what it means for a learner.
STATE_PLAIN = {
    "established": (
        "Connected",
        "The sniffer saw the opening handshake: one side asked to talk and "
        "the other agreed.",
    ),
    "SYN observed": (
        "Connecting",
        "Only the request to connect was seen; the answer had not arrived "
        "yet when this view was built.",
    ),
    "SYN-ACK observed": (
        "Answering a request",
        "Only the 'yes, let's talk' reply was seen, not the request that "
        "prompted it.",
    ),
    "closed": (
        "Finished cleanly",
        "Both sides said goodbye, so the conversation is complete.",
    ),
    "reset observed": (
        "Cut off",
        "One side ended the connection abruptly instead of closing it "
        "normally.",
    ),
    "midstream": (
        "Already running",
        "This conversation started before the sniffer began listening, so "
        "its beginning was never seen.",
    ),
}


def hex_dump_columns(data, limit=MAX_SEGMENT_TEXT_BYTES):
    """Return the byte values and the same bytes as characters, line by line."""
    truncated = len(data) > limit
    visible = data[:limit]
    hex_lines, text_lines = [], []
    for offset in range(0, len(visible), BYTES_PER_HEX_LINE):
        chunk = visible[offset:offset + BYTES_PER_HEX_LINE]
        left = " ".join(f"{byte:02X}" for byte in chunk[:8])
        right = " ".join(f"{byte:02X}" for byte in chunk[8:])
        hex_lines.append(f"{offset:06X}  {left:<23}  {right:<23}".rstrip())
        text_lines.append("".join(
            chr(byte) if 32 <= byte < 127 else "." for byte in chunk
        ))
    if truncated:
        hex_lines.append("… only the first part of this block is drawn")
    return "\n".join(hex_lines), "\n".join(text_lines)


def plain_summary(record):
    """One sentence describing the conversation without jargon."""
    endpoints = record.endpoint_labels()
    client = record.client_direction
    if client is None:
        opening = (
            f"{endpoints[0]} and {endpoints[1]} shared one connection."
        )
    else:
        opening = (
            f"{endpoints[client]} opened this connection and "
            f"{endpoints[1 - client]} answered it."
        )
    rebuilt = (
        f"The sniffer analysed {record.packet_count:,} packets and rebuilt "
        f"{record.payload_bytes:,} bytes of message data from them."
    )
    if record.dropped_bytes:
        rebuilt += (
            f" {record.dropped_bytes:,} bytes went past the memory limit and "
            "are not shown below."
        )
    return f"{opening} {rebuilt}"


def _direction_color(record, direction):
    client = record.client_direction
    if client is None:
        return theme.ACCENT if direction == 0 else theme.SUCCESS
    return theme.ACCENT if direction == client else theme.SUCCESS


def _chip(label, color=theme.MUTED, icon=None, help=None):
    controls = []
    if icon is not None:
        controls.append(ft.Icon(icon, size=12, color=color))
    controls.append(ft.Text(label, size=11, weight=ft.FontWeight.W_600,
                            color=color, tooltip=help))
    return ft.Container(
        tooltip=help,
        bgcolor=ft.Colors.with_opacity(0.10, color),
        border=ft.Border.all(1, ft.Colors.with_opacity(0.32, color)),
        border_radius=999,
        padding=ft.Padding.symmetric(horizontal=8, vertical=3),
        content=ft.Row(
            spacing=4,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=controls,
        ),
    )


def state_chip(record):
    label, help_text = STATE_PLAIN.get(
        record.state,
        (record.state, "How far the connection got, judged from the "
                       "handshake and closing packets the sniffer saw."),
    )
    return _chip(
        label,
        theme.SUCCESS if record.closed else theme.ACCENT,
        icon=ft.Icons.LINK,
        help=help_text,
    )


def retention_chips(record):
    chips = [
        state_chip(record),
        _chip(
            f"{record.packet_count:,} packets in this conversation",
            help=(
                "Packets are the small envelopes a message is split into. "
                "Some carry message data, others only coordinate the "
                "connection."
            ),
        ),
        _chip(
            f"{record.payload_bytes:,} bytes of message data",
            icon=ft.Icons.BOOK_OUTLINED,
            help=(
                "The payload: the actual contents of the conversation, once "
                "the envelope headers are removed and repeated re-sends are "
                "counted once."
            ),
        ),
    ]
    if record.dropped_bytes:
        chips.append(_chip(
            f"{record.dropped_bytes:,} bytes not kept",
            theme.ERROR, icon=ft.Icons.CLEANING_SERVICES,
            help=(
                "This conversation grew bigger than the memory the app "
                "allows it, so the oldest data was dropped to stay fast. "
                "Those bytes were real, they are just not saved here."
            ),
        ))
    if record.truncated and not record.dropped_bytes:
        chips.append(_chip(
            "memory limit reached", AMBER,
            help=(
                "The app keeps about 64 KB per conversation. This one hit "
                "the limit, so only part of it is remembered."
            ),
        ))
    return chips


def _legend_key(color, label, help_text):
    return ft.Row(
        spacing=5,
        vertical_alignment=ft.CrossAxisAlignment.CENTER,
        tooltip=help_text,
        controls=[
            ft.Container(bgcolor=color, width=10, height=10,
                         border_radius=3),
            ft.Text(label, size=11, color=theme.MUTED),
        ],
    )


def direction_legend(record):
    """Colour key, because 'client' and 'server' are not obvious at a glance."""
    client = record.client_direction
    if client is None:
        return ft.Row(
            spacing=14,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                _legend_key(
                    theme.ACCENT, "blue = endpoint A",
                    "The handshake was never seen, so neither side can be "
                    "called the client. Colours only separate the two "
                    "directions.",
                ),
                _legend_key(
                    theme.SUCCESS, "green = endpoint B",
                    "Everything travelling in the opposite direction.",
                ),
            ],
        )
    return ft.Row(
        spacing=14,
        vertical_alignment=ft.CrossAxisAlignment.CENTER,
        controls=[
            _legend_key(
                theme.ACCENT,
                "blue = the client (the one that asked)",
                "The client is the program that opened the connection, "
                "usually a browser, an app or a command-line tool.",
            ),
            _legend_key(
                theme.SUCCESS,
                "green = the server (the one that answered)",
                "The server is the program that accepted the connection and "
                "replies to it.",
            ),
        ],
    )


def _guide_line(icon, heading, body):
    return ft.Row(
        spacing=8,
        vertical_alignment=ft.CrossAxisAlignment.START,
        controls=[
            ft.Container(
                ft.Icon(icon, size=15, color=theme.ACCENT),
                padding=ft.Padding(0, 2, 0, 0),
            ),
            ft.Column(
                expand=True,
                spacing=1,
                controls=[
                    ft.Text(heading, size=12, weight=ft.FontWeight.W_700,
                            color=theme.TEXT),
                    ft.Text(body, size=11.5, color=theme.MUTED),
                ],
            ),
        ],
    )


def _guide_points(icon, heading, items):
    """A guide heading followed by short, concrete takeaways."""
    controls = [
        ft.Text(heading, size=12, weight=ft.FontWeight.W_700,
                color=theme.TEXT),
    ]
    controls.extend(
        ft.Text(f"• {item}", size=11.5, color=theme.MUTED) for item in items
    )
    return ft.Row(
        spacing=8,
        vertical_alignment=ft.CrossAxisAlignment.START,
        controls=[
            ft.Container(
                ft.Icon(icon, size=15, color=theme.ACCENT),
                padding=ft.Padding(0, 2, 0, 0),
            ),
            ft.Column(expand=True, spacing=2, controls=controls),
        ],
    )


def beginner_guide(record):
    """Collapsed tour that explains the window instead of assuming knowledge."""
    endpoints = record.endpoint_labels()
    client = record.client_direction
    if client is None:
        colouring = (
            "The sniffer joined this conversation late, so it cannot tell "
            "who started it. Blue cards are one side, green cards the other."
        )
    else:
        colouring = (
            f"Blue cards are what {endpoints[client]} sent; green cards are "
            f"what {endpoints[1 - client]} sent back."
        )
    return ft.ExpansionTile(
        title=ft.Text("New to this? What you're looking at", size=13,
                      weight=ft.FontWeight.W_700, color=theme.TEXT),
        subtitle=ft.Text("A short plain-English tour of this window",
                         size=11, color=theme.MUTED),
        leading=ft.Icon(ft.Icons.SCHOOL_OUTLINED, color=theme.ACCENT),
        expanded=False,
        maintain_state=True,
        min_tile_height=46,
        affinity=ft.TileAffinity.LEADING,
        controls_padding=ft.Padding.only(left=14, right=12, bottom=10),
        controls=[
            _guide_line(
                ft.Icons.CHAT_BUBBLE_OUTLINED,
                "A stream is one conversation",
                "Programs never send a whole message in one piece. It is "
                "chopped into packets that travel separately, and this "
                "window sticks the pieces back together in the order they "
                "were sent so you can read the exchange top to bottom.",
            ),
            _guide_line(ft.Icons.PALETTE_OUTLINED, "Who sent what", colouring),
            _guide_line(
                ft.Icons.VIEW_COLUMN_OUTLINED,
                "How to read each block",
                "The left column prints every byte as a two-digit hex pair, "
                "after a number that counts bytes from the start of that "
                "block. The right column is those same bytes written as "
                "letters, so you can read it without decoding. A dot means "
                "the byte was not a letter.",
            ),
            _guide_points(
                ft.Icons.BUILD_OUTLINED,
                "What you can do with the rebuilt message",
                [
                    "Read a whole exchange: which page or file was asked "
                    "for, and what came back.",
                    "Notice secrets sent in the clear. Passwords, tokens "
                    "and cookies inside a plain request are readable in the "
                    "text column.",
                    "Recognise the protocol from its first bytes: 'GET ' is "
                    "HTTP, '16 03' opens a TLS handshake, and text that "
                    "never forms words means the traffic is encrypted.",
                    "See whether a transfer finished or was cut short, "
                    "because the message simply stops mid-sentence.",
                    "Jump to the evidence: open 'the packets in this "
                    "conversation' above the message and tap any packet to "
                    "read its raw headers.",
                ],
            ),
            _guide_line(
                ft.Icons.LOOP,
                "Amber rows mean missing data",
                "A network card only reports what it was listening for at "
                "that moment, so some packets are never seen. Missing runs "
                "are marked honestly instead of guessed at, and the message "
                "simply resumes after them.",
            ),
            _guide_line(
                ft.Icons.SHIELD_OUTLINED,
                "Reading is safe",
                "Following a stream only re-reads packets your adapter "
                "already captured. Nothing is sent, changed or replayed on "
                "the network.",
            ),
        ],
    )


def _direction_pill(record, direction):
    color = _direction_color(record, direction)
    return ft.Container(
        bgcolor=color,
        border_radius=4,
        padding=ft.Padding.symmetric(horizontal=6, vertical=2),
        tooltip=(
            "Which side sent this block. The client is the program that "
            "started the connection."
        ),
        content=ft.Text(
            record.direction_label(direction),
            size=10.5, weight=ft.FontWeight.W_700, color=theme.ON_COLOR,
        ),
    )


def packet_direction_index(record, packet):
    """Which side of the conversation sent this packet."""
    return 0 if (packet.source, packet.src_port) == record.endpoints[0] else 1


def _inventory_row(record, packet, on_select):
    index = packet_direction_index(record, packet)
    color = _direction_color(record, index)
    return ft.Container(
        bgcolor=ft.Colors.with_opacity(0.05, color),
        border=ft.Border(
            left=ft.BorderSide(3, color),
            top=ft.BorderSide(1, theme.BORDER),
            right=ft.BorderSide(1, theme.BORDER),
            bottom=ft.BorderSide(1, theme.BORDER),
        ),
        border_radius=5,
        padding=ft.Padding(9, 5, 9, 6),
        ink=on_select is not None,
        tooltip=("Open this packet's raw headers"
                 if on_select is not None else None),
        on_click=(lambda _e, packet=packet: on_select(packet)
                  if on_select is not None else None),
        content=ft.Column(spacing=2, controls=[
            ft.Row(
                spacing=8,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                controls=[
                    ft.Text(f"packet #{packet.number:,}", size=11,
                            weight=ft.FontWeight.W_700, color=theme.TEXT),
                    ft.Text(packet.time, size=11, color=theme.MUTED),
                    _direction_pill(record, index),
                    ft.Text(f"{packet.length:,} bytes on the wire", size=11,
                            color=theme.MUTED),
                ],
            ),
            ft.Text(
                packet.info, size=10.5, font_family="monospace",
                color=theme.MUTED, selectable=True, no_wrap=True,
                overflow=ft.TextOverflow.ELLIPSIS,
            ),
        ]),
    )


def packet_inventory(record, packets, on_select=None):
    """The packets behind "analysed N packets", oldest first."""
    listed = list(packets)[:MAX_PACKETS_TO_DISPLAY]
    rows = [_inventory_row(record, packet, on_select) for packet in listed]
    if not listed:
        rows.append(ft.Text(
            "These packets are no longer in the captured list, so they "
            "cannot be opened from here.", size=11, color=theme.MUTED))
    elif len(listed) < record.packet_count:
        rows.append(ft.Text(
            f"{len(listed):,} of the {record.packet_count:,} packets are "
            "still listed · the message above covers all of them.",
            size=11, color=theme.MUTED))
    return ft.ExpansionTile(
        title=ft.Text(f"The {record.packet_count:,} packets in this "
                      "conversation", size=13,
                      weight=ft.FontWeight.W_700, color=theme.TEXT),
        subtitle=ft.Text(
            "Tap a packet to open its raw headers" if on_select is not None
            else "Listed so you can see what the message was built from",
            size=11, color=theme.MUTED),
        leading=ft.Icon(ft.Icons.LIST_ALT, color=theme.ACCENT),
        expanded=False,
        maintain_state=True,
        min_tile_height=46,
        affinity=ft.TileAffinity.LEADING,
        controls_padding=ft.Padding.only(left=14, right=12, bottom=10),
        controls=rows,
    )


def _gap_row(record, segment):
    return ft.Container(
        bgcolor=ft.Colors.with_opacity(0.10, AMBER),
        border=ft.Border(left=ft.BorderSide(3, AMBER)),
        border_radius=4,
        padding=ft.Padding(10, 5, 10, 6),
        tooltip=(
            "A gap is reported, never filled in. The bytes really existed on "
            "the wire but were not captured or not kept."
        ),
        content=ft.Row(
            spacing=8,
            vertical_alignment=ft.CrossAxisAlignment.START,
            controls=[
                ft.Container(
                    ft.Icon(ft.Icons.LOOP, size=14, color=AMBER),
                    padding=ft.Padding(0, 2, 0, 0),
                ),
                ft.Column(
                    expand=True,
                    spacing=1,
                    controls=[
                        ft.Text(
                            f"{segment.missing_before:,} bytes are missing "
                            "right here",
                            size=11.5, weight=ft.FontWeight.W_700,
                            color=AMBER,
                        ),
                        ft.Text(
                            "The sniffer never saw them, so the next card "
                            "continues from wherever the data picks up.",
                            size=11, color=AMBER,
                        ),
                    ],
                ),
            ],
        ),
    )


def _hex_columns(hex_part, text_part, color):
    """The byte values and their letter form, kept in separate columns."""
    monospace = {
        "size": 12,
        "font_family": "monospace",
        "color": theme.TEXT,
        "selectable": True,
        "no_wrap": True,
        "overflow": ft.TextOverflow.ELLIPSIS,
    }
    return ft.Row(
        spacing=0,
        vertical_alignment=ft.CrossAxisAlignment.START,
        controls=[
            ft.Column(spacing=3, controls=[
                ft.Text(
                    BYTES_COLUMN_LABEL, size=9.5,
                    weight=ft.FontWeight.W_700, color=theme.MUTED,
                    tooltip=(
                        "The number on the left counts bytes from the start "
                        "of this block. After it, each two-digit pair is one "
                        "byte written in hexadecimal."
                    ),
                ),
                ft.Text(hex_part, **monospace),
            ]),
            ft.Container(
                margin=ft.Margin(12, 0, 0, 0),
                padding=ft.Padding(12, 1, 0, 0),
                border=ft.Border(
                    left=ft.BorderSide(1, ft.Colors.with_opacity(0.7, color))),
                content=ft.Column(spacing=3, controls=[
                    ft.Text(
                        TEXT_COLUMN_LABEL, size=9.5,
                        weight=ft.FontWeight.W_700, color=theme.MUTED,
                        tooltip=(
                            "The same bytes again, this time as letters. A "
                            "dot stands for a byte that is not a letter, such "
                            "as a line break or part of a binary file."
                        ),
                    ),
                    ft.Text(text_part, **monospace),
                ]),
            ),
        ],
    )


def _segment_row(record, segment):
    color = _direction_color(record, segment.direction)
    meta = ft.Text(
        f"from packet #{segment.packet_number:,} · "
        f"{len(segment.data):,} bytes of message · starts at position "
        f"{segment.relative_start:,}",
        size=11, color=theme.MUTED,
        tooltip=(
            "'Position' counts the bytes this side has already sent, "
            "starting at 0. Wireshark calls this the relative sequence "
            "number, and it is how the pieces are put back in order."
        ),
    )
    if segment.data:
        body = _hex_columns(*hex_dump_columns(segment.data), color=color)
    else:
        body = ft.Text(
            "No message bytes were saved for this part of the conversation.",
            size=11, color=theme.MUTED, italic=True,
        )
    return ft.Container(
        bgcolor=ft.Colors.with_opacity(0.07, color),
        border=ft.Border(
            left=ft.BorderSide(3, color),
            top=ft.BorderSide(1, ft.Colors.with_opacity(0.55, color)),
            right=ft.BorderSide(1, theme.BORDER),
            bottom=ft.BorderSide(1, theme.BORDER),
        ),
        border_radius=6,
        padding=ft.Padding(10, 7, 10, 8),
        content=ft.Column(spacing=5, controls=[
            ft.Row(spacing=6, controls=[
                _direction_pill(record, segment.direction), meta,
            ]),
            body,
        ]),
    )


def build_stream_rows(record):
    """Return the visible rows plus the shown/omitted segment counts."""
    segments = record.segments()
    displayed = segments[:MAX_SEGMENTS_TO_DISPLAY]
    rows = []
    for segment in displayed:
        if segment.missing_before:
            rows.append(_gap_row(record, segment))
        rows.append(_segment_row(record, segment))
    omitted = len(segments) - len(displayed)
    if omitted:
        rows.append(ft.Text(
            f"This window only draws the first {MAX_SEGMENTS_TO_DISPLAY:,} "
            f"blocks · {omitted:,} more belong to this conversation · "
            "nothing was deleted, it is just not painted.",
            size=11, color=theme.MUTED,
        ))
    if not rows:
        rows.append(ft.Container(
            alignment=ft.Alignment.CENTER,
            padding=ft.Padding.symmetric(vertical=28),
            content=ft.Column(
                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                spacing=4,
                controls=[
                    ft.Icon(ft.Icons.INBOX_OUTLINED, size=26,
                            color=theme.MUTED),
                    ft.Text(
                        "There is no message data to read here yet.",
                        size=13, weight=ft.FontWeight.W_600, color=theme.TEXT,
                    ),
                    ft.Text(
                        "This conversation may only contain setup and "
                        "acknowledgement packets, or its data may have been "
                        "dropped to save memory.",
                        size=11, color=theme.MUTED,
                    ),
                ],
            ),
        ))
    return rows, len(segments), omitted


def _status_text(shown, omitted, visible_bytes):
    total = shown + omitted
    if omitted:
        parts = [f"{shown:,} of {total:,} message blocks drawn"]
    else:
        parts = [f"{shown:,} message block" + ("" if shown == 1 else "s")]
    parts.append(f"{visible_bytes:,} bytes on screen")
    return " · ".join(parts)


def create_stream_dialog(record, on_close, packets=(), on_select=None):
    endpoints = record.endpoint_labels()
    guide = beginner_guide(record)
    inventory = packet_inventory(record, packets, on_select)

    list_view = ft.ListView(spacing=6, padding=ft.Padding(2, 8, 8, 8))
    list_view.controls = [guide, inventory]
    status = ft.Text("", size=11, color=theme.MUTED, no_wrap=True,
                     overflow=ft.TextOverflow.ELLIPSIS)

    dialog = ft.AlertDialog(
        modal=True,
        title=ft.Text(f"Follow TCP stream {record.stream}", size=18,
                      weight=ft.FontWeight.W_700),
        content=ft.Container(
            width=DIALOG_WIDTH,
            height=DIALOG_HEIGHT,
            content=ft.Column(
                expand=True,
                spacing=0,
                controls=[
                    ft.Container(
                        bgcolor=theme.TABLE_HEADER,
                        padding=ft.Padding(12, 10, 12, 10),
                        border=ft.Border(bottom=ft.BorderSide(1, theme.BORDER)),
                        content=ft.Column(spacing=8, controls=[
                            ft.Row(spacing=8, controls=[
                                ft.Text(
                                    endpoints[0], size=13,
                                    weight=ft.FontWeight.W_700,
                                    selectable=True,
                                    tooltip=(
                                        "An address and port: where this "
                                        "program lives on the network."
                                    ),
                                ),
                                ft.Icon(ft.Icons.SWAP_HORIZ, size=16,
                                        color=theme.MUTED),
                                ft.Text(
                                    endpoints[1], size=13,
                                    weight=ft.FontWeight.W_700,
                                    selectable=True,
                                    tooltip=(
                                        "An address and port: where this "
                                        "program lives on the network."
                                    ),
                                ),
                            ]),
                            ft.Row(spacing=6, controls=retention_chips(record)),
                            ft.Text(plain_summary(record), size=11.5,
                                    color=theme.TEXT),
                            direction_legend(record),
                            ft.Row(
                                spacing=6,
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                tooltip=(
                                    "Example: 000010 is byte 16 of this "
                                    "block, '47 45 54' is G E T, and the "
                                    "right column repeats those three bytes "
                                    "as GET."
                                ),
                                controls=[
                                    ft.Icon(ft.Icons.CODE, size=14,
                                            color=theme.MUTED),
                                    ft.Text(HEX_LINE_CAPTION, size=11,
                                            color=theme.MUTED),
                                ],
                            ),
                        ]),
                    ),
                    ft.Container(expand=True, content=list_view),
                    ft.Container(
                        padding=ft.Padding(12, 8, 12, 10),
                        border=ft.Border(top=ft.BorderSide(1, theme.BORDER)),
                        content=ft.Row(
                            spacing=8,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            controls=[
                                ft.Container(expand=True, content=status),
                                ft.TextButton(
                                    "Close",
                                    on_click=lambda _: on_close(),
                                ),
                            ],
                        ),
                    ),
                ],
            ),
        ),
    )

    def render():
        rows, shown, omitted = build_stream_rows(record)
        list_view.controls = [guide, inventory, *rows]
        visible_bytes = sum(len(segment.data) for segment in record.segments())
        status.value = _status_text(shown, omitted, visible_bytes)
        status.tooltip = status.value
        # A dialog only refreshes once it is mounted in a page tree.
        if dialog.parent is not None:
            dialog.update()

    render()
    return dialog

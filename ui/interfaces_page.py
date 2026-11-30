"""Wireshark-style interface selection, as a page that owns the window.

Two bars frame the page: a deep teal strip that says which app is running,
and a lighter teal bar that starts the capture. Between them, centred at a
reading width instead of stretched to the screen, sit the tagline banner, the
adapter table and the capture filter under it.

Each of those three is a bordered card of its own. They used to run into one
another, and the thing that decides what every adapter captures read as one
more row of the list above it.

The bars are full width while the cards between them are not: a table whose
columns run 1500 pixels wide has nothing to say for itself, and Wireshark's
device list is a narrow, left-aligned thing. The frame stretches, the content
does not.
"""

import flet as ft

from capture.activity import HISTORY
from capture.bpf import BPF_EXAMPLES
from ui import brand, theme

BANNER_TEXT = brand.TAGLINE
BANNER_HINT = (
    "A moving bar means this adapter is receiving packets. A flat line of "
    "bars means nothing is arriving."
)

# The identity is the first thing on the page and the thing the user asked to
# see, so it is drawn big: the drawn name on its own, taller than a line of
# body text by a wide margin, with no tile in front of it and no plate under
# it.
WORDMARK_HEIGHT = 76
BANNER_TITLE_SIZE = 22
BANNER_HINT_SIZE = 14
BANNER_ICON_SIZE = 56

BAR_VERTICAL_PADDING = 16
BAND_PADDING = ft.Padding.symmetric(horizontal=14, vertical=10)
SECTION_SPACING = 8
# Everything that is not a bar sits in a column this wide, centred. It is
# derived from the adapter row below so the card hugs its table rather than
# leaving a strip of empty card beside it.
PAGE_PADDING = ft.Padding.symmetric(vertical=8)

# The preset chooser is the control most people touch first, so it takes the
# larger share of the filter row: three parts of preset to two of expression.
PRESET_EXPAND = 3
FILTER_EXPAND = 2
CONTROL_TEXT_SIZE = 15

# One line per adapter, and every column a width of its own: Wireshark's
# device list is a table, not a banner that stretches to the window. Nothing
# here expands, so the row reads left to right with no gap to fall into.
MARK_WIDTH = 22
ICON_WIDTH = 20
NAME_WIDTH = 250
DESCRIPTION_WIDTH = 330
ROW_GAP = 10
ROW_TEXT_SIZE = 14

METER_BARS = HISTORY
METER_BAR_WIDTH = 5
METER_BAR_GAP = 2
METER_HEIGHT = 18
METER_BASELINE = 3
METER_WIDTH = METER_BARS * METER_BAR_WIDTH + (METER_BARS - 1) * METER_BAR_GAP
# Bars approach full height gradually: a link pushing thousands of packets a
# second must not flatten every quieter adapter against the same ceiling.
METER_SOFT_KNEE = 40.0
RATE_WIDTH = 62

ROW_WIDTH = (
    MARK_WIDTH + ICON_WIDTH + NAME_WIDTH + DESCRIPTION_WIDTH
    + METER_WIDTH + RATE_WIDTH + 5 * ROW_GAP
)
# The card the table lives in, plus the two cards beside it: the row, its own
# padding and the card's padding, with a little air so nothing touches a border.
CONTENT_WIDTH = ROW_WIDTH + 2 * 10 + 2 * 14 + 24

TRAFFIC_TOOLTIP = (
    "Packets this adapter received, newest bar on the right, measured by "
    "Windows every half second whether or not SniffX is capturing. The "
    "number is the average over the bars shown."
)

EXAMPLES_TEXT = (
    "Examples: tcp · udp port 53 · host 8.8.8.8 · net 192.168.1.0/24 · "
    "not port 22"
)


def create_interfaces_page(
    interfaces, selected_interface, select_interface, start_capture, open_file,
    close, capture_filter="", record=False, no_interface_reason=None,
    admin_notice=None, is_dark=False, toggle_theme=None,
):
    """Build the page; returns ``(view, controls)``.

    The controls are handed back because the application keeps referencing
    them while the page is up: it greys the buttons out during capture, shows
    the Close button only once there is a dashboard to go back to, and paints
    the traffic bars from its own polling task.
    """
    traffic = theme.traffic_color(is_dark)
    rows = [
        create_interface_row(
            interface, interface["name"] == selected_interface, select_interface,
            traffic,
        )
        for interface in interfaces
    ]

    if rows:
        # The list is the only part that stretches: it takes whatever the
        # other cards leave over. A scrollable Column cannot hold an expanding
        # child, so the page column must not scroll either.
        listing = ft.ListView(spacing=4, expand=True, controls=rows)
    else:
        listing = ft.Container(
            padding=ft.Padding.symmetric(horizontal=4, vertical=8),
            content=ft.Text(
                no_interface_reason
                or "No capture interface found. Install Npcap, check your "
                   "network adapter, then restart the app.",
                size=13,
                color=theme.ERROR,
            ),
        )

    filter_field = ft.TextField(
        label="Capture filter (BPF)",
        value=capture_filter,
        hint_text="tcp port 443",
        expand=FILTER_EXPAND,
        text_size=CONTROL_TEXT_SIZE,
        border_radius=8,
        tooltip=(
            "Berkeley Packet Filter. Examples: tcp · udp port 53 · "
            "host 8.8.8.8 · net 192.168.1.0/24 · not port 22"
        ),
    )
    filter_preset = ft.Dropdown(
        label="Preset",
        expand=PRESET_EXPAND,
        text_size=CONTROL_TEXT_SIZE,
        border_radius=8,
        menu_width=520,
        options=[
            # An empty key would make the dropdown look unset, so "all" is a
            # sentinel that application code translates back to no filter.
            ft.dropdown.Option(key=expression or "all", text=label)
            for label, expression in BPF_EXAMPLES
        ],
    )
    record_checkbox = ft.Checkbox(
        label="Record to PCAP",
        label_style=ft.TextStyle(
            size=CONTROL_TEXT_SIZE, color=theme.BAR_BOTTOM_INK,
        ),
        value=record,
        active_color=theme.ACCENT,
        tooltip=(
            "Saves a full-quality copy of the traffic to a .pcap file in "
            "SniffX's own captures folder."
        ),
    )
    start_button = ft.Button(
        "Start capture",
        icon=ft.Icons.PLAY_ARROW,
        width=210,
        height=48,
        bgcolor=theme.ACCENT,
        color=theme.ON_COLOR,
        elevation=0,
        disabled=not interfaces,
        style=ft.ButtonStyle(
            shape=ft.RoundedRectangleBorder(radius=10),
            text_style=ft.TextStyle(size=16, weight=ft.FontWeight.W_600),
        ),
    )
    open_button = ft.Button(
        "Open capture file…",
        icon=ft.Icons.FOLDER_OPEN_OUTLINED,
        height=48,
        bgcolor=theme.ON_COLOR,
        color=theme.BAR_BOTTOM_INK,
        elevation=0,
        style=ft.ButtonStyle(
            shape=ft.RoundedRectangleBorder(radius=10),
            text_style=ft.TextStyle(size=15),
        ),
        tooltip=(
            "Inspect a saved .pcap / .pcapng / .cap capture; replaces the "
            "packets currently in the table."
        ),
    )
    # Hidden until something has been captured: on the first screen there is
    # no dashboard behind this page to go back to.
    close_button = ft.TextButton(
        "Back to packets",
        icon=ft.Icons.ARROW_BACK,
        style=ft.ButtonStyle(
            color=theme.BAR_BOTTOM_INK,
            text_style=ft.TextStyle(size=15),
        ),
        visible=False,
        on_click=lambda _: close(),
    )
    error_text = ft.Text(
        "", size=13, color=theme.ERROR, visible=False,
        max_lines=3, overflow=ft.TextOverflow.ELLIPSIS,
    )

    # The strip is teal in both themes, so the switch on it is drawn for the
    # strip rather than for the page behind it.
    theme_toggle = ft.Switch(
        label="Dark mode",
        label_text_style=ft.TextStyle(
            size=CONTROL_TEXT_SIZE, color=theme.BAR_TOP_INK,
        ),
        value=is_dark,
        active_color=theme.BAR_BOTTOM,
        scale=1.0,
        on_change=toggle_theme,
    )

    # The name, and nothing else in the strip beside it: this bar says which
    # app is running, and no other card is allowed to say it again.
    header = brand.create_brand_header(WORDMARK_HEIGHT, text_expander=True)
    brand_strip = ft.Container(
        bgcolor=theme.BAR_TOP,
        padding=ft.Padding.symmetric(vertical=BAR_VERTICAL_PADDING),
        alignment=ft.Alignment.CENTER,
        content=ft.Row(
            width=CONTENT_WIDTH,
            spacing=16,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[header, theme_toggle],
        ),
    )

    list_heading = ft.Row(
        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
        controls=[
            ft.Text(
                "Network interfaces",
                size=16,
                weight=ft.FontWeight.W_700,
                color=theme.TEXT,
            ),
            ft.Text(
                f"{len(interfaces)} adapter"
                f"{'s' if len(interfaces) != 1 else ''}",
                size=14,
                color=theme.MUTED,
            ),
        ],
    )

    # The adapters live in a card with a border of their own so the plain
    # SURFACE of the rows reads as "the list" and nothing else on the page
    # can be mistaken for it.
    interfaces_band = ft.Container(
        expand=True,
        bgcolor=ft.Colors.with_opacity(0.55, theme.SURFACE),
        border=ft.Border.all(1, theme.BORDER),
        border_radius=12,
        padding=BAND_PADDING,
        content=ft.Column(
            expand=True,
            spacing=8,
            controls=[
                list_heading,
                # Titles only make sense over a table; with no adapters there
                # is nothing for them to name.
                *([create_interface_header()] if rows else []),
                listing,
            ],
        ),
    )

    # The filter gets its own card, tinted and outlined in the accent so it
    # cannot be read as one more row of the list above it: it decides what
    # every one of those adapters does.
    filter_band = ft.Container(
        bgcolor=theme.ACCENT_SOFT,
        border=ft.Border.all(2, theme.ACCENT),
        border_radius=12,
        padding=BAND_PADDING,
        content=ft.Column(
            spacing=8,
            controls=[
                ft.Row(
                    spacing=8,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    controls=[
                        ft.Icon(
                            ft.Icons.FILTER_ALT, size=20, color=theme.ACCENT
                        ),
                        ft.Text(
                            "Capture filter",
                            size=16,
                            weight=ft.FontWeight.W_700,
                            color=theme.TEXT,
                        ),
                    ],
                ),
                ft.Row(
                    spacing=12,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    controls=[filter_preset, filter_field],
                ),
                ft.Text(EXAMPLES_TEXT, size=12, color=theme.MUTED),
            ],
        ),
    )

    admin_text = ft.Text(
        admin_notice or "",
        size=13,
        color=theme.MUTED,
        visible=bool(admin_notice),
    )

    # The column between the bars is centred and no wider than the table it
    # holds. Stretching it to the window is what made every adapter row a
    # banner with its traffic meter marooned at the far right.
    middle = ft.Column(
        width=CONTENT_WIDTH,
        spacing=SECTION_SPACING,
        controls=[
            _banner(),
            admin_text,
            interfaces_band,
            filter_band,
            error_text,
        ],
    )

    action_bar = ft.Container(
        bgcolor=theme.BAR_BOTTOM,
        padding=ft.Padding.symmetric(vertical=14),
        alignment=ft.Alignment.CENTER,
        content=ft.Row(
            width=CONTENT_WIDTH,
            spacing=10,
            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                record_checkbox,
                ft.Row(
                    tight=True,
                    spacing=8,
                    controls=[open_button, close_button, start_button],
                ),
            ],
        ),
    )

    view = ft.Container(
        expand=True,
        padding=PAGE_PADDING,
        gradient=ft.LinearGradient(
            begin=ft.Alignment.TOP_LEFT,
            end=ft.Alignment.BOTTOM_RIGHT,
            colors=[theme.BACKGROUND_TOP, theme.BACKGROUND_BOTTOM],
        ),
        content=ft.Column(
            expand=True,
            spacing=SECTION_SPACING,
            controls=[
                brand_strip,
                # Stretching the row's height onto the middle column is what
                # lets the adapter list take the leftover space; centring it
                # horizontally is what keeps that column off the window edges.
                ft.Row(
                    expand=True,
                    alignment=ft.MainAxisAlignment.CENTER,
                    vertical_alignment=ft.CrossAxisAlignment.STRETCH,
                    controls=[middle],
                ),
                action_bar,
            ],
        ),
    )
    start_button.on_click = lambda _: start_capture()
    open_button.on_click = lambda _: open_file()

    return view, {
        "chooser_rows": rows,
        "chooser_wordmark": brand.header_wordmark(header),
        "chooser_filter_field": filter_field,
        "chooser_filter_preset": filter_preset,
        "chooser_record_checkbox": record_checkbox,
        "chooser_start_button": start_button,
        "chooser_open_button": open_button,
        "chooser_close_button": close_button,
        "chooser_theme_toggle": theme_toggle,
        "chooser_error": error_text,
    }


def create_interface_header():
    """Column titles above the adapters, lined up with the cells below them.

    The rows are fixed-width cells rather than flowing text, so the titles
    repeat that geometry instead of guessing at it.
    """
    def heading(text, width):
        return ft.Text(
            text, size=12, weight=ft.FontWeight.W_600, color=theme.MUTED,
            width=width, no_wrap=True,
        )

    return ft.Container(
        padding=ft.Padding.symmetric(horizontal=10, vertical=2),
        border=ft.Border(bottom=ft.BorderSide(1, theme.BORDER)),
        content=ft.Row(
            tight=True,
            spacing=ROW_GAP,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                # The selection mark and the adapter icon have no word worth
                # putting over them; the space keeps every title above its own
                # column instead of drifting left.
                ft.Container(width=MARK_WIDTH),
                ft.Container(width=ICON_WIDTH),
                heading("Name", NAME_WIDTH),
                heading("Description", DESCRIPTION_WIDTH),
                heading("Traffic", METER_WIDTH),
                heading("pkt/s", RATE_WIDTH),
            ],
        ),
    )


def create_interface_row(interface, selected, on_select, traffic_color):
    name = interface["name"]
    description = interface.get("description") or ""

    icon = ft.Icon(
        _interface_icon(interface),
        size=ICON_WIDTH,
        color=theme.ACCENT if selected else theme.MUTED,
        width=ICON_WIDTH,
    )
    mark = ft.Icon(
        (
            ft.Icons.RADIO_BUTTON_CHECKED
            if selected else ft.Icons.RADIO_BUTTON_UNCHECKED
        ),
        size=MARK_WIDTH,
        color=theme.ACCENT if selected else theme.MUTED,
        width=MARK_WIDTH,
    )
    bars = [
        ft.Container(
            width=METER_BAR_WIDTH,
            height=METER_BASELINE,
            border_radius=METER_BAR_WIDTH / 2,
            bgcolor=theme.BORDER,
            animate_size=ft.Animation(
                theme.MOTION_STANDARD_MS, ft.AnimationCurve.EASE_OUT
            ),
        )
        for _ in range(METER_BARS)
    ]
    rate = ft.Text(
        "idle", size=12, color=theme.MUTED, width=RATE_WIDTH, no_wrap=True,
    )
    meter = ft.Container(
        width=METER_WIDTH,
        height=METER_HEIGHT,
        alignment=ft.Alignment.BOTTOM_CENTER,
        tooltip=TRAFFIC_TOOLTIP,
        content=ft.Row(
            tight=True,
            spacing=METER_BAR_GAP,
            vertical_alignment=ft.CrossAxisAlignment.END,
            controls=bars,
        ),
    )
    row = ft.Container(
        data={
            "name": name,
            "selected": selected,
            "icon": icon,
            "mark": mark,
            "bars": bars,
            "rate": rate,
            # Last painted picture, so a silent adapter is never redrawn.
            # The colour is part of it: switching theme changes the yellow the
            # bars are drawn in and must therefore force one repaint.
            "painted": (bar_values(()), rate_label(0), traffic_color),
        },
        bgcolor=theme.ACCENT_SOFT if selected else theme.SURFACE,
        border=ft.Border.all(
            1, theme.ACCENT if selected else theme.BORDER
        ),
        border_radius=6,
        padding=ft.Padding.symmetric(horizontal=10, vertical=5),
        ink=True,
        on_click=lambda e: on_select(row.data["name"]),
        content=ft.Row(
            tight=True,
            spacing=ROW_GAP,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                mark,
                icon,
                ft.Text(
                    name,
                    size=ROW_TEXT_SIZE,
                    weight=ft.FontWeight.W_600,
                    color=theme.TEXT,
                    width=NAME_WIDTH,
                    no_wrap=True,
                    overflow=ft.TextOverflow.ELLIPSIS,
                ),
                ft.Text(
                    description,
                    size=13,
                    color=theme.MUTED,
                    width=DESCRIPTION_WIDTH,
                    no_wrap=True,
                    overflow=ft.TextOverflow.ELLIPSIS,
                    tooltip=description,
                ),
                meter,
                rate,
            ],
        ),
    )
    return row


def set_interface_selected(row, selected):
    row.data["selected"] = selected
    row.bgcolor = theme.ACCENT_SOFT if selected else theme.SURFACE
    row.border = ft.Border.all(
        1, theme.ACCENT if selected else theme.BORDER
    )
    row.data["icon"].color = theme.ACCENT if selected else theme.MUTED
    # Flet 0.86 names the glyph property "icon" (not "name"); assigning the
    # wrong attribute leaves the old glyph on screen while the colour changes.
    row.data["mark"].icon = (
        ft.Icons.RADIO_BUTTON_CHECKED
        if selected else ft.Icons.RADIO_BUTTON_UNCHECKED
    )
    row.data["mark"].color = theme.ACCENT if selected else theme.MUTED


def paint_interface_activity(row, history, traffic_color):
    """Redraw one adapter's traffic bars; return whether the picture moved.

    Rows are only updated when their bars differ, so a quiet adapter holds
    still: movement on screen always means packets were seen.
    """
    values = bar_values(history)
    # The bars are bursty, so the number beside them is the average over the
    # same window: a video stream that pauses between chunks still reads as
    # traffic rather than flipping back to "idle" every other sample.
    average = sum(history) / len(history) if history else 0.0
    label = rate_label(average)
    if (values, label, traffic_color) == row.data["painted"]:
        return False
    row.data["painted"] = (values, label, traffic_color)
    for bar, (height, active) in zip(row.data["bars"], values):
        bar.height = height
        bar.bgcolor = traffic_color if active else theme.BORDER
    row.data["rate"].value = label
    row.data["rate"].color = traffic_color if average > 0 else theme.MUTED
    return True


def bar_values(history):
    """(height, lit) per bar, oldest reading on the left."""
    readings = list(history)[-METER_BARS:]
    readings = [0.0] * (METER_BARS - len(readings)) + readings
    return [(bar_height(rate), rate > 0) for rate in readings]


def bar_height(rate):
    if rate <= 0:
        return METER_BASELINE
    span = METER_HEIGHT - METER_BASELINE
    return round(METER_BASELINE + span * rate / (rate + METER_SOFT_KNEE))


def rate_label(rate):
    if rate <= 0:
        return "idle"
    if rate < 10:
        return f"{rate:.1f} pkt/s"
    if rate < 1000:
        return f"{round(rate)} pkt/s"
    return f"{rate / 1000:.1f}k pkt/s"


def _banner():
    return ft.Container(
        gradient=ft.LinearGradient(
            begin=ft.Alignment.CENTER_LEFT,
            end=ft.Alignment.CENTER_RIGHT,
            colors=[theme.BAR_TOP, theme.BAR_BOTTOM],
        ),
        border_radius=12,
        padding=ft.Padding.symmetric(horizontal=20, vertical=14),
        content=ft.Row(
            spacing=16,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                ft.Container(
                    width=BANNER_ICON_SIZE,
                    height=BANNER_ICON_SIZE,
                    border_radius=BANNER_ICON_SIZE / 2,
                    bgcolor=ft.Colors.with_opacity(0.22, theme.ON_COLOR),
                    alignment=ft.Alignment.CENTER,
                    content=ft.Icon(
                        ft.Icons.GRAPHIC_EQ,
                        size=BANNER_ICON_SIZE * 0.6,
                        color=theme.ON_COLOR,
                    ),
                ),
                ft.Column(
                    expand=True,
                    spacing=4,
                    controls=[
                        ft.Text(
                            BANNER_TEXT,
                            size=BANNER_TITLE_SIZE,
                            weight=ft.FontWeight.W_700,
                            italic=True,
                            color=theme.ON_COLOR,
                        ),
                        ft.Text(
                            BANNER_HINT,
                            size=BANNER_HINT_SIZE,
                            color=ft.Colors.with_opacity(0.9, theme.ON_COLOR),
                        ),
                    ],
                ),
            ],
        ),
    )


def _interface_icon(interface):
    description = (interface.get("description") or "").lower()
    name = interface["name"].lower()
    if "wi-fi" in description or "wireless" in description or "wi-fi" in name:
        return ft.Icons.WIFI
    if "bluetooth" in description:
        return ft.Icons.BLUETOOTH
    return ft.Icons.SETTINGS_ETHERNET

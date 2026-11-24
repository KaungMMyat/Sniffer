from collections import Counter
from dataclasses import dataclass, replace

import flet as ft

from security.alert import SecurityAlert, Severity
from ui import theme
from ui.alert_panel import severity_color
from ui.panel import create_panel

ROW_HEIGHT = 30
DIALOG_WIDTH = 1180
# Kept under a 768 px screen so the footer buttons are never clipped.
DIALOG_HEIGHT = 520

# (cell key, heading, width); None takes the remaining space.
_DETAIL_COLUMNS = (
    ("number", "No.", 52),
    ("time", "Time", 70),
    ("severity", "Severity", 86),
    ("detector", "Detected by", 150),
    ("source", "Source", 130),
    ("destination", "Destination", 130),
    ("protocol", "Protocol", 78),
    ("port", "Port", 52),
    ("length", "Length", 58),
    ("info", "Info", None),
)


def create_evidence_header_row():
    return ft.Container(
        bgcolor=theme.TABLE_HEADER,
        padding=ft.Padding.symmetric(horizontal=8, vertical=5),
        border=ft.Border(bottom=ft.BorderSide(1, theme.BORDER)),
        content=ft.Row(
            spacing=6,
            controls=[
                _cell("No.", 38, theme.MUTED, ft.FontWeight.W_600),
                _cell("Time", 58, theme.MUTED, ft.FontWeight.W_600),
                _cell("Source", 104, theme.MUTED, ft.FontWeight.W_600),
                _cell("Protocol", 64, theme.MUTED, ft.FontWeight.W_600),
                _cell("Port", 46, theme.MUTED, ft.FontWeight.W_600),
                _cell("Detected by", None, theme.MUTED,
                      ft.FontWeight.W_600, expand=True),
            ],
        ),
    )


def create_evidence_row(alert: SecurityAlert, packet_info, on_click):
    """One triggering packet, tagged with the detector that flagged it."""
    color = severity_color(alert.severity)
    return ft.Container(
        height=ROW_HEIGHT,
        bgcolor=theme.SURFACE,
        border=ft.Border(
            left=ft.BorderSide(3, color),
            bottom=ft.BorderSide(1, theme.BORDER),
        ),
        padding=ft.Padding.only(left=8, right=8),
        ink=True,
        tooltip=(
            f"{alert.alert_type}: {alert.description}\n"
            f"{packet_info.source} → {packet_info.destination} "
            f"{packet_info.info}"
        ),
        on_click=lambda e: on_click(packet_info),
        content=ft.Row(
            spacing=6,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                _cell(str(packet_info.number), 38, theme.MUTED),
                _cell(packet_info.time, 58),
                _cell(packet_info.source or "—", 104),
                _cell(packet_info.display_protocol, 64),
                _cell(packet_info.dst_port or "—", 46),
                _cell(alert.alert_type, expand=True, color=color,
                      weight=ft.FontWeight.W_600),
            ],
        ),
    )


def create_security_panel():
    """Alerts and the packets that triggered them, beside packet details."""
    summary = ft.Text("No alerts", size=11, color=theme.MUTED,
                      no_wrap=True, overflow=ft.TextOverflow.ELLIPSIS)
    details_button = _header_button(
        ft.Icons.LIST_ALT, "Show every alert (block a source from here)",
    )
    maximize_button = _header_button(
        ft.Icons.OPEN_IN_FULL, "Open detected packets in a larger window",
    )
    clear_button = _header_button(
        ft.Icons.CLEANING_SERVICES_OUTLINED,
        "Clear alerts and detected packets",
    )

    latest_text = ft.Text(
        "", size=11, weight=ft.FontWeight.W_600, color=theme.ON_COLOR,
        expand=True, no_wrap=True, overflow=ft.TextOverflow.ELLIPSIS,
    )
    latest = ft.Container(
        visible=False,
        bgcolor=theme.ERROR,
        border_radius=6,
        padding=ft.Padding.symmetric(horizontal=8, vertical=4),
        content=ft.Row(
            spacing=6,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                ft.Icon(ft.Icons.WARNING_AMBER_ROUNDED, size=16,
                        color=theme.ON_COLOR),
                latest_text,
            ],
        ),
    )

    # Newest evidence stays visible while an attack is ongoing.
    list_view = ft.ListView(expand=True, spacing=0, auto_scroll=True)
    table = ft.Container(
        expand=True,
        visible=False,
        border=ft.Border.all(1, theme.BORDER),
        border_radius=6,
        clip_behavior=ft.ClipBehavior.HARD_EDGE,
        content=ft.Column(
            expand=True, spacing=0,
            controls=[create_evidence_header_row(), list_view],
        ),
    )
    empty = ft.Container(
        expand=True,
        alignment=ft.Alignment.CENTER,
        content=ft.Column(
            alignment=ft.MainAxisAlignment.CENTER,
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=4,
            controls=[
                ft.Icon(ft.Icons.VERIFIED_USER_OUTLINED, size=28,
                        color=theme.SUCCESS),
                ft.Text("No threats detected", size=13,
                        weight=ft.FontWeight.W_600, color=theme.TEXT),
                ft.Text("Packets that trigger a detector are listed here.",
                        size=11, color=theme.MUTED),
            ],
        ),
    )

    view = create_panel(ft.Column(expand=True, spacing=6, controls=[
        ft.Row(
            spacing=6,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                ft.Icon(ft.Icons.SHIELD_OUTLINED, size=16, color=theme.TEXT),
                ft.Text("Security alerts", size=14,
                        weight=ft.FontWeight.W_600, color=theme.TEXT),
                ft.Container(expand=True, content=summary),
                details_button,
                maximize_button,
                clear_button,
            ],
        ),
        latest,
        table,
        empty,
    ]))
    view.expand = 1

    return {
        "view": view,
        "summary": summary,
        "latest": latest,
        "latest_text": latest_text,
        "list": list_view,
        "table": table,
        "empty": empty,
        "details": details_button,
        "maximize": maximize_button,
        "clear": clear_button,
    }


def _header_button(icon, tooltip):
    return ft.IconButton(
        icon=icon,
        icon_size=16,
        tooltip=tooltip,
        disabled=True,
        style=ft.ButtonStyle(
            padding=4, shape=ft.RoundedRectangleBorder(radius=6),
        ),
    )


def _cell(value, width=None, color=theme.TEXT, weight=None, expand=False):
    return ft.Text(
        value,
        width=width,
        expand=expand,
        size=11,
        color=color,
        weight=weight,
        no_wrap=True,
        overflow=ft.TextOverflow.ELLIPSIS,
        tooltip=value,
    )


@dataclass(frozen=True)
class EvidenceViewOptions:
    severity: Severity | None = None
    detector: str | None = None
    search: str = ""


def detector_names(entries):
    return sorted({alert.alert_type for alert, _ in entries})


def _search_text(alert, packet_info):
    return " ".join(
        part for part in (
            alert.alert_type, alert.description, alert.source,
            packet_info.source, packet_info.destination,
            packet_info.protocol, packet_info.display_protocol,
            packet_info.dst_port, packet_info.info,
            str(packet_info.number),
        ) if part
    ).lower()


def filter_evidence(entries, options):
    needle = options.search.strip().lower()
    matched = []
    for alert, packet_info in entries:
        if options.severity is not None and alert.severity is not options.severity:
            continue
        if options.detector and alert.alert_type != options.detector:
            continue
        if needle and needle not in _search_text(alert, packet_info):
            continue
        matched.append((alert, packet_info))
    return matched


def _detail_cell(key, alert, packet_info, width):
    expand = width is None
    if key == "severity":
        color = severity_color(alert.severity)
        return ft.Container(
            width=width,
            bgcolor=color,
            border_radius=3,
            padding=ft.Padding.symmetric(horizontal=6, vertical=1),
            alignment=ft.Alignment.CENTER,
            content=ft.Text(
                alert.severity.value, size=10.5,
                weight=ft.FontWeight.W_700, color=theme.ON_COLOR,
            ),
        )
    if key == "protocol":
        background, foreground = theme.protocol_style(
            packet_info.display_protocol)
        return ft.Container(
            width=width,
            bgcolor=background,
            border_radius=3,
            padding=ft.Padding.symmetric(horizontal=6, vertical=1),
            alignment=ft.Alignment.CENTER,
            content=ft.Text(
                packet_info.display_protocol, size=10.5,
                weight=ft.FontWeight.W_600, color=foreground, no_wrap=True,
            ),
        )
    values = {
        "number": str(packet_info.number),
        "time": packet_info.time,
        "detector": alert.alert_type,
        "source": packet_info.source or alert.source or "—",
        "destination": packet_info.destination or "—",
        "port": packet_info.dst_port or "—",
        "length": f"{packet_info.length:,}",
        "info": packet_info.info or alert.description,
    }
    value = values[key]
    color = theme.MUTED if key in ("number", "length") else theme.TEXT
    weight = ft.FontWeight.W_600 if key == "detector" else None
    if key == "detector":
        color = severity_color(alert.severity)
    return _cell(value, width=width, color=color, weight=weight,
                 expand=expand)


def create_evidence_detail_header():
    return ft.Container(
        bgcolor=theme.TABLE_HEADER,
        border=ft.Border(bottom=ft.BorderSide(1, theme.BORDER)),
        padding=ft.Padding.symmetric(horizontal=10, vertical=6),
        content=ft.Row(
            spacing=8,
            controls=[
                _cell(heading, width, theme.MUTED, ft.FontWeight.W_600,
                      expand=width is None)
                for _, heading, width in _DETAIL_COLUMNS
            ],
        ),
    )


def create_evidence_detail_row(alert, packet_info, on_click):
    """One detected packet at full width, with the alert that flagged it."""
    color = severity_color(alert.severity)
    return ft.Container(
        height=26,
        bgcolor=theme.SURFACE,
        ink=True,
        border=ft.Border(
            left=ft.BorderSide(3, color),
            top=ft.BorderSide(1, theme.BORDER),
            right=ft.BorderSide(1, theme.BORDER),
            bottom=ft.BorderSide(1, theme.BORDER),
        ),
        padding=ft.Padding.symmetric(horizontal=10),
        tooltip=(
            f"{alert.alert_type} ({alert.severity.value}) · {alert.timestamp}\n"
            f"{alert.description}\n"
            f"{packet_info.source} → {packet_info.destination} "
            f"{packet_info.info}"
        ),
        on_click=lambda e: on_click(packet_info),
        content=ft.Row(
            spacing=8,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                _detail_cell(key, alert, packet_info, width)
                for key, _, width in _DETAIL_COLUMNS
            ],
        ),
    )


def _summary_chip(label, color):
    return ft.Container(
        bgcolor=ft.Colors.with_opacity(0.10, color),
        border=ft.Border.all(1, ft.Colors.with_opacity(0.32, color)),
        border_radius=999,
        padding=ft.Padding.symmetric(horizontal=8, vertical=3),
        content=ft.Row(spacing=4, controls=[
            ft.Icon(ft.Icons.CIRCLE, size=8, color=color),
            ft.Text(label, size=11, weight=ft.FontWeight.W_600, color=color),
        ]),
    )


def create_evidence_dialog(entries, on_select, on_close):
    """The detected-packets table at full size, with severity filters."""
    state = {"options": EvidenceViewOptions()}
    counts = Counter(alert.severity for alert, _ in entries)
    chips = [
        _summary_chip(
            f"{counts[severity]} {severity.value.lower()} packet"
            f"{'s' if counts[severity] != 1 else ''}",
            severity_color(severity),
        )
        for severity in reversed(list(Severity)) if counts[severity]
    ]
    chips.append(_summary_chip(f"{len(entries):,} total", theme.MUTED))

    list_view = ft.ListView(spacing=0, padding=ft.Padding(0, 4, 0, 0))
    status = ft.Text("", size=11, color=theme.MUTED)

    severity_button = ft.Dropdown(
        width=170,
        value="",
        options=[ft.DropdownOption(key="", text="All severities")] + [
            ft.DropdownOption(key=severity.value, text=severity.value)
            for severity in reversed(list(Severity))
            if counts[severity]
        ],
        tooltip="Show only one severity",
    )
    detector_button = ft.Dropdown(
        width=230,
        value="",
        options=[ft.DropdownOption(key="", text="All detectors")] + [
            ft.DropdownOption(key=name, text=name)
            for name in detector_names(entries)
        ],
        tooltip="Show only one detector",
    )
    search_field = ft.TextField(
        hint_text="Search address, port, packet info or detector",
        text_size=12,
        border=ft.InputBorder.OUTLINE,
        border_color=theme.BORDER,
        focused_border_color=theme.ACCENT,
        border_radius=6,
        content_padding=ft.Padding(10, 7, 10, 7),
        expand=True,
        tooltip="Filter the detected packets by any text",
    )

    dialog = ft.AlertDialog(
        modal=True,
        title=ft.Text("Detected packets", size=18,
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
                        content=ft.Row(spacing=6, controls=chips),
                    ),
                    ft.Container(
                        padding=ft.Padding(12, 8, 12, 8),
                        border=ft.Border(bottom=ft.BorderSide(1, theme.BORDER)),
                        content=ft.Row(
                            spacing=10,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            controls=[
                                severity_button,
                                detector_button,
                                search_field,
                            ],
                        ),
                    ),
                    ft.Column(
                        expand=True,
                        spacing=0,
                        controls=[create_evidence_detail_header(), list_view],
                    ),
                    ft.Container(
                        padding=ft.Padding(12, 8, 12, 10),
                        border=ft.Border(top=ft.BorderSide(1, theme.BORDER)),
                        content=ft.Row(
                            spacing=8,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            controls=[
                                ft.Container(expand=True, content=status),
                                ft.TextButton(
                                    "Close", on_click=lambda _: on_close()
                                ),
                            ],
                        ),
                    ),
                ],
            ),
        ),
    )

    def render(message=None):
        options = state["options"]
        matched = filter_evidence(entries, options)
        list_view.controls = [
            create_evidence_detail_row(alert, packet_info, on_select)
            for alert, packet_info in matched
        ]
        status.value = message or (
            f"{len(matched):,} of {len(entries):,} detected packets shown · "
            "select a row to open its packet details"
        )
        status.tooltip = status.value
        # A dialog only refreshes once it is mounted in a page tree.
        if dialog.parent is not None:
            dialog.update()

    def change_severity(e):
        value = e.control.value
        state["options"] = replace(
            state["options"],
            severity=next(
                (s for s in Severity if s.value == value), None
            ) if value else None,
        )
        render()

    def change_detector(e):
        state["options"] = replace(
            state["options"], detector=e.control.value or None)
        render()

    def change_search(e):
        state["options"] = replace(
            state["options"], search=e.control.value or "")
        render()

    severity_button.on_change = change_severity
    detector_button.on_change = change_detector
    search_field.on_change = change_search

    render()
    return dialog

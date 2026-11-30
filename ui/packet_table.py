import flet as ft

from ui import theme

# Sizes at 100 % zoom: one line of text per row, close to Wireshark's density.
BASE_ROW_HEIGHT = 22
BASE_FONT_SIZE = 12
ZOOM_LEVELS = (0.8, 0.9, 1.0, 1.1, 1.25, 1.4, 1.6)

# Wireshark sets its list in a fixed face so addresses, ports and lengths
# stack into columns instead of trailing off at different widths. Consolas is
# on every Windows install, so the table costs nothing to package.
CELL_FONT = "Consolas"
CELL_FONT_FALLBACK = ["Cascadia Mono", "Courier New"]

# (cell key, heading, width at 100 % zoom); None takes the remaining space.
_COLUMNS = (
    ("number", "No.", 56),
    ("time", "Time", 72),
    ("source", "Source", 150),
    ("destination", "Destination", 150),
    ("protocol", "Protocol", 72),
    ("length", "Length", 56),
    ("info", "Info", None),
)
# The row number is a counter, not content: it reads beside the packet rather
# than competing with it.
_SECONDARY_CELLS = ("number",)
_ROW_PADDING = 10
_ROW_SPACING = 8


def row_height(zoom):
    return round(BASE_ROW_HEIGHT * zoom)


def _font_size(zoom):
    return round(BASE_FONT_SIZE * zoom, 1)


def _scaled(width, zoom):
    return None if width is None else round(width * zoom)


def _mono(text, **kwargs):
    text.font_family = CELL_FONT
    text.font_family_fallback = CELL_FONT_FALLBACK
    return text


def create_packet_header(zoom=1.0):
    headings = [
        _mono(
            ft.Text(
                label,
                expand=width is None,
                color=theme.MUTED,
                weight=ft.FontWeight.W_600,
                no_wrap=True,
            )
        )
        for _, label, width in _COLUMNS
    ]
    header = ft.Container(
        bgcolor=theme.TABLE_HEADER,
        border=ft.Border(bottom=ft.BorderSide(1, theme.BORDER)),
        # The same inner padding a row carries, so every column title sits
        # exactly above its cells.
        padding=ft.Padding.symmetric(horizontal=_ROW_PADDING, vertical=4),
        content=ft.Row(spacing=_ROW_SPACING, controls=headings),
        data={"headings": headings},
    )
    apply_header_zoom(header, zoom)
    return header


def apply_header_zoom(header, zoom):
    size = _font_size(zoom)
    for text, (_, _, width) in zip(header.data["headings"], _COLUMNS):
        text.size = size
        text.width = _scaled(width, zoom)


def create_packet_row(packet_info, on_click, selected=False, zoom=1.0,
                      is_dark=False):
    cells = {
        key: _mono(
            ft.Text(
                "",
                expand=width is None,
                weight=ft.FontWeight.W_600 if key == "protocol" else None,
                no_wrap=True,
                overflow=ft.TextOverflow.ELLIPSIS,
            )
        )
        for key, _, width in _COLUMNS
    }
    row = ft.Container(
        animate=ft.Animation(theme.MOTION_FAST_MS, ft.AnimationCurve.EASE_OUT_CUBIC),
        ink=True,
        data={
            "number": packet_info.number,
            "selected": selected,
            "hovered": False,
            "is_dark": bool(is_dark),
            "packet": packet_info,
            "cells": cells,
            "painted": None,
        },
        # Select on press, not on release: rows are recycled every flush, so
        # the control can move away between mouse-down and mouse-up and the
        # release click would never fire. Reading the packet from the row
        # avoids showing data from before a recycle.
        on_tap_down=lambda e: on_click(row.data["packet"]),
        # Padding lives on an inner container: with ink=True Flet applied the
        # outer padding twice, shifting every cell right of its heading.
        content=ft.Container(
            padding=ft.Padding.symmetric(horizontal=_ROW_PADDING),
            content=ft.Row(
                spacing=_ROW_SPACING,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                controls=[cells[key] for key, _, _ in _COLUMNS],
            ),
        ),
    )
    update_packet_row(row, packet_info, selected=selected)
    apply_row_zoom(row, zoom)

    def on_hover(e):
        row.data["hovered"] = bool(e.data)
        _paint_row(row)
        row.update()

    row.on_hover = on_hover
    return row


def apply_row_zoom(row, zoom):
    # Every row shares one fixed height so a row's scroll offset is simply
    # index * row_height(zoom); find and previous/next rely on that.
    row.height = row_height(zoom)
    size = _font_size(zoom)
    cells = row.data["cells"]
    for key, _, width in _COLUMNS:
        cells[key].size = size
        cells[key].width = _scaled(width, zoom)


def update_packet_row(row, packet_info, selected=False, is_dark=None):
    """Reuse an existing row for another packet instead of rebuilding it.

    Building a Flet control tree costs ~0.3 ms; reusing one is roughly an
    order of magnitude cheaper, which keeps the UI thread free on fast links.
    """
    cells = row.data["cells"]
    _set_cell(cells["number"], str(packet_info.number))
    _set_cell(cells["time"], packet_info.time)
    _set_cell(cells["source"], packet_info.source or "—")
    _set_cell(cells["destination"], packet_info.destination or "—")
    _set_cell(cells["protocol"], packet_info.display_protocol or "—")
    _set_cell(cells["length"], str(packet_info.length))
    _set_cell(cells["info"], packet_info.info or "—")

    row.data["number"] = packet_info.number
    row.data["selected"] = selected
    row.data["packet"] = packet_info
    if is_dark is not None:
        row.data["is_dark"] = bool(is_dark)
    _paint_row(row)


def _set_cell(cell, value):
    cell.value = value
    cell.tooltip = value


def set_packet_row_selected(row, selected):
    row.data["selected"] = selected
    _paint_row(row)


def apply_rows_theme(rows, is_dark):
    """Repaint every row after the page has switched theme.

    Row colours are explicit hex rather than Material roles, because a role
    cannot be a per-protocol hue; the rows are the one part of the UI the
    theme switch has to walk itself.
    """
    for row in rows:
        row.data["is_dark"] = bool(is_dark)
        _paint_row(row)


def _paint_row(row):
    """Fill the whole row with the protocol's colour, Wireshark-style.

    The hue comes from the same entry of PROTOCOL_STYLES that colours the
    badge in the alerts panel, so a TCP row is blue and a TCP badge is blue.
    A selected row is painted over in the accent, which is how Wireshark
    keeps the chosen packet obvious without a second border.
    """
    if row.data["selected"]:
        state = (theme.ACCENT, theme.ON_COLOR, theme.ON_COLOR, theme.ACCENT)
    else:
        state = theme.protocol_row_colors(
            row.data["packet"].display_protocol,
            row.data["is_dark"],
            row.data["hovered"],
        )
    if row.data["painted"] == state:
        return
    row.data["painted"] = state
    background, ink, secondary, hairline = state
    row.bgcolor = background
    row.border = ft.Border(bottom=ft.BorderSide(1, hairline))
    cells = row.data["cells"]
    for key, cell in cells.items():
        color = secondary if key in _SECONDARY_CELLS else ink
        if cell.color != color:
            cell.color = color

"""The one flat surface every pane of the app is built on.

Wireshark's panes are rectangles separated by a hairline, not cards. Blur and
shadow were also the most expensive thing to repaint on a screen that redraws
500 rows several times a second.
"""

import flet as ft

from ui import theme

PANEL_RADIUS = 4
PANEL_PADDING = ft.Padding.symmetric(horizontal=8, vertical=6)


def create_panel(content, expand=False, padding=None):
    return ft.Container(
        bgcolor=theme.SURFACE,
        border=ft.Border.all(1, theme.BORDER),
        border_radius=PANEL_RADIUS,
        padding=PANEL_PADDING if padding is None else padding,
        expand=expand,
        content=content,
    )

"""The SniffX identity: logo, wordmark, and where their files live.

The logo ships on two surfaces: ``assets/icon.png`` sits on white paper and
``assets/icon_dark.png`` on near-black, so the tile vanishes into whichever
theme is showing instead of framing the logo in the wrong background.
``assets/icon.ico`` is the same picture in the one format Windows wants for a
window icon, and ``icon.png`` is also what ``flet build windows`` embeds,
because that is the only name the packer looks for.

``assets/wordmark.png`` is the drawn name: the logo's ``S`` and signal arcs
followed by ``niffX``. It is what the interface page shows for the app's name,
and it is transparent outside the art.
"""

import os
from pathlib import Path

import flet as ft

from ui import theme

APP_NAME = "SniffX"
TAGLINE = "Network is always talking, now you know how to listen"

# Bahnschrift is the DIN-style face Windows has shipped since build 1709, so
# the wordmark gets letterforms of its own without a font file in the bundle.
BRAND_FONT = "Bahnschrift"
# Segoe UI Variable Display is the OS fallback for the rare machine that has
# no Bahnschrift: still a face drawn for large sizes, not the plain UI default.
BRAND_FALLBACK = "Segoe UI Variable Display"

ICON_LIGHT = "icon.png"
ICON_DARK = "icon_dark.png"
WORDMARK_IMAGE = "wordmark.png"
# The cropped art is 353 x 200 px. Flet wants both edges of an Image, so the
# shape is stated here rather than measured from the file at run time.
WORDMARK_RATIO = 353 / 200
# Window.icon wants the Windows icon format specifically; a PNG path there is
# ignored and the runner keeps its own logo. Made from icon.png at 16-256 px.
ICON_WINDOW = "icon.ico"


def icon_asset(is_dark):
    """Logo path for an Image.src, relative to the assets dir Flet registers."""
    return ICON_DARK if is_dark else ICON_LIGHT


def window_icon_path():
    """Absolute path to the logo, for the title bar and taskbar icon.

    ``Window.icon`` is not a UI asset reference: the runner opens the file
    itself, so it needs a real path. ``FLET_ASSETS_DIR`` is what a packaged
    ``.exe`` sets; running from source falls back to the folder beside this
    package.
    """
    default = Path(__file__).resolve().parent.parent / "assets"
    assets = Path(os.environ.get("FLET_ASSETS_DIR", str(default)))
    return str((assets / ICON_WINDOW).resolve())


def create_logo(is_dark, size=44, radius=None):
    return ft.Image(
        src=icon_asset(is_dark),
        width=size,
        height=size,
        border_radius=round(size * 0.22) if radius is None else radius,
        # A checkout with the assets folder missing still has to say what it is.
        error_content=ft.Icon(ft.Icons.GRAPHIC_EQ, size=size, color=theme.ACCENT),
    )


def create_wordmark(size=30, color=None):
    return ft.Text(
        APP_NAME,
        size=size,
        weight=ft.FontWeight.W_700,
        font_family=BRAND_FONT,
        font_family_fallback=[BRAND_FALLBACK],
        style=ft.TextStyle(letter_spacing=round(size * 0.06, 1)),
        color=theme.TEXT if color is None else color,
    )


def create_wordmark_image(height):
    """The drawn name, at a height and the width that follows from it.

    The fallback is the text wordmark in the bar's own ink: a checkout with
    the assets folder missing still has to say what app it is, and the name
    sits on the teal strip, where white is the colour that reads.
    """
    return ft.Image(
        src=WORDMARK_IMAGE,
        width=round(height * WORDMARK_RATIO),
        height=height,
        error_content=create_wordmark(round(height * 0.7), theme.BAR_TOP_INK),
    )


def create_brand_header(wordmark_height, text_expander=False):
    """The drawn name, laid straight on the strip.

    There is no plate behind the art and no logo tile in front of it: the
    wordmark carries the identity on its own, and it already holds the mark's
    ``S`` and signal arcs.

    ``text_expander`` is what lets the header push a control on its right to
    the far edge; left alone, the header keeps its natural width.
    """
    header = ft.Row(
        vertical_alignment=ft.CrossAxisAlignment.CENTER,
        controls=[create_wordmark_image(wordmark_height)],
    )
    if text_expander:
        header.expand = True
    return header


def header_wordmark(header):
    """The wordmark image out of a header.

    Callers repaint the name by assigning to the image's ``src``, so they need
    the image itself rather than the row the identity is laid out in.
    """
    return header.controls[-1]

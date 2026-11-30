"""Shared visual tokens for the packet analyzer UI.

Material color roles resolve against the active light or dark Flet theme.
"""

import flet as ft


BACKGROUND = ft.Colors.SURFACE_CONTAINER_LOW
BACKGROUND_TOP = ft.Colors.SURFACE_CONTAINER_LOW
BACKGROUND_BOTTOM = ft.Colors.SURFACE_CONTAINER_HIGHEST
SURFACE = ft.Colors.SURFACE
ON_COLOR = "#FFFFFF"
BORDER = ft.Colors.OUTLINE_VARIANT
TEXT = ft.Colors.ON_SURFACE
MUTED = ft.Colors.ON_SURFACE_VARIANT
# The two bars of the interface page: deep teal along the top, brighter teal
# along the bottom. They are fixed hex, not Material roles, because a bar that
# changed with the theme would no longer be the frame that says where the page
# begins and ends.
BAR_TOP = "#149496"
BAR_BOTTOM = "#2EC5C0"
# Ink that goes on those bars. White is right on the deep top bar but falls
# under 2:1 on the bright bottom one, so the bottom bar takes a dark teal ink
# instead; both readings hold in light and dark themes.
BAR_TOP_INK = "#FFFFFF"
BAR_BOTTOM_INK = "#073B3D"
# The accent is the same teal family one step darker than the top bar: at
# #0F7E80 it still carries white button text above 4.5:1, which #149496
# itself does not, and it seeds the whole Material scheme so every tinted
# surface, selection and focus ring follows it.
ACCENT = "#0F7E80"
ACCENT_SOFT = ft.Colors.PRIMARY_CONTAINER
# Green, but pushed clear of the accent: a success colour that sits at the
# same hue as the accent reads as "selected" rather than "worked".
SUCCESS = "#1E7A45"
ERROR = "#B72F3F"
TABLE_HEADER = ft.Colors.SURFACE_CONTAINER_HIGH
MOTION_FAST_MS = 140
MOTION_STANDARD_MS = 220

# The traffic bars have to read as yellow in both themes, and one yellow
# cannot: #FFE01B is brilliant on a dark surface and vanishes into white
# paper, so light mode gets the same hue pushed down until it contrasts
# (about 3.6:1 against white, above the 3:1 a graphical object needs).
TRAFFIC_DARK = "#FFE01B"
TRAFFIC_LIGHT = "#B37F00"


def traffic_color(is_dark):
    return TRAFFIC_DARK if is_dark else TRAFFIC_LIGHT

PROTOCOL_STYLES = {
    "TCP": ("#1B5DB2", ON_COLOR),
    "UDP": ("#0B7055", ON_COLOR),
    "DNS": ("#62479E", ON_COLOR),
    "ICMP": ("#935200", ON_COLOR),
    "ARP": ("#3C6273", ON_COLOR),
    "IPv4": ("#42566D", ON_COLOR),
    "IPv6": ("#42566D", ON_COLOR),
    "HTTP": ("#0F766E", ON_COLOR),
    "TLS": ("#166B53", ON_COLOR),
    "SSH": ("#8A3B6B", ON_COLOR),
    "DHCP": ("#9A5B00", ON_COLOR),
    "QUIC": ("#0E7490", ON_COLOR),
    "FTP": ("#2F6B9A", ON_COLOR),
    "SMTP": ("#8A6A00", ON_COLOR),
    "Telnet": ("#5A5A5A", ON_COLOR),
    "SMB": ("#6B4A2F", ON_COLOR),
    "MySQL": ("#9A5B00", ON_COLOR),
    "RDP": ("#1B5DB2", ON_COLOR),
    "PostgreSQL": ("#2F6B9A", ON_COLOR),
    "NTP": ("#0B7055", ON_COLOR),
    "SNMP": ("#3C6273", ON_COLOR),
}


# Protocols with no entry of their own, which is what a bare frame with no
# dissector shows as, share one slate hue rather than falling back to the
# page colour and reading as an uncoloured row.
_DEFAULT_PROTOCOL = "#42566D"


def protocol_style(protocol):
    return PROTOCOL_STYLES.get(protocol, (_DEFAULT_PROTOCOL, ON_COLOR))


def _rgb(value):
    hex_digits = value.lstrip("#")[:6]
    return tuple(int(hex_digits[i:i + 2], 16) for i in (0, 2, 4))


def mix(color, other, weight):
    """Blend ``color`` toward ``other``. Weight 0.0 is all of ``color``."""
    from_rgb, to_rgb = _rgb(color), _rgb(other)
    return "#{:02X}{:02X}{:02X}".format(*(
        round(from_rgb[i] + (to_rgb[i] - from_rgb[i]) * weight)
        for i in range(3)
    ))


# The row hue is the protocol's own identity colour pulled toward the page.
# A second table of pastel row colours used to sit beside PROTOCOL_STYLES and
# drifted from it, which is what made a blue TCP badge ride on a green TCP
# row; deriving the row from the badge colour keeps them the same story.
# Pulling this far keeps a TCP row unmistakably blue without dropping the
# body text under 5:1 on any of the twenty-one hues.
_ROW_PULL_LIGHT = 0.62
_ROW_PULL_DARK = 0.52
# Ink for the two row families. Every hue is pulled to the same distance from
# the page colour, so one ink per theme clears 7:1 against all of them.
_ROW_INK = {
    True: ("#EAF1F8", "#B4C3D2"),
    False: ("#0D1520", "#39434F"),
}


def protocol_row_colors(protocol, is_dark, hovered=False):
    """Return ``(background, ink, muted ink, hairline)`` for one packet row."""
    base = PROTOCOL_STYLES.get(protocol, (_DEFAULT_PROTOCOL, ON_COLOR))[0]
    page = "#000000" if is_dark else "#FFFFFF"
    pull = _ROW_PULL_DARK if is_dark else _ROW_PULL_LIGHT
    background = mix(base, page, pull)
    if hovered:
        background = mix(background, page, 0.12)
    hairline = mix(background, "#FFFFFF" if is_dark else "#000000", 0.16)
    ink, muted = _ROW_INK[bool(is_dark)]
    return background, ink, muted, hairline

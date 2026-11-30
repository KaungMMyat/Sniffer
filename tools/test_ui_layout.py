"""Offline layout regressions; no Flet session, capture, or file dialogs."""

import asyncio
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import flet as ft

from core.application import (
    MAX_ALERTS_PER_FLUSH,
    MAX_DISPLAY_PACKETS,
    MAX_PACKETS_PER_FLUSH,
    TRAFFIC_POLL_INTERVAL,
    SnifferApplication,
)
from core.packet_store import PacketStore
from models.packet_info import PacketInfo
from security.alert import SecurityAlert, Severity
from ui import brand, theme
from ui.alert_panel import severity_color
from ui.evidence_panel import create_evidence_dialog
from ui.interfaces_page import (
    BANNER_HINT,
    BANNER_TEXT,
    CONTENT_WIDTH,
    METER_BARS,
    METER_BASELINE,
    METER_HEIGHT,
    PRESET_EXPAND,
    ROW_WIDTH,
    WORDMARK_HEIGHT,
    bar_height,
    bar_values,
    create_interface_row,
    create_interfaces_page,
    paint_interface_activity,
    rate_label,
)
from ui.main_view import (
    create_main_view,
    set_dashboard_visible,
    set_window_page,
)
from ui.packet_table import (
    BASE_ROW_HEIGHT,
    CELL_FONT,
    CELL_FONT_FALLBACK,
    ZOOM_LEVELS,
    apply_header_zoom,
    apply_rows_theme,
    apply_row_zoom,
    create_packet_header,
    create_packet_row,
    row_height,
    set_packet_row_selected,
    update_packet_row,
)

WHITE = "#FFFFFF"
DARK_SURFACE = "#121212"


def luminance(color):
    def channel(start):
        value = int(color[start:start + 2], 16) / 255
        return (
            value / 12.92
            if value <= 0.03928
            else ((value + 0.055) / 1.055) ** 2.4
        )

    return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)


def contrast(color, background):
    """WCAG ratio, which is what decides whether a row colour is usable."""
    pair = sorted((luminance(color), luminance(background)))
    return (pair[1] + 0.05) / (pair[0] + 0.05)


def packet_info(**overrides):
    values = dict(
        number=1, time="12:34:56", source="192.0.2.1",
        destination="198.51.100.2", protocol="TCP", length=64,
        info="Synthetic packet",
    )
    values.update(overrides)
    return PacketInfo(**values)


def interfaces(count):
    return [
        {"name": f"offline-{index}", "description": f"Test adapter {index}"}
        for index in range(count)
    ]


def offline_application():
    app = SnifferApplication.__new__(SnifferApplication)
    app.page = Mock()
    app.interfaces = interfaces(1)
    app.no_interface_reason = None
    app.admin_notice = None
    app.controller = Mock()
    app.controller.is_running = True
    app.controller.stats.return_value = None
    app.security = Mock(total_alerts=0)
    app.evidence_entries = []
    app.store = PacketStore()
    app.selected_interface = "offline-0"
    app.active_filter = ""
    app.matching_count = 0
    app.selected_packet_number = None
    app.selected_packet = None
    app.zoom = 1.0
    app.is_dark = False
    app._dashboard_visible = False
    app.theme_touched = False
    app.preferences = Mock(set=AsyncMock())
    app._loaded_filename = None
    app._stopping = app._loading = app._saving = False
    app._closing = False
    app.recorder = None
    app.traffic = None
    app.capture_filter = ""
    app.record_to_pcap = False
    app._chooser_open = False
    chooser, chooser_controls = app._build_interfaces_page()
    app.ui = create_main_view(
        app.interfaces, app.selected_interface, Mock(), Mock(), Mock(), Mock(),
        chooser,
    )
    app.ui.update(chooser_controls)
    return app


def submit_packets(store, count, start=1):
    for number in range(start, start + count):
        store.submit_packet(packet_info(number=number), b"")


class ProtocolThemeTests(unittest.TestCase):
    """The row wears the protocol's colour, so that colour has to be readable."""

    def test_common_protocols_have_distinct_row_colors(self):
        protocols = ("TCP", "UDP", "DNS", "ICMP", "ARP", "HTTP", "TLS")
        for is_dark in (False, True):
            with self.subTest(is_dark=is_dark):
                colors = [
                    theme.protocol_row_colors(protocol, is_dark)[0]
                    for protocol in protocols
                ]
                self.assertEqual(len(set(colors)), len(protocols))

    def test_the_row_colour_is_the_badge_colour_pulled_toward_the_page(self):
        # One source of truth. A separate table of pastel row colours used to
        # sit beside PROTOCOL_STYLES and drift from it, which is how a blue
        # TCP badge came to ride on a green TCP row.
        for protocol in sorted(theme.PROTOCOL_STYLES):
            badge = theme.protocol_style(protocol)[0]
            for is_dark in (False, True):
                with self.subTest(protocol=protocol, is_dark=is_dark):
                    background, ink, secondary, hairline = (
                        theme.protocol_row_colors(protocol, is_dark)
                    )
                    self.assertRegex(background, r"^#[0-9A-Fa-f]{6}$")
                    self.assertNotEqual(background, badge)
                    self.assertNotEqual(background, hairline)
                    self.assertNotEqual(ink, secondary)

    def test_ink_stays_readable_on_every_protocol_row(self):
        for protocol in sorted(theme.PROTOCOL_STYLES) + ["UNKNOWN", ""]:
            for is_dark in (False, True):
                with self.subTest(protocol=protocol, is_dark=is_dark):
                    background, ink, secondary, _ = (
                        theme.protocol_row_colors(protocol, is_dark)
                    )
                    # 4.5:1 is the bar for the body text of a table row, and
                    # every column of a coloured row is body text.
                    self.assertGreaterEqual(contrast(ink, background), 4.5)
                    self.assertGreaterEqual(contrast(secondary, background), 4.5)

    def test_hover_deepens_the_row_without_leaving_the_hue(self):
        for protocol in sorted(theme.PROTOCOL_STYLES):
            for is_dark in (False, True):
                with self.subTest(protocol=protocol, is_dark=is_dark):
                    normal = theme.protocol_row_colors(protocol, is_dark)
                    hovered = theme.protocol_row_colors(
                        protocol, is_dark, hovered=True
                    )
                    self.assertNotEqual(normal[0], hovered[0])
                    self.assertEqual(normal[1:3], hovered[1:3])

    def test_an_unknown_protocol_is_still_coloured(self):
        # A frame nothing dissected is still a row. Falling back to the page
        # colour made it look uncoloured rather than un-dissected.
        for is_dark in (False, True):
            with self.subTest(is_dark=is_dark):
                self.assertEqual(
                    theme.protocol_row_colors("UNKNOWN", is_dark),
                    theme.protocol_row_colors("", is_dark),
                )

    def test_badges_use_fixed_white_not_theme_dependent_text(self):
        self.assertEqual(theme.ON_COLOR, "#FFFFFF")
        self.assertNotEqual(theme.ON_COLOR, theme.TEXT)
        for protocol in sorted(theme.PROTOCOL_STYLES) + ["UNKNOWN"]:
            with self.subTest(protocol=protocol):
                background, foreground = theme.protocol_style(protocol)
                self.assertRegex(background, r"^#[0-9A-Fa-f]{6}$")
                self.assertEqual(foreground, theme.ON_COLOR)
                self.assertNotEqual(background, foreground)
        self.assertEqual(theme.protocol_style("UNKNOWN"), ("#42566D", "#FFFFFF"))


class PacketRowLayoutTests(unittest.TestCase):
    """Wireshark's list: one line per packet, the whole line in its colour."""

    def test_application_protocol_takes_precedence_over_transport(self):
        for transport, application in (
            ("TCP", "HTTP"), ("TCP", "TLS"), ("UDP", "DNS"), ("UDP", "QUIC"),
        ):
            with self.subTest(transport=transport, application=application):
                packet = packet_info(protocol=transport, app_protocol=application)
                self.assertEqual(packet.display_protocol, application)
                row = create_packet_row(packet, Mock())
                self.assertEqual(row.data["cells"]["protocol"].value, application)
                self.assertEqual(
                    row.bgcolor, theme.protocol_row_colors(application, False)[0]
                )
                self.assertNotEqual(
                    row.bgcolor, theme.protocol_row_colors(transport, False)[0]
                )

    def test_the_whole_row_wears_the_protocol_colour(self):
        row = create_packet_row(packet_info(), Mock())
        background, ink, secondary, hairline = theme.protocol_row_colors("TCP", False)
        self.assertEqual(row.bgcolor, background)
        # Nothing inside the row paints over it.
        self.assertIsNone(row.content.bgcolor)
        self.assertIsInstance(row.content.content, ft.Row)
        self.assertEqual(len(row.content.content.controls), 7)
        self.assertEqual(row.border.bottom.width, 1)
        self.assertEqual(row.border.bottom.color, hairline)
        for side in ("left", "top", "right"):
            self.assertEqual(getattr(row.border, side).width, 0)
        for key, cell in row.data["cells"].items():
            expected = secondary if key == "number" else ink
            self.assertEqual(cell.color, expected, key)

    def test_the_table_is_set_in_a_fixed_face(self):
        # Addresses and ports stack into columns only if every glyph is the
        # same width, which is what makes Wireshark's list scannable.
        header = create_packet_header()
        for heading in header.data["headings"]:
            self.assertEqual(heading.font_family, CELL_FONT)
        row = create_packet_row(packet_info(), Mock())
        for key, cell in row.data["cells"].items():
            self.assertEqual(cell.font_family, CELL_FONT, key)
            self.assertEqual(cell.font_family_fallback, CELL_FONT_FALLBACK, key)
        self.assertEqual(row.data["cells"]["protocol"].weight, ft.FontWeight.W_600)

    def test_hover_and_selection_priority_and_restoration(self):
        for protocol in ("DNS", "UNKNOWN"):
            with self.subTest(protocol=protocol):
                row = create_packet_row(packet_info(protocol=protocol), Mock())
                normal = theme.protocol_row_colors(protocol, False)
                hovered = theme.protocol_row_colors(protocol, False, hovered=True)
                self.assertEqual(row.bgcolor, normal[0])
                # Unmounted controls cannot send updates to a Flet page.
                with patch.object(row, "update") as refresh:
                    row.on_hover(SimpleNamespace(data=True))
                    self.assertTrue(row.data["hovered"])
                    self.assertEqual(row.bgcolor, hovered[0])
                    set_packet_row_selected(row, True)
                    self.assertEqual(row.bgcolor, theme.ACCENT)
                    self.assertEqual(row.border.bottom.color, theme.ACCENT)
                    for cell in row.data["cells"].values():
                        self.assertEqual(cell.color, theme.ON_COLOR)
                    for hovering in (False, True):
                        row.on_hover(SimpleNamespace(data=hovering))
                        self.assertEqual(row.bgcolor, theme.ACCENT)
                    set_packet_row_selected(row, False)
                    self.assertEqual(row.bgcolor, hovered[0])
                    row.on_hover(SimpleNamespace(data=False))
                    self.assertFalse(row.data["hovered"])
                    self.assertEqual(row.bgcolor, normal[0])
                    self.assertEqual(refresh.call_count, 4)

    def test_initial_selection_overrides_the_protocol_colour(self):
        row = create_packet_row(
            packet_info(app_protocol="HTTP"), Mock(), selected=True
        )
        self.assertTrue(row.data["selected"])
        self.assertEqual(row.bgcolor, theme.ACCENT)
        self.assertEqual(row.border.bottom.color, theme.ACCENT)
        set_packet_row_selected(row, False)
        self.assertEqual(
            row.bgcolor, theme.protocol_row_colors("HTTP", False)[0]
        )

    def test_recycle_updates_content_colors_and_click_packet(self):
        for hovered in (False, True):
            for selected in (False, True):
                with self.subTest(hovered=hovered, selected=selected):
                    old = packet_info()
                    new = packet_info(
                        number=42, time="23:45:01", source="203.0.113.7",
                        destination="192.0.2.53", protocol="UDP",
                        app_protocol="DNS", length=128,
                        info="Synthetic DNS query",
                    )
                    clicked = Mock()
                    row = create_packet_row(old, clicked, selected=not selected)
                    slots = tuple(row.content.content.controls)
                    cells = row.data["cells"]
                    row.on_tap_down(None)
                    clicked.assert_called_once_with(old)
                    clicked.reset_mock()
                    with patch.object(row, "update"):
                        row.on_hover(SimpleNamespace(data=hovered))
                    update_packet_row(row, new, selected=selected)
                    self.assertIs(row.data["packet"], new)
                    self.assertEqual(row.data["number"], 42)
                    self.assertEqual(row.data["selected"], selected)
                    self.assertEqual(row.data["hovered"], hovered)
                    for key, expected in (
                        ("number", "42"), ("time", "23:45:01"),
                        ("source", "203.0.113.7"), ("destination", "192.0.2.53"),
                        ("protocol", "DNS"),
                        ("length", "128"), ("info", "Synthetic DNS query"),
                    ):
                        self.assertEqual(cells[key].value, expected)
                        self.assertEqual(cells[key].tooltip, expected)
                    for before, after in zip(slots, row.content.content.controls):
                        self.assertIs(before, after)
                    row_colors = theme.protocol_row_colors("DNS", False, hovered)
                    self.assertEqual(
                        row.bgcolor,
                        theme.ACCENT if selected else row_colors[0],
                    )
                    ink, secondary = (
                        (theme.ON_COLOR, theme.ON_COLOR) if selected
                        else row_colors[1:3]
                    )
                    self.assertEqual(cells["info"].color, ink)
                    self.assertEqual(cells["number"].color, secondary)
                    row.on_tap_down(None)
                    clicked.assert_called_once_with(new)
                    self.assertIs(clicked.call_args.args[0], new)
                    self.assertEqual(row.height, 22)

    def test_recycle_to_unknown_recolours_and_blanks_empty_content(self):
        row = create_packet_row(packet_info(app_protocol="TLS"), Mock())
        update_packet_row(row, packet_info(
            protocol="UNKNOWN", source="", destination="", info="",
        ))
        self.assertEqual(
            row.bgcolor, theme.protocol_row_colors("UNKNOWN", False)[0]
        )
        self.assertNotEqual(
            row.bgcolor, theme.protocol_row_colors("TLS", False)[0]
        )
        self.assertEqual(row.data["cells"]["protocol"].value, "UNKNOWN")
        for key in ("source", "destination", "info"):
            self.assertEqual(row.data["cells"][key].value, "—")
            self.assertEqual(row.data["cells"][key].tooltip, "—")

    def test_a_theme_switch_repaints_the_rows_already_on_screen(self):
        rows = [
            create_packet_row(packet_info(number=n, protocol="TCP"), Mock())
            for n in (1, 2)
        ]
        light = rows[0].bgcolor
        apply_rows_theme(rows, True)
        for row in rows:
            self.assertTrue(row.data["is_dark"])
            self.assertEqual(
                row.bgcolor, theme.protocol_row_colors("TCP", True)[0]
            )
        apply_rows_theme(rows, False)
        self.assertEqual(rows[0].bgcolor, light)

    def test_zoom_keeps_22px_baseline_alignment_and_recycled_dimensions(self):
        self.assertEqual(BASE_ROW_HEIGHT, 22)
        self.assertEqual(ZOOM_LEVELS, (0.8, 0.9, 1.0, 1.1, 1.25, 1.4, 1.6))
        widths = (56, 72, 150, 150, 72, 56, None)
        header = create_packet_header()
        for zoom in ZOOM_LEVELS:
            with self.subTest(zoom=zoom):
                row = create_packet_row(packet_info(), Mock(), zoom=zoom)
                apply_header_zoom(header, zoom)
                self.assertEqual(row_height(zoom), round(22 * zoom))
                self.assertEqual(row.height, round(22 * zoom))
                slots = row.content.content.controls
                for slot, heading, width in zip(
                    slots, header.data["headings"], widths
                ):
                    expected = None if width is None else round(width * zoom)
                    self.assertEqual(slot.width, expected)
                    self.assertEqual(heading.width, expected)
                    self.assertEqual(heading.size, round(12 * zoom, 1))
                for cell in row.data["cells"].values():
                    self.assertEqual(cell.size, round(12 * zoom, 1))
                update_packet_row(row, packet_info(number=2, app_protocol="HTTP"))
                self.assertEqual(row.height, round(22 * zoom))
                self.assertEqual(row.data["cells"]["source"].width, round(150 * zoom))
                apply_row_zoom(row, 1.0)
                self.assertEqual(row.height, 22)
                self.assertEqual(row.data["cells"]["source"].width, 150)
                self.assertEqual(row.data["cells"]["source"].size, 12)


class InterfacesPageTests(unittest.TestCase):
    """Interface choice owns the window, the way Wireshark's does."""

    def build(self, count=1, **kwargs):
        self.select, self.start, self.open, self.close = (
            Mock(), Mock(), Mock(), Mock()
        )
        return create_interfaces_page(
            interfaces(count), "offline-0", self.select, self.start,
            self.open, self.close, **kwargs
        )

    def bars(self, view):
        """The two full-width bars and the row that holds the column."""
        return view.content.controls

    def middle(self, view):
        """The centred column between the bars; the only capped width."""
        return self.bars(view)[1].controls[0]

    def cards(self, view):
        """Banner, notice, adapter list, filter, error: top to bottom."""
        return self.middle(view).controls

    def listing(self, view):
        return self.cards(view)[2].content.controls[-1]

    def interface_header(self, view):
        return self.cards(view)[2].content.controls[1]

    def test_the_page_is_the_whole_window(self):
        view, _ = self.build()
        self.assertEqual(view.expand, True)
        self.assertIsNone(view.width)
        self.assertIsNone(view.height)
        # The bars stretch with the window; the column between them does not.
        # That is what keeps an adapter row from running the full 1500 pixels.
        self.assertIsNone(self.bars(view)[0].width)
        self.assertIsNone(self.bars(view)[2].width)
        self.assertEqual(self.bars(view)[1].expand, True)
        self.assertEqual(
            self.bars(view)[1].vertical_alignment, ft.CrossAxisAlignment.STRETCH
        )
        self.assertEqual(self.middle(view).width, CONTENT_WIDTH)
        # The list is what the window is for: it is the only card that
        # stretches, so the cards above and below it stay out of its way.
        self.assertEqual(self.cards(view)[2].expand, True)
        self.assertIsNone(getattr(self.cards(view)[3], "expand", None))
        self.assertEqual(self.listing(view).expand, True)

    def test_the_two_bars_are_the_colours_that_were_asked_for(self):
        view, _ = self.build()
        self.assertEqual(theme.BAR_TOP, "#149496")
        self.assertEqual(theme.BAR_BOTTOM, "#2EC5C0")
        self.assertEqual(self.bars(view)[0].bgcolor, theme.BAR_TOP)
        self.assertEqual(self.bars(view)[2].bgcolor, theme.BAR_BOTTOM)
        # White carries the deep top bar but falls under 2:1 on the bright
        # bottom one, so the bottom bar is written in a dark teal ink.
        self.assertEqual(theme.BAR_TOP_INK, "#FFFFFF")
        self.assertNotEqual(theme.BAR_BOTTOM_INK, theme.BAR_TOP_INK)
        # The banner is the pair stretched across, not a third colour.
        self.assertEqual(
            self.cards(view)[0].gradient.colors,
            [theme.BAR_TOP, theme.BAR_BOTTOM],
        )

    def test_the_accent_belongs_to_the_same_family_as_the_bars(self):
        # One teal, not a teal frame around a blue app. The accent sits a step
        # darker than the top bar so white button text clears 4.5:1.
        self.assertEqual(theme.ACCENT, "#0F7E80")
        self.assertNotEqual(theme.ACCENT, theme.BAR_TOP)
        self.assertNotEqual(theme.SUCCESS, theme.ACCENT)
        self.assertEqual(severity_color(Severity.LOW), theme.ACCENT)

    def test_adapter_rows_are_columns_not_banners(self):
        # Two lines each cost a row per adapter, which is what pushed the
        # choice behind a scroll; one line, and every column a width of its
        # own, is what stops the row stretching into a banner.
        row = create_interface_row(interfaces(1)[0], True, Mock(), "yellow")
        cells = row.content.controls
        self.assertEqual(len(cells), 6)
        for cell in cells:
            self.assertIsNone(getattr(cell, "expand", None))
        for text in (cell for cell in cells if isinstance(cell, ft.Text)):
            self.assertTrue(text.no_wrap)
            self.assertIsNone(text.max_lines)
        self.assertEqual(row.padding.top, 5)
        # The table has to fit the column it is centred in, with room left
        # over rather than columns pulled apart to fill it.
        self.assertLessEqual(ROW_WIDTH, CONTENT_WIDTH)

    def test_the_column_titles_sit_above_the_columns_they_name(self):
        view, _ = self.build()
        header_cells = self.interface_header(view).content.controls
        row_cells = self.listing(view).controls[0].content.controls
        self.assertEqual(len(header_cells), len(row_cells))
        for title, cell in zip(header_cells, row_cells):
            self.assertEqual(title.width, cell.width)
        # A stretching title would slide off its own column as the window
        # changes size, which is the whole reason the rows are fixed too.
        for title in header_cells:
            self.assertIsNone(title.expand)

    def test_the_filter_band_is_not_the_interface_band(self):
        view, _ = self.build()
        interfaces_band, filter_band = self.cards(view)[2], self.cards(view)[3]
        self.assertIsNot(interfaces_band.border, filter_band.border)
        self.assertEqual(filter_band.border.top.width, 2)
        self.assertNotEqual(interfaces_band.bgcolor, filter_band.bgcolor)
        # Naming the band is what makes it findable without hunting for it.
        heading = filter_band.content.controls[0]
        self.assertIsInstance(heading.controls[1], ft.Text)
        self.assertEqual(heading.controls[1].value, "Capture filter")

    def test_the_preset_outranks_the_filter_it_writes_into(self):
        _, controls = self.build()
        preset, field = (
            controls["chooser_filter_preset"],
            controls["chooser_filter_field"],
        )
        self.assertEqual(preset.expand, PRESET_EXPAND)
        self.assertGreater(preset.expand, field.expand)

    def test_the_header_is_the_drawn_name_and_nothing_else(self):
        view, controls = self.build()
        header = self.bars(view)[0].content.controls[0]
        wordmark = brand.header_wordmark(header)
        self.assertIs(wordmark, controls["chooser_wordmark"])
        self.assertIsInstance(header, ft.Row)
        self.assertTrue(header.expand)
        # The name is the art the app ships, drawn big: taller than a line of
        # body text by a wide margin, and as wide as its own shape says.
        self.assertIsInstance(wordmark, ft.Image)
        self.assertEqual(wordmark.src, brand.WORDMARK_IMAGE)
        self.assertEqual(wordmark.height, WORDMARK_HEIGHT)
        self.assertEqual(
            wordmark.width, round(WORDMARK_HEIGHT * brand.WORDMARK_RATIO)
        )
        self.assertGreaterEqual(WORDMARK_HEIGHT, 64)
        # Nothing else in the strip: no logo tile in front of the name, which
        # already carries the mark's own S, and no plate under it.
        self.assertEqual(header.controls, [wordmark])

    def test_the_page_buttons_start_capture_or_open_a_file(self):
        view, controls = self.build()
        self.assertEqual(set(controls), {
            "chooser_rows", "chooser_wordmark",
            "chooser_filter_field",
            "chooser_filter_preset", "chooser_record_checkbox",
            "chooser_start_button", "chooser_open_button",
            "chooser_close_button", "chooser_theme_toggle", "chooser_error",
        })

        actions = self.bars(view)[2].content.controls
        record, buttons = actions
        self.assertIs(record, controls["chooser_record_checkbox"])
        open_button, back, start = buttons.controls
        self.assertIs(open_button, controls["chooser_open_button"])
        self.assertIs(start, controls["chooser_start_button"])
        self.assertFalse(start.disabled)
        self.assertFalse(open_button.disabled)
        # The bar is bright teal, so what sits on it is written dark.
        self.assertEqual(
            record.label_style.color, theme.BAR_BOTTOM_INK
        )

        start.on_click(None)
        self.start.assert_called_once_with()
        open_button.on_click(None)
        self.open.assert_called_once_with()
        back.on_click(None)
        self.close.assert_called_once_with()

    def test_the_back_button_appears_only_once_there_is_something_to_go_back_to(self):
        _, controls = self.build()
        self.assertFalse(controls["chooser_close_button"].visible)

    def test_the_page_switches_theme_without_the_user_leaving_it(self):
        toggle = Mock()
        _, controls = self.build(1, is_dark=True, toggle_theme=toggle)
        switch = controls["chooser_theme_toggle"]
        self.assertTrue(switch.value)
        self.assertIs(switch.on_change, toggle)
        switch.on_change(SimpleNamespace(control=switch))
        toggle.assert_called_once()

    def test_banner_carries_the_tagline_and_how_to_read_the_bars(self):
        view, _ = self.build()
        banner = self.cards(view)[0]
        title, hint = banner.content.controls[1].controls
        self.assertEqual(title.value, BANNER_TEXT)
        self.assertEqual(hint.value, BANNER_HINT)
        # Big enough to be the page's headline, not a caption under one.
        self.assertGreaterEqual(title.size, 20)
        self.assertGreaterEqual(hint.size, 13)

    def test_the_page_lists_the_interfaces_it_is_given(self):
        for count in (1, 2, 3, 100):
            with self.subTest(count=count):
                view, controls = self.build(count)
                listing = self.listing(view)
                self.assertIsInstance(listing, ft.ListView)
                # The list, not the page, absorbs how many adapters there
                # are: a fixed height per row pushed the buttons off screen.
                self.assertEqual(listing.expand, True)
                self.assertIsNone(listing.height)
                self.assertEqual(len(listing.controls), count)
                self.assertEqual(len(controls["chooser_rows"]), count)
                for listed, returned in zip(
                    listing.controls, controls["chooser_rows"]
                ):
                    self.assertIs(listed, returned)
                self.assertTrue(listing.controls[0].data["selected"])
                self.assertEqual(listing.controls[-1].data["name"],
                                 f"offline-{count - 1}")
                listing.controls[-1].on_click(None)
                self.select.assert_called_with(f"offline-{count - 1}")

    def test_no_interfaces_keeps_file_open_available_and_capture_disabled(self):
        view, controls = self.build(0, no_interface_reason="Install Npcap.")
        self.assertEqual(controls["chooser_rows"], [])
        self.assertTrue(controls["chooser_start_button"].disabled)
        self.assertFalse(controls["chooser_open_button"].disabled)
        listing = self.listing(view)
        self.assertIsInstance(listing, ft.Container)
        self.assertIsInstance(listing.content, ft.Text)
        self.assertEqual(listing.content.value, "Install Npcap.")

    def test_last_setup_and_the_admin_notice_are_on_the_page(self):
        view, controls = self.build(
            1, capture_filter="tcp port 443", record=True,
            admin_notice="Run as administrator.",
        )
        self.assertEqual(controls["chooser_filter_field"].value, "tcp port 443")
        self.assertTrue(controls["chooser_record_checkbox"].value)
        notice = self.cards(view)[1]
        self.assertEqual(notice.value, "Run as administrator.")
        self.assertTrue(notice.visible)


class WindowPageTests(unittest.TestCase):
    """Exactly one page of the window is on screen at a time."""

    def view(self):
        chooser, _ = create_interfaces_page(
            interfaces(1), "offline-0", Mock(), Mock(), Mock(), Mock()
        )
        return create_main_view(
            interfaces(1), "offline-0", Mock(), Mock(), Mock(), Mock(), chooser
        )

    def test_the_window_starts_on_the_capture_page(self):
        ui = self.view()
        self.assertIs(ui["view"].content, ui["capture_page"])

    def test_showing_the_chooser_takes_the_capture_page_out_of_the_tree(self):
        ui = self.view()
        set_window_page(ui, "interfaces")
        self.assertIs(ui["view"].content, ui["chooser"])
        self.assertIsNot(ui["view"].content, ui["capture_page"])

        set_window_page(ui, "capture")
        self.assertIs(ui["view"].content, ui["capture_page"])

    def test_the_chooser_replaces_the_previous_setup_page_controls(self):
        ui = self.view()
        for removed in ("setup_page", "back_button", "setup_theme_toggle"):
            self.assertNotIn(removed, ui)
        self.assertIn("interfaces_button", ui)


class DashboardGatingTests(unittest.TestCase):
    """The packet table is earned by a capture, not shown from the start."""

    def view(self, count=1, show=None):
        return create_main_view(
            interfaces(count), "offline-0", Mock(), Mock(), Mock(),
            show or Mock(),
        )

    def test_the_window_opens_on_the_welcome_panel(self):
        ui = self.view()
        self.assertTrue(ui["welcome"].visible)
        for key in ("toolbar", "packet_panel", "bottom_section"):
            self.assertFalse(ui[key].visible)

    def test_revealing_swaps_the_welcome_panel_for_the_dashboard(self):
        ui = self.view()
        set_dashboard_visible(ui, True)
        self.assertFalse(ui["welcome"].visible)
        for key in ("toolbar", "packet_panel", "bottom_section"):
            self.assertTrue(ui[key].visible)

    def test_the_welcome_panel_is_the_brand_front_page(self):
        ui = self.view()
        controls = ui["welcome"].content.controls
        self.assertIs(controls[0], ui["welcome_logo"])
        self.assertEqual(controls[1].value, brand.APP_NAME)
        self.assertEqual(controls[2].value, BANNER_TEXT)

    def test_the_welcome_button_is_the_way_back_to_the_dialog(self):
        show = Mock()
        ui = self.view(show=show)
        ui["welcome_button"].on_click(None)
        show.assert_called_once_with(None)

    def test_without_an_interface_the_button_is_disabled_and_says_why(self):
        ui = create_main_view([], None, Mock(), Mock(), Mock(), Mock())
        self.assertTrue(ui["welcome_button"].disabled)
        self.assertIn("Npcap", ui["welcome_hint"].value)


class BrandTests(unittest.TestCase):
    """The logo, wordmark and icon files the identity module owns."""

    def assets(self):
        return Path(__file__).resolve().parent.parent / "assets"

    def test_every_logo_file_ships_with_the_app(self):
        for name in (
            brand.ICON_LIGHT, brand.ICON_DARK, brand.ICON_WINDOW,
            brand.WORDMARK_IMAGE,
        ):
            self.assertTrue((self.assets() / name).is_file(), name)

    def test_each_theme_gets_the_logo_painted_on_its_own_surface(self):
        self.assertEqual(brand.icon_asset(True), brand.ICON_DARK)
        self.assertEqual(brand.icon_asset(False), brand.ICON_LIGHT)

    def test_the_wordmark_asset_is_the_shape_the_layout_assumes(self):
        # The header takes its width from WORDMARK_RATIO, so a re-exported
        # asset of a different shape would squash or stretch the name.
        with open(self.assets() / brand.WORDMARK_IMAGE, "rb") as asset:
            png_header = asset.read(24)
        self.assertEqual(png_header[:8], b"\x89PNG\r\n\x1a\n")
        width, height = struct.unpack(">II", png_header[16:24])
        self.assertAlmostEqual(width / height, brand.WORDMARK_RATIO, places=3)

    def test_the_header_carries_the_drawn_name_alone(self):
        header = brand.create_brand_header(80, text_expander=True)
        # Without the expansion the Dark mode switch trails the name instead
        # of sitting on the edge of the strip.
        self.assertTrue(header.expand)
        wordmark = brand.header_wordmark(header)
        self.assertEqual(header.controls, [wordmark])
        self.assertIsInstance(wordmark, ft.Image)
        self.assertEqual(wordmark.src, brand.WORDMARK_IMAGE)
        self.assertEqual(wordmark.height, 80)
        self.assertEqual(wordmark.width, round(80 * brand.WORDMARK_RATIO))
        # The art is the whole identity, laid on the bar as it was supplied:
        # no tile ahead of it and no container of any kind wrapped around it.
        self.assertNotIsInstance(wordmark, ft.Container)
        # With no asset to load, the name is still there, as text.
        self.assertIsInstance(wordmark.error_content, ft.Text)
        self.assertEqual(wordmark.error_content.value, brand.APP_NAME)

    def test_the_wordmark_is_larger_than_the_text_around_it(self):
        wordmark = brand.create_wordmark(34)
        self.assertEqual(wordmark.value, brand.APP_NAME)
        self.assertGreater(wordmark.size, 20)
        # A system face is named and the OS resolves it; a bundled font would
        # have to be registered in page.fonts before it drew anything.
        self.assertEqual(wordmark.font_family, brand.BRAND_FONT)

    def test_the_window_icon_is_an_absolute_path_to_the_logo(self):
        self.assertEqual(
            Path(brand.window_icon_path()), self.assets() / brand.ICON_WINDOW
        )
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"FLET_ASSETS_DIR": directory}):
                self.assertEqual(
                    Path(brand.window_icon_path()),
                    Path(directory) / brand.ICON_WINDOW,
                )

    def test_a_theme_switch_rebrands_the_welcome_logo(self):
        app = offline_application()
        self.assertEqual(app.ui["welcome_logo"].src, brand.ICON_LIGHT)
        app._set_theme_switches(True)
        self.assertEqual(app.ui["welcome_logo"].src, brand.ICON_DARK)


class InterfaceTrafficMeterTests(unittest.TestCase):
    colour = theme.traffic_color(True)

    def row(self):
        return create_interface_row(interfaces(1)[0], False, Mock(), self.colour)

    def paint(self, row, history, colour=None):
        return paint_interface_activity(row, history, colour or self.colour)

    def test_every_row_starts_flat_and_idle(self):
        row = self.row()
        bars = row.data["bars"]
        self.assertEqual(len(bars), METER_BARS)
        self.assertEqual(
            [bar.height for bar in bars], [METER_BASELINE] * METER_BARS
        )
        self.assertEqual(row.data["rate"].value, "idle")

    def test_bar_height_rises_with_rate_and_never_leaves_the_meter(self):
        heights = [bar_height(rate) for rate in (0, 1, 10, 40, 200, 5000)]
        self.assertEqual(heights[0], METER_BASELINE)
        self.assertEqual(heights, sorted(heights))
        self.assertTrue(all(height <= METER_HEIGHT for height in heights))
        self.assertGreater(heights[4], METER_BASELINE)

    def test_rate_wording_stays_on_one_line(self):
        self.assertEqual(rate_label(0), "idle")
        self.assertEqual(rate_label(0.5), "0.5 pkt/s")
        self.assertEqual(rate_label(42.4), "42 pkt/s")
        self.assertEqual(rate_label(1200), "1.2k pkt/s")

    def test_newest_reading_is_the_right_hand_bar(self):
        values = bar_values([80.0])
        self.assertEqual(len(values), METER_BARS)
        self.assertTrue(values[-1][1])
        self.assertFalse(any(lit for _, lit in values[:-1]))

    def test_silent_adapter_is_never_repainted(self):
        row = self.row()
        self.assertFalse(self.paint(row, [0.0, 0.0]))

    def test_traffic_lifts_and_lights_the_bars(self):
        row = self.row()
        self.assertTrue(self.paint(row, [120.0]))
        heights = [bar.height for bar in row.data["bars"]]
        self.assertEqual(heights[-1], bar_height(120.0))
        self.assertEqual(heights[0], METER_BASELINE)
        self.assertEqual(row.data["bars"][-1].bgcolor, self.colour)
        self.assertEqual(row.data["bars"][0].bgcolor, theme.BORDER)
        self.assertEqual(row.data["rate"].value, "120 pkt/s")
        # The same reading must not send another frame.
        self.assertFalse(self.paint(row, [120.0]))

    def test_stopped_traffic_drops_the_bars_back_to_idle(self):
        row = self.row()
        self.paint(row, [120.0])
        self.assertTrue(self.paint(row, [0.0]))
        self.assertEqual(
            [bar.bgcolor for bar in row.data["bars"]],
            [theme.BORDER] * METER_BARS,
        )
        self.assertEqual(row.data["rate"].value, "idle")

    def test_the_number_averages_the_window_the_bars_cover(self):
        # Video traffic arrives in chunks, so a single quiet half second must
        # not rename a busy adapter "idle" while its bars are still high.
        row = self.row()
        self.paint(row, [1000.0, 0.0])
        self.assertEqual(row.data["rate"].value, "500 pkt/s")
        heights = [bar.height for bar in row.data["bars"]]
        self.assertEqual(heights[-1], METER_BASELINE)
        self.assertGreater(heights[-2], METER_BASELINE)

    def test_a_theme_switch_repaints_the_same_bars_in_the_other_yellow(self):
        row = self.row()
        self.paint(row, [120.0])
        light = theme.traffic_color(False)
        self.assertTrue(self.paint(row, [120.0], light))
        self.assertEqual(row.data["bars"][-1].bgcolor, light)
        self.assertEqual(row.data["rate"].color, light)


class TrafficColourTests(unittest.TestCase):
    """One yellow cannot serve both themes; the pair is what makes it legible."""

    def test_bright_yellow_stands_out_on_a_dark_panel(self):
        self.assertGreaterEqual(
            contrast(theme.traffic_color(True), DARK_SURFACE), 3
        )

    def test_light_mode_gets_a_gold_dark_enough_to_see_on_white(self):
        # The failure being avoided: a bright yellow bar on a white panel has
        # no more contrast than the surface behind it. White is the worst
        # case, since the real light surface is a shade darker.
        self.assertGreaterEqual(
            contrast(theme.traffic_color(False), WHITE), 3
        )

    def test_both_are_yellow(self):
        for is_dark in (True, False):
            color = theme.traffic_color(is_dark)
            red, green, blue = (
                int(color[start:start + 2], 16) for start in (1, 3, 5)
            )
            self.assertGreater(red, blue)
            self.assertGreater(green, blue)


class ApplicationChooserPageTests(unittest.TestCase):
    def test_opening_the_chooser_shows_the_page_and_starts_polling(self):
        app = offline_application()
        asyncio.run(app._show_interfaces_page())
        self.assertTrue(app._chooser_open)
        self.assertIsNotNone(app.traffic)
        self.assertIs(app.ui["view"].content, app.ui["chooser"])
        app.page.run_task.assert_called_with(app._activity_loop, app.traffic)

    def test_a_second_open_ignored_while_the_page_is_up(self):
        app = offline_application()
        asyncio.run(app._show_interfaces_page())
        self.assertEqual(app.page.run_task.call_count, 1)
        app.page.run_task.reset_mock()
        asyncio.run(app._show_interfaces_page())
        app.page.run_task.assert_not_called()

    def test_back_to_packets_is_offered_only_once_there_is_a_dashboard(self):
        app = offline_application()
        asyncio.run(app._show_interfaces_page())
        self.assertFalse(app.ui["chooser_close_button"].visible)

        app._close_interfaces_page()
        app._reveal_dashboard()
        asyncio.run(app._show_interfaces_page())
        self.assertTrue(app.ui["chooser_close_button"].visible)

    def test_closing_the_page_stops_the_traffic_poller(self):
        app = offline_application()
        asyncio.run(app._show_interfaces_page())
        app._close_interfaces_page()
        self.assertFalse(app._chooser_open)
        self.assertIs(app.ui["view"].content, app.ui["capture_page"])

    def test_quiet_adapters_reach_the_window_never(self):
        app = offline_application()
        row = app.ui["chooser_rows"][0]
        with patch.object(row, "update") as refresh:
            app._paint_activity(SimpleNamespace(history=lambda name: [0.0]))
        refresh.assert_not_called()

        with patch.object(row, "update") as refresh:
            app._paint_activity(SimpleNamespace(history=lambda name: [500.0]))
        refresh.assert_called_once_with()
        self.assertEqual(row.data["rate"].value, "500 pkt/s")

    def test_a_switch_on_the_page_moves_everything_that_tracks_the_theme(self):
        app = offline_application()
        switch = app.ui["chooser_theme_toggle"]
        switch.value = True  # what flipping the switch does in the real app
        asyncio.run(app.toggle_theme(SimpleNamespace(control=switch)))
        self.assertTrue(app.is_dark)
        self.assertTrue(switch.value)
        self.assertTrue(app.ui["theme_toggle"].value)
        self.assertEqual(app.page.theme_mode, ft.ThemeMode.DARK)

    def test_a_theme_switch_sends_one_repaint_even_to_a_steady_adapter(self):
        app = offline_application()
        row = app.ui["chooser_rows"][0]
        history = SimpleNamespace(history=lambda name: [500.0])
        with patch.object(row, "update"):
            app._paint_activity(history)
        lit = row.data["bars"][-1].bgcolor
        with patch.object(row, "update") as refresh:
            app._paint_activity(history)
        refresh.assert_not_called()

        switch = app.ui["chooser_theme_toggle"]
        switch.value = True  # what flipping the switch does in the real app
        asyncio.run(app.toggle_theme(SimpleNamespace(control=switch)))
        with patch.object(row, "update") as refresh:
            app._paint_activity(history)
        refresh.assert_called_once_with()
        self.assertNotEqual(row.data["bars"][-1].bgcolor, lit)

    def test_start_from_the_chooser_leaves_it_only_when_capture_failed(self):
        app = offline_application()
        asyncio.run(app._show_interfaces_page())
        with patch.object(app, "start_capture", return_value=True) as start:
            app._start_from_chooser()
        start.assert_called_once_with()
        self.assertFalse(app._chooser_open)
        self.assertIs(app.ui["view"].content, app.ui["capture_page"])

        asyncio.run(app._show_interfaces_page())
        with patch.object(app, "start_capture", return_value=False):
            app._start_from_chooser()
        self.assertTrue(app._chooser_open)
        self.assertIs(app.ui["view"].content, app.ui["chooser"])

    def test_the_dashboard_appears_only_once_a_capture_has_begun(self):
        app = offline_application()
        self.assertTrue(app.ui["welcome"].visible)
        app.controller.is_running = False
        self.assertFalse(app.start_capture())
        self.assertTrue(app.ui["welcome"].visible)

        app.controller.is_running = True
        self.assertTrue(app.start_capture())
        self.assertFalse(app.ui["welcome"].visible)
        self.assertTrue(app.ui["packet_panel"].visible)
        self.assertTrue(app.ui["bottom_section"].visible)

    def test_starting_a_capture_begins_an_empty_list(self):
        # The capture driver does honour the filter, so any frame left in the
        # table from the last session, or from a file that was opened, reads
        # as traffic the filter let through: a UDP capture that still showed
        # the previous TCP rows looked like the filter had been ignored.
        app = offline_application()
        app.ui["chooser_filter_field"].value = "udp"
        submit_packets(app.store, 3)
        app._process_pending()
        self.assertEqual(len(app.store.packets), 3)
        self.assertTrue(app.ui["packet_list"].controls)

        self.assertTrue(app.start_capture())

        app.controller.start.assert_called_once_with(
            "offline-0", bpf_filter="udp"
        )
        self.assertEqual(app.store.packets, [])
        self.assertEqual(app.ui["packet_list"].controls, [])
        self.assertEqual(app.controller.packet_count, 0)

    def test_stopping_a_capture_keeps_the_table_the_user_is_reading(self):
        app = offline_application()
        app._reveal_dashboard()
        app._reveal_dashboard()
        self.assertFalse(app.ui["welcome"].visible)
        self.assertTrue(app.ui["toolbar"].visible)

    def test_activity_loop_ends_once_the_page_closes(self):
        app = offline_application()
        app._chooser_open = True
        app.traffic = Mock()
        app.traffic.sample.return_value = {}
        app.traffic.history.return_value = []

        async def drive():
            task = asyncio.create_task(app._activity_loop(app.traffic))
            await asyncio.sleep(TRAFFIC_POLL_INTERVAL * 2)
            self.assertTrue(task.done() is False)
            app._chooser_open = False
            await asyncio.wait_for(task, timeout=2)

        asyncio.run(drive())


class ApplicationLayoutTests(unittest.TestCase):
    def test_page_title_without_starting_application(self):
        # Bypass __init__: no interface discovery, controller, or FilePicker.
        app = SnifferApplication.__new__(SnifferApplication)
        app.page = SimpleNamespace(title="Old title", window=SimpleNamespace())
        app._configure_page()
        self.assertEqual(app.page.title, "SniffX")

    def test_idle_action_refresh_without_interfaces_still_allows_file_open(self):
        app = offline_application()
        app.controller = SimpleNamespace(is_running=False)
        app.store = SimpleNamespace(packets=[])
        app.selected_interface = None
        app._stopping = app._loading = app._saving = False
        chooser, chooser_controls = create_interfaces_page(
            [], None, Mock(), Mock(), Mock(), Mock()
        )
        app.ui = create_main_view([], None, Mock(), Mock(), Mock(), Mock(),
                                  chooser)
        app.ui.update(chooser_controls)
        app._update_actions()
        self.assertTrue(app.ui["chooser_start_button"].disabled)
        self.assertTrue(app.ui["start_button"].disabled)
        self.assertFalse(app.ui["chooser_open_button"].disabled)
        self.assertFalse(app.ui["open_button"].disabled)


    def test_selected_tcp_stream_enables_and_opens_follow_dialog(self):
        app = offline_application()
        record = SimpleNamespace(
            summary_text=lambda: "TCP stream 5 · 10 bytes retained",
            truncated=False,
        )
        app.controller.tcp_stream.return_value = record
        packet = packet_info(tcp_stream=5, app_protocol="HTTP")
        app.store.packets.extend([
            packet,
            packet_info(number=2, tcp_stream=5, src_port=80, dst_port=40000),
            packet_info(number=3, tcp_stream=7),
            packet_info(number=4),
        ])
        dialog = ft.AlertDialog()
        with patch("core.application.create_stream_dialog", return_value=dialog) as build:
            app._show_packet_details(packet)
            self.assertIs(app.selected_packet, packet)
            self.assertFalse(app.ui["packet_details"]["follow"].disabled)
            self.assertIn("TCP stream 5 · 10 bytes retained",
                          app.ui["packet_details"]["stream_text"].value)

            app._follow_selected_stream()

        args, kwargs = build.call_args
        self.assertEqual(args, (record, app.page.pop_dialog))
        self.assertEqual(kwargs["packets"], app.store.packets[:2])
        app.page.show_dialog.assert_called_once_with(dialog)

        app.page.pop_dialog.reset_mock()
        kwargs["on_select"](app.store.packets[1])
        app.page.pop_dialog.assert_called_once()
        self.assertIs(app.selected_packet, app.store.packets[1])

    def test_expired_tcp_stream_disables_follow_without_opening_dialog(self):
        app = offline_application()
        app.controller.tcp_stream.return_value = None
        app._show_packet_details(packet_info(tcp_stream=6))
        self.assertTrue(app.ui["packet_details"]["follow"].disabled)
        self.assertIn("expired", app.ui["packet_details"]["stream_text"].value)

        app._follow_selected_stream()

        app.page.show_dialog.assert_called_once()
        self.assertIn(
            "Stream not available",
            app.page.show_dialog.call_args.args[0].title.value,
        )


class EvidenceDialogTests(unittest.TestCase):
    def entries(self):
        flood = SecurityAlert(
            "ICMP flood", Severity.HIGH, "192.0.2.5",
            "Burst of ICMP echo requests",
        )
        scan = SecurityAlert(
            "Port scan", Severity.MEDIUM, "198.51.100.9",
            "Sequential port probes",
        )
        ping = packet_info(
            number=11, source="192.0.2.5", destination="192.0.2.1",
            protocol="ICMP", info="Echo request",
        )
        probe = packet_info(
            number=12, source="198.51.100.9", destination="192.0.2.1",
            protocol="TCP", dst_port="22", info="SYN probe",
        )
        return [(flood, ping), (scan, probe)]

    def sections(self, dialog):
        return dialog.content.content.controls

    def toolbar(self, dialog):
        return self.sections(dialog)[1].content.controls

    def rows(self, dialog):
        return self.sections(dialog)[2].controls[1].controls

    def test_dialog_lists_every_detected_packet(self):
        dialog = create_evidence_dialog(self.entries(), Mock(), Mock())
        self.assertEqual(len(self.rows(dialog)), 2)
        status = self.sections(dialog)[3].content.controls[0].content
        self.assertIn("2 of 2 detected packets shown", status.value)

    def test_severity_chips_summarise_the_detected_packets(self):
        dialog = create_evidence_dialog(self.entries(), Mock(), Mock())
        chips = self.sections(dialog)[0].content.controls
        labels = " ".join(
            chip.content.controls[-1].value for chip in chips)
        self.assertIn("1 high packet", labels)
        self.assertIn("1 medium packet", labels)
        self.assertIn("2 total", labels)

    def test_severity_filter_keeps_only_matching_rows(self):
        dialog = create_evidence_dialog(self.entries(), Mock(), Mock())
        severity, _, _ = self.toolbar(dialog)

        severity.on_change(SimpleNamespace(
            control=SimpleNamespace(value="High")))

        rows = self.rows(dialog)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].content.controls[2].content.value, "High")

    def test_detector_and_search_filters_combine(self):
        dialog = create_evidence_dialog(self.entries(), Mock(), Mock())
        _, detector, search = self.toolbar(dialog)

        detector.on_change(SimpleNamespace(
            control=SimpleNamespace(value="Port scan")))
        self.assertEqual(len(self.rows(dialog)), 1)

        search.on_change(SimpleNamespace(
            control=SimpleNamespace(value="192.0.2.5")))
        self.assertEqual(len(self.rows(dialog)), 0)

    def test_rows_are_bordered_and_select_their_packet(self):
        selected = Mock()
        entries = self.entries()
        dialog = create_evidence_dialog(entries, selected, Mock())
        row = self.rows(dialog)[0]
        self.assertEqual(row.border.top.color, theme.BORDER)
        self.assertEqual(row.border.left.color, severity_color(Severity.HIGH))

        row.on_click(None)

        selected.assert_called_once_with(entries[0][1])


class PacketListInteractionTests(unittest.TestCase):
    def test_hover_pauses_follow_live_and_resumes_on_exit(self):
        app = offline_application()
        self.assertTrue(app.ui["packet_list"].auto_scroll)

        app._on_packet_list_hover(SimpleNamespace(data=True))

        self.assertFalse(app.ui["packet_list"].auto_scroll)
        app.page.update.assert_called_once_with()

        app._on_packet_list_hover(SimpleNamespace(data=False))

        self.assertTrue(app.ui["packet_list"].auto_scroll)
        self.assertEqual(app.page.update.call_count, 2)

    def test_hover_does_not_resume_after_live_follow_is_disabled(self):
        app = offline_application()
        app.ui["follow_live_button"].disabled = False
        app.ui["packet_list"].auto_scroll = False

        app._on_packet_list_hover(SimpleNamespace(data=True))
        app._on_packet_list_hover(SimpleNamespace(data=False))

        self.assertFalse(app.ui["packet_list"].auto_scroll)
        app.page.update.assert_not_called()


class PacketStoreTests(unittest.TestCase):
    def test_packet_drain_is_bounded_and_preserves_fifo(self):
        store = PacketStore()
        packets = [packet_info(number=number) for number in range(5)]
        for packet in packets:
            store.submit_packet(packet, b"")

        self.assertEqual(
            list(store.drain_packets(2)),
            [(packets[0], b""), (packets[1], b"")],
        )
        self.assertEqual(store.pending_count, 3)
        self.assertEqual(
            list(store.drain_packets(2)),
            [(packets[2], b""), (packets[3], b"")],
        )
        self.assertEqual(list(store.drain_packets(2)), [(packets[4], b"")])
        self.assertEqual(list(store.drain_packets(2)), [])

    def test_alert_drain_is_bounded_and_preserves_fifo(self):
        store = PacketStore()
        alerts = [object() for _ in range(5)]
        for alert in alerts:
            store.submit_alert(alert)

        self.assertEqual(list(store.drain_alerts(2)), alerts[:2])
        self.assertEqual(list(store.drain_alerts(2)), alerts[2:4])
        self.assertEqual(list(store.drain_alerts(2)), alerts[4:])
        self.assertFalse(store.has_pending)


class CaptureResponsivenessTests(unittest.TestCase):
    def test_flush_leaves_backlog_for_the_next_repaint(self):
        app = offline_application()
        total = MAX_PACKETS_PER_FLUSH * 2 + 7
        submit_packets(app.store, total)

        app._process_pending()

        self.assertEqual(len(app.store.packets), MAX_PACKETS_PER_FLUSH)
        self.assertEqual(app.store.pending_count, total - MAX_PACKETS_PER_FLUSH)
        self.assertEqual(app.matching_count, MAX_PACKETS_PER_FLUSH)
        app.page.update.assert_called_once_with()

        app._process_pending()
        app._process_pending()

        self.assertEqual(len(app.store.packets), total)
        self.assertEqual(app.store.pending_count, 0)
        self.assertEqual(app.matching_count, total)
        self.assertEqual(app.page.update.call_count, 3)

    def test_flush_returns_while_packets_keep_arriving(self):
        app = offline_application()
        initial_count = MAX_PACKETS_PER_FLUSH + 1
        submit_packets(app.store, initial_count)
        processed = 0
        next_number = initial_count + 1

        def matches_and_arrives(_packet, _filter):
            nonlocal processed, next_number
            processed += 1
            if processed > MAX_PACKETS_PER_FLUSH:
                raise AssertionError("UI flush did not respect its packet budget")
            app.store.submit_packet(packet_info(number=next_number), b"")
            next_number += 1
            return True

        with patch(
            "core.application.matches_filter", side_effect=matches_and_arrives
        ):
            app._process_pending()

        self.assertEqual(processed, MAX_PACKETS_PER_FLUSH)
        self.assertEqual(len(app.store.packets), MAX_PACKETS_PER_FLUSH)
        self.assertEqual(app.store.pending_count, initial_count)
        app.page.update.assert_called_once_with()

    def test_alert_backlog_is_also_bounded(self):
        app = offline_application()
        alert_count = MAX_ALERTS_PER_FLUSH * 3
        for _ in range(alert_count):
            app.store.submit_alert(object())

        with patch.object(app, "_render_alert") as render_alert:
            app._process_pending()

        self.assertEqual(render_alert.call_count, MAX_ALERTS_PER_FLUSH)
        self.assertEqual(
            len(list(app.store.drain_alerts(alert_count))),
            alert_count - MAX_ALERTS_PER_FLUSH,
        )
        app.page.update.assert_called_once_with()


class CaptureStopTests(unittest.IsolatedAsyncioTestCase):
    async def test_stop_catches_up_queued_packets_in_bounded_batches(self):
        app = offline_application()
        total = MAX_PACKETS_PER_FLUSH * 2 + 1
        submit_packets(app.store, total)
        app.controller.stop.side_effect = lambda: setattr(
            app.controller, "is_running", False
        )

        with patch.object(
            app, "_process_pending", wraps=app._process_pending
        ) as flush:
            await app.stop_capture()

        self.assertEqual(flush.call_count, 3)
        self.assertEqual(len(app.store.packets), total)
        self.assertEqual(app.store.pending_count, 0)
        self.assertFalse(app._stopping)
        self.assertEqual(
            [row.data["number"] for row in app.ui["packet_list"].controls],
            list(range(total - MAX_DISPLAY_PACKETS + 1, total + 1)),
        )


class PacketListReuseTests(unittest.TestCase):
    """Building a row costs ~10x what refilling one costs, so the table keeps
    the rows it has and only marks the two a click can change. Without this,
    Apply filter blocked the event loop for ~140 ms and every click shipped
    the whole visible window back to the Flutter side. See docs/PERFORMANCE.md.
    """

    def sent_rows(self, app, count):
        app._render_packet_list([packet_info(number=n)
                                 for n in range(1, count + 1)])
        rows = list(app.ui["packet_list"].controls)
        for row in rows:
            # The first update() would have cleared these on a real page.
            row._dirty.clear()
        return rows

    def kept_rows(self, app):
        # Controls compare by their many fields, so identity is checked by hand.
        return [row for row in app.ui["packet_list"].controls]

    def test_fewer_rows_keep_the_controls_they_replace(self):
        app = offline_application()
        rows = self.sent_rows(app, 6)

        app._render_packet_list([packet_info(number=n) for n in (1, 2, 9, 4)])

        kept = self.kept_rows(app)
        self.assertEqual(len(kept), 4)
        self.assertTrue(all(a is b for a, b in zip(kept, rows)))
        self.assertEqual([row.data["number"] for row in kept], [1, 2, 9, 4])
        self.assertNotIn(rows[4], kept)

    def test_more_rows_append_instead_of_rebuilding(self):
        app = offline_application()
        rows = self.sent_rows(app, 3)

        app._render_packet_list([packet_info(number=n) for n in range(1, 6)])

        kept = self.kept_rows(app)
        self.assertEqual(len(kept), 5)
        self.assertTrue(all(a is b for a, b in zip(kept, rows)))
        self.assertEqual([row.data["number"] for row in kept], [1, 2, 3, 4, 5])

    def test_reapplying_the_same_filter_marks_nothing_dirty(self):
        app = offline_application()
        self.sent_rows(app, 5)

        app._render_packet_list([packet_info(number=n) for n in range(1, 6)])

        self.assertEqual(
            [row._dirty for row in app.ui["packet_list"].controls],
            [{} for _ in range(5)],
        )

    def test_a_click_marks_only_the_rows_that_changed(self):
        app = offline_application()
        rows = self.sent_rows(app, 5)

        app._show_packet_details(packet_info(number=3))
        self.assertEqual([i for i, row in enumerate(rows) if row._dirty], [2])

        app._show_packet_details(packet_info(number=5))
        self.assertEqual([i for i, row in enumerate(rows) if row._dirty], [2, 4])

    def test_selecting_a_packet_that_left_the_table_is_ignored(self):
        app = offline_application()
        rows = self.sent_rows(app, 5)

        app._set_row_selection(99, True)
        app._set_row_selection(None, True)

        self.assertEqual([row._dirty for row in rows], [{} for _ in rows])


if __name__ == "__main__":
    unittest.main()

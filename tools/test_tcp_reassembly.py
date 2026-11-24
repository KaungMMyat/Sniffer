import tempfile
import unittest
from pathlib import Path

import flet as ft
from scapy.all import Ether, IP, TCP, Raw, wrpcap

from capture.parser import parse_packet
from capture.pcap_reader import read_capture
from capture.tcp_analysis import TCPAnalyzer
from ui.stream_dialog import (
    build_stream_rows,
    create_stream_dialog,
    hex_dump_columns,
    state_chip,
)


def tcp_packet(seq, ack=5001, flags="PA", data=b"", reverse=False, timestamp=100.0,
               port=80):
    source, destination = "192.0.2.1", "192.0.2.2"
    sport, dport = 40000, port
    if reverse:
        source, destination, sport, dport = destination, source, dport, sport
    packet = Ether(src="00:11:22:33:44:55", dst="00:11:22:33:44:66") / IP(
        src=source, dst=destination
    ) / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
    if data:
        packet /= Raw(data)
    packet = Ether(bytes(packet))
    packet.time = timestamp
    return packet


class TcpReassemblyTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = TCPAnalyzer()
        self.number = 0

    def feed(self, seq, **kwargs):
        self.number += 1
        return parse_packet(tcp_packet(seq, **kwargs), self.number,
                            analyzer=self.analyzer)

    def handshake(self):
        self.feed(1000, ack=0, flags="S")
        self.feed(5000, ack=1001, flags="SA", reverse=True, timestamp=100.1)
        return self.feed(1001, timestamp=100.2)

    def test_bidirectional_payload_is_ordered_and_labeled(self):
        self.handshake()
        request = self.feed(1001, data=b"hello")
        response = self.feed(5001, ack=1006, reverse=True, data=b"world")
        record = self.analyzer.tcp_stream(request.tcp_stream)
        self.assertIsNot(response.tcp_stream, None)
        self.assertEqual(record.endpoint_labels(), ("192.0.2.1:40000", "192.0.2.2:80"))
        self.assertEqual(
            [segment.data for segment in record.segments()],
            [b"hello", b"world"],
        )
        self.assertEqual(
            [segment.direction for segment in record.segments()],
            [0, 1],
        )
        self.assertEqual(record.direction_label(0), "Client → Server")
        self.assertEqual(record.direction_label(1), "Server → Client")
        self.assertEqual(record.payload_bytes, 10)

    def test_retransmission_and_partial_overlap_store_only_new_bytes(self):
        self.handshake()
        request = self.feed(1001, data=b"abcde")
        self.feed(1001, data=b"abcde")
        record = self.analyzer.tcp_stream(request.tcp_stream)
        self.feed(1003, data=b"cdefghi")
        self.assertEqual(record.payload_bytes, 9)
        self.assertIn("TCP Retransmission", self.feed(1003, data=b"cdefghi").info)
        self.assertEqual(record.payload_bytes, 9)
        self.assertEqual(record.dropped_bytes, 0)

    def test_sequence_gap_is_reported_per_segment(self):
        self.handshake()
        self.feed(1001, data=b"first")
        gap = self.feed(1011, data=b"later", timestamp=101.0)
        record = self.analyzer.tcp_stream(gap.tcp_stream)
        later = next(segment for segment in record.segments() if segment.data == b"later")
        self.assertEqual(later.missing_before, 5)
        self.assertEqual(later.relative_start, 10)

    def test_syn_payload_uses_relative_offset_after_syn(self):
        initial = self.feed(1000, ack=0, flags="SA", reverse=True, data=b"early")
        record = self.analyzer.tcp_stream(initial.tcp_stream)
        segment = record.segments()[0]
        self.assertEqual(segment.data, b"early")
        self.assertEqual(segment.relative_start, 0)
        self.assertEqual(record.client_direction, 0)

    def test_retention_limit_is_bounded_and_visible(self):
        analyzer = TCPAnalyzer(max_stream_payload_bytes=5)
        info = parse_packet(tcp_packet(1001, data=b"abcdefghij"), 1, analyzer=analyzer)
        record = analyzer.tcp_stream(info.tcp_stream)
        self.assertEqual(record.payload_bytes, 5)
        self.assertEqual(record.dropped_bytes, 5)
        self.assertTrue(record.truncated)
        self.assertEqual(record.segments()[0].data, b"abcde")

    def test_old_stream_payload_is_discarded_when_total_budget_is_full(self):
        analyzer = TCPAnalyzer(
            max_stream_records=2, max_stream_payload_bytes=8, max_stream_total_bytes=10
        )
        first = parse_packet(tcp_packet(1, data=b"12345678"), 1, analyzer=analyzer)
        second = parse_packet(tcp_packet(1, data=b"abcdefgh", port=81), 2, analyzer=analyzer)
        self.assertEqual(analyzer.tcp_stream(first.tcp_stream), None)
        self.assertEqual(analyzer.tcp_stream(second.tcp_stream).payload_bytes, 8)

    def test_reset_clears_retained_payload(self):
        info = self.feed(1001, data=b"payload")
        self.assertIsNotNone(self.analyzer.tcp_stream(info.tcp_stream))
        self.analyzer.reset()
        self.assertEqual(self.analyzer.streams.total_bytes, 0)
        self.assertEqual(list(self.analyzer.streams.values()), [])

    def test_padding_is_not_reassembled_as_payload(self):
        packet = tcp_packet(1001, data=b"payload")
        packet = Ether(bytes(packet) + b"\x00" * 6)
        info = parse_packet(packet, 1, analyzer=self.analyzer)
        record = self.analyzer.tcp_stream(info.tcp_stream)
        self.assertEqual(record.payload_bytes, 7)
        self.assertEqual(record.segments()[0].data, b"payload")

    def test_file_capture_can_supply_analyzer_for_follow_stream(self):
        packets = [
            tcp_packet(1000, ack=0, flags="S"),
            tcp_packet(5000, ack=1001, flags="SA", reverse=True, timestamp=100.1),
            tcp_packet(1001, data=b"file request", timestamp=100.2),
            tcp_packet(5001, ack=1013, flags="PA", reverse=True, data=b"file response", timestamp=100.3),
        ]
        analyzer = TCPAnalyzer()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "stream.pcap"
            wrpcap(str(path), packets)
            loaded = []
            self.assertEqual(
                read_capture(path, lambda info, raw: loaded.append(info), analyzer=analyzer),
                (len(packets), 0),
            )
        record = analyzer.tcp_stream(loaded[-1].tcp_stream)
        self.assertEqual([segment.data for segment in record.segments()],
                         [b"file request", b"file response"])


class StreamViewTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = TCPAnalyzer()

    def analyze(self, packet, number):
        return parse_packet(packet, number, analyzer=self.analyzer)

    def request_response_record(self):
        record, _ = self.request_response_packets()
        return record

    def request_response_packets(self):
        request = self.analyze(tcp_packet(1001, data=b"GET / HTTP/1.1\r\n\r\n"), 1)
        response = self.analyze(
            tcp_packet(5001, data=b"HTTP/1.1 200 OK\r\n\r\nok", reverse=True), 2)
        return self.analyzer.tcp_stream(response.tcp_stream), [request, response]

    def sections(self, dialog):
        return dialog.content.content.controls

    def body_rows(self, dialog):
        # Section 1 is the scrollable list: tour, packet list, then message.
        return self.sections(dialog)[1].content.controls

    def cards(self, dialog):
        return self.body_rows(dialog)[2:]

    def columns(self, card):
        row = card.content.controls[1]
        return row.controls[0].controls[1], row.controls[1].content.controls[1]

    def walk(self, control):
        yield control
        for name in ("content", "controls"):
            child = getattr(control, name, None)
            if isinstance(child, ft.Control):
                yield from self.walk(child)
            elif isinstance(child, (list, tuple)):
                for item in child:
                    if isinstance(item, ft.Control):
                        yield from self.walk(item)

    def texts(self, control):
        return [c.value for c in self.walk(control) if isinstance(c, ft.Text)]

    def test_hex_columns_pair_offsets_with_their_letters(self):
        hex_lines, text_lines = hex_dump_columns(b"GET / HTTP/1.1\r\n")
        self.assertEqual(
            hex_lines,
            "000000  47 45 54 20 2F 20 48 54  54 50 2F 31 2E 31 0D 0A",
        )
        self.assertEqual(text_lines, "GET / HTTP/1.1..")

    def test_hex_columns_stop_at_the_display_limit(self):
        hex_lines, _ = hex_dump_columns(b"x" * 10, limit=4)
        self.assertIn("only the first part", hex_lines)

    def test_payload_is_split_into_two_selectable_columns(self):
        dialog = create_stream_dialog(
            self.request_response_record(), lambda: None)
        self.assertIn("Follow TCP stream", dialog.title.value)
        hex_column, text_column = self.columns(self.cards(dialog)[0])
        for column in (hex_column, text_column):
            self.assertTrue(column.selectable)
            self.assertEqual(column.font_family, "monospace")
        self.assertTrue(hex_column.value.startswith("000000  47 45 54"))
        self.assertEqual(text_column.value.splitlines()[0], "GET / HTTP/1.1..")
        labels = self.texts(self.cards(dialog)[0])
        self.assertIn("POSITION AND BYTE VALUES", labels)
        self.assertIn("THE SAME BYTES AS TEXT", labels)

    def test_view_controls_are_gone_from_the_panel(self):
        dialog = create_stream_dialog(
            self.request_response_record(), lambda: None)
        self.assertEqual(len(self.sections(dialog)), 3)
        self.assertFalse(
            [c for c in self.walk(dialog)
             if isinstance(c, (ft.Dropdown, ft.Checkbox, ft.SegmentedButton))]
        )
        labels = self.texts(dialog)
        for removed in ("Wrap long lines", "Both sides", "Copy what I see",
                        "Text", "Hex"):
            self.assertNotIn(removed, labels)

    def test_header_sums_up_the_conversation_in_plain_words(self):
        header = self.sections(
            create_stream_dialog(self.request_response_record(), lambda: None)
        )[0].content.controls
        endpoints = " ".join(
            control.value for control in header[0].controls
            if isinstance(control, ft.Text)
        )
        self.assertIn("192.0.2.1:40000", endpoints)
        self.assertIn("192.0.2.2:80", endpoints)
        chips = " ".join(
            control.content.controls[-1].value
            for control in header[1].controls
        )
        self.assertIn("packets in this conversation", chips)
        self.assertIn("bytes of message data", chips)
        self.assertNotIn("retained", chips)
        self.assertIn("opened this connection", header[2].value)
        self.assertIn("blue = the client", header[3].controls[0].controls[1].value)
        self.assertIn("Left: every byte", header[4].controls[1].value)

    def test_state_chip_labels_a_seen_handshake(self):
        self.analyze(tcp_packet(1000, ack=0, flags="S"), 1)
        handshake = self.analyze(
            tcp_packet(1, ack=1001, flags="SA", reverse=True), 2)
        record = self.analyzer.tcp_stream(handshake.tcp_stream)
        self.assertEqual(record.state, "established")
        chip = state_chip(record)
        self.assertEqual(chip.content.controls[-1].value, "Connected")
        self.assertIn("handshake", chip.content.controls[-1].tooltip)

    def test_state_chip_explains_a_conversation_captured_midstream(self):
        chip = state_chip(self.request_response_record())
        self.assertEqual(chip.content.controls[-1].value, "Already running")
        self.assertIn("before the sniffer began", chip.content.controls[-1].tooltip)

    def test_dialog_leads_with_a_collapsed_beginner_tour(self):
        dialog = create_stream_dialog(
            self.request_response_record(), lambda: None)
        guide = self.body_rows(dialog)[0]
        self.assertFalse(guide.expanded)
        self.assertIn("New to this", guide.title.value)
        text = " ".join(self.texts(guide))
        self.assertIn("chopped into packets", text)
        self.assertIn("192.0.2.1:40000", text)
        self.assertIn("two-digit hex pair", text)

    def test_tour_lists_what_a_rebuilt_message_is_good_for(self):
        dialog = create_stream_dialog(
            self.request_response_record(), lambda: None)
        text = " ".join(self.texts(self.body_rows(dialog)[0]))
        self.assertIn("What you can do with the rebuilt message", text)
        self.assertIn("secrets sent in the clear", text)
        self.assertIn("16 03", text)
        self.assertNotIn("How to read a card", text)

    def test_segment_line_names_the_packet_and_position_without_jargon(self):
        record = self.request_response_record()
        meta = build_stream_rows(record)[0][0]
        line = meta.content.controls[0].controls[1]
        self.assertEqual(
            line.value,
            "from packet #1 · 18 bytes of message · starts at position 0",
        )
        self.assertIn("relative sequence", line.tooltip)

    def test_missing_bytes_are_marked_before_the_next_segment(self):
        self.analyze(tcp_packet(1001, data=b"hello"), 1)
        later = self.analyze(tcp_packet(1011, data=b"world"), 2)
        rows = build_stream_rows(
            self.analyzer.tcp_stream(later.tcp_stream))[0]
        gap, segment = rows[1], rows[2]
        self.assertIn(
            "5 bytes are missing", gap.content.controls[1].controls[0].value)
        self.assertIn("The sniffer never saw them",
                      gap.content.controls[1].controls[1].value)
        hex_column, text_column = self.columns(segment)
        self.assertIn("77 6F 72 6C 64", hex_column.value)
        self.assertIn("world", text_column.value)

    def test_collapsible_list_names_the_packets_behind_the_message(self):
        record, infos = self.request_response_packets()
        dialog = create_stream_dialog(
            record, lambda: None, packets=infos, on_select=lambda info: None)
        tile = self.body_rows(dialog)[1]
        self.assertFalse(tile.expanded)
        self.assertEqual(
            tile.title.value, "The 2 packets in this conversation")
        text = " ".join(self.texts(tile))
        self.assertIn("packet #1", text)
        self.assertIn("packet #2", text)
        self.assertIn("Client → Server", text)
        self.assertIn("bytes on the wire", text)

    def test_listed_packet_opens_its_own_details(self):
        opened = []
        record, infos = self.request_response_packets()
        dialog = create_stream_dialog(
            record, lambda: None, packets=infos, on_select=opened.append)
        rows = self.body_rows(dialog)[1].controls
        rows[1].on_click(None)
        self.assertEqual(opened, [infos[1]])

    def test_list_admits_when_the_packets_are_no_longer_available(self):
        record = self.request_response_record()
        dialog = create_stream_dialog(record, lambda: None)
        text = " ".join(self.texts(self.body_rows(dialog)[1]))
        self.assertIn("no longer in the captured list", text)

    def test_footer_counts_blocks_without_naming_a_view_mode(self):
        status = self.sections(
            create_stream_dialog(self.request_response_record(), lambda: None)
        )[2].content.controls[0].content
        self.assertIn("2 message blocks", status.value)
        self.assertIn("bytes on screen", status.value)
        self.assertNotIn("hex", status.value)


if __name__ == "__main__":
    unittest.main()

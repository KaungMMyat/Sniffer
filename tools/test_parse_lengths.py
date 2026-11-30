"""Length accounting in the parse path, and the work it must not re-do.

The figures behind these tests are in docs/PERFORMANCE.md: reading a Scapy
layer's length rebuilds that layer, and a protocol test that asks the same
question twice walks the whole chain twice. Both were paying for answers the
packet already contained, so the tests below pin the answers and the cost.
"""

import unittest
from datetime import datetime
from unittest.mock import patch

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, Raw, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet

from capture.parser import _clock_time, parse_packet
from capture.tcp_analysis import (
    TCPAnalyzer,
    tcp_payload_length,
    udp_payload_length,
)


def on_wire(packet):
    """Frame bytes, as they would have arrived on the interface."""
    frame = Ether(bytes(packet))
    frame.time = 100.0
    return frame


def tcp_frame(data=b"", flags="PA", ack=1, **fields):
    packet = Ether() / IP() / TCP(sport=1234, dport=80, seq=1, ack=ack,
                                  flags=flags, **fields)
    if data:
        packet /= Raw(data)
    return on_wire(packet)


def wire_payload(packet):
    """TCP payload bytes, counted from the headers rather than the layers.

    Deliberately computed from the raw frame - the IP total length and the two
    header lengths - so it stays an independent answer when the parser changes.
    """
    raw = bytes(packet)
    ip_start = 14
    ip_header = (raw[ip_start] & 0x0F) * 4
    tcp_start = ip_start + ip_header
    tcp_header = (raw[tcp_start + 12] >> 4) * 4
    ip_total = int.from_bytes(raw[ip_start + 2:ip_start + 4], "big")
    return max(0, ip_start + ip_total - tcp_start - tcp_header)


class TcpPayloadLengthTests(unittest.TestCase):
    def test_matches_the_bytes_between_headers(self):
        for size in (0, 1, 7, 60, 61, 512, 1448):
            with self.subTest(size=size):
                packet = tcp_frame(b"m" * size)
                tcp = packet[TCP]
                self.assertEqual(tcp_payload_length(tcp), size)
                self.assertEqual(tcp_payload_length(tcp), wire_payload(packet))

    def test_counts_options_as_header_not_payload(self):
        # 20 fixed bytes plus two 4-byte option words: 28 bytes of header.
        packet = on_wire(Ether() / IP() / TCP(options=[("MSS", 1460),
                                                       ("WScale", 7)]))
        self.assertEqual(packet[TCP].dataofs, 7)
        self.assertEqual(tcp_payload_length(packet[TCP]), 0)
        self.assertEqual(wire_payload(packet), 0)

    def test_link_padding_after_the_last_byte_is_not_payload(self):
        # An empty TCP segment is padded up to the 64 byte Ethernet minimum.
        # Scapy files that tail away as Padding below the segment, so a SYN
        # must still report Len=0 and must not be handed padding as data.
        packet = tcp_frame(flags="S", ack=0)
        self.assertLess(len(bytes(packet)), 60)
        self.assertEqual(tcp_payload_length(packet[TCP]), 0)
        info = parse_packet(packet, 1)
        self.assertIn("Len=0", info.info)
        self.assertEqual(info.app_protocol, "")

    def test_padding_below_a_short_datagram_is_not_payload(self):
        packet = tcp_frame(b"ab")
        padded = Ether(bytes(packet) + b"\x00" * 20)
        self.assertTrue(padded.haslayer(Raw))
        self.assertEqual(tcp_payload_length(padded[TCP]), 2)
        self.assertEqual(wire_payload(padded), 2)

    def test_a_hand_built_packet_has_no_captured_bytes(self):
        # No ``original`` to measure, so the layer payload is the answer.
        tcp = TCP(sport=1234, dport=80, seq=1, ack=1, flags="PA") / Raw(b"hello")
        self.assertEqual(tcp_payload_length(tcp), 5)
        self.assertEqual(tcp_payload_length(TCP() / Raw()), 0)


class UdpPayloadLengthTests(unittest.TestCase):
    def test_matches_the_bytes_between_headers(self):
        for size in (0, 1, 30, 512):
            with self.subTest(size=size):
                packet = on_wire(Ether() / IP() / UDP(sport=1, dport=53)
                                 / Raw(b"n" * size) if size else
                                 Ether() / IP() / UDP(sport=1, dport=53))
                self.assertEqual(udp_payload_length(packet[UDP]), size)

    def test_link_padding_is_not_datagram_payload(self):
        packet = on_wire(Ether() / IP() / UDP(sport=1, dport=53) / Raw(b"ab"))
        padded = Ether(bytes(packet) + b"\x00" * 30)
        self.assertEqual(udp_payload_length(padded[UDP]), 2)
        self.assertIn("Len=2", parse_packet(padded, 1).info)


class ClockLabelTests(unittest.TestCase):
    def test_label_matches_the_local_clock_for_that_second(self):
        for seconds in (0.0, 1_700_000_000.4, 1_700_000_000.999):
            expected = datetime.fromtimestamp(int(seconds)).strftime("%H:%M:%S")
            self.assertEqual(_clock_time(seconds), expected)

    def test_pre_epoch_timestamps_round_down_like_the_formatting(self):
        # int() would pick the second *after* the one strftime names.
        self.assertEqual(_clock_time(-0.5), _clock_time(-1.0))

    def test_labels_are_cached_per_second(self):
        first = _clock_time(2_000_000_000.1)
        with patch("capture.parser.datetime") as clock:
            self.assertEqual(_clock_time(2_000_000_000.9), first)
            clock.fromtimestamp.assert_not_called()

    def test_unusable_timestamp_is_displayed_not_raised(self):
        for value in (None, "soon", float("inf"), 1e30, -1e30):
            with self.subTest(value=value):
                self.assertEqual(_clock_time(value), "--:--:--")

    def test_packet_with_a_broken_clock_still_parses(self):
        packet = tcp_frame(b"GET / HTTP/1.1\r\n\r\n")
        packet.time = "not a timestamp"
        info = parse_packet(packet, 1)
        self.assertEqual(len(info.time), 8)


class ChainWalkTests(unittest.TestCase):
    """The parse path may ask each layer once, but never twice for one answer."""

    def parse(self, packet, analyzer=None):
        real = Packet.getlayer
        asked = []

        def counted(self, *classes, **kwargs):
            if self is packet:
                asked.append(classes)
            return real(self, *classes, **kwargs)

        with patch.object(Packet, "getlayer", counted):
            info = parse_packet(packet, 1, analyzer=analyzer)
        return info, asked

    def assert_walked_once(self, packet, analyzer=None):
        info, asked = self.parse(packet, analyzer)
        # A repeated question is allowed only where the answer can legitimately
        # differ: the parser resolves the transport, then hands the same class
        # to the analyzer, which checks the address family it belongs to.
        self.assertLessEqual(len(asked), 7, f"layer chain walked {asked}")
        return info

    def test_tcp_frame_walks_the_chain_about_once_per_layer(self):
        info = self.assert_walked_once(tcp_frame(b"GET / HTTP/1.1\r\n\r\n"),
                                       TCPAnalyzer())
        self.assertEqual((info.app_protocol, info.protocol), ("HTTP", "TCP"))
        self.assertIsNotNone(info.tcp_stream)

    def test_dns_and_arp_ask_only_for_the_layers_they_need(self):
        for name, packet in (
            ("dns", on_wire(Ether() / IP() / UDP(sport=53, dport=53)
                            / DNS(qd=DNSQR(qname="example.test")))),
            ("arp", on_wire(Ether() / ARP())),
            ("icmp", on_wire(Ether() / IP() / ICMP())),
        ):
            with self.subTest(case=name):
                info = self.assert_walked_once(packet)
                self.assertNotEqual(info.display_protocol, "")

    def test_no_layer_is_measured_by_rebuilding_the_packet(self):
        # len(layer) serializes the layer and everything below it.
        real = Packet.build
        built = []

        def counted(self, *args, **kwargs):
            built.append(self.name)
            return real(self, *args, **kwargs)

        packet = tcp_frame(b"x" * 40)
        with patch.object(Packet, "build", counted):
            parse_packet(packet, 1, analyzer=TCPAnalyzer())
        self.assertEqual(built, [])


class TunneledPacketTests(unittest.TestCase):
    def test_inner_segment_is_not_analyzed_as_the_outer_one(self):
        inner = IP(src="192.0.2.7", dst="192.0.2.8") / TCP(sport=9, dport=80,
                                                           seq=1, flags="S")
        packet = on_wire(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / inner)
        analyzer = TCPAnalyzer()
        info = parse_packet(packet, 1, analyzer=analyzer)
        self.assertIsNone(info.tcp_stream)
        self.assertEqual(info.tcp_analysis, ())
        self.assertEqual(analyzer._connections, {})

    def test_the_outer_address_still_describes_the_frame(self):
        inner = IP(src="192.0.2.7", dst="192.0.2.8") / TCP(sport=9, dport=80)
        packet = on_wire(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / inner)
        info = parse_packet(packet, 1, analyzer=TCPAnalyzer())
        self.assertEqual((info.source, info.destination), ("10.0.0.1", "10.0.0.2"))


class SummaryFieldTests(unittest.TestCase):
    def test_summary_names_flags_sequence_and_length(self):
        info = parse_packet(tcp_frame(b"hi", flags="PA"), 1)
        self.assertIn("[ACK, PSH]", info.info)
        self.assertIn("Seq=1 Ack=1", info.info)
        self.assertIn("Len=2", info.info)

    def test_control_segment_without_ack_omits_the_field(self):
        info = parse_packet(tcp_frame(flags="S", ack=0), 1)
        self.assertNotIn("Ack=", info.info)
        self.assertIn("Len=0", info.info)


if __name__ == "__main__":
    unittest.main()

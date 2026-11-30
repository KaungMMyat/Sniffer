"""DNS summaries must survive frames Scapy could not finish dissecting.

Windows answers a lot of mDNS (UDP 5353) and LLMNR traffic, and Scapy's
decompression guard bails out mid-message and leaves the question record as a
bare ``Raw`` packet. Reading ``qtype`` off that raised ``KeyError`` inside the
capture callback, which Scapy treats as a dead socket: the frame vanished and
the counter the UI shows as "could not be read" climbed.
"""

import unittest

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP

from capture.controller import CaptureController
from capture.parser import parse_packet
from capture.protocols import detect_application
from capture.protocols import _dns_info
from capture.sniffer import PacketSniffer


def dns_packet(**fields):
    return (Ether() / IP(src="192.0.2.1", dst="192.0.2.2")
            / UDP(sport=5353, dport=5353) / DNS(**fields))


def broken_question_frame():
    """A DNS message whose question record never finished dissecting."""
    packet = dns_packet(id=0xABCD, qr=1)
    packet[DNS].qd = [Raw(b"broken")]
    return packet


class DNSSummaryTests(unittest.TestCase):
    def test_query_names_the_record_and_the_host(self):
        packet = dns_packet(id=0x1234, qd=DNSQR(qname="example.com.", qtype="A"))
        self.assertEqual(_dns_info(packet), "Standard query 0x1234 A example.com")

    def test_response_counts_answers(self):
        packet = dns_packet(
            id=0x1234, qr=1,
            qd=DNSQR(qname="example.com.", qtype="A"),
            an=DNSRR(rrname="example.com.", rdata="93.184.216.34"),
        )
        self.assertIn("Standard query response 0x1234 A example.com", _dns_info(packet))
        self.assertIn("1 answer(s)", _dns_info(packet))

    def test_undissectable_question_keeps_what_was_already_read(self):
        self.assertEqual(_dns_info(broken_question_frame()),
                         "Standard query response 0xabcd")

    def test_no_dns_layer_falls_back_to_the_protocol_name(self):
        packet = (Ether() / IP() / UDP(sport=5355, dport=5355) / Raw(b"hello"))
        self.assertEqual(_dns_info(packet), "DNS")


class CaptureSurvivalTests(unittest.TestCase):
    """The frame that used to be dropped now reaches the table instead."""

    def setUp(self):
        self.received = []
        self.controller = CaptureController(
            lambda info, raw: self.received.append(info)
        )

    def test_parse_packet_survives_a_broken_question_record(self):
        info = parse_packet(broken_question_frame(), 1)
        self.assertEqual(info.app_protocol, "DNS")
        self.assertIn("0xabcd", info.info)

    def test_detected_application_is_still_dns(self):
        protocol, info = detect_application(broken_question_frame(), "UDP", "5353", "5353")
        self.assertEqual(protocol, "DNS")
        self.assertTrue(info)

    def test_handler_does_not_count_the_frame_as_bad(self):
        # bad_frames is the counter the UI shows as "could not be read", and it
        # lives on the sniffer; driving the real callback chain is the only way
        # to prove this frame reaches the table instead of being dropped.
        sniffer = PacketSniffer("iface", self.controller.packet_received)
        sniffer.running = True
        sniffer._packet_handler(broken_question_frame())
        self.assertEqual(sniffer.bad_frames, 0)
        self.assertEqual(len(self.received), 1)
        self.assertEqual(self.received[0].app_protocol, "DNS")

    def test_handler_still_counts_a_frame_it_cannot_deliver(self):
        # The guard must not hide the counter it exists to maintain.
        def reject(packet):
            raise ValueError("downstream refused the frame")

        sniffer = PacketSniffer("iface", reject)
        sniffer.running = True
        sniffer._packet_handler(broken_question_frame())
        self.assertEqual(sniffer.bad_frames, 1)

    def test_tcp_frames_are_untouched(self):
        packet = (Ether() / IP() / TCP(sport=40000, dport=443, flags="S"))
        protocol, _ = detect_application(packet, "TCP", "40000", "443")
        self.assertEqual(protocol, "TLS")


if __name__ == "__main__":
    unittest.main()

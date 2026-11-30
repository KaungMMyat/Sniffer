"""Regressions for the defects that would ship inside the .exe.

Each test stands for one measured failure found while stress-testing the
packaged app: lost capture timestamps, a capture thread killed by one bad
frame, queues that grow without limit, and a window that leaves the capture
running behind it.
"""

import os
import struct
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from capture.controller import CaptureController
from capture.pcap_reader import read_capture
from capture.parser import parse_packet
from capture.sniffer import PacketSniffer
from core.application import recordings_dir
from core.packet_store import (
    MAX_PENDING_PACKETS,
    MAX_RETAINED_PACKETS,
    PacketStore,
)
from exporters.pcap_exporter import PCAPExporter
from models.packet_info import PacketInfo
from scapy.all import Ether, IP, TCP
from security import response
from security.alert import SecurityAlert, Severity
from security.detectors.icmp_flood import IcmpFloodDetector
from security.detectors.port_scan import PortScanDetector
from security.engine import SecurityEngine
from utils.packet_filter import matches_filter


def frame(index):
    return Ether(dst="aa:bb:cc:dd:ee:ff", src="11:22:33:44:55:66") / IP(
        src="192.0.2.1", dst="198.51.100.2", id=index
    ) / TCP(sport=1024 + index, dport=80)


class PcapExportTests(unittest.TestCase):
    """A pcap must replay the session at the times it actually happened."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = str(Path(self.directory.name) / "out.pcap")
        self.addCleanup(self.directory.cleanup)

    def read_back(self):
        stamps = []
        read_capture(self.path, lambda info, raw: stamps.append(info.timestamp))
        return stamps

    def test_capture_times_survive_export(self):
        base = 1700000000.001
        times = [base + index for index in range(4)]
        infos = [
            parse_packet(frame(index), index + 1, times[index])
            for index in range(4)
        ]

        self.assertEqual(PCAPExporter().export(infos, self.path), 4)
        written = self.read_back()

        self.assertEqual(len(written), 4)
        for expected, actual in zip(times, written):
            self.assertAlmostEqual(actual, expected, places=3)

    def test_ethernet_header_is_written(self):
        parse = parse_packet(frame(0), 1, 1700000000.0)
        PCAPExporter().export([parse], self.path)
        data = Path(self.path).read_bytes()

        self.assertEqual(struct.unpack("<I", data[:4])[0], 0xA1B2C3D4)
        self.assertEqual(struct.unpack("<I", data[20:24])[0], 1)  # DLT_EN10MB

    def test_a_capture_without_ethernet_headers_is_exported_as_itself(self):
        # Declaring Ethernet for a frame that has no Ethernet header made
        # Wireshark read the IPv4 header as a destination MAC, so a raw-IP
        # capture came back from export unrecognisable.
        packets = [SimpleNamespace(raw_frame=b"\x45" + b"\x00" * 39,
                                   timestamp=1700000000.0, link_type=228,
                                   wire_length=40)]
        PCAPExporter().export(packets, self.path)

        self.assertEqual(struct.unpack("<I", Path(self.path).read_bytes()[20:24])[0], 228)

    def test_bare_bytes_still_export(self):
        PCAPExporter().export([bytes(frame(1))], self.path)
        written = self.read_back()

        self.assertEqual(len(written), 1)
        self.assertGreater(written[0], 0)

    def test_absurd_timestamps_do_not_raise(self):
        infos = [
            parse_packet(frame(0), 1, value)
            for value in (1e18, -1e18, float("nan"), float("inf"))
        ]
        for info in infos:
            self.assertEqual(info.time, "--:--:--")

        PCAPExporter().export(infos, self.path)
        self.assertEqual(len(self.read_back()), 4)

    def test_empty_export_is_refused(self):
        with self.assertRaises(ValueError):
            PCAPExporter().export([], self.path)


class CaptureSurvivalTests(unittest.TestCase):
    """One unreadable frame must not end the capture session."""

    def test_raising_callback_is_contained(self):
        def explode(packet):
            raise ValueError("detector blew up")

        sniffer = PacketSniffer("iface", explode)
        sniffer.running = True
        for _ in range(3):
            sniffer._packet_handler(frame(0))

        self.assertEqual(sniffer.bad_frames, 3)

    def test_unparsable_frame_is_counted(self):
        delivered = []
        controller = CaptureController(
            lambda info, raw: delivered.append(info)
        )
        sniffer = PacketSniffer("iface", controller.packet_received)
        sniffer.running = True
        controller.sniffer = sniffer
        bad = frame(1)

        # What a truncated or corrupt frame does to the dissect step.
        with patch(
            "capture.controller.parse_packet",
            side_effect=struct.error("unpack requires a buffer of 6 bytes"),
        ):
            sniffer._packet_handler(bad)
        sniffer._packet_handler(frame(2))

        self.assertEqual(sniffer.bad_frames, 1)
        self.assertEqual(len(delivered), 1)
        self.assertEqual(controller.packet_count, 2)

    def test_packet_numbers_stay_unique(self):
        numbers = []
        controller = CaptureController(lambda info, raw: numbers.append(info.number))
        for index in range(50):
            controller.packet_received(frame(index))

        self.assertEqual(numbers, list(range(1, 51)))

    def test_counter_rebases_after_a_file_is_loaded(self):
        controller = CaptureController(lambda info, raw: None)
        controller.packet_received(frame(0))
        controller.packet_count = 100

        controller.packet_received(frame(1))
        self.assertEqual(controller.packet_count, 101)


class CaptureSessionTests(unittest.TestCase):
    """One session at a time, and the session that runs is the one asked for."""

    def test_a_second_start_ends_the_session_before_it(self):
        # Returning early because a capture is already running left the old
        # socket - with the old filter, or none - feeding the table while the
        # dashboard advertised the filter the user had just chosen.
        sessions = []

        class FakeSniffer:
            def __init__(self, interface, callback, error_callback=None,
                         bpf_filter=None, promisc=True):
                self.bpf_filter = bpf_filter
                self.running = False
                self.stopped = False
                sessions.append(self)

            def start(self):
                self.running = True

            def stop(self):
                self.running = False
                self.stopped = True

        controller = CaptureController(lambda info, raw: None)
        with patch("capture.controller.PacketSniffer", FakeSniffer):
            controller.start("iface", bpf_filter=None)
            first = sessions[0]
            controller.start("iface", bpf_filter="udp")

        self.assertTrue(first.stopped)
        self.assertFalse(first.running)
        self.assertEqual(sessions[-1].bpf_filter, "udp")
        self.assertTrue(controller.is_running)

    def test_a_stopped_sniffer_cannot_publish_into_the_next_session(self):
        # Npcap's thread is only joined with a timeout. A thread that outlives
        # the join used to keep handing frames to the app, so a capture started
        # with "udp" went on filling with TCP from the session before it.
        delivered = []
        sniffer = PacketSniffer("iface", delivered.append)
        sniffer.running = True
        sniffer._packet_handler(frame(0))
        self.assertEqual(len(delivered), 1)

        with patch("capture.sniffer.read_pcap_stats", return_value=None):
            sniffer.stop()

        sniffer._packet_handler(frame(1))
        self.assertEqual(len(delivered), 1)
        self.assertEqual(sniffer.bad_frames, 0)

    def test_a_started_sniffer_is_live_before_its_first_frame(self):
        delivered = []
        sniffer = PacketSniffer("iface", delivered.append)

        with (
            patch("capture.sniffer.L2pcapListenSocket") as socket_cls,
            patch("capture.sniffer.AsyncSniffer") as sniffer_cls,
        ):
            sniffer_cls.return_value.start.side_effect = lambda: (
                sniffer._packet_handler(frame(0))
            )
            sniffer.start()

        self.assertTrue(sniffer.running)
        self.assertEqual(len(delivered), 1)
        socket_cls.assert_called_once()


class BoundedQueueTests(unittest.TestCase):
    """The capture backlog is bounded, so a fast link cannot grow it forever."""

    def test_pending_packets_are_capped(self):
        store = PacketStore()
        info = SimpleNamespace(raw_frame=b"", timestamp=1.0, wire_length=0)
        for index in range(MAX_PENDING_PACKETS + 500):
            store.submit_packet(info, None)

        self.assertEqual(store.pending_count, MAX_PENDING_PACKETS)
        self.assertEqual(store.dropped_packets, 500)

    def test_retained_packets_are_capped(self):
        store = PacketStore()
        for index in range(MAX_RETAINED_PACKETS + 10):
            store.remember(SimpleNamespace(raw_frame=b"", timestamp=1.0,
                                           wire_length=0))

        self.assertEqual(len(store.packets), MAX_RETAINED_PACKETS)
        self.assertEqual(store.total_packets, MAX_RETAINED_PACKETS + 10)

    def test_clear_resets_the_running_totals(self):
        store = PacketStore()
        store.remember(SimpleNamespace(raw_frame=b"", timestamp=1.0,
                                       wire_length=0))
        store.clear()

        self.assertEqual((store.total_packets, store.dropped_packets), (0, 0))


class AlertRetentionTests(unittest.TestCase):
    class CountingDetector:
        def __init__(self):
            self.seen = 0

        def inspect(self, packet_info):
            self.seen += 1
            return SecurityAlert(
                alert_type="Flood",
                severity=Severity.HIGH,
                source="203.0.113.9",
                description="many packets",
                evidence=[],
            )

        def reset(self):
            self.seen = 0

    def test_only_the_newest_alerts_are_kept(self):
        detector = self.CountingDetector()
        engine = SecurityEngine(detectors=[detector])

        for index in range(600):
            engine.inspect(SimpleNamespace(number=index))

        self.assertEqual(engine.total_alerts, 600)
        self.assertEqual(len(engine.alerts), 200)

    def test_reset_clears_both_counts(self):
        detector = self.CountingDetector()
        engine = SecurityEngine(detectors=[detector])
        engine.inspect(SimpleNamespace(number=1))

        engine.reset()
        self.assertEqual((engine.total_alerts, len(engine.alerts)), (0, 0))


class WindowCloseTests(unittest.IsolatedAsyncioTestCase):
    def app(self):
        from core.application import SnifferApplication
        from ui.main_view import create_main_view

        app = SnifferApplication.__new__(SnifferApplication)
        app.page = Mock()
        app.controller = Mock()
        app.controller.is_running = True
        app.controller.stats.return_value = None
        app.controller.bad_frames.return_value = 0
        app.recorder = Mock()
        app._closing = False
        app._flush_failed = False
        app.store = PacketStore()
        app.security = Mock()
        app.security.total_alerts = 0
        app.evidence_entries = []
        app.active_filter = ""
        app.matching_count = 0
        app.selected_packet_number = None
        app.zoom = 1.0
        app._loaded_filename = None
        app.ui = create_main_view([], None, Mock(), Mock())
        return app

    def test_close_stops_capture_recording_and_refresh(self):
        app = self.app()
        recorder = app.recorder

        app._on_close()

        self.assertTrue(app._closing)
        recorder.stop.assert_called_once_with()
        app.controller.stop.assert_called_once_with()
        self.assertIsNone(app.recorder)

    def test_close_survives_a_failing_recorder(self):
        app = self.app()
        app.recorder.stop.side_effect = OSError("dumpcap is stuck")

        app._on_close()
        app.controller.stop.assert_called_once_with()
        self.assertTrue(app._closing)

    async def test_refresh_loop_ends_when_the_window_closes(self):
        import asyncio

        app = self.app()
        loop_task = asyncio.ensure_future(app._flush_loop())
        await asyncio.sleep(0.05)
        self.assertFalse(loop_task.done())

        app._on_close()
        await asyncio.wait_for(loop_task, timeout=2)


class RecordingFolderTests(unittest.TestCase):
    def test_packaged_storage_location_is_used(self):
        with tempfile.TemporaryDirectory() as directory:
            os.environ["FLET_APP_STORAGE_DATA"] = directory
            try:
                path = recordings_dir()
            finally:
                os.environ.pop("FLET_APP_STORAGE_DATA", None)

            self.assertEqual(path, Path(directory) / "captures")

    def test_fallback_is_a_user_writable_folder(self):
        saved = os.environ.pop("FLET_APP_STORAGE_DATA", None)
        local = os.environ.get("LOCALAPPDATA")
        with tempfile.TemporaryDirectory() as directory:
            os.environ["LOCALAPPDATA"] = directory
            try:
                path = recordings_dir()
            finally:
                os.environ.pop("LOCALAPPDATA", None)
                if saved is not None:
                    os.environ["FLET_APP_STORAGE_DATA"] = saved

            self.assertEqual(path, Path(directory) / "sniffX" / "captures")
            self.assertTrue(path.is_dir())
        if local:
            os.environ["LOCALAPPDATA"] = local


class ExportCountTests(unittest.TestCase):
    """The number the UI reports has to be the number in the file."""

    def test_frames_without_bytes_are_not_counted_as_saved(self):
        frames = [
            SimpleNamespace(raw_frame=b"", timestamp=1.0, wire_length=0),
            SimpleNamespace(raw_frame=bytes(frame(1)), timestamp=1.0,
                            wire_length=0),
            SimpleNamespace(raw_frame=b"", timestamp=1.0, wire_length=0),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "partial.pcap"

            self.assertEqual(PCAPExporter().export(frames, str(path)), 1)
            self.assertEqual(
                path.stat().st_size, 24 + 16 + len(bytes(frame(1)))
            )


class ProtectedAddressTests(unittest.TestCase):
    """The refuse-to-block-your-own-network guard is spelling-proof."""

    def setUp(self):
        self.saved = response._protected_cache
        response._protected_cache = (
            time.monotonic(), frozenset({"192.0.2.1", "::1"}),
        )
        self.addCleanup(setattr, response, "_protected_cache", self.saved)

    def test_the_same_address_in_any_form_is_protected(self):
        # An alert carries whatever the dissector produced; the guard holds
        # what Windows reported. Comparing the two as text let the long form
        # of the loopback address through to be blocked.
        self.assertTrue(response.is_protected("0:0:0:0:0:0:0:1"))
        self.assertTrue(response.is_protected(" ::1 "))
        self.assertTrue(response.is_protected("192.0.2.1"))
        self.assertFalse(response.is_protected("192.0.2.2"))

    def test_text_that_is_not_an_address_is_refused_without_raising(self):
        # The block flow validates first, but a guard must not be the thing
        # that raises when it is asked about an ARP packet's empty source.
        self.assertFalse(response.is_protected(""))
        self.assertFalse(response.is_protected("not-an-address"))


class DetectorMemoryTests(unittest.TestCase):
    """Detectors may not remember every peer the machine ever met."""

    BASE = 1_700_000_000.0

    def echo(self, index, source):
        return SimpleNamespace(protocol="ICMP", icmp_type=8, source=source,
                               timestamp=self.BASE + index * 0.001,
                               raw_frame=b"\x00" * 64)

    def syn(self, index, source, port):
        return SimpleNamespace(protocol="TCP", tcp_flags="S", source=source,
                               dst_port=str(port),
                               timestamp=self.BASE + index * 0.001,
                               raw_frame=b"\x00" * 64)

    def test_icmp_sources_outside_the_window_are_forgotten(self):
        detector = IcmpFloodDetector(packet_threshold=1000, time_window=5.0)
        for index in range(60):
            detector.inspect(self.echo(index, f"10.0.0.{index}"))
        self.assertEqual(len(detector._requests), 60)

        # The next request is an hour later, so every earlier host is stale.
        detector.inspect(self.echo(3_600_000, "10.9.9.9"))
        self.assertEqual(list(detector._requests), ["10.9.9.9"])

    def test_port_scan_state_outside_the_window_is_forgotten(self):
        detector = PortScanDetector(port_threshold=1000, time_window=5.0)
        for index in range(40):
            detector.inspect(self.syn(index, f"203.0.113.{index}", 80))
        self.assertEqual(len(detector._attempts), 40)
        self.assertEqual(len(detector._packets), 40)

        detector.inspect(self.syn(3_600_000, "203.0.113.250", 81))
        self.assertEqual(list(detector._attempts), ["203.0.113.250"])
        self.assertEqual(list(detector._packets), ["203.0.113.250"])

    def test_cooldown_is_forgotten_once_it_has_expired(self):
        detector = IcmpFloodDetector(packet_threshold=1000, time_window=5.0,
                                     cooldown=30.0)
        detector._last_alert["198.51.100.7"] = self.BASE - 1000.0
        detector.inspect(self.echo(3_600_000, "198.51.100.9"))
        self.assertNotIn("198.51.100.7", detector._last_alert)

    def test_an_address_still_talking_is_never_dropped_mid_window(self):
        detector = IcmpFloodDetector(packet_threshold=1000, time_window=5.0)
        for index in range(30):
            detector.inspect(self.echo(index * 100, "192.0.2.50"))
        self.assertEqual(len(detector._requests["192.0.2.50"]), 30)

        # A second host starts the sweep, but a source is judged by its own
        # newest packet: everything inside the window has to survive it,
        # including the frames a later alert would need as evidence.
        detector.inspect(self.echo(5_100, "192.0.2.51"))
        self.assertIn("192.0.2.50", detector._requests)
        self.assertEqual(len(detector._requests["192.0.2.50"]), 30)


class DisplayFilterTests(unittest.TestCase):
    """A bare number in the filter box names a port, not a substring."""

    def row(self, source="192.168.1.10", destination="93.184.216.34",
            src_port="51234", dst_port="4430"):
        return PacketInfo(number=1, time="00:00:00", source=source,
                          destination=destination, protocol="TCP",
                          length=60, src_port=src_port, dst_port=dst_port)

    def test_a_port_does_not_match_a_longer_port(self):
        self.assertFalse(matches_filter(self.row(), "443"))
        self.assertTrue(matches_filter(self.row(dst_port="443"), "443"))

    def test_a_single_digit_matches_nothing_but_that_port(self):
        # "1" used to hit almost every address on the network.
        self.assertFalse(matches_filter(self.row(), "1"))
        self.assertTrue(matches_filter(self.row(src_port="1"), "1"))

    def test_either_direction_counts(self):
        self.assertTrue(matches_filter(self.row(src_port="443"), "443"))

    def test_zero_padding_still_names_the_port(self):
        self.assertTrue(matches_filter(self.row(dst_port="443"), "0443"))

    def test_addresses_are_still_searchable_as_text(self):
        self.assertTrue(matches_filter(self.row(source="8.8.8.8"), "8.8.8.8"))
        self.assertTrue(matches_filter(self.row(source="10.1.2.3"), "10.1."))

    def test_protocol_keywords_are_unchanged(self):
        self.assertTrue(matches_filter(self.row(), "TCP"))
        self.assertFalse(matches_filter(self.row(), "udp"))


if __name__ == "__main__":
    unittest.main()

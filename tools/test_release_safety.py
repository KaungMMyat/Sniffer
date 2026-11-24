"""Regressions for the defects that would ship inside the .exe.

Each test stands for one measured failure found while stress-testing the
packaged app: lost capture timestamps, a capture thread killed by one bad
frame, queues that grow without limit, and a window that leaves the capture
running behind it.
"""

import os
import struct
import tempfile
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
from scapy.all import Ether, IP, TCP
from security.alert import SecurityAlert, Severity
from security.engine import SecurityEngine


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
        for _ in range(3):
            sniffer._packet_handler(frame(0))

        self.assertEqual(sniffer.bad_frames, 3)

    def test_unparsable_frame_is_counted(self):
        delivered = []
        controller = CaptureController(
            lambda info, raw: delivered.append(info)
        )
        sniffer = PacketSniffer("iface", controller.packet_received)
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


class BoundedQueueTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()

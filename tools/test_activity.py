"""Adapter traffic readings behind the interface list's moving bars.

The bars are the user's only clue that an adapter is alive before a capture
starts, so a wrong reading is worse than no reading: a baseline that looked
like traffic would animate every adapter, including the disconnected ones, and
the list would say "this card is busy" about a card with no cable in it.
"""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from capture.activity import HISTORY, AdapterTraffic


def interface(name="Wi-Fi 2", description="MediaTek Wi-Fi 6"):
    return {"name": name, "description": description}


def counters(reading):
    """Turn ``{adapter name: packets}`` into psutil's per-NIC shape."""
    return {
        name: SimpleNamespace(packets_recv=packets)
        for name, packets in reading.items()
    }


class AdapterTrafficTests(unittest.TestCase):
    def measured(self, samples, interfaces=None, history=HISTORY):
        """Run ``sample()`` once per ``(clock, {adapter: packets})`` sample."""
        traffic = AdapterTraffic(history=history)
        clock = iter([when for when, _ in samples])
        readings = iter([counters(reading) for _, reading in samples])
        with patch("capture.activity.time.monotonic", lambda: next(clock)), patch(
            "capture.activity.psutil.net_io_counters",
            lambda pernic=True: next(readings),
        ):
            results = [
                traffic.sample(interfaces or [interface()]) for _ in samples
            ]
        return traffic, results

    def test_first_reading_only_lays_down_a_baseline(self):
        _, results = self.measured([(0.0, {"Wi-Fi 2": 9_000})])
        self.assertEqual(results, [{"Wi-Fi 2": 0.0}])

    def test_rate_is_new_traffic_over_the_time_between_readings(self):
        _, results = self.measured([
            (0.0, {"Wi-Fi 2": 100}),
            (2.0, {"Wi-Fi 2": 300}),
        ])
        self.assertAlmostEqual(results[1]["Wi-Fi 2"], 100.0)

    def test_a_silent_adapter_stays_at_zero(self):
        _, results = self.measured([
            (0.0, {"Wi-Fi 2": 300, "Ethernet": 0}),
            (3.0, {"Wi-Fi 2": 300, "Ethernet": 0}),
        ], interfaces=[interface(), interface("Ethernet", "Realtek PCIe GbE")])
        self.assertEqual(results[1], {"Wi-Fi 2": 0.0, "Ethernet": 0.0})

    def test_a_restarted_counter_does_not_look_like_a_burst(self):
        # Windows zeroes an adapter's counters when it is re-created; the jump
        # would otherwise read as negative traffic, or as nothing at all.
        _, results = self.measured([
            (0.0, {"Wi-Fi 2": 9_000}),
            (1.0, {"Wi-Fi 2": 12}),
        ])
        self.assertEqual(results[1], {"Wi-Fi 2": 0.0})

    def test_an_adapter_with_no_counters_reports_no_traffic(self):
        _, results = self.measured([
            (0.0, {"Wi-Fi 2": 50}),
            (1.0, {}),
        ])
        self.assertEqual(results[1], {"Wi-Fi 2": 0.0})

    def test_counter_failure_is_read_as_no_traffic(self):
        traffic = AdapterTraffic()
        traffic.sample([interface()])
        with patch(
            "capture.activity.psutil.net_io_counters",
            side_effect=OSError("no counters"),
        ):
            self.assertEqual(traffic.sample([interface()]), {"Wi-Fi 2": 0.0})

    def test_scapy_device_path_names_still_find_their_counters(self):
        # Scapy can hand over "\Device\NPF_{GUID}" where psutil keys the same
        # adapter by its bare GUID.
        name = r"\Device\NPF_{A1B2}"
        _, results = self.measured([
            (0.0, {"{A1B2}": 50}),
            (1.0, {"{A1B2}": 150}),
        ], interfaces=[interface(name, "Realtek PCIe GbE")])
        self.assertAlmostEqual(results[1][name], 100.0)

    def test_history_keeps_only_the_newest_readings(self):
        samples = [(0.0, {"Wi-Fi 2": 0})] + [
            (float(second), {"Wi-Fi 2": second * 10})
            for second in range(1, 12)
        ]
        traffic, _ = self.measured(samples, history=4)
        history = traffic.history("Wi-Fi 2")
        self.assertEqual(len(history), 4)
        self.assertTrue(all(rate == 10.0 for rate in history))

    def test_history_of_an_unsampled_adapter_is_empty(self):
        self.assertEqual(AdapterTraffic().history("Wi-Fi 2"), [])


if __name__ == "__main__":
    unittest.main()

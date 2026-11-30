"""Interface discovery must only promise adapters Npcap can actually open.

Two real failures this covers: Windows lists adapters that libpcap has no
device for, so Start dies with "Interface '...' not found" only after the
user has committed; and libpcap's order puts WAN Miniports first, so the
disconnected adapter got selected by default and the table stayed empty.
"""

import unittest
from unittest.mock import patch

from capture import interfaces
from capture.interfaces import capture_backend_status, get_interfaces


def device(name, description=None, ip="", connected=True):
    return {
        "name": name,
        "description": description if description is not None else name,
        "ip": ip,
        "connected": connected,
    }


def usable_names(devices, has_driver=True):
    """Adapter names the module would offer, in offer order."""
    with patch.object(interfaces, "_devices", return_value=(devices, has_driver)):
        return [adapter["name"] for adapter in interfaces._scan()[0]]


class RankingTests(unittest.TestCase):

    def test_routable_adapter_is_offered_first(self):
        # libpcap hands these over in this order; the working one is third.
        names = usable_names([
            device("Local Area Connection* 6", "WAN Miniport (IP)"),
            device("Ethernet", "Realtek PCIe GbE", "169.254.9.204", connected=False),
            device("Wi-Fi 2", "MediaTek Wi-Fi 6", "192.168.100.167"),
        ])
        self.assertEqual(names, ["Wi-Fi 2", "Ethernet"])

    def test_disconnected_adapters_sort_last(self):
        names = usable_names([
            device("Ethernet", "Realtek PCIe GbE", "192.168.1.5", connected=False),
            device("Ethernet 2", "TAP-Windows Adapter V9", "169.254.62.125"),
            device("Wi-Fi", "MediaTek Wi-Fi 6", "10.0.0.9"),
        ])
        self.assertEqual(names, ["Wi-Fi", "Ethernet 2", "Ethernet"])

    def test_link_local_only_ranks_below_a_dhcp_lease(self):
        names = usable_names([
            device("Ethernet", "Realtek PCIe GbE", "169.254.9.204"),
            device("Wi-Fi", "MediaTek Wi-Fi 6", "192.168.100.167"),
        ])
        self.assertEqual(names, ["Wi-Fi", "Ethernet"])

    def test_addresses_are_compared_as_text_not_by_prefix_length(self):
        # An adapter whose only address is 169.254.x.x is not usable; one
        # whose address merely starts with "169" is.
        self.assertEqual(
            usable_names([device("A", "A", "169.10.0.1"),
                       device("B", "B", "169.254.0.1")]),
            ["A", "B"],
        )


class FilteringTests(unittest.TestCase):
    def test_npcap_filter_driver_copies_are_dropped(self):
        # "WinPcap API-compatible Mode" binds Npcap to every card, and
        # Windows then reports a second adapter per card that cannot be
        # opened at all.
        names = usable_names([
            device("Wi-Fi 2", "MediaTek Wi-Fi 6", "192.168.100.167"),
            device(
                "Wi-Fi 2-Npcap Packet Driver (NPCAP)-0000",
                "MediaTek Wi-Fi 6-Npcap Packet Driver (NPCAP)-0000",
            ),
        ])
        self.assertEqual(names, ["Wi-Fi 2"])

    def test_loopback_miniport_and_tunnel_adapters_are_dropped(self):
        names = usable_names([
            device("Loopback Pseudo-Interface 1", "Software Loopback Interface 1", "127.0.0.1"),
            device("Local Area Connection* 8", "WAN Miniport (Network Monitor)"),
            device("Microsoft IP-HTTPS Platform Interface", "Microsoft IP-HTTPS Platform Adapter"),
            device("Teredo Tunneling Pseudo-Interface", "Microsoft Teredo Tunneling Adapter"),
            device("Wi-Fi 2", "MediaTek Wi-Fi 6", "192.168.100.167"),
        ])
        self.assertEqual(names, ["Wi-Fi 2"])

    def test_duplicate_names_are_offered_once(self):
        names = usable_names([
            device("Wi-Fi", "Card A", "10.0.0.1"),
            device("Wi-Fi", "Card B", "10.0.0.2"),
        ])
        self.assertEqual(names, ["Wi-Fi"])

    def test_nameless_device_is_skipped(self):
        self.assertEqual(usable_names([device(""), device("Wi-Fi", "Card", "10.0.0.1")]),
                         ["Wi-Fi"])


class InterfaceListTests(unittest.TestCase):
    def test_only_name_and_description_reach_the_ui(self):
        devices = [device("Wi-Fi 2", "MediaTek Wi-Fi 6", "192.168.100.167")]
        with patch.object(interfaces, "_devices", return_value=(devices, True)):
            self.assertEqual(
                get_interfaces(),
                [{"name": "Wi-Fi 2", "description": "MediaTek Wi-Fi 6"}],
            )

    def test_no_capture_backend_yields_an_empty_list(self):
        # Importing Scapy's Windows layer is what fails when Npcap is absent
        # or the driver call raises; the UI then shows the reason instead.
        with patch.object(interfaces, "_devices", side_effect=OSError("no pcap")):
            self.assertEqual(get_interfaces(), [])


class BackendStatusTests(unittest.TestCase):
    def status(self, devices, has_driver=True):
        with patch.object(interfaces, "_devices", return_value=(devices, has_driver)):
            return capture_backend_status()

    def test_usable_adapter_reports_no_problem(self):
        self.assertIsNone(self.status([device("Wi-Fi", "Card", "10.0.0.1")]))

    def test_missing_driver_names_npcap(self):
        # Windows keeps listing adapters without Npcap, so "no interfaces"
        # must not be allowed to look like "this machine has no network".
        reason = self.status([device("Wi-Fi", "Card", "10.0.0.1")], has_driver=False)
        self.assertIn("Npcap does not seem to be installed", reason)

    def test_empty_device_list_blames_the_admin_only_option(self):
        reason = self.status([])
        self.assertIn("no adapter it can capture from", reason)
        self.assertIn("Administrators only", reason)

    def test_query_failure_falls_back_to_the_install_hint(self):
        with patch.object(interfaces, "_devices", side_effect=ImportError("npcap")):
            self.assertIn("Npcap does not seem to be installed", capture_backend_status())

    def test_all_adapters_filtered_explains_the_exclusions(self):
        reason = self.status([
            device("Loopback Pseudo-Interface 1", "Software Loopback Interface 1", "127.0.0.1"),
            device("Local Area Connection* 6", "WAN Miniport (IP)"),
        ])
        self.assertIn("2 adapter(s)", reason)
        self.assertIn("SniffX skips all of them", reason)


if __name__ == "__main__":
    unittest.main()

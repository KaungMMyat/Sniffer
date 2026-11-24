from typing import Callable, List, Optional

from models.packet_info import PacketInfo
from security.alert import MAX_RETAINED_ALERTS, SecurityAlert
from security.detectors.base import BaseDetector
from security.detectors.icmp_flood import IcmpFloodDetector
from security.detectors.port_scan import PortScanDetector


class SecurityEngine:
    """Runs every registered detector against the packet stream.

    The engine is the single entry point for security analysis. It feeds each
    packet to all detectors, stores the alerts they produce, and notifies a
    callback (used by the UI) whenever a new alert fires.
    """

    def __init__(
        self,
        alert_callback: Optional[Callable[[SecurityAlert], None]] = None,
        detectors: Optional[List[BaseDetector]] = None,
    ):
        self.alert_callback = alert_callback
        self.detectors: List[BaseDetector] = (
            detectors
            if detectors is not None
            else [PortScanDetector(), IcmpFloodDetector()]
        )
        self.alerts: List[SecurityAlert] = []
        # Alerts fire faster than anyone can read them on a flooded link, and
        # each one keeps evidence packets alive, so only the newest are kept.
        self.total_alerts = 0

    # ------------------------------------------------------------------

    def inspect(self, packet_info: PacketInfo) -> None:
        for detector in self.detectors:
            alert = detector.inspect(packet_info)
            if alert is not None:
                self.total_alerts += 1
                self.alerts.append(alert)
                if len(self.alerts) > MAX_RETAINED_ALERTS:
                    del self.alerts[:len(self.alerts) - MAX_RETAINED_ALERTS]
                if self.alert_callback is not None:
                    self.alert_callback(alert)

    # ------------------------------------------------------------------

    def reset(self) -> None:
        self.alerts.clear()
        self.total_alerts = 0
        for detector in self.detectors:
            detector.reset()

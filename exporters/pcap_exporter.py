"""Write captured frames back out as a classic libpcap file."""

import math
import struct
import time
from typing import Any, List

from scapy.data import DLT_EN10MB

from exporters.base import BaseExporter

# struct format for the 24-byte global header: magic, major, minor, thiszone,
# sigfigs, snaplen, network.
_GLOBAL = "<IHHiIII"
# struct format for each 16-byte record header: seconds, microseconds,
# stored length, original length.
_RECORD = "<IIII"
_MAX_TIMESTAMP = 0xFFFFFFFF


class PCAPExporter(BaseExporter):
    """Export packets to PCAP format.

    Creates a PCAP file that can be opened in Wireshark and other packet
    analyzers.
    """

    def export(self, packets: List[Any], file_path: str) -> int:
        """Write ``packets`` to ``file_path`` and return how many were saved.

        ``packets`` holds either ``PacketInfo`` objects (the app's normal case)
        or bare link-layer frame bytes. Frames are written as Ethernet, which
        is what the capture layer stores.

        Raises:
            ValueError: if no packets are provided
        """
        if not packets:
            raise ValueError("No packets available to export.")

        with open(file_path, "wb") as handle:
            handle.write(struct.pack(
                _GLOBAL,
                0xA1B2C3D4,
                2,
                4,
                0,
                0,
                65535,
                DLT_EN10MB,
            ))
            for packet in packets:
                data, captured_at, wire_length = _frame(packet)
                if not data:
                    continue
                seconds = int(captured_at)
                handle.write(struct.pack(
                    _RECORD,
                    min(max(seconds, 0), _MAX_TIMESTAMP),
                    int(max(0.0, captured_at - seconds) * 1_000_000) % 1_000_000,
                    len(data),
                    max(wire_length, len(data)),
                ))
                handle.write(data)

        return len(packets)

    def get_file_extension(self) -> str:
        """Return ``.pcap``."""
        return ".pcap"


def _frame(packet):
    """Return ``(bytes, epoch_seconds, length_on_the_wire)`` for one entry."""
    data = getattr(packet, "raw_frame", None)
    if data is None:
        # Bare bytes, or a Scapy packet handed in by a test.
        data = bytes(packet)
        return data, time.time(), len(data)

    captured_at = getattr(packet, "timestamp", None)
    try:
        captured_at = float(captured_at)
    except (TypeError, ValueError):
        captured_at = time.time()
    if not math.isfinite(captured_at):
        # A capture file can hold a timestamp that is not a number at all.
        captured_at = time.time()
    return bytes(data), captured_at, int(
        getattr(packet, "wire_length", 0) or len(data)
    )

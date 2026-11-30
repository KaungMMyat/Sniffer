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
        or bare link-layer frame bytes. The global header declares the link
        type the frames actually have, so a capture read off a raw-IP or
        Linux cooked interface exports as the same thing rather than as
        Ethernet it never was.

        Raises:
            ValueError: if no packets are provided
        """
        if not packets:
            raise ValueError("No packets available to export.")

        written = 0
        with open(file_path, "wb") as handle:
            handle.write(struct.pack(
                _GLOBAL,
                0xA1B2C3D4,
                2,
                4,
                0,
                0,
                65535,
                _link_type(packets),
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
                written += 1

        # The caller reports this number to the user, so it has to be what the
        # file actually holds - frames without bytes are skipped above.
        return written

    def get_file_extension(self) -> str:
        """Return ``.pcap``."""
        return ".pcap"


def _link_type(packets):
    """Return the DLT number to declare, taken from the frames themselves.

    The first packet that knows its link type wins: a file holds one kind of
    frame, and Ethernet is what the capture adapter hands the app whenever
    nothing recorded a type at all.
    """
    for packet in packets:
        link_type = getattr(packet, "link_type", None)
        if link_type is not None:
            return int(link_type)
    return DLT_EN10MB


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

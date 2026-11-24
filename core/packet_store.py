"""Thread-safe hand-off between the capture thread and the UI thread.

The capture thread only appends to the pending queues; the UI thread drains
them on its own schedule. No Flet controls are touched off the UI thread.

Every queue and list here has a ceiling. A long capture on a busy link, or a
file opened faster than the table can be drawn, would otherwise grow until
Windows starts refusing allocations.
"""

from collections import deque

# Packets waiting to be drawn. Older entries are dropped first because the
# table only ever shows the newest traffic anyway.
MAX_PENDING_PACKETS = 4000
MAX_PENDING_ALERTS = 200
# Kept for the whole session so export and search still work. A parsed entry
# measures ~1.1 KB for a short packet and ~2.5 KB at full size, so this cap
# bounds the retained traffic near 100 MB instead of growing with capture time.
MAX_RETAINED_PACKETS = 50_000


class PacketStore:
    def __init__(self):
        self.packets = []
        # Every packet accepted, including ones later trimmed from the list.
        self.total_packets = 0
        # Packets discarded because the UI could not keep up with capture.
        self.dropped_packets = 0
        self._pending_packets = deque(maxlen=MAX_PENDING_PACKETS)
        self._pending_alerts = deque(maxlen=MAX_PENDING_ALERTS)

    def submit_packet(self, packet_info, raw_packet):
        if len(self._pending_packets) == MAX_PENDING_PACKETS:
            self.dropped_packets += 1
        self._pending_packets.append((packet_info, raw_packet))

    def submit_alert(self, alert):
        self._pending_alerts.append(alert)

    def remember(self, packet_info):
        """Keep a parsed packet for export, trimming the oldest first."""
        self.packets.append(packet_info)
        self.total_packets += 1
        overflow = len(self.packets) - MAX_RETAINED_PACKETS
        if overflow > 0:
            del self.packets[:overflow]

    @property
    def has_pending(self):
        return bool(self._pending_packets) or bool(self._pending_alerts)

    @property
    def pending_count(self):
        """Packets waiting to be rendered; used to throttle file loading."""
        return len(self._pending_packets)

    def drain_packets(self, limit):
        for _ in range(limit):
            if not self._pending_packets:
                return
            yield self._pending_packets.popleft()

    def drain_alerts(self, limit):
        for _ in range(limit):
            if not self._pending_alerts:
                return
            yield self._pending_alerts.popleft()

    def clear_pending_alerts(self):
        self._pending_alerts.clear()

    def clear(self):
        self.packets.clear()
        self._pending_packets.clear()
        self._pending_alerts.clear()
        self.total_packets = 0
        self.dropped_packets = 0

import itertools

from capture.parser import parse_packet
from capture.sniffer import PacketSniffer
from capture.tcp_analysis import TCPAnalyzer


class CaptureController:
    def __init__(self, packet_callback, error_callback=None):

        self.packet_callback = packet_callback
        self.error_callback = error_callback

        self.sniffer = None
        self.packet_count = 0
        self.tcp_analyzer = TCPAnalyzer()

    # -------------------------------------------------------

    def start(self, interface, bpf_filter=None):

        if self.sniffer and self.sniffer.running:
            # A second Start means a new session, and the session that is
            # running holds the *previous* filter. Keeping it and telling the
            # caller "started" is how the dashboard ended up advertising
            # "filter: udp" while an unfiltered socket fed the table.
            self.sniffer.stop()

        self.sniffer = PacketSniffer(
            interface,
            self.packet_received,
            self.error_callback,
            bpf_filter,
        )

        self.tcp_analyzer.reset()
        # A failed start() raises Npcap's own error through, which is what the
        # setup page shows under the Start button.
        self.sniffer.start()

    # -------------------------------------------------------

    def stop(self):

        if self.sniffer:
            self.sniffer.stop()

    # -------------------------------------------------------

    @property
    def is_running(self):
        """Check if capture is currently running."""
        return self.sniffer and self.sniffer.running

    # -------------------------------------------------------

    def stats(self):
        """Return ``(received, dropped)`` from libpcap, or ``None``."""
        if self.sniffer:
            return self.sniffer.stats()
        return None

    def bad_frames(self):
        """Frames the app could not interpret during the current capture."""
        return self.sniffer.bad_frames if self.sniffer else 0

    def tcp_stream(self, stream_id):
        """Return retained payload reassembly for an analyzed TCP stream."""
        return self.tcp_analyzer.tcp_stream(stream_id)

    # -------------------------------------------------------

    @property
    def packet_count(self):
        """How many frames have arrived, used as the next packet number."""
        return self._packet_count

    @packet_count.setter
    def packet_count(self, value):
        # Set when a file replaces the live stream: numbering has to continue
        # from the file's last packet, not from wherever capture left off.
        self._packet_count = value
        self._numbers = itertools.count(value + 1)

    # -------------------------------------------------------

    def packet_received(self, packet):

        # next() on a count() is atomic, so numbers stay unique even though
        # the capture thread and the UI both touch this counter.
        self._packet_count = next(self._numbers)

        packet_info = parse_packet(
            packet, self._packet_count, analyzer=self.tcp_analyzer
        )

        self.packet_callback(packet_info, packet)

    # -------------------------------------------------------

    def capture_error(self, error):

        if self.error_callback:
            self.error_callback(error)

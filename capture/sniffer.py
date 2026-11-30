from scapy.all import AsyncSniffer

try:
    from scapy.arch.libpcap import L2pcapListenSocket
except Exception:  # libpcap/Npcap unavailable
    L2pcapListenSocket = None

from capture.stats import read_pcap_stats


class PacketSniffer:
    def __init__(
        self, interface, packet_callback, error_callback=None, bpf_filter=None,
        promisc=True,
    ):
        self.interface = interface
        self.packet_callback = packet_callback
        self.error_callback = error_callback
        self.bpf_filter = bpf_filter
        self.promisc = promisc

        self.sniffer = None
        self.socket = None
        self.running = False
        self.last_stats = None
        self.bad_frames = 0

    # --------------------------------------------------------------------------
    def start(self):

        if self.running:
            return

        try:
            if L2pcapListenSocket is not None:
                # Own the socket so capture statistics are readable. Scapy's
                # libpcap socket already uses the maximum snaplen (65535).
                self.socket = L2pcapListenSocket(
                    iface=self.interface,
                    promisc=self.promisc,
                    filter=self.bpf_filter,
                )
                self.sniffer = AsyncSniffer(
                    opened_socket=self.socket,
                    prn=self._packet_handler,
                    store=False,
                )
            else:
                self.sniffer = AsyncSniffer(
                    iface=self.interface,
                    prn=self._packet_handler,
                    store=False,
                    filter=self.bpf_filter,
                )
            self.running = True
            # Live before the thread exists: the capture thread can hand over
            # its first frame as soon as start() returns, and a frame is only
            # accepted from a session that is running.
            self.sniffer.start()
            self.last_stats = (0, 0)
            self.bad_frames = 0
        except Exception:
            self.running = False
            self.sniffer = None
            self._close_socket()
            # Npcap's own wording - "run as administrator", "adapter not
            # found" - is what tells the user what to do, so the exception
            # goes on to the caller instead of a generic "it did not start".
            # Reporting it here as well would draw the same error twice.
            raise

    # --------------------------------------------------------------------------
    def stop(self):

        # Mute the session before anything else. A capture thread that outlives
        # the bounded join below would otherwise keep publishing into whatever
        # list the next session is building.
        self.running = False

        sniffer = self.sniffer
        if sniffer is not None:
            try:
                # Do not wait forever for the capture thread inside stop().
                # A stuck join is what froze the UI in the past.
                sniffer.stop(join=False)
            except Exception:
                pass

            thread = getattr(sniffer, "thread", None)
            if thread is not None:
                thread.join(timeout=2.0)
                if thread.is_alive():
                    # Closing the capture handle unblocks a stuck select().
                    self._close_socket()
                    thread.join(timeout=1.0)

        # Sample before closing; the counters disappear with the handle.
        current = read_pcap_stats(self.socket)
        if current is not None:
            self.last_stats = current
        self._close_socket()

    # --------------------------------------------------------------------------
    def stats(self):
        """Return ``(received, dropped)`` for the current/last capture."""
        if self.socket is not None:
            current = read_pcap_stats(self.socket)
            if current is not None:
                self.last_stats = current
        return self.last_stats

    # --------------------------------------------------------------------------
    def _close_socket(self):
        if self.socket is not None:
            try:
                self.socket.close()
            except Exception:
                pass
            self.socket = None

    # --------------------------------------------------------------------------
    def _packet_handler(self, packet):
        """Deliver one frame to the app without ever raising.

        The only caller is Scapy's capture thread, which exists between
        start() and stop(). Scapy reads an exception from this callback as a
        dead socket: it closes the capture handle and the whole session ends,
        while the UI still says "Capturing". A malformed frame off the wire is
        therefore counted and skipped rather than allowed to propagate.
        """

        # Frames from a session that already ended. Npcap's thread is only
        # joined with a timeout, so a thread that outlives the join belongs to
        # no capture the UI is showing: publishing its frames made a "udp"
        # capture keep filling with TCP from the session before it.
        if not self.running:
            return

        try:
            if self.packet_callback:
                self.packet_callback(packet)

        except Exception:
            self.bad_frames += 1

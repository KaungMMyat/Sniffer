from collections import OrderedDict
from dataclasses import dataclass, field

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.layers.l2 import Dot1Q
from scapy.packet import Padding

from capture.tcp_streams import TcpStreamStore

TCP_FLAGS = ((0x100, "NS"), (0x80, "CWR"), (0x40, "ECE"), (0x20, "URG"),
             (0x10, "ACK"), (0x08, "PSH"), (0x04, "RST"), (0x02, "SYN"),
             (0x01, "FIN"))


def tcp_payload_length(tcp):
    """Bytes of TCP payload in this segment, link padding excluded.

    IP and IPv6 split their declared length off the frame before dissecting,
    so the Ethernet minimum-frame padding lands below the segment rather than
    inside it: ``len(tcp.original) - header`` is exactly what arrived. The
    obvious ``len(tcp.payload)`` instead rebuilds the whole chain to answer it,
    which cost more than every other part of parsing combined.
    """
    original = tcp.original
    header = int(tcp.dataofs) * 4 if tcp.dataofs is not None else 0
    if original and header and len(original) >= header:
        return len(original) - header
    # A hand-built packet has no captured bytes to measure.
    payload = tcp.payload
    padding = payload.getlayer(Padding)
    return max(0, len(payload) - (len(padding) if padding is not None else 0))


def tcp_payload_bytes(tcp, length=None):
    if length is None:
        length = tcp_payload_length(tcp)
    if length <= 0:
        return b""
    header_length = int(tcp.dataofs) * 4 if tcp.dataofs is not None else 0
    payload = tcp.original[header_length:header_length + length]
    if len(payload) != length:
        payload = bytes(tcp.payload)[:length]
    return payload


def udp_payload_length(udp):
    """Bytes of UDP payload in this datagram, link padding excluded."""
    original = udp.original
    if original and len(original) >= 8:
        return len(original) - 8
    return len(udp.payload)


def tcp_summary(tcp, length=None, flags_value=None):
    # Reading a Scapy field walks the layer's field list, and int() on the
    # result converts it again, so the flag bits are looked up once here and
    # handed to everything that needs them.
    if flags_value is None:
        flags_value = int(tcp.flags)
    flags = ", ".join(label for bit, label in TCP_FLAGS if flags_value & bit)
    ack = f" Ack={tcp.ack}" if flags_value & 0x10 else ""
    if length is None:
        length = tcp_payload_length(tcp)
    return (f"{tcp.sport} → {tcp.dport} [{flags or 'NONE'}] Seq={tcp.seq}{ack} "
            f"Win={tcp.window} Len={length}")


def _unwrap(value, reference):
    if reference is None:
        return value
    # TCP sequence numbers wrap at 2**32; compare within the nearest half-space.
    return reference + ((value - reference + 2**31) % 2**32 - 2**31)


@dataclass
class _Direction:
    next_seq: int | None = None
    ranges: list[tuple[int, int]] = field(default_factory=list)
    syn_seq: int | None = None
    fin: bool = False
    window: int | None = None
    last_ack: int | None = None
    last_ack_seq: int | None = None
    last_ack_packet: int | None = None
    dup_acks: int = 0
    keep_alive: bool = False
    last_advance: float = 0.0

    def remember(self, start, end):
        merged = []
        for left, right in self.ranges:
            if right < start:
                merged.append((left, right))
            elif end < left:
                merged.append((start, end))
                start, end = left, right
            else:
                start, end = min(start, left), max(end, right)
        merged.append((start, end))
        self.ranges = merged[-128:]


@dataclass
class _Connection:
    stream: int
    last_seen: float
    directions: tuple[_Direction, _Direction] = field(
        default_factory=lambda: (_Direction(), _Direction())
    )
    reset_seen: bool = False
    record: object | None = None


class TCPAnalyzer:
    def __init__(self, max_streams=10000, idle_timeout=300.0,
                 max_stream_records=512, max_stream_payload_bytes=65536,
                 max_stream_total_bytes=2_000_000):
        self.max_streams = max_streams
        self.idle_timeout = idle_timeout
        self.streams = TcpStreamStore(
            max_records=max_stream_records,
            max_stream_bytes=max_stream_payload_bytes,
            max_total_bytes=max_stream_total_bytes,
        )
        self.reset()

    def reset(self):
        self._connections = OrderedDict()
        self._stream_number = 0
        self.streams.reset()

    def tcp_stream(self, stream_id):
        return self.streams.get(stream_id) if stream_id is not None else None

    def analyze(self, info, packet, length=None, flags_value=None):
        tcp = packet.getlayer(TCP)
        if tcp is None or info.protocol != "TCP":
            return
        # Climb from the segment to its own network header instead of scanning
        # the packet twice more for IP and IPv6.
        network = tcp.underlayer
        while network is not None and not isinstance(network, (IP, IPv6)):
            if not network.name.startswith("IPv6 Extension Header"):
                return
            network = network.underlayer
        if network is None:
            return
        # A tunneled inner header is not the one Scapy reports the address
        # from, and the lengths below would describe the wrong packet.
        outer = network.underlayer
        while outer is not None:
            if isinstance(outer, (IP, IPv6)):
                return
            outer = outer.underlayer
        if network.version == 4 and (network.frag or int(network.flags) & 1):
            return
        if not isinstance(packet, Padding) and packet.haslayer(IPv6ExtHdrFragment):
            return

        endpoints = ((info.source, info.src_port), (info.destination, info.dst_port))
        ordered = tuple(sorted(endpoints))
        vlans = tuple(layer.vlan for layer in packet.iterpayloads()
                      if isinstance(layer, Dot1Q))
        key = (network.version, vlans, ordered)
        index = 0 if endpoints[0] == ordered[0] else 1
        now = info.timestamp
        if flags_value is None:
            flags_value = int(tcp.flags)
        syn, fin, rst, ack = (bool(flags_value & bit) for bit in (2, 1, 4, 16))
        connection = self._connections.pop(key, None)
        if connection is not None:
            direction = connection.directions[index]
            new_syn = syn and not ack and (
                connection.reset_seen
                or all(side.fin for side in connection.directions)
                or (direction.syn_seq is not None and direction.syn_seq != tcp.seq)
                or (direction.syn_seq is None and direction.next_seq is not None)
            )
            if new_syn or now - connection.last_seen > self.idle_timeout:
                connection = None
        if connection is None:
            while self._connections:
                oldest = next(iter(self._connections.values()))
                if (len(self._connections) < self.max_streams
                        and now - oldest.last_seen <= self.idle_timeout):
                    break
                self._connections.popitem(last=False)
            connection = _Connection(self._stream_number, now)
            connection.record = self.streams.new(connection.stream, ordered, now)
            self._stream_number += 1
        connection.last_seen = max(connection.last_seen, now)
        self._connections[key] = connection
        info.tcp_stream = connection.stream
        record = connection.record
        side, peer = connection.directions[index], connection.directions[1 - index]

        # ``original`` holds exactly the bytes this header was dissected from,
        # minus the Ethernet tail Scapy files away as Padding - the same number
        # len(network) - len(padding) rebuilds the whole chain to reach.
        captured_network_length = len(network.original)
        if not captured_network_length:
            captured_network_length = len(network)
            padding = network.getlayer(Padding)
            if padding is not None:
                captured_network_length -= len(padding)
        declared_length = (network.len if network.version == 4
                           else 40 + network.plen if network.plen else None)
        if (info.wire_length > info.length
                or (declared_length and declared_length > captured_network_length)
                or (tcp.dataofs is not None and tcp.dataofs < 5)):
            info.tcp_analysis = ("TCP analysis skipped: truncated or malformed segment",)
            self._connections.pop(key)
            return

        if length is None:
            length = tcp_payload_length(tcp)
        seq = _unwrap(int(tcp.seq), side.next_seq)
        ack_number = _unwrap(int(tcp.ack), peer.next_seq) if ack else None
        consumed = length + int(syn) + int(fin)
        end = seq + consumed
        window = int(tcp.window)
        if record is not None:
            record.observe(index, syn, fin, rst, ack, info.number, now, bool(length))
        labels, notes = [], []

        def mark(label, explanation):
            labels.append(f"[{label}]")
            notes.append(explanation)

        probe = (length == 1 and not (syn or fin or rst)
                 and peer.window == 0 and seq == side.next_seq)
        keep_alive = (ack and not (syn or fin or rst) and length <= 1
                      and side.next_seq is not None and seq == side.next_seq - 1
                      and peer.window != 0 and window != 0
                      and (length == 0 or now - side.last_advance >= 1.0))
        keep_alive_ack = (ack and not (syn or fin or rst) and length == 0
                          and peer.keep_alive and ack_number == peer.next_seq
                          and seq == side.next_seq and window == side.window)
        if probe:
            mark("TCP ZeroWindowProbe", "One-byte probe while the peer advertises a zero window.")
        elif keep_alive:
            mark("TCP Keep-Alive", "Possible keep-alive: sequence is one before the next expected byte.")
        elif keep_alive_ack:
            mark("TCP Keep-Alive ACK", "Acknowledges the observed keep-alive without advancing the acknowledgment.")
        elif consumed and not rst:
            if side.next_seq is not None:
                if seq > side.next_seq:
                    mark("TCP Previous segment not captured",
                         f"Sequence gap: expected {side.next_seq % 2**32}, observed {tcp.seq}. "
                         "Missing capture data or packet reordering is possible.")
                elif any(seq < right and end > left for left, right in side.ranges):
                    mark("TCP Retransmission",
                         "Suspected retransmission: sequence space overlaps a previously captured segment. "
                         "Duplicate capture is also possible.")
                elif seq < side.next_seq:
                    mark("TCP Out-Of-Order",
                         "Earlier sequence space arrived after later data; it may fill a capture gap.")
            side.remember(seq, end)

        if ack and not (syn or rst):
            if peer.next_seq is not None and ack_number > peer.next_seq:
                mark("TCP ACKed unseen segment",
                     "Acknowledgment covers sequence space not observed in the opposite direction.")
            if (not labels and length == 0 and not fin and side.last_ack == ack_number
                    and side.last_ack_seq == seq and side.window == window
                    and window > 0 and peer.next_seq is not None
                    and ack_number < peer.next_seq):
                side.dup_acks += 1
                mark(f"TCP Dup ACK {side.last_ack_packet}#{side.dup_acks}",
                     "Repeated acknowledgment while observed data remains unacknowledged.")
            elif (not labels and length == 0 and not fin and side.last_ack == ack_number
                  and side.last_ack_seq == seq and side.window is not None
                  and side.window != window and window > 0):
                mark("TCP Window Update", "Receiver changed its advertised window without advancing the acknowledgment.")
            else:
                side.dup_acks = 0

        if window == 0 and not (syn or rst):
            mark("TCP ZeroWindow", "Sender advertises no receive buffer space; this does not prove packet loss.")

        if not probe and not keep_alive and not rst:
            if side.next_seq is None or (consumed and end > side.next_seq):
                side.next_seq = end
                side.last_advance = now
        if ack:
            if side.last_ack != ack_number:
                side.last_ack_packet = info.number
            side.last_ack, side.last_ack_seq = ack_number, seq
            peer.keep_alive = False
        if syn:
            side.syn_seq = int(tcp.seq)
        side.keep_alive = keep_alive
        side.fin = side.fin or fin
        side.window = window
        connection.reset_seen = connection.reset_seen or rst
        if length and record is not None:
            payload = tcp_payload_bytes(tcp, length)
            if payload:
                self.streams.add_payload(
                    record, index, seq + int(syn), payload, info.number, now
                )
        info.tcp_analysis = tuple(notes)
        if labels:
            info.info = " ".join(labels) + " " + info.info

"""Bounded TCP payload retention for Follow Stream.

Sequence numbers supplied by TCPAnalyzer are already unwrapped. Payload is
retained per observed sequence interval so retransmissions do not duplicate
bytes, while both record count and retained bytes remain bounded.
"""

from collections import OrderedDict
from dataclasses import dataclass, field, replace

MAX_CHUNKS_PER_DIRECTION = 2048


@dataclass(frozen=True, slots=True)
class TcpPayloadChunk:
    start: int
    end: int
    data: bytes
    packet_number: int
    timestamp: float


@dataclass(frozen=True, slots=True)
class TcpStreamSegment:
    direction: int
    data: bytes
    packet_number: int
    timestamp: float
    sequence_start: int
    relative_start: int
    missing_before: int


@dataclass(slots=True)
class TcpDirectionStream:
    chunks: list[TcpPayloadChunk] = field(default_factory=list)
    intervals: list[tuple[int, int]] = field(default_factory=list)
    payload_bytes: int = 0
    truncated: bool = False

    def add_chunk(self, chunk):
        for index in range(len(self.chunks) - 1, -1, -1):
            previous = self.chunks[index]
            if previous.end == chunk.start:
                self.chunks[index] = replace(
                    previous,
                    end=chunk.end,
                    data=previous.data + chunk.data,
                    packet_number=min(previous.packet_number, chunk.packet_number),
                    timestamp=min(previous.timestamp, chunk.timestamp),
                )
                return
            if chunk.end == previous.start:
                self.chunks[index] = replace(
                    chunk,
                    end=previous.end,
                    data=chunk.data + previous.data,
                    packet_number=min(previous.packet_number, chunk.packet_number),
                    timestamp=min(previous.timestamp, chunk.timestamp),
                )
                return
        self.chunks.append(chunk)

    def compact(self):
        if len(self.chunks) < MAX_CHUNKS_PER_DIRECTION // 2:
            return
        merged = []
        for chunk in sorted(self.chunks, key=lambda item: (item.start, item.packet_number)):
            if merged and merged[-1].end == chunk.start:
                previous = merged[-1]
                merged[-1] = replace(
                    previous,
                    end=chunk.end,
                    data=previous.data + chunk.data,
                    packet_number=min(previous.packet_number, chunk.packet_number),
                    timestamp=min(previous.timestamp, chunk.timestamp),
                )
            else:
                merged.append(chunk)
        self.chunks = merged

    def clear(self):
        self.chunks.clear()
        self.intervals.clear()
        self.payload_bytes = 0


def _add_interval(intervals, start, end):
    if start >= end:
        return intervals
    left, right = start, end
    merged = []
    inserted = False
    for current_start, current_end in intervals:
        if current_end < left:
            merged.append((current_start, current_end))
        elif current_start > right:
            if not inserted:
                merged.append((left, right))
                inserted = True
            merged.append((current_start, current_end))
        else:
            left = min(left, current_start)
            right = max(right, current_end)
    if not inserted:
        merged.append((left, right))
    return merged[-MAX_CHUNKS_PER_DIRECTION:]


def _uncovered_intervals(target, intervals):
    left, right = target
    pieces = []
    for current_start, current_end in intervals:
        if current_end <= left:
            continue
        if current_start >= right:
            break
        if current_start > left:
            pieces.append((left, min(current_start, right)))
        left = max(left, current_end)
        if left >= right:
            break
    if left < right:
        pieces.append((left, right))
    return pieces


@dataclass(slots=True)
class TcpStreamRecord:
    stream: int
    endpoints: tuple[tuple[str, str], tuple[str, str]]
    max_stream_bytes: int
    first_seen: float
    last_seen: float
    first_packet_number: int | None = None
    last_packet_number: int | None = None
    packet_count: int = 0
    payload_bytes: int = 0
    dropped_bytes: int = 0
    saw_syn: bool = False
    saw_syn_ack: bool = False
    client_direction: int | None = None
    fin_directions: set[int] = field(default_factory=set)
    reset_seen: bool = False
    truncated: bool = False
    discarded: bool = False
    directions: tuple[TcpDirectionStream, TcpDirectionStream] = field(
        default_factory=lambda: (TcpDirectionStream(), TcpDirectionStream())
    )

    @property
    def remaining_bytes(self):
        return max(0, self.max_stream_bytes - self.payload_bytes)

    @property
    def closed(self):
        return self.reset_seen or len(self.fin_directions) >= 2

    @property
    def state(self):
        if self.reset_seen:
            return "reset observed"
        if self.closed:
            return "closed"
        if self.saw_syn and self.saw_syn_ack:
            return "established"
        if self.saw_syn:
            return "SYN observed"
        if self.saw_syn_ack:
            return "SYN-ACK observed"
        return "midstream"

    def observe(self, index, syn, fin, rst, ack, packet_number, timestamp, has_data):
        if self.discarded:
            return
        self.first_seen = min(self.first_seen, timestamp)
        self.last_seen = max(self.last_seen, timestamp)
        if packet_number is not None:
            if self.first_packet_number is None:
                self.first_packet_number = packet_number
            self.last_packet_number = packet_number
            self.packet_count += 1
        if rst:
            self.reset_seen = True
        if fin:
            self.fin_directions.add(index)
        if syn and not ack:
            self.saw_syn = True
            self.client_direction = index
        elif syn and ack:
            self.saw_syn_ack = True
            if self.client_direction is None:
                self.client_direction = 1 - index
        elif has_data and self.client_direction is None:
            self.client_direction = index

    def uncovered_byte_count(self, index, start, length):
        if self.discarded or not length:
            return 0
        direction = self.directions[index]
        return sum(
            right - left
            for left, right in _uncovered_intervals((start, start + length), direction.intervals)
        )

    def add_payload(self, index, start, data, packet_number, timestamp, available_bytes):
        if self.discarded or not data:
            return 0
        direction = self.directions[index]
        available = min(available_bytes, self.remaining_bytes)
        if len(direction.chunks) >= MAX_CHUNKS_PER_DIRECTION:
            direction.compact()
        if len(direction.chunks) >= MAX_CHUNKS_PER_DIRECTION or available <= 0:
            self.mark_truncated(len(data), index)
            return 0

        pieces = _uncovered_intervals((start, start + len(data)), direction.intervals)
        if not pieces:
            return 0
        new_bytes = sum(right - left for left, right in pieces)
        available = min(available, new_bytes)
        stored = 0
        for piece_start, piece_end in pieces:
            if stored >= available:
                break
            piece_end = min(piece_end, piece_start + (available - stored))
            piece_start_offset = piece_start - start
            piece = data[piece_start_offset:piece_start_offset + (piece_end - piece_start)]
            direction.add_chunk(TcpPayloadChunk(
                piece_start, piece_end, piece, packet_number, timestamp
            ))
            direction.payload_bytes += len(piece)
            self.payload_bytes += len(piece)
            stored += len(piece)
            direction.intervals = _add_interval(direction.intervals, piece_start, piece_end)
        direction.compact()
        if stored < new_bytes:
            self.mark_truncated(new_bytes - stored, index)
        return stored

    def mark_truncated(self, dropped, index=None):
        if dropped:
            self.dropped_bytes += dropped
        self.truncated = True
        if index is not None:
            self.directions[index].truncated = True

    def clear_payload(self):
        self.dropped_bytes += self.payload_bytes
        for direction in self.directions:
            direction.clear()
            direction.truncated = True
        self.payload_bytes = 0
        self.truncated = True
        self.discarded = True

    def endpoint_labels(self):
        return tuple(f"{address}:{port}" for address, port in self.endpoints)

    def direction_label(self, index):
        client = self.client_direction
        if client is None:
            return "Endpoint A → Endpoint B" if index == 0 else "Endpoint B → Endpoint A"
        server = 1 - client
        return "Client → Server" if index == client else "Server → Client"

    def summary_text(self):
        endpoints = self.endpoint_labels()
        retained = f"{self.payload_bytes:,} bytes retained"
        if self.dropped_bytes:
            retained += f" · {self.dropped_bytes:,} bytes not retained"
        return (
            f"TCP stream {self.stream} · {endpoints[0]} ⇄ {endpoints[1]} · "
            f"{self.state} · {self.packet_count:,} analyzed packet"
            f"{'s' if self.packet_count != 1 else ''} · {retained}"
        )

    def segments(self):
        result = []
        for index, direction in enumerate(self.directions):
            if not direction.chunks:
                continue
            chunks = sorted(direction.chunks, key=lambda chunk: (chunk.start, chunk.packet_number))
            base = chunks[0].start
            expected = base
            for chunk in chunks:
                if chunk.end <= expected:
                    continue
                start = max(chunk.start, expected)
                offset = start - chunk.start
                missing = start - expected
                result.append(TcpStreamSegment(
                    direction=index,
                    data=chunk.data[offset:],
                    packet_number=chunk.packet_number,
                    timestamp=chunk.timestamp,
                    sequence_start=start,
                    relative_start=start - base,
                    missing_before=missing,
                ))
                expected = chunk.end
        return sorted(result, key=lambda segment: (
            segment.packet_number, segment.timestamp, segment.sequence_start
        ))


class TcpStreamStore:
    def __init__(self, max_records=512, max_stream_bytes=65536, max_total_bytes=2_000_000):
        self.max_records = max(1, max_records)
        self.max_stream_bytes = max(0, max_stream_bytes)
        self.max_total_bytes = max(0, max_total_bytes)
        self.reset()

    def reset(self):
        self.records = OrderedDict()
        self.total_bytes = 0

    def new(self, stream, endpoints, timestamp):
        existing = self.records.pop(stream, None)
        if existing is not None:
            self._release(existing)
        record = TcpStreamRecord(stream, tuple(endpoints), self.max_stream_bytes, timestamp, timestamp)
        self.records[stream] = record
        self._enforce_record_count()
        return record

    def get(self, stream):
        return self.records.get(stream)

    def values(self):
        return list(self.records.values())

    @property
    def remaining_bytes(self):
        return max(0, self.max_total_bytes - self.total_bytes)

    def add_payload(self, record, index, start, data, packet_number, timestamp):
        if record is None or record.discarded or not data:
            return 0
        needed = record.uncovered_byte_count(index, start, len(data))
        if not needed:
            return 0
        self._make_room(record, min(needed, record.remaining_bytes))
        available = min(self.remaining_bytes, record.remaining_bytes)
        stored = record.add_payload(index, start, data, packet_number, timestamp, available)
        self.total_bytes += stored
        self._enforce_payload(record)
        return stored

    def _make_room(self, protected, needed):
        while self.remaining_bytes < needed:
            victim = next(
                (record for record in self.records.values() if record.stream != protected.stream),
                None,
            )
            if victim is None:
                return
            self.records.pop(victim.stream, None)
            self._release(victim)

    def _enforce_record_count(self):
        while len(self.records) > self.max_records:
            _, oldest = self.records.popitem(last=False)
            self._release(oldest)

    def _enforce_payload(self, protected):
        while self.total_bytes > self.max_total_bytes:
            victim = next(
                (record for record in self.records.values() if record.stream != protected.stream),
                None,
            )
            if victim is None:
                break
            self.records.pop(victim.stream, None)
            self._release(victim)

    def _release(self, record):
        self.total_bytes -= record.payload_bytes
        record.clear_payload()

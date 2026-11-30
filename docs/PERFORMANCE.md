# Performance and responsiveness report

What was measured, what was changed, what was deliberately left alone, and how
to re-run the numbers. Scope: the capture→parse→display path and the table's
redraw cost. Other uncommitted work in the tree (interface enumeration,
exporters, security detectors) is not part of this pass.

## How the numbers were produced

- Single machine, single session: Windows 11 x64, CPython 3.14.6, Scapy 2.7.0,
  Flet 0.86.3.
- Corpus: 4,000 frames of `Ether / IP / TCP[PA] / Raw`, payload 20-320 bytes,
  each re-dissected from wire bytes so the layers carry a real `original`
  exactly like a live capture.
- Every figure is the best of 5 runs after a warm-up run.
- "Before" is `git archive` of `HEAD` extracted to a separate directory and the
  same script run against it in the same session, so both columns come from one
  machine in one thermal state.

| | before | after | |
|---|---|---|---|
| Scapy dissection (the floor, not our code) | 150.3 µs/pkt | 151.4 µs/pkt | — |
| `parse_packet` | 70.8 µs/pkt | **39.1 µs/pkt** | −45 % |
| `parse_packet` + TCP stream analysis | 136.9 µs/pkt | **80.7 µs/pkt** | −41 % |
| Capture throughput ceiling | 7,303 pkt/s | **12,390 pkt/s** | +70 % |
| Interpreter calls per 4,000 packets | 3,074,789 | 1,694,795 | −45 % |
| Layer re-serializations per packet | 5 | **0** | — |
| Layer-chain walks per packet | 37 | 13 | −65 % |
| Redrawing the 500-row table | 142.7 ms | **12.6 ms** | −91 % |
| Repainting rows when a row is clicked | 9.44 ms | **0.032 ms** | −99.7 % |
| A click, end to end | ≈13.4 ms | **≈4.0 ms** | −70 % |
| Pressing Apply again over a 50,000-packet store | ≈222 ms | **19.8 ms** | −91 % |

The two ceilings matter differently. Capture throughput decides whether packets
are dropped while the UI catches up; the table cost decides how long a button
feels dead after it is pressed.

## Cause 1: measuring a layer rebuilt it

`len(layer)` is not a size lookup in Scapy. `Packet.__len__` calls `__bytes__`,
which calls `build()` — the layer and everything under it are re-serialized to
answer "how long is this". A 1,400-byte segment did that five times per packet
(`capture/parser.py` and `capture/tcp_analysis.py` both asked for lengths).

The captured bytes are already in `layer.original`: IP and IPv6 cut their
declared length off the frame before dissecting, so the Ethernet minimum-frame
padding lands *below* the segment, never inside it. Payload length is therefore
`len(tcp.original) - dataofs*4` — see `capture/tcp_analysis.py:16-32`, and the
same reasoning for UDP at `capture/tcp_analysis.py:47-52`.

One exception, and it is the reason the fallback stays: when a segment has no
payload at all, Scapy attaches the Ethernet padding as the segment's own
`payload`, so `len(tcp.payload)` reports padding as data. A hand-built packet
has no `original` to measure, and that path still uses the layer payload minus
`Padding`.

## Cause 2: asking the same question twice

`packet.haslayer(X)` walks the whole chain, and `packet[X]` walks it again. The
parser and protocol detector together did 37 walks per packet to answer about
five questions. Each layer is now fetched once into a local and read from the
object: `capture/parser.py:86-135`, and the port tests in
`capture/protocols.py:79-98` are evaluated before the `haslayer` half so a
port match no longer costs a chain walk either.

`TCPAnalyzer.analyze` used to climb the packet twice more looking for the
network header. It now walks up from the segment it was handed
(`capture/tcp_analysis.py:140-155`), which also rejects a tunneled inner header
explicitly instead of accidentally analysing the wrong address pair.

## Cause 3: per-field and per-packet repetition

`tcp_summary` read `tcp.flags` eleven times, and each read of a Scapy field
searches the layer's field list and converts the result again
(`capture/tcp_analysis.py:55-66`); the flags value is now computed once per
packet and passed through the parse and analysis path together with the payload
length. `int(tcp.window)` was read four times in the analyzer, now once.

`strftime` cost about as much as assembling the rest of a `PacketInfo`, and a
busy link puts thousands of frames in the same wall-clock second, so the
`HH:MM:SS` label is cached per second (`capture/parser.py:27-55`). The cache is
bounded and cleared at 4,096 entries, and `math.floor` is used because
`int()` would name the second *after* a pre-1970 timestamp.

## Cause 4: the table redrew everything it already had

Two separate mistakes, both in `core/application.py`:

- **Rebuilding rows.** `_render_packet_list` assigned a fresh list comprehension
  of 500 `create_packet_row` calls. Applying a filter, stopping a capture, and
  opening a file all went through it, each blocking the event loop for the whole
  ~143 ms. It now refills the rows that exist and only builds the difference:
  ~285 µs to build a row against ~25 µs to refill one (`core/application.py:397-421`).
  The filter path is where this shows: applying a display filter over a
  50,000-packet store used to cost the same ~222 ms every time, because every
  apply rebuilt all 500 visible rows; a repeat apply is now 19.8 ms and only the
  first one after a clear still pays for building.
- **Repainting rows that did not change.** Selecting a packet looped over all
  500 rows and re-ran their paint, constructing a `Border` with four
  `BorderSide`s per row to work out that two of them changed. Flet's property
  setter short-circuits an unchanged value, so the wire payload was never the
  problem — measured after a sweep, 2 rows and 4 properties were dirty — the
  cost was 9.44 ms of Python per click before `page.update()` had even started.
  Only the row losing the highlight and the one gaining it can change, and those
  are the two now touched: 0.032 ms (`core/application.py:423-431`).

## Considered and rejected

- **Backing off the 150 ms flush tick when idle.** An idle tick costs 12.5 µs —
  0.008 % of a core — while a back-off would delay the first packets after Start
  by up to 400 ms. That trades a cost nobody feels for a delay everybody feels.
- **Caching a compiled display-filter predicate.** A repeat Apply over a
  50,000-packet store is now 19.8 ms in total, and the scan is only part of it,
  so a predicate cache could shave a few milliseconds at best — and it would
  defeat the test that patches `core.application.matches_filter` to observe
  filtering.
- **Raising `MAX_ROWS_PER_FLUSH`.** More rows per tick is more blocked time per
  tick; it makes input lag worse, which is the opposite of the request.
- **Moving parse + analysis to a worker thread.** Under the GIL the worker would
  simply block on interpreter lock instead of on the socket, and the queue in
  front of it is another unbounded-memory risk on a busy link.
- **Virtualizing the Follow TCP Stream dialog.** See below; the fix is real but
  it restructures a heavily-tested view for a one-time cost, so it was measured
  and left.

## One deliberate behaviour change

UDP `Len=` in the Info column no longer counts Ethernet minimum-frame padding.
A 5-byte datagram padded to the 64-byte frame minimum used to report `Len=45`;
it now reports `Len=2`, matching the datagram's own length field and Wireshark.
TCP `Len=` is unchanged.

## Testing

`uv run python -m unittest discover -s tools -t .` — 188 tests, all passing.

Equivalence was checked before trusting the measurements, by running the old and
new parse paths side by side over 130 field groups: 51 crafted frames (TCP flag
and sequence states, padded frames, truncated frames, fragments, IPv6 extension
headers, DNS, mDNS, DHCP by port, HTTP, TLS with SNI, SSH, QUIC, NTP, SMB, ICMP
carrying a quoted inner header, ARP, VLAN, PPP, PPPoE, 1-byte garbage), a pcap
round-trip, and a 10-step conversation with a retransmission compared on stream
numbering, annotations, reassembled segments and the stream summary. Zero
mismatches.

New permanent tests, so these costs cannot come back quietly:

- `tools/test_parse_lengths.py`
  - payload length against an independent count from the IP total-length and the
    two header lengths, for 0/1/7/60/61/512/1448-byte payloads and for TCP
    options;
  - link padding excluded from TCP and UDP payload, including the case that
    broke first: a bare SYN padded to the frame minimum must report `Len=0`;
  - the hand-built fallback where there are no captured bytes to measure;
  - `_clock_time` against `strftime`, the cached-second case, pre-epoch
    rounding, and unusable timestamps;
  - a bound on chain walks per parse (`len(asked) <= 7`) and an assertion that a
    parse triggers **zero** `Packet.build` calls;
  - a tunneled inner segment gets no stream and no annotation.
- `tools/test_ui_layout.py::PacketListReuseTests`
  - a shorter list keeps the same control objects, a longer one appends;
  - re-applying the same packet list leaves every row clean (`_dirty == {}`), so
    nothing goes back to the Flutter side;
  - two clicks dirty exactly the deselected and selected rows;
  - selecting a packet that has left the table is a no-op.

## Where the time still goes

- **Scapy dissection, 150 µs/pkt** — now 65 % of the per-packet cost and bigger
  than everything we control. Reducing it means not using Scapy's dissector,
  which is not a trade worth making for this app.
- **First paint of a full window, ~143 ms** — building 500 rows the first time is
  unavoidable; later refreshes of the same rows cost 12.6 ms. A capture that
  starts empty still pays it once when the window fills.
- **Follow TCP Stream: 191 ms** to build 353 message blocks, 292 ms for the whole
  dialog over a 2,000-packet stream (3.2 ms for a 6-packet stream). Roughly half
  of that is Flet's property machinery — ~1,200 descriptor writes per block.
  Cutting it means either dropping the per-block column captions or loading
  blocks as the list scrolls; both change a view the tests pin down, for a cost
  paid once per dialog rather than per packet.

## Reproducing

```powershell
uv run python -m unittest discover -s tools -t .
```

The figures above came from throwaway harnesses under `_bench*.py`, deleted once
the numbers were recorded; the assertions they justified are in
`tools/test_parse_lengths.py`, which is the part that should stay in the repo.

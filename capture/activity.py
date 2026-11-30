"""Per-adapter traffic rates for the interface list.

Wireshark animates a bar next to every adapter that is seeing frames. The
numbers come from the operating system's own adapter counters instead of a
capture handle: the kernel has already counted every frame it delivered, so a
meter can move for all adapters at once, before any capture starts, and
without needing Npcap or administrator rights.
"""

import time
from collections import deque

import psutil

# Newest reading sits at the right end of the bar graph.
HISTORY = 8

# Scapy prefixes the adapter GUID with the Windows device path.
_DEVICE_PREFIX = "\\Device\\NPF_"


class AdapterTraffic:
    """Turns adapter packet counters into packets-per-second readings."""

    def __init__(self, history=HISTORY):
        self._history_length = history
        self._counters = None
        self._taken_at = None
        self._history = {}

    # ------------------------------------------------------------------
    def sample(self, interfaces):
        """Return ``{interface name: packets per second}`` since last call.

        The first call only stores a baseline: with nothing to subtract there
        is no rate, and guessing one would animate every adapter once at
        startup, including the silent ones.
        """
        counters = _packets_received()
        now = time.monotonic()
        elapsed = 0.0 if self._taken_at is None else now - self._taken_at
        previous, self._counters, self._taken_at = self._counters, counters, now

        rates = {}
        for interface in interfaces:
            name = interface["name"]
            total = _lookup(counters, interface)
            before = _lookup(previous, interface) if previous else None
            if not elapsed or total is None or before is None or total < before:
                # No pair of readings yet, or the counter restarted with the
                # adapter: report silence rather than a made-up rate.
                rate = 0.0
            else:
                rate = (total - before) / elapsed
            rates[name] = rate
            history = self._history.setdefault(
                name, deque(maxlen=self._history_length)
            )
            history.append(rate)
        return rates

    # ------------------------------------------------------------------
    def history(self, name):
        """Recent rates for one adapter, oldest first."""
        return list(self._history.get(name, ()))


# ----------------------------------------------------------------------
def _packets_received():
    try:
        counters = psutil.net_io_counters(pernic=True)
    except Exception:
        return {}
    return {
        name: stats.packets_recv
        for name, stats in counters.items()
        if stats is not None
    }


def _lookup(counters, interface):
    """Find an adapter's counter even when the two tools name it differently.

    Scapy usually reports the Windows adapter alias, which is what psutil keys
    on, but for some adapters it reports the device path instead.
    """
    if not counters:
        return None
    for candidate in _candidates(interface):
        if candidate in counters:
            return counters[candidate]
    return None


def _candidates(interface):
    name = interface["name"]
    yield name
    if name.startswith(_DEVICE_PREFIX):
        # "\Device\NPF_{GUID}" is the same adapter as psutil's "{GUID}".
        yield name[len(_DEVICE_PREFIX):]
    description = interface.get("description")
    if description:
        yield description

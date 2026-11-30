"""The adapters the user is allowed to capture from.

``get_interfaces()`` returns the list for the UI, most promising adapter
first. ``capture_backend_status()`` explains in plain English why that list
can be empty, which otherwise looks exactly like "this machine has no network".

The candidates come from ``conf.ifaces``, which mirrors libpcap's own device
list whenever a capture driver is loaded. Windows reports far more adapters
than Npcap can open - filter-driver copies of each card, Bluetooth PAN,
tunnel pseudo-adapters - and offering one of those means Start fails with
``Interface '...' not found !`` after the user has already committed to it.
"""

# Adapters that carry no traffic worth studying, or duplicate another
# adapter's packets back to us.
_BLOCKED_KEYWORDS = (
    "npcap loopback",
    "npcap packet driver",
    "wan miniport",
    "miniport",
    "virtual",
    "vmware",
    "virtualbox",
    "hyper-v",
    "loopback",
    "filter",
    "qos",
    "wfp",
    "teredo",
    "6to4",
    "ip-https",
    "isatap",
    "kernel",
    "pseudo-interface",
)

# libpcap's PCAP_IF_CONNECTION_STATUS_DISCONNECTED, which Scapy renders as
# this name inside ``NetworkInterface.flags``.
_DISCONNECTED = "DISCONNECTED"

# Automatic private addressing (RFC 3927): the adapter never got an answer
# from a DHCP server, so nothing is routed through it.
_LINK_LOCAL_PREFIX = "169.254."

_NO_DRIVER = (
    "Npcap does not seem to be installed. Download it from npcap.com, "
    "install it, and restart SniffX."
)
_NO_OPENABLE = (
    "Npcap is installed but offers SniffX no adapter it can capture from. "
    "Npcap was probably installed with \"Restrict Npcap driver's access to "
    "Administrators only\"; restart SniffX from a terminal running as "
    "administrator."
)


def get_interfaces():
    """Return ``{"name", "description"}`` per capture-capable adapter."""
    try:
        adapters, _, _ = _scan()
    except Exception:
        # No capture backend: capture_backend_status() says why.
        return []

    return [
        {"name": adapter["name"], "description": adapter["description"]}
        for adapter in adapters
    ]


def capture_backend_status(interfaces=None):
    """Return a plain-English reason capturing is impossible, or ``None``.

    Npcap is a driver the user installs separately, and Windows keeps
    reporting its adapters without it. That is why this question goes to
    libpcap: with no capture driver loaded there is nothing to open, and
    every Windows adapter name would be a promise the app cannot keep.
    """
    if interfaces is None:
        interfaces = get_interfaces()
    if interfaces:
        return None

    try:
        _, devices, has_driver = _scan()
    except Exception:
        return _NO_DRIVER

    if not has_driver:
        return _NO_DRIVER
    if not devices:
        return _NO_OPENABLE
    return (
        f"Npcap can capture from {len(devices)} adapter(s) but SniffX skips "
        "all of them (virtual, loopback, filter and tunnel adapters are "
        "excluded)."
    )


def _scan():
    """Return ``(usable adapters, every device, whether a driver answered)``."""
    devices, has_driver = _devices()
    if not has_driver:
        # Scapy falls back to the Windows adapter list when no capture
        # driver loads, so these names look real and cannot be opened.
        return [], devices, has_driver

    adapters = []
    seen = set()
    for device in devices:
        name = device["name"]
        if not name or name in seen or _is_blocked(name, device["description"]):
            continue
        seen.add(name)
        adapters.append(device)

    # list.sort is stable, so adapters of equal promise keep libpcap's order.
    adapters.sort(key=_preference)
    return adapters, devices, has_driver


def _devices():
    """Every adapter libpcap reports, flattened into plain dictionaries.

    Importing the Windows arch module is what makes Scapy load Npcap and fill
    ``conf.ifaces`` from ``pcap_findalldevs``. With no Npcap the same call
    still returns the Windows adapters, so ``conf.use_pcap`` is the only
    honest way to tell "nothing to capture" apart from "no capture driver".
    """
    import scapy.arch.windows  # noqa: F401
    from scapy.config import conf

    devices = [
        {
            "name": iface.name or "",
            "description": iface.description or iface.name or "",
            "ip": iface.ip or "",
            "connected": _DISCONNECTED not in getattr(iface, "flags", ""),
        }
        for iface in conf.ifaces.values()
    ]
    return devices, bool(conf.use_pcap)


def _preference(adapter):
    """Sort key: the adapter carrying traffic first, dead ones last.

    libpcap's order starts with WAN Miniports and leaves the interface that
    actually has a default route somewhere in the middle. Selecting the first
    row then looks like broken capture, because a disconnected adapter hands
    Npcap an empty queue and the table never fills.
    """
    if not adapter["connected"]:
        return 3
    if adapter["ip"] and not adapter["ip"].startswith(_LINK_LOCAL_PREFIX):
        return 0
    if adapter["ip"]:
        return 1
    return 2


def _is_blocked(name, description):
    text = f"{name} {description}".lower()
    return any(keyword in text for keyword in _BLOCKED_KEYWORDS)

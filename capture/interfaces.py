"""The adapters the user is allowed to capture from.

``get_interfaces()`` returns the list for the UI. ``capture_backend_status()``
explains in plain English why that list can be empty, which otherwise looks
exactly like "this machine has no network".
"""

# Adapters that carry no traffic worth studying, or duplicate another
# adapter's packets back to us.
_BLOCKED_KEYWORDS = (
    "npcap loopback",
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
    "kernel",
    "pseudo-interface",
)


def get_interfaces():
    try:
        adapters = _adapters()
    except Exception:
        # No capture backend: capture_backend_status() says why.
        return []

    interfaces = []
    seen = set()
    for adapter in adapters:
        name = adapter.get("name") or ""
        description = adapter.get("description") or ""
        if not name or name in seen or _is_blocked(name, description):
            continue
        seen.add(name)
        interfaces.append({
            "name": name,
            "description": description or name,
        })

    return interfaces


def capture_backend_status(interfaces=None):
    """Return a plain-English reason capturing is impossible, or ``None``.

    Npcap is a driver the user installs separately. Windows still reports
    network adapters without it, so an empty capture needs its own message
    instead of looking like a broken network card.
    """
    try:
        adapters = _adapters()
    except Exception:
        return (
            "Npcap does not seem to be installed. Download it from npcap.com, "
            "install it, and restart sniffX."
        )

    if interfaces is None:
        interfaces = get_interfaces()

    if interfaces:
        return None
    if adapters:
        return (
            f"Windows reports {len(adapters)} network adapter(s) but none of "
            "them are ones sniffX captures from (virtual and loopback adapters "
            "are skipped)."
        )
    return "No network adapter was found. Check that a network is connected."


def _adapters():
    from scapy.arch.windows import get_windows_if_list

    return get_windows_if_list()


def _is_blocked(name, description):
    text = f"{name} {description}".lower()
    return any(keyword in text for keyword in _BLOCKED_KEYWORDS)

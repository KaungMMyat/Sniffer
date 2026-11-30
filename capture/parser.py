import math
import time
from datetime import datetime

from scapy.config import conf
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from capture.protocols import detect_application
from capture.tcp_analysis import (
    tcp_payload_length,
    tcp_summary,
    udp_payload_length,
)
from models.packet_info import PacketInfo

_ICMP_LABELS = {
    0: "Echo reply",
    3: "Destination unreachable",
    5: "Redirect",
    8: "Echo request",
    11: "Time exceeded",
}


# strftime costs about as much as assembling the rest of a PacketInfo, and a
# busy link puts thousands of frames inside the same wall-clock second.
_second_labels = {}


def _clock_time(seconds):
    """Return a HH:MM:SS label for an epoch value that may be nonsense.

    Capture files can carry timestamps far outside what a local clock can
    represent, and Windows raises on those. A bad timestamp is a display
    problem, not a reason to throw the frame away.
    """
    try:
        # floor, not int: strftime rounds an epoch down to its second, and
        # pre-1970 timestamps sit below a negative value, not above it.
        key = math.floor(seconds)
    except (TypeError, ValueError, OverflowError):
        return "--:--:--"
    label = _second_labels.get(key)
    if label is not None:
        return label
    try:
        label = datetime.fromtimestamp(key).strftime("%H:%M:%S")
    except (OSError, OverflowError, ValueError):
        label = "--:--:--"
    if len(_second_labels) > 4096:
        _second_labels.clear()
    _second_labels[key] = label
    return label


def parse_packet(packet, number, timestamp=None, analyzer=None):

    try:
        captured_at = float(
            timestamp if timestamp is not None
            else getattr(packet, "time", time.time())
        )
    except (TypeError, ValueError, OverflowError):
        captured_at = time.time()
    frame = getattr(packet, "original", b"") or bytes(packet)

    source = ""
    destination = ""

    mac_source = ""
    mac_destination = ""

    src_port = ""
    dst_port = ""
    tcp_flags = ""
    tcp = None
    payload_length = 0
    icmp_type = -1

    protocol = packet.lastlayer().name
    app_protocol = ""
    info = ""

    # One lookup per layer, then read the fields off the object. haslayer()
    # followed by packet[] walks the chain twice for every protocol asked
    # about, which used to cost more than Scapy's own dissection.
    ether = packet.getlayer(Ether)
    ip = packet.getlayer(IP)
    ipv6 = arp = None
    if ip is None:
        ipv6 = packet.getlayer(IPv6)
        if ipv6 is None:
            arp = packet.getlayer(ARP)

    # -------------------------
    # Ethernet Layer
    # -------------------------

    if ether is not None:
        mac_source = ether.src
        mac_destination = ether.dst

    # -------------------------
    # IPv4 / IPv6 / ARP
    # -------------------------

    if ip is not None:
        source = ip.src
        destination = ip.dst

        protocol = "IPv4"

    elif ipv6 is not None:
        source = ipv6.src
        destination = ipv6.dst

        protocol = "IPv6"

    elif arp is not None:
        source = arp.psrc
        destination = arp.pdst

        protocol = "ARP"
        info = (f"Who has {arp.pdst}? Tell {arp.psrc}" if arp.op == 1 else
                f"{arp.psrc} is at {arp.hwsrc}" if arp.op == 2 else f"ARP operation {arp.op}")

    # -------------------------
    # TCP
    # -------------------------

    tcp = packet.getlayer(TCP)
    if tcp is not None:
        src_port = str(tcp.sport)
        dst_port = str(tcp.dport)
        flags_value = int(tcp.flags)
        tcp_flags = str(tcp.flags)
        payload_length = tcp_payload_length(tcp)

        protocol = "TCP"

        info = tcp_summary(tcp, payload_length, flags_value)

    # -------------------------
    # UDP
    # -------------------------

    else:
        udp = packet.getlayer(UDP)
        if udp is not None:
            src_port = str(udp.sport)
            dst_port = str(udp.dport)

            protocol = "UDP"

            info = f"{src_port} → {dst_port} Len={udp_payload_length(udp)}"

        # -------------------------
        # ICMP
        # -------------------------

        else:
            icmp = packet.getlayer(ICMP)
            if icmp is not None:
                protocol = "ICMP"
                icmp_type = int(icmp.type)
                info = _ICMP_LABELS.get(icmp_type, f"Type {icmp_type}")

    # -------------------------
    # Application layer
    # -------------------------

    if protocol != "TCP" or payload_length:
        app_protocol, app_info = detect_application(
            packet, protocol, src_port, dst_port
        )
        if app_protocol:
            info = f"{info} · {app_info or app_protocol}"

    result = PacketInfo(
        number=number,
        time=_clock_time(captured_at),
        timestamp=captured_at,
        source=source,
        destination=destination,
        protocol=protocol,
        app_protocol=app_protocol,
        length=len(frame),
        raw_frame=frame,
        link_type=conf.l2types.layer2num.get(type(packet)),
        wire_length=int(getattr(packet, "wirelen", None) or len(frame)),
        mac_source=mac_source,
        mac_destination=mac_destination,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        icmp_type=icmp_type,
        info=info,
    )
    if analyzer is not None and tcp is not None:
        analyzer.analyze(result, packet, payload_length, flags_value)
    return result

"""The only module that uses Scapy. It turns a capture file into plain Python data.

Keep it thin, and import Scapy nowhere else, so that it can be swapped: see D-028 in DECISIONS.md.
"""

import logging
import struct
from dataclasses import dataclass, field

logging.getLogger("scapy").setLevel(logging.ERROR)  # it warns about unusual packets on stderr

from scapy.contrib.ikev2 import (
    IKEv2,
    IKEv2_Notify,
    IKEv2_Proposal,
    IKEv2_SA,
    IKEv2_VendorID,
)
from scapy.error import Scapy_Exception
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.ipsec import ESP
from scapy.utils import PcapReader


class CaptureFileError(Exception):
    """The file is not a readable capture."""


# --- Packets ---

UNREADABLE = "unreadable"  # a packet that looks like UDP or ESP but is damaged


@dataclass
class Frame:
    time: float
    src: str
    dst: str
    ports: tuple | None  # (source, destination) for UDP, None for ESP directly in IP
    size: int  # the real size of the content, also if the capture cut the packet short
    data: bytes


def find_addresses(layer):
    """Return the IP layer that carries this layer."""
    while layer is not None and not isinstance(layer, (IP, IPv6)):
        layer = layer.underlayer
    return layer


def read_frame(packet, udp_ports):
    if UDP in packet:
        udp = packet[UDP]
        if not {udp.sport, udp.dport} & udp_ports:
            return None
        ip = find_addresses(udp)
        ports, size, data = (udp.sport, udp.dport), udp.len - 8, udp.payload.original
    elif ESP in packet:
        ip = find_addresses(packet[ESP])
        size = ip.len - ip.ihl * 4 if isinstance(ip, IP) else ip.plen
        ports, data = None, packet[ESP].original
    else:
        return None
    return Frame(float(packet.time), ip.src, ip.dst, ports, size, data)


def read_frames(path, udp_ports):
    """Yield one item for every packet in the file, in order.

    It is a Frame for ESP and for UDP on one of these ports, None for other traffic, and
    UNREADABLE for a damaged packet.
    """
    try:
        with PcapReader(str(path)) as packets:
            for packet in packets:
                try:
                    frame = read_frame(packet, udp_ports)
                except (ValueError, TypeError, AttributeError, struct.error):
                    frame = UNREADABLE
                yield frame
    except (Scapy_Exception, OSError, EOFError, struct.error) as error:
        raise CaptureFileError(f"cannot read {path} as a capture: {error}") from error


# --- Payloads of an unencrypted IKEv2 message ---


@dataclass
class Transform:
    type: int
    id: int
    key_bits: int | None
    raw: str


@dataclass
class Payload:
    type: int
    raw: str  # the bytes as hex, without the payloads that follow
    proposals: list = field(default_factory=list)  # SA: list of (number, [Transform])
    notify_type: int | None = None
    vendor_id: bytes | None = None


def raw_bytes(layer):
    return layer.original[: layer.length].hex()


def read_proposals(sa):
    proposals = []
    for proposal in sa.prop:
        while isinstance(proposal, IKEv2_Proposal):
            transforms = []
            layer = proposal.trans
            layer = layer[0] if isinstance(layer, list) and layer else layer
            while layer and hasattr(layer, "transform_type"):
                key_bits = getattr(layer, "key_length", None) or None
                transforms.append(
                    Transform(layer.transform_type, layer.transform_id, key_bits, raw_bytes(layer))
                )
                layer = layer.payload
            proposals.append((proposal.proposal, transforms))
            proposal = proposal.payload
    return proposals


def read_payloads(data):
    """Return the payloads of an IKEv2 message, given the bytes of the whole message."""
    header = IKEv2(data)
    kind, layer = header.next_payload, header.payload
    found = []
    while layer and kind:
        length = getattr(layer, "length", None)
        payload = Payload(kind, raw_bytes(layer) if length else layer.original.hex())
        if isinstance(layer, IKEv2_SA):
            payload.proposals = read_proposals(layer)
        elif isinstance(layer, IKEv2_Notify):
            payload.notify_type = layer.type
        elif isinstance(layer, IKEv2_VendorID):
            payload.vendor_id = bytes(layer.vendorID)
        found.append(payload)
        kind, layer = getattr(layer, "next_payload", 0), layer.payload
    return found

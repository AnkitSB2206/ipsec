#!/usr/bin/env python3
"""Read a packet capture and print what it reveals about an IPsec VPN, as JSON. No keys needed.

Example (run from the repo root):
    python3 -m analyzer.parser capture.pcap

The output has one entry per tunnel (a pair of addresses). Every fact in it has:
    label       "verified": read directly from the packets
                "inferred": a conclusion from indirect evidence, with a confidence below 1
                "not-determinable": the capture does not contain enough to say
    value       the fact itself (null if not determinable)
    confidence  1.0 for verified, lower for inferred, null for not determinable
    evidence    packet numbers (as in Wireshark), the field, and its raw value
    note        an explanation, where one is needed

IKE_AUTH and everything after it is encrypted. What is inside (ESP cipher, mode, identities) is
always reported as not determinable, never guessed.
"""

import argparse
import hashlib
import itertools
import json
import logging
import statistics
import struct
import sys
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

SCHEMA_VERSION = "0.1"

VERIFIED = "verified"
INFERRED = "inferred"
NOT_DETERMINABLE = "not-determinable"

# IKE exchange types and payload types (RFC 7296)
IKE_SA_INIT, IKE_AUTH, CREATE_CHILD_SA = 34, 35, 36
PAYLOAD_SA, PAYLOAD_NOTIFY, PAYLOAD_SK, PAYLOAD_SKF = 33, 41, 46, 53
NAT_DETECTION = {16388: "NAT_DETECTION_SOURCE_IP", 16389: "NAT_DETECTION_DESTINATION_IP"}
LAST_ERROR_NOTIFY = 16383  # notify types up to this number are errors

# Transform numbers from the IANA registry "IKEv2 Parameters"
TRANSFORM_TYPES = {1: "encryption", 2: "prf", 3: "integrity", 4: "dh_group"}
ENCRYPTION = {
    2: "DES", 3: "3DES", 11: "NULL", 12: "AES-CBC", 13: "AES-CTR", 14: "AES-CCM-8",
    15: "AES-CCM-12", 16: "AES-CCM-16", 18: "AES-GCM-8", 19: "AES-GCM-12", 20: "AES-GCM-16",
    23: "CAMELLIA-CBC", 28: "CHACHA20-POLY1305",
}  # fmt: skip
AEAD = {14, 15, 16, 18, 19, 20, 28}  # ciphers with integrity built in
PRF = {
    1: "HMAC-MD5", 2: "HMAC-SHA1", 4: "AES128-XCBC", 5: "HMAC-SHA2-256", 6: "HMAC-SHA2-384",
    7: "HMAC-SHA2-512", 8: "AES128-CMAC",
}  # fmt: skip
INTEGRITY = {
    0: "NONE", 1: "HMAC-MD5-96", 2: "HMAC-SHA1-96", 5: "AES-XCBC-96", 8: "AES-CMAC-96",
    12: "HMAC-SHA2-256-128", 13: "HMAC-SHA2-384-192", 14: "HMAC-SHA2-512-256",
}  # fmt: skip
DH_GROUPS = {
    1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 14: "MODP-2048", 15: "MODP-3072",
    16: "MODP-4096", 17: "MODP-6144", 18: "MODP-8192", 19: "ECP-256", 20: "ECP-384",
    21: "ECP-521", 22: "MODP-1024-160", 23: "MODP-2048-224", 24: "MODP-2048-256", 25: "ECP-192",
    26: "ECP-224", 27: "BRAINPOOL-224", 28: "BRAINPOOL-256", 29: "BRAINPOOL-384",
    30: "BRAINPOOL-512", 31: "CURVE25519", 32: "CURVE448", 35: "ML-KEM-512", 36: "ML-KEM-768",
    37: "ML-KEM-1024",
}  # fmt: skip
NAMES = {"encryption": ENCRYPTION, "prf": PRF, "integrity": INTEGRITY, "dh_group": DH_GROUPS}

KNOWN_VENDOR_IDS = {hashlib.md5(b"strongSwan", usedforsecurity=False).digest(): "strongSwan"}

# Sizes in bytes of the child rekey messages, measured in our testbed: see D-026 in DECISIONS.md.
PFS_OFF_MAX = 224  # the largest message seen with PFS off
PFS_ON_MIN = 272  # the smallest message seen with PFS on
PFS_MEASURED = [(192, 224), (272, 304), (464, 496)]
# Sizes in between are not decided. IPv6 without PFS and curve25519 with PFS both give 256 and 240
# bytes, so size alone cannot tell them apart: see D-027.
# 18 of 18 test captures were told apart correctly. That supports about (18 + 1) / (18 + 2).
PFS_CONFIDENCE = 0.95
# For sizes we never measured. This number is a judgement, not a measurement.
PFS_CONFIDENCE_UNMEASURED = 0.7

# A new SPI replaces the old one if the old one falls silent within this many seconds.
REKEY_OVERLAP = 2.0


class CaptureFileError(Exception):
    """The file is not a readable capture."""


# --- What we keep of each packet ---


@dataclass
class IkeMessage:
    packet: int
    time: float
    src: str
    dst: str
    port: int
    spi_i: str
    spi_r: str
    first_payload: int
    version: int
    exchange: int
    is_response: bool
    message_id: int
    length: int
    data: bytes

    @property
    def inner_payload(self):
        """The type of the first encrypted payload. Its number is readable, its content is not."""
        if self.first_payload == PAYLOAD_SK and len(self.data) > 28:
            return self.data[28]
        return None


@dataclass
class EspPacket:
    packet: int
    time: float
    spi: str
    sequence: int
    size: int
    in_udp: bool


@dataclass
class Tunnel:
    peers: tuple
    ike: list = field(default_factory=list)
    esp: dict = field(default_factory=dict)  # (source, destination) -> list of EspPacket


# --- Building facts ---


def evidence(packet, name, raw):
    return {"packet": packet, "field": name, "raw": raw}


def fact(label, value, proof, note=None, confidence=None):
    if label == VERIFIED:
        confidence = 1.0
    result = {"label": label, "value": value, "confidence": confidence, "evidence": proof}
    if note:
        result["note"] = note
    return result


def unknown(note, proof=()):
    return fact(NOT_DETERMINABLE, None, list(proof), note)


# --- Reading the file ---


def read_ike(data, packet, time, src, dst, port):
    """Read the fixed IKE header. Return None if this is not an IKE message."""
    if len(data) < 28:
        return None
    spi_i, spi_r, payload, version, exchange, flags, message_id, length = struct.unpack(
        ">8s8sBBBBII", data[:28]
    )
    if version >> 4 not in (1, 2) or length < 28:
        return None
    return IkeMessage(
        packet, time, src, dst, port, spi_i.hex(), spi_r.hex(), payload, version, exchange,
        bool(flags & 0x20), message_id, length, data[:length],
    )  # fmt: skip


def read_esp(data, packet, time, size, in_udp):
    if len(data) < 8:
        return None
    spi, sequence = struct.unpack(">II", data[:8])
    return EspPacket(packet, time, f"0x{spi:08x}", sequence, size, in_udp)


def find_addresses(layer):
    """Return the IP layer that carries this layer."""
    while layer is not None and not isinstance(layer, (IP, IPv6)):
        layer = layer.underlayer
    return layer


def read_packet(packet, number):
    """Return (source, destination, IkeMessage or EspPacket), or None if it is neither.

    Raise ValueError if it looks like IPsec but cannot be read.
    """
    time = float(packet.time)
    if UDP in packet:
        udp = packet[UDP]
        if not {udp.sport, udp.dport} & {500, 4500}:
            return None
        ip = find_addresses(udp)
        data = udp.payload.original
        size = udp.len - 8
        port = 4500 if 4500 in (udp.sport, udp.dport) else 500
        if port == 4500:
            if len(data) <= 1:  # a NAT keepalive
                return None
            if data[:4] != b"\0\0\0\0":  # RFC 3948: four zero bytes mean IKE, else it is ESP
                found = read_esp(data, number, time, size, in_udp=True)
                if not found:
                    raise ValueError("incomplete ESP packet")
                return ip.src, ip.dst, found
            data = data[4:]
        found = read_ike(data, number, time, ip.src, ip.dst, port)
    elif ESP in packet:
        ip = find_addresses(packet[ESP])
        data = packet[ESP].original
        # The real size, also if the capture cut the packet short.
        header = ip.ihl * 4 if isinstance(ip, IP) else 40
        size = ip.len - header if isinstance(ip, IP) else ip.plen
        found = read_esp(data, number, time, size, in_udp=False)
    else:
        return None
    if not found:
        raise ValueError("not a complete IKE or ESP packet")
    return ip.src, ip.dst, found


def read_capture(path):
    """Sort all IKE and ESP packets by tunnel. Return (tunnels, packet count, unreadable ones)."""
    tunnels, unreadable, number = {}, [], 0
    try:
        with PcapReader(str(path)) as packets:
            for number, packet in enumerate(packets, 1):
                try:
                    result = read_packet(packet, number)
                except (ValueError, TypeError, AttributeError, struct.error):
                    unreadable.append(number)
                    continue
                if result is None:
                    continue
                src, dst, found = result
                peers = tuple(sorted((src, dst)))
                tunnel = tunnels.setdefault(peers, Tunnel(peers))
                if isinstance(found, IkeMessage):
                    tunnel.ike.append(found)
                else:
                    tunnel.esp.setdefault((src, dst), []).append(found)
    except (Scapy_Exception, OSError, EOFError, struct.error) as error:
        raise CaptureFileError(f"cannot read {path} as a capture: {error}") from error
    return list(tunnels.values()), number, unreadable


# --- The handshake (IKE_SA_INIT) ---


def payloads(message, kind):
    """All payloads of one kind in an unencrypted IKEv2 message."""
    layer = IKEv2(message.data)
    found = []
    while layer:
        if isinstance(layer, kind):
            found.append(layer)
        layer = layer.payload
    return found


def payload_types(message):
    """The type numbers of all payloads in an unencrypted IKEv2 message."""
    types = [message.first_payload]
    layer = IKEv2(message.data).payload
    while layer and getattr(layer, "next_payload", 0):
        types.append(layer.next_payload)
        layer = layer.payload
    return types


def raw_bytes(layer):
    """The bytes of one payload, without the payloads that follow it."""
    return layer.original[: layer.length].hex()


def read_transforms(message):
    """Return a list of proposals, each a list of (kind, value, evidence)."""
    proposals = []
    for sa in payloads(message, IKEv2_SA):
        for proposal in sa.prop:
            while isinstance(proposal, IKEv2_Proposal):
                transforms = []
                layer = proposal.trans
                layer = layer[0] if isinstance(layer, list) and layer else layer
                while layer and hasattr(layer, "transform_type"):
                    kind = TRANSFORM_TYPES.get(
                        layer.transform_type, f"transform_type_{layer.transform_type}"
                    )
                    number = layer.transform_id
                    value = {
                        "id": number,
                        "name": NAMES.get(kind, {}).get(number, f"unknown ({number})"),
                    }
                    if kind == "encryption":
                        value["key_bits"] = getattr(layer, "key_length", None) or None
                    name = f"IKE_SA_INIT SA proposal {proposal.proposal}, {kind} transform"
                    transforms.append(
                        (kind, value, evidence(message.packet, name, raw_bytes(layer)))
                    )
                    layer = layer.payload
                proposals.append((proposal.proposal, transforms))
                proposal = proposal.payload
    return proposals


def offered_fact(request):
    proposals = read_transforms(request)
    if not proposals:
        return unknown("The request contains no readable proposal.")
    value, proof = [], []
    for number, transforms in proposals:
        offer = {"proposal": number}
        for kind, transform, source in transforms:
            offer.setdefault(kind, []).append(transform)
            proof.append(source)
        value.append(offer)
    return fact(VERIFIED, value, proof)


def selected_facts(responses):
    """The algorithms the responder chose, one fact for each kind."""
    kinds = ("encryption", "integrity", "prf", "dh_group")
    chosen = next((r for r in responses if payloads(r, IKEv2_SA)), None)
    if chosen is None:
        note = "The capture has no IKE_SA_INIT response that selects a proposal."
        proof = []
        for response in responses:
            for notify in payloads(response, IKEv2_Notify):
                if notify.type <= LAST_ERROR_NOTIFY:
                    proof.append(
                        evidence(response.packet, "IKE_SA_INIT error notify", raw_bytes(notify))
                    )
        if proof:
            note += " The responder answered with an error."
        return {f"ike_{kind}": unknown(note, proof) for kind in kinds}

    proposals = read_transforms(chosen)
    if len(proposals) != 1:
        note = "The response does not select exactly one proposal."
        proof = [evidence(chosen.packet, "IKE_SA_INIT SA proposals", len(proposals))]
        return {f"ike_{kind}": unknown(note, proof) for kind in kinds}

    facts = {
        f"ike_{kind}": fact(VERIFIED, value, [source]) for kind, value, source in proposals[0][1]
    }
    encryption = facts.get("ike_encryption")
    if encryption and encryption["value"]["id"] in AEAD and "ike_integrity" not in facts:
        facts["ike_integrity"] = fact(
            VERIFIED, None, encryption["evidence"], "None selected: the cipher has it built in."
        )
    for kind in kinds:
        facts.setdefault(
            f"ike_{kind}", unknown("The selected proposal does not contain this algorithm.")
        )
    return facts


def vendor_fact(messages):
    value, proof = [], []
    for message in messages:
        for vendor in payloads(message, IKEv2_VendorID):
            data = bytes(vendor.vendorID)
            text = data.decode("ascii", "replace")
            known = KNOWN_VENDOR_IDS.get(data) or (
                text if text.isascii() and text.isprintable() and text else None
            )
            value.append({"sent_by": message.src, "hex": data.hex(), "name": known})
            proof.append(evidence(message.packet, "IKE_SA_INIT vendor ID", data.hex()))
    if value:
        return fact(VERIFIED, value, proof, "A hint only: anyone can send any vendor ID.")
    proof = [evidence(m.packet, "IKE_SA_INIT payload types", payload_types(m)) for m in messages]
    return fact(VERIFIED, [], proof, "No vendor ID (payload type 43) was sent.")


def handshake_facts(messages):
    """Facts from one IKE_SA_INIT exchange (all its messages share the initiator's SPI)."""
    requests = [m for m in messages if not m.is_response]
    responses = [m for m in messages if m.is_response]
    facts = {}
    if requests:
        # After a retry (cookie or other DH group), the last request is the one that counts.
        facts["ike_proposals_offered"] = offered_fact(requests[-1])
    else:
        facts["ike_proposals_offered"] = unknown("The IKE_SA_INIT request is not in the capture.")
    facts |= selected_facts(responses)
    facts["vendor_ids"] = vendor_fact([*requests[-1:], *responses[-1:]])
    return facts


NO_HANDSHAKE = (
    "ike_proposals_offered", "ike_encryption", "ike_integrity", "ike_prf", "ike_dh_group",
    "vendor_ids",
)  # fmt: skip


def ike_facts(tunnel):
    """Return (facts about IKE in general, list of handshakes)."""
    if not tunnel.ike:
        note = "The capture has no IKE messages for this tunnel."
        facts = {name: unknown(note) for name in ("ike_version", "ike_sa_init_present")}
        first = min((stream[0] for stream in tunnel.esp.values()), key=lambda p: p.packet)
        proof = [evidence(first.packet, "ESP SPI, first packet of the tunnel", first.spi)]
        facts["ike_sa_init_present"] = fact(VERIFIED, False, proof, note)
        return facts, [{name: unknown(note) for name in NO_HANDSHAKE}]

    versions = {}
    for message in tunnel.ike:
        versions.setdefault(message.version, message)
    proof = [evidence(m.packet, "IKE header, version", f"0x{v:02x}") for v, m in versions.items()]
    majors = sorted({version >> 4 for version in versions})
    facts = {"ike_version": fact(VERIFIED, majors[0] if len(majors) == 1 else majors, proof)}

    exchanges = {}
    for message in tunnel.ike:
        if message.version >> 4 == 2 and message.exchange == IKE_SA_INIT:
            exchanges.setdefault(message.spi_i, []).append(message)
    if not exchanges:
        note = "The capture has no IKE_SA_INIT. It may have started after the handshake."
        if 1 in majors:
            note = "This tunnel uses IKEv1, which the parser cannot read yet."
        first, last = tunnel.ike[0], tunnel.ike[-1]
        proof = [evidence(m.packet, "IKE header, exchange type", m.exchange) for m in (first, last)]
        facts["ike_sa_init_present"] = fact(VERIFIED, False, proof, note)
        return facts, [{name: unknown(note, proof) for name in NO_HANDSHAKE}]

    proof = [
        evidence(m.packet, "IKE header, exchange type", m.exchange)
        for messages in exchanges.values()
        for m in messages
    ]
    facts["ike_sa_init_present"] = fact(VERIFIED, True, proof)
    return facts, [handshake_facts(messages) for messages in exchanges.values()]


def nat_fact(tunnel):
    """Signs of NAT traversal: support, the move to port 4500, and ESP inside UDP."""
    proof = []
    supported = set()
    for message in tunnel.ike:
        if message.version >> 4 == 2 and message.exchange == IKE_SA_INIT:
            for notify in payloads(message, IKEv2_Notify):
                if notify.type in NAT_DETECTION:
                    supported.add(message.is_response)
                    name = f"IKE_SA_INIT notify {NAT_DETECTION[notify.type]}"
                    proof.append(evidence(message.packet, name, raw_bytes(notify)))
    moved = next((m for m in tunnel.ike if m.port == 4500), None)
    if moved:
        proof.append(evidence(moved.packet, "UDP port", 4500))
    in_udp = next((p for stream in tunnel.esp.values() for p in stream if p.in_udp), None)
    if in_udp:
        proof.append(evidence(in_udp.packet, "ESP inside UDP port 4500, SPI", in_udp.spi))
    if not proof:
        return unknown("The capture shows no sign for or against NAT traversal.")
    value = {
        "supported_by_both": len(supported) == 2,
        "ike_on_port_4500": moved is not None,
        "esp_inside_udp": in_udp is not None,
    }
    return fact(
        VERIFIED,
        value,
        proof,
        "Only ESP inside UDP shows that NAT traversal is in use. Some software moves IKE to "
        "port 4500 without any NAT.",
    )


# --- The encrypted data (ESP) ---


def streams_by_spi(packets):
    """Group one direction's packets by SPI, in order of first appearance."""
    streams = {}
    for packet in packets:
        streams.setdefault(packet.spi, []).append(packet)
    return list(streams.values())


def esp_fact(tunnel, start):
    """Counts, sizes and timing for every SPI."""
    value, proof = [], []
    for (src, dst), packets in tunnel.esp.items():
        for stream in streams_by_spi(packets):
            first, last = stream[0], stream[-1]
            smallest = min(stream, key=lambda p: p.size)
            largest = max(stream, key=lambda p: p.size)
            gaps = [b.time - a.time for a, b in itertools.pairwise(stream)]
            value.append(
                {
                    "spi": first.spi,
                    "source": src,
                    "destination": dst,
                    "packets": len(stream),
                    "bytes": sum(p.size for p in stream),
                    "size_min": smallest.size,
                    "size_max": largest.size,
                    "size_mean": round(statistics.fmean(p.size for p in stream), 1),
                    "first_seen": round(first.time - start, 6),
                    "last_seen": round(last.time - start, 6),
                    "gap_median": round(statistics.median(gaps), 6) if gaps else None,
                    "gap_max": round(max(gaps), 6) if gaps else None,
                }
            )
            proof += [
                evidence(first.packet, f"ESP SPI, first packet of {first.spi}", first.spi),
                evidence(first.packet, f"ESP sequence, first of {first.spi}", first.sequence),
                evidence(last.packet, f"ESP sequence, last of {first.spi}", last.sequence),
                evidence(smallest.packet, f"ESP size, smallest of {first.spi}", smallest.size),
                evidence(largest.packet, f"ESP size, largest of {first.spi}", largest.size),
            ]
    if not value:
        return unknown("The capture has no ESP packets for this tunnel.")
    return fact(
        VERIFIED,
        value,
        proof,
        "Sizes are in bytes, from the ESP header to the end. Times are seconds from the first "
        "packet of the capture.",
    )


# --- Rekeys and PFS ---


def create_child_exchanges(tunnel):
    """Return the complete CREATE_CHILD_SA exchanges as (request, response) pairs."""
    requests, pairs = {}, []
    for message in tunnel.ike:
        if message.version >> 4 != 2 or message.exchange != CREATE_CHILD_SA:
            continue
        sender = message.dst if message.is_response else message.src
        key = (message.spi_i, message.spi_r, message.message_id, sender)
        if not message.is_response:
            requests.setdefault(key, message)  # a repeated request is a retransmission
        elif key in requests:
            pairs.append((requests.pop(key), message))
    return pairs


def find_exchange(exchanges, old, new):
    """Find the exchange that created the keys of the stream `new`, which replaced `old`.

    It must lie between the first packets of the two. If several do, one of them may be a rekey of
    the IKE keys. A child rekey starts with a notify payload (RFC 7296, 1.3.3), an IKE rekey does
    not. If that does not settle it, return None instead of guessing.
    """
    found = [pair for pair in exchanges if old[0].time < pair[1].time <= new[0].time]
    if len(found) > 1:
        found = [pair for pair in found if pair[0].inner_payload == PAYLOAD_NOTIFY]
    return found[0] if len(found) == 1 else None


def find_rekeys(tunnel):
    """Return the child rekeys as a list of (new streams, exchange or None)."""
    exchanges = create_child_exchanges(tunnel)
    changes = []
    for packets in tunnel.esp.values():
        streams = streams_by_spi(packets)
        for old, new in itertools.pairwise(streams):
            # If the old keys stay in use, this is an additional tunnel and not a rekey.
            if old[-1].time <= new[0].time + REKEY_OVERLAP:
                changes.append((old, new, find_exchange(exchanges, old, new)))
    changes.sort(key=lambda change: change[1][0].time)

    rekeys = []  # both directions change at one rekey, so join them
    for old, new, exchange in changes:
        for rekey in rekeys:
            same_exchange = exchange is not None and rekey["exchange"] is exchange
            other_direction = all(new is not n and o[0].spi != old[0].spi for o, n in rekey["spis"])
            close = new[0].time - rekey["spis"][0][1][0].time <= REKEY_OVERLAP
            unmatched = exchange is None and rekey["exchange"] is None
            if same_exchange or (unmatched and close and other_direction):
                rekey["spis"].append((old, new))
                break
        else:
            rekeys.append({"exchange": exchange, "spis": [(old, new)]})
    return rekeys


def rekey_fact(rekeys, tunnel, start):
    if not tunnel.esp:
        return unknown("The capture has no ESP packets for this tunnel.")
    value, proof = [], []
    for rekey in rekeys:
        event = {
            "time": round(rekey["spis"][0][1][0].time - start, 6),
            "new_spis": [new[0].spi for _, new in rekey["spis"]],
            "request_size": None,
            "response_size": None,
        }
        for old, new in rekey["spis"]:
            proof.append(evidence(old[-1].packet, "ESP SPI, last packet with old keys", old[0].spi))
            proof.append(evidence(new[0].packet, "ESP SPI, first packet with new keys", new[0].spi))
        if rekey["exchange"]:
            request, response = rekey["exchange"]
            event["time"] = round(request.time - start, 6)
            event["request_size"], event["response_size"] = request.length, response.length
            for message, name in ((request, "request"), (response, "response")):
                proof.append(
                    evidence(
                        message.packet,
                        f"IKE header, length of CREATE_CHILD_SA {name}",
                        message.length,
                    )
                )
        value.append(event)
    note = "The new SPIs are read from the packets. Messages are matched to them by order in time."
    if not rekeys:
        note = "No SPI was replaced by a new one."
        proof = [
            evidence(stream[0].packet, "ESP SPI, the only one in this direction", stream[0].spi)
            for stream in tunnel.esp.values()
        ]
    return fact(VERIFIED, value, proof, note)


def pfs_fact(rekeys):
    """Infer PFS from the size of the rekey messages: with PFS they also carry a DH key."""
    if not rekeys:
        return unknown("No child rekey in the capture. Without one, PFS leaves no trace (D-025).")
    sizes, proof = [], []
    for rekey in rekeys:
        for message in rekey["exchange"] or ():
            if message.first_payload == PAYLOAD_SKF:
                return unknown("The rekey messages are fragmented, so their size is not known.")
            sizes.append(message.length)
            proof.append(
                evidence(message.packet, "IKE header, length of CREATE_CHILD_SA", message.length)
            )
    if not sizes:
        return unknown("The messages of the child rekey could not be identified.")
    if max(sizes) <= PFS_OFF_MAX:
        value = False
    elif min(sizes) >= PFS_ON_MIN:
        value = True
    else:
        return unknown(
            f"The rekey message sizes do not point clearly one way: up to {PFS_OFF_MAX} bytes "
            f"suggests off, {PFS_ON_MIN} or more suggests on (D-026, D-027).",
            proof,
        )
    measured = all(any(low <= size <= high for low, high in PFS_MEASURED) for size in sizes)
    note = "Based on message sizes measured with strongSwan only (D-026)."
    if not measured:
        note += " These sizes are outside the measured ranges, so the confidence is an estimate."
    return fact(
        INFERRED, value, proof, note, PFS_CONFIDENCE if measured else PFS_CONFIDENCE_UNMEASURED
    )


# --- What stays hidden ---

HIDDEN = {
    "esp_encryption": "The ESP cipher is agreed inside encrypted messages.",
    "esp_integrity": "The ESP integrity algorithm is agreed inside encrypted messages.",
    "mode": "Tunnel or transport mode is agreed inside encrypted messages.",
    "identities": "The identities of both sides are sent inside encrypted messages.",
    "authentication_method": "The authentication method is sent inside encrypted messages.",
}


def hidden_facts(tunnel):
    """Facts that no capture reveals without keys, with the messages that hide them."""
    proof = [
        evidence(
            m.packet, "IKE_AUTH, first payload type (46 or 53 means encrypted)", m.first_payload
        )
        for m in tunnel.ike
        if m.version >> 4 == 2 and m.exchange == IKE_AUTH
    ]
    return {name: unknown(note, proof) for name, note in HIDDEN.items()}


# --- Putting it together ---


def analyze_tunnel(tunnel, start):
    facts, handshakes = ike_facts(tunnel)
    rekeys = find_rekeys(tunnel)
    facts["nat_traversal"] = nat_fact(tunnel)
    facts["esp_streams"] = esp_fact(tunnel, start)
    facts["child_rekeys"] = rekey_fact(rekeys, tunnel, start)
    facts["pfs"] = pfs_fact(rekeys)
    facts |= hidden_facts(tunnel)
    return {"peers": list(tunnel.peers), "handshakes": handshakes, "facts": facts}


def parse(path):
    """Return everything the capture reveals, ready for json.dumps()."""
    tunnels, packets, unreadable = read_capture(path)
    times = [
        item.time
        for tunnel in tunnels
        for item in [*tunnel.ike, *(p for stream in tunnel.esp.values() for p in stream)]
    ]
    start = min(times, default=0.0)
    return {
        "schema_version": SCHEMA_VERSION,
        "packets": packets,
        "unreadable_packets": unreadable,
        "tunnels": [analyze_tunnel(tunnel, start) for tunnel in tunnels],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Print what a capture reveals about an IPsec VPN, as JSON. No keys needed."
    )
    parser.add_argument("capture", help="a .pcap or .pcapng file")
    args = parser.parse_args(argv)
    try:
        result = parse(args.capture)
    except CaptureFileError as error:
        sys.exit(f"Error: {error}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

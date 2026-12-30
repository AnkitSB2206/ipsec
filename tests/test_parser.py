"""Tests for analyzer/parser.py and validate.py.

The captures are built here byte by byte, without Scapy, so that a mistake in Scapy or in how we
use it cannot hide in both the test and the parser.
"""

import hashlib
import json
import random
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer import parser, validate

A, B = "192.0.2.1", "192.0.2.2"
SPI_I, SPI_R = b"\x11" * 8, b"\x22" * 8
AES256_CBC = [(1, 12, 256), (3, 12, None), (2, 5, None), (4, 14, None)]
AES256_GCM = [(1, 20, 256), (2, 6, None), (4, 19, None)]
NAT_SOURCE, NAT_DESTINATION = 16388, 16389


# --- Building packets ---


def ip(src, dst, protocol, payload):
    addresses = b"".join(bytes(map(int, address.split("."))) for address in (src, dst))
    header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), 0, 0, 64, protocol, 0)
    return b"\x02" * 12 + b"\x08\x00" + header + addresses + payload


def udp(src, dst, payload, port=500):
    return ip(src, dst, 17, struct.pack(">HHHH", port, port, 8 + len(payload), 0) + payload)


def esp(src, dst, spi, sequence, size=120):
    return ip(src, dst, 50, struct.pack(">II", spi, sequence) + b"\xaa" * (size - 8))


def transform(kind, number, key_bits, last):
    attribute = struct.pack(">HH", 0x800E, key_bits) if key_bits else b""
    return (
        struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attribute), kind, 0, number) + attribute
    )


def security_association(proposals):
    data = b""
    for index, transforms in enumerate(proposals, 1):
        body = b"".join(
            transform(*item, last=position == len(transforms))
            for position, item in enumerate(transforms, 1)
        )
        more = 0 if index == len(proposals) else 2
        data += struct.pack(">BBHBBBB", more, 0, 8 + len(body), index, 1, 0, len(transforms)) + body
    return 33, data


def notify(kind, data=b""):
    return 41, struct.pack(">BBH", 0, 0, kind) + data


def ike(exchange, payloads, response=False, message_id=0, version=0x20, spi_r=SPI_R):
    body = b""
    for index, (_, data) in enumerate(payloads):
        following = payloads[index + 1][0] if index + 1 < len(payloads) else 0
        body += struct.pack(">BBH", following, 0, 4 + len(data)) + data
    return (
        struct.pack(
            ">8s8sBBBBII", SPI_I, spi_r, payloads[0][0], version, exchange,
            0x20 if response else 0x08, message_id, 28 + len(body),
        ) + body
    )  # fmt: skip


def encrypted(exchange, size, response=False, message_id=1, inner=41, kind=46):
    """An encrypted message of exactly this size. `inner` is the type of its first payload."""
    data = b"\xbb" * (size - 32)
    header = struct.pack(
        ">8s8sBBBBII", SPI_I, SPI_R, kind, 0x20, exchange,
        0x20 if response else 0x08, message_id, size,
    )  # fmt: skip
    return header + struct.pack(">BBH", inner, 0, 4 + len(data)) + data


def key_exchange(group=14):
    return 34, struct.pack(">HH", group, 0) + b"\xcc" * 64


def handshake(offer=(AES256_CBC,), choice=AES256_CBC, extra=()):
    nonce = (40, b"\xdd" * 32)
    nat = [notify(NAT_SOURCE, b"\1" * 20), notify(NAT_DESTINATION, b"\2" * 20)]
    request = [security_association(offer), key_exchange(), nonce, *nat, *extra]
    answer = [security_association([choice]), key_exchange(), nonce, *nat]
    return [
        (0.0, udp(A, B, ike(34, request, spi_r=bytes(8)))),
        (0.1, udp(B, A, ike(34, answer, response=True))),
        (0.2, udp(A, B, encrypted(35, 256))),
        (0.3, udp(B, A, encrypted(35, 208, response=True))),
    ]


def data(start, end, spi_a, spi_b):
    """One packet each way every half second."""
    packets = []
    for number in range(int((end - start) * 2)):
        when = start + number / 2
        packets.append((when, esp(A, B, spi_a, number + 1)))
        packets.append((when + 0.01, esp(B, A, spi_b, number + 1)))
    return packets


def rekey(when, request, response, message_id=2, inner=41, kind=46):
    return [
        (when, udp(A, B, encrypted(36, request, False, message_id, inner, kind))),
        (when + 0.01, udp(B, A, encrypted(36, response, True, message_id, inner, kind))),
    ]


@pytest.fixture
def parse(tmp_path):
    def write_and_parse(packets):
        path = tmp_path / "test.pcap"
        content = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        for when, frame in sorted(packets, key=lambda item: item[0]):
            seconds, micro = divmod(round((1000 + when) * 1_000_000), 1_000_000)
            content += struct.pack("<IIII", seconds, micro, len(frame), len(frame)) + frame
        path.write_bytes(content)
        return parser.parse(path)

    return write_and_parse


def facts_of(result):
    [tunnel] = result["tunnels"]
    return tunnel["facts"] | tunnel["handshakes"][0]


# --- The handshake ---


def test_selected_algorithms(parse):
    facts = facts_of(parse(handshake()))
    assert facts["ike_version"]["value"] == 2
    assert facts["ike_sa_init_present"]["value"] is True
    assert facts["ike_encryption"]["value"] == {"id": 12, "name": "AES-CBC", "key_bits": 256}
    assert facts["ike_integrity"]["value"]["name"] == "HMAC-SHA2-256-128"
    assert facts["ike_prf"]["value"]["name"] == "HMAC-SHA2-256"
    assert facts["ike_dh_group"]["value"] == {"id": 14, "name": "MODP-2048"}


def test_evidence_points_to_the_packet_and_raw_bytes(parse):
    [source] = facts_of(parse(handshake()))["ike_encryption"]["evidence"]
    assert source["packet"] == 2
    assert source["raw"] == "0300000c0100000c800e0100"  # AES-CBC (12), key length 0x0100 = 256


def test_gcm_has_no_separate_integrity(parse):
    facts = facts_of(parse(handshake([AES256_GCM], AES256_GCM)))
    assert facts["ike_encryption"]["value"]["name"] == "AES-GCM-16"
    assert facts["ike_integrity"]["value"] is None
    assert facts["ike_integrity"]["label"] == "verified"


def test_offer_with_several_proposals_and_algorithms(parse):
    weak = [(1, 12, 256), (1, 3, None), (3, 2, None), (2, 2, None), (4, 14, None), (4, 2, None)]
    facts = facts_of(parse(handshake([weak, AES256_GCM], AES256_GCM)))
    first, second = facts["ike_proposals_offered"]["value"]
    assert [item["name"] for item in first["encryption"]] == ["AES-CBC", "3DES"]
    assert [item["id"] for item in first["dh_group"]] == [14, 2]
    assert second["encryption"][0]["name"] == "AES-GCM-16"
    assert facts["ike_encryption"]["value"]["name"] == "AES-GCM-16"


def test_unknown_algorithm_is_shown_by_number(parse):
    strange = [(1, 999, None), (2, 5, None), (4, 14, None)]
    facts = facts_of(parse(handshake([strange], strange)))
    assert facts["ike_encryption"]["value"]["name"] == "unknown (999)"


def test_vendor_ids(parse):
    known = hashlib.md5(b"strongSwan", usedforsecurity=False).digest()
    facts = facts_of(parse(handshake(extra=[(43, known), (43, b"\x00\xff")])))
    assert [item["name"] for item in facts["vendor_ids"]["value"]] == ["strongSwan", None]
    assert facts["vendor_ids"]["value"][1]["hex"] == "00ff"
    assert facts_of(parse(handshake()))["vendor_ids"]["value"] == []


def test_retry_with_another_dh_group_is_one_handshake(parse):
    retry = [
        (0.01, udp(B, A, ike(34, [notify(17, b"\x00\x0e")], response=True, spi_r=bytes(8)))),
        (0.02, handshake()[0][1]),
    ]
    result = parse(handshake() + retry)
    assert len(result["tunnels"][0]["handshakes"]) == 1
    assert facts_of(result)["ike_dh_group"]["value"]["id"] == 14


def test_rejected_offer(parse):
    refusal = (0.1, udp(B, A, ike(34, [notify(14)], response=True)))
    facts = facts_of(parse([handshake()[0], refusal]))
    assert facts["ike_proposals_offered"]["label"] == "verified"
    assert facts["ike_encryption"]["label"] == "not-determinable"
    assert "error" in facts["ike_encryption"]["note"]


def test_nat_traversal(parse):
    plain = facts_of(parse(handshake() + data(1, 3, 1000, 2000)))["nat_traversal"]["value"]
    assert plain == {"supported_by_both": True, "ike_on_port_4500": False, "esp_inside_udp": False}

    in_udp = [(1.0, udp(A, B, struct.pack(">II", 1000, 1) + bytes(100), port=4500))]
    keepalive = [(1.1, udp(A, B, b"\xff", port=4500))]
    moved = [(0.9, udp(A, B, bytes(4) + encrypted(35, 256), port=4500))]
    result = parse(handshake() + moved + in_udp + keepalive)
    value = facts_of(result)["nat_traversal"]["value"]
    assert value["ike_on_port_4500"] is True
    assert value["esp_inside_udp"] is True
    assert result["unreadable_packets"] == []


# --- ESP, rekeys and PFS ---


def test_esp_counts_sizes_and_timing(parse):
    streams = facts_of(parse(handshake() + data(1, 6, 1000, 2000)))["esp_streams"]["value"]
    assert [stream["spi"] for stream in streams] == ["0x000003e8", "0x000007d0"]
    assert streams[0]["packets"] == 10
    assert streams[0]["size_min"] == streams[0]["size_max"] == 120
    assert streams[0]["gap_median"] == 0.5
    assert streams[0]["first_seen"] == 1.0


@pytest.mark.parametrize(
    ("request_size", "response_size", "pfs", "confidence"),
    [
        (208, 192, False, 0.96),
        (480, 464, True, 0.96),
        (288, 272, None, None),  # PFS with ecp256, but the handshake uses modp2048
        (600, 600, None, None),
        (150, 150, None, None),
        (480, 200, None, None),  # the two messages contradict each other
    ],
)
def test_pfs_from_rekey_sizes(parse, request_size, response_size, pfs, confidence):
    packets = handshake() + data(1, 20, 1000, 2000) + data(20.1, 25, 1001, 2001)
    facts = facts_of(parse(packets + rekey(20, request_size, response_size)))
    [event] = facts["child_rekeys"]["value"]
    assert event["time"] == 20.0
    assert (event["request_size"], event["response_size"]) == (request_size, response_size)
    assert event["new_spis"] == ["0x000003e9", "0x000007d1"]
    assert facts["pfs"]["value"] is pfs
    assert facts["pfs"]["confidence"] == confidence
    assert facts["pfs"]["label"] == ("not-determinable" if pfs is None else "inferred")


def test_pfs_needs_the_handshake(parse):
    packets = data(1, 20, 1000, 2000) + data(20.1, 25, 1001, 2001) + rekey(20, 208, 192)
    pfs = facts_of(parse(packets))["pfs"]
    assert pfs["label"] == "not-determinable"
    assert "handshake" in pfs["note"]


def test_no_rekey_means_pfs_is_not_determinable(parse):
    facts = facts_of(parse(handshake() + data(1, 20, 1000, 2000)))
    assert facts["child_rekeys"]["value"] == []
    assert facts["pfs"]["label"] == "not-determinable"


def test_ike_rekey_is_not_mistaken_for_a_child_rekey(parse):
    # An IKE rekey always contains a DH key. It must not make PFS look switched on.
    ike_rekey = rekey(20.02, 500, 500, message_id=3, inner=33)
    packets = handshake() + data(1, 20, 1000, 2000) + data(20.1, 25, 1001, 2001)
    facts = facts_of(parse(packets + rekey(20, 208, 192) + ike_rekey))
    assert facts["pfs"]["value"] is False
    # On its own, without new SPIs, it is no child rekey at all.
    facts = facts_of(parse(handshake() + data(1, 25, 1000, 2000) + ike_rekey))
    assert facts["child_rekeys"]["value"] == []
    assert facts["pfs"]["label"] == "not-determinable"


def test_ambiguous_messages_are_not_guessed(parse):
    packets = handshake() + data(1, 20, 1000, 2000) + data(20.1, 25, 1001, 2001)
    two = rekey(20, 208, 192) + rekey(20.02, 480, 464, message_id=3)
    facts = facts_of(parse(packets + two))
    assert facts["child_rekeys"]["value"][0]["request_size"] is None
    assert facts["pfs"]["label"] == "not-determinable"


def test_fragmented_rekey_has_no_known_size(parse):
    packets = handshake() + data(1, 20, 1000, 2000) + data(20.1, 25, 1001, 2001)
    facts = facts_of(parse(packets + rekey(20, 208, 192, kind=53)))
    assert facts["pfs"]["label"] == "not-determinable"


def test_second_tunnel_beside_the_first_is_not_a_rekey(parse):
    packets = handshake() + data(1, 25, 1000, 2000) + data(10, 25, 1001, 2001)
    assert facts_of(parse(packets + rekey(9.9, 208, 192)))["child_rekeys"]["value"] == []


# --- Honesty ---


def walk_facts(result):
    for tunnel in result["tunnels"]:
        for facts in (tunnel["facts"], *tunnel["handshakes"]):
            yield from facts.items()


def test_every_fact_is_labelled_and_backed_by_evidence(parse):
    packets = handshake() + data(1, 20, 1000, 2000) + data(20.1, 25, 1001, 2001)
    for name, fact in walk_facts(parse(packets + rekey(20, 208, 192))):
        assert fact["evidence"], name
        assert all({"packet", "field", "raw"} == set(source) for source in fact["evidence"])
        if fact["label"] == "verified":
            assert fact["confidence"] == 1.0
        elif fact["label"] == "inferred":
            assert 0 < fact["confidence"] < 1
        else:
            assert fact["label"] == "not-determinable"
            assert fact["value"] is None
            assert fact["note"]


def test_encrypted_content_is_never_reported(parse):
    facts = facts_of(parse(handshake() + data(1, 5, 1000, 2000)))
    for name in ("esp_encryption", "esp_integrity", "mode", "identities", "authentication_method"):
        assert facts[name]["label"] == "not-determinable"
        assert [source["packet"] for source in facts[name]["evidence"]] == [3, 4]


# --- Other captures ---


def test_capture_without_handshake(parse):
    facts = facts_of(parse(data(1, 5, 1000, 2000)))
    assert facts["ike_sa_init_present"]["value"] is False
    assert facts["ike_encryption"]["label"] == "not-determinable"
    assert facts["esp_streams"]["label"] == "verified"


def test_ikev1_is_recognised_but_not_read(parse):
    old = udp(A, B, ike(2, [(1, bytes(40))], version=0x10))
    facts = facts_of(parse([(0.0, old)]))
    assert facts["ike_version"]["value"] == 1
    assert facts["ike_encryption"]["label"] == "not-determinable"
    assert "IKEv1" in facts["ike_encryption"]["note"]


def test_other_traffic_is_ignored(parse):
    dns = udp(A, B, b"hello", port=53)
    assert parse([(0.0, dns)])["tunnels"] == []


def test_separate_tunnels(parse):
    other = [(when, esp("192.0.2.9", B, 7, 1)) for when in (1.0, 2.0)]
    assert len(parse(handshake() + other)["tunnels"]) == 2


def test_not_a_capture(tmp_path):
    path = tmp_path / "notes.pcap"
    path.write_text("this is not a capture")
    with pytest.raises(parser.CaptureFileError):
        parser.parse(path)


def test_damaged_packets_do_not_crash_the_parser(parse):
    chance = random.Random(1)
    good = handshake() + data(1, 3, 1000, 2000) + data(3.1, 5, 1001, 2001) + rekey(3, 208, 192)
    for _ in range(200):
        packets = []
        for when, frame in good:
            damaged = bytearray(frame)
            for _ in range(3):
                damaged[chance.randrange(14, len(damaged))] = chance.randrange(256)
            packets.append((when, bytes(damaged[: chance.randrange(20, len(damaged) + 1)])))
        json.dumps(parse(packets))


# --- The validator ---


def test_validator_finds_a_wrong_label(tmp_path, parse):
    parse(handshake() + data(1, 20, 1000, 2000) + data(20.1, 25, 1001, 2001) + rekey(20, 208, 192))
    folder = tmp_path / "dataset" / "one"
    folder.mkdir(parents=True)
    (tmp_path / "test.pcap").rename(folder / "capture.pcap")
    labels = {
        "ike_version": 2,
        "pfs": False,
        "child_rekeys": 1,
        "child_lifetime": 20,
        "ike": {"encryption": "aes256", "integrity": "sha256", "prf": "prfsha256", "dh_group": 14},
    }
    (folder / "labels.json").write_text(json.dumps(labels))
    captures, correct, disagreements = validate.validate(tmp_path / "dataset")
    assert captures == 1
    assert disagreements == []
    assert set(correct.values()) == {1}

    (folder / "labels.json").write_text(json.dumps(labels | {"pfs": True}))
    _, correct, disagreements = validate.validate(tmp_path / "dataset")
    assert correct["pfs"] == 0
    assert disagreements == ["one: pfs is True, parser says False"]


def test_validator_expects_no_pfs_answer_without_a_rekey(tmp_path, parse):
    labels = {"pfs": True, "child_rekeys": 0, "child_lifetime": 86400, "ike_version": 2}
    labels["ike"] = {"encryption": "aes256", "integrity": "sha256", "prf": "prfsha256"}
    labels["ike"]["dh_group"] = 14
    expected = validate.expected_values(labels)
    parsed = validate.parsed_values(parse(handshake() + data(1, 5, 1000, 2000)))
    assert all(validate.agrees(name, value, parsed[name]) for name, value in expected.items())

"""Tests for analyzer/rules.py. Each rule has a passing and a failing example."""

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer import parser, rules

HOUR = 3600


def verified(value, name="field"):
    return parser.fact(parser.VERIFIED, value, [parser.evidence(2, name, "raw")])


def encryption(number, name, key_bits=None):
    return {"ike_encryption": {"id": number, "name": name, "key_bits": key_bits}}


def stream(hours, spi="0x00000001"):
    return {"spi": spi, "first_seen": 0.0, "last_seen": hours * HOUR}


def make_tunnel(version=2, pfs=True, streams=None, rekeys=1, **algorithms):
    """A tunnel in the parser's format with good settings, except for what is passed in."""
    chosen = {
        "ike_encryption": {"id": 12, "name": "AES-CBC", "key_bits": 256},
        "ike_integrity": {"id": 12, "name": "HMAC-SHA2-256-128"},
        "ike_prf": {"id": 5, "name": "HMAC-SHA2-256"},
        "ike_dh_group": {"id": 14, "name": "MODP-2048"},
    } | algorithms
    streams = [stream(1)] if streams is None else streams
    proof = [
        parser.evidence(packet, f"ESP sequence, {end} of {item['spi']}", 1)
        for item in streams
        for packet, end in ((5, "first"), (9, "last"))
    ]
    size = [parser.evidence(7, "IKE header, length of CREATE_CHILD_SA", 208)]
    return {
        "peers": ["192.0.2.1", "192.0.2.2"],
        "handshakes": [{name: verified(value, name) for name, value in chosen.items()}],
        "facts": {
            "ike_version": verified(version),
            "ike_sa_init_present": verified(True),
            "esp_streams": parser.fact(parser.VERIFIED, streams, proof),
            "child_rekeys": verified([{}] * rekeys),
            "pfs": parser.unknown("no rekey")
            if pfs is None
            else parser.fact(parser.INFERRED, pfs, size, confidence=0.95),
        },
    }


def found(tunnel):
    return [finding["id"] for finding in rules.assess_tunnel(tunnel)["findings"]]


# rule id -> (settings that pass, settings that fail)
EXAMPLES = {
    "ike-v1": ({"version": 2}, {"version": 1}),
    "ike-dh-group-1": ({"ike_dh_group": {"id": 14}}, {"ike_dh_group": {"id": 1}}),
    "ike-dh-group-2": ({"ike_dh_group": {"id": 19}}, {"ike_dh_group": {"id": 2}}),
    "ike-dh-group-5": ({"ike_dh_group": {"id": 15}}, {"ike_dh_group": {"id": 5}}),
    "ike-dh-group-22": ({"ike_dh_group": {"id": 14}}, {"ike_dh_group": {"id": 22}}),
    "ike-dh-group-23": ({"ike_dh_group": {"id": 20}}, {"ike_dh_group": {"id": 23}}),
    "ike-dh-group-24": ({"ike_dh_group": {"id": 31}}, {"ike_dh_group": {"id": 24}}),
    "ike-null": (encryption(12, "AES-CBC", 256), encryption(11, "NULL")),
    "ike-des": (encryption(12, "AES-CBC", 256), encryption(2, "DES")),
    "ike-3des": (encryption(20, "AES-GCM-16", 256), encryption(3, "3DES")),
    "ike-md5": ({"ike_integrity": {"id": 12}}, {"ike_integrity": {"id": 1}}),
    "ike-sha1": ({"ike_prf": {"id": 5}}, {"ike_prf": {"id": 2}}),
    "ike-aes-128": (encryption(12, "AES-CBC", 256), encryption(12, "AES-CBC", 128)),
    "pfs-missing": ({"pfs": True}, {"pfs": False}),
    "esp-long-key-use": ({"streams": [stream(8)]}, {"streams": [stream(8.1)]}),
}


def test_every_rule_has_an_example():
    assert list(EXAMPLES) == [rule.id for rule in rules.RULES]


@pytest.mark.parametrize("rule_id", EXAMPLES)
def test_rule_passes(rule_id):
    result = rules.assess_tunnel(make_tunnel(**EXAMPLES[rule_id][0]))
    assert result["findings"] == []
    assert result["not_checked"] == []
    assert result["coverage"] == {"checked": 15, "total": 15}
    assert result["score"] == 100


@pytest.mark.parametrize("rule_id", EXAMPLES)
def test_rule_fails(rule_id):
    result = rules.assess_tunnel(make_tunnel(**EXAMPLES[rule_id][1]))
    [finding] = result["findings"]
    assert finding["id"] == rule_id
    assert finding["evidence"]
    assert result["score"] == 100 - rules.WEIGHTS[finding["severity"]]


def test_finding_has_the_fields_of_the_plan():
    plan = (ROOT / "docs" / "PROJECT_PLAN.md").read_text()
    section = plan.split("**One findings JSON format**")[1].split("- **Parser, ML")[0]
    fields = re.findall(r"^  - `(\w+)`", section, re.MULTILINE)
    [finding] = rules.assess_tunnel(make_tunnel(pfs=False))["findings"]
    assert list(finding) == fields


def test_weights_and_severities_match_the_decision_log():
    log = (ROOT / "docs" / "DECISIONS.md").read_text()
    section = log.split("### Score weights for D-030")[1].split("\n---\n")[0]
    weights = re.findall(r"^\| (\w+) \| (\d+) \|", section, re.MULTILINE)
    assert {name: int(points) for name, points in weights} == rules.WEIGHTS
    severities = re.findall(r"^\| `([\w-]+)`[^|]*\| (\w+) \|", section, re.MULTILINE)
    assert severities == [(rule.id, rule.severity) for rule in rules.RULES]


def test_finding_carries_the_parsers_evidence_and_confidence():
    result = rules.assess_tunnel(make_tunnel(ike_dh_group={"id": 2}, pfs=False))
    group, pfs = result["findings"]
    assert group["evidence"] == [{"packet": 2, "field": "ike_dh_group", "raw": "raw"}]
    assert (group["source"], group["confidence"]) == ("verified", 1.0)
    assert (pfs["source"], pfs["confidence"]) == ("inferred", 0.95)
    assert pfs["evidence"][0]["raw"] == 208


def test_one_weak_hash_in_two_places_is_one_finding():
    result = rules.assess_tunnel(make_tunnel(ike_integrity={"id": 2}, ike_prf={"id": 2}))
    [finding] = result["findings"]
    assert [source["field"] for source in finding["evidence"]] == ["ike_integrity", "ike_prf"]
    assert result["score"] == 90


def test_penalties_add_up_and_stop_at_zero():
    weak = encryption(3, "3DES") | {"ike_integrity": {"id": 1}, "ike_dh_group": {"id": 2}}
    assert rules.assess_tunnel(make_tunnel(**weak))["score"] == 25
    broken = encryption(2, "DES") | {"ike_integrity": {"id": 1}, "ike_dh_group": {"id": 1}}
    assert rules.assess_tunnel(make_tunnel(**broken))["score"] == 0


def test_gcm_without_separate_integrity_is_fine():
    assert found(make_tunnel(**encryption(20, "AES-GCM-16", 256), ike_integrity=None)) == []


def test_undeterminable_pfs_is_not_a_finding():
    result = rules.assess_tunnel(make_tunnel(pfs=None))
    assert result["findings"] == []
    assert result["not_checked"] == [{"id": "pfs-missing", "reason": "no rekey"}]
    assert result["coverage"] == {"checked": 14, "total": 15}
    assert result["score"] == 100


def test_unreadable_handshake_gives_no_score():
    tunnel = make_tunnel(version=1)
    tunnel["handshakes"] = [{name: parser.unknown("IKEv1") for name in tunnel["handshakes"][0]}]
    result = rules.assess_tunnel(tunnel)
    assert [finding["id"] for finding in result["findings"]] == ["ike-v1"]
    assert result["score"] is None
    # Only the rules for the IKE version, PFS and key use do not need the handshake.
    assert len(result["not_checked"]) == 12
    assert result["coverage"] == {"checked": 3, "total": 15}


def test_weakness_in_a_later_handshake_is_found():
    tunnel = make_tunnel()
    tunnel["handshakes"] += make_tunnel(ike_dh_group={"id": 2})["handshakes"]
    assert found(tunnel) == ["ike-dh-group-2"]


def test_short_capture_does_not_prove_a_short_key_lifetime():
    result = rules.assess_tunnel(make_tunnel(rekeys=0))
    assert [item["id"] for item in result["not_checked"]] == ["esp-long-key-use"]


def test_long_key_use_is_found_without_a_rekey():
    streams = [stream(1, "0x00000001"), stream(9, "0x00000002")]
    [finding] = rules.assess_tunnel(make_tunnel(streams=streams, rekeys=0))["findings"]
    assert finding["evidence"][-1] == {
        "packet": 9,
        "field": "seconds between the first and last packet of 0x00000002",
        "raw": 9 * HOUR,
    }


# --- The verdict (D-043) ---


@pytest.mark.parametrize(
    ("score", "severities", "checked", "expected"),
    [
        (100, [], 15, "Good"),
        (100, ["info"], 15, "Good"),
        (80, ["medium", "medium"], 15, "Good"),
        (79, ["medium"], 15, "Needs work"),
        (61, ["medium"], 15, "Needs work"),
        (60, ["medium"], 15, "Weak"),
        (0, ["high"], 15, "Weak"),
        (75, ["high"], 15, "Needs work"),
        (95, ["high"], 15, "Needs work"),  # not possible with today's weights, but the rule holds
        (60, ["critical"], 15, "Critical"),
        (0, ["critical", "high"], 15, "Critical"),
        (95, ["critical"], 15, "Critical"),
        (100, [], 12, "Good"),  # exactly 80%
        (100, [], 11, "Good (limited evidence)"),
        (60, ["critical"], 11, "Critical (limited evidence)"),
        (None, ["critical"], 12, "Critical"),
        (None, ["high"], 3, "No score (limited evidence)"),
    ],
)
def test_verdict(score, severities, checked, expected):
    findings = [{"severity": severity} for severity in severities]
    coverage = {"checked": checked, "total": 15}
    tunnel = {"score": score, "coverage": coverage, "findings": findings}
    assert rules.verdict(tunnel)[1] == expected


@pytest.mark.parametrize(
    ("algorithms", "expected"),
    [
        ({}, "Good"),
        ({"ike_dh_group": {"id": 5}}, "Needs work"),
        ({"ike_dh_group": {"id": 1}}, "Critical"),
    ],
)
def test_verdict_of_a_whole_assessment(algorithms, expected):
    assert rules.verdict(rules.assess_tunnel(make_tunnel(**algorithms)))[1] == expected


def test_only_one_module_uses_scapy():
    users = [f.name for f in (ROOT / "analyzer").glob("*.py") if "import scapy" in f.read_text()
             or "from scapy" in f.read_text()]  # fmt: skip
    assert users == ["packets.py"]

#!/usr/bin/env python3
"""Judge what the parser found: findings with a standard reference, and a score out of 100.

Example (run from the repo root):
    python3 -m analyzer.rules capture.pcap

For each tunnel the output has:
    score        100 minus the weight of every finding, or null if the IKE algorithms are unreadable
    coverage     how many of all rules could be checked. Read the score together with this.
    not_checked  the rules the capture does not contain enough for, with the reason
    findings     the weaknesses found (fields as in section 5 of PROJECT_PLAN.md)

The score covers only what is visible in the capture. The severities, the weights and the reasoning
are in DECISIONS.md, under "Score weights for D-030". Keep the two in step.
"""

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import dataclass

from analyzer import parser

SCHEMA_VERSION = "0.2"

WEIGHTS = {"critical": 40, "high": 25, "medium": 10, "low": 5, "info": 0}

LIMITED_COVERAGE = 0.8  # below this share of checks, a verdict says "limited evidence"

# Transform numbers from the IANA registry "IKEv2 Parameters"
DES, TRIPLE_DES, NULL = 2, 3, 11
MD5_INTEGRITY, MD5_PRF = {1, 4, 6}, {1}
SHA1_INTEGRITY, SHA1_PRF = {2, 7}, {2}

MAX_KEY_HOURS = 8  # SP 800-77r1, table 1


class NotCheckable(Exception):
    """The capture does not contain enough to apply a rule. The message says why."""


@dataclass
class Rule:
    id: str
    severity: str
    title: str
    standard_reference: str
    recommendation: str
    # Takes a tunnel from the parser's output. Returns the facts that show the weakness (none if
    # all is well), or raises NotCheckable.
    check: Callable
    needs_handshake: bool = True


# --- Checks ---


def known(fact):
    return fact["label"] != parser.NOT_DETERMINABLE


def algorithm_check(is_weak, *names):
    """Make a check that looks at these algorithms in every handshake of the tunnel."""

    def check(tunnel):
        facts = [handshake[name] for handshake in tunnel["handshakes"] for name in names]
        # A value of None means that no such algorithm is used, for example with AES-GCM.
        weak = [fact for fact in facts if known(fact) and fact["value"] and is_weak(fact["value"])]
        if not weak:
            for fact in facts:
                if not known(fact):
                    raise NotCheckable(fact["note"])
        return weak

    return check


def uses(*numbers):
    return lambda value: value["id"] in numbers


def is_aes_128(value):
    return value["name"].startswith("AES") and value["key_bits"] == 128


def weak_hash_check(integrity_ids, prf_ids):
    """Integrity and PRF number their algorithms differently, so check each with its own list."""
    checks = [
        algorithm_check(uses(*integrity_ids), "ike_integrity"),
        algorithm_check(uses(*prf_ids), "ike_prf"),
    ]

    def check(tunnel):
        weak, unknown = [], None
        for one in checks:
            try:
                weak += one(tunnel)
            except NotCheckable as error:
                unknown = error
        if unknown and not weak:
            raise unknown
        return weak

    return check


def check_ike_version(tunnel):
    fact = tunnel["facts"]["ike_version"]
    if not known(fact):
        raise NotCheckable(fact["note"])
    versions = fact["value"] if isinstance(fact["value"], list) else [fact["value"]]
    return [fact] if 1 in versions else []


def check_pfs(tunnel):
    fact = tunnel["facts"]["pfs"]
    if not known(fact):
        raise NotCheckable(fact["note"])
    return [] if fact["value"] else [fact]


def check_key_use(tunnel):
    """Find ESP keys (SPIs) in use for too long. This also works if the capture has no rekey."""
    fact = tunnel["facts"]["esp_streams"]
    if not known(fact):
        raise NotCheckable(fact["note"])
    long_used = []
    for stream in fact["value"]:
        seconds = stream["last_seen"] - stream["first_seen"]
        if seconds > MAX_KEY_HOURS * 3600:
            ends = [
                source
                for source in fact["evidence"]
                if source["field"].startswith("ESP sequence")
                and source["field"].endswith(stream["spi"])
            ]
            name = f"seconds between the first and last packet of {stream['spi']}"
            duration = parser.evidence(ends[-1]["packet"], name, round(seconds, 3))
            long_used.append({**fact, "evidence": [*ends, duration]})
    if long_used:
        return long_used
    # To call it fine, we need the whole life of a key: from the handshake or a rekey to a rekey.
    rekeys = tunnel["facts"]["child_rekeys"]["value"] or []
    if len(rekeys) + bool(tunnel["facts"]["ike_sa_init_present"]["value"]) < 2 or not rekeys:
        raise NotCheckable(
            f"No key was in use for more than {MAX_KEY_HOURS} hours, but the capture does not show "
            "any key from start to end."
        )
    return []


# --- The rules ---

GROUP_22_QUOTE = 'RFC 8247, section 2.4: "This has resulted in group 22 to be demoted to MUST NOT."'
GROUPS_23_24_QUOTE = (
    'RFC 8247, section 2.4: "Groups 23 and 24 have been demoted to SHOULD NOT and are expected to '
    'be further downgraded in the near future to MUST NOT."'
)
NULL_QUOTE = (
    'RFC 8247, section 2.1: "This was fixed and this document now lists ENCR_NULL as MUST NOT."'
)

NEW_GROUP = "Use DH group 19 (ecp256) or 14 (modp2048), or a stronger one, on both gateways."

RULES = [
    Rule(
        "ike-v1",
        "high",
        "The outdated IKEv1 protocol is in use",
        "RFC 9395, section 3; NIST SP 800-77r1, section 3.9",
        "Move both gateways to IKEv2, and choose new algorithms instead of copying the old ones.",
        check_ike_version,
        needs_handshake=False,
    ),
    Rule(
        "ike-dh-group-1",
        "critical",
        "The key exchange uses DH group 1 (768 bits), which is no longer considered safe",
        "RFC 8247, section 2.4; NIST SP 800-77r1, section 7.2.4.2",
        NEW_GROUP,
        algorithm_check(uses(1), "ike_dh_group"),
    ),
    Rule(
        "ike-dh-group-2",
        "high",
        "The key exchange uses DH group 2 (1024 bits), which is too weak",
        "RFC 8247, section 2.4; NIST SP 800-77r1, section 7.2.4.2",
        NEW_GROUP,
        algorithm_check(uses(2), "ike_dh_group"),
    ),
    Rule(
        "ike-dh-group-5",
        "high",
        "The key exchange uses DH group 5 (1536 bits), whose safety margin is too small",
        "RFC 8247, section 2.4; NIST SP 800-77r1, section 7.2.4.2",
        NEW_GROUP,
        algorithm_check(uses(5), "ike_dh_group"),
    ),
    Rule(
        "ike-dh-group-22",
        "high",
        "The key exchange uses DH group 22 (1024 bits), which is too weak",
        GROUP_22_QUOTE,
        NEW_GROUP,
        algorithm_check(uses(22), "ike_dh_group"),
    ),
    Rule(
        "ike-dh-group-23",
        "medium",
        "The key exchange uses DH group 23, which is less trusted and no longer recommended",
        GROUPS_23_24_QUOTE,
        NEW_GROUP,
        algorithm_check(uses(23), "ike_dh_group"),
    ),
    Rule(
        "ike-dh-group-24",
        "medium",
        "The key exchange uses DH group 24, which is less trusted and no longer recommended",
        GROUPS_23_24_QUOTE,
        NEW_GROUP,
        algorithm_check(uses(24), "ike_dh_group"),
    ),
    Rule(
        "ike-null",
        "critical",
        "IKE is not encrypted at all (NULL encryption)",
        NULL_QUOTE,
        "Use AES-256 for IKE, for example aes256gcm16 or aes256 with sha256.",
        algorithm_check(uses(NULL), "ike_encryption"),
    ),
    Rule(
        "ike-des",
        "critical",
        "IKE is encrypted with DES, which gives no meaningful protection",
        "RFC 8247, section 2.1",
        "Use AES-256 for IKE, for example aes256gcm16 or aes256 with sha256.",
        algorithm_check(uses(DES), "ike_encryption"),
    ),
    Rule(
        "ike-3des",
        "high",
        "IKE is encrypted with 3DES, which NIST has disallowed for encryption since the end of 2023",
        "NIST SP 800-131A Rev. 2, section 2, table 1",
        "Use AES-256 for IKE, for example aes256gcm16 or aes256 with sha256.",
        algorithm_check(uses(TRIPLE_DES), "ike_encryption"),
    ),
    Rule(
        "ike-md5",
        "high",
        "IKE uses MD5, which must not be used any more",
        "RFC 8247, sections 2.2 and 2.3; NIST SP 800-77r1, section 7.2.3",
        "Use SHA-256 or stronger for both IKE integrity and PRF.",
        weak_hash_check(MD5_INTEGRITY, MD5_PRF),
    ),
    Rule(
        "ike-sha1",
        "medium",
        "IKE uses SHA-1, which is being phased out",
        "NIST SP 800-77r1, section 7.2.3; RFC 8247, sections 2.2 and 2.3",
        "Use SHA-256 or stronger for both IKE integrity and PRF.",
        weak_hash_check(SHA1_INTEGRITY, SHA1_PRF),
    ),
    Rule(
        "ike-aes-128",
        "info",
        "IKE uses AES with a 128-bit key, which is acceptable, but 256 bits leave more margin",
        "NIST SP 800-131A Rev. 2, section 2, table 1; NIST SP 800-77r1, section 7.2.3",
        "No change needed now. Consider AES-256 if the traffic must stay secret for many years.",
        algorithm_check(is_aes_128, "ike_encryption"),
    ),
    Rule(
        "pfs-missing",
        "medium",
        "New tunnel keys seem to be made without a fresh key exchange (no PFS)",
        "NIST SP 800-77r1, section 7.2.6",
        "Add a DH group to the ESP proposal on both gateways, for example aes256gcm16-ecp256.",
        check_pfs,
        needs_handshake=False,
    ),
    Rule(
        "esp-long-key-use",
        "low",
        f"The same tunnel keys were in use for more than {MAX_KEY_HOURS} hours",
        "NIST SP 800-77r1, table 1",
        f"Set the lifetime of the IPsec (child) keys to {MAX_KEY_HOURS} hours or less.",
        check_key_use,
        needs_handshake=False,
    ),
]


# --- Findings and score ---


def make_finding(rule, facts):
    return {
        "id": rule.id,
        "severity": rule.severity,
        "title": rule.title,
        "source": facts[0]["label"],
        "evidence": [source for fact in facts for source in fact["evidence"]],
        "standard_reference": rule.standard_reference,
        "confidence": min(fact["confidence"] for fact in facts),
        "recommendation": rule.recommendation,
    }


def assess_tunnel(tunnel):
    findings, not_checked = [], []
    handshake_readable = True
    for rule in RULES:
        try:
            facts = rule.check(tunnel)
        except NotCheckable as reason:
            not_checked.append({"id": rule.id, "reason": str(reason)})
            handshake_readable = handshake_readable and not rule.needs_handshake
            continue
        if facts:
            findings.append(make_finding(rule, facts))
    findings.sort(key=lambda finding: -WEIGHTS[finding["severity"]])
    score = max(0, 100 - sum(WEIGHTS[finding["severity"]] for finding in findings))
    return {
        "peers": tunnel["peers"],
        "score": score if handshake_readable else None,
        "coverage": {"checked": len(RULES) - len(not_checked), "total": len(RULES)},
        "not_checked": not_checked,
        "findings": findings,
    }


def verdict(tunnel):
    """Return (level, words) for a tunnel from assess_tunnel(). The reasons are in D-043."""
    severities = {finding["severity"] for finding in tunnel["findings"]}
    score, coverage = tunnel["score"], tunnel["coverage"]
    if "critical" in severities:
        level, words = "critical", "Critical"
    elif score is None:
        level, words = "none", "No score"
    elif score <= 60:
        level, words = "weak", "Weak"
    elif score < 80 or "high" in severities:
        level, words = "work", "Needs work"
    else:
        level, words = "good", "Good"
    if coverage["checked"] < LIMITED_COVERAGE * coverage["total"]:
        words += " (limited evidence)"
    return level, words


def assess(parsed):
    """Take the output of parser.parse() and return the findings and score of every tunnel."""
    return {
        "schema_version": SCHEMA_VERSION,
        "tunnels": [assess_tunnel(tunnel) for tunnel in parsed["tunnels"]],
    }


def main(argv=None):
    arguments = argparse.ArgumentParser(
        description="Print the security findings and the score of a capture, as JSON."
    )
    arguments.add_argument("capture", help="a .pcap or .pcapng file")
    args = arguments.parse_args(argv)
    try:
        result = assess(parser.parse(args.capture))
    except parser.CaptureFileError as error:
        sys.exit(f"Error: {error}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

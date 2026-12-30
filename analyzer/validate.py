#!/usr/bin/env python3
"""Compare the parser's output with the true settings of our own lab captures.

Example (run from the repo root):
    python3 -m analyzer.validate data/raw/first-batch

It parses every capture that has a labels.json next to it, and prints the accuracy per field and
every disagreement. The labels are used only for this comparison. The parser never sees them.
"""

import argparse
import json
import sys
from pathlib import Path

from analyzer import parser

# strongSwan's keywords (used in labels.json) -> the parser's names
ENCRYPTION = {
    "3des": ("3DES", None),
    **{f"aes{bits}": ("AES-CBC", bits) for bits in (128, 192, 256)},
    **{f"aes{bits}gcm16": ("AES-GCM-16", bits) for bits in (128, 192, 256)},
}
INTEGRITY = {
    None: None,
    "md5": "HMAC-MD5-96",
    "sha1": "HMAC-SHA1-96",
    "sha256": "HMAC-SHA2-256-128",
    "sha384": "HMAC-SHA2-384-192",
    "sha512": "HMAC-SHA2-512-256",
}
PRF = {
    "prfmd5": "HMAC-MD5",
    "prfsha1": "HMAC-SHA1",
    "prfsha256": "HMAC-SHA2-256",
    "prfsha384": "HMAC-SHA2-384",
    "prfsha512": "HMAC-SHA2-512",
}
REKEY_TIME_TOLERANCE = 1.0  # seconds


def expected_values(labels):
    ike = labels["ike"]
    return {
        "ike_version": labels["ike_version"],
        "ike_sa_init_present": True,
        "ike_encryption": ENCRYPTION[ike["encryption"]],
        "ike_integrity": INTEGRITY[ike["integrity"]],
        "ike_prf": PRF[ike["prf"]],
        "ike_dh_group": ike["dh_group"],
        "offer equals selection": True,  # our gateways offer exactly one proposal
        "child rekey count": labels["child_rekeys"],
        "child rekey time": labels["child_lifetime"] if labels["child_rekeys"] else None,
        # Without a rekey, PFS leaves no trace, so the right answer is "not determinable" (D-025).
        "pfs": labels["pfs"] if labels["child_rekeys"] else None,
        **dict.fromkeys(parser.HIDDEN, parser.NOT_DETERMINABLE),
    }


def parsed_values(result):
    """The same fields from the parser's output. Needs a capture with exactly one tunnel."""
    if len(result["tunnels"]) != 1:
        raise ValueError(f"expected 1 tunnel, found {len(result['tunnels'])}")
    [tunnel] = result["tunnels"]
    facts = tunnel["facts"] | tunnel["handshakes"][0]

    def value(name, key=None):
        found = facts[name]["value"]
        return found[key] if key and found else found

    selected = {
        kind: [value(f"ike_{kind}")]
        for kind in ("encryption", "integrity", "prf", "dh_group")
        if value(f"ike_{kind}")
    }
    offered = [
        {key: item for key, item in offer.items() if key != "proposal"}
        for offer in value("ike_proposals_offered") or []
    ]
    encryption = value("ike_encryption") or {}
    rekeys = value("child_rekeys")
    return {
        "ike_version": value("ike_version"),
        "ike_sa_init_present": value("ike_sa_init_present"),
        "ike_encryption": (encryption.get("name"), encryption.get("key_bits")),
        "ike_integrity": value("ike_integrity", "name"),
        "ike_prf": value("ike_prf", "name"),
        "ike_dh_group": value("ike_dh_group", "id"),
        "offer equals selection": offered == [selected],
        "child rekey count": len(rekeys) if rekeys is not None else None,
        "child rekey time": rekeys[0]["time"] if rekeys else None,
        "pfs": value("pfs"),
        **{name: facts[name]["label"] for name in parser.HIDDEN},
    }


def agrees(name, expected, parsed):
    if name == "child rekey time" and expected is not None:
        return parsed is not None and abs(parsed - expected) <= REKEY_TIME_TOLERANCE
    return parsed == expected


def validate(folder):
    """Return (number of captures, {field: number correct}, [disagreement])."""
    captures, correct, disagreements = 0, {}, []
    for labels_file in sorted(Path(folder).glob("*/labels.json")):
        captures += 1
        expected = expected_values(json.loads(labels_file.read_text()))
        parsed = parsed_values(parser.parse(labels_file.parent / "capture.pcap"))
        for name, value in expected.items():
            correct.setdefault(name, 0)
            if agrees(name, value, parsed[name]):
                correct[name] += 1
            else:
                disagreements.append(
                    f"{labels_file.parent.name}: {name} is {value}, parser says {parsed[name]}"
                )
    return captures, correct, disagreements


def main(argv=None):
    arguments = argparse.ArgumentParser(description="Check the parser against labelled captures.")
    arguments.add_argument("folder", help="a dataset folder, for example data/raw/first-batch")
    args = arguments.parse_args(argv)
    captures, correct, disagreements = validate(args.folder)
    if not captures:
        sys.exit(f"No labelled captures in {args.folder}")
    print(f"{captures} captures\n")
    for name, count in correct.items():
        expected = " (correctly not determinable)" if name in parser.HIDDEN else ""
        print(f"{name:24} {count:3}/{captures} {count / captures:6.1%}{expected}")
    print("\nDisagreements:" if disagreements else "\nNo disagreements.")
    for line in disagreements:
        print(f"  {line}")
    sys.exit(1 if disagreements else 0)


if __name__ == "__main__":
    main()

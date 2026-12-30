#!/usr/bin/env python3
"""Two ways to tell from the sizes of child rekey messages whether PFS is on.

With PFS on, the messages also carry a DH key, so they are larger. Each function gets a list of
(request size, response size) in bytes and returns True (on), False (off) or None (cannot tell).

To compare both on labelled captures (run from the repo root):
    python3 -m analyzer.pfs data/raw/held-out-ipv4 data/raw/held-out-ipv6

The comparison and the choice between them are in DECISIONS.md (D-033).
"""

import argparse
import json
from pathlib import Path

# --- Method 1: fixed ranges ---
# The smallest and largest sizes measured in the first batch and the weak batch.
OFF_RANGE = (180, 224)
ON_RANGE = (272, 496)


def by_ranges(rekeys):
    sizes = [size for rekey in rekeys for size in rekey]
    for answer, (low, high) in ((False, OFF_RANGE), (True, ON_RANGE)):
        if sizes and all(low <= size <= high for size in sizes):
            return answer
    return None


# --- Method 2: calculate the expected size from what IKE_SA_INIT shows ---
# Transform numbers from the IANA registry "IKEv2 Parameters". All lengths are in bytes.

IV_LENGTH = {3: 8, 12: 16, 13: 8, 14: 8, 15: 8, 16: 8, 18: 8, 19: 8, 20: 8, 28: 8}  # by cipher
AEAD_TAG = {14: 8, 15: 12, 16: 16, 18: 8, 19: 12, 20: 16, 28: 16}  # by cipher
CHECKSUM = {1: 12, 2: 12, 5: 12, 8: 12, 12: 16, 13: 24, 14: 32}  # by integrity algorithm
DH_KEY = {
    1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512, 17: 768, 18: 1024, 19: 64, 20: 96, 21: 132,
    22: 128, 23: 256, 24: 256, 31: 32, 32: 56,
}  # fmt: skip

HEADERS = 28 + 4  # the IKE header and the header of the encrypted payload
# The payloads of a child rekey without PFS (RFC 7296), for one proposal, IPv4 and one address
# range on each side:
#   security association   4 + 12 + 32 at most (cipher 8 or 12, integrity 0 or 8, ESN 8)
#   nonce                  4 + 32
#   traffic selectors      2 * 24
#   transport mode notify  8, only in transport mode
#   REKEY_SA notify        12, only in the request
RESPONSE_PAYLOADS = (4 + 12 + 16 + 36 + 48, 4 + 12 + 28 + 36 + 48 + 8)
REKEY_NOTIFY = 12
IPV6_EXTRA = 2 * 24  # the traffic selectors hold four addresses, each 12 bytes longer
PFS_EXTRA = 8 + 8  # the DH transform in the proposal, and the header of the key exchange payload
MAX_PADDING = 16  # padding plus its length byte is 1 to 16


def by_dh_group(rekeys, encryption, integrity, dh_group, ipv6):
    """Assumes that the PFS group is the IKE group, and that the tunnel carries the IP version
    that the gateways use between them.

    encryption, integrity and dh_group are the transform numbers selected in IKE_SA_INIT.
    """
    checksum = AEAD_TAG.get(encryption) or CHECKSUM.get(integrity)
    if not rekeys or encryption not in IV_LENGTH or not checksum or dh_group not in DH_KEY:
        return None
    overhead = HEADERS + IV_LENGTH[encryption] + checksum + (IPV6_EXTRA if ipv6 else 0)

    def fits(extra):
        for request, response in rekeys:
            for size, notify in ((request, REKEY_NOTIFY), (response, 0)):
                low, high = (overhead + notify + extra + n for n in RESPONSE_PAYLOADS)
                if not low + 1 <= size <= high + MAX_PADDING:
                    return False
        return True

    off, on = fits(0), fits(PFS_EXTRA + DH_KEY[dh_group])
    return on if on != off else None


# --- Comparison on labelled captures ---


def answers(capture):
    """Return what both methods say about a capture, and the sizes."""
    from analyzer import parser  # here, because the parser itself uses this module

    [tunnel] = parser.parse(capture)["tunnels"]
    handshake = tunnel["handshakes"][0]
    rekeys = [
        (rekey["request_size"], rekey["response_size"])
        for rekey in tunnel["facts"]["child_rekeys"]["value"]
        if rekey["request_size"]
    ]
    numbers = [
        (handshake[f"ike_{name}"]["value"] or {}).get("id")
        for name in ("encryption", "integrity", "dh_group")
    ]
    ipv6 = ":" in tunnel["peers"][0]
    return by_ranges(rekeys), by_dh_group(rekeys, *numbers, ipv6), rekeys


def main(argv=None):
    arguments = argparse.ArgumentParser(description="Compare two ways to detect PFS.")
    arguments.add_argument("folders", nargs="+", type=Path, help="dataset folders")
    args = arguments.parse_args(argv)
    names = {True: "on", False: "off", None: "unknown"}
    totals = {"ranges": [0, 0, 0], "dh group": [0, 0, 0]}  # correct, unknown, wrong
    for path in sorted(p for folder in args.folders for p in folder.glob("*/labels.json")):
        labels = json.loads(path.read_text())
        if not labels["child_rekeys"]:
            continue
        *found, rekeys = answers(path.parent / "capture.pcap")
        for counts, answer in zip(totals.values(), found, strict=True):
            counts[0 if answer == labels["pfs"] else 1 if answer is None else 2] += 1
        print(
            f"{labels['config']}: {rekeys}, PFS {names[labels['pfs']]}, "
            f"ranges: {names[found[0]]}, dh group: {names[found[1]]}"
        )
    for name, (correct, unknown, wrong) in totals.items():
        print(f"{name:9} {correct} correct, {unknown} unknown, {wrong} wrong")


if __name__ == "__main__":
    main()

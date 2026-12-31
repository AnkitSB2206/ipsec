"""A short summary of one tunnel for the results page: what is readable, and the steps in order.

It only picks facts that analyzer/parser.py already found. It is kept small, because it leaves the
sandbox together with the findings.
"""

from analyzer.rules import NULL

MAX_PACKETS = 4  # packet numbers listed for one step
MAX_HANDSHAKES = 3
ALGORITHMS = ("encryption", "integrity", "prf", "dh_group")


def packet_numbers(evidence):
    numbers = sorted({source["packet"] for source in evidence})
    return {"packets": numbers[:MAX_PACKETS], "count": len(numbers)}


def algorithm_name(fact):
    if not fact["value"]:
        return None
    bits = fact["value"].get("key_bits")
    return f"{fact['value']['name']}, {bits}-bit key" if bits else fact["value"]["name"]


def describe(tunnel):
    """Take one tunnel from parser.parse()."""
    facts = tunnel["facts"]
    handshakes, unencrypted = [], False
    for handshake in tunnel["handshakes"]:
        chosen = {kind: algorithm_name(handshake[f"ike_{kind}"]) for kind in ALGORITHMS}
        if any(chosen.values()) and chosen not in handshakes:
            handshakes.append(chosen)
        unencrypted |= (handshake["ike_encryption"]["value"] or {}).get("id") == NULL

    versions = facts["ike_version"]["value"]
    streams = facts["esp_streams"]["value"] or []
    rekeys = facts["child_rekeys"]["value"] or []
    first_message = facts["ike_sa_init_present"]
    return {
        "ike_versions": versions if isinstance(versions, list) else [versions] if versions else [],
        "handshakes": handshakes[:MAX_HANDSHAKES],
        "ike_unencrypted": unencrypted,
        "nat": bool((facts["nat_traversal"]["value"] or {}).get("esp_inside_udp")),
        "pfs": {key: facts["pfs"][key] for key in ("value", "label", "confidence")},
        "init": packet_numbers(first_message["evidence"]) if first_message["value"] else None,
        # The messages that hide the authentication are the IKE_AUTH messages.
        "auth": packet_numbers(facts["authentication_method"]["evidence"]),
        "data": {
            "packets": sum(stream["packets"] for stream in streams),
            "bytes": sum(stream["bytes"] for stream in streams),
            "seconds": round(
                max((s["last_seen"] for s in streams), default=0)
                - min((s["first_seen"] for s in streams), default=0)
            ),
        },
        "rekeys": {"count": len(rekeys), "first": round(rekeys[0]["time"]) if rekeys else None},
    }

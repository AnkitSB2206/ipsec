#!/usr/bin/env python3
"""Write strongSwan configs for one lab tunnel, plus a labels.json with the true settings.

LAB ONLY: the pre-shared key below is public, and some presets are weak on purpose.

Examples (run from the repo root):
    python3 testbed/generate_config.py --list
    python3 testbed/generate_config.py --preset weak
    python3 testbed/generate_config.py --preset strong --mode transport --name strong-transport
    python3 testbed/generate_config.py --name my-test --mode tunnel --pfs on --ip-version 4 \
        --ike-proposal aes128-sha256-modp2048 --esp-proposal aes128-sha256

Output: testbed/configs/<name>/gw-a/swanctl.conf, gw-b/swanctl.conf and labels.json

About PFS: strongSwan has no on/off switch for it. PFS is on when the ESP proposal contains
a DH group. So with --pfs on, the DH group of the IKE proposal is added to the ESP proposal
if you did not name one. The first ESP keys always come from the IKE handshake, so PFS only
makes a visible difference once the tunnel rekeys.

About lifetimes: a lifetime is the number of seconds after which gw-a makes new keys (strongSwan's
rekey_time). The defaults are far shorter than on a real VPN, so that a short capture contains a
rekey of the data keys. Only gw-a starts rekeys. If both sides did, they would do it at the same
moment and get in each other's way.
"""

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path

CONFIGS_DIR = Path(__file__).resolve().parent / "configs"

# LAB ONLY. The same key as the Lab 1 configs. Never reuse it anywhere real.
LAB_PSK = "LabOnlyPreSharedKey-ChangeMe-2026"

# Proposal keywords we accept. All of them are supported by the lab's strongSwan 5.9.14.
CIPHERS = {"3des", "aes128", "aes192", "aes256"}  # need a separate integrity algorithm
AEAD_CIPHERS = {"aes128gcm16", "aes192gcm16", "aes256gcm16"}  # integrity is built in
INTEGRITY = {"md5", "sha1", "sha256", "sha384", "sha512"}
PRFS = {"prfmd5", "prfsha1", "prfsha256", "prfsha384", "prfsha512"}
DH_GROUPS = {
    "modp768": 1,
    "modp1024": 2,
    "modp1536": 5,
    "modp2048": 14,
    "modp3072": 15,
    "modp4096": 16,
    "ecp256": 19,
    "ecp384": 20,
    "ecp521": 21,
    "curve25519": 31,
}

# "outer" is the gateway's address on the Docker network, "inner" the protected side.
# These addresses must match docker-compose.yml.
ADDRESSES = {
    4: {
        "gw-a": {"outer": "172.30.0.10", "inner": "10.1.0.1"},
        "gw-b": {"outer": "172.30.0.20", "inner": "10.2.0.1"},
    },
    6: {
        "gw-a": {"outer": "fd00:172:30::10", "inner": "fd00:10:1::1"},
        "gw-b": {"outer": "fd00:172:30::20", "inner": "fd00:10:2::1"},
    },
}


@dataclass(frozen=True)
class Settings:
    mode: str  # "tunnel" or "transport"
    ike_proposal: str  # e.g. "aes256-sha256-modp2048"
    esp_proposal: str  # e.g. "aes256gcm16"
    pfs: bool
    ip_version: int  # 4 or 6
    ike_lifetime: int = 60  # seconds until the IKE (control) keys are replaced
    child_lifetime: int = 20  # seconds until the ESP (data) keys are replaced
    mobike: bool = False  # announces extra gateway addresses, which adds packets


MIN_LIFETIME = 10  # seconds; shorter ones leave no time for traffic between rekeys

PRESETS = {
    "lab1": (
        "The Lab 1 tunnel (with short lifetimes and MOBIKE off)",
        Settings("tunnel", "aes256-sha256-modp2048", "aes256gcm16-modp2048", True, 4),
    ),
    "weak": (
        "Weak on purpose: AES-128-CBC, SHA-1, DH group 2, no PFS",
        Settings("tunnel", "aes128-sha1-modp1024", "aes128-sha1", False, 4),
    ),
    "strong": (
        "AES-256-GCM, DH group 14, PFS on",
        Settings("tunnel", "aes256gcm16-prfsha384-modp2048", "aes256gcm16-modp2048", True, 4),
    ),
}


def parse_proposal(proposal):
    """Split a proposal such as 'aes256-sha256-modp2048' into its named parts.

    Only one algorithm of each kind is allowed. With a choice, the gateways would
    negotiate, and the labels could no longer say for certain what was used.
    """
    parts = {"encryption": None, "integrity": None, "prf": None, "dh": None}
    for word in proposal.split("-"):
        if word in CIPHERS or word in AEAD_CIPHERS:
            kind = "encryption"
        elif word in INTEGRITY:
            kind = "integrity"
        elif word in PRFS:
            kind = "prf"
        elif word in DH_GROUPS:
            kind = "dh"
        else:
            raise ValueError(f"unknown algorithm '{word}' in proposal '{proposal}'")
        if parts[kind]:
            raise ValueError(f"more than one {kind} algorithm in proposal '{proposal}'")
        parts[kind] = word

    if not parts["encryption"]:
        raise ValueError(f"no encryption algorithm in proposal '{proposal}'")
    if parts["encryption"] in AEAD_CIPHERS and parts["integrity"]:
        raise ValueError(f"GCM has integrity built in, remove it from proposal '{proposal}'")
    if parts["encryption"] in CIPHERS and not parts["integrity"]:
        raise ValueError(f"CBC needs an integrity algorithm in proposal '{proposal}'")
    return parts


def resolve(settings):
    """Check the settings. Return the final ESP proposal and both parsed proposals."""
    if settings.mode not in ("tunnel", "transport"):
        raise ValueError(f"mode must be tunnel or transport, not '{settings.mode}'")
    if settings.ip_version not in ADDRESSES:
        raise ValueError(f"ip_version must be 4 or 6, not '{settings.ip_version}'")
    if min(settings.ike_lifetime, settings.child_lifetime) < MIN_LIFETIME:
        raise ValueError(f"lifetimes must be at least {MIN_LIFETIME} seconds")

    ike = parse_proposal(settings.ike_proposal)
    if not ike["dh"]:
        raise ValueError("the IKE proposal needs a DH group, for example modp2048")
    if ike["encryption"] in AEAD_CIPHERS and not ike["prf"]:
        raise ValueError("an IKE proposal with GCM needs a PRF, for example prfsha256")
    # Without an explicit PRF, strongSwan uses the one matching the integrity algorithm.
    ike["prf"] = ike["prf"] or f"prf{ike['integrity']}"

    esp_proposal = settings.esp_proposal
    esp = parse_proposal(esp_proposal)
    if esp["prf"]:
        raise ValueError("an ESP proposal cannot contain a PRF")
    if esp["dh"] and not settings.pfs:
        raise ValueError("PFS is off, so the ESP proposal must not contain a DH group")
    if settings.pfs and not esp["dh"]:
        esp["dh"] = ike["dh"]
        esp_proposal += f"-{ike['dh']}"
    return esp_proposal, ike, esp


def render_config(name, settings, gateway):
    """Return the swanctl.conf text for one gateway ('gw-a' or 'gw-b')."""
    esp_proposal, _, _ = resolve(settings)
    peer = "gw-b" if gateway == "gw-a" else "gw-a"
    local = ADDRESSES[settings.ip_version][gateway]
    remote = ADDRESSES[settings.ip_version][peer]
    # Tunnel mode protects the inner addresses. Transport mode adds no new IP header,
    # so it can only protect traffic between the two gateways themselves.
    side = "inner" if settings.mode == "tunnel" else "outer"
    prefix = 32 if settings.ip_version == 4 else 128
    # 0 means "never start a rekey". rand_time = 0 makes the timing exact instead of random.
    ike_rekey = f"{settings.ike_lifetime}s" if gateway == "gw-a" else "0"
    child_rekey = f"{settings.child_lifetime}s" if gateway == "gw-a" else "0"

    return f"""\
# Generated by testbed/generate_config.py ({name}). Do not edit by hand.
connections {{
  lab {{
    version = 2
    local_addrs = {local["outer"]}
    remote_addrs = {remote["outer"]}
    proposals = {settings.ike_proposal}
    mobike = {"yes" if settings.mobike else "no"}
    rekey_time = {ike_rekey}
    rand_time = 0
    local {{
      auth = psk
      id = {gateway}
    }}
    remote {{
      auth = psk
      id = {peer}
    }}
    children {{
      net {{
        local_ts = {local[side]}/{prefix}
        remote_ts = {remote[side]}/{prefix}
        esp_proposals = {esp_proposal}
        mode = {settings.mode}
        rekey_time = {child_rekey}
        rand_time = 0
        start_action = none
      }}
    }}
  }}
}}

secrets {{
  ike-lab {{
    id-1 = gw-a
    id-2 = gw-b
    # LAB ONLY. Never reuse this key anywhere real.
    secret = "{LAB_PSK}"
  }}
}}
"""


def build_labels(name, settings):
    """Return the ground truth for this config, as written to labels.json."""
    esp_proposal, ike, esp = resolve(settings)
    return {
        "name": name,
        "mode": settings.mode,
        "ip_version": settings.ip_version,
        "pfs": settings.pfs,
        "ike_lifetime": settings.ike_lifetime,
        "child_lifetime": settings.child_lifetime,
        "mobike": settings.mobike,
        "ike_version": 2,
        "auth": "psk",
        "ike_proposal": settings.ike_proposal,
        "esp_proposal": esp_proposal,
        "ike": {
            "encryption": ike["encryption"],
            "integrity": ike["integrity"],
            "prf": ike["prf"],
            "dh_group": DH_GROUPS[ike["dh"]],
        },
        "esp": {
            "encryption": esp["encryption"],
            "integrity": esp["integrity"],
            "dh_group": DH_GROUPS.get(esp["dh"]),
        },
    }


def write_config(name, settings, configs_dir=CONFIGS_DIR):
    """Write both gateway configs and labels.json. Return the folder they are in."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        raise ValueError("the name may only use a-z, 0-9 and '-'")
    # Build everything first, so bad settings never leave half-written files behind.
    files = {
        f"{gateway}/swanctl.conf": render_config(name, settings, gateway)
        for gateway in ("gw-a", "gw-b")
    }
    files["labels.json"] = json.dumps(build_labels(name, settings), indent=2) + "\n"

    folder = Path(configs_dir) / name
    for filename, text in files.items():
        path = folder / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return folder


def list_presets():
    for name, (description, s) in PRESETS.items():
        print(f"{name}: {description}")
        print(f"    mode={s.mode} pfs={'on' if s.pfs else 'off'} ip_version={s.ip_version}")
        print(f"    ike={s.ike_proposal} esp={s.esp_proposal}")
        print(f"    ike_lifetime={s.ike_lifetime}s child_lifetime={s.child_lifetime}s", end=" ")
        print(f"mobike={'on' if s.mobike else 'off'}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Write strongSwan configs and labels.json for one lab tunnel (LAB ONLY)."
    )
    parser.add_argument("--list", action="store_true", help="show the presets and exit")
    parser.add_argument("--preset", choices=PRESETS, help="start from a preset")
    parser.add_argument("--name", help="output folder name (default: the preset's name)")
    parser.add_argument("--mode", choices=["tunnel", "transport"])
    parser.add_argument("--ike-proposal", help="for example aes256-sha256-modp2048")
    parser.add_argument("--esp-proposal", help="for example aes256gcm16 or aes128-sha256")
    parser.add_argument("--pfs", choices=["on", "off"])
    parser.add_argument("--ip-version", type=int, choices=[4, 6])
    parser.add_argument("--ike-lifetime", type=int, metavar="SECONDS", help="default: 60")
    parser.add_argument("--child-lifetime", type=int, metavar="SECONDS", help="default: 20")
    parser.add_argument("--mobike", choices=["on", "off"], help="default: off")
    args = parser.parse_args(argv)

    if args.list:
        list_presets()
        return

    chosen = {
        "mode": args.mode,
        "ike_proposal": args.ike_proposal,
        "esp_proposal": args.esp_proposal,
        "pfs": None if args.pfs is None else args.pfs == "on",
        "ip_version": args.ip_version,
    }
    optional = {
        "ike_lifetime": args.ike_lifetime,
        "child_lifetime": args.child_lifetime,
        "mobike": None if args.mobike is None else args.mobike == "on",
    }
    changes = {key: value for key, value in (chosen | optional).items() if value is not None}
    if args.preset and changes and not args.name:
        parser.error("give a --name when you change a preset's settings")
    if args.name in PRESETS and (changes or args.name != args.preset):
        parser.error(f"the name '{args.name}' is reserved for the preset, choose another")
    if not args.preset and not args.name:
        parser.error("give a --preset, or a --name with your own settings (see --list)")

    values = vars(PRESETS[args.preset][1]) | changes if args.preset else changes
    missing = [f"--{key.replace('_', '-')}" for key in chosen if key not in values]
    if missing:
        parser.error(f"without a --preset you also need: {', '.join(missing)}")

    try:
        folder = write_config(args.name or args.preset, Settings(**values))
    except ValueError as error:
        parser.error(str(error))
    print(f"Wrote gw-a/swanctl.conf, gw-b/swanctl.conf and labels.json to {folder}")


if __name__ == "__main__":
    main()

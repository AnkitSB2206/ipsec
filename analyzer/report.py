#!/usr/bin/env python3
"""Turn the findings about a capture into two HTML reports. All wording is fixed text.

Example (run from the repo root):
    python3 -m analyzer.report capture.pcap --output my-report

It writes two files that open in any browser, without internet access:
    executive.html   one page for a manager: score, coverage, top three issues and what to do
    technical.html   every finding with its evidence, and every check that could not run
"""

import argparse
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import jinja2

from analyzer import parser, rules

TOP_ISSUES = 3


@dataclass
class Text:
    check: str  # the name of the check, for the list of checks that could not run
    issue: str  # the problem, for a manager
    risk: str  # why it matters
    action: str  # what to do about it


OLD_GROUP_ACTION = (
    "Ask the network team to choose a stronger key exchange on both ends. "
    "The technical report names the setting."
)
STRONG_CIPHER_ACTION = "Ask the network team to switch both ends to AES-256 encryption."

TEXTS = {
    "ike-v1": Text(
        "IKEv1 in use",
        "The VPN uses an outdated protocol to set up its connections.",
        "It was officially retired, so weaknesses found in it may never be fixed.",
        "Plan a move to the current version, IKEv2, on both ends.",
    ),
    "ike-dh-group-1": Text(
        "DH group 1",
        "The two ends agree on their secret keys in a way that is easily broken.",
        "Someone who records the traffic can work out the keys within hours, with cheap hardware.",
        OLD_GROUP_ACTION,
    ),
    "ike-dh-group-2": Text(
        "DH group 2",
        "The two ends agree on their secret keys in a way that is too weak today.",
        "A well-funded attacker who records the traffic could work out the keys.",
        OLD_GROUP_ACTION,
    ),
    "ike-dh-group-5": Text(
        "DH group 5",
        "The two ends agree on their secret keys in a way that is too weak today.",
        "The safety margin is too small to protect against a state-level attacker.",
        OLD_GROUP_ACTION,
    ),
    "ike-dh-group-22": Text(
        "DH group 22",
        "The two ends agree on their secret keys in a way that is too weak today.",
        "The method must no longer be used, because researchers have the means to undermine it.",
        OLD_GROUP_ACTION,
    ),
    "ike-dh-group-23": Text(
        "DH group 23",
        "The two ends agree on their secret keys with a method that experts do not trust.",
        "It was never fully explained how its numbers were chosen, so a flaw cannot be ruled out.",
        OLD_GROUP_ACTION,
    ),
    "ike-dh-group-24": Text(
        "DH group 24",
        "The two ends agree on their secret keys with a method that experts do not trust.",
        "It was never fully explained how its numbers were chosen, so a flaw cannot be ruled out.",
        OLD_GROUP_ACTION,
    ),
    "ike-null": Text(
        "NULL encryption",
        "The messages that control the VPN are not encrypted at all.",
        "Anyone who can see the traffic can read who connects and which settings are used.",
        STRONG_CIPHER_ACTION,
    ),
    "ike-des": Text(
        "DES encryption",
        "The messages that control the VPN use encryption from the 1970s.",
        "It can be broken with ordinary hardware, so it gives no real protection.",
        STRONG_CIPHER_ACTION,
    ),
    "ike-3des": Text(
        "3DES encryption",
        "The messages that control the VPN use outdated encryption (3DES).",
        "The US standards body NIST has not allowed it for new traffic since the end of 2023.",
        STRONG_CIPHER_ACTION,
    ),
    "ike-md5": Text(
        "MD5 for integrity or PRF",
        "The VPN checks its control messages with a broken method (MD5).",
        "Current standards forbid it, and its known weaknesses keep growing.",
        "Ask the network team to replace MD5 with SHA-256 on both ends.",
    ),
    "ike-sha1": Text(
        "SHA-1 for integrity or PRF",
        "The VPN checks its control messages with an ageing method (SHA-1).",
        "It is still allowed here, but it is being phased out everywhere.",
        "Replace SHA-1 with SHA-256 at the next planned change.",
    ),
    "ike-aes-128": Text(
        "AES with a 128-bit key",
        "The VPN uses the shorter of two good encryption key lengths.",
        "This is acceptable today. The longer key leaves more margin for the future.",
        "No change is needed now.",
    ),
    "pfs-missing": Text(
        "Missing PFS",
        "New keys seem to be derived from old ones, instead of being made fresh.",
        "If one secret leaks, more of the recorded traffic can be unlocked with it.",
        'Ask the network team to turn on "perfect forward secrecy" on both ends.',
    ),
    "esp-long-key-use": Text(
        "Time that one key stays in use",
        "The VPN keeps using the same keys for too long.",
        "The longer a key is used, the more traffic is exposed if it leaks.",
        "Ask the network team to replace the keys at least every 8 hours.",
    ),
}

HIDDEN_NAMES = {
    "esp_encryption": "Encryption of the data itself (ESP cipher)",
    "esp_integrity": "Integrity protection of the data itself (ESP integrity)",
    "mode": "Tunnel or transport mode",
    "identities": "Identities of the two sides",
    "authentication_method": "Authentication method",
}

templates = jinja2.Environment(
    loader=jinja2.FileSystemLoader(Path(__file__).resolve().parent / "templates"),
    autoescape=True,  # values from a capture must never become HTML
    undefined=jinja2.StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)


def top_issues(tunnel):
    """The most severe findings. Information that costs no points is not an issue."""
    issues = [finding for finding in tunnel["findings"] if finding["severity"] != "info"]
    return issues[:TOP_ISSUES], len(issues)


def render(assessment, capture_name, created, nav=None, notice=None):
    """Take the output of rules.assess(). Return {file name: HTML}.

    The web app sets nav, the report being shown, to get links between the reports, and notice to
    show a warning.
    """
    values = {
        "tunnels": assessment["tunnels"],
        "capture": capture_name,
        "created": created,
        "nav": nav,
        "notice": notice,
        "texts": TEXTS,
        "top_issues": top_issues,
        "weights": rules.WEIGHTS,
        "hidden": {HIDDEN_NAMES[key]: reason for key, reason in parser.HIDDEN.items()},
    }
    return {
        f"{name}.html": templates.get_template(f"{name}.html.j2").render(values)
        for name in ("executive", "technical")
    }


def main(argv=None):
    arguments = argparse.ArgumentParser(description="Write two HTML reports about a capture.")
    arguments.add_argument("capture", type=Path, help="a .pcap or .pcapng file")
    arguments.add_argument("--output", type=Path, required=True, help="the folder to write to")
    arguments.add_argument("--name", help="the name shown in the reports (default: the file name)")
    args = arguments.parse_args(argv)
    try:
        assessment = rules.assess(parser.parse(args.capture))
    except parser.CaptureFileError as error:
        sys.exit(f"Error: {error}")
    reports = render(assessment, args.name or args.capture.name, date.today().isoformat())
    args.output.mkdir(parents=True, exist_ok=True)
    for name, html in reports.items():
        (args.output / name).write_text(html, encoding="utf-8")
        print(f"Wrote {args.output / name}")


if __name__ == "__main__":
    main()

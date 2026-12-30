#!/usr/bin/env python3
"""Make many labelled captures unattended, from one matrix file. LAB ONLY.

Example (run from the repo root):
    python3 testbed/run_matrix.py testbed/matrices/first-batch.json

A matrix file is JSON. Every combination of the listed values is captured "repeats" times:
    {
      "modes": ["tunnel", "transport"],
      "proposals": [{"ike": "aes256-sha256", "esp": "aes256gcm16"}],
      "dh_groups": ["modp2048", "ecp256"],
      "pfs": [true, false],
      "ip_versions": [4, 6],
      "traffic": ["icmp", "http"],
      "repeats": 1
    }
Optional: "child_lifetimes": [20, 86400], the seconds until the data keys are replaced. If it is
longer than 5 minutes, the capture is short and contains no rekey (see capture.py).

Leave the DH group out of the proposals. It is added to the IKE proposal, and with PFS on also
to the ESP proposal.

Output, in data/raw/<matrix file name>/ (git-ignored):
    <capture folders>    one per capture, see capture.py
    manifest.jsonl       the index: one line of JSON per capture, with its folder and labels
    run.log              what was captured, skipped or failed, and when

To stop, press Ctrl+C. Run the same command again to continue: captures that already have
labels are kept, and only missing or failed ones are made. Captures with bad timing are kept too,
with "timing": {"ok": false} in their labels. To replace one, delete its folder and run again.
"""

import argparse
import itertools
import json
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

import capture as cap
import generate_config as gen

MATRIX_KEYS = {"modes", "proposals", "dh_groups", "pfs", "ip_versions", "traffic", "repeats"}
DEFAULT_LIFETIME = gen.Settings.child_lifetime


def load_matrix(path):
    """Read a matrix file and check its overall shape."""
    matrix = json.loads(Path(path).read_text())
    if isinstance(matrix, dict):
        matrix.setdefault("child_lifetimes", [DEFAULT_LIFETIME])
    if not isinstance(matrix, dict) or set(matrix) != MATRIX_KEYS | {"child_lifetimes"}:
        raise ValueError(
            f"a matrix file needs exactly these keys: {', '.join(sorted(MATRIX_KEYS))}"
        )
    if type(matrix["repeats"]) is not int or matrix["repeats"] < 1:
        raise ValueError("repeats must be a whole number, 1 or more")
    for key in set(matrix) - {"repeats"}:
        if not isinstance(matrix[key], list) or not matrix[key]:
            raise ValueError(f"{key} must be a list with at least one value")
    for proposal in matrix["proposals"]:
        if not isinstance(proposal, dict) or set(proposal) != {"ike", "esp"}:
            raise ValueError('each proposal needs "ike" and "esp"')
    if not all(isinstance(pfs, bool) for pfs in matrix["pfs"]):
        raise ValueError("pfs values must be true or false")
    if not all(type(seconds) is int for seconds in matrix["child_lifetimes"]):
        raise ValueError("child_lifetimes must be whole numbers of seconds")
    unknown = set(matrix["traffic"]) - set(cap.TRAFFIC)
    if unknown:
        raise ValueError(f"unknown traffic type: {', '.join(sorted(unknown))}")
    return matrix


def expand(matrix):
    """Return ({config name: settings}, [(config name, why it is invalid)])."""
    valid, invalid = {}, []
    for mode, ip, proposal, dh, pfs, lifetime in itertools.product(
        matrix["modes"],
        matrix["ip_versions"],
        matrix["proposals"],
        matrix["dh_groups"],
        matrix["pfs"],
        matrix.get("child_lifetimes", [DEFAULT_LIFETIME]),
    ):
        ike, esp = f"{proposal['ike']}-{dh}", proposal["esp"]
        name = f"{mode}-ipv{ip}-ike-{ike}-esp-{esp}-{'pfs' if pfs else 'nopfs'}"
        if lifetime != DEFAULT_LIFETIME:
            name += f"-life{lifetime}"
        settings = gen.Settings(mode, ike, esp, pfs, ip, child_lifetime=lifetime)
        try:
            gen.resolve(settings)
        except ValueError as error:
            invalid.append((name, str(error)))
        else:
            valid[name] = settings
    return valid, invalid


def finished_captures(folder):
    """Return the labels of every finished capture in the dataset folder, plus its location."""
    return [
        {"folder": path.parent.name, **json.loads(path.read_text())}
        for path in sorted(folder.glob("*/labels.json"))
    ]


def write_manifest(folder):
    """Rebuild the index from the labels files, so the two can never disagree."""
    lines = [json.dumps(entry) + "\n" for entry in finished_captures(folder)]
    temporary = folder / "manifest.jsonl.tmp"
    temporary.write_text("".join(lines))
    temporary.replace(folder / "manifest.jsonl")  # in one step, so it is never half-written


def plan(matrix, configs, done):
    """List the (config name, traffic) captures still to make.

    One full round of all combinations comes before the next repeat, so a run that is
    stopped early still covers as many different settings as possible.
    """
    have = Counter((entry["config"], entry["traffic"]) for entry in done)
    return [
        (name, traffic)
        for repeat in range(matrix["repeats"])
        for name in configs
        for traffic in matrix["traffic"]
        if have[name, traffic] <= repeat
    ]


def run_matrix(matrix, folder):
    """Make all missing captures. Return the number that failed."""
    cap.check_lab_is_free()
    folder.mkdir(parents=True, exist_ok=True)

    def log(message):
        line = f"{datetime.now().astimezone():%Y-%m-%d %H:%M:%S} {message}"
        print(line, flush=True)
        with (folder / "run.log").open("a") as file:
            file.write(line + "\n")

    configs, invalid = expand(matrix)
    for name, reason in invalid:
        log(f"SKIPPED {name}: {reason}")
    write_manifest(folder)
    todo = plan(matrix, configs, finished_captures(folder))
    total = len(configs) * len(matrix["traffic"]) * matrix["repeats"]
    log(f"START {len(todo)} of {total} captures to make, {len(invalid)} invalid combinations")

    started = time.monotonic()
    failed = bad_timing = 0
    for number, (name, traffic) in enumerate(todo, 1):
        label = f"[{number}/{len(todo)}] {name} {traffic}"
        try:
            gen.write_config(name, configs[name])
            result = cap.capture(name, traffic, folder)
        except (cap.CaptureError, ValueError, OSError) as error:
            failed += 1
            log(f"FAILED {label}: {error}")
        except KeyboardInterrupt:
            log(f"STOPPED during {label}. Run the same command to continue.")
            raise
        else:
            write_manifest(folder)
            timing = json.loads((result / "labels.json").read_text())["timing"]
            if timing["ok"]:
                log(f"OK {label}: {result.name}")
            else:
                bad_timing += 1
                log(f"BAD TIMING {label}: {result.name} {timing}")
    minutes = (time.monotonic() - started) / 60
    log(
        f"END {len(todo) - failed} captured ({bad_timing} with bad timing), {failed} failed, "
        f"{minutes:.1f} minutes"
    )
    return failed


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Make many labelled captures from a matrix file (LAB ONLY)."
    )
    parser.add_argument("matrix", type=Path, help="a JSON file, see testbed/matrices/")
    args = parser.parse_args(argv)
    try:
        failed = run_matrix(load_matrix(args.matrix), cap.RAW_DIR / args.matrix.stem)
    except (cap.CaptureError, ValueError, OSError) as error:
        sys.exit(f"Cannot run the matrix: {error}")
    except KeyboardInterrupt:
        sys.exit(130)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

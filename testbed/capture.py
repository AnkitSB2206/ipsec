#!/usr/bin/env python3
"""Make one labelled capture of a lab tunnel, with one command. LAB ONLY.

Examples (run from the repo root):
    python3 testbed/capture.py weak icmp
    python3 testbed/capture.py my-config http     (a config made with generate_config.py)

It writes the config, starts the gateways, captures while traffic runs through the tunnel,
waits for a rekey, and shuts the lab down again. It takes about 40 seconds.

Output, in a new folder data/raw/<config>-<traffic>-<time>/ (git-ignored):
    capture.pcap    IKE and ESP packets between the gateways
    labels.json     the true settings of this capture
    keys/           the keys to decrypt it (see testbed/wireshark-keys.sh)

labels.json is written last, and only if everything worked. A folder without it is a failed
run, so do not use it.

Timing check: a VM clock that jumps or runs at the wrong speed spoils the packet times. So each
capture is checked, and labels.json gets "timing": {"ok": false, ...} if something is wrong.
Do not use the packet times of such a capture.
"""

import argparse
import itertools
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import fields
from datetime import UTC, datetime
from pathlib import Path

import generate_config as gen

TESTBED = Path(__file__).resolve().parent
RAW_DIR = TESTBED.parent / "data" / "raw"
GATEWAYS = ("gw-a", "gw-b")

CAPTURE_FILTER = "udp port 500 or udp port 4500 or esp"
PLAIN_SECONDS = 10  # how long traffic runs when we do not wait for a rekey
AFTER_REKEY_SECONDS = 6  # traffic after the rekey, so packets with the new keys are captured
COMMAND_TIMEOUT = 900  # give up on a stuck command (the first image build takes minutes)
PING_INTERVAL = 0.5  # seconds between pings
QUIET_SECONDS = 0.2  # a packet from gw-a after this much silence starts a new request
MAX_CLOCK_DRIFT = 0.001  # clock speed error allowed: 0.1 percent (a good clock has under 0.01)
LONGEST_WAIT = 300  # do not wait for a rekey if the child lifetime is longer than this


class CaptureError(Exception):
    """Something went wrong, so this run must not produce labels."""


# --- Running commands ---


def run(*command, env=None):
    """Run a command and return its output. Raise CaptureError if it fails."""
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, env=env, check=False, timeout=COMMAND_TIMEOUT
        )
    except subprocess.TimeoutExpired as error:
        raise CaptureError(f"command got stuck: {' '.join(command)}") from error
    if result.returncode:
        output = (result.stdout + result.stderr).strip()
        raise CaptureError(f"command failed: {' '.join(command)}\n{output}")
    return result.stdout


def in_gateway(gateway, *command):
    return run("docker", "exec", gateway, *command)


def in_background(gateway, *command):
    return run("docker", "exec", "-d", gateway, *command)


def wait_until(check, what, seconds=20):
    """Repeat check() until it is true, for at most this many seconds."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except CaptureError:
            pass  # not ready yet
        time.sleep(0.2)
    raise CaptureError(f"gave up waiting for {what}")


# --- Time ---


def hardware_time():
    """Seconds from a hardware timer that time sync (chrony, VMware) never adjusts."""
    return time.clock_gettime(time.CLOCK_MONOTONIC_RAW)


def gaps(times):
    return [later - earlier for earlier, later in itertools.pairwise(times)]


def request_times(packets, sender):
    """The times at which gw-a started a request, from tcpdump's text output."""
    times = []
    previous = float("-inf")
    for when, source in re.findall(r"^(\d+\.\d+) IP6? (\S+) > \S+ ESP", packets, re.MULTILINE):
        # abs(), because a clock that jumps back must not hide a request.
        if source == sender and abs(float(when) - previous) > QUIET_SECONDS:
            times.append(float(when))
        previous = float(when)
    return times


def check_timing(captured, sent_gaps, max_gap_error, clock_drift, seconds):
    """Compare the captured request times with what was sent, and the clock with the hardware.

    captured: request times in the capture. sent_gaps: gaps between the requests sent.
    max_gap_error: how far these may differ, in seconds, see TRAFFIC.
    clock_drift: how far the clock moved against the hardware timer during those seconds.
    """
    captured_gaps = gaps(captured)
    gap_error = None  # stays None if requests are missing, or extra ones appear
    if captured_gaps and len(captured_gaps) == len(sent_gaps):
        gap_error = max(abs(a - b) for a, b in zip(captured_gaps, sent_gaps, strict=True))
    return {
        "ok": gap_error is not None
        and gap_error <= max_gap_error
        and abs(clock_drift) <= MAX_CLOCK_DRIFT * seconds,
        "largest_gap_error_ms": None if gap_error is None else round(gap_error * 1000, 1),
        "clock_drift_ms": round(clock_drift * 1000, 1),
    }


# --- Traffic types ---
# To add one: write a function that sends traffic from gw-a to gw-b for the given number of
# seconds, and add it to TRAFFIC with the gap error to allow. For the timing check, it must return
# the gaps in seconds between the requests it sent, and leave more than QUIET_SECONDS of silence
# between them.


def send_icmp(source, target, seconds):
    """Ping twice per second."""
    output = in_gateway(
        "gw-a", "ping", "-i", str(PING_INTERVAL), "-w", str(seconds), "-I", source, target
    )
    sent = int(re.search(r"(\d+) packets transmitted", output)[1])
    return [PING_INTERVAL] * (sent - 1)


def send_http(source, target, seconds):
    """Fetch a 20 kB web page from gw-b once per second."""
    in_background(
        "gw-b", "python3", "-m", "http.server", "80", "--bind", target, "--directory", "/srv/www"
    )
    url = f"http://[{target}]/" if ":" in target else f"http://{target}/"
    fetch = ("curl", "-fsS", "--max-time", "5", "-o", "/dev/null", "--interface", source, url)
    # Test the server from gw-b itself, so that the test does not show up in the capture.
    wait_until(
        lambda: in_gateway("gw-b", "curl", "-fsS", "-o", "/dev/null", url) == "",
        "gw-b's web server",
    )
    sent = []
    deadline = hardware_time() + seconds
    while hardware_time() < deadline:
        sent.append(hardware_time())
        in_gateway("gw-a", *fetch)
        time.sleep(1)
    return gaps(sent)


# For each type: the function, and how many seconds a gap may differ from what was sent. One ping
# program sends all pings, so they are precise. Each web request starts a new program in the
# container, which takes a varying number of milliseconds.
TRAFFIC = {"icmp": (send_icmp, 0.015), "http": (send_http, 0.05)}


# --- Settings and labels ---


def load_settings(name, configs_dir=gen.CONFIGS_DIR):
    """Return the settings for a preset, or for a config made earlier."""
    if name in gen.PRESETS:
        return gen.PRESETS[name][1]
    labels_file = Path(configs_dir) / name / "labels.json"
    if not labels_file.is_file():
        raise CaptureError(
            f"no preset or config called '{name}'. Make it first with generate_config.py"
        )
    labels = json.loads(labels_file.read_text())
    names = [field.name for field in fields(gen.Settings)]
    return gen.Settings(**{key: labels[key] for key in names if key in labels})


def expects_rekey(settings):
    return settings.child_lifetime <= LONGEST_WAIT


def traffic_seconds(settings):
    """How long to send traffic: past the first rekey, if that is not too far away."""
    if expects_rekey(settings):
        return settings.child_lifetime + AFTER_REKEY_SECONDS
    return PLAIN_SECONDS


def tunnel_addresses(settings):
    """The addresses on gw-a and gw-b whose traffic the tunnel protects."""
    side = "inner" if settings.mode == "tunnel" else "outer"
    return tuple(gen.ADDRESSES[settings.ip_version][gateway][side] for gateway in GATEWAYS)


def count_child_rekeys(packets):
    """Count rekeys of the data keys in tcpdump's text output.

    Every new set of keys gets a new SPI (an ID number in each ESP packet), so the number of
    rekeys is the number of different SPIs in one direction, minus one.
    """
    spis = {}
    for sender, spi in re.findall(r"IP6? (\S+) > \S+ ESP\(spi=(0x[0-9a-f]+)", packets):
        spis.setdefault(sender, set()).add(spi)
    if len(spis) != 2:
        raise CaptureError("the capture does not contain ESP packets in both directions")
    return min(len(found) for found in spis.values()) - 1


def build_labels(config, settings, traffic, started, child_rekeys, timing):
    """The ground truth of one capture: the config's labels plus facts about this run."""
    labels = gen.build_labels(config, settings)
    del labels["name"]
    return {
        "config": config,
        "traffic": traffic,
        "timestamp": started.isoformat(timespec="seconds"),
        "child_rekeys": child_rekeys,
        "timing": timing,
        **labels,
    }


# --- The capture itself ---


def check_lab_is_free():
    running = run("docker", "ps", "-a", "--format", "{{.Names}}").split()
    if any(gateway in running for gateway in GATEWAYS):
        raise CaptureError(
            "the lab is already in use. If you no longer need it, run `docker compose down` "
            "in testbed/ and try again"
        )


def record(settings, traffic):
    """Capture one tunnel from its first packet on. The gateways must be running.

    Return the number of rekeys and the result of the timing check.
    """
    for gateway in GATEWAYS:
        wait_until(
            lambda gateway=gateway: "lab:" in in_gateway(gateway, "swanctl", "--list-conns"),
            f"strongSwan on {gateway}",
        )

    print("Starting the capture and the tunnel")
    in_background(
        "gw-a", "tcpdump", "-i", "eth0", "-n", "-U", "-w", "/captures/capture.pcap", CAPTURE_FILTER
    )
    # tcpdump writes the file header once it is listening.
    wait_until(
        lambda: in_gateway("gw-a", "stat", "-c", "%s", "/captures/capture.pcap").strip() != "0",
        "tcpdump",
    )
    in_gateway("gw-a", "swanctl", "--initiate", "--child", "net", "--timeout", "10")

    seconds = traffic_seconds(settings)
    print(f"Sending {traffic} traffic for {seconds} seconds")
    send, max_gap_error = TRAFFIC[traffic]
    clock_start, hardware_start = time.time(), hardware_time()
    sent_gaps = send(*tunnel_addresses(settings), seconds)
    elapsed = hardware_time() - hardware_start
    clock_drift = time.time() - clock_start - elapsed

    time.sleep(2)  # let tcpdump write its last packets
    in_gateway("gw-a", "pkill", "-INT", "tcpdump")
    wait_until(lambda: "tcpdump" not in in_gateway("gw-a", "ps", "-eo", "comm"), "tcpdump to stop")

    packets = in_gateway("gw-a", "tcpdump", "-n", "-tt", "-r", "/captures/capture.pcap")
    rekeys = count_child_rekeys(packets)
    if expects_rekey(settings) and rekeys < 1:
        raise CaptureError("no rekey in the capture, although the child lifetime is short")
    sender = gen.ADDRESSES[settings.ip_version]["gw-a"]["outer"]
    timing = check_timing(
        request_times(packets, sender), sent_gaps, max_gap_error, clock_drift, elapsed
    )
    return rekeys, timing


def capture(config, traffic, raw_dir=None):
    """Make one labelled capture. Return the folder it is in, inside raw_dir (data/raw/)."""
    settings = load_settings(config)
    check_lab_is_free()
    # Write the config again, so that it always matches the labels.
    config_dir = gen.write_config(config, settings)

    started = datetime.now(UTC)
    folder = (raw_dir or RAW_DIR) / f"{config}-{traffic}-{started:%Y%m%dT%H%M%SZ}"
    (folder / "keys").mkdir(parents=True)

    env = os.environ | {
        "LAB_CONFIG": str(config_dir.relative_to(TESTBED)),
        "LAB_CAPTURES": str(folder),
    }
    compose = ("docker", "compose", "-f", str(TESTBED / "docker-compose.yml"))
    try:
        print(f"Starting the gateways with config '{config}'")
        run(*compose, "up", "-d", "--build", env=env)
        try:
            rekeys, timing = record(settings, traffic)
        finally:
            # The container writes as root. Hand the files to the user running this script.
            owner = f"{os.getuid()}:{os.getgid()}"
            in_gateway("gw-a", "chown", "-R", owner, "/captures")
    finally:
        print("Shutting the lab down")
        run(*compose, "down", "--timeout", "1", env=env)

    labels = build_labels(config, settings, traffic, started, rekeys, timing)
    (folder / "labels.json").write_text(json.dumps(labels, indent=2) + "\n")
    return folder


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Make one labelled capture of a lab tunnel (LAB ONLY)."
    )
    parser.add_argument("config", help="a preset, or a config made with generate_config.py")
    parser.add_argument("traffic", choices=TRAFFIC, help="the traffic to send")
    args = parser.parse_args(argv)
    try:
        folder = capture(args.config, args.traffic)
    except (CaptureError, ValueError) as error:
        sys.exit(f"Capture failed: {error}")
    labels = json.loads((folder / "labels.json").read_text())
    print(f"Done, with {labels['child_rekeys']} rekey(s) of the data keys: {folder}")
    if not labels["timing"]["ok"]:
        print(f"WARNING: bad timing, check the VM's clock: {labels['timing']}")


if __name__ == "__main__":
    main()

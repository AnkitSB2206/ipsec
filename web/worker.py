"""Runs inside the sandbox: read a capture from standard input, print the assessment as JSON.

Started by sandbox.py only. It must not import anything from the web app.
"""

import json
import resource
import struct
import sys

MEGABYTE = 1024 * 1024
MEMORY_LIMIT = 1024 * MEGABYTE
CPU_SECONDS = 30
CAPTURE_FILE = "/tmp/capture"  # in the sandbox's own memory-only /tmp

for name, limit in (
    ("RLIMIT_AS", MEMORY_LIMIT),
    ("RLIMIT_CPU", CPU_SECONDS),
    ("RLIMIT_FSIZE", 25 * MEGABYTE),
    ("RLIMIT_NOFILE", 64),
    ("RLIMIT_CORE", 0),
):
    resource.setrlimit(getattr(resource, name), (limit, limit))

from analyzer import overview, parser, rules


def is_cut_short(data):
    """Say whether the file ends in the middle of a packet, so that packets are missing."""
    pcapng = data[:4] == b"\n\r\r\n"
    if pcapng:
        order = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
        position, header = 0, 12
    else:
        order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        position, header = 24, 16
    while position + header <= len(data):
        if pcapng:
            length = struct.unpack_from(order + "I", data, position + 4)[0]
            if length < header:
                return True
        else:
            length = header + struct.unpack_from(order + "I", data, position + 8)[0]
        position += length
    return position != len(data)


def main():
    data = sys.stdin.buffer.read()
    with open(CAPTURE_FILE, "wb") as file:
        file.write(data)
    try:
        parsed = parser.parse(CAPTURE_FILE)
    except parser.CaptureFileError:
        result = {"error": "unreadable"}
    else:
        assessment = rules.assess(parsed)
        for assessed, tunnel in zip(assessment["tunnels"], parsed["tunnels"], strict=True):
            assessed["overview"] = overview.describe(tunnel)
        result = {
            "assessment": assessment,
            "damaged": is_cut_short(data) or bool(parsed["unreadable_packets"]),
        }
    json.dump(result, sys.stdout)


if __name__ == "__main__":
    main()

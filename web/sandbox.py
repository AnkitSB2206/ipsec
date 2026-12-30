"""Parse an untrusted capture in a separate process that has no network and sees no user files.

The process runs in bubblewrap (bwrap). It gets the capture through a pipe, so the capture is never
written to disk. There is no fallback: without a working sandbox, nothing is parsed.
"""

import asyncio
import json
import sys
from contextlib import suppress
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TIME_LIMIT = 30  # seconds; the slowest 20 MB capture we could build took 17
MAX_OUTPUT = 256 * 1024  # bytes; a normal result has a few kB, and about 2 kB per tunnel
EMPTY_CAPTURE = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")


class AnalysisError(Exception):
    """The capture could not be analysed. The message is safe to show to the user."""


def command():
    environment = Path(sys.prefix)  # the Python environment with Scapy
    return [
        "bwrap",
        "--unshare-all",  # no network, and no view of other processes
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--cap-drop", "ALL",
        "--clearenv",
        "--setenv", "HOME", "/tmp",
        "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        # Only these are visible, and read-only: system libraries, Python, and the parser.
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--proc", "/proc",
        "--dev", "/dev",
        "--size", str(64 * 1024 * 1024), "--tmpfs", "/tmp",
        "--ro-bind", str(environment), str(environment),
        "--ro-bind", str(ROOT / "analyzer"), "/app/analyzer",
        "--ro-bind", str(ROOT / "web" / "worker.py"), "/app/worker.py",
        "--remount-ro", "/",
        "--chdir", "/app",
        str(environment / "bin" / "python"), "/app/worker.py",
    ]  # fmt: skip


async def run(arguments, data, time_limit=TIME_LIMIT, max_output=MAX_OUTPUT):
    """Run a command with data as its input. Return its output, or raise AnalysisError."""
    process = await asyncio.create_subprocess_exec(
        *arguments,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )

    async def send():
        with suppress(ConnectionError):  # the process may stop reading early
            process.stdin.write(data)
            await process.stdin.drain()
        process.stdin.close()

    async def receive():
        output = bytearray()
        while part := await process.stdout.read(65536):
            output += part
            if len(output) > max_output:
                raise AnalysisError("This capture contains too many connections to report on.")
        return bytes(output)

    sender = asyncio.create_task(send())
    try:
        async with asyncio.timeout(time_limit):
            output = await receive()
            status = await process.wait()
    except TimeoutError:
        raise AnalysisError(
            f"The analysis took more than {time_limit} seconds and was stopped. "
            "Try a shorter capture."
        ) from None
    finally:
        sender.cancel()
        if process.returncode is None:
            process.kill()  # this also ends everything inside the sandbox
            while await process.stdout.read(65536):  # wait() hangs if output is left unread
                pass
            await process.wait()
    if status:
        raise AnalysisError("The capture could not be analysed. It may be damaged.")
    return output


async def analyse(data):
    """Return (assessment, whether the file is damaged) for the bytes of a capture file."""
    output = await run(command(), data)
    try:
        result = json.loads(output)
    except ValueError:
        raise AnalysisError("The capture could not be analysed. It may be damaged.") from None
    if "error" in result:
        raise AnalysisError("This file is not a readable capture. It may be damaged.")
    return result["assessment"], result["damaged"]


async def check():
    """Fail unless the sandbox works. Called when the app starts."""
    try:
        assessment, _ = await analyse(EMPTY_CAPTURE)
    except (AnalysisError, OSError) as error:
        raise RuntimeError(
            "The sandbox does not work, so the app will not start. Is bubblewrap installed? "
            "On Ubuntu: sudo apt install bubblewrap"
        ) from error
    if assessment["tunnels"]:
        raise RuntimeError("The sandbox gave a wrong answer, so the app will not start.")

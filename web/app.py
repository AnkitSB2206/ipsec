#!/usr/bin/env python3
"""The web app: upload a capture, get the two reports.

Run it from the repo root, then open http://127.0.0.1:8000 in a browser:
    .venv/bin/python -m web.app

Only this computer can reach it. Before it goes online, see "Before the public launch" in
docs/THREAT_MODEL.md.
"""

import argparse
import asyncio
import logging
import time
from contextlib import asynccontextmanager, suppress
from datetime import date
from pathlib import Path

import jinja2
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartParser

from analyzer import report
from web import sandbox
from web.limits import RateLimit, ReportStore

MEGABYTE = 1024 * 1024
MAX_UPLOAD = 20 * MEGABYTE
MAX_BODY = MAX_UPLOAD + 10_000  # the form around the file needs a little room
MAX_DISCARD = 200 * MEGABYTE  # see refuse()
UPLOAD_SECONDS = 60
REPORT_MINUTES = 15
ANALYSES_AT_ONCE = 2

EXTENSIONS = (".pcap", ".pcapng")
# The first four bytes of pcap (both byte orders, micro- and nanoseconds) and pcapng files.
MAGIC = {bytes.fromhex(m) for m in ("d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d", "0a0d0d0a")}

# Not in the repo, because *.pcap files are never committed. See README.md.
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"
SAMPLES = {"weak": "A weak VPN", "strong": "A strong VPN"}

SECURITY_HEADERS = {
    # No scripts at all, and nothing from other sites. Styles are inside the pages.
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

log = logging.getLogger("web")
MultiPartParser.spool_max_size = MAX_BODY  # keep uploads in memory, never in a temporary file

templates = jinja2.Environment(
    loader=jinja2.FileSystemLoader(Path(__file__).resolve().parent / "templates"),
    autoescape=True,
    undefined=jinja2.StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)


class Refused(Exception):
    """A request we do not process. The message is shown to the user."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def page(name, status=200, **values):
    return HTMLResponse(templates.get_template(name).render(values), status)


def display_name(filename):
    """The file name as shown in the report: no path, no invisible characters, not too long."""
    name = "".join(c for c in filename.replace("\\", "/").rsplit("/")[-1] if c.isprintable())
    return name if len(name) <= 80 else f"{name[:77]}..."


async def read_upload(request):
    """Return (file name, content) of the uploaded capture, after checking everything we can."""
    try:
        async with asyncio.timeout(UPLOAD_SECONDS):
            async with request.form(max_files=1, max_fields=1) as form:
                file, allowed = form.get("capture"), form.get("allowed")
                if not hasattr(file, "read") or not file.filename:
                    raise Refused(400, "Choose a capture file first.")
                name, data = file.filename, await file.read()
    except TimeoutError:
        raise Refused(408, "The upload took too long.") from None
    if allowed != "yes":
        raise Refused(400, "Confirm that you are allowed to analyse this capture.")
    if len(data) > MAX_UPLOAD:
        raise Refused(413, "This file is too large. The limit is 20 MB.")
    if not name.lower().endswith(EXTENSIONS) or data[:4] not in MAGIC:
        raise Refused(415, "This is not a capture file. Use a .pcap or .pcapng file.")
    return display_name(name), data


def create_app(samples_dir=SAMPLES_DIR):
    @asynccontextmanager
    async def lifespan(app):
        await sandbox.check()
        yield

    # No automatic API pages: they load scripts from another site.
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    any_request = RateLimit(requests=120, seconds=60)
    analyses = RateLimit(requests=10, seconds=60)
    reports = ReportStore(seconds=REPORT_MINUTES * 60, max_reports=100)
    slots = asyncio.Semaphore(ANALYSES_AT_ONCE)
    app.state.analyses, app.state.reports = analyses, reports

    async def refuse(request, status, message):
        """Answer with an error page.

        A browser shows the page only after it has sent the whole upload, so read the rest and
        throw it away, up to a limit.
        """
        discarded = 0
        with suppress(Exception):
            async with asyncio.timeout(UPLOAD_SECONDS):
                async for part in request.stream():
                    discarded += len(part)
                    if discarded > MAX_DISCARD:
                        break
        log.info("refused %s %s", status, message)
        return page("error.html.j2", status, message=message)

    @app.middleware("http")
    async def guard(request, call_next):
        """Check every request before anything else looks at it."""
        client = request.client.host if request.client else "unknown"
        length = request.headers.get("content-length", "0")
        if not any_request.allow(client):
            response = await refuse(request, 429, "Too many requests. Wait a minute.")
        elif request.method != "POST":
            response = await call_next(request)
        elif request.headers.get("sec-fetch-site", "same-origin") != "same-origin":
            response = await refuse(request, 403, "This request came from another website.")
        elif not analyses.allow(client):
            response = await refuse(request, 429, "Too many analyses. Wait a minute.")
        elif "transfer-encoding" in request.headers or not length.isdecimal():
            response = await refuse(request, 411, "The size of the upload is missing.")
        elif int(length) > MAX_BODY:
            response = await refuse(request, 413, "This file is too large. The limit is 20 MB.")
        else:
            response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.exception_handler(Refused)
    async def refused(request, error):
        log.info("refused %s %s", error.status, error)
        return page("error.html.j2", error.status, message=str(error))

    @app.exception_handler(HTTPException)
    async def http_error(request, error):
        known = {404: "This page does not exist. Reports are deleted after 15 minutes."}
        message = known.get(error.status_code, "This request cannot be processed.")
        return page("error.html.j2", error.status_code, message=message)

    async def make_reports(name, data):
        """Analyse a capture and send the browser to its report."""
        started = time.monotonic()
        try:
            async with slots:
                assessment, damaged = await sandbox.analyse(data)
        except sandbox.AnalysisError as error:
            raise Refused(422, str(error)) from None
        size = len(data)
        del data  # the capture is not needed any more
        if not assessment["tunnels"]:
            raise Refused(
                422,
                "No IPsec traffic was found in this file. Either the capture has none, or the "
                "file is damaged.",
            )
        notice = None
        if damaged:
            notice = (
                "Part of this file is damaged or missing. The report covers only the packets that "
                "could be read."
            )
        key = reports.add(
            {
                kind: report.render(
                    assessment, name, date.today().isoformat(), nav=kind, notice=notice
                )[f"{kind}.html"]
                for kind in ("executive", "technical")
            }
        )
        # No file names, addresses or results in the log.
        log.info("analysed %d bytes in %.1f seconds", size, time.monotonic() - started)
        return RedirectResponse(f"/report/{key}/executive", 303)

    @app.get("/")
    async def home():
        samples = {
            key: title for key, title in SAMPLES.items() if (samples_dir / f"{key}.pcap").is_file()
        }
        return page("home.html.j2", samples=samples, minutes=REPORT_MINUTES)

    @app.post("/analyse")
    async def analyse(request: Request):
        name, data = await read_upload(request)
        return await make_reports(name, data)

    @app.post("/sample/{key}")
    async def sample(key: str):
        path = samples_dir / f"{key}.pcap"
        if key not in SAMPLES or not path.is_file():
            raise HTTPException(404)
        return await make_reports(f"{SAMPLES[key]} (built-in sample)", path.read_bytes())

    @app.get("/report/{key}/{kind}")
    async def show_report(key: str, kind: str):
        found = reports.get(key)
        if not found or kind not in found:
            raise HTTPException(404)
        return HTMLResponse(found[kind])

    return app


def main():
    arguments = argparse.ArgumentParser(description="Run the web app on this computer only.")
    arguments.add_argument("--port", type=int, default=8000)
    args = arguments.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s: %(message)s")
    print(f"Open http://127.0.0.1:{args.port} in a browser. Press Ctrl+C to stop.")
    uvicorn.run(
        create_app(),
        host="127.0.0.1",
        port=args.port,
        limit_concurrency=32,  # connections at the same time
        timeout_keep_alive=5,
        access_log=False,  # it would contain the addresses of the reports
        server_header=False,
        proxy_headers=False,  # otherwise a client could fake its address
        log_level="warning",
    )


if __name__ == "__main__":
    main()

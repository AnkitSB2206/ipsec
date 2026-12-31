#!/usr/bin/env python3
"""The web app: upload a capture, get a results page and two reports.

Run it from the repo root, then open http://127.0.0.1:8100 in a browser:
    .venv/bin/python -m web.app

Without options, only this computer can reach it. This is the normal way to use it (D-041). To put it
online for a while, use web/start-public.sh. The other options are for a server, behind a proxy that provides HTTPS. See
docs/THREAT_MODEL.md first.
"""

import argparse
import asyncio
import ipaddress
import logging
import os
import sys
import time
from contextlib import asynccontextmanager, suppress
from datetime import date
from pathlib import Path

import jinja2
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartParser

from analyzer import report, rules
from web import sandbox
from web.limits import RateLimit, ReportStore, UploadSlots

MEGABYTE = 1024 * 1024
MAX_UPLOAD = 20 * MEGABYTE
MAX_BODY = MAX_UPLOAD + 10_000  # the form around the file needs a little room
MAX_DISCARD = 200 * MEGABYTE  # see refuse()
UPLOAD_SECONDS = 60
REPORT_MINUTES = 15
ANALYSES_AT_ONCE = 2
UPLOADS_AT_ONCE, UPLOADS_PER_CLIENT = 8, 2

LOCAL_HOSTS = ("127.0.0.1", "localhost")
CONTACT = "https://github.com/AnkitSB2206/ipsec/issues"

EXTENSIONS = (".pcap", ".pcapng")
# The first four bytes of pcap (both byte orders, micro- and nanoseconds) and pcapng files.
MAGIC = {bytes.fromhex(m) for m in ("d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d", "0a0d0d0a")}

# The only two captures in the repo (D-037).
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"
SAMPLES = {"weak": "weak VPN", "strong": "strong VPN"}

# The two reports, and the names of the files when they are downloaded.
DOWNLOADS = {"executive": "vpn-report-managers.html", "technical": "vpn-report-technical.html"}

SECURITY_HEADERS = {
    # No scripts, and nothing from other sites. Styles are inside the pages.
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

# Only the start page may run a script, our own. It shows the progress of an upload.
HOME_POLICY = (
    SECURITY_HEADERS["Content-Security-Policy"] + "; script-src 'self'; connect-src 'self'"
)
UPLOAD_SCRIPT = (Path(__file__).resolve().parent / "upload.js").read_text()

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


def host_name(request):
    """The name under which the visitor reached the app, without the port."""
    return request.headers.get("host", "").rsplit(":", 1)[0].lower()


def visitor(request, tunnel_host):
    """The visitor's address.

    Everything from the tunnel comes from this computer, so there we use the address that Cloudflare
    adds. Nobody else is believed, because anyone can send this header.
    """
    address = request.client.host if request.client else "unknown"
    if tunnel_host and address == "127.0.0.1" and host_name(request) == tunnel_host:
        with suppress(ValueError):
            return str(ipaddress.ip_address(request.headers.get("cf-connecting-ip", "")))
    return address


def create_app(samples_dir=SAMPLES_DIR, allowed_hosts=LOCAL_HOSTS, tunnel_host=None):
    """allowed_hosts: the names under which visitors may reach the app.

    tunnel_host: the public name of our Cloudflare tunnel, which is then allowed too.
    """
    if tunnel_host:
        allowed_hosts = (*allowed_hosts, tunnel_host)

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
    uploads = UploadSlots(UPLOADS_AT_ONCE, UPLOADS_PER_CLIENT)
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
        client = visitor(request, tunnel_host)
        length = request.headers.get("content-length", "0")
        # Another name means a wrong address, or a website that points its own name at this app.
        if host_name(request) not in allowed_hosts:
            response = await refuse(request, 400, "This address is not known here.")
        elif not any_request.allow(client):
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
        elif not uploads.take(client):
            response = await refuse(request, 503, "The server is busy. Try again in a minute.")
        else:
            try:
                response = await call_next(request)
            finally:
                uploads.give_back(client)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        through_tunnel = tunnel_host and host_name(request) == tunnel_host
        if request.url.scheme == "https" or (
            through_tunnel and request.headers.get("x-forwarded-proto") == "https"
        ):
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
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
        today = date.today().isoformat()
        pages = {
            kind: report.render(assessment, name, today, nav=kind, notice=notice)[f"{kind}.html"]
            for kind in DOWNLOADS
        }
        # The files to download have no links, because those would lead nowhere later.
        files = report.render(assessment, name, today, notice=notice)
        pages |= {f"{kind}/download": files[f"{kind}.html"] for kind in DOWNLOADS}
        pages["results"] = templates.get_template("results.html.j2").render(
            tunnels=assessment["tunnels"],
            capture=name,
            created=today,
            notice=notice,
            minutes=REPORT_MINUTES,
            files=DOWNLOADS,
            texts=report.TEXTS,
            hidden=report.HIDDEN_NAMES,
            weights=rules.WEIGHTS,
            verdict=rules.verdict,
        )
        key = reports.add(pages)
        # No file names, addresses or results in the log.
        log.info("analysed %d bytes in %.1f seconds", size, time.monotonic() - started)
        return RedirectResponse(f"/report/{key}/results", 303)

    @app.get("/")
    async def home():
        samples = {
            key: title for key, title in SAMPLES.items() if (samples_dir / f"{key}.pcap").is_file()
        }
        response = page(
            "home.html.j2",
            samples=samples,
            minutes=REPORT_MINUTES,
            through_cloudflare=bool(tunnel_host),
        )
        response.headers["Content-Security-Policy"] = HOME_POLICY
        return response

    @app.get("/upload.js")
    async def upload_script():
        return Response(UPLOAD_SCRIPT, media_type="text/javascript")

    @app.get("/record")
    async def record():
        return page("record.html.j2")

    @app.get("/privacy")
    async def privacy():
        return page(
            "privacy.html.j2",
            minutes=REPORT_MINUTES,
            contact=CONTACT,
            through_cloudflare=bool(tunnel_host),
        )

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

    @app.get("/report/{key}/{kind}/download")
    async def download_report(key: str, kind: str):
        found = reports.get(key)
        if not found or kind not in DOWNLOADS:
            raise HTTPException(404)
        attachment = f'attachment; filename="{DOWNLOADS[kind]}"'
        return HTMLResponse(found[f"{kind}/download"], headers={"Content-Disposition": attachment})

    return app


def main(argv=None):
    arguments = argparse.ArgumentParser(description="Run the web app.")
    arguments.add_argument("--port", type=int, default=8100)
    arguments.add_argument(
        "--host", default="127.0.0.1", help="address to listen on (default: this computer only)"
    )
    arguments.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        metavar="NAME",
        help="public name of the app, for example vpn.example.org (can be repeated)",
    )
    arguments.add_argument(
        "--trusted-proxy",
        action="append",
        default=[],
        metavar="ADDRESS",
        help="address or network of the proxy that tells us the visitor's address",
    )
    arguments.add_argument(
        "--tunnel-host",
        type=str.lower,
        metavar="NAME",
        help="public name of a Cloudflare tunnel on this computer (web/start-public.sh sets it)",
    )
    args = arguments.parse_args(argv)
    if os.geteuid() == 0:
        sys.exit("Do not run the app as root. Use a normal user without special rights.")
    if "*" in args.trusted_proxy:
        # uvicorn would then believe any address that a visitor makes up.
        arguments.error("--trusted-proxy needs a real address, not *")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s: %(message)s")
    print(f"Open http://{args.host}:{args.port} in a browser. Press Ctrl+C to stop.")
    uvicorn.run(
        create_app(
            allowed_hosts=(*LOCAL_HOSTS, *(name.lower() for name in args.allowed_host)),
            tunnel_host=args.tunnel_host,
        ),
        host=args.host,
        port=args.port,
        limit_concurrency=32,  # connections at the same time
        timeout_keep_alive=5,
        access_log=False,  # it would contain the addresses of the reports
        server_header=False,
        # Believe X-Forwarded-For only from our own proxy. Others could fake their address.
        proxy_headers=bool(args.trusted_proxy),
        forwarded_allow_ips=args.trusted_proxy or None,
        workers=1,  # rate limits and reports live in the memory of one process
        log_level="warning",
    )


if __name__ == "__main__":
    main()

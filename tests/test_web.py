"""Tests for the web app. They use the real sandbox, so bubblewrap must be installed."""

import asyncio
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import test_parser as build

from web import app as web
from web import sandbox
from web.limits import RateLimit, ReportStore, UploadSlots, client_key

WEAK = [(1, 3, None), (3, 1, None), (2, 1, None), (4, 1, None)]  # 3DES, MD5, DH group 1


def capture_bytes(packets):
    content = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for when, frame in sorted(packets, key=lambda item: item[0]):
        content += struct.pack("<IIII", 1000 + int(when), 0, len(frame), len(frame)) + frame
    return content


TRAFFIC = build.data(1, 5, 1000, 2000)
WEAK_CAPTURE = capture_bytes(build.handshake([WEAK], WEAK) + TRAFFIC)
STRONG_CAPTURE = capture_bytes(build.handshake() + TRAFFIC)


@pytest.fixture
def client(tmp_path):
    (tmp_path / "weak.pcap").write_bytes(WEAK_CAPTURE)
    (tmp_path / "strong.pcap").write_bytes(STRONG_CAPTURE)
    with TestClient(web.create_app(tmp_path), base_url="http://localhost") as client:
        yield client


def upload(client, data, name="test.pcap", allowed="yes", **options):
    form = {"allowed": allowed} if allowed else {}
    return client.post("/analyse", files={"capture": (name, data)}, data=form, **options)


# --- What people do with it ---


def test_home_page_has_the_form_the_samples_and_the_notice(client):
    html = client.get("/").text
    assert 'type="file"' in html
    assert "Try a weak VPN" in html
    assert "Try a strong VPN" in html
    assert "Only use captures you are allowed to analyse" in html


def test_upload_gives_results_and_two_linked_reports(client):
    response = upload(client, WEAK_CAPTURE, "my capture.pcap")
    assert response.status_code == 200
    assert response.url.path.endswith("/results")
    assert "Results: my capture.pcap" in response.text
    assert "Score: 10 out of 100" in response.text
    assert '<a href="executive">' in response.text
    assert '<a href="technical">' in response.text

    executive = client.get(str(response.url).replace("results", "executive"))
    assert "VPN security summary" in executive.text
    assert re.search(r'<a href="results">Results</a>', executive.text)
    technical = client.get(str(response.url).replace("results", "technical"))
    assert "ike-dh-group-1" in technical.text
    assert re.search(r'<a href="executive">Executive report</a>', technical.text)


@pytest.mark.parametrize(("key", "score"), [("weak", 10), ("strong", 100)])
def test_samples(client, key, score):
    response = client.post(f"/sample/{key}")
    assert response.status_code == 200
    assert f"Score: {score} out of 100" in response.text


def test_sample_button_works_without_a_content_length(client):
    request = client.build_request("POST", "/sample/weak")
    request.headers.pop("content-length", None)
    assert client.send(request).status_code == 200


def test_missing_samples_are_explained(tmp_path):
    with TestClient(web.create_app(tmp_path / "nothing"), base_url="http://localhost") as client:
        assert "not installed" in client.get("/").text
        assert client.post("/sample/weak").status_code == 404


# --- The results page ---


def results(client, packets):
    return upload(client, capture_bytes(packets)).text


def test_findings_have_problem_fix_and_evidence(client):
    html = client.post("/sample/weak").text
    texts = web.report.TEXTS["ike-dh-group-1"]
    for part in (
        texts.issue,
        texts.risk,
        texts.action,
        "RFC 8247, section 2.4",
        "0000000804000001",
    ):
        assert part in html
    assert html.count("<article") == html.count("<details>") == 3
    chips = re.findall(r'<li class="tag (?:\w+)( zero)?">(\d) (\w+)</li>', html)
    assert chips == [
        ("", "1", "critical"),
        ("", "2", "high"),
        (" zero", "0", "medium"),
        (" zero", "0", "low"),
        (" zero", "0", "info"),
    ]
    assert '<p class="bad">Critical</p>' in html


def test_checks_that_could_not_run_are_listed(client):
    html = client.post("/sample/strong").text  # the test capture has no rekey
    assert "13 of 15 checks could run" in html
    assert "nothing about the 2 that could not" in html
    assert "Without one, PFS leaves no trace" in html
    assert "Whether keys are made fresh" in html


def test_timeline_says_which_steps_are_encrypted(client):
    pattern = r'<li class="(\w+)">\s*<div class="node">.*?<h3>(.*?)</h3>'
    rekey = [*build.data(5, 9, 3000, 4000), *build.rekey(4.9, 196, 180)]
    html = results(client, [*build.handshake(), *TRAFFIC, *rekey])
    assert re.findall(pattern, html, re.DOTALL) == [
        ("readable", "Agree on settings"),
        ("locked", "Prove who they are"),
        ("locked", "Send data"),
        ("locked", "Change the keys"),
    ]
    html = results(client, build.handshake()[:2])
    assert re.findall(pattern, html, re.DOTALL) == [
        ("readable", "Agree on settings"),
        ("missing", "Prove who they are"),
        ("missing", "Send data"),
    ]


def test_unencrypted_setup_messages_get_no_closed_lock(client):
    null = [(1, 11, None), *WEAK[1:]]
    html = results(client, build.handshake([null], null))
    assert "the setup messages of this VPN are not encrypted" in html
    assert '<p class="state">Not encrypted</p>' in html
    assert '<p class="state">Encrypted</p>' not in html


def test_capture_without_handshake_has_no_score(client):
    html = results(client, TRAFFIC)
    assert 'aria-label="No score"' in html
    assert '<p class="none">No score (limited evidence)</p>' in html
    assert "The recording may have started after the VPN connected" in html
    assert "None" not in html


def test_several_connections_are_listed(client):
    html = results(client, [*TRAFFIC, (1, build.esp("10.0.0.9", build.B, 77, 1))])
    assert "2 VPN connections in this file" in html
    assert html.count('href="#connection-') == html.count('id="connection-') == 2


def test_reports_can_be_downloaded(client):
    response = client.post("/sample/weak")
    assert "Download / print report" in response.text
    for kind, name in web.DOWNLOADS.items():
        assert f'<a href="{kind}/download" download="{name}">' in response.text
        file = client.get(str(response.url).replace("results", f"{kind}/download"))
        assert file.headers["content-disposition"] == f'attachment; filename="{name}"'
        assert "default-src 'none'" in file.headers["content-security-policy"]
        assert "weak VPN (built-in sample)" in file.text
        assert "href=" not in file.text  # links would lead nowhere in a saved file
    for path in ("results/download", "other/download"):
        assert client.get(str(response.url).replace("results", path)).status_code == 404


def test_guide_to_recording_is_linked_from_the_start_page(client):
    assert '<a href="/record">' in client.get("/").text
    html = client.get("/record").text
    capture_filter = "udp port 500 or udp port 4500 or esp"
    assert f'-w /tmp/vpn.pcap "{capture_filter}"</pre>' in html  # tcpdump
    assert f"<pre>{capture_filter}</pre>" in html  # Wireshark


def test_pages_load_nothing_from_the_internet(client):
    for html in (
        client.get("/").text,
        client.get("/record").text,
        client.post("/sample/weak").text,
    ):
        assert re.findall(r'src="([^"]*)"', html) in ([], ["/upload.js"])
        assert not re.search(r"@import|url\(|https?://", html)


# --- Bad files ---


def test_cut_off_capture_gives_a_report_with_a_warning(client):
    response = upload(client, WEAK_CAPTURE[:-50])
    assert response.status_code == 200
    assert "Part of this file is damaged" in response.text
    assert "damaged" not in upload(client, WEAK_CAPTURE).text


def test_garbage_after_the_header_is_refused(client):
    response = upload(client, WEAK_CAPTURE[:24] + b"\xff" * 5000)
    assert response.status_code == 422
    assert "damaged" in response.text


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("notes.txt", b"hello"),
        ("notes.pcap", b"this is not a capture"),
        ("capture.exe", WEAK_CAPTURE),
        ("packed.pcap", b"\x1f\x8b\x08\x00" + bytes(100)),  # gzip
        ("empty.pcap", b""),
    ],
)
def test_other_files_are_refused(client, name, data):
    assert upload(client, data, name).status_code == 415


def test_oversized_file_is_refused(client):
    too_large = WEAK_CAPTURE[:24] + bytes(web.MAX_UPLOAD)  # a little over the limit
    response = upload(client, too_large)
    assert response.status_code == 413
    assert "20 MB" in response.text
    assert upload(client, too_large + bytes(1_000_000)).status_code == 413


def test_permission_must_be_confirmed(client):
    response = upload(client, WEAK_CAPTURE, allowed=None)
    assert response.status_code == 400
    assert "allowed to analyse" in response.text


def test_no_file_is_refused(client):
    assert client.post("/analyse", data={"allowed": "yes"}).status_code == 400


def test_upload_without_a_size_is_refused(client):
    assert client.post("/analyse", content=iter([b"x"])).status_code == 411


def test_too_many_tunnels_are_refused(client):
    packets = [(1, build.esp(f"10.0.{n // 250}.{n % 250}", build.B, n + 1, 1)) for n in range(1000)]
    response = upload(client, capture_bytes(packets))
    assert response.status_code == 422
    assert "too many" in response.text


# --- Attacks ---


def test_file_name_cannot_inject_html(client):
    response = upload(client, WEAK_CAPTURE, "<script>alert(1)</script>\u202e.pcap")
    assert response.status_code == 200
    assert "<script" not in response.text
    assert "\u202e" not in response.text


def test_security_headers_on_every_page(client):
    pages = [client.get("/"), client.get("/nothing"), client.post("/sample/weak")]
    for response in pages:
        assert "default-src 'none'" in response.headers["content-security-policy"]
        assert response.headers["cache-control"] == "no-store"


def test_requests_from_other_websites_are_refused(client):
    response = upload(client, WEAK_CAPTURE, headers={"Sec-Fetch-Site": "cross-site"})
    assert response.status_code == 403


def test_analyses_are_rate_limited(client):
    codes = [client.post("/sample/nothing").status_code for _ in range(11)]
    assert codes == [404] * 10 + [429]
    fake = {"X-Forwarded-For": "198.51.100.7"}
    assert client.post("/sample/weak", headers=fake).status_code == 429
    assert client.get("/").status_code == 200


def test_all_requests_are_rate_limited(client):
    codes = [client.get("/").status_code for _ in range(121)]
    assert codes == [200] * 120 + [429]


def test_unknown_reports_and_api_pages_do_not_exist(client):
    for path in ("/report/guess/executive", "/docs", "/openapi.json", "/sample/weak.pcap"):
        assert client.get(path).status_code in (404, 405)


def test_uploads_are_never_written_to_disk(client, monkeypatch):
    opened = []

    def record(event, arguments):
        if active and event == "open":
            opened.append((arguments[0], arguments[1], arguments[2]))

    active = True
    sys.addaudithook(record)
    big = WEAK_CAPTURE + struct.pack("<IIII", 1009, 0, 3_000_000, 3_000_000) + bytes(3_000_000)
    assert upload(client, big).status_code == 200
    active = False
    writes = [
        path
        for path, mode, flags in opened
        if (isinstance(mode, str) and set(mode) & set("wax+"))
        or (flags or 0) & (os.O_WRONLY | os.O_RDWR)
    ]
    files = [path for path in writes if not isinstance(path, int) and path != os.devnull]
    assert files == []


def test_other_host_names_are_refused(client):
    for name in ("evil.example", "localhost.evil.example", ""):
        assert client.get("/", headers={"Host": name}).status_code == 400
    assert client.get("/", headers={"Host": "LOCALHOST:8000"}).status_code == 200


def test_https_is_enforced_only_behind_https(tmp_path):
    app = web.create_app(tmp_path, allowed_hosts=("vpn.example.org",))
    for scheme, expected in (("https", True), ("http", False)):
        with TestClient(app, base_url=f"{scheme}://vpn.example.org") as client:
            headers = client.get("/").headers
            assert ("strict-transport-security" in headers) is expected


def test_only_the_start_page_may_run_our_script(client):
    policy = client.get("/").headers["content-security-policy"]
    assert "script-src 'self'; connect-src 'self'" in policy
    assert "default-src 'none'" in policy
    script = client.get("/upload.js")
    assert script.headers["content-type"].startswith("text/javascript")
    report = upload(client, WEAK_CAPTURE)
    others = [client.get(path) for path in ("/privacy", "/record", "/nothing")]
    for answer in (report, *others, script):
        assert "script-src" not in answer.headers["content-security-policy"]
        assert "<script" not in answer.text


def test_error_pages_mark_the_reason_for_the_script(client):
    assert "<p data-reason>This is not a capture file." in upload(client, b"no capture").text


def test_privacy_page(client):
    html = client.get("/privacy").text
    assert "15 minutes" in html
    assert web.CONTACT in html


@pytest.fixture
def started(monkeypatch):
    """Record how the server would be started."""
    calls = []
    monkeypatch.setattr(web.uvicorn, "run", lambda app, **options: calls.append(options))
    return calls


def test_server_is_local_and_trusts_no_proxy_by_default(started):
    web.main([])
    assert started[0]["host"] == "127.0.0.1"
    assert started[0]["proxy_headers"] is False
    assert started[0]["workers"] == 1


def test_server_trusts_only_the_given_proxy(started):
    web.main(["--trusted-proxy", "10.0.0.1"])
    assert started[0]["proxy_headers"] is True
    assert started[0]["forwarded_allow_ips"] == ["10.0.0.1"]
    with pytest.raises(SystemExit):
        web.main(["--trusted-proxy", "*"])
    assert len(started) == 1


def test_server_does_not_run_as_root(started, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(SystemExit, match="root"):
        web.main([])
    assert started == []


# --- The tunnel ---

TUNNEL = "some-random-words.trycloudflare.com"


@pytest.fixture
def through_tunnel(tmp_path):
    """Clients of an app behind a tunnel. The tunnel runs on this computer: 127.0.0.1."""
    app = web.create_app(tmp_path, tunnel_host=TUNNEL)

    def connect(address="127.0.0.1", name=TUNNEL):
        return TestClient(app, base_url=f"http://{name}", client=(address, 50000))

    return connect


def test_tunnel_name_is_allowed_but_no_other_tunnel(through_tunnel):
    assert through_tunnel().get("/").status_code == 200
    assert through_tunnel(name="other-words.trycloudflare.com").get("/").status_code == 400


def statuses(client, visitors):
    return [
        client.post("/analyse", headers={"CF-Connecting-IP": visitor}).status_code
        for visitor in visitors
    ]


def test_visitors_through_the_tunnel_have_separate_limits(through_tunnel):
    client = through_tunnel()
    first, second = "198.51.100.1", "2001:db8:1::1"
    assert statuses(client, [first] * 11) == [400] * 10 + [429]
    assert statuses(client, [second] * 11) == [400] * 10 + [429]
    # A made-up X-Forwarded-For does not help.
    headers = {"CF-Connecting-IP": first, "X-Forwarded-For": "203.0.113.9"}
    assert client.post("/analyse", headers=headers).status_code == 429


@pytest.mark.parametrize(
    "connection",
    [{"address": "192.0.2.1"}, {"name": "localhost"}],
    ids=["from another computer", "not through the tunnel"],
)
def test_address_header_is_believed_only_from_the_tunnel(through_tunnel, connection):
    faked = [f"198.51.100.{number}" for number in range(11)]
    assert statuses(through_tunnel(**connection), faked) == [400] * 10 + [429]


def test_wrong_address_header_does_not_avoid_the_limit(through_tunnel):
    faked = [f"nonsense {number}" for number in range(11)]
    assert statuses(through_tunnel(), faked) == [400] * 10 + [429]


def test_tunnel_enforces_https_and_is_mentioned_in_the_privacy_page(through_tunnel, client):
    answer = through_tunnel().get("/privacy", headers={"X-Forwarded-Proto": "https"})
    assert "strict-transport-security" in answer.headers
    assert "Cloudflare" in answer.text
    assert "Cloudflare" in through_tunnel().get("/").text
    for path in ("/", "/privacy"):
        assert "Cloudflare" not in client.get(path).text


@pytest.fixture
def start_public(tmp_path):
    """Run run-public.sh with a stand-in for cloudflared that never goes online.

    It runs from a copy of the app in which the check of the user always succeeds.
    """
    (tmp_path / "web").mkdir()
    for name in ("analyzer", "data", ".venv"):
        (tmp_path / name).symlink_to(ROOT / name)
    for path in (ROOT / "web").iterdir():
        if path.suffix in (".py", ".js") or path.name == "templates":
            (tmp_path / "web" / path.name).symlink_to(path)
    shutil.copy(ROOT / "web" / "run-public.sh", tmp_path / "web")
    (tmp_path / "web" / "check-user.sh").symlink_to("/usr/bin/true")
    fake = tmp_path / "cloudflared"
    fake.write_text(
        "#!/bin/sh\n"
        f"echo $$ > {tmp_path}/tunnel.pid\n"
        f"echo $@ > {tmp_path}/tunnel.options\n"
        f"echo 'INF |  https://{TUNNEL}  |'\n"
        "echo 'INF Registered tunnel connection'\n"
        "exec sleep 60\n"
    )
    fake.chmod(0o755)
    # A stand-in for curl too: the address works only at the second try.
    curl = tmp_path / "curl"
    curl.write_text(
        f"#!/bin/sh\nif [ -e {tmp_path}/tried ]; then echo 200; else echo 530; fi\n"
        f"touch {tmp_path}/tried\n"
    )
    curl.chmod(0o755)
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    started = []

    def start():
        process = subprocess.Popen(
            [tmp_path / "web" / "run-public.sh"],
            env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "PORT": str(port)},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        started.append(process)
        return process

    start.port, start.pid_file = port, tmp_path / "tunnel.pid"
    yield start
    for process in started:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)


def reachable(port):
    with socket.socket() as connection:
        return connection.connect_ex(("127.0.0.1", port)) == 0


@pytest.mark.skipif(not (ROOT / ".venv").exists(), reason="the script needs .venv")
@pytest.mark.parametrize("how", ["Ctrl+C", "killed"])
def test_script_starts_and_stops_both(start_public, how):
    process = start_public()
    for line in process.stdout:
        if "Public address" in line:
            break
    assert f"https://{TUNNEL}" in line
    tunnel = int(start_public.pid_file.read_text())
    assert "--protocol http2" in (start_public.pid_file.parent / "tunnel.options").read_text()
    assert reachable(start_public.port)
    if how == "Ctrl+C":
        os.killpg(process.pid, signal.SIGINT)  # the terminal sends it to all of them
        assert process.wait(10) == 0
    else:
        process.kill()
    for _ in range(50):
        if not reachable(start_public.port) and not Path(f"/proc/{tunnel}").exists():
            return
        time.sleep(0.1)
    raise AssertionError("still running")


@pytest.mark.skipif(not (ROOT / ".venv").exists(), reason="the script needs .venv")
def test_script_never_puts_another_program_online(start_public):
    with socket.create_server(("127.0.0.1", start_public.port)):
        output, _ = start_public().communicate(timeout=10)
    assert "Another program uses port" in output
    assert not start_public.pid_file.exists()


def test_normal_user_is_not_allowed_to_go_online(tmp_path):
    fake = tmp_path / "cloudflared"
    fake.write_text(f"#!/bin/sh\ntouch {tmp_path}/started\n")
    fake.chmod(0o755)
    answer = subprocess.run(
        [ROOT / "web" / "run-public.sh"],
        check=False,
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert answer.returncode == 1
    assert "FAILED  runs as the user ipsec-web" in answer.stdout
    assert "FAILED  cannot open home folders" in answer.stdout
    assert "Not safe to go online" in answer.stderr
    assert not (tmp_path / "started").exists()


# --- The sandbox ---


def read_or_empty(path):
    try:
        return path.read_bytes()
    except OSError:  # the process has just ended
        return b""


def in_sandbox(code, **limits):
    arguments = [*sandbox.command()[:-1], "-c", code]
    return asyncio.run(sandbox.run(arguments, b"", **limits)).decode().strip()


def test_sandbox_has_no_network():
    code = """
import socket
try:
    socket.create_connection(("127.0.0.1", 22), 2)
except OSError as error:
    print(error.errno)
print([name for _, name in socket.if_nameindex()])
try:
    socket.create_connection(("1.1.1.1", 53), 2)
except OSError as error:
    print(error.strerror)
"""
    refused, interfaces, outside = in_sandbox(code).splitlines()
    assert refused == "111"  # an empty network of its own, where nothing listens
    assert interfaces == "['lo']"
    assert outside == "Network is unreachable"


def test_sandbox_sees_no_user_files_and_no_secrets(monkeypatch):
    monkeypatch.setenv("SECRET", "do not leak")
    code = f"""
import os
print(sorted(os.listdir("/")))
print(os.path.exists({str(ROOT / "README.md")!r}), os.path.exists("/etc/passwd"))
print(sorted(os.environ))
print([name for name in os.listdir("/proc") if name.isdigit()].__len__() < 5)
"""
    root, exists, environment, few_processes = in_sandbox(code).splitlines()
    python_folder = Path(sys.prefix).parts[1]  # for example "home"
    assert root == str(sorted({"app", "dev", "lib", "lib64", "proc", "tmp", "usr", python_folder}))
    assert exists == "False False"
    assert "SECRET" not in environment
    assert few_processes == "True"


def test_sandbox_cannot_change_anything():
    code = """
for path in ("/x", "/app/analyzer/x", "/usr/x", "/app/worker.py"):
    try:
        open(path, "a")
    except OSError as error:
        print(error.strerror)
"""
    assert in_sandbox(code).splitlines() == ["Read-only file system"] * 4


def test_sandbox_is_stopped_after_the_time_limit():
    marker = f"import time; time.sleep(60)  # {os.getpid()}"
    started = time.monotonic()
    with pytest.raises(sandbox.AnalysisError, match="stopped"):
        in_sandbox(marker, time_limit=1)
    assert time.monotonic() - started < 5
    time.sleep(0.3)
    running = [
        path
        for path in Path("/proc").glob("[0-9]*/cmdline")
        if marker.encode() in read_or_empty(path)
    ]
    assert running == []


def test_sandbox_output_is_limited():
    with pytest.raises(sandbox.AnalysisError, match="too many"):
        in_sandbox("while True: print('x' * 1000)")


def test_app_works_after_a_flood_of_output(client, monkeypatch):
    flood = [*sandbox.command()[:-1], "-c", "while True: print('x' * 1000)"]
    with monkeypatch.context() as patch:
        patch.setattr(sandbox, "command", lambda: flood)
        for _ in range(web.ANALYSES_AT_ONCE + 1):  # more than there are slots
            assert client.post("/sample/weak").status_code == 422
    assert client.post("/sample/weak").status_code == 200


def test_app_does_not_start_without_a_sandbox(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "command", lambda: ["/nothing/bwrap"])
    with pytest.raises(RuntimeError, match="will not start"), TestClient(web.create_app(tmp_path)):
        pass


# --- Limits ---


def test_rate_limit_forgets_after_the_window():
    now = [0.0]
    limit = RateLimit(2, 60, clock=lambda: now[0])
    assert [limit.allow("a"), limit.allow("a"), limit.allow("a")] == [True, True, False]
    assert limit.allow("b")
    now[0] = 60.0
    assert limit.allow("a")


def test_upload_slots():
    slots = UploadSlots(total=3, per_client=2)
    assert [slots.take("a"), slots.take("a"), slots.take("a")] == [True, True, False]
    assert [slots.take("b"), slots.take("c")] == [True, False]
    slots.give_back("a")
    assert slots.take("c")
    for client in "abc":
        slots.give_back(client)
    assert not slots.active


def test_a_busy_server_says_so_and_recovers(client, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(UploadSlots, "take", lambda self, address: False)
        assert upload(client, WEAK_CAPTURE).status_code == 503
    for _ in range(web.UPLOADS_PER_CLIENT + 1):  # every slot is given back, also after errors
        assert upload(client, b"no capture").status_code == 415
    assert upload(client, WEAK_CAPTURE).status_code == 200


def test_rate_limit_memory_is_bounded():
    limit = RateLimit(1, 60, max_clients=10)
    for number in range(100):
        limit.allow(str(number))
    assert len(limit.clients) == 10


def test_ipv6_clients_are_counted_by_network():
    assert client_key("2001:db8::1") == client_key("2001:db8::ffff")
    assert client_key("2001:db8::1") != client_key("2001:db8:0:1::1")
    assert client_key("192.0.2.1") != client_key("192.0.2.2")


def test_reports_expire_and_are_bounded():
    now = [0.0]
    store = ReportStore(900, 2, clock=lambda: now[0])
    first, second, third = store.add("a"), store.add("b"), store.add("c")
    assert [store.get(key) for key in (first, second, third)] == [None, "b", "c"]
    now[0] = 900.0
    assert store.get(third) is None
    assert not store.reports


# --- The repo ---


def test_only_the_two_samples_are_committed():
    files = subprocess.run(
        ["git", "ls-files", "--cached"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    captures = [name for name in files if name.endswith((".pcap", ".pcapng"))]
    assert captures == ["data/samples/strong.pcap", "data/samples/weak.pcap"]
    assert not [name for name in files if name.endswith(("ikev2_decryption_table", "esp_sa"))]


def test_built_in_samples_give_the_expected_scores():
    with TestClient(web.create_app(), base_url="http://localhost") as client:
        for key, score in (("weak", 0), ("strong", 100)):
            assert f"Score: {score} out of 100" in client.post(f"/sample/{key}").text

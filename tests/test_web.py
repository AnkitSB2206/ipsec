"""Tests for the web app. They use the real sandbox, so bubblewrap must be installed."""

import asyncio
import os
import re
import struct
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import test_parser as build

from web import app as web
from web import sandbox
from web.limits import RateLimit, ReportStore, client_key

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
    with TestClient(web.create_app(tmp_path)) as client:
        yield client


def upload(client, data, name="test.pcap", allowed="yes", **options):
    form = {"allowed": allowed} if allowed else {}
    return client.post("/analyse", files={"capture": (name, data)}, data=form, **options)


# --- What people do with it ---


def test_home_page_has_the_form_the_samples_and_the_notice(client):
    html = client.get("/").text
    assert 'type="file"' in html
    assert "A weak VPN" in html
    assert "A strong VPN" in html
    assert "Only use captures you are allowed to analyse" in html


def test_upload_gives_two_linked_reports(client):
    response = upload(client, WEAK_CAPTURE, "my capture.pcap")
    assert response.status_code == 200
    assert "VPN security summary" in response.text
    assert "my capture.pcap" in response.text
    assert 'class="score">10 ' in response.text
    assert re.search(r'<a href="technical">Technical report</a>', response.text)

    technical = client.get(str(response.url).replace("executive", "technical"))
    assert "ike-dh-group-1" in technical.text
    assert re.search(r'<a href="executive">Executive report</a>', technical.text)


@pytest.mark.parametrize(("key", "score"), [("weak", 10), ("strong", 100)])
def test_samples(client, key, score):
    response = client.post(f"/sample/{key}")
    assert response.status_code == 200
    assert f'class="score">{score} ' in response.text


def test_sample_button_works_without_a_content_length(client):
    request = client.build_request("POST", "/sample/weak")
    request.headers.pop("content-length", None)
    assert client.send(request).status_code == 200


def test_missing_samples_are_explained(tmp_path):
    with TestClient(web.create_app(tmp_path / "nothing")) as client:
        assert "not installed" in client.get("/").text
        assert client.post("/sample/weak").status_code == 404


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
        assert "script-src" not in response.headers["content-security-policy"]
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
    assert root == str(["app", "dev", "home", "lib", "lib64", "proc", "tmp", "usr"])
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

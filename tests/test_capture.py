"""Tests for testbed/capture.py. They do not start the lab, so they are quick."""

import json
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "testbed"))

import capture as cap
import generate_config as gen

WEAK = gen.PRESETS["weak"][1]
STARTED = datetime(2027, 1, 4, 9, 30, 15, tzinfo=UTC)

# Lines as printed by tcpdump. The first is IKE, which must not be counted.
IKE = "10:00:00.1 IP 172.30.0.10.4500 > 172.30.0.20.4500: NONESP-encap: isakmp: child_sa\n"
OLD_KEYS = (
    "10:00:01.1 IP 172.30.0.10 > 172.30.0.20: ESP(spi=0xc0000001,seq=0x1), length 120\n"
    "10:00:01.2 IP 172.30.0.20 > 172.30.0.10: ESP(spi=0xc0000002,seq=0x1), length 120\n"
)
NEW_KEYS = OLD_KEYS.replace("0xc000000", "0xd000000")


def test_count_child_rekeys():
    assert cap.count_child_rekeys(IKE + OLD_KEYS + OLD_KEYS) == 0
    assert cap.count_child_rekeys(IKE + OLD_KEYS + NEW_KEYS) == 1


def test_count_child_rekeys_ipv6():
    packets = (OLD_KEYS + NEW_KEYS).replace("IP ", "IP6 ").replace("172.30.0.", "fd00:172:30::")
    assert cap.count_child_rekeys(packets) == 1


@pytest.mark.parametrize("packets", ["", IKE, OLD_KEYS.splitlines()[0]])
def test_capture_without_two_way_esp_is_refused(packets):
    with pytest.raises(cap.CaptureError):
        cap.count_child_rekeys(packets)


def test_labels_have_the_full_ground_truth():
    labels = cap.build_labels("weak", WEAK, "icmp", STARTED, 1)
    assert labels == {
        "config": "weak",
        "traffic": "icmp",
        "timestamp": "2027-01-04T09:30:15+00:00",
        "child_rekeys": 1,
        "mode": "tunnel",
        "ip_version": 4,
        "pfs": False,
        "ike_lifetime": 60,
        "child_lifetime": 20,
        "mobike": False,
        "ike_version": 2,
        "auth": "psk",
        "ike_proposal": "aes128-sha1-modp1024",
        "esp_proposal": "aes128-sha1",
        "ike": {"encryption": "aes128", "integrity": "sha1", "prf": "prfsha1", "dh_group": 2},
        "esp": {"encryption": "aes128", "integrity": "sha1", "dh_group": None},
    }


def test_traffic_continues_after_the_rekey():
    assert cap.traffic_seconds(WEAK) > WEAK.child_lifetime
    assert cap.traffic_seconds(replace(WEAK, child_lifetime=3600)) < 60


@pytest.mark.parametrize(
    ("mode", "ip", "expected"),
    [
        ("tunnel", 4, ("10.1.0.1", "10.2.0.1")),
        ("transport", 4, ("172.30.0.10", "172.30.0.20")),
        ("tunnel", 6, ("fd00:10:1::1", "fd00:10:2::1")),
        ("transport", 6, ("fd00:172:30::10", "fd00:172:30::20")),
    ],
)
def test_traffic_uses_the_protected_addresses(mode, ip, expected):
    assert cap.tunnel_addresses(replace(WEAK, mode=mode, ip_version=ip)) == expected


def test_load_settings_from_a_preset(tmp_path):
    assert cap.load_settings("weak", tmp_path) == WEAK


def test_load_settings_from_an_earlier_config(tmp_path):
    settings = gen.Settings(
        "transport", "aes128-sha256-modp3072", "aes128-sha256", True, 6, 90, 30, True
    )
    gen.write_config("mine", settings, tmp_path)
    loaded = cap.load_settings("mine", tmp_path)
    # The ESP proposal comes back with the DH group that PFS added. The labels stay the same.
    assert gen.build_labels("mine", loaded) == gen.build_labels("mine", settings)


def test_unknown_config_is_refused(tmp_path):
    with pytest.raises(cap.CaptureError, match="no preset or config"):
        cap.load_settings("nope", tmp_path)


@pytest.fixture
def fake_lab(tmp_path, monkeypatch):
    """Replace Docker with a recorder, and write into a temporary folder."""
    commands = []
    monkeypatch.setattr(cap, "run", lambda *command, env=None: commands.append(command) or "")
    monkeypatch.setattr(cap, "RAW_DIR", tmp_path)
    monkeypatch.setattr(gen, "write_config", lambda name, settings: gen.CONFIGS_DIR / name)
    return commands


def test_successful_run_writes_labels(fake_lab, monkeypatch):
    monkeypatch.setattr(cap, "record", lambda settings, traffic: 1)
    folder = cap.capture("weak", "http")
    labels = json.loads((folder / "labels.json").read_text())
    assert (labels["config"], labels["traffic"], labels["child_rekeys"]) == ("weak", "http", 1)
    assert "down" in fake_lab[-1]


def test_failed_run_shuts_the_lab_down_and_writes_no_labels(fake_lab, monkeypatch, tmp_path):
    def fail(settings, traffic):
        raise cap.CaptureError("no tunnel")

    monkeypatch.setattr(cap, "record", fail)
    with pytest.raises(cap.CaptureError, match="no tunnel"):
        cap.capture("weak", "icmp")
    assert "down" in fake_lab[-1]
    assert not list(tmp_path.rglob("labels.json"))


def test_a_lab_in_use_is_left_alone(monkeypatch):
    commands = []

    def fake_run(*command, env=None):
        commands.append(command)
        return "gw-a\ngw-b\n"

    monkeypatch.setattr(cap, "run", fake_run)
    with pytest.raises(cap.CaptureError, match="already in use"):
        cap.capture("weak", "icmp")
    assert len(commands) == 1  # it only looked

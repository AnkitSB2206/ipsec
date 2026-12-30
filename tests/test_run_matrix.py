"""Tests for testbed/run_matrix.py. The captures are faked, so no lab is needed."""

import itertools
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

TESTBED = Path(__file__).resolve().parent.parent / "testbed"
sys.path.insert(0, str(TESTBED))

import capture as cap
import generate_config as gen
import run_matrix as rm

MATRIX = {
    "modes": ["tunnel", "transport"],
    "proposals": [{"ike": "aes256-sha256", "esp": "aes256gcm16"}],
    "dh_groups": ["modp2048"],
    "pfs": [True, False],
    "ip_versions": [4],
    "traffic": ["icmp", "http"],
    "repeats": 1,
}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """Fake captures that only write labels. Names in lab.broken fail, lab.stop_at interrupts."""

    fake = SimpleNamespace(
        folder=tmp_path / "dataset", calls=[], broken=set(), bad_clock=set(), stop_at=None
    )
    numbers = itertools.count()

    def fake_capture(config, traffic, raw_dir):
        fake.calls.append((config, traffic))
        if len(fake.calls) == fake.stop_at:
            raise KeyboardInterrupt
        folder = raw_dir / f"{config}-{traffic}-{next(numbers)}"
        folder.mkdir()
        if config in fake.broken:
            raise cap.CaptureError("no tunnel")
        labels = {
            "config": config,
            "traffic": traffic,
            "timing": {"ok": config not in fake.bad_clock},
        }
        (folder / "labels.json").write_text(json.dumps(labels))
        return folder

    monkeypatch.setattr(cap, "check_lab_is_free", lambda: None)
    monkeypatch.setattr(cap, "capture", fake_capture)
    monkeypatch.setattr(gen, "write_config", lambda name, settings: None)
    return fake


def manifest(lab):
    return [json.loads(line) for line in (lab.folder / "manifest.jsonl").read_text().splitlines()]


def test_expand_makes_every_combination():
    configs, invalid = rm.expand(MATRIX)
    assert len(configs) == 4
    assert invalid == []
    settings = configs["tunnel-ipv4-ike-aes256-sha256-modp2048-esp-aes256gcm16-pfs"]
    assert settings == gen.Settings("tunnel", "aes256-sha256-modp2048", "aes256gcm16", True, 4)


def test_lifetimes_are_optional_and_part_of_the_name():
    configs, _ = rm.expand(MATRIX | {"pfs": [True], "child_lifetimes": [20, 86400]})
    name = "tunnel-ipv4-ike-aes256-sha256-modp2048-esp-aes256gcm16-pfs"
    assert configs[name].child_lifetime == 20
    assert configs[f"{name}-life86400"].child_lifetime == 86400
    assert len(configs) == 4


def test_expand_separates_invalid_combinations():
    bad = {"ike": "aes256-sha256", "esp": "aes256"}  # CBC without integrity
    configs, invalid = rm.expand(MATRIX | {"proposals": [*MATRIX["proposals"], bad]})
    assert len(configs) == 4
    assert len(invalid) == 4
    assert "integrity" in invalid[0][1]


def test_manifest_lists_every_capture_with_its_labels(lab):
    assert rm.run_matrix(MATRIX, lab.folder) == 0
    entries = manifest(lab)
    assert len(entries) == 8
    for entry in entries:
        labels = json.loads((lab.folder / entry.pop("folder") / "labels.json").read_text())
        assert entry == labels


def test_repeats_come_in_rounds(lab):
    rm.run_matrix(MATRIX | {"repeats": 2}, lab.folder)
    assert len(lab.calls) == 16
    assert lab.calls[:8] == lab.calls[8:]
    assert len(set(lab.calls)) == 8


def test_failure_is_logged_and_retried_on_the_next_run(lab):
    broken = next(iter(rm.expand(MATRIX)[0]))
    lab.broken = {broken}
    assert rm.run_matrix(MATRIX, lab.folder) == 2
    assert len(lab.calls) == 8  # the others still ran
    assert len(manifest(lab)) == 6
    assert f"{broken} icmp: no tunnel" in (lab.folder / "run.log").read_text()

    lab.broken = set()
    lab.calls.clear()
    assert rm.run_matrix(MATRIX, lab.folder) == 0
    assert lab.calls == [(broken, "icmp"), (broken, "http")]


def test_bad_timing_is_logged_and_listed_in_the_manifest(lab):
    name = next(iter(rm.expand(MATRIX)[0]))
    lab.bad_clock = {name}
    assert rm.run_matrix(MATRIX, lab.folder) == 0
    log = (lab.folder / "run.log").read_text()
    assert log.count("BAD TIMING") == 2
    assert "2 with bad timing" in log
    assert sum(not entry["timing"]["ok"] for entry in manifest(lab)) == 2


def test_interrupted_run_resumes(lab):
    lab.stop_at = 4
    with pytest.raises(KeyboardInterrupt):
        rm.run_matrix(MATRIX, lab.folder)
    assert len(manifest(lab)) == 3

    lab.stop_at = None
    lab.calls.clear()
    rm.run_matrix(MATRIX, lab.folder)
    assert len(lab.calls) == 5
    assert len(manifest(lab)) == 8


@pytest.mark.parametrize(
    "change",
    [
        {"repeats": 0},
        {"modes": []},
        {"modes": "tunnel"},
        {"pfs": ["on"]},
        {"traffic": ["carrier-pigeon"]},
        {"proposals": ["aes256-sha256"]},
        {"typo": [1]},
        {"child_lifetimes": ["1h"]},
    ],
)
def test_bad_matrix_files_are_refused(tmp_path, change):
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(MATRIX | change))
    with pytest.raises(ValueError):
        rm.load_matrix(path)


@pytest.mark.parametrize("path", sorted((TESTBED / "matrices").glob("*.json")), ids=str)
def test_matrix_files_in_the_repo_are_valid(path):
    configs, invalid = rm.expand(rm.load_matrix(path))
    assert configs
    assert not invalid

"""Tests for testbed/generate_config.py."""

import json
import shutil
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

TESTBED = Path(__file__).resolve().parent.parent / "testbed"
sys.path.insert(0, str(TESTBED))

import generate_config as gen

IMAGE = "testbed-gw-a"  # the lab image, built by `docker compose build` in testbed/
LAB1, WEAK, STRONG = (gen.PRESETS[name][1] for name in ("lab1", "weak", "strong"))

# Every preset in both modes and both IP versions, plus one CBC config with PFS.
CASES = {
    f"{preset}-{mode}-ipv{ip}": replace(settings, mode=mode, ip_version=ip)
    for preset, (_, settings) in gen.PRESETS.items()
    for mode in ("tunnel", "transport")
    for ip in (4, 6)
}
CASES["cbc-pfs"] = gen.Settings("tunnel", "aes128-sha256-modp3072", "aes128-sha256", True, 4)
CASES["long-mobike"] = replace(LAB1, ike_lifetime=14400, child_lifetime=3600, mobike=True)


def config_lines(text):
    """The meaningful lines of a config: no comments, blank lines or indentation."""
    lines = (line.strip() for line in text.splitlines())
    return [line for line in lines if line and not line.startswith("#")]


# --- Is the config valid for strongSwan? ---

LOAD_SCRIPT = """
/usr/lib/ipsec/charon >/dev/null 2>&1 &
for i in $(seq 50); do [ -S /var/run/charon.vici ] && break; sleep 0.1; done
for conf in /configs/*/gw-*/swanctl.conf; do
  if out=$(swanctl --load-all --clear --file "$conf" 2>&1); then ok=OK; else ok=FAILED; fi
  echo "RESULT $conf $ok" $out
done
"""


@pytest.fixture(scope="module")
def strongswan_results(tmp_path_factory):
    """Load every test config into a real strongSwan, in one throwaway container.

    It has no network, so it cannot disturb a running lab.
    """
    if not shutil.which("docker"):
        pytest.skip("Docker is not installed")
    image = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False)
    if image.returncode:
        pytest.skip(f"image {IMAGE} not found, run `docker compose build` in testbed/")

    configs = tmp_path_factory.mktemp("configs")
    configs.chmod(0o755)
    for name, settings in CASES.items():
        gen.write_config(name, settings, configs)
    # A broken config, to prove that this check can fail.
    broken = gen.write_config("broken", LAB1, configs) / "gw-a" / "swanctl.conf"
    broken.write_text(broken.read_text().replace("aes256gcm16", "notacipher"))

    run = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--cap-add", "NET_ADMIN",
         "-v", f"{configs}:/configs:ro", "--entrypoint", "sh", IMAGE, "-c", LOAD_SCRIPT],
        capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip
    results = {}
    for line in run.stdout.splitlines():
        if line.startswith("RESULT "):
            _, path, status, output = line.split(" ", 3)
            _, _, name, gateway, _ = path.split("/")
            results[name, gateway] = (status, output)
    assert results, f"strongSwan did not run: {run.stdout}{run.stderr}"
    return results


@pytest.mark.parametrize("gateway", ["gw-a", "gw-b"])
@pytest.mark.parametrize("name", CASES)
def test_strongswan_loads_config(strongswan_results, name, gateway):
    status, output = strongswan_results[name, gateway]
    assert status == "OK", output
    assert "loaded connection 'lab'" in output
    assert "loaded ike secret 'ike-lab'" in output


def test_strongswan_rejects_broken_config(strongswan_results):
    status, output = strongswan_results["broken", "gw-a"]
    assert status == "FAILED", output


# --- Does the config say what was asked for? ---


@pytest.mark.parametrize("gateway", ["gw-a", "gw-b"])
def test_lab1_preset_matches_the_existing_lab(gateway):
    existing = (TESTBED / gateway / "swanctl.conf").read_text()
    generated = config_lines(gen.render_config("lab1", LAB1, gateway))
    # The hand-written Lab 1 files leave these at strongSwan's defaults.
    added = ("mobike =", "rekey_time =", "rand_time =")
    assert [line for line in generated if not line.startswith(added)] == config_lines(existing)


@pytest.mark.parametrize("name", CASES)
def test_config_and_labels_match_requested_settings(tmp_path, name):
    settings = CASES[name]
    folder = gen.write_config(name, settings, tmp_path)
    labels = json.loads((folder / "labels.json").read_text())

    assert labels["name"] == name
    assert labels["mode"] == settings.mode
    assert labels["ip_version"] == settings.ip_version
    assert labels["pfs"] is settings.pfs
    assert labels["ike_lifetime"] == settings.ike_lifetime
    assert labels["child_lifetime"] == settings.child_lifetime
    assert labels["mobike"] is settings.mobike
    assert labels["ike_proposal"] == settings.ike_proposal
    assert labels["esp_proposal"].startswith(settings.esp_proposal)
    assert (labels["esp"]["dh_group"] is not None) is settings.pfs

    for gateway in ("gw-a", "gw-b"):
        lines = config_lines((folder / gateway / "swanctl.conf").read_text())
        assert f"mode = {labels['mode']}" in lines
        assert f"proposals = {labels['ike_proposal']}" in lines
        assert f"esp_proposals = {labels['esp_proposal']}" in lines
        assert f"mobike = {'yes' if labels['mobike'] else 'no'}" in lines
        # Only gw-a starts rekeys. The IKE setting comes before the child setting.
        rekey_times = [line for line in lines if line.startswith("rekey_time")]
        if gateway == "gw-a":
            expected = [labels["ike_lifetime"], labels["child_lifetime"]]
            assert rekey_times == [f"rekey_time = {seconds}s" for seconds in expected]
        else:
            assert rekey_times == ["rekey_time = 0"] * 2


def test_weak_labels_in_full():
    assert gen.build_labels("weak", WEAK) == {
        "name": "weak",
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


def test_strong_labels():
    labels = gen.build_labels("strong", STRONG)
    assert labels["pfs"] is True
    assert labels["ike"]["encryption"] == labels["esp"]["encryption"] == "aes256gcm16"
    assert labels["ike"]["dh_group"] == labels["esp"]["dh_group"] == 14


def test_pfs_on_adds_the_ike_dh_group():
    settings = gen.Settings("tunnel", "aes128-sha256-modp3072", "aes128-sha256", True, 4)
    assert gen.build_labels("x", settings)["esp_proposal"] == "aes128-sha256-modp3072"


@pytest.mark.parametrize(
    ("mode", "ip", "expected"),
    [
        ("tunnel", 4, "local_ts = 10.1.0.1/32"),
        ("transport", 4, "local_ts = 172.30.0.10/32"),
        ("tunnel", 6, "local_ts = fd00:10:1::1/128"),
        ("transport", 6, "local_ts = fd00:172:30::10/128"),
    ],
)
def test_protected_addresses(mode, ip, expected):
    config = gen.render_config("x", replace(LAB1, mode=mode, ip_version=ip), "gw-a")
    assert expected in config_lines(config)


# --- Are bad settings refused? ---


@pytest.mark.parametrize(
    "change",
    [
        {"mode": "sideways"},
        {"ip_version": 5},
        {"child_lifetime": 0},
        {"ike_lifetime": 5},
        {"pfs": False},  # lab1's ESP proposal has a DH group, which means PFS
        {"ike_proposal": "aes256-sha256"},  # no DH group
        {"ike_proposal": "aes256gcm16-modp2048"},  # GCM without a PRF
        {"ike_proposal": "aes256-aes128-sha256-modp2048"},  # two ciphers
        {"esp_proposal": "aes256"},  # CBC without integrity
        {"esp_proposal": "aes256gcm16-sha256"},  # GCM with extra integrity
        {"esp_proposal": "notacipher"},
    ],
)
def test_bad_settings_are_refused(tmp_path, change):
    with pytest.raises(ValueError):
        gen.write_config("bad", replace(LAB1, **change), tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_name_cannot_leave_the_configs_folder(tmp_path):
    with pytest.raises(ValueError):
        gen.write_config("../gw-a", LAB1, tmp_path)


# --- Command line ---


def test_list_shows_all_presets(capsys):
    gen.main(["--list"])
    output = capsys.readouterr().out
    assert all(f"{name}:" in output for name in ("lab1", "weak", "strong"))


def test_changed_preset_needs_its_own_name():
    with pytest.raises(SystemExit):
        gen.main(["--preset", "lab1", "--mode", "transport"])


def test_preset_names_are_reserved():
    with pytest.raises(SystemExit):
        gen.main(["--preset", "lab1", "--mode", "transport", "--name", "weak"])

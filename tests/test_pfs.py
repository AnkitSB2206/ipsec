"""Tests for analyzer/pfs.py, with sizes measured in the lab (D-026, D-027 and D-033)."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer import pfs

CBC, GCM, TRIPLE_DES = 12, 20, 3
SHA1, SHA256, SHA512 = 2, 12, 14


@pytest.mark.parametrize(
    ("sizes", "algorithms", "ipv6", "expected"),
    [
        ((208, 192), (CBC, SHA256, 14), False, False),
        ((480, 464), (CBC, SHA256, 14), False, True),
        ((288, 272), (CBC, SHA256, 19), False, True),
        ((196, 180), (TRIPLE_DES, SHA1, 1), False, False),
        ((308, 292), (TRIPLE_DES, SHA1, 1), False, True),
        ((245, 233), (GCM, None, 31), False, True),
        # The same sizes mean different things, depending on the handshake.
        ((256, 240), (CBC, SHA256, 31), False, True),
        ((256, 240), (CBC, SHA256, 14), True, False),
        ((288, 272), (CBC, SHA512, 31), True, False),
        # PFS with another DH group than IKE
        ((480, 464), (CBC, SHA256, 15), False, None),
        # unknown cipher, unknown DH group
        ((208, 192), (99, SHA256, 14), False, None),
        ((208, 192), (CBC, SHA256, 99), False, None),
    ],
)
def test_by_dh_group(sizes, algorithms, ipv6, expected):
    assert pfs.by_dh_group([sizes], *algorithms, ipv6) is expected


def test_contradicting_rekeys_are_not_decided():
    assert pfs.by_dh_group([(208, 192), (480, 464)], CBC, SHA256, 14, False) is None
    assert pfs.by_dh_group([], CBC, SHA256, 14, False) is None


@pytest.mark.parametrize("ipv6", [False, True])
@pytest.mark.parametrize("group", pfs.DH_KEY)
def test_on_and_off_never_overlap(group, ipv6):
    for size in range(100, 1500):
        off = pfs.by_dh_group([(size, size - 12)], CBC, SHA256, 14, ipv6) is False
        on = pfs.by_dh_group([(size, size - 12)], CBC, SHA256, group, ipv6) is True
        assert not (on and off)


def test_by_ranges():
    assert pfs.by_ranges([(208, 192)]) is False
    assert pfs.by_ranges([(480, 464)]) is True
    assert pfs.by_ranges([(256, 240)]) is None
    assert pfs.by_ranges([]) is None

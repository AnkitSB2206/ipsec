"""Tests for analyzer/report.py."""

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer import parser, report, rules


def make_finding(rule, source="verified", confidence=1.0, raw="0300000c"):
    fact = {
        "label": source,
        "confidence": confidence,
        "evidence": [parser.evidence(17, "IKE_SA_INIT test field", raw)],
    }
    return rules.make_finding(rule, [fact])


RULES = {rule.id: rule for rule in rules.RULES}


def make_reports(ids=(), score=50, not_checked=(), **finding):
    tunnel = {
        "peers": ["192.0.2.1", "192.0.2.2"],
        "score": score,
        "coverage": {"checked": 15 - len(not_checked), "total": 15},
        "not_checked": [{"id": item, "reason": f"reason for {item}"} for item in not_checked],
        "findings": [make_finding(RULES[item], **finding) for item in ids],
    }
    reports = report.render({"tunnels": [tunnel]}, "test.pcap", "2026-12-30")
    return reports["executive.html"], reports["technical.html"]


def test_every_rule_and_hidden_fact_has_a_text():
    assert set(report.TEXTS) == set(RULES)
    assert set(report.HIDDEN_NAMES) == set(parser.HIDDEN)


def test_claims_are_not_stronger_than_we_want():
    """The wording we took back in D-043 must not return."""
    texts = [str(text) for text in report.TEXTS.values()] + [rule.title for rule in rules.RULES]
    for claim in ("within hours", "cheap", "easily broken", "broken method", "do not trust"):
        assert not any(claim in text for text in texts)


def test_executive_report_has_score_coverage_and_top_three():
    ids = ["ike-dh-group-1", "ike-3des", "ike-md5", "pfs-missing", "ike-aes-128"]
    executive, _ = make_reports(ids, score=0, not_checked=["esp-long-key-use"])
    assert re.search(r'class="score">0 <small>out of 100', executive)
    assert "14 of 15 checks could run" in executive
    assert "The top 3 of 4 issues" in executive  # AES-128 is information, not an issue
    for item in ids[:3]:
        assert report.TEXTS[item].issue in executive
        assert report.TEXTS[item].action in executive
    for item in ids[3:]:
        assert report.TEXTS[item].issue not in executive


def test_executive_report_without_issues():
    executive, _ = make_reports(["ike-aes-128"], score=100)
    assert "found no weakness that needs action" in executive


def test_technical_report_has_every_field_of_every_finding():
    _, technical = make_reports(["ike-dh-group-2", "ike-null", "ike-aes-128"])
    text = technical.replace("&#34;", '"')
    for item in ("ike-dh-group-2", "ike-null", "ike-aes-128"):
        rule = RULES[item]
        for part in (rule.id, rule.title, rule.severity, rule.standard_reference):
            assert part in text
        assert rule.recommendation in text
    assert text.count("<td>17</td><td>IKE_SA_INIT test field</td><td><code>0300000c") == 3
    assert text.count("<dd>verified</dd>") == 3


def test_inferred_findings_are_marked_in_both_reports():
    executive, technical = make_reports(["pfs-missing"], source="inferred", confidence=0.95)
    assert "about 95% certain" in executive
    assert "<dd>inferred</dd>" in technical
    assert "<dd>0.95</dd>" in technical


def test_technical_report_lists_checks_that_could_not_run():
    _, technical = make_reports(not_checked=["pfs-missing", "esp-long-key-use"])
    assert "Checks that could not run (2)" in technical
    for item in ("pfs-missing", "esp-long-key-use"):
        assert report.TEXTS[item].check in technical
        assert f"<td>not determinable</td><td>reason for {item}" in technical


def test_both_reports_say_what_is_hidden():
    for html in make_reports():
        assert "What this capture cannot show" in html
        assert "ESP cipher" in html
        assert "mode" in html
    assert all(name in html for name in report.HIDDEN_NAMES.values())


def test_no_score_is_explained():
    for html in make_reports(["ike-v1"], score=None):
        assert "No score" in html
        assert "None" not in html


def test_capture_without_ipsec():
    for html in report.render({"tunnels": []}, "x.pcap", "2026-12-30").values():
        assert "traffic was found in" in html


@pytest.mark.parametrize("index", [0, 1])
def test_text_from_outside_is_escaped(index):
    attack = "<script>alert(1)</script>"
    html = make_reports(["ike-v1"], raw=attack)[index]
    html += list(report.render({"tunnels": []}, attack, "").values())[index]
    assert "<script" not in html


def test_reports_load_nothing_from_outside():
    for html in make_reports(list(RULES), not_checked=[]):
        assert not re.search(r"(src|href)=|@import|url\(", html)


def test_command_writes_both_files(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(parser, "parse", lambda path: {"tunnels": []})
    report.main(["some/capture.pcap", "--output", str(tmp_path / "out"), "--name", "My VPN"])
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == [
        "executive.html",
        "technical.html",
    ]
    assert "My VPN" in (tmp_path / "out" / "executive.html").read_text()

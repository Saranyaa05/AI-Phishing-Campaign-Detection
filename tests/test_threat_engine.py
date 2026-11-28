"""
test_threat_engine.py
----------------------
Unit tests for the rule-based threat detection engine and scoring logic.
Run with: pytest tests/
"""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.email_parser import parse_eml_bytes
from backend.threat_engine import (
    run_rule_engine, combine_scores, score_to_risk_level, score_to_classification
)

SAMPLES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "samples")


def _load_parsed(filename):
    path = os.path.join(SAMPLES_DIR, filename)
    with open(path, "rb") as f:
        raw = f.read()
    return parse_eml_bytes(raw)


def test_phishing_email_gets_high_rule_score():
    parsed = _load_parsed("phishing_paypal_verify.eml")
    report = run_rule_engine(parsed)
    assert report["score"] >= 40
    assert len(report["reasons"]) > 0


def test_legitimate_email_gets_low_rule_score():
    parsed = _load_parsed("legitimate_team_meeting.eml")
    report = run_rule_engine(parsed)
    assert report["score"] < 30


def test_attachment_email_flags_risky_extension():
    parsed = _load_parsed("phishing_invoice_attachment.eml")
    report = run_rule_engine(parsed)
    assert any("attachment" in r.lower() for r in report["reasons"])
    assert report["score"] > 0


def test_spf_dkim_dmarc_fail_increases_score():
    parsed = _load_parsed("phishing_invoice_attachment.eml")  # has spf/dkim/dmarc=fail
    report = run_rule_engine(parsed)
    assert any("SPF" in r or "DKIM" in r or "DMARC" in r for r in report["reasons"])


def test_combine_scores():
    assert combine_scores(80, 90) == round(80 * 0.6 + 90 * 0.4, 2)
    assert combine_scores(0, 0) == 0.0
    assert combine_scores(100, 100) == 100.0


def test_score_to_risk_level():
    assert score_to_risk_level(10) == "Low"
    assert score_to_risk_level(30) == "Medium"
    assert score_to_risk_level(60) == "High"
    assert score_to_risk_level(90) == "Critical"


def test_score_to_classification():
    assert score_to_classification(20) == "Legitimate"
    assert score_to_classification(60) == "Phishing"

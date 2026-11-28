"""
test_email_parser.py
---------------------
Basic unit tests for the email parsing module.
Run with: pytest tests/
"""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.email_parser import parse_eml_bytes, extract_urls

SAMPLES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "samples")


def test_extract_urls_basic():
    text = "Please visit http://example.com and https://phishy-site.xyz/login now."
    urls = extract_urls(text)
    assert "http://example.com" in urls
    assert "https://phishy-site.xyz/login" in urls
    assert len(urls) == 2


def test_extract_urls_empty():
    assert extract_urls("") == []
    assert extract_urls(None) == []


def test_parse_phishing_sample():
    path = os.path.join(SAMPLES_DIR, "phishing_paypal_verify.eml")
    with open(path, "rb") as f:
        raw = f.read()
    parsed = parse_eml_bytes(raw)

    assert "paypa1" in parsed["sender"].lower()
    assert parsed["subject"] != ""
    assert len(parsed["urls"]) > 0


def test_parse_legitimate_sample():
    path = os.path.join(SAMPLES_DIR, "legitimate_team_meeting.eml")
    with open(path, "rb") as f:
        raw = f.read()
    parsed = parse_eml_bytes(raw)

    assert "priya.sharma" in parsed["sender"].lower()
    assert "meeting" in parsed["subject"].lower()
    assert parsed["spf_result"] == "pass"


def test_parse_email_with_attachment():
    path = os.path.join(SAMPLES_DIR, "phishing_invoice_attachment.eml")
    with open(path, "rb") as f:
        raw = f.read()
    parsed = parse_eml_bytes(raw)

    assert len(parsed["attachments"]) >= 1
    assert any(a.endswith(".exe") for a in parsed["attachments"])

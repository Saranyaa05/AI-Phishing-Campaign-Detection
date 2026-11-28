"""
test_url_analyzer.py
---------------------
Unit tests for the URL/domain suspicious-pattern analyzer.
Run with: pytest tests/
"""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.url_analyzer import analyze_urls


def test_detects_url_shortener():
    result = analyze_urls(["http://bit.ly/abc123"])
    assert "bit.ly" in result["suspicious_domains"]
    assert result["risk_points"] > 0


def test_detects_ip_address_url():
    result = analyze_urls(["http://192.168.1.5/login"])
    assert result["risk_points"] > 0
    assert len(result["suspicious_urls"]) == 1


def test_detects_suspicious_tld():
    result = analyze_urls(["http://free-gift-cards.xyz/claim"])
    assert result["risk_points"] > 0


def test_detects_brand_impersonation():
    result = analyze_urls(["http://paypal-secure-login.com/verify"])
    assert result["risk_points"] > 0


def test_clean_url_not_flagged():
    result = analyze_urls(["https://www.wikipedia.org/wiki/Phishing"])
    assert result["suspicious_domains"] == []
    assert result["risk_points"] == 0


def test_empty_url_list():
    result = analyze_urls([])
    assert result["suspicious_urls"] == []
    assert result["suspicious_domains"] == []
    assert result["risk_points"] == 0

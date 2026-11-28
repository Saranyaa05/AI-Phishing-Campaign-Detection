"""
test_campaign_engine.py
-------------------------
Unit tests for the phishing campaign correlation engine.
Run with: pytest tests/
"""

import os
import sys
import json
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.database import Base
from backend import models
from backend.campaign_engine import (
    compute_similarity, extract_features, correlate_and_assign_campaign,
    CAMPAIGN_MATCH_THRESHOLD,
)


@pytest.fixture
def db_session():
    """Fresh in-memory SQLite database for each test - fully isolated."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()


def _make_email(db, **overrides):
    defaults = dict(
        filename="test.eml",
        sender="PayPal Security <security@paypa1-verify.xyz>",
        recipient="victim1@example.com",
        subject="Urgent Action Required: Your Account Has Been Suspended",
        body="We have detected unusual activity on your PayPal account. Verify now.",
        urls=json.dumps(["http://paypa1-secure-login.xyz/verify/account?id=1"]),
        attachments="[]",
        headers="{}",
        rule_score=60.0, llm_score=60.0, final_score=60.0,
        risk_level="High", classification="Phishing",
        attack_type="Credential Harvesting", confidence=90.0,
        llm_explanation="Looks like a PayPal phishing attempt.",
        rule_reasons="[]", rule_reason_weights="[]",
        created_at=datetime.utcnow(),
    )
    defaults.update(overrides)
    email = models.Email(**defaults)
    db.add(email)
    db.commit()
    db.refresh(email)
    return email


def test_identical_paypal_style_emails_correlate_highly():
    f1 = extract_features({
        "sender": "security@paypa1-verify.xyz",
        "subject": "Urgent Action Required: Your Account Has Been Suspended",
        "body": "verify your account immediately to avoid suspension",
        "urls": ["http://paypa1-secure-login.xyz/verify"],
        "recipient": "victim1@example.com",
    }, attack_type="Credential Harvesting")

    f2 = extract_features({
        "sender": "security@paypa1-verify.xyz",
        "subject": "Urgent Action Required: Your Account Has Been Locked",
        "body": "verify your account immediately to avoid suspension",
        "urls": ["http://paypa1-secure-login.xyz/verify"],
        "recipient": "victim2@example.com",
    }, attack_type="Credential Harvesting")

    score, breakdown = compute_similarity(f1, f2)
    assert score >= CAMPAIGN_MATCH_THRESHOLD
    assert any(b["factor"] == "Sender domain match" for b in breakdown)


def test_unrelated_emails_do_not_correlate():
    f1 = extract_features({
        "sender": "security@paypa1-verify.xyz",
        "subject": "Urgent Action Required: Your Account Has Been Suspended",
        "body": "verify your account immediately",
        "urls": ["http://paypa1-secure-login.xyz/verify"],
        "recipient": "victim1@example.com",
    }, attack_type="Credential Harvesting")

    f2 = extract_features({
        "sender": "priya.sharma@srmist.edu.in",
        "subject": "Team Meeting Notes - Project Sync Tomorrow",
        "body": "Just a reminder that we have our project sync meeting tomorrow.",
        "urls": [],
        "recipient": "ajay.vikram@srmist.edu.in",
    }, attack_type="None")

    score, breakdown = compute_similarity(f1, f2)
    assert score < CAMPAIGN_MATCH_THRESHOLD


def test_two_similar_emails_form_a_new_campaign(db_session):
    email1 = _make_email(db_session, recipient="victim1@example.com")

    parsed2 = {
        "sender": "PayPal Security <security@paypa1-verify.xyz>",
        "recipient": "victim2@example.com",
        "subject": "Urgent Action Required: Your Account Has Been Locked",
        "body": "We have detected unusual activity on your PayPal account. Verify now.",
        "urls": ["http://paypa1-secure-login.xyz/verify/account?id=2"],
    }
    email2 = _make_email(db_session, recipient="victim2@example.com")

    campaign = correlate_and_assign_campaign(db_session, email2, parsed2)

    assert campaign is not None
    db_session.refresh(email1)
    db_session.refresh(email2)
    assert email1.campaign_id == campaign.id
    assert email2.campaign_id == campaign.id
    assert campaign.email_count == 2
    recipients = json.loads(campaign.affected_recipients)
    assert "victim1@example.com" in recipients
    assert "victim2@example.com" in recipients


def test_third_similar_email_joins_existing_campaign(db_session):
    email1 = _make_email(db_session, recipient="victim1@example.com")
    parsed2 = {
        "sender": "PayPal Security <security@paypa1-verify.xyz>",
        "recipient": "victim2@example.com",
        "subject": "Urgent Action Required: Your Account Has Been Locked",
        "body": "We have detected unusual activity on your PayPal account. Verify now.",
        "urls": ["http://paypa1-secure-login.xyz/verify/account?id=2"],
    }
    email2 = _make_email(db_session, recipient="victim2@example.com")
    campaign = correlate_and_assign_campaign(db_session, email2, parsed2)

    parsed3 = {
        "sender": "PayPal Security <security@paypa1-verify.xyz>",
        "recipient": "victim3@example.com",
        "subject": "Urgent Action Required: Your Account Is Suspended",
        "body": "We have detected unusual activity on your PayPal account. Verify now.",
        "urls": ["http://paypa1-secure-login.xyz/verify/account?id=3"],
    }
    email3 = _make_email(db_session, recipient="victim3@example.com")
    campaign2 = correlate_and_assign_campaign(db_session, email3, parsed3)

    assert campaign2.id == campaign.id
    assert campaign2.email_count == 3


def test_unrelated_phishing_email_stays_standalone(db_session):
    _make_email(db_session, recipient="victim1@example.com")

    parsed2 = {
        "sender": "IT Helpdesk <it-helpdesk@corp-mail-service.club>",
        "recipient": "employee@example.com",
        "subject": "Security Alert: Password Expires Today - Reset Now",
        "body": "Our security system has detected that your password expires today.",
        "urls": ["http://mail-office365-login.work/reset?token=abc123"],
    }
    email2 = _make_email(
        db_session, recipient="employee@example.com",
        sender="IT Helpdesk <it-helpdesk@corp-mail-service.club>",
        subject="Security Alert: Password Expires Today - Reset Now",
        attack_type="Business Email Compromise",
        urls=json.dumps(["http://mail-office365-login.work/reset?token=abc123"]),
    )

    campaign = correlate_and_assign_campaign(db_session, email2, parsed2)
    assert campaign is None
    db_session.refresh(email2)
    assert email2.campaign_id is None

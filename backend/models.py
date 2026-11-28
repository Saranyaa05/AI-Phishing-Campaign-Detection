"""
models.py
---------
SQLAlchemy ORM models for the platform.

Tables:
    - Email      : one row per analyzed .eml file
    - Incident   : one row per SOAR incident created for a detected threat
    - BlockedDomain : simple blocklist maintained by the simulated SOAR engine
    - Campaign   : a cluster of correlated phishing emails believed to be
                   part of the same phishing campaign (see campaign_engine.py)
"""

from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, Float, Text, DateTime, ForeignKey, Boolean
)
from sqlalchemy.orm import relationship

from backend.database import Base


class Email(Base):
    __tablename__ = "emails"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, nullable=False)

    sender = Column(String, default="")
    recipient = Column(String, default="")
    subject = Column(String, default="")
    body = Column(Text, default="")

    urls = Column(Text, default="[]")           # JSON-encoded list
    attachments = Column(Text, default="[]")    # JSON-encoded list
    headers = Column(Text, default="{}")        # JSON-encoded dict

    spf_result = Column(String, default="unknown")
    dkim_result = Column(String, default="unknown")
    dmarc_result = Column(String, default="unknown")

    rule_score = Column(Float, default=0.0)
    llm_score = Column(Float, default=0.0)
    final_score = Column(Float, default=0.0)

    risk_level = Column(String, default="Low")       # Low / Medium / High / Critical
    classification = Column(String, default="Legitimate")  # Phishing / Suspicious / Legitimate
    attack_type = Column(String, default="None")
    confidence = Column(Float, default=0.0)

    llm_explanation = Column(Text, default="")
    rule_reasons = Column(Text, default="[]")   # JSON-encoded list of rule triggers
    rule_reason_weights = Column(Text, default="[]")  # JSON list of {"reason","points"} - explainability

    analysis = Column(Text, default="{}")   # JSON: link table, mismatches, trust signals, llm_used

    quarantined = Column(Boolean, default=False)

    # --- Source tracking (new): where did this email come from? ---
    source = Column(String, default="upload")          # "upload" or "gmail"
    gmail_message_id = Column(String, nullable=True, index=True)  # dedupe key for Gmail-fetched mail

    # --- Campaign correlation (new) ---
    campaign_id = Column(Integer, ForeignKey("campaigns.id"), nullable=True)
    campaign_match_reasons = Column(Text, default="[]")  # JSON list of {"factor","detail","points"}

    created_at = Column(DateTime, default=datetime.utcnow)

    incidents = relationship("Incident", back_populates="email", cascade="all, delete-orphan")
    campaign = relationship("Campaign", back_populates="emails")


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)

    title = Column(String, nullable=False)
    severity = Column(String, default="Low")
    status = Column(String, default="Open")   # Open / Contained / Closed

    actions_taken = Column(Text, default="[]")  # JSON-encoded list of SOAR actions
    report_path = Column(String, default="")

    created_at = Column(DateTime, default=datetime.utcnow)

    email = relationship("Email", back_populates="incidents")


class BlockedDomain(Base):
    __tablename__ = "blocked_domains"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String, unique=True, nullable=False)
    reason = Column(String, default="")
    added_at = Column(DateTime, default=datetime.utcnow)


class Campaign(Base):
    """
    A Campaign groups multiple phishing emails that were correlated by
    campaign_engine.py as likely belonging to the same coordinated attack
    (e.g. the same actor blasting a PayPal-lookalike link to many
    recipients). Campaigns grow incrementally as new correlated emails
    are analyzed - see campaign_engine.correlate_and_assign_campaign().
    """
    __tablename__ = "campaigns"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)               # e.g. "Campaign #3 - PayPal Credential Harvesting"
    attack_type = Column(String, default="Unknown")
    risk_level = Column(String, default="Low")           # highest risk level among member emails
    status = Column(String, default="Active")            # Active / Contained / Closed

    email_count = Column(Integer, default=0)
    affected_recipients = Column(Text, default="[]")     # JSON list of unique recipient addresses
    common_domains = Column(Text, default="[]")          # JSON list of sender/URL domains shared by members
    common_urls = Column(Text, default="[]")             # JSON list of URLs shared by 2+ members

    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    created_at = Column(DateTime, default=datetime.utcnow)

    emails = relationship("Email", back_populates="campaign")

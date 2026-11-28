"""
campaign_engine.py
--------------------
Phishing CAMPAIGN correlation engine.

A single phishing email is one data point. A *campaign* is what you get when
the same actor (or the same phishing kit) targets multiple people. This
module answers the question: "have we seen this attack before, just aimed
at someone else?"

Design goals (kept deliberately lightweight - no ML libraries required):
    - Pure Python standard library only (difflib for text similarity,
      re/urlparse for domains). No embeddings, no vector DB, no extra
      services to install - stays 100% consistent with the rest of the
      project's "zero external dependency" philosophy.
    - Fully explainable: every correlation decision returns a breakdown of
      *why* two emails were judged related, with a points contribution per
      factor, mirroring how threat_engine.py explains its rule score.
    - Incremental / online clustering: campaigns grow one email at a time
      as new .eml files are analyzed, rather than needing a batch job.

CORRELATION FACTORS (max 100 points):
    1. Sender domain match                    -> 25 pts
    2. Shared URL domain(s) (Jaccard overlap)  -> up to 25 pts
    3. Subject line similarity (text ratio)    -> up to 20 pts
    4. Email body similarity (text ratio)      -> up to 20 pts
    5. Same LLM-identified attack type         -> 10 pts

Two emails are considered part of the same campaign if their combined score
is >= CAMPAIGN_MATCH_THRESHOLD.
"""

import re
import json
import logging
from datetime import datetime
from difflib import SequenceMatcher
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from backend import models

logger = logging.getLogger("campaign_engine")

CAMPAIGN_MATCH_THRESHOLD = 55.0
MAX_CANDIDATE_EMAILS = 500          # how far back we look when correlating
MIN_TEXT_SIMILARITY_POINTS = 4.0    # ignore trivial/noise text similarity

RISK_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

def extract_features(parsed_email: Dict, attack_type: str) -> Dict:
    """Builds the lightweight feature set used for correlation."""
    sender = parsed_email.get("sender", "") or ""
    urls = parsed_email.get("urls", []) or []
    url_domains = {d for d in (_domain_from_url(u) for u in urls) if d}

    return {
        "sender_domain": _domain_from_header(sender),
        "url_domains": url_domains,
        "urls": set(urls),
        "subject": (parsed_email.get("subject") or "").strip().lower(),
        "body": (parsed_email.get("body") or "").strip().lower()[:800],
        "recipient": (parsed_email.get("recipient") or "").strip().lower(),
        "attack_type": attack_type or "Unknown",
    }


def _domain_from_header(header_value: str) -> str:
    if not header_value:
        return ""
    match = re.search(r"@([\w.-]+)", header_value)
    return match.group(1).lower().strip(">") if match else ""


def _domain_from_url(url: str) -> str:
    try:
        return (urlparse(url).netloc or "").lower().split(":")[0]
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Pairwise similarity
# ---------------------------------------------------------------------------

def compute_similarity(f1: Dict, f2: Dict) -> Tuple[float, List[Dict]]:
    """
    Compares two feature sets and returns (score 0-100, breakdown).
    breakdown is a list of {"factor", "detail", "points"} dicts, used
    directly by the dashboard to explain *why* two emails were linked.
    """
    score = 0.0
    breakdown: List[Dict] = []

    # 1. Sender domain match
    if f1["sender_domain"] and f1["sender_domain"] == f2["sender_domain"]:
        score += 25
        breakdown.append({
            "factor": "Sender domain match",
            "detail": f1["sender_domain"],
            "points": 25,
        })

    # 2. Shared URL domain(s)
    if f1["url_domains"] and f2["url_domains"]:
        shared = f1["url_domains"] & f2["url_domains"]
        union = f1["url_domains"] | f2["url_domains"]
        if union:
            jaccard = len(shared) / len(union)
            pts = round(jaccard * 25, 1)
            if shared and pts > 0:
                score += pts
                breakdown.append({
                    "factor": "Shared URL domain(s)",
                    "detail": ", ".join(sorted(shared)),
                    "points": pts,
                })

    # 3. Subject line similarity
    if f1["subject"] and f2["subject"]:
        ratio = SequenceMatcher(None, f1["subject"], f2["subject"]).ratio()
        pts = round(ratio * 20, 1)
        if pts >= MIN_TEXT_SIMILARITY_POINTS:
            score += pts
            breakdown.append({
                "factor": "Subject line similarity",
                "detail": f"{int(ratio * 100)}% textually similar",
                "points": pts,
            })

    # 4. Body similarity
    if f1["body"] and f2["body"]:
        ratio = SequenceMatcher(None, f1["body"], f2["body"]).ratio()
        pts = round(ratio * 20, 1)
        if pts >= MIN_TEXT_SIMILARITY_POINTS:
            score += pts
            breakdown.append({
                "factor": "Email body similarity",
                "detail": f"{int(ratio * 100)}% textually similar",
                "points": pts,
            })

    # 5. Same attack type (only meaningful if actually classified)
    if (
        f1["attack_type"] and f2["attack_type"]
        and f1["attack_type"] not in ("Unknown", "None")
        and f1["attack_type"] == f2["attack_type"]
    ):
        score += 10
        breakdown.append({
            "factor": "Same attack type",
            "detail": f1["attack_type"],
            "points": 10,
        })

    return round(min(score, 100.0), 1), breakdown


# ---------------------------------------------------------------------------
# Campaign assignment (incremental / online clustering)
# ---------------------------------------------------------------------------

def correlate_and_assign_campaign(
    db: Session, email_record: models.Email, parsed_email: Dict
) -> Optional[models.Campaign]:
    """
    Runs correlation for a newly-analyzed PHISHING email against recent
    history and either:
        (a) attaches it to the best-matching existing campaign, or
        (b) creates a brand new campaign if it strongly matches one other
            still-standalone phishing email, or
        (c) leaves it standalone (campaign_id = None) if nothing correlates
            yet - it may still get grouped later when a similar email
            arrives.

    Only called for emails classified as "Phishing" - correlating
    legitimate mail into "campaigns" isn't meaningful.
    Returns the Campaign the email was attached to, or None.
    """
    new_features = extract_features(parsed_email, email_record.attack_type)

    recent_phishing = (
        db.query(models.Email)
        .filter(models.Email.classification == "Phishing")
        .filter(models.Email.id != email_record.id)
        .order_by(models.Email.created_at.desc())
        .limit(MAX_CANDIDATE_EMAILS)
        .all()
    )

    # --- Step 1: try to match an existing campaign ---
    best_campaign = None
    best_campaign_score = 0.0
    best_campaign_breakdown: List[Dict] = []

    campaign_members: Dict[int, List[models.Email]] = {}
    for e in recent_phishing:
        if e.campaign_id:
            campaign_members.setdefault(e.campaign_id, []).append(e)

    for campaign_id, members in campaign_members.items():
        for member in members:
            member_parsed = _parsed_from_email_record(member)
            member_features = extract_features(member_parsed, member.attack_type)
            score, breakdown = compute_similarity(new_features, member_features)
            if score > best_campaign_score:
                best_campaign_score = score
                best_campaign_breakdown = breakdown + [{
                    "factor": "Matched campaign member",
                    "detail": f"Email #{member.id} ({member.subject or member.filename})",
                    "points": 0,
                }]
                best_campaign = db.get(models.Campaign, campaign_id)

    if best_campaign and best_campaign_score >= CAMPAIGN_MATCH_THRESHOLD:
        email_record.campaign_id = best_campaign.id
        email_record.campaign_match_reasons = json.dumps(best_campaign_breakdown)
        db.commit()
        db.refresh(email_record)
        _refresh_campaign_aggregates(db, best_campaign)
        logger.info(
            f"Email #{email_record.id} joined existing campaign #{best_campaign.id} "
            f"(score={best_campaign_score})"
        )
        return best_campaign

    # --- Step 2: try to match a standalone (uncampaigned) phishing email ---
    standalone = [e for e in recent_phishing if not e.campaign_id]
    best_peer = None
    best_peer_score = 0.0
    best_peer_breakdown: List[Dict] = []

    for peer in standalone:
        peer_parsed = _parsed_from_email_record(peer)
        peer_features = extract_features(peer_parsed, peer.attack_type)
        score, breakdown = compute_similarity(new_features, peer_features)
        if score > best_peer_score:
            best_peer_score = score
            best_peer_breakdown = breakdown
            best_peer = peer

    if best_peer and best_peer_score >= CAMPAIGN_MATCH_THRESHOLD:
        campaign = _create_campaign(db, seed_email=best_peer, attack_type=email_record.attack_type)
        best_peer.campaign_id = campaign.id
        best_peer.campaign_match_reasons = json.dumps(best_peer_breakdown)
        email_record.campaign_id = campaign.id
        email_record.campaign_match_reasons = json.dumps(best_peer_breakdown + [{
            "factor": "Matched peer email",
            "detail": f"Email #{best_peer.id} ({best_peer.subject or best_peer.filename})",
            "points": 0,
        }])
        db.commit()
        db.refresh(email_record)
        _refresh_campaign_aggregates(db, campaign)
        logger.info(
            f"Created new campaign #{campaign.id} from emails #{best_peer.id} and "
            f"#{email_record.id} (score={best_peer_score})"
        )
        return campaign

    # --- Step 3: no correlation found - remains a standalone phishing email ---
    email_record.campaign_match_reasons = json.dumps([])
    db.commit()
    return None


def _create_campaign(db: Session, seed_email: models.Email, attack_type: str) -> models.Campaign:
    name = _generate_campaign_name(db, attack_type, seed_email)
    campaign = models.Campaign(
        name=name,
        attack_type=attack_type or "Unknown",
        risk_level=seed_email.risk_level,
        status="Active",
        first_seen=seed_email.created_at or datetime.utcnow(),
        last_seen=datetime.utcnow(),
    )
    db.add(campaign)
    db.commit()
    db.refresh(campaign)
    return campaign


def _generate_campaign_name(db: Session, attack_type: str, seed_email: models.Email) -> str:
    count = db.query(models.Campaign).count()
    domain = _domain_from_header(seed_email.sender) or "unknown-domain"
    label = attack_type if attack_type and attack_type not in ("Unknown", "None") else "Phishing"
    return f"Campaign #{count + 1} - {label} ({domain})"


def _refresh_campaign_aggregates(db: Session, campaign: models.Campaign) -> None:
    """Recomputes affected_recipients / common_domains / common_urls / risk_level / etc."""
    members = (
        db.query(models.Email)
        .filter(models.Email.campaign_id == campaign.id)
        .all()
    )
    if not members:
        return

    recipients = set()
    domain_counts: Dict[str, int] = {}
    url_counts: Dict[str, int] = {}
    attack_type_counts: Dict[str, int] = {}
    highest_risk = "Low"

    for m in members:
        parsed = _parsed_from_email_record(m)
        if parsed.get("recipient"):
            recipients.add(parsed["recipient"])

        domains = set()
        sender_domain = _domain_from_header(m.sender)
        if sender_domain:
            domains.add(sender_domain)
        for u in (json.loads(m.urls or "[]")):
            d = _domain_from_url(u)
            if d:
                domains.add(d)
                url_counts[u] = url_counts.get(u, 0) + 1
        for d in domains:
            domain_counts[d] = domain_counts.get(d, 0) + 1

        if m.attack_type:
            attack_type_counts[m.attack_type] = attack_type_counts.get(m.attack_type, 0) + 1

        if RISK_ORDER.get(m.risk_level, 0) > RISK_ORDER.get(highest_risk, 0):
            highest_risk = m.risk_level

    # "common" = observed in the campaign at all, most-frequent first
    common_domains = sorted(domain_counts, key=lambda d: -domain_counts[d])
    common_urls = sorted(url_counts, key=lambda u: -url_counts[u])
    dominant_attack_type = max(attack_type_counts, key=attack_type_counts.get) if attack_type_counts else campaign.attack_type

    campaign.email_count = len(members)
    campaign.affected_recipients = json.dumps(sorted(recipients))
    campaign.common_domains = json.dumps(common_domains)
    campaign.common_urls = json.dumps(common_urls)
    campaign.risk_level = highest_risk
    campaign.attack_type = dominant_attack_type
    campaign.last_seen = max((m.created_at for m in members if m.created_at), default=datetime.utcnow())
    campaign.first_seen = min((m.created_at for m in members if m.created_at), default=campaign.first_seen)

    db.commit()
    db.refresh(campaign)


def _parsed_from_email_record(e: models.Email) -> Dict:
    """Reconstructs a parsed-email-shaped dict from a stored Email row so we
    can reuse extract_features() without re-parsing the .eml from disk."""
    return {
        "sender": e.sender,
        "recipient": e.recipient,
        "subject": e.subject,
        "body": e.body,
        "urls": json.loads(e.urls or "[]"),
    }

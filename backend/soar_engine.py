"""
soar_engine.py
---------------
Simulated SOAR (Security Orchestration, Automation and Response) engine.

For a college capstone project, "SOAR" is simulated locally rather than
integrating with a real enterprise SOAR platform (which would require
paid licenses). The actions taken are realistic analogues of what a real
SOAR playbook would do, and now scale with RISK LEVEL rather than being
a single fixed response for every phishing email:

    Low       -> Log only. No containment action - avoids "alert fatigue"
                 from acting on borderline/low-confidence signals.
    Medium    -> Quarantine the email (copy into data/quarantine/).
    High      -> Quarantine + block the sender's domain and any
                 suspicious URL domains found in the email.
    Critical  -> Everything High does, PLUS: if the email is part of a
                 phishing CAMPAIGN, every domain seen across the whole
                 campaign is blocked and the campaign is marked
                 "Contained", and a priority escalation note is added to
                 the incident (simulating a SOC analyst being paged).

Every response still ends with:
    - An Incident record       -> Incident row linked to the Email
    - A generated threat report -> a .txt report written to data/reports/
"""

import os
import json
import logging
import shutil
from datetime import datetime
from sqlalchemy.orm import Session

from backend import models

logger = logging.getLogger("soar_engine")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QUARANTINE_DIR = os.path.join(BASE_DIR, "data", "quarantine")
REPORTS_DIR = os.path.join(BASE_DIR, "data", "reports")

os.makedirs(QUARANTINE_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

# Risk-based response playbook: which automated actions are authorized
# to run for each risk tier. Kept as simple booleans/flags so the logic
# in run_soar_response() stays easy to read and to explain in a viva.
RESPONSE_PLAYBOOK = {
    "Low":      {"quarantine": False, "block_domains": False, "escalate_campaign": False},
    "Medium":   {"quarantine": True,  "block_domains": False, "escalate_campaign": False},
    "High":     {"quarantine": True,  "block_domains": True,  "escalate_campaign": False},
    "Critical": {"quarantine": True,  "block_domains": True,  "escalate_campaign": True},
}


def run_soar_response(
    db: Session,
    email_record: models.Email,
    original_file_path: str,
    parsed_email: dict,
    rule_report: dict,
    llm_result: dict,
) -> models.Incident:
    """
    Executes the RISK-BASED simulated SOAR playbook (see RESPONSE_PLAYBOOK)
    for an analyzed email and creates an Incident record. Always safe to
    call even for legitimate emails (it will simply log a no-op incident
    for record-keeping if classification is Legitimate).
    """
    actions_taken = []

    is_phishing = email_record.classification == "Phishing"
    playbook = RESPONSE_PLAYBOOK.get(email_record.risk_level, RESPONSE_PLAYBOOK["Low"])
    actions_taken.append(
        f"Risk-based playbook selected for '{email_record.risk_level}' risk tier"
    )

    # --- Action 1: Quarantine the email (Medium risk and above) ---
    if is_phishing and playbook["quarantine"]:
        try:
            quarantine_path = os.path.join(
                QUARANTINE_DIR, f"{email_record.id}_{email_record.filename}"
            )
            shutil.copy(original_file_path, quarantine_path)
            email_record.quarantined = True
            actions_taken.append(f"Email quarantined -> {quarantine_path}")
        except Exception as e:
            logger.error(f"Failed to quarantine email: {e}")
            actions_taken.append(f"Quarantine FAILED: {e}")
    elif is_phishing:
        actions_taken.append(
            "Low risk - email monitored only, not quarantined (avoids alert fatigue on "
            "low-confidence signals)"
        )

    # --- Action 2: Block suspicious sender/URL domains (High risk and above) ---
    if is_phishing and playbook["block_domains"]:
        domains_to_block = set(rule_report.get("suspicious_domains", []))
        sender_domain = _extract_domain(parsed_email.get("sender", ""))
        if sender_domain:
            domains_to_block.add(sender_domain)
        # Never blocklist shared consumer mail providers (would block millions of legit senders)
        from backend.threat_engine import FREE_EMAIL_DOMAINS
        domains_to_block -= FREE_EMAIL_DOMAINS

        for domain in domains_to_block:
            existing = db.query(models.BlockedDomain).filter_by(domain=domain).first()
            if not existing:
                blocked = models.BlockedDomain(
                    domain=domain,
                    reason=f"Flagged from email '{email_record.subject}' (ID {email_record.id})",
                )
                db.add(blocked)
                actions_taken.append(f"Domain blocklisted: {domain}")
        db.commit()

    # --- Action 3: Critical-risk campaign escalation ---
    if is_phishing and playbook["escalate_campaign"] and email_record.campaign_id:
        campaign = db.query(models.Campaign).get(email_record.campaign_id)
        if campaign:
            campaign_domains = json.loads(campaign.common_domains or "[]")
            newly_blocked = []
            for domain in campaign_domains:
                existing = db.query(models.BlockedDomain).filter_by(domain=domain).first()
                if not existing:
                    blocked = models.BlockedDomain(
                        domain=domain,
                        reason=f"CRITICAL campaign escalation: '{campaign.name}' (Campaign ID {campaign.id})",
                    )
                    db.add(blocked)
                    newly_blocked.append(domain)
            db.commit()

            campaign.status = "Contained"
            db.commit()

            actions_taken.append(
                f"CRITICAL ESCALATION: campaign '{campaign.name}' (#{campaign.id}, "
                f"{campaign.email_count} correlated emails, "
                f"{len(json.loads(campaign.affected_recipients or '[]'))} affected recipients) "
                "marked Contained"
            )
            if newly_blocked:
                actions_taken.append(
                    f"All campaign-wide domains blocklisted: {', '.join(newly_blocked)}"
                )
            actions_taken.append("Simulated SOC analyst page/alert triggered for Critical campaign")

    # --- Action 4: Determine severity/status ---
    severity = email_record.risk_level
    if not is_phishing:
        status = "Closed"
    elif playbook["escalate_campaign"] and email_record.campaign_id:
        status = "Contained"
    elif playbook["block_domains"]:
        status = "Contained"
    elif playbook["quarantine"]:
        status = "Open"
    else:
        status = "Open"

    # --- Action 5: Generate a threat report file ---
    report_path = _generate_report(email_record, parsed_email, rule_report, llm_result)
    actions_taken.append(f"Threat report generated -> {report_path}")

    if not is_phishing:
        actions_taken.append("No containment action required - email classified as legitimate")

    incident = models.Incident(
        email_id=email_record.id,
        title=f"{'Phishing' if is_phishing else 'Review'} incident: {email_record.subject or email_record.filename}",
        severity=severity,
        status=status,
        actions_taken=json.dumps(actions_taken),
        report_path=report_path,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    logger.info(f"SOAR response completed for email ID {email_record.id}: {len(actions_taken)} actions taken")
    return incident


def _generate_report(email_record, parsed_email, rule_report, llm_result) -> str:
    """Writes a human-readable plain-text threat report to data/reports/."""
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"report_{email_record.id}_{timestamp}.txt"
    path = os.path.join(REPORTS_DIR, filename)

    lines = [
        "=" * 70,
        "AUTOMATED PHISHING THREAT REPORT",
        "=" * 70,
        f"Generated: {datetime.utcnow().isoformat()} UTC",
        f"Source file: {email_record.filename}",
        "",
        "--- EMAIL METADATA ---",
        f"From: {parsed_email.get('sender', '')}",
        f"To: {parsed_email.get('recipient', '')}",
        f"Subject: {parsed_email.get('subject', '')}",
        f"SPF: {parsed_email.get('spf_result')} | DKIM: {parsed_email.get('dkim_result')} | DMARC: {parsed_email.get('dmarc_result')}",
        f"URLs found: {len(parsed_email.get('urls', []))}",
        f"Attachments: {len(parsed_email.get('attachments', []))}",
        "",
        "--- VERDICT ---",
        f"Classification: {email_record.classification}",
        f"Attack type: {email_record.attack_type}",
        f"Risk level: {email_record.risk_level}",
        f"Final threat score: {email_record.final_score}/100",
        f"  Rule-based score: {email_record.rule_score}/100",
        f"  Local LLM score:  {email_record.llm_score}/100",
        f"  LLM confidence:   {email_record.confidence}%",
        f"Campaign: {'#' + str(email_record.campaign_id) if email_record.campaign_id else 'Not correlated to any known campaign'}",
        "",
        "--- RULE ENGINE FINDINGS ---",
    ]
    reasons = rule_report.get("reasons", [])
    if reasons:
        for r in reasons:
            lines.append(f"  - {r}")
    else:
        lines.append("  No rule violations detected.")

    lines += [
        "",
        "--- LOCAL LLM ANALYSIS (Ollama) ---",
        llm_result.get("explanation", "N/A"),
        "",
        "=" * 70,
        "End of report",
        "=" * 70,
    ]

    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
    except Exception as e:
        logger.error(f"Failed to write report: {e}")
        return ""

    return path


def _extract_domain(header_value: str) -> str:
    import re
    if not header_value:
        return ""
    match = re.search(r"@([\w\.-]+)", header_value)
    return match.group(1).lower().strip(">") if match else ""

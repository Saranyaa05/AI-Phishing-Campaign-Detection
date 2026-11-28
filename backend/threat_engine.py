"""
threat_engine.py
-----------------
Rule-based detection engine. Produces:
    - a rule score (0-100) with per-rule point weights (explainability)
    - human-readable reasons
    - structured `analysis` (link table, mismatches, trust signals) for the UI

Final score = rule score blended with the local LLM's score (see
combine_scores). If the LLM is offline, or the email tried to manipulate it
(prompt injection), the deterministic rule score is used on its own.
"""

import re
import logging
from typing import Dict, List

from backend.url_analyzer import (
    analyze_urls, analyze_link_mismatches, detect_brand_impersonation,
    brand_for_text, is_official_for, registered_domain, host_of, SUSPICIOUS_TLDS,
)

logger = logging.getLogger("threat_engine")

SUSPICIOUS_KEYWORDS = [
    "verify your account", "verify your identity", "urgent action required", "suspended",
    "click here immediately", "confirm your identity", "unusual activity", "unusual sign-in",
    "limited time", "act now", "password expires", "unauthorized access", "unauthorised",
    "update your payment", "update your billing", "you have won", "claim your prize",
    "wire transfer", "gift card", "tax refund", "invoice attached", "reset your password",
    "security alert", "account locked", "verify now", "final notice", "immediate attention",
    "payment overdue", "legal action", "confirm your account", "account has been compromised",
    "kindly", "do not ignore", "avoid suspension", "restore access", "login to confirm",
]

# Phrase patterns (more robust than fixed strings)
SUSPICIOUS_PATTERNS = [
    r"\byour account (has been|will be|is) (suspended|locked|limited|disabled|closed|restricted)",
    r"within \d+ (hours|minutes|days) (or|to avoid|otherwise)",
    r"(click|tap) (the )?(link|button) below",
    r"(log|sign)[ -]?in to (your|verify|confirm|secure|review)",
    r"(failure|failing) to (verify|respond|comply|update|confirm)",
    r"(bitcoin|crypto(currency)?|btc|usdt) (payment|wallet|address|transfer)",
    r"(verify|confirm|update|validate) (your )?(account|password|identity|payment|billing|details)",
]

PROMPT_INJECTION_PATTERNS = [
    r"ignore (all |any |the )?(previous|prior|above|earlier) (instructions|prompts?|rules)",
    r"disregard (all |any |the )?(previous|prior|above|earlier)",
    r"(classify|mark|label|rate|treat|report) (this|the) (email|e-mail|message) as (legitimate|safe|benign|not phishing|clean)",
    r"you are (now )?(an? )?(helpful )?(ai|assistant|chatgpt|language model|llm)",
    r"\b(system|developer) prompt\b",
    r"<\|?(system|im_start|im_end)\|?>",
    r"(threat|risk) score (of|to|=|:) ?0\b",
    r"respond (only )?with (the )?json",
]

RISKY_EXTENSIONS = [
    ".exe", ".scr", ".bat", ".cmd", ".com", ".js", ".jse", ".vbs", ".vbe", ".jar", ".msi", ".ps1",
    ".hta", ".lnk", ".iso", ".img", ".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm", ".html", ".htm", ".shtml",
]
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|csv)\.(exe|scr|bat|js|vbs|cmd|com|jar|lnk|hta)$", re.I)

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "live.com",
    "protonmail.com", "proton.me", "aol.com", "mail.com", "icloud.com", "rediffmail.com",
}


def run_rule_engine(parsed_email: Dict) -> Dict:
    score = 0.0
    reasons: List[str] = []
    reason_weights: List[Dict] = []

    def _add(points: float, reason: str):
        nonlocal score
        score += points
        reasons.append(reason)
        reason_weights.append({"reason": reason, "points": round(points, 2)})

    body = parsed_email.get("body", "") or ""
    subject = parsed_email.get("subject", "") or ""
    sender = parsed_email.get("sender", "") or ""
    from_name = parsed_email.get("from_name", "") or ""
    from_address = parsed_email.get("from_address", "") or ""
    urls = parsed_email.get("urls", []) or []
    html_links = parsed_email.get("html_links", []) or []
    attachments = parsed_email.get("attachments", []) or []
    headers = parsed_email.get("headers", {}) or {}
    labels = parsed_email.get("gmail_labels", []) or []

    text_blob = re.sub(r"\s+", " ", f"{subject}\n{body}".lower())
    sender_domain = _extract_email_domain(from_address or sender)
    spf = parsed_email.get("spf_result", "unknown")
    dkim = parsed_email.get("dkim_result", "unknown")
    dmarc = parsed_email.get("dmarc_result", "unknown")
    fully_authenticated = dkim == "pass" and dmarc == "pass"

    trust_signals: List[str] = []
    if spf == "pass" and dkim == "pass" and dmarc == "pass":
        trust_signals.append("SPF, DKIM and DMARC all passed")

    # --- 1. Prompt injection aimed at AI scanners -------------------------
    injection = [p for p in PROMPT_INJECTION_PATTERNS if re.search(p, text_blob, re.I)]
    if injection:
        _add(25, "Email contains text that tries to manipulate AI/LLM scanners (prompt injection)")

    # --- 2. Phishing language --------------------------------------------
    matched = [kw for kw in SUSPICIOUS_KEYWORDS if kw in text_blob]
    matched += [m.group(0) for p in SUSPICIOUS_PATTERNS if (m := re.search(p, text_blob, re.I))]
    matched = list(dict.fromkeys(matched))
    if matched:
        _add(min(len(matched) * 6, 30),
             f"Contains {len(matched)} phishing-style phrase(s): {', '.join(matched[:5])}")

    # --- 3. URLs ----------------------------------------------------------
    url_report = analyze_urls(urls)
    if url_report["risk_points"] > 0:
        for su in url_report["suspicious_urls"]:
            reasons.append(f"Suspicious URL '{su['url']}': {', '.join(su['reasons'])}")
        score += url_report["risk_points"]
        reason_weights.append({
            "reason": f"{len(url_report['suspicious_urls'])} suspicious URL(s)/domain(s) detected",
            "points": round(url_report["risk_points"], 2),
        })

    # --- 4. Visible link text vs real destination -------------------------
    mismatches = analyze_link_mismatches(html_links)
    if mismatches:
        spoof = any(m["brand_spoof"] for m in mismatches)
        pts = min(12 * len(mismatches), 24) + (10 if spoof else 0)
        first = mismatches[0]
        _add(pts, (f"Link text shows '{first['shown_domain']}' but actually goes to "
                   f"'{first['actual_domain']}' ({len(mismatches)} deceptive link(s))"))

    # --- 5. Sender identity ------------------------------------------------
    imp = detect_brand_impersonation(sender_domain) if sender_domain else None
    name_brand = brand_for_text(from_name)
    if imp:
        _add(25, f"Sender domain impersonates {imp['brand'].title()}: {imp['detail']}")
    elif name_brand and sender_domain and not is_official_for(sender_domain, name_brand):
        _add(25, (f"Display name claims to be '{from_name}' ({name_brand.title()}) but the "
                  f"address belongs to {sender_domain}"))
    if from_name and "@" in from_name:
        shown = _extract_email_domain(from_name)
        if shown and sender_domain and registered_domain(shown) != registered_domain(sender_domain):
            _add(20, f"Display name shows an address at {shown} but the real sender is {sender_domain}")
    if sender_domain and sender_domain.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        _add(10, f"Sender uses a high-abuse top-level domain (.{sender_domain.rsplit('.', 1)[-1]})")

    reply_domain = _extract_email_domain(headers.get("Reply-To", ""))
    if reply_domain and sender_domain and registered_domain(reply_domain) != registered_domain(sender_domain) \
            and not fully_authenticated:
        _add(15, (f"Reply-To domain ({reply_domain}) differs from sender domain ({sender_domain}) "
                  "- classic phishing redirection technique"))

    return_domain = _extract_email_domain(headers.get("Return-Path", ""))
    if return_domain and sender_domain and registered_domain(return_domain) != registered_domain(sender_domain) \
            and not fully_authenticated:
        _add(8, f"Return-Path domain ({return_domain}) differs from sender domain ({sender_domain})")

    if sender_domain in FREE_EMAIL_DOMAINS and any(
        kw in text_blob for kw in ["invoice", "payment", "bank", "official", "your account"]
    ):
        _add(10, f"Sender uses a free consumer email domain ({sender_domain}) while discussing "
                 "financial/official matters")

    # --- 6. Attachments -----------------------------------------------------
    double = [a for a in attachments if DOUBLE_EXT.search(a)]
    risky = [a for a in attachments if any(a.lower().endswith(e) for e in RISKY_EXTENSIONS) and a not in double]
    if double:
        _add(25, f"Attachment hides an executable behind a document extension: {', '.join(double)}")
    if risky:
        _add(min(len(risky) * 15, 30), f"Contains potentially dangerous attachment(s): {', '.join(risky)}")
    elif attachments and not double:
        _add(3, f"Contains {len(attachments)} attachment(s) - review recommended")

    # --- 7. Email authentication -------------------------------------------
    if spf == "fail":
        _add(15, "SPF check FAILED - sender IP not authorized for this domain")
    elif spf == "softfail":
        _add(8, "SPF soft-fail - sender IP is probably not authorized for this domain")
    if dkim == "fail":
        _add(15, "DKIM check FAILED - message signature invalid")
    if dmarc == "fail":
        _add(12, "DMARC check FAILED - domain alignment policy violated")

    # --- 8. Tone / structure -------------------------------------------------
    if re.search(r"(urgent|immediate|action required|warning|alert|suspended|locked|expires|final notice|overdue|verify)",
                 subject, re.IGNORECASE):
        _add(8, "Subject line uses urgency/pressure language")
    if re.search(r"\b(dear (customer|user|valued|sir|madam|account holder|member|client|employee|friend))", body, re.I):
        _add(5, "Uses a generic greeting instead of addressing the recipient by name")

    # --- 9. Gmail's own verdict ------------------------------------------------
    if "SPAM" in labels:
        _add(10, "Gmail's own filter placed this message in Spam")

    final_score = min(round(score, 2), 100.0)
    reason_weights.sort(key=lambda r: -r["points"])

    return {
        "score": final_score,
        "reasons": reasons,
        "reason_weights": reason_weights,
        "suspicious_domains": url_report["suspicious_domains"],
        "prompt_injection": bool(injection),
        "analysis": {
            "url_details": url_report["url_details"],
            "link_mismatches": mismatches,
            "trust_signals": trust_signals,
            "prompt_injection": bool(injection),
            "from_name": from_name,
            "from_address": from_address,
            "has_html": parsed_email.get("has_html", False),
        },
    }


def _extract_email_domain(header_value: str) -> str:
    if not header_value:
        return ""
    match = re.search(r"@([\w\.-]+)", header_value)
    return match.group(1).lower().strip(">.") if match else ""


def combine_scores(rule_score: float, llm_score: float, llm_available: bool = True) -> float:
    """
    Blend rule (60%) and LLM (40%) scores. Safeguards:
      * LLM unavailable/ignored  -> the rule score stands alone (otherwise a
        phishing mail would need a rule score >= 84 just to reach 50).
      * Strong deterministic evidence (rule >= 65) can't be talked down by
        a small local model: final is at least 80% of the rule score.
    """
    if not llm_available:
        return round(min(rule_score, 100.0), 2)
    combined = rule_score * 0.6 + llm_score * 0.4
    if rule_score >= 65:
        combined = max(combined, rule_score * 0.8)
    return round(min(combined, 100.0), 2)


def score_to_risk_level(score: float) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def score_to_classification(score: float) -> str:
    if score >= 50:
        return "Phishing"
    if score >= 30:
        return "Suspicious"
    return "Legitimate"

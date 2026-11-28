"""
main.py
-------
FastAPI backend entry point. Exposes REST endpoints used by the Streamlit
dashboard (frontend/app.py):

    POST /analyze-email       - upload and analyze a single .eml file
    POST /analyze-emails      - upload and analyze MULTIPLE .eml files at once
    GET  /emails               - list all analyzed emails
    GET  /emails/{id}          - get a single email's full detail
    GET  /incidents            - list all SOAR incidents
    GET  /blocked-domains       - list blocklisted domains
    GET  /dashboard-stats       - aggregated stats for charts
    GET  /campaigns             - list all detected phishing campaigns
    GET  /campaigns/{id}        - campaign detail incl. member emails
    GET  /campaigns/{id}/graph  - nodes/edges for the campaign relationship graph
    GET  /gmail/status           - connection diagnostics (why Gmail is/isn't connected)
    POST /gmail/credentials      - upload the Google OAuth client JSON
    POST /gmail/oauth/start|exchange - in-app Google sign-in
    POST /gmail/fetch            - analyze one page of Gmail messages (read-only, paginated)
    GET  /health                - health check (also reports Ollama status)

Run with:
    uvicorn backend.main:app --reload
"""

import os
import json
import logging
from datetime import datetime
from collections import Counter
from typing import List, Optional

import re
import secrets
from contextlib import asynccontextmanager
from fastapi import FastAPI, UploadFile, File, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from dotenv import load_dotenv

from backend.database import init_db, get_db, SessionLocal
from backend import models, schemas
from backend.email_parser import parse_eml_bytes
from backend.threat_engine import (
    run_rule_engine, combine_scores, score_to_risk_level, score_to_classification
)
from backend.ollama_client import analyze_with_llm, check_ollama_available
from backend.soar_engine import run_soar_response
from backend.campaign_engine import correlate_and_assign_campaign, _refresh_campaign_aggregates
from backend import gmail_client
from backend.gmail_client import GmailError

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    handlers=[
        logging.FileHandler(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.log")),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("main")

API_TOKEN = os.getenv("API_TOKEN", "").strip()


def require_api_key(request: Request):
    """Shared-secret check between the dashboard and the API. Disabled when
    API_TOKEN is empty (local development). /health stays open for probes."""
    if not API_TOKEN or request.url.path == "/health":
        return
    supplied = request.headers.get("x-api-key", "")
    if not secrets.compare_digest(supplied, API_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info("Starting up: initializing database...")
    init_db()
    logger.info("Database ready.")
    if not API_TOKEN:
        logger.warning("API_TOKEN is not set - the API is unauthenticated. Set it before exposing this publicly.")
    if check_ollama_available():
        logger.info("Ollama server detected and reachable.")
    else:
        logger.warning("Ollama not reachable - using rule-based detection only until it is running.")
    yield


app = FastAPI(
    title="MailGuard - AI Phishing Detection and Response Platform",
    description="Gmail/EML phishing detection: rule engine + local LLM + campaign correlation + SOAR",
    version="2.0.0",
    lifespan=lifespan,
    dependencies=[Depends(require_api_key)],
)

_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:8501").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPLOAD_TEMP_DIR = os.path.join(BASE_DIR, "data", "uploads_temp")
os.makedirs(UPLOAD_TEMP_DIR, exist_ok=True)


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "ollama_available": check_ollama_available(),
        "auth_required": bool(API_TOKEN),
        "timestamp": datetime.utcnow().isoformat(),
    }


@app.post("/analyze-email", response_model=schemas.EmailOut)
async def analyze_email(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """
    Analyzes a single uploaded .eml file. Kept for backward compatibility -
    for multiple files at once, use POST /analyze-emails instead.
    """
    if not file.filename.lower().endswith(".eml"):
        raise HTTPException(status_code=400, detail="Only .eml files are supported.")
    try:
        raw_bytes = await file.read()
    except Exception as e:
        logger.error(f"Failed to read uploaded file: {e}")
        raise HTTPException(status_code=400, detail="Could not read uploaded file.")

    try:
        return _analyze_and_persist(db, file.filename, raw_bytes, source="upload")
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@app.post("/analyze-emails", response_model=schemas.BatchAnalyzeResult)
async def analyze_emails(files: list[UploadFile] = File(...), db: Session = Depends(get_db)):
    """
    Analyzes MULTIPLE .eml files in a single request - this is the
    recommended way to upload a batch of emails so that campaign
    correlation has more than one data point to work with immediately
    (e.g. select all 3 phishing_paypal_verify*.eml samples at once).

    Each file is processed independently; one bad/corrupt file does not
    fail the whole batch - it's reported in `errors` instead.
    """
    results: List[schemas.EmailOut] = []
    errors: List[schemas.BatchAnalyzeError] = []
    analyzed_ids: List[int] = []

    for file in files:
        if not file.filename.lower().endswith(".eml"):
            errors.append(schemas.BatchAnalyzeError(filename=file.filename, error="Only .eml files are supported."))
            continue
        try:
            raw_bytes = await file.read()
            result = _analyze_and_persist(db, file.filename, raw_bytes, source="upload")
            analyzed_ids.append(result.id)
        except Exception as e:
            logger.error(f"Failed to analyze {file.filename}: {e}")
            errors.append(schemas.BatchAnalyzeError(filename=file.filename, error=str(e)))

    # Re-fetch every email fresh from the DB before building the response.
    # This matters because campaign correlation can retroactively attach an
    # EARLIER email in this same batch to a campaign that only came into
    # existence when a LATER email in the batch matched it - re-fetching
    # ensures every result reflects its final, post-batch campaign_id.
    results = _refetch_emails(db, analyzed_ids)

    campaign_ids = sorted({r.campaign_id for r in results if r.campaign_id})
    return schemas.BatchAnalyzeResult(
        results=results, errors=errors,
        total_submitted=len(files), total_analyzed=len(results),
        phishing_count=sum(1 for r in results if r.classification == "Phishing"),
        campaigns_touched=campaign_ids,
    )


@app.get("/gmail/status", response_model=schemas.GmailStatus)
def gmail_status():
    return schemas.GmailStatus(**gmail_client.connection_status())


@app.post("/gmail/credentials")
async def gmail_upload_credentials(file: UploadFile = File(...)):
    """Stores the OAuth client JSON downloaded from Google Cloud Console."""
    raw = await file.read()
    if len(raw) > 100_000:
        raise HTTPException(status_code=413, detail="File too large for a credentials.json.")
    try:
        kind = gmail_client.save_client_secrets(raw)
    except GmailError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "client_type": kind}


@app.post("/gmail/oauth/start")
def gmail_oauth_start(req: schemas.OAuthStartRequest):
    try:
        return {"auth_url": gmail_client.start_oauth(req.redirect_uri)}
    except GmailError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/gmail/oauth/exchange")
def gmail_oauth_exchange(req: schemas.OAuthExchangeRequest):
    try:
        address = gmail_client.finish_oauth(req.code, req.state, req.redirect_uri)
    except GmailError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "email_address": address}


@app.post("/gmail/disconnect")
def gmail_disconnect():
    gmail_client.disconnect()
    return {"ok": True}


@app.post("/gmail/fetch", response_model=schemas.BatchAnalyzeResult)
def gmail_fetch(request: schemas.GmailFetchRequest, db: Session = Depends(get_db)):
    """
    Analyzes ONE PAGE of Gmail messages matching `query` (read-only). The
    response carries `next_page_token`; the dashboard keeps calling with it
    until every matching message has been checked, which keeps each request
    short enough for reverse proxies while still covering the whole mailbox.

    Messages already in the database are skipped unless `rescan` is true
    (then they are re-analyzed with the current engine).
    """
    status = gmail_client.connection_status()
    if not status["connected"]:
        raise HTTPException(status_code=400, detail=status["problem"] or "Gmail is not connected.")

    try:
        page = gmail_client.list_message_ids(
            request.query, page_size=max(1, min(request.max_results, 50)), page_token=request.page_token)
        service = gmail_client.get_gmail_service()
    except GmailError as e:
        raise HTTPException(status_code=502, detail=str(e))

    errors: List[schemas.BatchAnalyzeError] = []
    analyzed_ids: List[int] = []
    skipped = reanalyzed = 0

    for gid in page["ids"]:
        existing = db.query(models.Email).filter(models.Email.gmail_message_id == gid).first()
        if existing and not request.rescan:
            skipped += 1
            continue
        try:
            msg = gmail_client.fetch_raw_message(gid, service=service)
        except Exception as e:
            logger.error(f"Failed to fetch Gmail message {gid}: {e}")
            errors.append(schemas.BatchAnalyzeError(filename=f"gmail_{gid}", error=str(e)))
            continue
        if existing:
            campaign_id = existing.campaign_id
            db.delete(existing)
            db.commit()
            if campaign_id:
                camp = db.query(models.Campaign).get(campaign_id)
                if camp:
                    try:
                        _refresh_campaign_aggregates(db, camp)
                        db.commit()
                    except Exception as e:
                        logger.warning(f"Campaign refresh after rescan failed: {e}")
            reanalyzed += 1
        try:
            result = _analyze_and_persist(
                db, msg["filename"], msg["raw_bytes"], source="gmail",
                gmail_message_id=gid, gmail_labels=msg["labels"],
            )
            analyzed_ids.append(result.id)
        except Exception as e:
            logger.error(f"Failed to analyze Gmail message {gid}: {e}")
            errors.append(schemas.BatchAnalyzeError(filename=msg["filename"], error=str(e)))

    results = _refetch_emails(db, analyzed_ids)
    campaign_ids = sorted({r.campaign_id for r in results if r.campaign_id})
    return schemas.BatchAnalyzeResult(
        results=results, errors=errors,
        total_submitted=len(page["ids"]), total_analyzed=len(results),
        phishing_count=sum(1 for r in results if r.classification == "Phishing"),
        suspicious_count=sum(1 for r in results if r.classification == "Suspicious"),
        campaigns_touched=campaign_ids, skipped_duplicates=skipped, reanalyzed=reanalyzed,
        next_page_token=page["next_page_token"],
    )


def _refetch_emails(db: Session, email_ids: List[int]) -> List[schemas.EmailOut]:
    """Re-loads a set of Email rows fresh from the DB (by ID, preserving
    order) and serializes them - used after a batch so every result
    reflects any retroactive campaign assignment made later in the same
    batch."""
    if not email_ids:
        return []
    rows = {
        e.id: e for e in db.query(models.Email).filter(models.Email.id.in_(email_ids)).all()
    }
    return [_email_to_out(rows[i]) for i in email_ids if i in rows]


def _analyze_and_persist(
    db: Session, filename: str, raw_bytes: bytes,
    source: str = "upload", gmail_message_id: Optional[str] = None,
    gmail_labels: Optional[List[str]] = None,
) -> schemas.EmailOut:
    """
    The shared analysis pipeline used by every entry point (single upload,
    batch upload, Gmail fetch):
        .eml bytes -> parse -> rule engine -> local LLM -> threat score
                   -> classification -> persist -> campaign correlation
                   -> SOAR response -> incident creation
    Raises ValueError on unrecoverable parse failures.
    """
    # Never trust a client-supplied filename as a path (blocks ../ traversal)
    filename = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(filename or "email.eml"))[:120] or "email.eml"
    saved_path = os.path.join(UPLOAD_TEMP_DIR, filename)
    try:
        with open(saved_path, "wb") as f:
            f.write(raw_bytes)
    except Exception as e:
        logger.error(f"Failed to save file to disk: {e}")
        raise ValueError(f"Failed to save file: {e}")

    # --- Step 1: Parse ---
    try:
        parsed_email = parse_eml_bytes(raw_bytes)
    except Exception as e:
        logger.error(f"Email parsing failed: {e}")
        raise ValueError(f"Failed to parse .eml file: {e}")

    parsed_email["gmail_labels"] = gmail_labels or []

    # --- Step 2: Rule-based detection ---
    try:
        rule_report = run_rule_engine(parsed_email)
    except Exception as e:
        logger.error(f"Rule engine failed: {e}")
        rule_report = {"score": 0.0, "reasons": [f"Rule engine error: {e}"], "reason_weights": [],
                       "suspicious_domains": [], "analysis": {}, "prompt_injection": False}

    # --- Step 3: Local LLM analysis ---
    try:
        llm_result = analyze_with_llm(parsed_email, rule_report["reasons"], rule_report["score"])
    except Exception as e:
        logger.error(f"LLM analysis failed: {e}")
        llm_result = {
            "classification": "Unknown", "attack_type": "Unknown",
            "confidence": 0.0, "llm_threat_score": 0.0,
            "explanation": f"LLM analysis error: {e}",
        }

    # --- Step 4: Combine scores ---
    # The LLM verdict is only trusted when the model actually answered AND the
    # email did not try to manipulate it (prompt injection).
    llm_used = llm_result.get("classification") != "Unknown" and not rule_report.get("prompt_injection")
    if rule_report.get("prompt_injection"):
        llm_result["explanation"] = ("This email contains instructions aimed at AI scanners (prompt injection). "
                                     "The LLM verdict was ignored and the rule engine's score was used. "
                                     + (llm_result.get("explanation") or ""))
    final_score = combine_scores(rule_report["score"], llm_result["llm_threat_score"], llm_available=llm_used)
    analysis = dict(rule_report.get("analysis") or {})
    analysis["llm_used"] = llm_used
    risk_level = score_to_risk_level(final_score)
    classification = score_to_classification(final_score)

    # --- Step 5: Persist email record ---
    email_record = models.Email(
        filename=filename,
        sender=parsed_email["sender"],
        recipient=parsed_email["recipient"],
        subject=parsed_email["subject"],
        body=parsed_email["body"],
        urls=json.dumps(parsed_email["urls"]),
        attachments=json.dumps(parsed_email["attachments"]),
        headers=json.dumps(parsed_email["headers"]),
        spf_result=parsed_email["spf_result"],
        dkim_result=parsed_email["dkim_result"],
        dmarc_result=parsed_email["dmarc_result"],
        rule_score=rule_report["score"],
        llm_score=llm_result["llm_threat_score"],
        final_score=final_score,
        risk_level=risk_level,
        classification=classification,
        attack_type=llm_result["attack_type"],
        confidence=llm_result["confidence"],
        llm_explanation=llm_result["explanation"],
        rule_reasons=json.dumps(rule_report["reasons"]),
        rule_reason_weights=json.dumps(rule_report.get("reason_weights", [])),
        analysis=json.dumps(analysis),
        quarantined=False,
        source=source,
        gmail_message_id=gmail_message_id,
    )
    db.add(email_record)
    db.commit()
    db.refresh(email_record)

    # --- Step 6: Campaign correlation (phishing emails only) ---
    # Runs BEFORE the SOAR response so that a Critical-risk email which is
    # part of a campaign can trigger campaign-wide containment in one pass.
    if classification == "Phishing":
        try:
            correlate_and_assign_campaign(db, email_record, parsed_email)
        except Exception as e:
            logger.error(f"Campaign correlation failed: {e}")

    # --- Step 7: Simulated SOAR response + incident creation ---
    try:
        run_soar_response(db, email_record, saved_path, parsed_email, rule_report, llm_result)
        db.commit()
        db.refresh(email_record)
    except Exception as e:
        logger.error(f"SOAR response failed: {e}")

    return _email_to_out(email_record)


@app.get("/emails", response_model=list[schemas.EmailOut])
def list_emails(db: Session = Depends(get_db)):
    emails = db.query(models.Email).order_by(models.Email.created_at.desc()).all()
    return [_email_to_out(e) for e in emails]


@app.delete("/emails")
def clear_emails(db: Session = Depends(get_db)):
    """Removes all analyzed emails, incidents and campaigns (fresh start)."""
    db.query(models.Incident).delete()
    db.query(models.Email).delete()
    db.query(models.Campaign).delete()
    db.commit()
    return {"ok": True}


@app.get("/emails/{email_id}", response_model=schemas.EmailOut)
def get_email(email_id: int, db: Session = Depends(get_db)):
    email = db.query(models.Email).filter(models.Email.id == email_id).first()
    if not email:
        raise HTTPException(status_code=404, detail="Email not found")
    return _email_to_out(email)


@app.get("/incidents", response_model=list[schemas.IncidentOut])
def list_incidents(db: Session = Depends(get_db)):
    incidents = db.query(models.Incident).order_by(models.Incident.created_at.desc()).all()
    out = []
    for i in incidents:
        out.append(schemas.IncidentOut(
            id=i.id, title=i.title, severity=i.severity, status=i.status,
            actions_taken=json.loads(i.actions_taken or "[]"),
            report_path=i.report_path, created_at=i.created_at,
        ))
    return out


@app.get("/blocked-domains")
def list_blocked_domains(db: Session = Depends(get_db)):
    domains = db.query(models.BlockedDomain).order_by(models.BlockedDomain.added_at.desc()).all()
    return [
        {"id": d.id, "domain": d.domain, "reason": d.reason, "added_at": d.added_at}
        for d in domains
    ]


@app.get("/dashboard-stats", response_model=schemas.DashboardStats)
def dashboard_stats(db: Session = Depends(get_db)):
    emails = db.query(models.Email).all()
    total = len(emails)
    phishing = sum(1 for e in emails if e.classification == "Phishing")
    suspicious = sum(1 for e in emails if e.classification == "Suspicious")
    legitimate = total - phishing - suspicious

    risk_counts = Counter(e.risk_level for e in emails)
    for level in ["Low", "Medium", "High", "Critical"]:
        risk_counts.setdefault(level, 0)

    avg_score = round(sum(e.final_score for e in emails) / total, 2) if total else 0.0

    domain_counter = Counter()
    blocked = db.query(models.BlockedDomain).all()
    domain_counter.update([b.domain for b in blocked])
    top_domains = [{"domain": d, "count": c} for d, c in domain_counter.most_common(10)]

    incidents = db.query(models.Incident).all()
    open_incidents = sum(1 for i in incidents if i.status == "Open" or i.status == "Contained")

    campaigns = db.query(models.Campaign).all()
    active_campaigns = sum(1 for c in campaigns if c.status == "Active")

    return schemas.DashboardStats(
        total_emails=total,
        phishing_detected=phishing,
        legitimate_count=legitimate,
        suspicious_count=suspicious,
        risk_counts=dict(risk_counts),
        avg_threat_score=avg_score,
        top_suspicious_domains=top_domains,
        total_incidents=len(incidents),
        open_incidents=open_incidents,
        total_campaigns=len(campaigns),
        active_campaigns=active_campaigns,
    )


@app.get("/campaigns", response_model=list[schemas.CampaignOut])
def list_campaigns(db: Session = Depends(get_db)):
    campaigns = db.query(models.Campaign).order_by(models.Campaign.last_seen.desc()).all()
    return [_campaign_to_out(c) for c in campaigns]


@app.get("/campaigns/{campaign_id}", response_model=schemas.CampaignDetailOut)
def get_campaign(campaign_id: int, db: Session = Depends(get_db)):
    campaign = db.query(models.Campaign).filter(models.Campaign.id == campaign_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    detail = schemas.CampaignDetailOut(
        **_campaign_to_out(campaign).model_dump(),
        emails=[_email_to_out(e) for e in campaign.emails],
    )
    return detail


@app.get("/campaigns/{campaign_id}/graph")
def get_campaign_graph(campaign_id: int, db: Session = Depends(get_db)):
    """
    Returns a simple nodes/edges structure describing the relationships
    between the campaign, its member emails, affected recipients, and
    shared domains/URLs - used by the dashboard's network graph view.
    """
    campaign = db.query(models.Campaign).filter(models.Campaign.id == campaign_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")

    nodes = [{"id": f"campaign-{campaign.id}", "label": campaign.name, "type": "campaign"}]
    edges = []

    for e in campaign.emails:
        email_node = f"email-{e.id}"
        nodes.append({"id": email_node, "label": f"#{e.id} {e.subject or e.filename}", "type": "email"})
        edges.append({"source": f"campaign-{campaign.id}", "target": email_node})

        recipient_node = f"recipient-{e.recipient}"
        if e.recipient:
            nodes.append({"id": recipient_node, "label": e.recipient, "type": "recipient"})
            edges.append({"source": email_node, "target": recipient_node})

        sender_domain = e.sender.split("@")[-1].strip(">") if "@" in (e.sender or "") else ""
        if sender_domain:
            domain_node = f"domain-{sender_domain}"
            nodes.append({"id": domain_node, "label": sender_domain, "type": "domain"})
            edges.append({"source": email_node, "target": domain_node})

        for url in json.loads(e.urls or "[]"):
            from urllib.parse import urlparse
            url_domain = (urlparse(url).netloc or "").lower()
            if url_domain:
                domain_node = f"domain-{url_domain}"
                nodes.append({"id": domain_node, "label": url_domain, "type": "domain"})
                edges.append({"source": email_node, "target": domain_node})

    # Deduplicate nodes (dicts aren't hashable, so key on "id")
    unique_nodes = {n["id"]: n for n in nodes}
    return {"nodes": list(unique_nodes.values()), "edges": edges}


def _campaign_to_out(c: models.Campaign) -> schemas.CampaignOut:
    return schemas.CampaignOut(
        id=c.id, name=c.name, attack_type=c.attack_type, risk_level=c.risk_level,
        status=c.status, email_count=c.email_count,
        affected_recipients=json.loads(c.affected_recipients or "[]"),
        common_domains=json.loads(c.common_domains or "[]"),
        common_urls=json.loads(c.common_urls or "[]"),
        first_seen=c.first_seen, last_seen=c.last_seen, created_at=c.created_at,
    )


def _email_to_out(e: models.Email) -> schemas.EmailOut:
    return schemas.EmailOut(
        id=e.id, filename=e.filename, sender=e.sender, recipient=e.recipient,
        subject=e.subject, body=e.body,
        urls=json.loads(e.urls or "[]"),
        attachments=json.loads(e.attachments or "[]"),
        headers=json.loads(e.headers or "{}"),
        spf_result=e.spf_result, dkim_result=e.dkim_result, dmarc_result=e.dmarc_result,
        rule_score=e.rule_score, llm_score=e.llm_score, final_score=e.final_score,
        risk_level=e.risk_level, classification=e.classification,
        attack_type=e.attack_type, confidence=e.confidence,
        llm_explanation=e.llm_explanation,
        rule_reasons=json.loads(e.rule_reasons or "[]"),
        rule_reason_weights=json.loads(e.rule_reason_weights or "[]"),
        analysis=json.loads(e.analysis or "{}"),
        quarantined=e.quarantined, created_at=e.created_at,
        source=e.source or "upload",
        gmail_message_id=e.gmail_message_id,
        campaign_id=e.campaign_id,
        campaign_match_reasons=json.loads(e.campaign_match_reasons or "[]"),
        incidents=[
            schemas.IncidentOut(
                id=i.id, title=i.title, severity=i.severity, status=i.status,
                actions_taken=json.loads(i.actions_taken or "[]"),
                report_path=i.report_path, created_at=i.created_at,
            ) for i in e.incidents
        ],
    )

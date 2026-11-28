"""
schemas.py
----------
Pydantic schemas used for FastAPI request/response validation and
serialization. Keeping these separate from the SQLAlchemy models is a
standard FastAPI best practice.
"""

from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel


class IncidentOut(BaseModel):
    id: int
    title: str
    severity: str
    status: str
    actions_taken: List[str]
    report_path: Optional[str] = ""
    created_at: datetime

    class Config:
        from_attributes = True


class ReasonWeight(BaseModel):
    reason: str
    points: float


class CampaignMatchReason(BaseModel):
    factor: str
    detail: str
    points: float


class EmailOut(BaseModel):
    id: int
    filename: str
    sender: str
    recipient: str
    subject: str
    body: str

    urls: List[str]
    attachments: List[str]
    headers: dict

    spf_result: str
    dkim_result: str
    dmarc_result: str

    rule_score: float
    llm_score: float
    final_score: float

    risk_level: str
    classification: str
    attack_type: str
    confidence: float

    llm_explanation: str
    rule_reasons: List[str]
    rule_reason_weights: List[ReasonWeight] = []
    analysis: dict = {}

    quarantined: bool
    created_at: datetime

    source: str = "upload"
    gmail_message_id: Optional[str] = None

    campaign_id: Optional[int] = None
    campaign_match_reasons: List[CampaignMatchReason] = []

    incidents: List[IncidentOut] = []

    class Config:
        from_attributes = True


class CampaignOut(BaseModel):
    id: int
    name: str
    attack_type: str
    risk_level: str
    status: str
    email_count: int
    affected_recipients: List[str]
    common_domains: List[str]
    common_urls: List[str]
    first_seen: datetime
    last_seen: datetime
    created_at: datetime

    class Config:
        from_attributes = True


class CampaignDetailOut(CampaignOut):
    emails: List[EmailOut] = []


class DashboardStats(BaseModel):
    total_emails: int
    phishing_detected: int
    legitimate_count: int
    suspicious_count: int = 0
    risk_counts: dict
    avg_threat_score: float
    top_suspicious_domains: List[dict]
    total_incidents: int
    open_incidents: int
    total_campaigns: int
    active_campaigns: int


class BatchAnalyzeError(BaseModel):
    filename: str
    error: str


class BatchAnalyzeResult(BaseModel):
    """Response for both POST /analyze-emails and POST /gmail/fetch -
    processing multiple emails in one request is what lets campaign
    correlation immediately find matches within the same batch."""
    results: List[EmailOut]
    errors: List[BatchAnalyzeError] = []
    total_submitted: int
    total_analyzed: int
    phishing_count: int
    campaigns_touched: List[int] = []
    skipped_duplicates: int = 0
    next_page_token: Optional[str] = None
    reanalyzed: int = 0
    suspicious_count: int = 0


class GmailStatus(BaseModel):
    connected: bool
    email_address: Optional[str] = None
    credentials_present: bool = False
    token_present: bool = False
    client_type: Optional[str] = None
    problem: Optional[str] = None       # human-readable reason when not connected
    messages_total: Optional[int] = None


class GmailFetchRequest(BaseModel):
    max_results: int = 25               # page size for this call (1-50)
    query: str = "in:inbox newer_than:7d"
    page_token: Optional[str] = None
    rescan: bool = False                # re-analyze mails already in the database


class OAuthStartRequest(BaseModel):
    redirect_uri: str


class OAuthExchangeRequest(BaseModel):
    code: str
    state: str
    redirect_uri: str

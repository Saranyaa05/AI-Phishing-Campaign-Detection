"""API tests: upload path safety, Gmail pagination/rescan (mocked), auth gate."""
import os, sys, base64, tempfile, importlib
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "samples")


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("CREDENTIALS_DIR", str(tmp_path / "cred"))
    monkeypatch.setenv("API_TOKEN", "")
    for m in [m for m in list(sys.modules) if m.startswith("backend")]:
        del sys.modules[m]
    from fastapi.testclient import TestClient
    import backend.main as main
    monkeypatch.setattr(main, "check_ollama_available", lambda: False)
    monkeypatch.setattr(main, "analyze_with_llm", lambda *a, **k: {
        "classification": "Unknown", "attack_type": "Unknown", "confidence": 0.0,
        "llm_threat_score": 0.0, "explanation": "offline"})
    with TestClient(main.app) as c:
        yield c, main


def test_upload_filename_traversal_is_neutralised(client):
    c, main = client
    raw = open(os.path.join(SAMPLES, "legitimate_team_meeting.eml"), "rb").read()
    r = c.post("/analyze-emails", files=[("files", ("../../evil.eml", raw, "message/rfc822"))])
    assert r.status_code == 200 and r.json()["total_analyzed"] == 1
    assert not os.path.exists(os.path.join(os.path.dirname(main.UPLOAD_TEMP_DIR), "..", "evil.eml"))


def test_phishing_detected_and_dashboard_counts(client):
    c, _ = client
    files = [("files", (f, open(os.path.join(SAMPLES, f), "rb").read(), "message/rfc822"))
             for f in sorted(os.listdir(SAMPLES))]
    r = c.post("/analyze-emails", files=files).json()
    assert r["phishing_count"] == 5
    stats = c.get("/dashboard-stats").json()
    assert stats["phishing_detected"] == 5 and stats["legitimate_count"] == 3


def test_gmail_paginated_scan_and_rescan(client, monkeypatch):
    c, main = client
    raw_phish = open(os.path.join(SAMPLES, "phishing_password_reset.eml"), "rb").read()
    raw_ok = open(os.path.join(SAMPLES, "legitimate_newsletter.eml"), "rb").read()
    mailbox = {"m1": raw_phish, "m2": raw_ok, "m3": raw_ok}
    pages = {None: (["m1", "m2"], "tok"), "tok": (["m3"], None)}

    gc = main.gmail_client
    monkeypatch.setattr(gc, "connection_status", lambda: {"connected": True, "problem": None})
    monkeypatch.setattr(gc, "get_gmail_service", lambda: object())
    monkeypatch.setattr(gc, "list_message_ids", lambda q, page_size=25, page_token=None: {
        "ids": pages[page_token][0], "next_page_token": pages[page_token][1], "estimate": 3})
    monkeypatch.setattr(gc, "fetch_raw_message", lambda gid, service=None: {
        "gmail_message_id": gid, "filename": f"gmail_{gid}.eml", "raw_bytes": mailbox[gid], "labels": ["INBOX"]})

    r1 = c.post("/gmail/fetch", json={"query": "in:inbox", "max_results": 2}).json()
    assert r1["total_analyzed"] == 2 and r1["phishing_count"] == 1 and r1["next_page_token"] == "tok"
    r2 = c.post("/gmail/fetch", json={"query": "in:inbox", "page_token": "tok"}).json()
    assert r2["total_analyzed"] == 1 and r2["next_page_token"] is None
    again = c.post("/gmail/fetch", json={"query": "in:inbox"}).json()
    assert again["skipped_duplicates"] == 2 and again["total_analyzed"] == 0
    rescan = c.post("/gmail/fetch", json={"query": "in:inbox", "rescan": True}).json()
    assert rescan["reanalyzed"] == 2 and rescan["total_analyzed"] == 2
    assert len(c.get("/emails").json()) == 3


def test_gmail_not_connected_returns_reason(client):
    c, _ = client
    s = c.get("/gmail/status").json()
    assert s["connected"] is False and "credentials" in s["problem"].lower()
    r = c.post("/gmail/fetch", json={})
    assert r.status_code == 400


def test_credentials_upload_validation(client):
    c, _ = client
    bad = c.post("/gmail/credentials", files={"file": ("c.json", b'{"foo":1}', "application/json")})
    assert bad.status_code == 400
    ok = b'{"installed":{"client_id":"a","client_secret":"b","auth_uri":"https://accounts.google.com/o/oauth2/auth","token_uri":"https://oauth2.googleapis.com/token","redirect_uris":["http://localhost"]}}'
    good = c.post("/gmail/credentials", files={"file": ("credentials.json", ok, "application/json")})
    assert good.status_code == 200 and good.json()["client_type"] == "installed"
    st = c.get("/gmail/status").json()
    assert st["credentials_present"] and "Connect Gmail" in st["problem"]
    start = c.post("/gmail/oauth/start", json={"redirect_uri": "http://localhost:8501"})
    assert start.status_code == 200 and "accounts.google.com" in start.json()["auth_url"]


def test_api_key_gate(monkeypatch, tmp_path):
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "d")); monkeypatch.setenv("CREDENTIALS_DIR", str(tmp_path / "c"))
    monkeypatch.setenv("API_TOKEN", "s3cret")
    for m in [m for m in list(sys.modules) if m.startswith("backend")]:
        del sys.modules[m]
    from fastapi.testclient import TestClient
    import backend.main as main
    with TestClient(main.app) as c:
        assert c.get("/health").status_code == 200
        assert c.get("/emails").status_code == 401
        assert c.get("/emails", headers={"x-api-key": "s3cret"}).status_code == 200

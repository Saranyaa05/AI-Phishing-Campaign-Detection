"""
gmail_client.py
-----------------
Read-only Gmail integration (scope: gmail.readonly - the app can never send,
delete or modify mail).

A Gmail message fetched with format="raw" is the complete RFC-822 source, i.e.
exactly what a .eml file contains, so Gmail is just another *source* for the
same analysis pipeline.

Connecting works two ways:
    1. In the app (recommended): upload credentials.json, click "Connect",
       approve on Google, get redirected back. See start_oauth/finish_oauth.
    2. CLI fallback: `python scripts/gmail_auth.py`.

Everything that can go wrong (missing file, wrong client type, expired token,
API not enabled, test-user not added...) is translated into a plain-English
`problem` string by connection_status() so the UI can tell the user exactly
what to fix instead of a generic "not connected".
"""

import os
import json
import time
import base64
import logging
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("gmail_client")

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CREDENTIALS_DIR = os.getenv("CREDENTIALS_DIR") or os.path.join(BASE_DIR, "credentials")
CREDENTIALS_PATH = os.path.join(CREDENTIALS_DIR, "credentials.json")
TOKEN_PATH = os.path.join(CREDENTIALS_DIR, "token.json")
PENDING_PATH = os.path.join(CREDENTIALS_DIR, ".oauth_pending.json")

os.makedirs(CREDENTIALS_DIR, exist_ok=True)

# Google redirects back over plain http only on localhost during development;
# relax oauthlib's https check for that case only, and tolerate Google adding
# previously-granted scopes to the token response.
os.environ.setdefault("OAUTHLIB_RELAX_TOKEN_SCOPE", "1")


class GmailError(Exception):
    """Raised with a message that is safe and useful to show the user."""


# ---------------------------------------------------------------------------
# credentials.json handling
# ---------------------------------------------------------------------------
def read_client_config() -> Optional[Dict]:
    if not os.path.exists(CREDENTIALS_PATH):
        return None
    try:
        with open(CREDENTIALS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def validate_client_config(data: Dict) -> Tuple[str, Dict]:
    """Returns (client_type, inner_config) or raises GmailError."""
    if not isinstance(data, dict):
        raise GmailError("That file is not a Google OAuth client JSON.")
    if "type" in data and data.get("type") in ("service_account", "authorized_user"):
        raise GmailError(
            f"This is a '{data['type']}' file. You need an OAuth *client ID* JSON "
            "(Google Cloud Console -> APIs & Services -> Credentials -> Create credentials -> "
            "OAuth client ID)."
        )
    for kind in ("web", "installed"):
        if kind in data:
            inner = data[kind]
            missing = [k for k in ("client_id", "client_secret", "auth_uri", "token_uri") if not inner.get(k)]
            if missing:
                raise GmailError(f"The OAuth client file is missing: {', '.join(missing)}.")
            return kind, inner
    raise GmailError("This JSON has neither an 'installed' nor a 'web' section - download the "
                     "OAuth client ID JSON from Google Cloud Console.")


def save_client_secrets(raw: bytes) -> str:
    """Validates and stores an uploaded credentials.json. Returns client type."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise GmailError("That file is not valid JSON.")
    kind, _ = validate_client_config(data)
    with open(CREDENTIALS_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f)
    try:
        os.chmod(CREDENTIALS_PATH, 0o600)
    except Exception:
        pass
    # A new client invalidates any token issued to the old one.
    if os.path.exists(TOKEN_PATH):
        os.remove(TOKEN_PATH)
    return kind


# ---------------------------------------------------------------------------
# OAuth (in-app flow)
# ---------------------------------------------------------------------------
def _build_flow(redirect_uri: str):
    from google_auth_oauthlib.flow import Flow
    data = read_client_config()
    if not data:
        raise GmailError("Upload your Google credentials.json first.")
    validate_client_config(data)
    if redirect_uri.startswith("http://localhost") or redirect_uri.startswith("http://127.0.0.1"):
        os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"
    return Flow.from_client_config(data, scopes=SCOPES, redirect_uri=redirect_uri)


def _load_pending() -> Dict:
    try:
        with open(PENDING_PATH, "r") as f:
            pending = json.load(f)
    except Exception:
        return {}
    now = time.time()
    return {k: v for k, v in pending.items() if now - v.get("ts", 0) < 900}


def _save_pending(pending: Dict) -> None:
    with open(PENDING_PATH, "w") as f:
        json.dump(pending, f)


def start_oauth(redirect_uri: str) -> str:
    """Returns the Google consent-screen URL to send the user to."""
    flow = _build_flow(redirect_uri)
    auth_url, state = flow.authorization_url(
        access_type="offline", prompt="consent", include_granted_scopes="false"
    )
    pending = _load_pending()
    pending[state] = {"verifier": getattr(flow, "code_verifier", None), "ts": time.time()}
    _save_pending(pending)
    return auth_url


def finish_oauth(code: str, state: str, redirect_uri: str) -> str:
    """Exchanges the authorization code for a token and stores it. Returns the email address."""
    pending = _load_pending()
    entry = pending.pop(state, None)
    if entry is None:
        raise GmailError("This sign-in link expired or was already used. Click 'Connect Gmail' again.")
    _save_pending(pending)

    flow = _build_flow(redirect_uri)
    if entry.get("verifier"):
        flow.code_verifier = entry["verifier"]
    try:
        flow.fetch_token(code=code)
    except Exception as e:
        raise GmailError(_explain_error(e))
    creds = flow.credentials
    if not creds.refresh_token:
        raise GmailError("Google did not return a refresh token. Remove this app at "
                         "myaccount.google.com/permissions and connect again.")
    with open(TOKEN_PATH, "w") as f:
        f.write(creds.to_json())
    try:
        os.chmod(TOKEN_PATH, 0o600)
    except Exception:
        pass
    address = get_connected_email_address()
    if not address:
        raise GmailError("Signed in, but the Gmail API refused access. Make sure the Gmail API is "
                         "enabled for your Google Cloud project.")
    return address


def disconnect() -> None:
    for path in (TOKEN_PATH, PENDING_PATH):
        if os.path.exists(path):
            os.remove(path)


# ---------------------------------------------------------------------------
# Credentials / service
# ---------------------------------------------------------------------------
def is_gmail_connected() -> bool:
    return os.path.exists(TOKEN_PATH)


def _load_credentials():
    """Loads (and refreshes) stored credentials. Raises GmailError with a clear cause."""
    if not os.path.exists(TOKEN_PATH):
        raise GmailError("Gmail is not connected yet.")
    from google.oauth2.credentials import Credentials
    from google.auth.transport.requests import Request
    try:
        creds = Credentials.from_authorized_user_file(TOKEN_PATH, SCOPES)
    except Exception as e:
        raise GmailError(f"Saved Gmail login is unreadable ({e}). Click 'Reconnect'.")
    if not creds.valid:
        if creds.refresh_token:
            try:
                creds.refresh(Request())
                with open(TOKEN_PATH, "w") as f:
                    f.write(creds.to_json())
            except Exception as e:
                raise GmailError(_explain_error(e))
        else:
            raise GmailError("Saved Gmail login has no refresh token. Click 'Reconnect'.")
    return creds


def get_gmail_service():
    creds = _load_credentials()
    from googleapiclient.discovery import build
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def _explain_error(e: Exception) -> str:
    msg = str(e)
    low = msg.lower()
    if "invalid_grant" in low:
        return ("Google rejected the saved login (expired or revoked). If your OAuth consent screen is in "
                "'Testing' mode, logins expire every 7 days - click 'Reconnect' (or publish the app to "
                "'In production').")
    if "access_denied" in low or "access blocked" in low:
        return ("Google blocked access. Add your Gmail address under OAuth consent screen -> Test users, "
                "then reconnect.")
    if "redirect_uri_mismatch" in low:
        return ("Google says the redirect URI doesn't match. Add the exact redirect URI shown in the app to "
                "your OAuth client's 'Authorized redirect URIs' (or use a 'Desktop app' client for localhost).")
    if "invalid_client" in low or "unauthorized_client" in low:
        return "Google rejected the OAuth client. Re-download credentials.json and upload it again."
    if "accessnotconfigured" in low or "has not been used in project" in low or "api has not been used" in low:
        return "The Gmail API is not enabled for this Google Cloud project. Enable it, wait a minute, retry."
    if "insufficient" in low and "scope" in low:
        return "Missing permission. Reconnect and tick the 'read your email' permission."
    return f"Google error: {msg[:300]}"


def get_connected_email_address() -> Optional[str]:
    try:
        service = get_gmail_service()
        return service.users().getProfile(userId="me").execute().get("emailAddress")
    except Exception as e:
        logger.error(f"Could not fetch Gmail profile: {_explain_error(e) if not isinstance(e, GmailError) else e}")
        return None


def connection_status() -> Dict:
    """Full diagnostic used by the UI."""
    cfg = read_client_config()
    out = {
        "connected": False, "email_address": None, "messages_total": None,
        "credentials_present": cfg is not None, "token_present": os.path.exists(TOKEN_PATH),
        "client_type": None, "problem": None,
    }
    if cfg is None:
        out["problem"] = ("No Google credentials uploaded yet." if not os.path.exists(CREDENTIALS_PATH)
                          else "credentials.json is not valid JSON - upload it again.")
        return out
    try:
        out["client_type"], _ = validate_client_config(cfg)
    except GmailError as e:
        out["problem"] = str(e)
        return out
    if not out["token_present"]:
        out["problem"] = "Credentials found. Click 'Connect Gmail' to sign in with Google."
        return out
    try:
        service = get_gmail_service()
        profile = service.users().getProfile(userId="me").execute()
        out.update(connected=True, email_address=profile.get("emailAddress"),
                   messages_total=profile.get("messagesTotal"))
    except GmailError as e:
        out["problem"] = str(e)
    except Exception as e:
        out["problem"] = _explain_error(e)
    return out


# ---------------------------------------------------------------------------
# Fetching mail
# ---------------------------------------------------------------------------
def _with_retry(fn, attempts: int = 4):
    delay = 1.0
    for i in range(attempts):
        try:
            return fn()
        except Exception as e:
            status = getattr(getattr(e, "resp", None), "status", None)
            if status in (429, 500, 502, 503, 504) and i < attempts - 1:
                time.sleep(delay)
                delay *= 2
                continue
            raise


def list_message_ids(query: str, page_size: int = 25, page_token: Optional[str] = None) -> Dict:
    """One page of message IDs. Spam/Trash are only searched when the query asks for them."""
    service = get_gmail_service()
    q = (query or "in:inbox").strip()
    include_spam = any(t in q.lower() for t in ("in:spam", "in:trash", "in:anywhere", "label:spam"))
    try:
        res = _with_retry(lambda: service.users().messages().list(
            userId="me", q=q, maxResults=max(1, min(page_size, 100)),
            pageToken=page_token, includeSpamTrash=include_spam,
        ).execute())
    except Exception as e:
        raise GmailError(_explain_error(e))
    return {
        "ids": [m["id"] for m in res.get("messages", [])],
        "next_page_token": res.get("nextPageToken"),
        "estimate": res.get("resultSizeEstimate"),
    }


def fetch_raw_message(message_id: str, service=None) -> Dict:
    service = service or get_gmail_service()
    msg = _with_retry(lambda: service.users().messages().get(
        userId="me", id=message_id, format="raw").execute())
    raw = base64.urlsafe_b64decode(msg["raw"].encode("utf-8"))
    return {
        "gmail_message_id": message_id,
        "filename": f"gmail_{message_id}.eml",
        "raw_bytes": raw,
        "labels": msg.get("labelIds", []),
    }

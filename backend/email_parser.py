"""
email_parser.py
----------------
Parses raw RFC-822 messages (.eml files, or Gmail `format=raw` payloads) using
Python's built-in `email` library - no external dependency, works offline.

Extracts:
    - sender (raw header) + display name + bare address
    - recipient / subject
    - plain-text body (falls back to de-tagged HTML)
    - every URL: from the text body AND from HTML <a href> / <form action>
      targets, which is where phishing links actually hide
    - HTML link pairs (visible text vs. real destination) so the rule engine
      can catch "text says paypal.com, link goes somewhere else" tricks
    - attachment filenames
    - important headers (Received, Return-Path, Reply-To, Message-ID)
    - SPF / DKIM / DMARC results (Authentication-Results, with a
      Received-SPF fallback)
"""

import re
import html
import logging
from email import message_from_bytes, message_from_string
from email.policy import default as default_policy
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Dict, List, Tuple

logger = logging.getLogger("email_parser")

URL_REGEX = re.compile(r"(https?://[^\s\"'<>\)\]]+)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def parse_eml_bytes(raw_bytes: bytes) -> Dict:
    """Parse raw message bytes into a structured dictionary."""
    try:
        msg = message_from_bytes(raw_bytes, policy=default_policy)
    except Exception as e:
        logger.warning(f"Failed to parse with bytes policy, retrying as string: {e}")
        msg = message_from_string(raw_bytes.decode(errors="ignore"), policy=default_policy)
    return _extract_fields(msg)


def extract_urls(text: str) -> List[str]:
    """Extract unique URLs from a block of text (order preserved)."""
    if not text:
        return []
    seen, urls = set(), []
    for u in URL_REGEX.findall(text):
        cleaned = u.rstrip(".,;:!?)]")
        if cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return urls


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------
def _safe_str(value) -> str:
    try:
        return str(value or "").strip()
    except Exception:
        return ""


def _extract_fields(msg) -> Dict:
    sender = _safe_str(msg.get("From", ""))
    from_name, from_address = parseaddr(sender)
    recipient = _safe_str(msg.get("To", ""))
    subject = _safe_str(msg.get("Subject", ""))

    text_body, html_body = _get_bodies(msg)
    html_links: List[Dict] = []
    html_text = ""
    if html_body:
        html_links, html_text = _parse_html(html_body)

    # Prefer the plain-text part for display; fall back to de-tagged HTML.
    body = text_body or html_text

    # URLs come from EVERY place a link can live: plain text, the de-tagged
    # HTML text, and the real href/action targets of the HTML.
    urls: List[str] = []
    seen = set()
    for candidate in (
        [l["href"] for l in html_links]
        + extract_urls(text_body)
        + extract_urls(html_text)
    ):
        if candidate and candidate not in seen:
            seen.add(candidate)
            urls.append(candidate)

    attachments = _get_attachments(msg)

    headers = {
        "Return-Path": _safe_str(msg.get("Return-Path", "")),
        "Reply-To": _safe_str(msg.get("Reply-To", "")),
        "Message-ID": _safe_str(msg.get("Message-ID", "")),
        "Received": _safe_str(msg.get("Received", "")),
        "Date": _safe_str(msg.get("Date", "")),
    }

    auth_headers = " ; ".join(_safe_str(h) for h in (msg.get_all("Authentication-Results") or []))
    received_spf = _safe_str(msg.get("Received-SPF", ""))
    spf_result = _extract_auth_result(auth_headers, "spf")
    if spf_result == "unknown" and received_spf:
        m = re.match(r"\s*(\w+)", received_spf)
        if m:
            spf_result = m.group(1).lower()
    dkim_result = _extract_auth_result(auth_headers, "dkim")
    dmarc_result = _extract_auth_result(auth_headers, "dmarc")

    return {
        "sender": sender,
        "from_name": from_name or "",
        "from_address": (from_address or "").lower(),
        "recipient": recipient,
        "subject": subject,
        "body": body,
        "urls": urls,
        "html_links": html_links,
        "has_html": bool(html_body),
        "attachments": attachments,
        "headers": headers,
        "spf_result": spf_result,
        "dkim_result": dkim_result,
        "dmarc_result": dmarc_result,
    }


def _get_bodies(msg) -> Tuple[str, str]:
    """Returns (plain_text, raw_html). Both are collected - HTML is never
    thrown away just because a text/plain alternative exists, because the
    two parts can contain different links."""
    text_parts, html_parts = [], []
    try:
        parts = msg.walk() if msg.is_multipart() else [msg]
        for part in parts:
            if part.is_multipart():
                continue
            disposition = _safe_str(part.get("Content-Disposition", "")).lower()
            if "attachment" in disposition:
                continue
            ctype = part.get_content_type()
            if ctype not in ("text/plain", "text/html"):
                continue
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                content = payload.decode(charset, errors="ignore")
            if ctype == "text/plain":
                text_parts.append(content)
            else:
                html_parts.append(content)
    except Exception as e:
        logger.warning(f"Error extracting body: {e}")
    return "\n".join(p for p in text_parts if p).strip(), "\n".join(p for p in html_parts if p).strip()


class _LinkCollector(HTMLParser):
    """Collects <a href> / <form action> targets with their visible text and
    produces a de-tagged text rendition of the document."""

    SKIP = {"script", "style", "head", "title"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: List[Dict] = []
        self.text_chunks: List[str] = []
        self._skip_depth = 0
        self._current = None  # {"href":..., "text":[...]}

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attrs = {k.lower(): (v or "") for k, v in attrs}
        if tag in self.SKIP:
            self._skip_depth += 1
        if tag == "a" and attrs.get("href"):
            self._current = {"href": html.unescape(attrs["href"]).strip(), "text": []}
        elif tag == "form" and attrs.get("action"):
            self.links.append({"href": html.unescape(attrs["action"]).strip(), "text": "(form submit)", "kind": "form"})
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text_chunks.append("\n")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in self.SKIP and self._skip_depth:
            self._skip_depth -= 1
        if tag == "a" and self._current is not None:
            self._current["text"] = re.sub(r"\s+", " ", "".join(self._current["text"])).strip()
            self._current["kind"] = "anchor"
            self.links.append(self._current)
            self._current = None

    def handle_data(self, data):
        if self._skip_depth:
            return
        self.text_chunks.append(data)
        if self._current is not None:
            self._current["text"].append(data)


def _parse_html(raw_html: str) -> Tuple[List[Dict], str]:
    parser = _LinkCollector()
    try:
        parser.feed(raw_html)
        parser.close()
    except Exception as e:
        logger.warning(f"HTML parse problem, falling back to regex strip: {e}")
        text = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", raw_html, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r"<[^>]+>", " ", text)
        hrefs = re.findall(r'href=["\']([^"\']+)', raw_html, re.I)
        return (
            [{"href": u, "text": "", "kind": "anchor"} for u in hrefs if u.lower().startswith("http")],
            re.sub(r"\s+", " ", html.unescape(text)).strip(),
        )

    text = "".join(parser.text_chunks)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    # Only keep web links (mailto:, tel:, #anchors are not phishing destinations)
    links = [l for l in parser.links if re.match(r"https?://", l["href"], re.IGNORECASE)]
    return links, text


def _get_attachments(msg) -> List[str]:
    attachments = []
    try:
        if msg.is_multipart():
            for part in msg.walk():
                disposition = _safe_str(part.get("Content-Disposition", "")).lower()
                filename = part.get_filename()
                if filename and ("attachment" in disposition or part.get_content_maintype() != "text"):
                    attachments.append(filename)
    except Exception as e:
        logger.warning(f"Error extracting attachments: {e}")
    return attachments


def _extract_auth_result(auth_header: str, mechanism: str) -> str:
    """
    Pulls 'pass', 'fail', 'softfail', 'neutral', 'none', ... for spf/dkim/dmarc
    out of one or more Authentication-Results headers. When several DKIM
    signatures are present, any 'pass' wins and otherwise the first value is
    used. Returns 'unknown' if the header is absent.
    """
    if not auth_header:
        return "unknown"
    matches = re.findall(rf"\b{mechanism}=(\w+)", auth_header, re.IGNORECASE)
    if not matches:
        return "unknown"
    matches = [m.lower() for m in matches]
    if mechanism == "dkim" and "pass" in matches:
        return "pass"
    return matches[0]

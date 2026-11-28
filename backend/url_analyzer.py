"""
url_analyzer.py
----------------
Analyzes URLs and domains extracted from an email for phishing traits.
Entirely rule-based and offline - no VirusTotal or any paid API required.

Key ideas
    * Everything is judged on the REGISTERED domain ("paypal.com",
      "amazon.in", "example.co.uk"), not on substrings, so genuine
      regional brand domains (amazon.in, google.co.in) are not flagged
      while look-alikes (paypa1-verify.xyz, paypal.com.evil.top) are.
    * Brand look-alikes are detected after normalising common character
      swaps (1->l, 0->o, rn->m ...) and with fuzzy matching.
    * Link text vs. link target mismatches ("www.paypal.com" that really
      goes to evil.top) are detected from parsed HTML anchors.
"""

import re
import difflib
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "shorte.st", "cutt.ly", "rebrand.ly", "rb.gy",
    "tiny.cc", "t.ly", "shorturl.at", "s.id", "lnkd.in",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "zip", "mov", "gq", "tk", "ml", "cf", "ga",
    "work", "click", "link", "loan", "rest", "support", "country", "kim",
    "men", "party", "review", "science", "stream", "download", "racing",
    "win", "bid", "trade", "cam", "icu", "monster", "cyou", "buzz", "sbs",
}

# Second-level suffixes made of two labels (so "amazon.co.in" -> "amazon")
MULTI_PART_SUFFIXES = {
    "co.in", "ac.in", "gov.in", "nic.in", "org.in", "net.in", "edu.in",
    "res.in", "firm.in", "gen.in", "ind.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "co.nz", "co.za", "co.kr", "com.br", "com.cn", "com.sg",
    "com.mx", "com.tr", "com.hk", "com.my", "com.pk", "com.bd", "com.ng",
}

# brand -> extra registered domains that are genuinely theirs
# (brand.<normal tld> is always treated as official automatically)
BRANDS: Dict[str, set] = {
    "paypal": {"paypal.me", "paypalobjects.com", "xoom.com"},
    "microsoft": {"microsoftonline.com", "microsoft365.com", "live.com", "office.com",
                  "outlook.com", "sharepoint.com", "windows.com", "msn.com", "skype.com",
                  "azure.com", "bing.com", "xbox.com", "onedrive.com", "msftauth.net",
                  "msauth.net", "office365.com", "hotmail.com", "teams.microsoft.com"},
    "office365": {"office.com", "microsoft.com", "microsoftonline.com", "outlook.com"},
    "outlook": {"outlook.com", "office.com", "microsoft.com", "live.com", "hotmail.com"},
    "apple": {"icloud.com", "me.com", "mzstatic.com", "cdn-apple.com", "itunes.com"},
    "google": {"gmail.com", "googlemail.com", "youtube.com", "gstatic.com", "googleapis.com",
               "googleusercontent.com", "g.co", "goo.gl", "withgoogle.com", "blogspot.com",
               "googlegroups.com", "google.co.in", "google.co.uk", "google.com.au"},
    "amazon": {"amzn.to", "amzn.in", "amzn.com", "a.co", "amazonaws.com", "amazonses.com",
               "amazon-adsystem.com", "primevideo.com", "audible.com", "ssl-images-amazon.com",
               "media-amazon.com"},
    "netflix": {"nflxso.net", "nflximg.net", "nflxext.com"},
    "facebook": {"fb.com", "facebookmail.com", "fbcdn.net", "messenger.com", "meta.com", "fb.me"},
    "instagram": {"cdninstagram.com", "instagr.am"},
    "whatsapp": {"whatsapp.net"},
    "linkedin": {"lnkd.in", "licdn.com"},
    "github": {"githubusercontent.com", "github.io", "githubassets.com"},
    "dropbox": {"dropboxmail.com", "dropboxusercontent.com"},
    "docusign": {"docusign.net"},
    "adobe": {"adobesign.com", "adobelogin.com"},
    "zoom": {"zoom.us"},
    "coinbase": set(), "binance": set(), "metamask": set(), "steam": {"steampowered.com", "steamcommunity.com"},
    "chase": set(), "wellsfargo": set(), "bankofamerica": set(), "citibank": set(), "hsbc": set(),
    "dhl": set(), "fedex": set(), "ups": set(), "usps": set(),
    "paytm": set(), "phonepe": set(), "flipkart": set(), "irctc": {"irctc.co.in"},
    "hdfcbank": set(), "icicibank": set(), "axisbank": set(), "sbi": {"onlinesbi.sbi", "sbi.co.in"},
    "incometax": {"incometax.gov.in"}, "irs": {"irs.gov"},
}

# ordinary words that merely contain a brand string
BENIGN_TOKENS = {"pineapple", "snapple", "grapple", "chapple", "scupps"}

CREDENTIAL_WORDS = re.compile(r"(login|log-in|signin|sign-in|secure|verify|verification|update|confirm|account|password|wallet|billing|banking)", re.I)

_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a", "!": "i"})


# ---------------------------------------------------------------------------
# Domain helpers (also used by threat_engine)
# ---------------------------------------------------------------------------
def host_of(url: str) -> str:
    try:
        netloc = urlparse(url if "://" in url else f"http://{url}").netloc.lower()
        netloc = netloc.rsplit("@", 1)[-1]          # drop user-info
        return netloc.split(":")[0].strip(".")
    except Exception:
        return ""


def registered_domain(host: str) -> str:
    parts = [p for p in (host or "").lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def split_registered(host: str) -> Tuple[str, str]:
    """('amazon', 'co.in') for 'www.amazon.co.in'."""
    reg = registered_domain(host)
    parts = reg.split(".", 1)
    return (parts[0], parts[1]) if len(parts) == 2 else (reg, "")


def is_official_for(host: str, brand: str) -> bool:
    reg = registered_domain(host)
    sld, tld = split_registered(host)
    if reg in BRANDS.get(brand, set()):
        return True
    return sld == brand and tld.split(".")[-1] not in SUSPICIOUS_TLDS and bool(tld)


def _normalise(text: str) -> str:
    t = text.lower().translate(_LEET)
    return t.replace("rn", "m").replace("vv", "w")


def detect_brand_impersonation(host: str) -> Optional[Dict]:
    """
    Returns {"brand", "kind", "detail"} if `host` pretends to be a known
    brand without being one of its real domains, else None.
        kind: "subdomain" - brand placed in a subdomain of an unrelated domain
              "lookalike" - typo / character-swap of the brand
              "embedded"  - brand name embedded in an unrelated domain
    """
    host = (host or "").lower()
    if not host or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return None
    reg = registered_domain(host)
    reg_sld = split_registered(host)[0]
    sub_labels = host[: -len(reg)].strip(".").split(".") if host != reg else []
    norm_reg_tokens = [t for t in re.split(r"[-_]", _normalise(reg_sld)) if t]
    raw_reg_tokens = [t for t in re.split(r"[-_]", reg_sld) if t]

    for brand in BRANDS:
        if is_official_for(host, brand):
            continue
        short = len(brand) < 5

        # brand in a subdomain (paypal.com.evil.top / secure.paypal.evil.top)
        if any(brand == _normalise(l) or (not short and brand in _normalise(l)) for l in sub_labels):
            return {"brand": brand, "kind": "subdomain",
                    "detail": f"uses '{brand}' in a subdomain of unrelated domain {reg}"}

        for raw_tok, tok in zip(raw_reg_tokens, norm_reg_tokens):
            if raw_tok in BENIGN_TOKENS:
                continue
            if short:
                if raw_tok == brand:
                    return {"brand": brand, "kind": "embedded", "detail": f"contains '{brand}' but is {reg}"}
                if tok == brand:
                    return {"brand": brand, "kind": "lookalike", "detail": f"character-swap of '{brand}' ({reg})"}
                continue
            if brand in raw_tok:                      # raw match first (keeps 'office365' intact)
                return {"brand": brand, "kind": "embedded", "detail": f"contains '{brand}' but is actually {reg}"}
            if brand in tok:
                return {"brand": brand, "kind": "lookalike", "detail": f"character-swap of '{brand}' ({reg})"}
            if len(tok) >= 5 and tok != brand and difflib.SequenceMatcher(None, tok, brand).ratio() >= 0.86:
                return {"brand": brand, "kind": "lookalike", "detail": f"looks like a misspelling of '{brand}' ({reg})"}
    return None


def brand_for_text(text: str) -> Optional[str]:
    """Which known brand (if any) does free text such as a display name mention?"""
    low = re.sub(r"[^a-z0-9 ]", " ", (text or "").lower())
    words = set(low.split()) | {low.replace(" ", "")}
    for brand in BRANDS:
        if len(brand) < 5:
            if brand in words:
                return brand
        elif brand in low.replace(" ", ""):
            return brand
    return None


# ---------------------------------------------------------------------------
# URL analysis
# ---------------------------------------------------------------------------
def analyze_urls(urls: List[str]) -> Dict:
    """
    Returns:
        suspicious_urls : [{url, domain, reasons}]
        suspicious_domains : sorted list of flagged domains
        risk_points : aggregate points for the rule engine (capped at 60)
        url_details : one entry per URL (flagged or not) for the UI
    """
    suspicious_urls, details = [], []
    suspicious_domains = set()
    total_points = 0

    for url in urls:
        reasons: List[str] = []
        pts = 0
        host = host_of(url)
        if not host:
            continue
        reg = registered_domain(host)
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        parsed = urlparse(url if "://" in url else f"http://{url}")
        official_brand = next((b for b in BRANDS if is_official_for(host, b)), None)

        if host in SHORTENER_DOMAINS or reg in SHORTENER_DOMAINS:
            reasons.append("URL shortener used (hides the real destination)"); pts += 10
        if tld in SUSPICIOUS_TLDS:
            reasons.append(f"Suspicious top-level domain (.{tld})"); pts += 10
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) or re.match(r"^0x[0-9a-f]+$", host) or re.match(r"^\d{8,10}$", host):
            reasons.append("URL uses a raw IP address instead of a domain name"); pts += 20
        if "xn--" in host or any(ord(c) > 127 for c in host):
            reasons.append("Internationalised/punycode domain (possible homograph attack)"); pts += 15
        if "@" in parsed.netloc:
            reasons.append("URL contains '@' user-info trick that hides the real host"); pts += 15

        imp = detect_brand_impersonation(host)
        if imp:
            reasons.append(f"Domain impersonates {imp['brand'].title()}: {imp['detail']}")
            pts += 25
        if host.count("-") >= 3:
            reasons.append("Domain contains excessive hyphens (common obfuscation)"); pts += 5
        if host.count(".") >= 4:
            reasons.append("Excessive/suspicious subdomain nesting"); pts += 10

        # credential-harvesting words: only meaningful on non-official hosts
        if not official_brand and CREDENTIAL_WORDS.search(url):
            if reasons:
                reasons.append("URL contains credential-harvesting keywords"); pts += 10
            elif parsed.scheme == "http":
                reasons.append("Login/verification-style link served over unencrypted HTTP"); pts += 8

        level = "high" if pts >= 25 else "medium" if pts >= 10 else "low" if pts > 0 else "none"
        details.append({"url": url, "domain": host, "registered_domain": reg, "risk": level,
                        "flags": reasons, "points": pts})
        if reasons:
            suspicious_urls.append({"url": url, "domain": host, "reasons": reasons})
            suspicious_domains.add(host)
            total_points += pts

    return {
        "suspicious_urls": suspicious_urls,
        "suspicious_domains": sorted(suspicious_domains),
        "risk_points": min(total_points, 60),
        "url_details": details,
    }


_TEXT_DOMAIN = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/\s:?#]|$)", re.I)


def analyze_link_mismatches(links: List[Dict]) -> List[Dict]:
    """
    Finds anchors whose VISIBLE text shows one domain while the real href
    points to another, e.g. <a href="http://evil.top">www.paypal.com</a>.
    """
    out = []
    for link in links or []:
        text = (link.get("text") or "").strip()
        href = link.get("href") or ""
        if not text or not href or link.get("kind") == "form":
            continue
        m = _TEXT_DOMAIN.search(text)
        if not m:
            continue
        text_host = m.group(1).lower()
        href_host = host_of(href)
        if not href_host:
            continue
        if registered_domain(text_host) == registered_domain(href_host):
            continue
        shown_brand = brand_for_text(registered_domain(text_host))
        out.append({
            "shown": text[:80], "shown_domain": registered_domain(text_host),
            "actual_url": href, "actual_domain": registered_domain(href_host),
            "brand_spoof": bool(shown_brand and not is_official_for(href_host, shown_brand)),
        })
    return out


def check_virustotal_optional(url: str, api_key: str = None) -> Dict:
    """Optional hook, intentionally inert: the platform works without it."""
    if not api_key:
        return {"enabled": False, "result": "skipped - no API key configured"}
    return {"enabled": True, "result": "not implemented in offline build"}

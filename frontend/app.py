"""
MailGuard - Streamlit dashboard.

    streamlit run frontend/app.py

Pages
    Inbox      (first page) connect Gmail, scan every message, review verdicts
    Dashboard  trends, campaigns, SOAR activity, blocklist
    Upload     analyze .eml files without Gmail
"""
import os
import hmac
from email.utils import parsedate_to_datetime

import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from dotenv import load_dotenv

load_dotenv()
API_BASE = os.getenv("API_BASE_URL", "http://localhost:8000").rstrip("/")
API_TOKEN = os.getenv("API_TOKEN", "").strip()
APP_PASSWORD = os.getenv("APP_PASSWORD", "").strip()
PUBLIC_APP_URL = os.getenv("PUBLIC_APP_URL", "http://localhost:8501").rstrip("/")

st.set_page_config(page_title="MailGuard | Email Security", page_icon="🛡", layout="wide",
                   initial_sidebar_state="expanded")

st.markdown("""
<style>
    :root { --ink:#172033; --muted:#667085; --line:#e6e9f0; --brand:#4f46e5; }
    .stApp { background:#f5f6fa; color:var(--ink); }
    .block-container { max-width:1360px; padding-top:1.4rem; padding-bottom:3rem; }
    [data-testid="stSidebar"] { background:#0f172a; }
    [data-testid="stSidebar"] * { color:#cbd5e1 !important; }
    [data-testid="stSidebar"] h2 { color:#fff !important; }
    [data-testid="stSidebar"] hr { border-color:#243049; }
    h1,h2,h3,h4 { color:#172033 !important; letter-spacing:-.01em; }
    [data-testid="stMetric"] { background:#fff; border:1px solid var(--line); border-radius:14px; padding:16px 18px;
        box-shadow:0 1px 2px rgba(16,24,40,.04); }
    [data-testid="stMetricLabel"] { color:#667085 !important; font-size:.8rem !important; text-transform:uppercase; letter-spacing:.05em; }
    [data-testid="stMetricValue"] { font-size:1.7rem !important; }
    .stButton button, .stDownloadButton button { border-radius:10px; font-weight:600; min-height:2.6rem; }
    [data-testid="stFileUploader"] { background:#fff; border:1px dashed #c3cadb; border-radius:14px; padding:10px; }
    [data-testid="stDataFrame"] { border:1px solid var(--line); border-radius:12px; overflow:hidden; }
    [data-testid="stExpander"] { background:#fff; border:1px solid var(--line); border-radius:12px; }
    .hero { background:linear-gradient(120deg,#0f172a 0%,#312e81 60%,#4f46e5 100%); color:#fff; border-radius:18px;
        padding:26px 30px; margin-bottom:18px; }
    .hero h1 { color:#fff !important; margin:0 0 4px 0; font-size:1.9rem !important; }
    .hero p { color:#c7d2fe; margin:0; font-size:.98rem; }
    .card { background:#fff; border:1px solid var(--line); border-radius:14px; padding:16px 18px; margin-bottom:12px; }
    .chip { display:inline-block; padding:3px 10px; border-radius:999px; font-size:.76rem; font-weight:650; margin-right:6px; }
    .chip.ok { background:#e7f6ef; color:#126b4a; } .chip.warn { background:#fff4e0; color:#9a5b00; }
    .chip.bad { background:#fde8e8; color:#b42318; } .chip.info { background:#eef0ff; color:#3730a3; }
    .chip.mute { background:#eef1f5; color:#475467; }
    .verdict { border-radius:14px; padding:16px 20px; margin:8px 0 14px 0; border:1px solid; }
    .verdict.bad { background:#fff5f5; border-color:#f5b5b5; } .verdict.warn { background:#fffaf0; border-color:#f2d199; }
    .verdict.ok { background:#f2fbf6; border-color:#b6e2cb; }
    .verdict h3 { margin:0 0 2px 0; } .verdict p { margin:0; color:#475467; }
    .eyebrow { color:#667085; font-size:.74rem; font-weight:700; letter-spacing:.08em; text-transform:uppercase; }
</style>
""", unsafe_allow_html=True)

VERDICT_UI = {"Phishing": ("🔴", "bad"), "Suspicious": ("🟠", "warn"), "Legitimate": ("🟢", "ok")}


# ----------------------------------------------------------------------------- API helpers
def _headers():
    return {"X-API-Key": API_TOKEN} if API_TOKEN else {}


def call(method, path, **kw):
    """Returns (data, error_message). Never raises, never prints."""
    try:
        r = requests.request(method, f"{API_BASE}{path}", headers=_headers(), timeout=kw.pop("timeout", 120), **kw)
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except Exception:
                detail = r.text
            return None, str(detail)
        return r.json(), None
    except requests.exceptions.ConnectionError:
        return None, f"Cannot reach the backend at {API_BASE}. Is it running?"
    except Exception as exc:
        return None, str(exc)


def api_get(path, quiet=False):
    data, err = call("GET", path, timeout=30)
    if err and not quiet:
        st.error(err)
    return data


# ----------------------------------------------------------------------------- access gate
if APP_PASSWORD and not st.session_state.get("authed"):
    st.markdown('<div class="hero"><h1>🛡 MailGuard</h1><p>Sign in to continue.</p></div>', unsafe_allow_html=True)
    with st.form("login"):
        pw = st.text_input("Password", type="password")
        if st.form_submit_button("Sign in", type="primary"):
            if hmac.compare_digest(pw.encode(), APP_PASSWORD.encode()):
                st.session_state["authed"] = True
                st.rerun()
            else:
                st.error("Incorrect password.")
    st.stop()


# ----------------------------------------------------------------------------- display helpers
def verdict_label(c):
    return f"{VERDICT_UI.get(c, ('⚪', 'mute'))[0]} {c or 'Unknown'}"


def mail_date(e):
    raw = (e.get("headers") or {}).get("Date")
    if raw:
        try:
            return parsedate_to_datetime(raw).replace(tzinfo=None)
        except Exception:
            pass
    try:
        return pd.to_datetime(e.get("created_at")).to_pydatetime()
    except Exception:
        return None


def emails_frame(emails):
    return pd.DataFrame([{
        "Verdict": verdict_label(e.get("classification")),
        "Subject": e.get("subject") or "(no subject)",
        "From": e.get("sender") or "—",
        "Threat score": float(e.get("final_score") or 0),
        "Risk": e.get("risk_level"),
        "Received": mail_date(e),
        "Source": "Gmail" if e.get("source") == "gmail" else "Upload",
    } for e in emails])


TABLE_CFG = {
    "Threat score": st.column_config.ProgressColumn("Threat score", min_value=0, max_value=100, format="%.0f"),
    "Received": st.column_config.DatetimeColumn("Received", format="DD MMM YYYY, HH:mm"),
    "Subject": st.column_config.TextColumn("Subject", width="large"),
    "From": st.column_config.TextColumn("From", width="medium"),
}


def gauge(score, risk):
    color = {"Low": "#2f9e72", "Medium": "#d9a21b", "High": "#e0702a", "Critical": "#cf3b3b"}.get(risk, "#4f46e5")
    fig = go.Figure(go.Indicator(mode="gauge+number", value=score, number={"suffix": "/100"},
        gauge={"axis": {"range": [0, 100]}, "bar": {"color": color}, "bgcolor": "#eef1f5",
               "steps": [{"range": [0, 30], "color": "#e7f6ef"}, {"range": [30, 50], "color": "#fff4e0"},
                         {"range": [50, 100], "color": "#fde8e8"}]}))
    fig.update_layout(height=190, margin=dict(l=10, r=10, t=10, b=0), paper_bgcolor="rgba(0,0,0,0)")
    return fig


def show_email_detail(e):
    cls = e.get("classification") or "Unknown"
    _, tone = VERDICT_UI.get(cls, ("⚪", "ok"))
    headline = {"Phishing": "Phishing email — do not click or reply",
                "Suspicious": "Suspicious — treat with caution",
                "Legitimate": "No phishing indicators found"}.get(cls, cls)
    an = e.get("analysis") or {}
    st.markdown(f'<div class="verdict {tone}"><h3>{verdict_label(cls)} · {headline}</h3>'
                f'<p>{e.get("subject") or "(no subject)"}</p></div>', unsafe_allow_html=True)

    left, mid, right = st.columns([1.1, 1.4, 1.5])
    with left:
        st.plotly_chart(gauge(e.get("final_score", 0), e.get("risk_level")), use_container_width=True,
                        key=f"g_{e.get('id')}")
        st.caption(f"Risk level: **{e.get('risk_level')}**  ·  Attack type: **{e.get('attack_type') or '—'}**")
    with mid:
        st.markdown("**Sender & authentication**")
        st.write(f"**From:** {e.get('sender') or '—'}")
        st.write(f"**To:** {e.get('recipient') or '—'}")
        def chip(k, v):
            tone = "ok" if v == "pass" else "bad" if v in ("fail", "softfail") else "mute"
            return f'<span class="chip {tone}">{k} {v}</span>'
        st.markdown(chip("SPF", e.get("spf_result")) + chip("DKIM", e.get("dkim_result")) +
                    chip("DMARC", e.get("dmarc_result")), unsafe_allow_html=True)
        for t in an.get("trust_signals", []):
            st.markdown(f'<span class="chip ok">✓ {t}</span>', unsafe_allow_html=True)
        if an.get("prompt_injection"):
            st.markdown('<span class="chip bad">⚠ Tries to manipulate AI scanners</span>', unsafe_allow_html=True)
    with right:
        st.markdown("**Why it received this score**")
        weights = [w for w in (e.get("rule_reason_weights") or []) if w.get("points", 0) > 0][:6]
        if weights:
            df = pd.DataFrame(weights)
            df["reason"] = df["reason"].str.slice(0, 70)
            fig = px.bar(df.iloc[::-1], x="points", y="reason", orientation="h", color_discrete_sequence=["#4f46e5"])
            fig.update_layout(height=220, margin=dict(l=0, r=10, t=5, b=0), yaxis_title=None, xaxis_title="points",
                              paper_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(fig, use_container_width=True, key=f"w_{e.get('id')}")
        else:
            st.caption("No rule fired for this message.")

    note = e.get("llm_explanation") or ""
    engine = "AI analyst + rule engine" if an.get("llm_used") else "Rule engine (local AI not used)"
    st.markdown(f"**Analyst note** · <span class='chip info'>{engine}</span>", unsafe_allow_html=True)
    st.write(note or "No additional explanation available.")

    details = an.get("url_details") or []
    mism = an.get("link_mismatches") or []
    if details or mism:
        st.markdown("**Links in this email**")
        for m in mism:
            st.markdown(f'<span class="chip bad">Deceptive link</span> shows **{m["shown_domain"]}** but opens '
                        f'**{m["actual_domain"]}**', unsafe_allow_html=True)
        if details:
            icon = {"high": "🔴 High", "medium": "🟠 Medium", "low": "🟡 Low", "none": "🟢 OK"}
            st.dataframe(pd.DataFrame([{"Risk": icon.get(d["risk"], d["risk"]), "Domain": d["domain"],
                                        "Findings": "; ".join(d["flags"]) or "Nothing unusual",
                                        "URL": d["url"]} for d in details]),
                         use_container_width=True, hide_index=True)

    if e.get("rule_reasons"):
        with st.expander("All detection findings"):
            for r in e["rule_reasons"]:
                st.write(f"• {r}")
    inc = e.get("incidents") or []
    if e.get("campaign_id") or inc:
        with st.expander("Response & campaign"):
            if e.get("campaign_id"):
                st.write(f"Part of **campaign #{e['campaign_id']}**")
            for i in inc:
                st.write(f"**{i['title']}** — {i['status']}")
                for a in i.get("actions_taken", []):
                    st.write(f"• {a}")
    with st.expander("Message content (shown as plain text — links are not clickable)"):
        st.text_area("Body", e.get("body") or "", height=200, disabled=True, key=f"body_{e.get('id')}",
                     label_visibility="collapsed")
        st.write("**Attachments:**", ", ".join(e.get("attachments") or []) or "None")


# ----------------------------------------------------------------------------- OAuth return handling
qp = st.query_params
if "code" in qp and "state" in qp:
    data, err = call("POST", "/gmail/oauth/exchange",
                     json={"code": qp["code"], "state": qp["state"], "redirect_uri": PUBLIC_APP_URL})
    st.query_params.clear()
    if err:
        st.session_state["flash"] = ("error", f"Gmail sign-in failed: {err}")
    else:
        st.session_state["flash"] = ("success", f"Connected to {data['email_address']}. You can scan now.")
    st.rerun()
elif "error" in qp:
    reason = qp.get("error")
    st.query_params.clear()
    st.session_state["flash"] = ("error", f"Google sign-in was cancelled or blocked ({reason}). "
                                          "If it says access_denied, add your address as a Test user.")
    st.rerun()

# ----------------------------------------------------------------------------- sidebar
st.sidebar.markdown("## 🛡 MailGuard")
st.sidebar.caption("Email threat detection & response")
page = st.sidebar.radio("Navigation", ["Inbox", "Dashboard", "Upload files"], label_visibility="collapsed")
st.sidebar.divider()
health, herr = call("GET", "/health", timeout=10)
if health:
    st.sidebar.markdown("**System status**")
    st.sidebar.caption("● API connected")
    st.sidebar.caption("● Local AI online" if health.get("ollama_available")
                       else "○ Local AI offline — rule engine active")
else:
    st.sidebar.error("Backend unavailable")
    st.sidebar.caption(herr)
if "localhost" not in PUBLIC_APP_URL and "127.0.0.1" not in PUBLIC_APP_URL and not APP_PASSWORD:
    st.sidebar.warning("This app is public but has no login. Set APP_PASSWORD — it reads a mailbox.")
st.sidebar.divider()
st.sidebar.caption("Read-only Gmail access · Mail is never modified")

flash = st.session_state.pop("flash", None)
if flash:
    (st.success if flash[0] == "success" else st.error)(flash[1])

# =============================================================================
# INBOX
# =============================================================================
SCOPES = {
    "Inbox": "in:inbox", "Unread inbox": "in:inbox is:unread", "Spam folder": "in:spam",
    "Promotions tab": "category:promotions", "All mail (excluding spam & trash)": "in:anywhere -in:spam -in:trash",
    "Custom Gmail search": None,
}
WINDOWS = {"Last 24 hours": "newer_than:1d", "Last 7 days": "newer_than:7d", "Last 30 days": "newer_than:30d",
           "Last 90 days": "newer_than:90d", "Last year": "newer_than:1y", "Any time": ""}


def connection_panel(status):
    redirect_uri = PUBLIC_APP_URL
    if status and status.get("connected"):
        c1, c2 = st.columns([4, 1.2])
        c1.markdown(f'<div class="card"><span class="chip ok">● Connected</span> <b>{status["email_address"]}</b> '
                    f'<span class="chip mute">read-only</span>'
                    + (f' <span class="chip mute">{status["messages_total"]:,} messages in mailbox</span>'
                       if status.get("messages_total") else "") + '</div>', unsafe_allow_html=True)
        with c2:
            if st.button("Disconnect", use_container_width=True):
                call("POST", "/gmail/disconnect")
                st.rerun()
        return True

    st.markdown('<div class="card"><span class="chip warn">● Not connected</span> '
                f'{(status or {}).get("problem") or "Backend unavailable."}</div>', unsafe_allow_html=True)
    if not status:
        return False

    with st.container(border=True):
        st.markdown("#### Connect your Gmail in two steps")
        a, b = st.columns(2)
        with a:
            done = "✅ " if status.get("credentials_present") and status.get("client_type") else ""
            st.markdown(f"**{done}1 · Upload your Google `credentials.json`**")
            up = st.file_uploader("credentials.json", type=["json"], label_visibility="collapsed", key="cred_up")
            if up is not None and st.button("Save credentials", key="save_cred"):
                _, err = call("POST", "/gmail/credentials", files={"file": (up.name, up.getvalue(), "application/json")})
                if err:
                    st.error(err)
                else:
                    st.rerun()
        with b:
            st.markdown("**2 · Sign in with Google**")
            if st.button("Connect Gmail", type="primary", disabled=not status.get("credentials_present"),
                         use_container_width=True):
                data, err = call("POST", "/gmail/oauth/start", json={"redirect_uri": redirect_uri})
                if err:
                    st.error(err)
                else:
                    st.session_state["auth_url"] = data["auth_url"]
            if st.session_state.get("auth_url"):
                st.link_button("Continue to Google ↗", st.session_state["auth_url"], use_container_width=True)
                st.caption("Opens Google's consent screen. You'll return here automatically.")
        with st.expander("Where do I get credentials.json? / Google says 'blocked' or 'redirect_uri_mismatch'"):
            st.markdown(
                "1. [Google Cloud Console](https://console.cloud.google.com/) → create a project → **APIs & Services → Library → Gmail API → Enable**.\n"
                "2. **OAuth consent screen** → External → add your Gmail address under **Test users**.\n"
                "3. **Credentials → Create credentials → OAuth client ID**. Choose **Desktop app** (local use) "
                "or **Web application** (deployed).\n"
                "4. For *Web application*, add this exact **Authorized redirect URI**:")
            st.code(redirect_uri, language=None)
            st.markdown("5. Download the JSON and upload it above.\n\n"
                        "*Tip:* apps left in **Testing** mode lose their login every 7 days — publish to "
                        "**In production** (personal use needs no verification) to stop that.")
    return False


def run_scan(query, cap, rescan):
    progress = st.progress(0.0, text="Starting scan…")
    live = st.empty()
    seen = phish = susp = skipped = redo = 0
    errors, token = [], None
    while seen < cap:
        batch, err = call("POST", "/gmail/fetch", timeout=600, json={
            "query": query, "max_results": min(10, cap - seen), "page_token": token, "rescan": rescan})
        if err:
            errors.append(err)
            break
        seen += batch["total_submitted"]
        phish += batch["phishing_count"]
        susp += batch.get("suspicious_count", 0)
        skipped += batch.get("skipped_duplicates", 0)
        redo += batch.get("reanalyzed", 0)
        errors += [f"{x['filename']}: {x['error']}" for x in batch.get("errors", [])]
        token = batch.get("next_page_token")
        progress.progress(min(seen / cap, 0.99), text=f"Checked {seen} message(s)…")
        live.markdown(f"🔴 **{phish}** phishing · 🟠 **{susp}** suspicious · already checked: {skipped}")
        if not token or batch["total_submitted"] == 0:
            break
    progress.progress(1.0, text=f"Scan complete — {seen} message(s) examined.")
    return {"seen": seen, "phish": phish, "susp": susp, "skipped": skipped, "redo": redo, "errors": errors}


if page == "Inbox":
    st.markdown('<div class="hero"><h1>Inbox protection</h1><p>Every message is checked for spoofed senders, '
                'deceptive links, dangerous attachments and manipulation attempts.</p></div>', unsafe_allow_html=True)
    status, serr = call("GET", "/gmail/status", timeout=30)
    if serr:
        st.error(serr)
    connected = connection_panel(status)

    if connected:
        with st.container(border=True):
            st.markdown("#### Scan your mailbox")
            c1, c2, c3 = st.columns([1.3, 1.1, 1])
            scope = c1.selectbox("Which mail", list(SCOPES.keys()))
            window = c2.selectbox("Time range", list(WINDOWS.keys()), index=2)
            cap = c3.number_input("Max messages", 10, 1000, 100, step=10)
            custom = ""
            if SCOPES[scope] is None:
                custom = st.text_input("Gmail search", "in:inbox is:unread", help="Same syntax as the Gmail search box.")
            rescan = st.checkbox("Re-analyze messages I already scanned (use after an engine update)")
            query = " ".join(x for x in [SCOPES[scope] or custom, WINDOWS[window]] if x)
            st.caption(f"Gmail query: `{query}`")
            if st.button("🔍 Scan mailbox", type="primary"):
                res = run_scan(query, int(cap), rescan)
                msg = (f"Examined **{res['seen']}** message(s): **{res['phish']}** phishing, **{res['susp']}** suspicious, "
                       f"{res['skipped']} already checked" + (f", {res['redo']} re-analyzed" if res["redo"] else "") + ".")
                (st.warning if res["phish"] else st.success)(msg)
                for er in res["errors"][:5]:
                    st.error(er)

    emails = api_get("/emails", quiet=True) or []
    gmail_emails = [e for e in emails if e.get("source") == "gmail"] if connected else emails
    st.markdown("### Scanned messages")
    if not gmail_emails:
        st.info("Nothing scanned yet. " + ("Choose a time range above and press **Scan mailbox**." if connected
                                            else "Connect Gmail above, or use **Upload files**."))
    else:
        counts = {k: sum(1 for e in gmail_emails if e.get("classification") == k)
                  for k in ("Phishing", "Suspicious", "Legitimate")}
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Messages checked", len(gmail_emails))
        m2.metric("🔴 Phishing", counts["Phishing"])
        m3.metric("🟠 Suspicious", counts["Suspicious"])
        m4.metric("🟢 Safe", counts["Legitimate"])

        f1, f2, f3 = st.columns([2, 2, 1.4])
        flt = f1.radio("Show", ["All", "Phishing", "Suspicious", "Legitimate"], horizontal=True, label_visibility="collapsed")
        q = f2.text_input("Search sender or subject", label_visibility="collapsed", placeholder="Search sender or subject…")
        order = f3.selectbox("Sort", ["Most dangerous first", "Newest first"], label_visibility="collapsed")

        view = [e for e in gmail_emails if flt == "All" or e.get("classification") == flt]
        if q:
            ql = q.lower()
            view = [e for e in view if ql in (e.get("subject") or "").lower() or ql in (e.get("sender") or "").lower()]
        if order == "Most dangerous first":
            view.sort(key=lambda e: -(e.get("final_score") or 0))
        else:
            view.sort(key=lambda e: mail_date(e) or pd.Timestamp.min.to_pydatetime(), reverse=True)

        if not view:
            st.caption("No messages match this filter.")
        else:
            event = st.dataframe(emails_frame(view), use_container_width=True, hide_index=True,
                                 column_config=TABLE_CFG, on_select="rerun", selection_mode="single-row",
                                 key="inbox_table", height=min(420, 38 + 35 * len(view)))
            rows = event.selection.rows if event and event.selection else []
            if rows:
                show_email_detail(view[rows[0]])
            else:
                st.caption("Select a row to see exactly why a message was or wasn't flagged.")

# =============================================================================
# UPLOAD
# =============================================================================
elif page == "Upload files":
    st.markdown('<div class="hero"><h1>Analyze email files</h1><p>Drop in <code>.eml</code> files (Gmail: ⋮ → '
                'Download message) to check them without connecting an account.</p></div>', unsafe_allow_html=True)
    uploads = st.file_uploader("Choose .eml files", type=["eml"], accept_multiple_files=True)
    if st.button("Analyze uploaded emails", type="primary", disabled=not uploads):
        with st.spinner("Analyzing…"):
            batch, err = call("POST", "/analyze-emails", timeout=600,
                              files=[("files", (f.name, f.getvalue(), "message/rfc822")) for f in uploads])
        if err:
            st.error(err)
        else:
            a, b, c = st.columns(3)
            a.metric("Analyzed", batch["total_analyzed"])
            b.metric("🔴 Phishing", batch["phishing_count"])
            c.metric("Other", batch["total_analyzed"] - batch["phishing_count"])
            ev = st.dataframe(emails_frame(batch["results"]), use_container_width=True, hide_index=True,
                              column_config=TABLE_CFG, on_select="rerun", selection_mode="single-row", key="upl_table")
            if ev and ev.selection.rows:
                show_email_detail(batch["results"][ev.selection.rows[0]])
            for er in batch.get("errors", []):
                st.error(f"{er['filename']}: {er['error']}")

# =============================================================================
# DASHBOARD
# =============================================================================
else:
    st.markdown('<div class="hero"><h1>Security dashboard</h1><p>Threat trends, campaigns and automated response '
                'across everything that has been checked.</p></div>', unsafe_allow_html=True)
    stats = api_get("/dashboard-stats")
    if stats:
        total = stats.get("total_emails", 0)
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Emails checked", total)
        c2.metric("Phishing", stats.get("phishing_detected", 0))
        c3.metric("Suspicious", stats.get("suspicious_count", 0))
        c4.metric("Legitimate", stats.get("legitimate_count", 0))
        c5.metric("Open incidents", stats.get("open_incidents", 0))
        if total == 0:
            st.info("No emails have been checked yet. Open **Inbox** to scan your mailbox.")
        else:
            left, right = st.columns(2)
            with left:
                st.subheader("Verdicts")
                fig = px.pie(names=["Phishing", "Suspicious", "Legitimate"],
                             values=[stats["phishing_detected"], stats.get("suspicious_count", 0), stats["legitimate_count"]],
                             hole=.6, color=["Phishing", "Suspicious", "Legitimate"],
                             color_discrete_map={"Phishing": "#cf3b3b", "Suspicious": "#e0a02a", "Legitimate": "#2f9e72"})
                fig.update_layout(height=300, margin=dict(l=10, r=10, t=10, b=10), legend_title_text="",
                                  paper_bgcolor="rgba(0,0,0,0)")
                st.plotly_chart(fig, use_container_width=True)
            with right:
                st.subheader("Threat severity")
                order = ["Low", "Medium", "High", "Critical"]
                rc = stats.get("risk_counts", {})
                fig = px.bar(pd.DataFrame({"Risk level": order, "Emails": [rc.get(x, 0) for x in order]}),
                             x="Risk level", y="Emails", color="Risk level",
                             color_discrete_map={"Low": "#2f9e72", "Medium": "#e0a02a", "High": "#e0702a", "Critical": "#cf3b3b"})
                fig.update_layout(height=300, showlegend=False, margin=dict(l=10, r=10, t=10, b=10),
                                  paper_bgcolor="rgba(0,0,0,0)")
                st.plotly_chart(fig, use_container_width=True)

            with st.expander("Campaigns"):
                campaigns = api_get("/campaigns", quiet=True) or []
                if campaigns:
                    st.dataframe(pd.DataFrame([{"Campaign": c["name"], "Attack type": c["attack_type"], "Risk": c["risk_level"],
                                                "Emails": c["email_count"], "Recipients": len(c["affected_recipients"]),
                                                "Status": c["status"]} for c in campaigns]),
                                 use_container_width=True, hide_index=True)
                else:
                    st.caption("No related phishing campaigns identified.")
            with st.expander("Response activity"):
                incidents = api_get("/incidents", quiet=True) or []
                incidents = [i for i in incidents if i.get("severity") != "Low"] or incidents
                if incidents:
                    st.dataframe(pd.DataFrame([{"Incident": i["title"], "Severity": i["severity"], "Status": i["status"],
                                                "Created": i["created_at"]} for i in incidents[:200]]),
                                 use_container_width=True, hide_index=True)
                else:
                    st.caption("No incidents.")
            with st.expander("Blocked domains (simulated blocklist)"):
                domains = api_get("/blocked-domains", quiet=True) or []
                if domains:
                    st.dataframe(pd.DataFrame([{"Domain": d["domain"], "Reason": d["reason"], "Added": d["added_at"]}
                                               for d in domains]), use_container_width=True, hide_index=True)
                else:
                    st.caption("No domains blocked.")
            with st.expander("Danger zone"):
                if st.checkbox("I understand this deletes all scan results (your mailbox is untouched)"):
                    if st.button("Delete all scan results"):
                        call("DELETE", "/emails")
                        st.rerun()

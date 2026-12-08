"""SMS Scam Detection System - cybersecurity-themed web interface.

Run:  python -m streamlit run app.py
"""
import datetime as dt
import html as html_lib
import json
import time
from collections import Counter

import pandas as pd
import streamlit as st

import config as C
from src import auth, ui
from src.explain import Detector, available_models, best_model_name

st.set_page_config(page_title="ScamTrace", page_icon="🛡️", layout="wide")
auth.init_db()
ui.inject()
app_css = C.ROOT / "app.css"
if app_css.is_file():
    ui.html(f"<style>{app_css.read_text(encoding='utf-8')}</style>")

DEMO_SMS = "NOTIS MAYBANK: Akaun anda telah disekat. Sahkan segera di http://maybank-verify.xyz/ab12 dalam 24 jam."


@st.cache_resource(show_spinner="Loading model...")
def get_detector(name=None):
    return Detector(name)


def model_label(name):
    return f"{name}  ★ recommended" if name == best_model_name() else name


VERDICT_STYLE = {"scam": ("scam", "🚨", "#ff3b5c", "SCAM DETECTED"), "suspicious": ("warn", "⚠️", "#ffc857", "SUSPICIOUS - VERIFY"),
                 "legitimate": ("ok", "✅", "#00ff9d", "LOOKS LEGITIMATE")}


def result_label(row):
    """Readable result for a saved history row (older rows have no verdict column value)."""
    if row.get("verdict") == "suspicious":
        return "Suspicious - verify"
    if row["label"]:
        return row.get("category") or "Scam (type unclear)"
    return "Legitimate"


@st.cache_data
def dataset_stats():
    try:
        return json.loads(C.SUMMARY_JSON.read_text())
    except (OSError, ValueError):
        return {}


def go(page):
    """Button callback: jump to a page via the sidebar radio."""
    st.session_state["nav_user" if st.session_state.get("user") else "nav_pub"] = page


# ------------------------------------------------------------------ home
def typed_title(text, start=0, gradient=False):
    words = []
    index = 0
    length = len(text.replace(" ", ""))

    for word in text.split():
        letters = []
        for letter in word:
            delay = 250 + (start + index) * 70
            style = f"--type-at:{delay / 70:.2f}%"
            if gradient:
                progress = index / max(length - 1, 1)
                green = round(229 + (255 - 229) * progress)
                blue = round(255 + (157 - 255) * progress)
                style += f";color:rgb(0,{green},{blue})"
            letters.append(f'<span class="type-letter" style="{style}">{letter}</span>')
            index += 1
        words.append(f'<span class="type-word">{"".join(letters)}</span>')

    return " ".join(words)


def page_home(user=None):
    det = get_detector()
    ui.html('<div class="ticker"><div>' + " &nbsp;•&nbsp; ".join(
        f"<b>{t}</b>" for t in ["PHISHING LINKS", "OTP / TAC THEFT", "FAKE PRIZES", "BANK IMPERSONATION", "FAKE AUTHORITY NOTICES",
                                "LOAN SCAMS", "ENGLISH + BAHASA MELAYU", "EXPLAINABLE AI"] * 2) + "</div></div>")

    left, right = st.columns([1.1, 1], gap="large")
    with left:
        who = f"Welcome back, {user['name'].split()[0]}." if user else "Machine Learning + NLP for user safety"
        ui.html(f'<div class="hero"><p class="grad"><strong>ScamTrace</strong></p><span class="pill"><i></i>{who}</span>'
                '<h1 class="typing-title" aria-label="Detect SMS scams before they strike.">'
                '<span aria-hidden="true">'
                f'{typed_title("Detect SMS scams")} '
                f'{typed_title("before they strike.", start=14, gradient=True)}'
                '<span class="cur"></span></span></h1>'
                '<p>Paste any suspicious text message in English or Bahasa Melayu. Our trained classifier flags scams, '
                'shows how confident it is, highlights the exact words that raised the alarm and tells you what to do next.</p></div>')
        b1, b2, _ = st.columns([1.2, 1.2, 1])
        if user:
            b1.button("🔍 Scan an SMS", type="primary", on_click=go, args=("Scan SMS",), use_container_width=True)
            b2.button("📊 Dashboard", on_click=go, args=("Dashboard",), use_container_width=True)
        else:
            b1.button("🚀 Get started", type="primary", on_click=go, args=("Access Portal",), use_container_width=True)
            b2.button("🔐 Log in", on_click=go, args=("Access Portal",), use_container_width=True)
    with right:
        r = det.predict(DEMO_SMS)
        _, icon, col, name = VERDICT_STYLE[r["verdict"]]
        chips = "".join(
            f'<span class="chip">{c}</span>'
            for c in ([r["scam_type"]] if r["scam_type"] else []) + r["categories"]
        )
        sample_link = "http://maybank-verify.xyz/ab12"
        demo_message_html = det.highlight_html(DEMO_SMS, r["keywords"])
        link_button = (
            '<button type="button" class="demo-link-trigger" '
            'aria-controls="demo-link-note" aria-expanded="false">'
            f'{sample_link}</button>'
        )
        marked_link = f"<mark>{sample_link}</mark>"
        if marked_link in demo_message_html:
            demo_message_html = demo_message_html.replace(marked_link, link_button, 1)
        else:
            demo_message_html = demo_message_html.replace(sample_link, link_button, 1)

        ui.html(
            '<div class="term"><div class="term-bar">'
            '<i></i><i></i><i></i>live_scan.session</div>'
            '<div class="term-body"><div class="scan"></div>'
            '<div class="dim">$ analyse --incoming-sms</div>'
            f'<div class="msg">{demo_message_html}</div>'
            '<div class="demo-link-note" id="demo-link-note" hidden>'
            '<strong>🔗 Suspicious link</strong>'
            '<div>Alamat pautan menyerupai nama bank. '
            'Semak melalui aplikasi atau laman rasmi bank.</div>'
            '</div>' 
            '<div style="display:flex;gap:18px;align-items:center;margin-top:14px">'
            f'{ui.gauge(r["confidence"] * 100, col)}'
            f'<div><div style="color:{col};font-family:Orbitron;'
            f'font-weight:800;font-size:1.3rem">{icon} {name}</div>'
            f'<div class="dim" style="margin:4px 0">'
            f'model: {r["model"]} · real prediction</div>{chips}'
            '</div></div></div></div>'
        )

    app_js = C.ROOT / "app.js"
    if app_js.is_file():
        script = app_js.read_text(encoding="utf-8")
        st.html(f"<script>{script}</script>", unsafe_allow_javascript=True)

    ds = dataset_stats()
    ui.html('<div class="grid g4" style="margin-top:26px">'
            f'<div class="card stat"><b>{ds.get("total_messages", 0):,}</b><span>SYNTHETIC TRAINING MSGS</span></div>'
            f'<div class="card stat"><b>{len(C.CLASS_NAMES)}</b><span>CLASSES · LEGIT + 14 SCAM TYPES</span></div>'
            f'<div class="card stat"><b>{len(C.MODEL_NAMES)}</b><span>ML ALGORITHMS COMPARED</span></div>'
            '<div class="card stat"><b>EN · BM</b><span>+ CODE-MIXED MESSAGES</span></div></div>')

    ui.html('<div class="sec">Threat signals we look for</div><div class="sub">Seven classic warning signs, detected in every message.</div>'
            '<div class="grid g4">' + "".join(f'<div class="card"><div class="ic">{i}</div><h4>{t}</h4><p>{d}</p></div>' for i, t, d in [
                ("⏱️", "Urgency", "Pressure to act immediately or lose access."),
                ("🎁", "Reward / prize", "Unexpected winnings, bonuses and free gifts."),
                ("🔐", "Account / verification", "Fake suspension or 'verify now' notices."),
                ("🔑", "Sensitive info", "Requests for OTP/TAC, PIN, password or card."),
                ("🔗", "Suspicious link", "Shortened or lookalike URLs."),
                ("💸", "Money / payment", "Fees, transfers, refunds and loan offers."),
                ("🏛️", "Authority impersonation", "Fake police, court, tax or bank notices."),
                ("🧠", "Explainable AI", "Every verdict comes with its evidence.")]) + "</div>")

    with st.container(key="scam_guide_cta"):
        st.button(
            "View Scam Guide  →",
            icon=":material/menu_book:",
            on_click=go,
            args=("Scam Guide",),
        )

    ui.html(
        '<div class="sec">How it works</div>'
        '<div class="sub">From raw text to an explained verdict in milliseconds.</div>'
        '<div class="flow">'
        + "".join(
            f'<div class="card"><div class="ic">{icon}</div>'
            f'<h4>{title}</h4><p>{description}</p></div>'
            for icon, title, description in [
                ("📩", "Input", "Paste an SMS in English or Malay."),
                ("🧹", "Preprocess", "Clean, tokenise, normalise slang, mask links & numbers."),
                ("📐", "TF-IDF", "Convert words and word pairs into features."),
                ("🤖", "Classify", f"{det.name} model predicts scam or legitimate."),
                ("💡", "Explain", "Confidence, keywords and safety advice."),
            ]
        )
        + "</div>"
    )
    scenario_video = C.ROOT / "scam_scenario.mp4"
    if scenario_video.is_file():
        with st.expander("▶ Watch scam scenario · 25 sec"):
            st.video(str(scenario_video))
    ui.html(
        '<div class="sec">Model lab</div>'
        '<div class="sub">Macro-F1 across all 15 classes on '
        '<b>unseen message templates</b> (the strictest test). '
        'Scores on seen templates are 100% for every model, '
        'so this is the honest number.</div>'
    )

    if C.METRICS_CSV.exists():
        m = pd.read_csv(C.METRICS_CSV)
        ui.html(
            '<div class="card">'
            + ui.bars(list(zip(m.model, m.f1_unseen_templates)))
            + '</div>'
        )

    ui.html(
        '<div class="alert"><b>🚨 Already clicked or sent money?</b> '
        'Call the National Scam Response Centre (NSRC) on <b>997</b> '
        'and contact your bank immediately. Never share OTP/TAC, PIN '
        'or passwords with anyone.</div>'
              '<div class="foot">FYP Project · Nurfatin Sofea binti Juanda Ruha · UiTM</div>'
    )


# ------------------------------------------------------------------ login / register
def shield_art():
    g = "stroke='url(#g)'"
    return ("<svg viewBox='0 0 520 340' width='100%' style='max-width:460px;display:block;margin:0 auto'><defs>"
            "<linearGradient id='g' x1='0' y1='0' x2='1' y2='1'><stop offset='0' stop-color='#00e5ff'/><stop offset='1' stop-color='#00ff9d'/></linearGradient>"
            "<radialGradient id='r'><stop offset='0' stop-color='#00e5ff' stop-opacity='.35'/><stop offset='1' stop-color='#00e5ff' stop-opacity='0'/></radialGradient></defs>"
            "<circle cx='260' cy='160' r='170' fill='url(#r)'/>"
            "<g stroke='#00c8e6' stroke-width='2' fill='none'><path d='M30 110H110L140 140H175'/><path d='M20 190H100L130 215H175'/>"
            "<path d='M490 110H410L380 140H345'/><path d='M500 190H420L390 215H345'/></g>"
            "<g fill='#00e5ff'><circle cx='30' cy='110' r='5'/><circle cx='20' cy='190' r='5'/><circle cx='490' cy='110' r='5'/><circle cx='500' cy='190' r='5'/></g>"
            "<g class='glowring' fill='none' stroke='#00e5ff'><ellipse cx='260' cy='305' rx='135' ry='24' stroke-width='2'/><ellipse cx='260' cy='305' rx='100' ry='16' stroke-width='1.5' opacity='.7'/></g>"
            f"<g class='fl'><path d='M260 18 355 55V150C355 215 315 262 260 288 205 262 165 215 165 150V55Z' fill='rgba(0,229,255,.14)' {g} stroke-width='4'/>"
            "<path d='M260 40 335 68V148C335 200 305 240 260 262 215 240 185 200 185 148V68Z' fill='none' stroke='#00e5ff' stroke-width='1.5' opacity='.45'/>"
            f"<path d='M212 150 247 186 310 118' fill='none' {g} stroke-width='20' stroke-linecap='round' stroke-linejoin='round'/></g></svg>")
PORTAL_CSS = """
@import url('https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700&display=swap');
@property --pt-angle { syntax: '\\3C angle\\3E'; /* angle type, escaped */ initial-value: 0deg; inherits: false; }

:root {
  --pt-bg: #0a0f1f; --pt-card: rgba(16, 22, 42, .78); --pt-field: rgba(255, 255, 255, .05);
  --pt-text: #eef2ff; --pt-muted: #9aa6c4;
  --pt-c1: #00e5ff; --pt-c2: #8b5cf6; --pt-c3: #ff4fa3;
  --pt-grad: linear-gradient(120deg, var(--pt-c1), var(--pt-c2), var(--pt-c3));
}

/* dark navy background with small twinkling stars (only while the login page is open) */
.stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
  background:
    radial-gradient(1.5px 1.5px at 12% 18%, #fff9, transparent), radial-gradient(1px 1px at 32% 72%, #fff8, transparent),
    radial-gradient(1.5px 1.5px at 58% 12%, #fff7, transparent), radial-gradient(1px 1px at 78% 64%, #fff9, transparent),
    radial-gradient(1px 1px at 88% 30%, #fff8, transparent), radial-gradient(1.5px 1.5px at 44% 90%, #fff6, transparent),
    radial-gradient(1px 1px at 22% 48%, #fff7, transparent), radial-gradient(1px 1px at 66% 44%, #fff5, transparent),
    radial-gradient(ellipse at top, #141b3a 0%, var(--pt-bg) 60%) !important;
}
[data-testid="stHeader"] { background: transparent !important; }

/* ---------- moving colour glows ---------- */
.portal-glows { position: fixed; inset: 0; overflow: hidden; pointer-events: none; z-index: 0; }
.portal-glows i { position: absolute; }
/* themed elements sit inside the login area and are placed beside the card */
.stApp .st-key-portal_scene { position: relative !important; container-type: inline-size; container-name: portal; }
.stApp .st-key-portal_scene *:has(.portal-fx) { position: static !important; transform: none !important; }
.portal-fx { position: absolute; inset: 0; pointer-events: none; z-index: 0; }
.portal-fx > * { position: absolute; pointer-events: none; }
.portal-glows .glow { width: 460px; height: 460px; border-radius: 50%; filter: blur(90px); opacity: .45; animation: ptDrift 18s ease-in-out infinite alternate; }
.portal-glows .glow.a { background: var(--pt-c1); top: -12%; left: 34%; }
.portal-glows .glow.b { background: var(--pt-c2); bottom: -18%; right: 4%; animation-delay: -6s; }
.portal-glows .glow.c { background: var(--pt-c3); top: 38%; left: 46%; width: 320px; height: 320px; opacity: .25; animation-delay: -12s; }
@keyframes ptDrift { 50% { transform: translate(80px, 40px) scale(1.15); } 100% { transform: translate(-40px, 70px) scale(.9); } }

/* ---------- themed 3D elements (they show what ScamTrace does) ---------- */
/* centred in the free space left / right of the 400px card (cqw = 1% of the login area width) */
.portal-fx { --sms: 220px; --radar: 150px; --shield: 110px; }
.portal-fx .sms.scam { left: calc(25cqw - 100px - var(--sms) / 2); }
.portal-fx .radar { left: calc(25cqw - 100px - var(--radar) / 2); }
.portal-fx .shield-wrap { right: calc(25cqw - 100px - var(--shield) / 2); }
.portal-fx .sms.safe { right: calc(25cqw - 100px - var(--sms) / 2); }

/* 1. SMS bubbles being scanned: one scam, one safe */
.portal-fx .sms {
  width: var(--sms); padding: 12px 14px 12px; border-radius: 16px 16px 16px 4px;
  background: rgba(20, 28, 54, .72); backdrop-filter: blur(8px); -webkit-backdrop-filter: blur(8px);
  border: 1px solid rgba(255, 255, 255, .1); color: #dfe6ff; font: 500 .74rem/1.45 'Poppins', sans-serif;
  box-shadow: 0 24px 50px rgba(0, 0, 0, .45); overflow: hidden;
}
.portal-fx .sms small { display: block; margin-bottom: 4px; color: #8f9bbd; font-size: .64rem; letter-spacing: .3px; }
.portal-fx .sms u { color: #ffc857; text-decoration-color: #ffc85799; white-space: nowrap; }
.portal-fx .sms b {
  display: inline-block; margin-top: 8px; padding: 3px 9px; border-radius: 20px;
  font-size: .64rem; font-weight: 700; letter-spacing: .5px;
}
.portal-fx .sms.scam { top: 8%; border-color: rgba(255, 59, 92, .55);
  animation: ptCardL 8s ease-in-out infinite, ptDanger 2.4s ease-in-out infinite; }
.portal-fx .sms.scam b { background: rgba(255, 59, 92, .18); color: #ff6b84; border: 1px solid rgba(255, 59, 92, .5); }
.portal-fx .sms.safe { bottom: 8%; border-radius: 16px 16px 4px 16px; border-color: rgba(0, 255, 157, .45);
  animation: ptCardR 9s ease-in-out infinite; }
.portal-fx .sms.safe b { background: rgba(0, 255, 157, .14); color: #3dffb0; border: 1px solid rgba(0, 255, 157, .45); }
/* scanning beam that sweeps over the message */
.portal-fx .sms::after {
  content: ""; position: absolute; left: 0; right: 0; top: -30%; height: 30%;
  background: linear-gradient(180deg, transparent, rgba(0, 229, 255, .28), transparent);
  border-bottom: 1px solid rgba(0, 229, 255, .8); animation: ptBeam 3s ease-in-out infinite;
}
.portal-fx .sms.safe::after { animation-delay: -1.5s; }
@keyframes ptBeam { 0% { top: -30%; } 60%, 100% { top: 110%; } }
@keyframes ptCardL { 0%, 100% { transform: perspective(800px) rotateY(16deg) rotateX(4deg) translateY(0); }
                     50% { transform: perspective(800px) rotateY(10deg) rotateX(-2deg) translateY(-14px); } }
@keyframes ptCardR { 0%, 100% { transform: perspective(800px) rotateY(-16deg) rotateX(4deg) translateY(0); }
                     50% { transform: perspective(800px) rotateY(-10deg) rotateX(-2deg) translateY(-14px); } }
@keyframes ptDanger { 50% { box-shadow: 0 24px 50px rgba(0, 0, 0, .45), 0 0 26px rgba(255, 59, 92, .45); } }

/* 2. 3D security shield that turns slowly */
.portal-fx .shield-wrap { top: 8%; width: var(--shield); height: calc(var(--shield) * 1.15); perspective: 600px;
  filter: drop-shadow(0 0 22px rgba(0, 229, 255, .45)); animation: ptFloat 7s ease-in-out infinite; }
.portal-fx .shield { position: relative; width: 100%; height: 100%; transform-style: preserve-3d; animation: ptTurn 8s ease-in-out infinite; }
.portal-fx .shield::before, .portal-fx .shield::after { content: ""; position: absolute; inset: 0; }
.portal-fx .shield::before {
  background: radial-gradient(circle at 30% 20%, #ffffff88 0, transparent 30%), linear-gradient(150deg, var(--pt-c1), var(--pt-c2) 70%, #3b2378);
  -webkit-mask: __SHIELD__ center / contain no-repeat; mask: __SHIELD__ center / contain no-repeat;
}
.portal-fx .shield::after {
  inset: 28%; background: #fff; transform: translateZ(18px);
  -webkit-mask: __CHECK__ center / contain no-repeat; mask: __CHECK__ center / contain no-repeat;
}
@keyframes ptTurn { 0%, 100% { transform: rotateY(-28deg) rotateX(6deg); } 50% { transform: rotateY(28deg) rotateX(-4deg); } }
@keyframes ptFloat { 50% { transform: translateY(-16px); } }

/* 3. radar that keeps scanning */
.portal-fx .radar { bottom: 10%; width: var(--radar); text-align: center;
  transform: perspective(700px) rotateX(48deg); }
.portal-fx .radar .disc {
  position: relative; width: var(--radar); height: var(--radar); border-radius: 50%; overflow: hidden;
  border: 1.5px solid rgba(0, 229, 255, .55);
  background: repeating-radial-gradient(circle, transparent 0 24px, rgba(0, 229, 255, .22) 25px 26px), rgba(0, 229, 255, .04);
  box-shadow: 0 0 30px rgba(0, 229, 255, .25), inset 0 0 30px rgba(0, 229, 255, .15);
}
.portal-fx .radar .disc::before {
  content: ""; position: absolute; inset: 0; border-radius: 50%;
  background: conic-gradient(from 0deg, rgba(0, 229, 255, .55), transparent 70deg); animation: ptSweep 3s linear infinite;
}
.portal-fx .radar .disc i { position: absolute; width: 8px; height: 8px; border-radius: 50%; animation: ptBlip 3s ease-out infinite; }
.portal-fx .radar .disc i:nth-child(1) { top: 30%; left: 62%; background: var(--pt-c3); box-shadow: 0 0 10px var(--pt-c3); }
.portal-fx .radar .disc i:nth-child(2) { top: 64%; left: 28%; background: #3dffb0; box-shadow: 0 0 10px #3dffb0; animation-delay: -1.6s; }
.portal-fx .radar small { display: block; margin-top: 8px; color: var(--pt-c1); font: 600 .7rem 'Poppins', sans-serif; letter-spacing: 2px; }
@keyframes ptSweep { to { transform: rotate(360deg); } }
@keyframes ptBlip { 0%, 100% { opacity: 0; transform: scale(.5); } 15% { opacity: 1; transform: scale(1.3); } 60% { opacity: .6; transform: scale(1); } }

/* 4. small floating warning-sign icons (link, OTP key, warning) */
.portal-fx .chip {
  width: 42px; height: 42px; border-radius: 12px; display: flex; align-items: center; justify-content: center;
  font-size: 1.15rem; background: rgba(255, 255, 255, .06); border: 1px solid rgba(255, 255, 255, .12);
  box-shadow: 0 12px 24px rgba(0, 0, 0, .35); animation: ptFloat 6s ease-in-out infinite;
}
.portal-fx .chip.a { top: 46%; left: calc(50cqw - 270px); animation-delay: -2s; }
.portal-fx .chip.b { top: 42%; right: calc(50cqw - 270px); animation-delay: -4s; }
.portal-fx .chip.c { top: 54%; right: calc(25cqw - 150px); }

.stApp .st-key-portal_scene {
  width: 100% !important; min-height: calc(100vh - 7rem); display: flex !important;
  align-items: center !important; justify-content: center !important;
}

/* ---------- the card: glass + glowing colour border + gentle 3D tilt ---------- */
.stApp .st-key-portal_panel {
  position: relative; z-index: 1; overflow: visible !important;
  width: min(100%, 400px) !important; max-width: 400px !important; flex: 0 0 auto !important; margin: 0 auto !important;
  padding: 30px 34px !important; gap: 0 !important;
  background: var(--pt-card) !important; border: 0 !important; border-radius: 28px !important;
  backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px);
  box-shadow: 0 40px 80px rgba(0, 0, 0, .55), 0 0 60px rgba(139, 92, 246, .18), inset 0 1px 0 rgba(255, 255, 255, .08) !important;
  transform-style: preserve-3d;
  animation: ptIn .8s cubic-bezier(.2, .8, .2, 1) both, ptTilt 9s ease-in-out .8s infinite;
}
.stApp .st-key-portal_panel::before {
  content: ""; position: absolute; inset: 0; border-radius: 28px; padding: 2px; pointer-events: none;
  background: conic-gradient(from var(--pt-angle), var(--pt-c1), var(--pt-c2), var(--pt-c3), var(--pt-c1));
  -webkit-mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0);
  -webkit-mask-composite: xor; mask-composite: exclude;
  animation: ptSpin 5s linear infinite;
}
@keyframes ptSpin { to { --pt-angle: 360deg; } }
@keyframes ptIn { from { opacity: 0; transform: perspective(1200px) translateY(40px) rotateX(18deg) scale(.94); } to { opacity: 1; transform: perspective(1200px); } }
@keyframes ptTilt { 0%, 100% { transform: perspective(1200px) rotateX(0) rotateY(0); } 30% { transform: perspective(1200px) rotateX(2deg) rotateY(-3deg); } 70% { transform: perspective(1200px) rotateX(-1.5deg) rotateY(3deg); } }
.stApp .st-key-portal_panel:focus-within { animation: ptIn .8s cubic-bezier(.2, .8, .2, 1) both; }
.stApp .st-key-portal_panel *:not([data-testid="stIconMaterial"]) { font-family: 'Poppins', sans-serif !important; }

/* lock badge: 3D gradient sphere with an orbiting ring */
.portal-lock {
  position: relative; width: 74px; height: 74px; margin: 2px auto 20px; border-radius: 50%;
  background: radial-gradient(circle at 30% 25%, #ffffff66 0, transparent 35%), var(--pt-grad);
  box-shadow: 0 14px 30px rgba(139, 92, 246, .5), inset -6px -8px 16px rgba(0, 0, 0, .3);
  display: flex; align-items: center; justify-content: center; perspective: 300px;
  animation: ptPulse 2.6s ease-in-out infinite;
}
.portal-lock::before {
  content: ""; width: 28px; height: 28px; background: #fff;
  -webkit-mask: __LOCK__ center / contain no-repeat; mask: __LOCK__ center / contain no-repeat;
  filter: drop-shadow(0 2px 3px rgba(0, 0, 0, .3));
}
.portal-lock .orbit {
  position: absolute; inset: -12px; border-radius: 50%; border: 2px solid rgba(0, 229, 255, .55);
  animation: ptOrbit 4s linear infinite;
}
.portal-lock .orbit::after {
  content: ""; position: absolute; top: -5px; left: 50%; width: 9px; height: 9px; margin-left: -4.5px;
  border-radius: 50%; background: var(--pt-c1); box-shadow: 0 0 12px var(--pt-c1);
}
@keyframes ptOrbit { from { transform: rotateX(68deg) rotateZ(0); } to { transform: rotateX(68deg) rotateZ(360deg); } }
@keyframes ptPulse { 50% { box-shadow: 0 14px 40px rgba(0, 229, 255, .55), inset -6px -8px 16px rgba(0, 0, 0, .3); } }

.stApp .st-key-portal_panel .portal-title {
  margin: 0 !important; padding: 0 !important; text-align: center; letter-spacing: 0 !important;
  font-size: 1.75rem !important; font-weight: 700 !important; text-shadow: none !important;
  background: linear-gradient(90deg, #ffffff, #8ff4ff, #c9b3ff, #ffffff) 0 0 / 300% 100% !important;
  -webkit-background-clip: text !important; background-clip: text !important;
  color: transparent !important; -webkit-text-fill-color: transparent !important;
  animation: ptShine 6s linear infinite;
}
@keyframes ptShine { to { background-position: 300% 0; } }
.stApp .st-key-portal_panel .portal-sub { margin: 4px 0 18px; text-align: center; color: var(--pt-muted); font-size: .8rem; }
.stApp .st-key-portal_panel [data-testid="stForm"] { border: 0 !important; padding: 0 !important; background: none !important; }

/* inputs: pressed-in fields; label floats up and the field glows while typing */
.stApp .st-key-portal_panel [data-testid="stTextInput"] { position: relative; margin: 14px 0 4px; }
.stApp .st-key-portal_panel [data-testid="stTextInput"] label {
  position: absolute; top: 5px; left: 15px; z-index: 2; min-height: 0 !important; margin: 0 !important;
  opacity: 0; transform: translateY(4px); transition: .2s ease; pointer-events: none;
}
.stApp .st-key-portal_panel [data-testid="stTextInput"]:focus-within input,
.stApp .st-key-portal_panel [data-testid="stTextInput"]:has(input:not(:placeholder-shown)) input { padding-top: 15px !important; }
.stApp .st-key-portal_panel [data-testid="stTextInput"] label p { color: var(--pt-c1) !important; font-size: .6rem !important; line-height: 1 !important; }
.stApp .st-key-portal_panel [data-testid="stTextInput"]:focus-within label,
.stApp .st-key-portal_panel [data-testid="stTextInput"]:has(input:not(:placeholder-shown)) label { opacity: 1; transform: none; }
.stApp .st-key-portal_panel [data-testid="stTextInputRootElement"] {
  position: relative; height: 50px; background: var(--pt-field) !important;
  border: 1px solid rgba(255, 255, 255, .08) !important; border-radius: 14px !important;
  box-shadow: inset 4px 4px 10px rgba(0, 0, 0, .45), inset -2px -2px 6px rgba(255, 255, 255, .04) !important;
  transition: border-color .25s ease, box-shadow .25s ease;
}
.stApp .st-key-portal_panel [data-testid="stTextInputRootElement"]:focus-within {
  border-color: rgba(0, 229, 255, .6) !important;
  box-shadow: inset 4px 4px 10px rgba(0, 0, 0, .45), 0 0 0 3px rgba(0, 229, 255, .12), 0 0 22px rgba(0, 229, 255, .2) !important;
}
.stApp .st-key-portal_panel [data-testid="stTextInputRootElement"] > div,
.stApp .st-key-portal_panel [data-testid="stTextInputRootElement"] button { background: transparent !important; border: 0 !important; }
.stApp .st-key-portal_panel [data-testid="stTextInputRootElement"] button,
.stApp .st-key-portal_panel [data-testid="stTextInputRootElement"] button * { color: var(--pt-muted) !important; fill: var(--pt-muted) !important; opacity: 1 !important; }
.stApp .st-key-portal_panel [data-testid="stTextInputRootElement"] input {
  background: transparent !important; color: var(--pt-text) !important; -webkit-text-fill-color: var(--pt-text) !important;
  caret-color: var(--pt-c1); font-size: .92rem !important; padding: 0 14px !important;
}
.stApp .st-key-portal_panel input::placeholder { color: var(--pt-muted) !important; -webkit-text-fill-color: var(--pt-muted) !important; opacity: 1 !important; }
.stApp .st-key-portal_panel input:-webkit-autofill { -webkit-box-shadow: 0 0 0 1000px #151c33 inset !important; }
.stApp .st-key-portal_panel [data-testid="stTextInputRootElement"]::after {
  content: ""; position: absolute; left: 12px; bottom: 4px; height: 2px; width: 0; border-radius: 2px;
  background: var(--pt-grad); transition: width .35s ease;
}
.stApp .st-key-portal_panel [data-testid="stTextInputRootElement"]:focus-within::after { width: 60%; }
.stApp .st-key-portal_panel [data-testid="InputInstructions"] { display: none !important; }
.stApp .st-key-portal_panel .portal-password-hint { margin: 8px 0 0 6px !important; padding: 0 !important; line-height: 1.4 !important; color: var(--pt-muted) !important; font-size: .72rem !important; }
/* keep the hint from sliding under the button (Streamlit gives markdown a negative bottom margin) */
.stApp .st-key-portal_panel [data-testid="stElementContainer"]:has(.portal-password-hint),
.stApp .st-key-portal_panel [data-testid="stMarkdownContainer"]:has(.portal-password-hint) { margin: 0 0 16px !important; height: auto !important; overflow: visible !important; }
.stApp [data-testid="stForm"]:has(.st-key-rg_n) .st-key-portal_submit,
.stApp [data-testid="stForm"]:has(.st-key-rp_c) .st-key-portal_submit,
.stApp [data-testid="stForm"]:has(.st-key-rp_p1) .st-key-portal_submit { margin-top: 6px !important; }
.stApp [data-testid="stForm"]:has(.st-key-fp_e) .st-key-portal_submit { margin-top: 16px !important; }
.stApp [data-testid="stForm"]:has(.st-key-fp_e) .st-key-portal_submit button { margin-top: 4px; }
.stApp .st-key-portal_panel .portal-note { margin: 4px 0 0 !important; text-align: center; color: var(--pt-muted) !important; font-size: .74rem !important; line-height: 1.5 !important; }
.stApp .st-key-portal_panel .portal-note b, .stApp .st-key-portal_panel .portal-sub b { color: var(--pt-c1); font-weight: 600; }
.stApp .st-key-portal_resend_row { margin-top: 10px !important; justify-content: center !important; gap: 6px !important; }
.stApp .st-key-portal_resend_row > [data-testid="stElementContainer"] { width: auto !important; flex: 0 0 auto !important; }
.stApp .st-key-portal_resend_row [data-testid="stCaptionContainer"],
.stApp .st-key-portal_resend_row [data-testid="stCaptionContainer"] p { color: var(--pt-muted) !important; opacity: 1 !important; font-size: .76rem !important; margin: 0 !important; }
.stApp .st-key-portal_resend button { background: none !important; border: 0 !important; box-shadow: none !important; padding: 0 !important; min-height: 0 !important; }
.stApp .st-key-portal_resend button p { color: var(--pt-c1) !important; font-size: .76rem !important; font-weight: 600 !important; }
.stApp .st-key-portal_resend button:disabled p { color: var(--pt-muted) !important; opacity: .7; }
.stApp .st-key-portal_panel [data-testid="stAlert"] { margin-top: 8px; }
.stApp .st-key-portal_panel [data-testid="stAlert"] p { font-size: .8rem !important; }

/* Remember me / Forgot Password? row (shown above the Login button) */
.stApp [data-testid="stForm"]:has(.st-key-li_e) [data-testid="stVerticalBlock"] { display: flex; flex-direction: column; }
.stApp .st-key-portal_options { order: 1; margin: 6px 0 14px !important; }
.stApp .st-key-portal_submit { order: 2; }
.stApp .st-key-portal_options [data-testid="stCheckbox"] label p { color: var(--pt-muted) !important; font-size: .8rem !important; }
.stApp .st-key-portal_options [data-testid="stCheckbox"] label > span + div {
  width: 14px !important; height: 14px !important; border-radius: 4px !important;
  border: 1.5px solid var(--pt-muted) !important; background-color: transparent !important; box-shadow: none !important;
}
.stApp .st-key-portal_options [data-testid="stCheckbox"] label:has(input:checked) > span + div {
  border-color: transparent !important; background: var(--pt-grad) !important; box-shadow: 0 0 10px rgba(0, 229, 255, .5) !important;
}
.stApp .st-key-portal_forgot button { background: none !important; border: 0 !important; box-shadow: none !important; padding: 0 !important; min-height: 0 !important; }
.stApp .st-key-portal_forgot button p { color: var(--pt-c1) !important; font-size: .8rem !important; font-weight: 500 !important; }
.stApp .st-key-portal_forgot button:hover p { text-decoration: underline; }

/* 3D gradient Login button with moving colours */
.stApp .st-key-portal_submit button {
  height: 50px !important; border-radius: 14px !important; border: 0 !important;
  background: linear-gradient(90deg, var(--pt-c1), var(--pt-c2), var(--pt-c3), var(--pt-c1)) 0 0 / 300% 100% !important;
  box-shadow: 0 6px 0 #3b2378, 0 14px 30px rgba(139, 92, 246, .45) !important;
  animation: ptShine 5s linear infinite; transition: transform .15s ease, box-shadow .15s ease;
}
.stApp .st-key-portal_submit button p { color: #fff !important; font-size: .95rem !important; font-weight: 700 !important; letter-spacing: .5px; text-shadow: 0 1px 2px rgba(0, 0, 0, .25); }
.stApp .st-key-portal_submit button:hover { transform: translateY(-2px); box-shadow: 0 8px 0 #3b2378, 0 18px 36px rgba(0, 229, 255, .45) !important; }
.stApp .st-key-portal_submit button:active { transform: translateY(5px); box-shadow: 0 1px 0 #3b2378, 0 6px 14px rgba(139, 92, 246, .4) !important; }

/* Don't have an account?  (+) */
.stApp .st-key-portal_switch_row { margin-top: 24px !important; justify-content: center !important; gap: 12px !important; }
.stApp .st-key-portal_switch_row > [data-testid="stElementContainer"] { width: auto !important; flex: 0 0 auto !important; }
.stApp .st-key-portal_switch_row [data-testid="stCaptionContainer"],
.stApp .st-key-portal_switch_row [data-testid="stCaptionContainer"] p { color: var(--pt-muted) !important; opacity: 1 !important; font-size: .8rem !important; margin: 0 !important; }
.stApp .st-key-portal_switch button {
  width: 44px !important; height: 44px !important; min-height: 0 !important; padding: 0 !important; border-radius: 50% !important; border: 0 !important;
  background: radial-gradient(circle at 30% 25%, #ffffff55 0, transparent 40%), var(--pt-grad) !important;
  box-shadow: 0 4px 0 #3b2378, 0 10px 22px rgba(255, 79, 163, .4) !important; transition: transform .2s ease;
}
.stApp .st-key-portal_switch button [data-testid="stMarkdownContainer"] { display: none !important; }
.stApp .st-key-portal_switch button, .stApp .st-key-portal_switch button * { text-decoration: none !important; }
.stApp .st-key-portal_switch button span { color: #fff !important; font-size: 1.4rem !important; margin: 0 !important; }
.stApp .st-key-portal_switch button:hover { transform: translateY(-2px) scale(1.1); }

/* ---------- fit the whole form on one screen (no scrolling) ---------- */
.stApp:has(.st-key-portal_scene) .block-container { padding-top: .75rem !important; padding-bottom: .75rem !important; }
/* the hidden style blocks before the card must not add empty gaps (they caused a small scroll) */
.stApp:has(.st-key-portal_scene) .block-container > [data-testid="stVerticalBlock"] { gap: 0 !important; }
.stApp .st-key-portal_scene { min-height: calc(100dvh - 2rem) !important; padding: .5rem !important; justify-content: center !important; }
.stApp .st-key-portal_panel { padding: 22px 30px 20px !important; }
.portal-lock { width: 60px; height: 60px; margin: 6px auto 12px; }
.portal-lock::before { width: 24px; height: 24px; }
.stApp .st-key-portal_panel .portal-title { font-size: 1.5rem !important; line-height: 1.25 !important; }
.stApp .st-key-portal_panel .portal-sub { margin: 4px 0 14px !important; }
/* Streamlit pulls markdown blocks up with a negative margin - keep the title block's own height */
.stApp .st-key-portal_panel [data-testid="stElementContainer"]:has(.portal-title),
.stApp .st-key-portal_panel [data-testid="stMarkdownContainer"]:has(.portal-title) { margin-bottom: 0 !important; height: auto !important; }
.stApp .st-key-portal_panel [data-testid="stTextInput"] { margin: 12px 0 0 !important; }
.stApp .st-key-portal_panel [data-testid="stTextInputRootElement"] { height: 46px !important; }
.stApp .st-key-portal_options { margin: 4px 0 10px !important; }
.stApp .st-key-portal_submit button { height: 46px !important; }
.stApp .st-key-portal_switch_row { margin-top: 14px !important; }
.stApp .st-key-portal_switch button { width: 40px !important; height: 40px !important; }

/* short screens (small laptops, zoomed browsers): make it tighter still */
@media (max-height: 760px) {
  .stApp:has(.st-key-portal_scene) .block-container { padding-top: .5rem !important; padding-bottom: .5rem !important; }
  .stApp .st-key-portal_panel { padding: 16px 28px 14px !important; }
  .portal-lock { width: 48px; height: 48px; margin: 8px auto 8px; }
  .portal-lock::before { width: 20px; height: 20px; }
  .portal-lock .orbit { inset: -8px; }
  .stApp .st-key-portal_panel .portal-title { font-size: 1.3rem !important; }
  .stApp .st-key-portal_panel .portal-sub { font-size: .74rem !important; margin-bottom: 10px !important; }
  .stApp .st-key-portal_panel [data-testid="stTextInput"] { margin-top: 8px !important; }
  .stApp .st-key-portal_panel [data-testid="stTextInputRootElement"] { height: 42px !important; }
  .stApp .st-key-portal_submit button { height: 42px !important; }
  .stApp .st-key-portal_panel [data-testid="stElementContainer"]:has(.portal-password-hint),
  .stApp .st-key-portal_panel [data-testid="stMarkdownContainer"]:has(.portal-password-hint) { margin-bottom: 10px !important; }
  .stApp .st-key-portal_switch_row { margin-top: 10px !important; }
}

/* not enough room beside the card: keep only the colour glows */
/* medium width (e.g. laptop with the sidebar open): smaller elements */
@container portal (max-width: 1100px) {
  .portal-fx { --sms: 172px; --radar: 112px; --shield: 82px; }
  .portal-fx .sms { padding: 9px 11px; font-size: .64rem; }
  .portal-fx .chip { width: 34px; height: 34px; font-size: .95rem; }
}
/* narrow (small laptop with sidebar open, zoomed browser): SMS bubbles shrink to just their verdict badge */
@container portal (max-width: 820px) {
  .portal-fx { --sms: 92px; --radar: 78px; --shield: 58px; }
  .portal-fx .sms { width: var(--sms); padding: 4px; border-radius: 12px; text-align: center; }
  .portal-fx .sms b { padding: 3px 6px; font-size: .56rem; letter-spacing: .2px; white-space: nowrap; }
  .portal-fx .sms small, .portal-fx .sms .txt, .portal-fx .sms br { display: none; }
  .portal-fx .sms b { margin: 0; }
  .portal-fx .radar small { font-size: .55rem; letter-spacing: 1px; white-space: nowrap; margin-left: -20px; margin-right: -20px; }
  .portal-fx .chip { width: 28px; height: 28px; font-size: .8rem; border-radius: 9px; }
  .portal-fx .chip.a { left: calc(50cqw - 245px); }
  .portal-fx .chip.b { right: calc(50cqw - 245px); }
  .portal-fx .chip.c { right: calc(25cqw - 114px); }
}
/* phone-size: no room beside the card at all, keep only the colour glows */
@container portal (max-width: 600px) {
  .portal-fx { display: none; }
}
@media (max-height: 520px) {
  .portal-fx { display: none; }
}
@media (max-width: 700px) {
  .stApp .st-key-portal_panel { padding: 26px 20px !important; }
}
@media (prefers-reduced-motion: reduce) {
  .portal-fx *, .portal-glows *, .stApp .st-key-portal_panel, .stApp .st-key-portal_panel * { animation: none !important; }
}
"""

LOCK_MASK = ("url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath "
             "d='M18 8h-1V6A5 5 0 0 0 7 6v2H6a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10a2 2 0 0 0-2-2zM9 6a3 3 "
             "0 0 1 6 0v2H9z'/%3E%3C/svg%3E\")")

PORTAL_GLOWS = ('<div class="portal-glows" aria-hidden="true">'
                '<i class="glow a"></i><i class="glow b"></i><i class="glow c"></i></div>')

PORTAL_FX = (
    '<div class="portal-fx" aria-hidden="true">'
    '<div class="sms scam"><small>+60 11-2345 6789</small>'
    '<span class="txt">Akaun anda telah disekat. Sahkan segera di <u>bit.ly/sah-akaun</u></span>'
    '<br><b>🚨 SCAM · 97%</b></div>'
    '<div class="sms safe"><small>Mak</small><span class="txt">Dah sampai rumah? Jangan lupa makan ya 😊</span>'
    '<br><b>✅ SAFE</b></div>'
    '<div class="shield-wrap"><div class="shield"></div></div>'
    '<div class="radar"><div class="disc"><i></i><i></i></div><small>SCANNING SMS</small></div>'
    '<div class="chip a">🔗</div><div class="chip b">🔑</div><div class="chip c">⚠️</div>'
    '</div>'
)

SHIELD_MASK = ("url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath "
               "d='M12 1.5 3.5 4.8v6.4c0 5.4 3.6 10.2 8.5 11.6 4.9-1.4 8.5-6.2 8.5-11.6V4.8z'/%3E%3C/svg%3E\")")
CHECK_MASK = ("url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath "
              "d='M9.2 17.6 3.6 12l2.1-2.1 3.5 3.5 9.1-9.1 2.1 2.1z'/%3E%3C/svg%3E\")")


def portal_css():
    css = PORTAL_CSS.replace('__LOCK__', LOCK_MASK).replace('__SHIELD__', SHIELD_MASK).replace('__CHECK__', CHECK_MASK)
    return f"<style>{css}</style>"


PORTAL_TEXT = {
    "login": ("Welcome", "Login to continue your journey"),
    "register": ("Create Account", "Sign up to start scanning messages safely"),
    "forgot": ("Forgot Password", "Enter your email and we'll send you a 6-digit code"),
    "verify": ("Enter Code", ""),
    "reset": ("New Password", "Choose a new password for your account"),
}


def _go_portal(mode):
    st.session_state["portal_mode"] = mode
    if mode in ("login", "register"):
        for key in ("reset_email", "reset_demo_code", "reset_sent_at", "reset_code"):
            st.session_state.pop(key, None)


def _send_reset_code(email):
    """Ask auth to email a code; remember where it went. Returns True if it worked."""
    try:
        demo_code = auth.request_password_reset(email)
    except ValueError as error:
        st.error(str(error))
        return False
    st.session_state["reset_email"] = email.strip()
    st.session_state["reset_demo_code"] = demo_code
    st.session_state["reset_sent_at"] = time.time()
    return True


def auth_page():
    mode = st.session_state.get("portal_mode", "login")
    if mode not in PORTAL_TEXT:
        mode = "login"
    is_login = mode == "login"
    ui.html(portal_css())

    # "Remember me": fill in the last email again while this browser tab stays open
    if is_login and "remembered_email" in st.session_state and "li_e" not in st.session_state:
        st.session_state["li_e"] = st.session_state["remembered_email"]

    ui.html(PORTAL_GLOWS)

    with st.container(key="portal_scene"):
        ui.html(PORTAL_FX)

        with st.container(key="portal_panel"):
            title, subtitle = PORTAL_TEXT[mode]
            if mode == "verify":
                where = html_lib.escape(auth.mask_email(st.session_state.get("reset_email", "")))
                subtitle = f"We sent a 6-digit code to <b>{where}</b> (if it has an account)"
            ui.html(
                '<div class="portal-lock"><span class="orbit"></span></div>'
                f'<h1 class="portal-title">{title}</h1><p class="portal-sub">{subtitle}</p>'
            )

            if is_login and st.session_state.pop("portal_account_created", False):
                st.success("Account created. You can now log in.")
            if is_login and st.session_state.pop("portal_password_reset", False):
                st.success("Password updated. You can now log in with your new password.")

            if mode in ("login", "register"):
                _login_register_form(is_login)
            elif mode == "forgot":
                _forgot_form()
            elif mode == "verify":
                _verify_form()
            else:
                _reset_form()

            with st.container(
                key="portal_switch_row",
                horizontal=True,
                horizontal_alignment="center",
                vertical_alignment="center",
                gap="xxsmall",
            ):
                st.caption({"login": "Don't have an account?", "register": "Already have an account?"}
                           .get(mode, "Remember your password?"))
                st.button(
                    "Register" if is_login else "Login",
                    icon=":material/add:" if is_login else ":material/arrow_back:",
                    key="portal_switch",
                    on_click=_go_portal,
                    args=("register" if is_login else "login",),
                )


def _login_register_form(is_login):
    form_key = "portal_login_form" if is_login else "portal_register_form"
    remember = forgot = False

    with st.form(form_key, border=False):
        if not is_login:
            name = st.text_input("Full name", placeholder="Full Name", key="rg_n")

        email = st.text_input("Email", placeholder="Email Address", key="li_e" if is_login else "rg_e")
        password = st.text_input("Password", type="password", placeholder="Password",
                                 key="li_p" if is_login else "rg_p")

        if not is_login:
            ui.html('<p class="portal-password-hint">At least 8 characters</p>')

        # Login comes first in the code so that pressing Enter logs in;
        # CSS shows the Remember me / Forgot Password? row above it, like the design.
        submitted = st.form_submit_button(
            "Login" if is_login else "Create account",
            key="portal_submit",
            type="primary",
            use_container_width=True,
        )

        if is_login:
            with st.container(key="portal_options", horizontal=True,
                              horizontal_alignment="distribute", vertical_alignment="center"):
                remember = st.checkbox("Remember me", key="li_remember",
                                       value="remembered_email" in st.session_state)
                forgot = st.form_submit_button("Forgot Password?", key="portal_forgot", type="tertiary")

    if forgot:
        st.session_state["fp_e"] = (email or "").strip()
        _go_portal("forgot")
        st.rerun()
    elif submitted:
        try:
            if is_login:
                st.session_state.user = auth.login(email, password)
                if remember:
                    st.session_state["remembered_email"] = email.strip()
                else:
                    st.session_state.pop("remembered_email", None)
                st.session_state["nav_user"] = "Dashboard"
            else:
                auth.register(name, email, password)
                _go_portal("login")
                st.session_state["portal_account_created"] = True
            st.rerun()
        except ValueError as error:
            st.error(str(error))


def _forgot_form():
    with st.form("portal_forgot_form", border=False):
        email = st.text_input("Email", placeholder="Email Address", key="fp_e")
        submitted = st.form_submit_button("Send Code", key="portal_submit", type="primary",
                                          use_container_width=True)
    if submitted and _send_reset_code(email):
        _go_portal("verify")
        st.rerun()


def _clear_reset_state():
    for key in ("reset_email", "reset_demo_code", "reset_sent_at", "reset_code", "rp_c", "rp_p1", "rp_p2"):
        st.session_state.pop(key, None)


def _verify_form():
    """Step 2 of 3: type the 6-digit code from the email."""
    email = st.session_state.get("reset_email", "")
    if not email:
        _go_portal("forgot")
        st.rerun()

    demo_code = st.session_state.get("reset_demo_code")
    if demo_code:
        st.info(f"Demo mode (email not used): your code is {demo_code}")

    with st.form("portal_verify_form", border=False):
        code = st.text_input("6-digit code", placeholder="6-digit code", key="rp_c", max_chars=auth.OTP_DIGITS)
        ui.html(f'<p class="portal-password-hint">The code expires in {auth.OTP_MINUTES} minutes. '
                'Check your spam folder too.</p>')
        submitted = st.form_submit_button("Verify Code", key="portal_submit", type="primary",
                                          use_container_width=True)
    if submitted:
        try:
            auth.verify_reset_code(email, code)
            st.session_state["reset_code"] = code.strip()
            _go_portal("reset")
            st.rerun()
        except ValueError as error:
            st.error(str(error))

    wait = int(auth.OTP_RESEND_SECONDS - (time.time() - st.session_state.get("reset_sent_at", 0)))
    with st.container(key="portal_resend_row", horizontal=True, horizontal_alignment="center",
                      vertical_alignment="center", gap="xxsmall"):
        st.caption("Didn't get the code?")
        if st.button("Resend code" if wait <= 0 else f"Resend in {wait}s", key="portal_resend",
                     type="tertiary", disabled=wait > 0):
            if _send_reset_code(email):
                st.success("A new code has been sent.")


def _reset_form():
    """Step 3 of 3: choose the new password (only reachable after the code was correct)."""
    email, code = st.session_state.get("reset_email", ""), st.session_state.get("reset_code", "")
    if not (email and code):
        _go_portal("forgot")
        st.rerun()

    with st.form("portal_reset_form", border=False):
        new_password = st.text_input("New password", type="password", placeholder="New Password", key="rp_p1")
        confirm = st.text_input("Confirm password", type="password", placeholder="Confirm New Password", key="rp_p2")
        ui.html('<p class="portal-password-hint">At least 8 characters</p>')
        submitted = st.form_submit_button("Reset Password", key="portal_submit", type="primary",
                                          use_container_width=True)

    if submitted:
        if new_password != confirm:
            st.error("The two passwords do not match.")
        else:
            try:
                auth.reset_password(email, code, new_password)
                _clear_reset_state()
                st.session_state["li_e"] = email
                st.session_state["portal_password_reset"] = True
                _go_portal("login")
                st.rerun()
            except ValueError as error:
                # code expired while choosing a password: start again
                st.error(str(error))


# ------------------------------------------------------------------ pages
# =====================================================================================
# Signed-in interface: sidebar, light/dark theme and the Dashboard, Scan SMS, History,
# Model Lab and Account pages. The public Home, Scam Guide and Access Portal are untouched.
# =====================================================================================
import base64 as _b64
import math as _math
import re


def _svg_icon(body):
    svg = ("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' "
           "stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'>" + body + "</svg>")
    return "url(data:image/svg+xml;base64," + _b64.b64encode(svg.encode()).decode() + ")"


# One outline icon set (24px grid, 1.8 stroke, round caps) used everywhere in the signed-in pages
ICONS = {
    "grid": _svg_icon("<rect x='3.5' y='3.5' width='7' height='7' rx='1.6'/><rect x='13.5' y='3.5' width='7' height='7' rx='1.6'/>"
                      "<rect x='3.5' y='13.5' width='7' height='7' rx='1.6'/><rect x='13.5' y='13.5' width='7' height='7' rx='1.6'/>"),
    "scan": _svg_icon("<path d='M4 4.5h16A1.5 1.5 0 0 1 21.5 6v10a1.5 1.5 0 0 1-1.5 1.5H10l-4.5 3.5v-3.5H4A1.5 1.5 0 0 1 2.5 16V6A1.5 1.5 0 0 1 4 4.5z'/>"
                      "<path d='M7 9V8h1.5M17 9V8h-1.5M7 13v1h1.5M17 13v1h-1.5M7 11h10'/>"),
    "history": _svg_icon("<path d='M3.5 12a8.5 8.5 0 1 0 2.6-6.1L3.5 8.5'/><path d='M3.5 3.5v5h5'/><path d='M12 7.5V12l3 2'/>"),
    "flask": _svg_icon("<path d='M9 3h6'/><path d='M10 3v5.5L4.8 18a2 2 0 0 0 1.8 3h10.8a2 2 0 0 0 1.8-3L14 8.5V3'/><path d='M7.2 14h9.6'/>"),
    "user": _svg_icon("<circle cx='12' cy='8' r='4'/><path d='M4.5 20.5c.8-3.6 3.9-5.5 7.5-5.5s6.7 1.9 7.5 5.5'/>"),
    "sun": _svg_icon("<circle cx='12' cy='12' r='4'/><path d='M12 2.5v2M12 19.5v2M4.6 4.6 6 6M18 18l1.4 1.4M2.5 12h2M19.5 12h2M4.6 19.4 6 18M18 6l1.4-1.4'/>"),
    "moon": _svg_icon("<path d='M20.5 14.2A8.5 8.5 0 1 1 9.8 3.5a6.8 6.8 0 0 0 10.7 10.7z'/>"),
    "logout": _svg_icon("<path d='M10 3.5H5.5A1.5 1.5 0 0 0 4 5v14a1.5 1.5 0 0 0 1.5 1.5H10'/><path d='m15 7.5 4.5 4.5-4.5 4.5'/><path d='M19.5 12H9'/>"),
    "panel": _svg_icon("<rect x='3' y='3.5' width='18' height='17' rx='2.5'/><path d='M9 3.5v17'/><path d='m15.5 10-2 2 2 2'/>"),
    "panel_open": _svg_icon("<rect x='3' y='3.5' width='18' height='17' rx='2.5'/><path d='M9 3.5v17'/><path d='m13.5 10 2 2-2 2'/>"),
    "shield_ok": _svg_icon("<path d='M12 2.8 4.5 5.6v5.6c0 4.6 3.1 8.6 7.5 10 4.4-1.4 7.5-5.4 7.5-10V5.6z'/><path d='m8.8 12 2.2 2.2 4.4-4.6'/>"),
    "shield_alert": _svg_icon("<path d='M12 2.8 4.5 5.6v5.6c0 4.6 3.1 8.6 7.5 10 4.4-1.4 7.5-5.4 7.5-10V5.6z'/><path d='M12 8v4.5'/><path d='M12 16h.01'/>"),
    "alert": _svg_icon("<path d='M10.3 4.2 2.8 17.5A2 2 0 0 0 4.5 20.5h15a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0z'/><path d='M12 9.5v4'/><path d='M12 17h.01'/>"),
    "mail": _svg_icon("<rect x='3' y='5' width='18' height='14' rx='2.5'/><path d='m3.5 7.5 8.5 6 8.5-6'/>"),
    "trash": _svg_icon("<path d='M4 7h16'/><path d='M9 7V4.5h6V7'/><path d='m6.5 7 1 13h9l1-13'/><path d='M10 11v5.5M14 11v5.5'/>"),
    "hash": _svg_icon("<path d='M5 9h14M5 15h14M10 4 8 20M16 4l-2 16'/>"),
    "tag": _svg_icon("<path d='M3.5 12.2V4.5a1 1 0 0 1 1-1h7.7l8.3 8.3a1.4 1.4 0 0 1 0 2l-6.2 6.2a1.4 1.4 0 0 1-2 0z'/><circle cx='8' cy='8' r='1.3'/>"),
    "target": _svg_icon("<circle cx='12' cy='12' r='8.5'/><circle cx='12' cy='12' r='5'/><circle cx='12' cy='12' r='1.5'/>"),
    "bolt": _svg_icon("<path d='M13 2.5 4.5 13.5H11l-1 8 8.5-11H12z'/>"),
    "bars": _svg_icon("<path d='M4 20V11M10 20V5M16 20v-6M21 20H3'/>"),
    "trend": _svg_icon("<path d='m3 17 6-6 4 4 8-8'/><path d='M15 7h6v6'/>"),
    "pie": _svg_icon("<path d='M21 12A9 9 0 1 1 12 3v9z'/><path d='M15 3.5A8.5 8.5 0 0 1 20.5 9H15z'/>"),
    "calendar": _svg_icon("<rect x='3.5' y='5' width='17' height='15.5' rx='2.5'/><path d='M3.5 10h17M8 3v4M16 3v4'/>"),
    "chip": _svg_icon("<rect x='6' y='6' width='12' height='12' rx='2'/><path d='M9.5 9.5h5v5h-5zM9 2.5V6M15 2.5V6M9 18v3.5M15 18v3.5M2.5 9H6M2.5 15H6M18 9h3.5M18 15h3.5'/>"),
    "lock": _svg_icon("<rect x='4.5' y='10.5' width='15' height='10' rx='2.5'/><path d='M8 10.5V8a4 4 0 0 1 8 0v2.5'/>"),
    "info": _svg_icon("<circle cx='12' cy='12' r='9'/><path d='M12 11v5.5M12 7.5h.01'/>"),
    "flag": _svg_icon("<path d='M5 21V4'/><path d='M5 4.5h11l-2 4 2 4H5'/>"),
    "link": _svg_icon("<path d='M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 0 0-6.4-6.4l-1.2 1.2'/><path d='M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 0 0 6.4 6.4l1.2-1.2'/>"),
    "search": _svg_icon("<circle cx='11' cy='11' r='6.5'/><path d='m20 20-4.3-4.3'/>"),
}

THEMES = {
    "dark": {"bg": "#0b0820", "bg2": "#140d33", "panel": "rgba(30,20,72,.58)", "panel2": "#1a1240",
             "edge": "rgba(139,92,246,.24)", "line": "rgba(255,255,255,.07)", "text": "#eeecff", "muted": "#9d97cb",
             "field": "rgba(8,5,24,.55)", "shadow": "0 18px 44px rgba(0,0,0,.45)",
             "side": "linear-gradient(170deg,rgba(52,26,124,.88) 0%,rgba(22,13,58,.94) 55%,rgba(14,9,38,.96) 100%)",
             "glow1": "rgba(124,58,237,.38)", "glow2": "rgba(0,229,255,.12)", "cyan": "#22e5ff", "hover": "rgba(255,255,255,.06)",
             "ring": "#241a52", "chart_grid": "rgba(255,255,255,.07)", "mark_bg": "rgba(255,200,87,.18)", "mark": "#ffc857"},
    "light": {"bg": "#f4f2fc", "bg2": "#e8e3fb", "panel": "rgba(255,255,255,.9)", "panel2": "#ffffff",
              "edge": "rgba(109,74,216,.16)", "line": "rgba(30,15,90,.08)", "text": "#1c1541", "muted": "#6a6594",
              "field": "#f6f4fd", "shadow": "0 14px 34px rgba(70,45,160,.12)",
              "side": "linear-gradient(170deg,#ffffff 0%,#f3efff 60%,#ebe5ff 100%)",
              "glow1": "rgba(124,58,237,.14)", "glow2": "rgba(6,182,212,.10)", "cyan": "#0891b2", "hover": "rgba(76,45,180,.06)",
              "ring": "#e6e1f8", "chart_grid": "rgba(30,15,90,.08)", "mark_bg": "rgba(245,158,11,.18)", "mark": "#b45309"},
}

SHELL_CSS = """
@import url('https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700;800&display=swap');
:root { --s-violet:#8b5cf6; --s-pink:#ec4899; --s-bad:#ff4d6d; --s-warn:#f5b83d; --s-ok:#22d39b;
  --s-grad:linear-gradient(120deg,#22e5ff,#8b5cf6 55%,#ec4899); }

/* ---------- page background + base text ---------- */
.stApp { background:
    radial-gradient(900px 520px at 88% -8%, var(--s-glow1), transparent 62%),
    radial-gradient(700px 460px at 18% 110%, var(--s-glow2), transparent 60%),
    linear-gradient(180deg, var(--s-bg2), var(--s-bg)) fixed !important; color:var(--s-text); }
.stApp [data-testid="stHeader"] { background:transparent !important; }
.stApp .block-container { max-width:1280px; padding:1.6rem 2.2rem 3rem !important; }
[data-testid="stMain"] * { font-family:'Poppins',sans-serif; }
[data-testid="stMain"] [data-testid="stIconMaterial"] { font-family:'Material Symbols Rounded' !important; }
[data-testid="stMain"] [data-testid="stMarkdownContainer"] p, [data-testid="stMain"] [data-testid="stMarkdownContainer"] li { color:var(--s-text); }
[data-testid="stMain"] [data-testid="stWidgetLabel"] p { color:var(--s-text) !important; font-weight:500; font-size:.85rem; }
[data-testid="stMain"] [data-testid="stCaptionContainer"], [data-testid="stMain"] [data-testid="stCaptionContainer"] p { color:var(--s-muted) !important; }
[data-testid="stMain"] [data-testid="stCheckbox"] label p { color:var(--s-text) !important; }
[data-testid="stMain"] [data-testid="stAlert"] p { color:var(--s-text) !important; }
[data-testid="stMain"] [data-testid="stImageCaption"] { color:var(--s-muted) !important; }
.stApp mark { background:var(--s-mark_bg); color:var(--s-mark); border-bottom-color:var(--s-mark); }

/* fields */
.stApp [data-testid="stMain"] .stTextArea textarea, .stApp [data-testid="stMain"] .stTextInput input {
  background-color:transparent !important; color:var(--s-text) !important; border:0 !important; box-shadow:none !important;
  font-family:'Poppins',sans-serif !important; caret-color:var(--s-cyan); }
.stApp [data-testid="stMain"] [data-testid="stTextAreaRootElement"], .stApp [data-testid="stMain"] [data-testid="stTextInputRootElement"] {
  background-color:var(--s-field) !important; border:1px solid var(--s-edge) !important; border-radius:14px !important; overflow:hidden; }
.stApp [data-testid="stMain"] [data-testid="stTextAreaRootElement"]:focus-within, .stApp [data-testid="stMain"] [data-testid="stTextInputRootElement"]:focus-within {
  border-color:var(--s-cyan) !important; box-shadow:0 0 0 3px color-mix(in srgb, var(--s-cyan) 18%, transparent) !important; }
.stApp [data-testid="stMain"] .stTextInput [data-baseweb="input"] button svg { fill:var(--s-muted) !important; color:var(--s-muted) !important; }
.stApp [data-testid="stMain"] .stTextArea textarea::placeholder, .stApp [data-testid="stMain"] .stTextInput input::placeholder { color:var(--s-muted) !important; opacity:.8; }
.stApp [data-testid="stMain"] [data-baseweb="base-input"] { background:transparent !important; border:0 !important; }
.stApp [data-testid="stMain"] [data-baseweb="input"] button { background:transparent !important; }
.stApp [data-testid="stMain"] [data-testid="stSelectbox"] div { background-color:transparent !important; }
.stApp [data-testid="stMain"] [data-testid="stSelectbox"] [data-baseweb="select"] > div { background:var(--s-field) !important; border:1px solid var(--s-edge) !important; border-radius:14px !important; color:var(--s-text) !important; }
.stApp [data-testid="stMain"] [data-baseweb="select"] * { color:var(--s-text) !important; }
.stApp [data-testid="stMain"] [data-testid="stSelectbox"] input, .stApp [data-testid="stMain"] [data-testid="stSelectbox"] [data-baseweb="select"] div {
  color:var(--s-text) !important; -webkit-text-fill-color:var(--s-text) !important; opacity:1 !important; }
.stApp [data-testid="stMain"] [data-testid="stSelectbox"] svg { color:var(--s-muted) !important; fill:var(--s-muted) !important; }
.stApp [data-testid="stMain"] [data-testid="stTextInputRootElement"] > div, .stApp [data-testid="stMain"] [data-testid="stTextAreaRootElement"] > div,
.stApp [data-testid="stMain"] [data-testid="stTextAreaRootElement"] [data-baseweb] { background:transparent !important; border:0 !important; }
[data-baseweb="popover"] ul, [data-baseweb="popover"] [role="listbox"] { background:var(--s-panel2) !important; }
[data-baseweb="popover"] li, [data-baseweb="popover"] li * { color:var(--s-text) !important; }
[data-baseweb="popover"] li:hover, [data-baseweb="popover"] li[aria-selected="true"] { background:var(--s-hover) !important; }

/* buttons in the page area */
.stApp [data-testid="stMain"] .stButton button, .stApp [data-testid="stMain"] .stFormSubmitButton button {
  border-radius:12px; border:1px solid var(--s-edge); background:var(--s-panel); color:var(--s-text); font-family:'Poppins',sans-serif; font-weight:500; }
.stApp [data-testid="stMain"] .stButton button:hover { border-color:var(--s-cyan); color:var(--s-cyan); box-shadow:none; }
.stApp [data-testid="stMain"] button[data-testid="stBaseButton-primary"], .stApp [data-testid="stMain"] button[data-testid="stBaseButton-primaryFormSubmit"] {
  border:0 !important; color:#fff !important; font-weight:700; min-height:46px;
  background:linear-gradient(100deg,#06b6d4,#8b5cf6 55%,#ec4899) !important; box-shadow:0 10px 24px rgba(139,92,246,.35) !important; }
.stApp [data-testid="stMain"] button[data-testid="stBaseButton-primary"] p, .stApp [data-testid="stMain"] button[data-testid="stBaseButton-primaryFormSubmit"] p { color:#fff !important; font-weight:700; }
.stApp [data-testid="stMain"] button[data-testid="stBaseButton-primary"]:hover { filter:brightness(1.08); transform:translateY(-1px); }

/* containers */
.stApp [data-testid="stMain"] [data-testid="stForm"] { border:0 !important; padding:0 !important; }
.stApp [data-testid="stMain"] [data-testid="stExpander"] details { background:var(--s-panel) !important; border:1px solid var(--s-edge) !important; border-radius:16px !important; }
.stApp [data-testid="stMain"] [data-testid="stExpander"] summary, .stApp [data-testid="stMain"] [data-testid="stExpander"] summary * { color:var(--s-text) !important; }
.stApp [data-testid="stMain"] [data-baseweb="tab-list"] { gap:6px; border-bottom:1px solid var(--s-line); }
.stApp [data-testid="stMain"] button[role="tab"] p { color:var(--s-muted) !important; font-weight:500; }
.stApp [data-testid="stMain"] button[role="tab"][aria-selected="true"] p { color:var(--s-cyan) !important; font-weight:600; }
.stApp [data-testid="stMain"] [data-baseweb="tab-highlight"] { background:var(--s-cyan) !important; }
.stApp [data-testid="stMain"] [data-baseweb="tab-border"] { display:none; }
.st-key-sxbox_theme { margin-top:16px; }
[data-testid="stMain"] [class*="st-key-sxbox"] { background:var(--s-panel); border:1px solid var(--s-edge); border-radius:20px;
  padding:20px 22px !important; box-shadow:var(--s-shadow); backdrop-filter:blur(14px); }

/* ---------- sidebar ---------- */
section[data-testid="stSidebar"] { width:var(--side-w) !important; min-width:var(--side-w) !important; max-width:var(--side-w) !important;
  background:transparent !important; border-right:0 !important; transition:width .25s ease, min-width .25s ease; }
section[data-testid="stSidebar"] > div:last-child:not([data-testid]) { display:none; }
[data-testid="stSidebarResizeHandle"] { display:none !important; }
/* keep the sidebar open on desktop even if it was closed on the login page (it has its own icon-rail collapse) */
@media (min-width: 768px) {
  section[data-testid="stSidebar"] { transform:none !important; margin-left:0 !important; left:0 !important; visibility:visible !important; }
  [data-testid="stExpandSidebarButton"], [data-testid="stSidebarCollapsedControl"] { display:none !important; }
}
[data-testid="stSidebarContent"] { margin:12px 0 12px 12px; padding:0 !important; width:calc(var(--side-w) - 12px) !important; height:calc(100vh - 24px) !important; border-radius:26px; overflow:hidden auto;
  background:var(--s-side) !important; border:1px solid var(--s-edge); box-shadow:var(--s-shadow); backdrop-filter:blur(16px); }
[data-testid="stSidebarHeader"] { display:none !important; }
@media (max-width: 767px) { [data-testid="stSidebarHeader"] { display:flex !important; } }
[data-testid="stSidebarUserContent"] { padding:18px 14px 16px !important; height:100%; }
[data-testid="stSidebarUserContent"] > div, [data-testid="stSidebarUserContent"] > div > [data-testid="stVerticalBlock"] { height:100%; }
[data-testid="stSidebarUserContent"] [data-testid="stVerticalBlock"] { gap:4px; }
[data-testid="stSidebar"] * { font-family:'Poppins',sans-serif; }
[data-testid="stSidebar"] [data-testid="stIconMaterial"] { font-family:'Material Symbols Rounded' !important; }
.sx-brand { display:flex; align-items:center; gap:10px; }
.sx-brand svg { flex:none; width:34px; height:34px; }
.sx-brand b { display:block; font:700 1.08rem 'Poppins',sans-serif; color:var(--s-text); line-height:1.1; }
.sx-brand small { display:block; font:600 .55rem 'Poppins',sans-serif; letter-spacing:1.4px; white-space:nowrap; color:var(--s-cyan); }
.st-key-side_top { flex-wrap:nowrap !important; justify-content:space-between !important; align-items:center !important; margin-bottom:12px; }
.st-key-side_top > div:first-child { flex:1 1 auto; min-width:0; }
.st-key-side_top > div { width:auto !important; }
.sx-user { display:flex; align-items:center; gap:11px; padding:11px; margin:2px 0 14px; border-radius:16px; background:var(--s-hover); border:1px solid var(--s-line); }
.sx-ava { flex:none; width:38px; height:38px; border-radius:12px; display:flex; align-items:center; justify-content:center;
  font:700 .85rem 'Poppins',sans-serif; color:#fff; background:var(--s-grad); box-shadow:0 6px 16px rgba(139,92,246,.35); }
.sx-user div { min-width:0; }
.sx-user b { display:block; font:600 .84rem 'Poppins',sans-serif; color:var(--s-text); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.sx-user div span { display:block; font-size:.7rem; color:var(--s-muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.sx-side-label { margin:4px 10px 6px; font:600 .62rem 'Poppins',sans-serif; letter-spacing:2px; color:var(--s-muted); }
[class*="st-key-nav_"] button {
  position:relative; width:100%; min-height:44px; justify-content:flex-start !important; gap:12px; padding:10px 14px !important;
  border:0 !important; border-radius:13px !important; background:transparent !important; box-shadow:none !important;
  color:var(--s-muted) !important; transition:background .2s ease, color .2s ease; }
[class*="st-key-nav_"] button::before { content:""; flex:none; width:21px; height:21px; background:currentColor;
  -webkit-mask:var(--ico) center / contain no-repeat; mask:var(--ico) center / contain no-repeat; }
[class*="st-key-nav_"] button p { color:inherit !important; font:500 .9rem 'Poppins',sans-serif !important; }
[class*="st-key-nav_"] button:hover { background:var(--s-hover) !important; color:var(--s-text) !important; }
[class*="st-key-nav_"] button:focus-visible { outline:2px solid var(--s-cyan) !important; outline-offset:2px; }
[class*="st-key-nav_"] button[data-testid="stBaseButton-primary"] {
  background:color-mix(in srgb, var(--s-cyan) 14%, transparent) !important; color:var(--s-cyan) !important;
  box-shadow:inset 3px 0 0 var(--s-cyan), 0 0 22px color-mix(in srgb, var(--s-cyan) 14%, transparent) !important; }
[class*="st-key-nav_"] button[data-testid="stBaseButton-primary"] p { font-weight:600 !important; }
.st-key-nav_dashboard button { --ico:__grid__; } .st-key-nav_scan button { --ico:__scan__; }
.st-key-nav_history button { --ico:__history__; } .st-key-nav_lab button { --ico:__flask__; }
.st-key-nav_account button { --ico:__user__; } .st-key-nav_logout button { --ico:__logout__; }
.st-key-nav_theme button { --ico:__THEMEICON__; }
.st-key-nav_collapse button { --ico:__COLLAPSEICON__; width:40px !important; min-height:40px; padding:0 !important; justify-content:center !important; }
.st-key-nav_collapse button p { position:absolute !important; width:1px; height:1px; overflow:hidden; clip:rect(0 0 0 0); white-space:nowrap; }
.st-key-nav_logout button:hover { color:var(--s-bad) !important; background:color-mix(in srgb, var(--s-bad) 10%, transparent) !important; }
.st-key-side_bottom { padding-top:12px; border-top:1px solid var(--s-line); }
[data-testid="stSidebarUserContent"] [data-testid="stLayoutWrapper"]:has(> .st-key-side_bottom), [data-testid="stSidebarUserContent"] .st-key-side_bottom:only-child { margin-top:auto !important; }
[class*="st-key-nav_"] button > div { flex:1; justify-content:flex-start !important; }
[class*="st-key-nav_"], [class*="st-key-nav_"] .stButton, [class*="st-key-nav_"] .stButton > div,
[class*="st-key-nav_"] [data-testid="stTooltipIcon"], [class*="st-key-nav_"] [data-testid="stTooltipHoverTarget"] { width:100% !important; }
[class*="st-key-nav_"] [data-testid="stTooltipIcon"], [class*="st-key-nav_"] [data-testid="stTooltipHoverTarget"] { display:block !important; }
.st-key-nav_collapse, .st-key-nav_collapse .stButton, .st-key-nav_collapse .stButton > div,
.st-key-nav_collapse [data-testid="stTooltipIcon"], .st-key-nav_collapse [data-testid="stTooltipHoverTarget"] { width:auto !important; }
body:has(.sx-collapsed) [class*="st-key-nav_"] button > div { flex:0; }

/* collapsed sidebar: icons only (labels stay for screen readers) */
.sx-brand.sx-collapsed div, .sx-user.sx-collapsed div, .sx-side-label.sx-collapsed { display:none; }
.sx-user.sx-collapsed { justify-content:center; padding:4px 0; background:transparent; border-color:transparent; }
.sx-brand.sx-collapsed { justify-content:center; }
body:has(.sx-collapsed) .st-key-side_top { flex-direction:column !important; gap:10px; }
body:has(.sx-collapsed) [class*="st-key-nav_"] button { justify-content:center !important; padding:10px 0 !important; }
body:has(.sx-collapsed) [class*="st-key-nav_"] button p { position:absolute !important; width:1px; height:1px; overflow:hidden; clip:rect(0 0 0 0); white-space:nowrap; }
body:has(.sx-collapsed) [data-testid="stSidebarUserContent"] { padding:16px 10px !important; }

/* ---------- shared page components ---------- */
.sx { color:var(--s-text); }
.sx-ic { display:inline-block; flex:none; width:20px; height:20px; background:currentColor; vertical-align:-4px;
  -webkit-mask:var(--m) center / contain no-repeat; mask:var(--m) center / contain no-repeat; }
.sx-head { display:flex; align-items:flex-end; justify-content:space-between; gap:16px; margin:0 0 4px; }
.sx-crumb { font-size:.74rem; color:var(--s-muted); letter-spacing:.3px; margin-bottom:4px; }
.sx-crumb b { color:var(--s-cyan); font-weight:600; }
.sx-head h1 { margin:0 !important; padding:0 !important; font:700 1.85rem 'Poppins',sans-serif !important; color:var(--s-text) !important; letter-spacing:0 !important; }
.sx-head p { margin:4px 0 0 !important; color:var(--s-muted) !important; font-size:.9rem; }
.sx-card { position:relative; background:var(--s-panel); border:1px solid var(--s-edge); border-radius:20px; padding:20px 22px;
  box-shadow:var(--s-shadow); backdrop-filter:blur(14px); animation:sxIn .55s cubic-bezier(.2,.8,.2,1) both; }
@keyframes sxIn { from { opacity:0; transform:translateY(12px); } to { opacity:1; transform:none; } }
.sx-card-h { display:flex; align-items:center; justify-content:space-between; gap:10px; margin-bottom:14px; }
.sx-card-h h4 { display:flex; align-items:center; gap:9px; margin:0 !important; padding:0 !important; font:600 .98rem 'Poppins',sans-serif !important; color:var(--s-text) !important; }
.sx-card-h h4 .sx-ic { color:var(--s-violet); width:19px; height:19px; }
.sx-card-h > span { font-size:.74rem; color:var(--s-muted); }
.sx-grid { display:grid; gap:16px; margin-bottom:16px; }
.sx-g4 { grid-template-columns:repeat(4,minmax(0,1fr)); } .sx-g3 { grid-template-columns:repeat(3,minmax(0,1fr)); }
.sx-g2 { grid-template-columns:repeat(2,minmax(0,1fr)); } .sx-g21 { grid-template-columns:minmax(0,1.7fr) minmax(0,1fr); }
.sx-empty { color:var(--s-muted); font-size:.85rem; padding:10px 0; }
.sx-note { display:flex; gap:12px; align-items:flex-start; padding:13px 16px; border-radius:16px; margin:12px 0 16px;
  background:color-mix(in srgb, var(--s-violet) 9%, transparent); border:1px solid color-mix(in srgb, var(--s-violet) 26%, transparent);
  color:var(--s-muted); font-size:.82rem; line-height:1.55; }
.sx-note .sx-ic { color:var(--s-violet); margin-top:1px; }
.sx-note b { color:var(--s-text); }
.sx-pill { display:inline-flex; align-items:center; gap:6px; padding:4px 11px; border-radius:20px; font-size:.72rem; font-weight:600;
  color:var(--k); background:color-mix(in srgb, var(--k) 13%, transparent); border:1px solid color-mix(in srgb, var(--k) 40%, transparent); }
.sx-chip { display:inline-block; margin:3px 6px 3px 0; padding:4px 11px; border-radius:20px; font-size:.74rem;
  color:var(--s-text); background:var(--s-hover); border:1px solid var(--s-line); }

/* KPI cards */
.sx-kpi { overflow:hidden; padding:18px 20px 14px; }
.sx-kpi::after { content:""; position:absolute; right:-40px; top:-40px; width:140px; height:140px; border-radius:50%;
  background:radial-gradient(circle, var(--k) 0, transparent 70%); opacity:.16; pointer-events:none; }
.sx-kpi-top { display:flex; align-items:center; justify-content:space-between; }
.sx-kpi .tile { width:42px; height:42px; border-radius:13px; display:flex; align-items:center; justify-content:center; color:var(--k);
  background:color-mix(in srgb, var(--k) 14%, transparent); border:1px solid color-mix(in srgb, var(--k) 35%, transparent); }
.sx-kpi .num { margin:14px 0 0; font:700 1.9rem 'Poppins',sans-serif; color:var(--s-text); line-height:1.05; letter-spacing:-.5px; }
.sx-kpi .lbl { color:var(--s-muted); font-size:.8rem; margin-top:2px; }
.sx-kpi .spark { display:block; width:100%; height:38px; margin-top:8px; }
.sx-delta { font-size:.74rem; font-weight:600; }
.sx-delta.up { color:var(--s-ok); } .sx-delta.down { color:var(--s-bad); } .sx-delta.flat { color:var(--s-muted); }
.sx-delta small { color:var(--s-muted); font-weight:400; }

/* hero card */
.sx-hero { padding:22px 24px 10px; overflow:hidden; }
.sx-hero .big { font:800 2.4rem 'Poppins',sans-serif; color:var(--s-text); letter-spacing:-1px; margin:4px 0 2px; }
.sx-hero .lbl { display:flex; align-items:center; gap:8px; color:var(--s-muted); font-size:.85rem; font-weight:500; }
.sx-hero .lbl .sx-ic { color:var(--s-pink); }
.sx-hero-row { display:flex; justify-content:space-between; align-items:flex-start; gap:14px; }
.sx-badge { padding:7px 13px; border-radius:12px; font-weight:700; font-size:.85rem; color:#fff; background:var(--s-grad); box-shadow:0 8px 20px rgba(139,92,246,.35); white-space:nowrap; }
.sx-chart { display:block; width:100%; height:auto; overflow:visible; }
.sx-legend { display:flex; gap:16px; flex-wrap:wrap; font-size:.75rem; color:var(--s-muted); }
.sx-legend i { display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:6px; background:var(--k); vertical-align:0; }

/* donut */
.sx-donut-wrap { display:flex; flex-direction:column; align-items:center; gap:16px; }
.sx-donut { position:relative; width:170px; height:170px; border-radius:50%;
  background:conic-gradient(var(--s-bad) 0 var(--a), var(--s-warn) var(--a) var(--b), var(--s-ok) var(--b) 100%);
  filter:drop-shadow(0 0 18px rgba(139,92,246,.3)); animation:sxSpin .9s ease-out both; }
.sx-donut.empty { background:var(--s-ring); }
.sx-donut::before { content:""; position:absolute; inset:22px; border-radius:50%; background:var(--s-panel2); }
.sx-donut div { position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center; }
.sx-donut b { font:700 1.6rem 'Poppins',sans-serif; color:var(--s-text); }
.sx-donut small { font-size:.68rem; color:var(--s-muted); }
@keyframes sxSpin { from { transform:rotate(-90deg) scale(.85); opacity:0; } to { transform:none; opacity:1; } }
.sx-lrows { width:100%; display:flex; flex-direction:column; gap:9px; }
.sx-lrows div { display:flex; align-items:center; gap:10px; font-size:.82rem; color:var(--s-text); }
.sx-lrows i { width:10px; height:10px; border-radius:50%; background:var(--k); box-shadow:0 0 8px var(--k); }
.sx-lrows span { margin-left:auto; color:var(--s-muted); } .sx-lrows b { width:44px; text-align:right; }

/* progress rows */
.sx-prog { margin:0 0 15px; }
.sx-prog-h { display:flex; justify-content:space-between; font-size:.82rem; color:var(--s-text); margin-bottom:7px; }
.sx-prog-h span { color:var(--s-muted); }
.sx-bar { height:9px; border-radius:9px; background:var(--s-ring); overflow:hidden; }
.sx-bar i { display:block; height:100%; width:0; border-radius:9px; background:var(--g, var(--s-grad)); animation:sxGrow 1.1s .2s ease-out forwards; }
@keyframes sxGrow { to { width:var(--w); } }
.sx-prog-pct { float:right; margin-top:5px; font-size:.7rem; font-weight:700; padding:2px 8px; border-radius:8px; color:#fff; background:var(--g, var(--s-violet)); }

/* ranked lists */
.sx-rank { display:flex; align-items:center; gap:12px; padding:9px 0; border-bottom:1px solid var(--s-line); font-size:.85rem; }
.sx-rank:last-child { border-bottom:0; }
.sx-rank .n { flex:none; width:30px; height:30px; border-radius:10px; display:flex; align-items:center; justify-content:center; font-size:.74rem; font-weight:700;
  color:var(--s-violet); background:color-mix(in srgb, var(--s-violet) 13%, transparent); }
.sx-rank:nth-child(-n+3) .n { color:#fff; background:var(--s-grad); }
.sx-rank .t { flex:1; min-width:0; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; color:var(--s-text); }
.sx-rank .mini { flex:none; width:90px; height:6px; border-radius:6px; background:var(--s-ring); overflow:hidden; }
.sx-rank .mini i { display:block; height:100%; width:0; border-radius:6px; background:var(--g, var(--s-grad)); animation:sxGrow 1s .3s ease-out forwards; }
.sx-rank .c { flex:none; width:34px; text-align:right; font-weight:600; color:var(--s-text); }
.sx-rank .p { flex:none; width:44px; text-align:right; font-size:.74rem; color:var(--s-muted); }

/* recent / history rows */
.sx-row { display:flex; align-items:center; gap:14px; padding:12px 2px; border-bottom:1px solid var(--s-line); }
.sx-row:last-child { border-bottom:0; }
.sx-row .tile { flex:none; width:40px; height:40px; border-radius:13px; display:flex; align-items:center; justify-content:center; color:var(--k);
  background:color-mix(in srgb, var(--k) 13%, transparent); border:1px solid color-mix(in srgb, var(--k) 35%, transparent); }
.sx-row .body { flex:1; min-width:0; }
.sx-row .msgline { color:var(--s-text); font-size:.86rem; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.sx-row .meta { color:var(--s-muted); font-size:.72rem; margin-top:2px; }
.sx-row .conf { flex:none; width:52px; text-align:right; font-weight:600; font-size:.82rem; color:var(--s-text); }

/* history rows */
[class*="st-key-hist_del_"] button { width:40px; height:40px; min-height:40px; padding:0 !important; border-radius:12px !important; justify-content:center; }
[class*="st-key-hist_del_"] button p { position:absolute !important; width:1px; height:1px; overflow:hidden; clip:rect(0 0 0 0); white-space:nowrap; }
[class*="st-key-hist_del_"] button:hover { border-color:var(--s-bad) !important; color:var(--s-bad) !important; }
[class*="st-key-sxbox_hist_"] { padding:6px 14px 6px 18px !important; border-radius:18px !important; margin-bottom:2px; }
[class*="st-key-sxbox_hist_"] .sx-row { border:0; }
/* scan result explanations */
.sx-scale { position:relative; margin:30px 4px 8px; }
.sx-scale .zones { display:flex; height:12px; border-radius:12px; overflow:hidden; gap:3px; }
.sx-scale .zones span { background:color-mix(in srgb, var(--k) 70%, transparent); }
.sx-scale .pin { position:absolute; top:-6px; width:4px; height:24px; margin-left:-2px; border-radius:4px; background:var(--s-text);
  box-shadow:0 0 0 3px var(--s-panel2); }
.sx-scale .pin b { position:absolute; bottom:28px; left:50%; transform:translateX(-50%); padding:2px 8px; border-radius:8px; font-size:.72rem;
  font-style:normal; color:var(--s-panel2); background:var(--s-text); white-space:nowrap; }
.sx-scale-l { display:flex; justify-content:space-between; font-size:.74rem; color:var(--s-text); margin:6px 2px 0; }
.sx-scale-l span { width:33%; } .sx-scale-l span:nth-child(2) { text-align:center; } .sx-scale-l span:last-child { text-align:right; }
.sx-scale-l small { color:var(--s-muted); }
.sx-type-name { display:inline-block; font:700 1.15rem 'Poppins',sans-serif; background:var(--s-grad); -webkit-background-clip:text; background-clip:text; color:transparent; }
.sx-type-box { padding:16px; border-radius:16px; background:color-mix(in srgb, var(--k) 8%, transparent); border:1px solid color-mix(in srgb, var(--k) 28%, transparent); }
.sx-type-box h5 { display:flex; align-items:center; gap:8px; margin:0 0 8px !important; padding:0 !important; font:600 .88rem 'Poppins',sans-serif !important; color:var(--s-text) !important; }
.sx-type-box h5 .sx-ic { color:var(--k); width:18px; height:18px; }
.sx-type-box p, .sx-type-box li { margin:0; color:var(--s-muted) !important; font-size:.8rem; line-height:1.6; }
.sx-type-box ul { margin:0; padding-left:18px; } .sx-type-box li { margin-bottom:4px; }
.sx-type-box b { color:var(--s-text); }
/* tables */
.sx-table-wrap { overflow:auto; max-height:420px; border-radius:14px; border:1px solid var(--s-line); }
table.sx-table { width:100%; border-collapse:collapse; font-size:.8rem; }
table.sx-table th { position:sticky; top:0; z-index:1; text-align:left; padding:10px 12px; font-weight:600; color:var(--s-muted);
  background:var(--s-panel2); border-bottom:1px solid var(--s-line); white-space:nowrap; }
table.sx-table td { padding:9px 12px; color:var(--s-text); border-bottom:1px solid var(--s-line); }
table.sx-table tr:last-child td { border-bottom:0; }
table.sx-table tr:hover td { background:var(--s-hover); }
table.sx-table td.num { text-align:right; font-variant-numeric:tabular-nums; }

/* responsive */
.block-container:has(.sx) { container-type:inline-size; container-name:sxmain; }
@container sxmain (max-width: 980px) { .sx-g4 { grid-template-columns:repeat(2,minmax(0,1fr)); } .sx-g21, .sx-g3 { grid-template-columns:1fr; } }
@container sxmain (max-width: 640px) { .sx-g4, .sx-g2 { grid-template-columns:1fr; } .sx-head { flex-direction:column; align-items:flex-start; } }
@media (prefers-reduced-motion: reduce) { .sx-card, .sx-donut, .sx-bar i, .sx-rank .mini i { animation:none !important; } .sx-bar i, .sx-rank .mini i { width:var(--w); } }
"""


def shell_css():
    theme = st.session_state.get("ui_theme", "dark")
    collapsed = st.session_state.get("side_collapsed", False)
    variables = "".join(f"--s-{k}:{v};" for k, v in THEMES[theme].items())
    variables += f"--side-w:{'96px' if collapsed else '284px'};"
    icon_vars = "".join(f".sx-i-{k}{{--m:{v};}}" for k, v in ICONS.items())
    css = SHELL_CSS
    for name in ("grid", "scan", "history", "flask", "user", "logout"):
        css = css.replace(f"__{name}__", ICONS[name])
    css = css.replace("__THEMEICON__", ICONS["sun" if theme == "dark" else "moon"])
    css = css.replace("__COLLAPSEICON__", ICONS["panel_open" if collapsed else "panel"])
    return f"<style>:root{{{variables}}}{icon_vars}{css}</style>"


def ic(name, extra=""):
    return f'<i class="sx-ic sx-i-{name}" {extra}></i>'


def _page_head(crumb, title, sub):
    return (f'<div class="sx sx-head"><div><div class="sx-crumb">ScamTrace / <b>{crumb}</b></div>'
            f'<h1>{title}</h1><p>{sub}</p></div></div>')


def _card_head(icon, title, right=""):
    return f'<div class="sx-card-h"><h4>{ic(icon)}{title}</h4><span>{right}</span></div>'


def _table(df, numeric_pct=(), max_rows=None):
    """Theme-aware HTML table (replaces st.dataframe in the signed-in pages)."""
    df = df if max_rows is None else df.head(max_rows)
    head = "".join(f"<th>{_safe(str(c).replace('_', ' '))}</th>" for c in df.columns)
    body = []
    for _, row in df.iterrows():
        cells = []
        for c, v in row.items():
            if isinstance(v, float):
                txt = f"{v * 100:.1f}%" if c in numeric_pct else (f"{v:.3f}" if abs(v) < 1000 else f"{v:,.0f}")
                cells.append(f'<td class="num">{txt}</td>')
            elif isinstance(v, (int,)) and not isinstance(v, bool):
                cells.append(f'<td class="num">{v}</td>')
            else:
                cells.append(f"<td>{_safe(v)}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    return f'<div class="sx-table-wrap"><table class="sx-table"><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'


# ------------------------------------------------------------------ small SVG charts
def _smooth_path(pts, top, bottom):
    if len(pts) == 1:
        return f"M{pts[0][0]:.1f},{pts[0][1]:.1f}"
    d = f"M{pts[0][0]:.1f},{pts[0][1]:.1f}"
    clamp = lambda y: min(max(y, top), bottom)
    for i in range(len(pts) - 1):
        p0 = pts[i - 1] if i else pts[i]
        p1, p2 = pts[i], pts[i + 1]
        p3 = pts[i + 2] if i + 2 < len(pts) else p2
        c1 = (p1[0] + (p2[0] - p0[0]) / 6, clamp(p1[1] + (p2[1] - p0[1]) / 6))
        c2 = (p2[0] - (p3[0] - p1[0]) / 6, clamp(p2[1] - (p3[1] - p1[1]) / 6))
        d += f" C{c1[0]:.1f},{c1[1]:.1f} {c2[0]:.1f},{c2[1]:.1f} {p2[0]:.1f},{p2[1]:.1f}"
    return d


def _nice_max(v):
    if v <= 4:
        return 4
    step = 10 ** int(_math.log10(v))
    for m in (1, 2, 2.5, 5, 10):
        if v <= m * step:
            return int(m * step) if m * step >= 4 else 4
    return int(v)


def _sparkline(values, color, uid):
    w, h = 200, 40
    n = len(values)
    if n < 2 or max(values) == 0:
        return f'<svg class="spark" viewBox="0 0 {w} {h}"><path d="M0,{h - 4} L{w},{h - 4}" stroke="{color}" stroke-opacity=".35" stroke-width="2" fill="none"/></svg>'
    top = max(values)
    pts = [(i * w / (n - 1), h - 4 - v / top * (h - 10)) for i, v in enumerate(values)]
    line = _smooth_path(pts, 2, h - 2)
    return (f'<svg class="spark" viewBox="0 0 {w} {h}" preserveAspectRatio="none" aria-hidden="true">'
            f'<defs><linearGradient id="sp{uid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{color}" stop-opacity=".35"/>'
            f'<stop offset="1" stop-color="{color}" stop-opacity="0"/></linearGradient></defs>'
            f'<path d="{line} L{w},{h} L0,{h} Z" fill="url(#sp{uid})"/>'
            f'<path d="{line}" fill="none" stroke="{color}" stroke-width="2.2" vector-effect="non-scaling-stroke"/></svg>')


def _line_chart(series, labels, uid, height=250, area=True, last_label=None, width=760):
    """series: [(name, values, color)]; draws a smooth line chart with grid and labels."""
    w, h, left, right, top, bottom = width, height, 36, 12, 16, height - 26
    n = len(labels)
    vmax = _nice_max(max([max(v) if v else 0 for _, v, _ in series] + [1]))
    x = lambda i: left + (i * (w - left - right) / max(n - 1, 1))
    y = lambda v: bottom - v / vmax * (bottom - top)
    out = [f'<svg class="sx-chart" viewBox="0 0 {w} {h}" role="img" aria-label="Line chart">', "<defs>"]
    for k, (_, _, color) in enumerate(series):
        out.append(f'<linearGradient id="g{uid}{k}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{color}" stop-opacity=".42"/>'
                   f'<stop offset="1" stop-color="{color}" stop-opacity="0"/></linearGradient>')
    out.append(f'<filter id="f{uid}" x="-10%" y="-30%" width="120%" height="160%"><feGaussianBlur stdDeviation="5"/></filter></defs>')
    for t in range(5):
        v = vmax * t / 4
        yy = y(v)
        out.append(f'<line x1="{left}" x2="{w - right}" y1="{yy:.1f}" y2="{yy:.1f}" style="stroke:var(--s-chart_grid)" stroke-dasharray="3 5"/>'
                   f'<text x="{left - 8}" y="{yy + 4:.1f}" text-anchor="end" style="fill:var(--s-muted);font-size:11px">{v:g}</text>')
    step = max(1, round(n / 7))
    for i, lab in enumerate(labels):
        if (i % step == 0 and n - 1 - i >= step * .6) or i == n - 1:
            out.append(f'<text x="{x(i):.1f}" y="{h - 6}" text-anchor="middle" style="fill:var(--s-muted);font-size:11px">{lab}</text>')
    for k, (_, vals, color) in enumerate(series):
        pts = [(x(i), y(v)) for i, v in enumerate(vals)]
        path = _smooth_path(pts, top, bottom)
        if area and k == 0:
            out.append(f'<path d="{path} L{x(n - 1):.1f},{bottom} L{x(0):.1f},{bottom} Z" fill="url(#g{uid}{k})"/>')
        dash = ' stroke-dasharray="6 6"' if k > 0 else ""
        if k == 0:
            out.append(f'<path d="{path}" fill="none" stroke="{color}" stroke-width="6" opacity=".45" filter="url(#f{uid})"/>')
        out.append(f'<path d="{path}" fill="none" stroke="{color}" stroke-width="{2.8 if k == 0 else 2}"{dash}/>')
    if series and labels:
        vals, color = series[0][1], series[0][2]
        lx, ly = x(n - 1), y(vals[-1])
        out.append(f'<circle cx="{lx:.1f}" cy="{ly:.1f}" r="9" fill="{color}" opacity=".25"/>'
                   f'<circle cx="{lx:.1f}" cy="{ly:.1f}" r="4.5" fill="#fff" stroke="{color}" stroke-width="2.5"/>')
        if last_label:
            bx = min(max(lx - 40, left), w - right - 80)
            by = max(ly - 40, 0)
            out.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="80" height="26" rx="9" fill="{color}"/>'
                       f'<text x="{bx + 40:.1f}" y="{by + 17:.1f}" text-anchor="middle" style="fill:#fff;font-size:12px;font-weight:700">{last_label}</text>')
    out.append("</svg>")
    return "".join(out)


def _bar_chart(values, labels, uid, height=230):
    w, h, left, right, top, bottom = 520, height, 34, 8, 14, height - 26
    n = len(values)
    vmax = _nice_max(max(values + [1]))
    slot = (w - left - right) / max(n, 1)
    bw = min(34, slot * .56)
    best = max(range(n), key=lambda i: values[i]) if n and max(values) > 0 else -1
    out = [f'<svg class="sx-chart" viewBox="0 0 {w} {h}" role="img" aria-label="Bar chart"><defs>'
           f'<linearGradient id="b{uid}" x1="0" y1="1" x2="0" y2="0"><stop offset="0" stop-color="#6d28d9"/><stop offset="1" stop-color="#22e5ff"/></linearGradient>'
           f'<linearGradient id="bh{uid}" x1="0" y1="1" x2="0" y2="0"><stop offset="0" stop-color="#ec4899"/><stop offset="1" stop-color="#8b5cf6"/></linearGradient></defs>']
    for t in range(5):
        v = vmax * t / 4
        yy = bottom - v / vmax * (bottom - top)
        out.append(f'<line x1="{left}" x2="{w - right}" y1="{yy:.1f}" y2="{yy:.1f}" style="stroke:var(--s-chart_grid)" stroke-dasharray="3 5"/>'
                   f'<text x="{left - 8}" y="{yy + 4:.1f}" text-anchor="end" style="fill:var(--s-muted);font-size:11px">{v:g}</text>')
    for i, (v, lab) in enumerate(zip(values, labels)):
        cx = left + slot * i + slot / 2
        bh = max(v / vmax * (bottom - top), 3 if v else 0)
        fill = f"url(#bh{uid})" if i == best else f"url(#b{uid})"
        if bh:
            out.append(f'<rect x="{cx - bw / 2:.1f}" y="{bottom - bh:.1f}" width="{bw:.1f}" height="{bh:.1f}" rx="7" fill="{fill}">'
                       f'<title>{lab}: {v}</title></rect>')
        out.append(f'<text x="{cx:.1f}" y="{h - 6}" text-anchor="middle" style="fill:var(--s-muted);font-size:11px">{lab}</text>')
    out.append("</svg>")
    return "".join(out)


def _ring(pct, color, label):
    r, c = 52, 2 * _math.pi * 52
    return (f'<svg viewBox="0 0 130 130" width="130" height="130" role="img" aria-label="{label} {pct:.0f}%">'
            f'<circle cx="65" cy="65" r="{r}" fill="none" style="stroke:var(--s-ring)" stroke-width="12"/>'
            f'<circle cx="65" cy="65" r="{r}" fill="none" stroke="{color}" stroke-width="12" stroke-linecap="round" '
            f'stroke-dasharray="{c * pct / 100:.1f} {c:.1f}" transform="rotate(-90 65 65)" style="filter:drop-shadow(0 0 6px {color})"/>'
            f'<text x="65" y="66" text-anchor="middle" style="fill:var(--s-text);font-size:24px;font-weight:700">{pct:.0f}%</text>'
            f'<text x="65" y="86" text-anchor="middle" style="fill:var(--s-muted);font-size:10px;letter-spacing:1px">{label}</text></svg>')


# ------------------------------------------------------------------ shared data helpers
VERDICT_LOOK = {  # icon, colour, short tag, long name
    "scam": ("shield_alert", "#ff4d6d", "SCAM", "Scam"),
    "suspicious": ("alert", "#f5b83d", "SUSPICIOUS", "Suspicious"),
    "legitimate": ("shield_ok", "#22d39b", "SAFE", "Safe"),
}


def _safe(text):
    """Escape text for HTML shown through markdown ($ would otherwise start a maths formula)."""
    return html_lib.escape(str(text)).replace("$", "&#36;")


def _time_ago(ts):
    secs = max(0, time.time() - ts)
    if secs < 60:
        return "just now"
    for limit, size, unit in ((3600, 60, "min"), (86400, 3600, "h"), (7 * 86400, 86400, "d")):
        if secs < limit:
            return f"{int(secs // size)} {unit} ago"
    return dt.datetime.fromtimestamp(ts).strftime("%d %b %Y")


def _verdict_of(row):
    verdict = row.get("verdict") or ""
    if verdict in VERDICT_LOOK:
        return verdict
    return "scam" if row.get("label") else "legitimate"


def _terms(keywords):
    """Keyword list from a saved record (plain words, or older [word, weight] pairs)."""
    out = []
    for k in keywords or []:
        out.append(str(k[0]) if isinstance(k, (list, tuple)) and k else str(k))
    return out


def _initials(name):
    parts = [p for p in str(name).split() if p.lower() not in ("binti", "bin", "a/l", "a/p")]
    return ("".join(p[0] for p in parts[:2]) or "U").upper()


# ------------------------------------------------------------------ sidebar
SIGNED_IN_MENU = [("Dashboard", "dashboard"), ("Scan SMS", "scan"), ("History", "history"),
                  ("Model Lab", "lab"), ("Account", "account")]


def _toggle_theme():
    st.session_state["ui_theme"] = "light" if st.session_state.get("ui_theme", "dark") == "dark" else "dark"


def _toggle_sidebar():
    st.session_state["side_collapsed"] = not st.session_state.get("side_collapsed", False)


def render_sidebar(user, choice):
    collapsed = st.session_state.get("side_collapsed", False)
    theme = st.session_state.get("ui_theme", "dark")
    wrap = "sx-collapsed" if collapsed else ""
    with st.container(key="side_top", horizontal=True, vertical_alignment="center"):
        toggle_label = "Expand sidebar" if collapsed else "Collapse sidebar"
        st.button(
            toggle_label,
            key="nav_collapse",
            on_click=_toggle_sidebar,
            help=toggle_label,
        )
        ui.html(
            f'<div class="sx-brand {wrap}">{ui.LOGO}'
            '<div><b>ScamTrace</b><small>AI THREAT SHIELD</small></div></div>'
        )

    ui.html(
        f'<div class="sx-user {wrap}" title="{_safe(user["name"])}">'
        f'<span class="sx-ava">{_initials(user["name"])}</span>'
        f'<div><b>{_safe(user["name"])}</b>'
        f'<span>{_safe(user.get("email", ""))}</span></div></div>'
        f'<div class="sx-side-label {wrap}">MENU</div>'
    )

    for label, slug in SIGNED_IN_MENU:
        st.button(
            label,
            key=f"nav_{slug}",
            type="primary" if label == choice else "secondary",
            on_click=go,
            args=(label,),
            use_container_width=True,
            help=label if collapsed else None,
        )

    with st.container(key="side_bottom"):
        theme_label = "Light mode" if theme == "dark" else "Dark mode"
        st.button(theme_label, key="nav_theme", on_click=_toggle_theme, use_container_width=True,
                  help=theme_label if collapsed else None)
        if st.button("Log out", key="nav_logout", use_container_width=True, help="Log out" if collapsed else None):
            for key in ("user", "last", "nav_user", "nav_pub"):
                st.session_state.pop(key, None)
            st.rerun()


# ------------------------------------------------------------------ Dashboard
PERIODS = {"Last 7 days": 7, "Last 30 days": 30, "Last 90 days": 90, "All time": None}


def _period_rows(rows, days):
    now = time.time()
    if days is None:
        return rows, None
    cur = [r for r in rows if r["created_at"] >= now - days * 86400]
    prev = [r for r in rows if now - 2 * days * 86400 <= r["created_at"] < now - days * 86400]
    return cur, prev


def _daily(rows, start, n_days, pick=lambda r: True):
    counts = [0] * n_days
    for r in rows:
        idx = (dt.date.fromtimestamp(r["created_at"]) - start).days
        if 0 <= idx < n_days and pick(r):
            counts[idx] += 1
    return counts


def _delta(cur, prev, good_when_up=True):
    if prev is None:
        return '<span class="sx-delta flat">All time</span>'
    if prev == 0:
        return ('<span class="sx-delta flat">— <small>no earlier data</small></span>' if cur == 0
                else f'<span class="sx-delta {"up" if good_when_up else "down"}">▲ new <small>vs previous</small></span>')
    change = (cur - prev) / prev * 100
    if abs(change) < .5:
        return '<span class="sx-delta flat">● 0% <small>vs previous</small></span>'
    rising = change > 0
    cls = "up" if rising == good_when_up else "down"
    return f'<span class="sx-delta {cls}">{"▲" if rising else "▼"} {abs(change):.1f}% <small>vs previous</small></span>'


def page_dashboard(user):
    rows = auth.history(user["id"])
    head_l, head_r = st.columns([3, 1], vertical_alignment="bottom")
    with head_l:
        first = _safe(user["name"].split()[0].title())
        ui.html(_page_head("Dashboard", "Dashboard", f"Welcome back, {first}. Here is your SMS threat overview."))
    with head_r:
        period = st.selectbox("Period", list(PERIODS), index=1, key="dash_period", label_visibility="collapsed")

    if not rows:
        big = ic("scan", 'style="width:46px;height:46px"')
        ui.html(f'<div class="sx"><div class="sx-card" style="text-align:center;padding:52px 20px;margin-top:14px">'
                f'<div style="color:var(--s-violet)">{big}</div>'
                '<h3 style="margin:12px 0 6px;color:var(--s-text);font:600 1.2rem Poppins,sans-serif">No scans yet</h3>'
                '<p style="color:var(--s-muted);margin:0">Scan your first SMS and your analytics will appear here.</p></div></div>')
        _, b = st.columns([3, 1])
        b.button("Scan an SMS", key="dash_first_scan", type="primary", on_click=go, args=("Scan SMS",), use_container_width=True)
        return

    days = PERIODS[period]
    cur, prev = _period_rows(rows, days)
    today = dt.date.today()
    if days is None:
        first_day = min(dt.date.fromtimestamp(r["created_at"]) for r in rows)
        n_days = min(max((today - first_day).days + 1, 7), 120)
    else:
        n_days = days
    start = today - dt.timedelta(days=n_days - 1)
    labels = [(start + dt.timedelta(days=i)).strftime("%d %b") for i in range(n_days)]

    vcount = lambda rs, v: sum(1 for r in rs if _verdict_of(r) == v)
    total, scam, sus = len(cur), vcount(cur, "scam"), vcount(cur, "suspicious")
    safe = total - scam - sus
    p_total = None if prev is None else len(prev)
    p_scam = None if prev is None else vcount(prev, "scam")
    p_sus = None if prev is None else vcount(prev, "suspicious")
    p_safe = None if prev is None else len(prev) - p_scam - p_sus

    daily_all = _daily(cur, start, n_days)
    daily_scam = _daily(cur, start, n_days, lambda r: _verdict_of(r) == "scam")
    daily_sus = _daily(cur, start, n_days, lambda r: _verdict_of(r) == "suspicious")
    daily_safe = _daily(cur, start, n_days, lambda r: _verdict_of(r) == "legitimate")

    # ---- KPI cards
    kpis = [("mail", "#22e5ff", total, "Messages scanned", _delta(total, p_total), daily_all),
            ("shield_alert", "#ff4d6d", scam, "Scams detected", _delta(scam, p_scam, good_when_up=False), daily_scam),
            ("alert", "#f5b83d", sus, "Suspicious", _delta(sus, p_sus, good_when_up=False), daily_sus),
            ("shield_ok", "#22d39b", safe, "Safe messages", _delta(safe, p_safe), daily_safe)]
    ui.html('<div class="sx sx-grid sx-g4" style="margin-top:16px">' + "".join(
        f'<div class="sx-card sx-kpi" style="--k:{c};animation-delay:{i * 60}ms"><div class="sx-kpi-top">'
        f'<span class="tile">{ic(icon)}</span>{d}</div><div class="num">{n:,}</div><div class="lbl">{l}</div>'
        f'{_sparkline(series, c, f"k{i}")}</div>'
        for i, (icon, c, n, l, d, series) in enumerate(kpis)) + "</div>")

    # ---- hero: threats caught over time
    threats = scam + sus
    daily_threat = [a + b for a, b in zip(daily_scam, daily_sus)]
    risk = threats / total * 100 if total else 0
    p_threats = None if prev is None else p_scam + p_sus
    ui.html('<div class="sx"><div class="sx-card sx-hero" style="margin-bottom:16px"><div class="sx-hero-row"><div>'
            f'<div class="lbl">{ic("shield_alert")}Threats caught · {period.lower()}</div>'
            f'<div class="big">{threats:,}</div>{_delta(threats, p_threats, good_when_up=False)}</div>'
            f'<div class="sx-badge">{risk:.0f}% risk rate</div></div>'
            + _line_chart([("Threats", daily_threat, "#a855f7")], labels, "hero", height=230, width=1180,
                          last_label=f"Today: {daily_threat[-1]}")
            + "</div></div>")

    # ---- trend + threat mix
    if prev is not None and days:
        prev_start = start - dt.timedelta(days=n_days)
        daily_prev = _daily(prev, prev_start, n_days)
        trend_series = [("This period", daily_all, "#8b5cf6"), ("Previous", daily_prev, "#22e5ff")]
    else:
        trend_series = [("Scams", daily_scam, "#ff4d6d"), ("Safe", daily_safe, "#22d39b")]
    legend = "".join(f'<span style="--k:{c}"><i></i>{nm}</span>' for nm, _, c in trend_series)
    a, b = (scam / total * 100 if total else 0), ((scam + sus) / total * 100 if total else 0)
    pct = lambda n: f"{n / total * 100:.1f}%" if total else "0%"
    ui.html('<div class="sx sx-grid sx-g21">'
            f'<div class="sx-card">{_card_head("trend", "Scan trend", f"<span class=sx-legend>{legend}</span>")}'
            + _line_chart(trend_series, labels, "trend", height=250) + "</div>"
            f'<div class="sx-card">{_card_head("pie", "Threat mix", period)}<div class="sx-donut-wrap">'
            f'<div class="sx-donut {"" if total else "empty"}" style="--a:{a:.1f}%;--b:{b:.1f}%"><div><b>{total:,}</b><small>scans</small></div></div>'
            f'<div class="sx-lrows"><div style="--k:#ff4d6d"><i></i>Scam<span>{pct(scam)}</span><b>{scam}</b></div>'
            f'<div style="--k:#f5b83d"><i></i>Suspicious<span>{pct(sus)}</span><b>{sus}</b></div>'
            f'<div style="--k:#22d39b"><i></i>Safe<span>{pct(safe)}</span><b>{safe}</b></div></div></div></div></div>')

    # ---- weekly pattern + detection quality
    week = [0] * 7
    hours = Counter()
    for r in cur:
        stamp = dt.datetime.fromtimestamp(r["created_at"])
        week[stamp.weekday()] += 1
        hours[stamp.hour] += 1
    day_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    busiest = day_names[max(range(7), key=lambda i: week[i])] if total else "—"
    peak = dt.time(hours.most_common(1)[0][0]).strftime("%I %p").lstrip("0") if hours else "—"
    confident = sum(1 for r in cur if r["confidence"] >= .9) / total * 100 if total else 0
    scams = [r for r in cur if _verdict_of(r) == "scam"]
    typed = sum(1 for r in scams if r.get("category")) / len(scams) * 100 if scams else 0
    avg_conf = sum(r["confidence"] for r in cur) / total * 100 if total else 0
    flagged = threats / total * 100 if total else 0
    progress = [("High-confidence results (≥ 90%)", confident, "linear-gradient(90deg,#22e5ff,#8b5cf6)"),
                ("Average model confidence", avg_conf, "linear-gradient(90deg,#8b5cf6,#ec4899)"),
                ("Scams with an identified type", typed, "linear-gradient(90deg,#f5b83d,#ec4899)"),
                ("Messages flagged as risky", flagged, "linear-gradient(90deg,#ff4d6d,#f97316)")]
    prog_html = "".join(f'<div class="sx-prog" style="--g:{g}"><div class="sx-prog-h">{t}<span>{v:.0f}%</span></div>'
                        f'<div class="sx-bar"><i style="--w:{v:.1f}%"></i></div></div>' for t, v, g in progress)
    ui.html('<div class="sx sx-grid sx-g2">'
            f'<div class="sx-card">{_card_head("calendar", "Weekly pattern", f"Busiest: {busiest} · Peak hour: {peak}")}'
            + _bar_chart(week, day_names, "week") + "</div>"
            f'<div class="sx-card">{_card_head("target", "Detection quality", period)}{prog_html}</div></div>')

    # ---- keywords + categories
    cnt = Counter(k for r in cur if _verdict_of(r) != "legitimate" for k in _terms(r.get("keywords")))
    top = cnt.most_common(6)
    kw_total = sum(cnt.values()) or 1
    kw_html = "".join(f'<div class="sx-rank"><span class="n">{i + 1}</span><span class="t">{_safe(k)}</span>'
                      f'<span class="mini"><i style="--w:{n / top[0][1] * 100:.0f}%"></i></span>'
                      f'<span class="c">{n}</span><span class="p">{n / kw_total * 100:.0f}%</span></div>'
                      for i, (k, n) in enumerate(top)) or '<div class="sx-empty">No scam keywords in this period.</div>'
    cats = Counter(r.get("category") for r in scams if r.get("category")).most_common(6)
    cat_total = sum(n for _, n in cats) or 1
    cat_html = "".join(f'<div class="sx-rank" style="--g:linear-gradient(90deg,#f5b83d,#ec4899)"><span class="n">{ic("tag")}</span>'
                       f'<span class="t">{_safe(name)}</span><span class="mini"><i style="--w:{n / cats[0][1] * 100:.0f}%"></i></span>'
                       f'<span class="c">{n}</span><span class="p">{n / cat_total * 100:.0f}%</span></div>'
                       for name, n in cats) or '<div class="sx-empty">No scam categories in this period.</div>'
    ui.html('<div class="sx sx-grid sx-g2">'
            f'<div class="sx-card">{_card_head("hash", "Top scam keywords", "Words that raised the alarm")}{kw_html}</div>'
            f'<div class="sx-card">{_card_head("tag", "Scam categories", "Most common types")}{cat_html}</div></div>')

    # ---- recent scans
    recent = "".join(_scan_row(r) for r in rows[:6])
    ui.html(f'<div class="sx"><div class="sx-card">{_card_head("history", "Recent scans", "Latest 6 messages")}{recent}</div></div>')
    _, b = st.columns([3, 1])
    b.button("View all history", key="dash_history", on_click=go, args=("History",), use_container_width=True)


def _scan_row(r, full=False):
    v = _verdict_of(r)
    icon, color, tag, _ = VERDICT_LOOK[v]
    detail = r.get("category") or {"scam": "Scam (type unclear)", "suspicious": "Needs checking"}.get(v, "No threat found")
    model = f' · {_safe(r["model"])}' if r.get("model") else ""
    when = (dt.datetime.fromtimestamp(r["created_at"]).strftime("%d %b %Y, %I:%M %p") if full else _time_ago(r["created_at"]))
    style = ' style="white-space:normal;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical"' if full else ""
    return (f'<div class="sx-row" style="--k:{color}"><span class="tile">{ic(icon)}</span>'
            f'<div class="body"><div class="msgline"{style}>{_safe(r["message"])}</div>'
            f'<div class="meta">{_safe(detail)}{model} · {when}</div></div>'
            f'<span class="sx-pill" style="--k:{color}">{tag}</span><span class="conf">{r["confidence"] * 100:.0f}%</span></div>')


# ------------------------------------------------------------------ Scan SMS
SCAN_VERDICT = {"scam": ("SCAM DETECTED", "#ff4d6d", "shield_alert"),
                "suspicious": ("SUSPICIOUS — VERIFY", "#f5b83d", "alert"),
                "legitimate": ("LOOKS LEGITIMATE", "#22d39b", "shield_ok")}


# ------------------------------------------------------------------ result explanations (Scan SMS)
# Plain-language guide for each scam type: how it works, the signs to look for, and how to stay safe.
SCAM_TYPE_GUIDE = {
    "Job / Part-Time Job Scam": (
        "Scammers offer easy jobs with high pay — liking videos, rating products or 'simple online tasks'. After a few small "
        "payouts to win your trust, they ask you to pay a 'deposit' or 'top up' to unlock bigger earnings, then disappear.",
        ["Very high pay for very little work", "You must pay first to start or to withdraw earnings", "Recruiter only talks on WhatsApp or Telegram"]),
    "Banking / Account Scam": (
        "The message pretends to be from your bank and says your account is blocked, frozen or needs an update. The link leads to a "
        "fake login page that steals your username, password and TAC.",
        ["Claims your account is blocked or will be suspended", "A link to 'verify' or 'update' your details", "Asks for your login, TAC or card number"]),
    "Parcel / Delivery Scam": (
        "You are told a parcel is held, could not be delivered or needs a small customs or redelivery fee. The payment page "
        "captures your card details — often for parcels you never ordered.",
        ["A parcel you were not expecting", "A small fee to release or redeliver it", "A link instead of the courier's official app"]),
    "Prize / Lottery Scam": (
        "You are congratulated for winning cash, a phone or a lucky draw you never entered. To 'claim' the prize you must pay a "
        "processing fee or share personal and bank details.",
        ["You won something you never joined", "A fee or tax must be paid to claim it", "Pressure to claim before it 'expires'"]),
    "Investment Scam": (
        "The message promises guaranteed or very high returns in a short time — crypto, forex, gold or 'exclusive' schemes. Early "
        "'profits' are shown to make you invest more, but the money cannot be withdrawn.",
        ["Guaranteed profit or unusually high returns", "Pressure to join quickly or invite others", "Company not on the Securities Commission list"]),
    "Loan Scam": (
        "Fast, easy loans are offered with no documents and instant approval. Before the loan is released you are asked to pay "
        "'processing', 'insurance' or 'stamp duty' fees — and the loan never comes.",
        ["Instant approval without checks or documents", "Fees must be paid before you get the loan", "Lender is not licensed by KPKT or Bank Negara"]),
    "Government / Authority Impersonation": (
        "Scammers pretend to be the police, LHDN, a court or another agency and claim you are involved in a crime, unpaid tax or a "
        "legal case. Fear is used to make you pay or reveal personal details quickly.",
        ["Threat of arrest, warrant or legal action", "Demand to pay or transfer money to 'clear your name'", "Told not to tell anyone or call the agency"]),
    "Payment / Refund Scam": (
        "The message says a payment failed, you were overcharged or a refund is waiting. The link asks you to re-enter card or "
        "bank details, which are then used to take money from you.",
        ["A refund or failed payment you did not expect", "A link to 're-confirm' card details", "Urgency to act before the refund expires"]),
    "Online Shopping Scam": (
        "Fake sellers or deals offer items at very low prices, or a 'seller' asks you to pay outside the shopping platform. Once you "
        "transfer the money, the item never arrives.",
        ["Prices that are too good to be true", "Asked to pay by bank transfer outside the app", "Seller wants to chat on WhatsApp instead"]),
    "Account / Identity Verification Scam": (
        "You are asked to 'verify' your identity or account by sending an OTP, password, IC number or selfie. With these, scammers "
        "take over your accounts or open new ones in your name.",
        ["Asks you to send or reply with an OTP/TAC", "Requests IC number, password or a selfie", "Says your account will be closed if you don't verify"]),
    "Family / Friend Impersonation": (
        "Someone pretends to be a family member or friend using a 'new number' and urgently asks for money — often for an "
        "emergency, a medical bill or a payment they 'cannot make right now'.",
        ["'This is my new number'", "An urgent request to transfer money", "They avoid voice calls and only message"]),
    "Charity / Donation Scam": (
        "Fake appeals use disasters, sick children or religious causes to collect donations, usually into a personal bank account "
        "instead of a registered organisation.",
        ["Emotional story with pressure to donate now", "Money goes to a personal account", "Charity cannot be found on official registers"]),
    "Mobile / Telco Scam": (
        "The message pretends to be from your mobile provider about expiring reward points, a SIM upgrade, a free gift or a "
        "suspended line. The link steals your login, personal details or payment information.",
        ["Reward points or a gift that 'expires tonight'", "A link to 'redeem' or 'upgrade your SIM'", "Asks for personal or card details"]),
    "Debt / Fine Scam": (
        "You are told you have an unpaid bill, traffic summons or outstanding debt and must pay immediately to avoid penalties, "
        "blacklisting or legal action.",
        ["A fine or debt you do not recognise", "Threat of penalty or blacklisting", "Payment through a link instead of the official portal"]),
}

# What each warning sign means for the user (the sign names come from src/explain.py CATEGORIES)
SIGN_MEANING = {
    "Urgency": ("alert", "Creates time pressure", "It pushes you to act fast so you don't stop to check whether it is real."),
    "Reward / prize": ("tag", "Promises a reward", "Unexpected prizes, points or bonuses are bait to make you click or pay."),
    "Account / verification": ("lock", "Talks about your account", "Claims about blocked accounts or 'verification' are used to steal login details."),
    "Sensitive info request": ("lock", "Asks for private information", "No genuine organisation asks for passwords, OTP/TAC, PIN or card details by SMS."),
    "Suspicious link": ("link", "Contains a link", "Links in unexpected SMS often lead to fake websites that look real."),
    "Money / payment": ("tag", "Involves money or payment", "Requests to pay, transfer or 'claim' money are how scammers get paid."),
    "Authority impersonation": ("shield_alert", "Uses an authority's name", "Using the police, a court or a government agency creates fear and trust at the same time."),
}


def _sign_words(text, sign):
    """The actual words in the message that matched a warning sign."""
    try:
        from src.explain import CATEGORIES
    except ImportError:
        return []
    if sign == "Suspicious link":
        hosts = []
        for m in re.finditer(r"(?:https?://|www\.)\S+|\b[a-z0-9-]+\.(?:com|my|net|org|xyz|top|info|link|cc|ly|online|site|click|live|shop|vip|invalid)\b\S*", text, re.I):
            h = re.sub(r"^(https?://)?(www\.)?", "", m.group(0)).split("/")[0].rstrip(".,)")
            if h and h.lower() not in [x.lower() for x in hosts]:
                hosts.append(h)
        if hosts:
            return hosts[:3]
    rx = CATEGORIES.get(sign)
    if not rx:
        return []
    found = []
    for m in re.finditer(rx, text, re.I):
        w = m.group(0).strip()
        if w.lower() not in ("urltoken", "moneytoken") and w.lower() not in [f.lower() for f in found]:
            found.append(w)
    return found[:4]


def _confidence_level(p):
    return ("Very high" if p >= 90 else "High" if p >= 75 else "Moderate" if p >= 65 else
            "Uncertain" if p >= 35 else "Low")


def _confidence_html(r):
    p = r["p_scam"] * 100
    verdict = r["verdict"]
    level = _confidence_level(p)
    if verdict == "scam":
        meaning = (f"The model estimates a <b>{p:.0f}% chance</b> that this message is a scam — a <b>{level.lower()}</b> score. "
                   f"Anything at 65% or above is treated as a scam.")
    elif verdict == "suspicious":
        meaning = (f"At <b>{p:.0f}%</b> the model is <b>unsure</b>. Scores between 35% and 65% are too close to call, "
                   "so the message is marked Suspicious and you should verify it yourself.")
    else:
        meaning = (f"The chance of a scam is only <b>{p:.0f}%</b>, below the 35% line, so the model treats it as legitimate "
                   f"(confidence {r['confidence'] * 100:.0f}%).")
    type_line = ""
    if verdict != "legitimate" and r.get("scam_type"):
        type_line = (f'<p style="margin:12px 0 0;color:var(--s-muted);font-size:.8rem;line-height:1.55">Of that scam probability, '
                     f'<b style="color:var(--s-text)">{r["type_confidence"] * 100:.0f}%</b> points to '
                     f'<b style="color:var(--s-text)">{_safe(r["scam_type"])}</b>, so the model is '
                     f'{"very sure" if r["type_confidence"] >= .8 else "fairly sure" if r["type_confidence"] >= .5 else "not very sure"} '
                     'about the scam type.</p>')
    marker = min(max(p, 1.5), 98.5)
    return (f'<div class="sx-card">{_card_head("target", "What the score means", f"{level} · {p:.0f}%")}'
            f'<p style="margin:0 0 16px;color:var(--s-muted);font-size:.84rem;line-height:1.6">{meaning}</p>'
            '<div class="sx-scale"><div class="zones"><span style="width:35%;--k:#22d39b"></span>'
            '<span style="width:30%;--k:#f5b83d"></span><span style="width:35%;--k:#ff4d6d"></span></div>'
            f'<i class="pin" style="left:{marker:.1f}%"><b>{p:.0f}%</b></i></div>'
            '<div class="sx-scale-l"><span>Safe<br><small>0–35%</small></span><span>Suspicious<br><small>35–65%</small></span>'
            '<span>Scam<br><small>65–100%</small></span></div>'
            f'{type_line}'
            '<p style="margin:12px 0 0;color:var(--s-muted);font-size:.74rem;line-height:1.5">The score shows how sure the model is, '
            'not proof. It was trained on synthetic messages, so always verify through official channels.</p></div>')


# checks shown for a legitimate verdict: (sign name, icon, label)
_LEGIT_CHECKS = [("Suspicious link", "link", "Links"), ("Sensitive info request", "lock", "Requests for codes or passwords"),
                 ("Money / payment", "tag", "Requests for money"), ("Urgency", "alert", "Pressure or deadlines"),
                 ("Reward / prize", "tag", "Prizes or rewards"), ("Account / verification", "lock", "Account or verification"),
                 ("Authority impersonation", "shield_alert", "Authority names (police, court, LHDN ...)")]
_DONT_SHARE = re.compile(r"(do not|don't|never|jangan)\s+(share|give|kongsi|beri|dedahkan)", re.I)


def _legit_found(msg, sign):
    """Whole-word matches of a warning sign in a legitimate message (stricter than the model's own check)."""
    if sign == "Suspicious link":
        return _sign_words(msg, sign) if re.search(r"https?://|www\.|\b[a-z0-9-]+\.(?:com|my|net|org|xyz|top|ly|link|site|online)\b", msg, re.I) else []
    try:
        from src.explain import CATEGORIES
    except ImportError:
        return []
    rx = CATEGORIES.get(sign, "")
    parts = [x for x in rx.split("|") if x and x not in ("urltoken", "moneytoken")]
    if not parts:
        return []
    found = []
    for m in re.finditer(r"\b(?:" + "|".join(parts) + r")\b", msg, re.I):
        w = m.group(0)
        if w.lower() not in [f.lower() for f in found]:
            found.append(w)
    return found[:3]


def _legit_note(msg, r, sign, words):
    flags = r.get("red_flags", [])
    marks = ", ".join(f"<mark>{_safe(w)}</mark>" for w in words)
    if sign == "Suspicious link":
        risky = next((f for f in flags if f.startswith(("Look-alike link", "Shortened link", "Link uses a high-risk"))), "")
        if risky:
            return f"Found {marks}. {_safe(risky)} — check it carefully before opening."
        return f"Found {marks}. It is not shortened or a look-alike address, but only open it if you expected this message."
    if sign == "Sensitive info request" and _DONT_SHARE.search(msg):
        return f"Mentions {marks}, but tells you <b>not</b> to share it — this is how genuine OTP messages are written."
    if sign == "Sensitive info request":
        return f"Mentions {marks}. Never send these to anyone, even if the message looks genuine."
    if sign == "Money / payment":
        return f"Mentions {marks}. Pay only through the official app or website you normally use."
    if sign == "Authority impersonation":
        return f"Mentions {marks}. If it asks you to act, confirm with the agency through its official number."
    return f"Mentions {marks}. Nothing else in the message looks like a scam."


def _legit_checks_html(msg, r):
    rows, hits = [], 0
    for sign, icon, label in _LEGIT_CHECKS:
        words = _legit_found(msg, sign)
        if words:
            note, k, status = _legit_note(msg, r, sign, words), "#f5b83d", "Check"
            if sign == "Sensitive info request" and _DONT_SHARE.search(msg):
                k, status = "#22d39b", "OK"
            else:
                hits += 1
        else:
            note, k, status = "None found.", "#22d39b", "Clear"
        rows.append(f'<div class="sx-row" style="--k:{k};padding:8px 0;align-items:flex-start"><span class="tile">{ic(icon)}</span>'
                    f'<div class="body"><div class="msgline" style="white-space:normal;font-weight:600">{_safe(label)}'
                    f'<span style="float:right;font-size:.7rem;font-weight:700;color:{k}">{status}</span></div>'
                    f'<div class="meta" style="font-size:.78rem;line-height:1.55;margin-top:2px">{note}</div></div></div>')
    summary = ("All 7 checks are clear. The message reads like a normal, genuine SMS." if not hits else
               f"{7 - hits} of 7 checks are clear. The items marked <b>Check</b> are not scam signs on their own — just worth a look.")
    body = (f'<p style="margin:0 0 6px;color:var(--s-muted);font-size:.8rem;line-height:1.55">{summary}</p>' + "".join(rows))
    return (f'<div class="sx sx-grid sx-g21" style="margin-top:16px"><div class="sx-card">'
            f'{_card_head("search", "What we checked", f"{7 - hits}/7 clear")}{body}</div>{_confidence_html(r)}</div>')


def _why_flagged_html(msg, r):
    verdict = r["verdict"]
    if verdict == "legitimate":
        return _legit_checks_html(msg, r)
    reasons = []
    for sign in r.get("categories", []):
        icon, head, why = SIGN_MEANING.get(sign, ("alert", sign, ""))
        words = _sign_words(msg, sign)
        found = (" Found: " + ", ".join(f'<mark>{_safe(w)}</mark>' for w in words) + ".") if words else ""
        reasons.append((icon, head, why + found, "#f5b83d"))
    top = [t for t, _ in r.get("keywords", []) if "[" not in t][:4]
    if top and verdict != "legitimate":
        kind = (" " + _safe(re.sub(r"\s*Scam$", "", r["scam_type"]))) if r.get("scam_type") else ""
        reasons.append(("hash", "Uses typical scam wording",
                        "The words " + ", ".join(f"<mark>{_safe(t)}</mark>" for t in top) +
                        f" are common in{kind} scam messages the model learned from.", "#8b5cf6"))
    title = {"scam": "Why this is a scam", "suspicious": "Why this might be a scam"}.get(verdict, "What we checked")
    if not reasons:
        body = ('<div class="sx-empty">No common scam warning signs were found in this message. '
                'Stay careful with any links or requests for money or codes.</div>')
    else:
        body = "".join(f'<div class="sx-row" style="--k:{k};padding:10px 0;align-items:flex-start"><span class="tile">{ic(i)}</span>'
                       f'<div class="body"><div class="msgline" style="white-space:normal;font-weight:600">{_safe(h)}</div>'
                       f'<div class="meta" style="font-size:.78rem;line-height:1.55;margin-top:3px">{w}</div></div></div>'
                       for i, h, w, k in reasons)
        if verdict == "legitimate":
            body += ('<p style="margin:10px 0 0;color:var(--s-muted);font-size:.78rem">The model thinks this looks legitimate, '
                     'but these signs are worth a second look before you act.</p>')
    count = f"{len(reasons)} reason{'s' if len(reasons) != 1 else ''}" if reasons else "Nothing found"
    return (f'<div class="sx sx-grid sx-g21" style="margin-top:16px"><div class="sx-card">{_card_head("search", title, count)}{body}</div>'
            f'{_confidence_html(r)}</div>')


def _scam_type_html(r):
    if r["verdict"] == "legitimate" or not r.get("scam_type") or r["scam_type"] not in SCAM_TYPE_GUIDE:
        return ""
    name = r["scam_type"]
    how, signs = SCAM_TYPE_GUIDE[name]
    try:
        from src.explain import TYPE_ADVICE
        protect = TYPE_ADVICE.get(name, "")
    except ImportError:
        protect = ""
    signs_html = "".join(f'<li>{_safe(s)}</li>' for s in signs)
    return (f'<div class="sx"><div class="sx-card sx-type" style="margin-bottom:16px">'
            f'{_card_head("tag", "About this scam type", "Learn it so you can spot it next time")}'
            f'<div class="sx-type-name">{_safe(name)}</div>'
            '<div class="sx-grid sx-g3" style="margin:14px 0 0">'
            f'<div class="sx-type-box" style="--k:#8b5cf6"><h5>{ic("info")}How it works</h5><p>{_safe(how)}</p></div>'
            f'<div class="sx-type-box" style="--k:#f5b83d"><h5>{ic("alert")}Signs to watch for</h5><ul>{signs_html}</ul></div>'
            f'<div class="sx-type-box" style="--k:#22d39b"><h5>{ic("shield_ok")}How to protect yourself</h5><p>{_safe(protect)}</p>'
            '<p style="margin-top:8px">Lost money? Call the National Scam Response Centre on <b>997</b> and your bank immediately.</p></div>'
            '</div></div></div>')


# ------------------------------------------------------------------ message-specific safety advice (Scan SMS)
_AGENCIES = [(r"\bpdrm\b|\bpolis\b|\bpolice\b", "PDRM (the police)"), (r"\blhdn\b|\bhasil\b|income tax", "LHDN"),
             (r"mahkamah|\bcourt\b", "the court"), (r"\bjpj\b", "JPJ"), (r"bank negara|\bbnm\b", "Bank Negara Malaysia"),
             (r"\bkkm\b|\bmoh\b", "the Ministry of Health"), (r"\bkwsp\b|\bepf\b", "KWSP / EPF"), (r"\bperkeso\b|\bsocso\b", "PERKESO")]
_PHONE = re.compile(r"(?:\+?6?0)1\d[\s-]?\d{3,4}[\s-]?\d{3,4}\b|\b0[3-9][\s-]?\d{3,4}[\s-]?\d{4}\b")


def _specific_advice(msg, r):
    """Advice built from what is actually in this message: (icon, advice text, 'because' note)."""
    verdict = r["verdict"]
    flags = r.get("red_flags", [])
    signs = set(r.get("categories", []))
    text = msg.lower()
    has = lambda prefix: any(f.startswith(prefix) for f in flags)
    items = []

    if verdict == "suspicious":
        items.append(("alert", "The model is unsure about this message. Treat it as a possible scam until you have checked it "
                               "through an official channel.", "the score is in the 35–65% 'unsure' range"))

    links = _sign_words(msg, "Suspicious link")
    link_flag = next((f for f in flags if f.startswith(("Look-alike link", "Shortened link", "Link uses a high-risk"))), "")
    if links:
        host = ", ".join(f"<b>{_safe(h)}</b>" for h in links)
        why = (link_flag[:1].lower() + link_flag[1:]) if link_flag else "the message contains a link"
        if link_flag.startswith("Look-alike"):
            tip = f"Do not open {host}. It imitates a real brand but is not its official website. Open the official app or type the address yourself."
        elif link_flag.startswith("Shortened"):
            tip = f"Do not open {host}. Shortened links hide where they really go. Use the organisation's official app instead."
        elif verdict == "legitimate":
            tip = (f"Before opening {host}, make sure it is the address you expected. If in doubt, open the official app "
                   "or type the website yourself.")
            why = "the message contains a link (it is not shortened or a look-alike)"
        else:
            tip = f"Do not open {host}. If you need to check something, go to the official website or app yourself, not through this link."
        items.append(("link", tip, why))

    if has("Asks for OTP") or ("Sensitive info request" in signs and re.search(r"\b(otp|tac|pin|password|kata laluan|cvv)\b", text)):
        items.append(("lock", "Never reply with your OTP/TAC, PIN or password. No bank, telco or government agency asks for them by SMS.",
                      "the message asks for a code or password"))
    if has("Asks for IC number"):
        items.append(("lock", "Do not send your IC number, card number or bank account details — they can be used to steal your money or identity.",
                      "the message asks for personal or bank details"))
    asks_money = re.search(r"\b(pay|bayar|transfer|pindahkan|bank in|bank-in|deposit|yuran|fee|caj|top ?up|tebus dengan|claim fee)\b", text)
    if has("Asks to pay a fee") or ("Money / payment" in signs and asks_money):
        items.append(("tag", "Do not pay any fee, deposit or transfer that this message asks for. Real prizes, refunds, jobs and loans never "
                             "require you to pay first.", "the message asks for money or payment"))
    agency = next((name for rx, name in _AGENCIES if re.search(rx, text)), None)
    if agency or "Authority impersonation" in signs:
        who = agency or "the agency"
        items.append(("shield_alert", f"Do not call the number in this SMS. Contact {who} using the phone number on its official website "
                                      "to check whether this is real.", f"the message uses the name of {who}"))
    phones = list(dict.fromkeys(m.group(0).strip() for m in _PHONE.finditer(msg)))[:2]
    if phones and not (agency or "Authority impersonation" in signs):
        items.append(("alert", "Do not call or reply to " + ", ".join(f"<b>{_safe(p)}</b>" for p in phones) +
                               ". Use contact details you already know or find on the official website.", "the message gives a phone number to contact"))
    if has("Moves the conversation"):
        items.append(("alert", "Do not continue the chat on WhatsApp or Telegram. Scammers move you there so the conversation is harder to trace.",
                      "the message asks you to chat on WhatsApp/Telegram"))
    if has("Threat or pressure") or "Urgency" in signs:
        words = _sign_words(msg, "Urgency")
        said = f" (“{_safe(words[0])}”)" if words else ""
        items.append(("alert", f"Take your time. The deadline or threat{said} is there to rush you — real organisations give you time to check.",
                      "the message pressures you to act quickly"))
    if has("Secrecy request"):
        items.append(("user", "Ignore any request to keep this secret. Tell a family member or friend before you do anything.",
                      "the message tells you not to tell anyone"))
    if has("'New number'"):
        items.append(("user", "Call the person on their old, saved number before sending any money, and ask something only they would know.",
                      "the sender claims to be someone you know on a new number"))
    if "Reward / prize" in signs:
        items.append(("tag", "You cannot win a prize you never entered. Do not claim it or give details to receive it.",
                      "the message promises a prize, reward or bonus"))
    if "Account / verification" in signs and not links:
        items.append(("lock", "Check your account directly in the official app or by calling the official hotline — not through this message.",
                      "the message talks about your account or verification"))

    type_tip = ""
    if verdict == "scam" and r.get("scam_type"):
        try:
            from src.explain import TYPE_ADVICE
            type_tip = TYPE_ADVICE.get(r["scam_type"], "")
        except ImportError:
            type_tip = ""
    # skip the scam-type tip when the same point is already covered by a message-specific step above
    covered = {"Account / Identity Verification Scam": "OTP/TAC", "Prize / Lottery Scam": "prize you never entered",
               "Government / Authority Impersonation": "official website to check", "Family / Friend Impersonation": "old, saved number"}
    already = covered.get(r.get("scam_type", ""), "\x00")
    if type_tip and not any(already in t for _, t, _ in items):
        items.append(("info", _safe(type_tip), f"it matches the {r['scam_type']} pattern"))

    if verdict in ("scam", "suspicious"):
        items.append(("shield_ok", "If you already clicked, paid or shared any details, call the National Scam Response Centre on "
                                   "<b>997</b> and your bank immediately.", "scammers move stolen money very quickly"))
        if verdict == "scam":
            items.append(("trash", "Block the sender and delete the message so you don't open it by mistake later.", "the message is a scam"))
    elif not items:
        items.append(("shield_ok", "No strong warning signs were found in this message. Still, never share your OTP/TAC or passwords, even with "
                                   "someone who says they are from your bank.", "this is good practice for every message"))
    else:
        items.insert(0, ("shield_ok", "This message looks legitimate. Just one or two things are worth checking before you act:",
                         "no strong scam signs were found"))
    return items


def _advice_html(msg, r):
    items = _specific_advice(msg, r)
    colour = {"scam": "#22d39b", "suspicious": "#f5b83d"}.get(r["verdict"], "#22d39b")
    rows = "".join(
        f'<div class="sx-row" style="--k:{colour};padding:11px 0;align-items:flex-start"><span class="tile">{ic(i)}</span>'
        f'<div class="body"><div class="msgline" style="white-space:normal">{t}</div>'
        f'<div class="meta" style="margin-top:4px">Because {_safe(b)}</div></div></div>'
        for i, t, b in items)
    count = f"{len(items)} step{'s' if len(items) != 1 else ''}"
    return (f'<div class="sx"><div class="sx-card">{_card_head("shield_ok", "What you should do", "Based on this message · " + count)}'
            f'{rows}</div></div>')


def page_analyse(user):
    ui.html(_page_head("Scan SMS", "Scan SMS", "Paste a suspicious message in English or Bahasa Melayu."))
    ui.html(f'<div class="sx sx-note">{ic("info")}<div>Research prototype trained on <b>synthetic</b> (template-generated) messages. '
            'It can miss new scam wording and can flag genuine messages. Always verify through official channels — '
            'the result is guidance, not a guarantee.</div></div>')
    models = available_models()
    left, right = st.columns([2.1, 1], gap="medium")
    with left:
        with st.container(key="sxbox_scan"):
            ui.html(f'<div class="sx">{_card_head("scan", "Message to check", "Max 1000 characters")}</div>')
            text = st.text_area("Message", height=150, max_chars=1000, label_visibility="collapsed", key="scan_text",
                                placeholder="e.g. Your account has been blocked. Send your password and OTP immediately.  /  "
                                            "Akaun anda disekat. Sahkan segera di http://...")
            c_model, c_cmp = st.columns([1.3, 1], vertical_alignment="bottom")
            with c_model:
                choice = st.selectbox("Algorithm", models, format_func=model_label, key="algo",
                                      help="★ = the model selected by the evaluation (best on unseen + hand-written tests). "
                                           "See Model Lab for how each algorithm performed.")
            with c_cmp:
                compare = st.checkbox("Compare all algorithms", key="compare_all")
            run = st.button("Analyse message", type="primary", key="scan_go", use_container_width=True, icon=":material/bolt:")
    with right:
        tips = [("link", "Shortened or look-alike links"), ("lock", "Requests for OTP, TAC, PIN or password"),
                ("alert", "Pressure to act within hours"), ("tag", "Prizes, refunds or fees you did not expect")]
        ui.html('<div class="sx"><div class="sx-card" style="height:100%">'
                + _card_head("flag", "Warning signs", "")
                + "".join(f'<div class="sx-row" style="--k:#8b5cf6;padding:9px 0"><span class="tile">{ic(i if i in ICONS else "alert")}</span>'
                          f'<div class="body"><div class="msgline" style="white-space:normal">{t}</div></div></div>' for i, t in tips)
                + '<div class="sx-row" style="border:0;padding-top:12px"><div class="body"><div class="meta">Already clicked or paid? '
                  'Call the National Scam Response Centre on <b style="color:var(--s-text)">997</b> and your bank.</div></div></div>'
                + "</div></div>")

    det = get_detector(choice)
    if run:
        if not text.strip():
            st.warning("Please enter a message.")
        else:
            try:
                r = det.predict(text)
                auth.save_analysis(user["id"], text.strip(), r)
                st.session_state.last = (text.strip(), r)
                st.session_state.compare = None
                if compare:
                    rows = []
                    for n in models:
                        x = get_detector(n).predict(text)
                        rows.append({"Algorithm": model_label(n), "Verdict": x["verdict_name"], "P(scam)": f'{x["p_scam"]*100:.1f}%',
                                     "Scam category": x["scam_type"] or ("unclear" if x["label"] else "-"),
                                     "Top term": x["keywords"][0][0] if x["keywords"] else "-"})
                    st.session_state.compare = pd.DataFrame(rows)
            except ValueError as e:
                st.error(str(e))

    if "last" not in st.session_state:
        return
    msg, r = st.session_state.last
    r.setdefault("verdict", "scam" if r["label"] else "legitimate"); r.setdefault("red_flags", [])
    title, color, icon = SCAN_VERDICT.get(r["verdict"], SCAN_VERDICT["legitimate"])
    if r["verdict"] == "scam":
        kind = (f'Category: <b>{_safe(r["scam_type"])}</b> ({r["type_confidence"] * 100:.0f}% of scam probability)'
                if r["scam_type"] else "Category: <b>unclear</b> — the warning signs fit several scam types")
        sub = f'{kind} · P(scam) {r["p_scam"] * 100:.0f}% · model: {_safe(r["model"])}'
    elif r["verdict"] == "suspicious":
        sub = (f'P(scam) {r["p_scam"] * 100:.0f}% · model: {_safe(r["model"])} — the model is unsure. '
               'Treat this message with caution and verify it independently.')
    else:
        sub = f'P(scam) {r["p_scam"] * 100:.0f}% · model: {_safe(r["model"])} · The confidence score shows certainty, not a guarantee.'
    gauge = r["p_scam"] * 100 if r["verdict"] != "legitimate" else r["confidence"] * 100
    chips = "".join(f'<span class="sx-chip">{_safe(c)}</span>' for c in r.get("categories", []))
    ui.html(f'<div class="sx" style="margin-top:18px"><div class="sx-card" style="--k:{color};display:flex;gap:22px;align-items:center;'
            f'border-color:color-mix(in srgb, {color} 45%, transparent);box-shadow:0 0 40px color-mix(in srgb, {color} 18%, transparent)">'
            f'{_ring(gauge, color, "P(SCAM)" if r["verdict"] != "legitimate" else "CONFIDENCE")}'
            f'<div style="flex:1;min-width:0"><div class="sx-pill" style="--k:{color}">{ic(icon)}{title}</div>'
            f'<p style="margin:10px 0 8px;color:var(--s-muted);font-size:.86rem;line-height:1.6">{sub}</p>{chips}</div></div></div>')

    if st.session_state.get("compare") is not None:
        cmp = st.session_state.compare
        n_scam = int(cmp.Verdict.isin(["Scam"]).sum())
        ui.html(f'<div class="sx" style="margin-top:16px"><div class="sx-card">{_card_head("bars", "All algorithms on this message", f"{n_scam} of {len(cmp)} say Scam")}'
                + _table(cmp) + '<p style="margin:10px 0 0;color:var(--s-muted);font-size:.78rem">When the algorithms disagree, '
                'treat the message as suspicious and verify it.</p></div></div>')

    # ---- explain the result: why it was flagged, what the confidence means, what this scam type is
    ui.html(_why_flagged_html(msg, r) + _scam_type_html(r))

    if r["red_flags"]:
        extra = ('<p style="margin:8px 0 0;color:var(--s-muted);font-size:.78rem">The model thinks this looks legitimate, '
                 'but the rule checks found warning signs. Verify before acting.</p>') if r["verdict"] == "legitimate" else ""
        found = f"{len(r['red_flags'])} found"
        ui.html(f'<div class="sx" style="margin-top:16px"><div class="sx-card">{_card_head("flag", "Red flags found by rule checks", found)}'
                + "".join(f'<div class="sx-row" style="--k:#ff4d6d;padding:8px 0"><span class="tile">{ic("alert")}</span>'
                          f'<div class="body"><div class="msgline" style="white-space:normal">{_safe(f)}</div></div></div>' for f in r["red_flags"])
                + extra + "</div></div>")

    kw = r["keywords"]
    top_w = kw[0][1] if kw else 1
    terms = "".join(f'<div class="sx-rank"><span class="n">{i + 1}</span><span class="t">{_safe(t)}</span>'
                    f'<span class="mini"><i style="--w:{w / top_w * 100:.0f}%"></i></span><span class="p">{w:.3f}</span></div>'
                    for i, (t, w) in enumerate(kw[:8])) or '<div class="sx-empty">No single term stood out.</div>'
    types = "".join(f'<div class="sx-prog" style="--g:linear-gradient(90deg,#f5b83d,#ec4899)"><div class="sx-prog-h">{_safe(n)}<span>{p * 100:.0f}%</span></div>'
                    f'<div class="sx-bar"><i style="--w:{p * 100:.1f}%"></i></div></div>' for n, p in r.get("top_types") or [])
    ui.html('<div class="sx sx-grid sx-g21" style="margin-top:16px">'
            f'<div class="sx-card">{_card_head("search", "Message with highlighted keywords", "Highlighted = raised the alarm")}'
            f'<div style="padding:14px 16px;border-radius:14px;background:var(--s-field);border:1px solid var(--s-line);line-height:1.8;'
            f'color:var(--s-text);font-size:.9rem">{det.highlight_html(msg, r["keywords"])}</div>'
            + (f'<div style="margin-top:18px">{_card_head("tag", "Most likely scam categories", "")}{types}</div>' if types else "")
            + f'</div><div class="sx-card">{_card_head("hash", "Most influential terms", "Model weight")}{terms}</div></div>')

    # safety advice built from what is actually in this message (links, codes, payments, names, deadlines ...)
    ui.html(_advice_html(msg, r))


# ------------------------------------------------------------------ History
def page_history(user):
    rows = auth.history(user["id"])
    ui.html(_page_head("History", "History", "Every scan, private to your account."))
    if not rows:
        big = ic("history", 'style="width:44px;height:44px"')
        ui.html(f'<div class="sx"><div class="sx-card" style="text-align:center;padding:46px 20px;margin-top:14px">'
                f'<div style="color:var(--s-violet)">{big}</div>'
                '<h3 style="margin:12px 0 6px;color:var(--s-text);font:600 1.15rem Poppins,sans-serif">Your history is empty</h3>'
                '<p style="color:var(--s-muted);margin:0">Messages you scan will be listed here.</p></div></div>')
        return

    counts = Counter(_verdict_of(r) for r in rows)
    ui.html('<div class="sx" style="display:flex;gap:8px;flex-wrap:wrap;margin:12px 0 14px">'
            f'<span class="sx-pill" style="--k:#8b5cf6">{len(rows)} scans</span>'
            + "".join(f'<span class="sx-pill" style="--k:{VERDICT_LOOK[v][1]}">{counts.get(v, 0)} {VERDICT_LOOK[v][3].lower()}</span>'
                      for v in ("scam", "suspicious", "legitimate")) + "</div>")

    with st.container(key="sxbox_histbar"):
        c_q, c_f, c_x = st.columns([2.2, 1.2, 1], vertical_alignment="bottom")
        q = c_q.text_input("Search messages", placeholder="Search by word, category or model…", key="hist_q")
        filt = c_f.selectbox("Show", ["All results", "Scam", "Suspicious", "Safe"], key="hist_f")
        with c_x:
            if st.session_state.get("hist_confirm"):
                a, b = st.columns(2)
                if a.button("Delete all", key="hist_yes", type="primary", use_container_width=True):
                    auth.clear_history(user["id"])
                    st.session_state.pop("hist_confirm", None)
                    st.rerun()
                if b.button("Cancel", key="hist_no", use_container_width=True):
                    st.session_state.pop("hist_confirm", None)
                    st.rerun()
            elif st.button("Clear history", key="hist_clear", use_container_width=True, icon=":material/delete:"):
                st.session_state["hist_confirm"] = True
                st.rerun()
        if st.session_state.get("hist_confirm"):
            st.warning("This deletes every saved scan in your account. This cannot be undone.")

    wanted = {"Scam": "scam", "Suspicious": "suspicious", "Safe": "legitimate"}.get(filt)
    ql = (q or "").strip().lower()
    shown = [r for r in rows if (not wanted or _verdict_of(r) == wanted)
             and (not ql or ql in str(r["message"]).lower() or ql in str(r.get("category") or "").lower()
                  or ql in str(r.get("model") or "").lower())]
    limit = st.session_state.get("hist_n", 20)
    ui.html(f'<div class="sx" style="margin:16px 0 8px;color:var(--s-muted);font-size:.8rem">Showing {min(limit, len(shown))} of {len(shown)} matching scans</div>')
    if not shown:
        ui.html('<div class="sx"><div class="sx-card"><div class="sx-empty">No scans match your search.</div></div></div>')
        return
    for r in shown[:limit]:
        with st.container(key=f"sxbox_hist_{r['id']}"):
            c1, c2 = st.columns([14, 1], vertical_alignment="center")
            c1.markdown(f'<div class="sx">{_scan_row(r, full=True)}</div>', unsafe_allow_html=True)
            c2.button("Delete", key=f"hist_del_{r['id']}", help="Delete this scan", icon=":material/delete:",
                      on_click=auth.delete_record, args=(user["id"], r["id"]))
    if len(shown) > limit:
        _, b, _ = st.columns([2, 1, 2])
        if b.button("Show more", key="hist_more", use_container_width=True):
            st.session_state["hist_n"] = limit + 20
            st.rerun()


# ------------------------------------------------------------------ Model Lab
# ================================================================== MODEL LAB
# This page shows how the model was trained, tested and chosen.
# It only READS saved result files (CSV and PNG in the reports folder) that were made
# when the models were trained. Nothing is re-trained when the page opens.
#
# Page order (top to bottom):
#   1. In simple words        -> 4 easy scores of the deployed model
#   2. How it was tested      -> the 4 test sets explained like 4 exams
#   3. Which algorithm is best? + scores with 95% range
#   4. Results by message type
#   5. Results on every test set (two-stage table)
#   6. Evaluation charts (4 tabs, each with "How to read this")
#   7. Detailed reports (glossary + raw tables, closed by default)
# ==================================================================

# The 4 test sets: (name, colour, short meaning, explanation)
LAB_TESTS = [("Seen templates", "#7c86a8", "Practice questions", "Built from the same templates the model learned, so it always scores 100%. Not used to judge the model."),
             ("Unseen templates", "#22e5ff", "New question style", "25,500 messages from templates the model never saw. A strict test."),
             ("Hand-written external", "#8b5cf6", "Questions from someone else", "57 messages written by hand, not generated."),
             ("Real messages", "#ec4899", "Real SMS", "222 real scam and normal messages.")]
# Glossary: (word, simple meaning)
LAB_TERMS = [("Accuracy", "Out of all messages, how many got the exact right answer (Legitimate or the correct scam type, 15 choices)."),
             ("Binary accuracy", "Only asks: scam or not scam? Ignores the scam type, so the number is higher."),
             ("Scam recall", "Of all scams, how many the model caught. Higher is better."),
             ("False alarm rate", "Of all normal messages, how many were wrongly called a scam. Lower is better."),
             ("Precision", "When the model says 'scam', how often it is right."),
             ("F1 / Macro-F1", "One balanced mark that combines recall and precision. Macro = averaged over all 15 classes, each counted equally."),
             ("Category accuracy / top-3", "For scams it caught: did it name the right type? Top-3 = the right type is in its first 3 guesses."),
             ("95% CI", "The likely range of the true score. Small test sets give wider ranges."),
             ("Selection score", "Average of Macro-F1 on unseen templates and on the hand-written test. The algorithm with the highest score is deployed.")]
# Charts: (image file, tab name, how to read it)
LAB_CHARTS = [("confusion_matrices.png", "Confusion matrix",
               "Rows are the real type, columns are what the model predicted. The dark diagonal shows correct answers; "
               "numbers off the diagonal show which types get mixed up."),
              ("model_comparison.png", "Accuracy by test set",
               "One group of bars per algorithm, one colour per test. Taller is better. Ignore the 'seen' bar (always 100%)."),
              ("confidence_analysis.png", "Confidence score analysis",
               "Blue = correct, red = wrong, by how confident the model was. High-confidence answers are almost always correct, "
               "which is why low-confidence messages are shown as Suspicious."),
              ("reliability_diagram.png", "Calibration",
               "Checks whether the confidence is honest: when the model says 80%, is it right about 80% of the time? "
               "Closer to the diagonal line is better.")]
# Raw tables: (csv file, title, what it shows)
LAB_REPORTS = [("model_comparison.csv", "All metrics for all models",
                "Every score for every algorithm. Column names end with the test set: _unseen, _external (hand-written) or _real. 0.85 = 85%."),
               ("per_class_report_unseen.csv", "Per-category results on unseen templates",
                "Precision, recall and F1 for each of the 15 classes. Support = number of test messages of that type."),
               ("grouped_cv_results.csv", "5-fold cross-validation",
                "The model was trained and tested 5 times on different splits, to check the results are stable."),
               ("deployed_model_external.csv", "Deployed (refit) models on the hand-written test",
                "The final models, retrained on all data, as used in the app. Refit seconds = training time."),
               ("deployed_external_predictions.csv", "Hand-written test: every prediction",
                "One row per message: the real type, the model's guess, the scam probability (p_scam) and whether it was correct.")]


def _lab_dots(v):
    """Ten small dots, coloured to show "how many out of 10". Example: 0.93 -> 9 coloured dots."""
    n = int(round(v * 10))
    return ('<div style="display:flex;gap:4px;margin:10px 0 6px">' + "".join(
        f'<i style="width:12px;height:12px;border-radius:50%;background:{"var(--k)" if j < n else "var(--s-line)"}"></i>' for j in range(10)) + "</div>")


def _lab_read(text):
    """Small grey box that starts with "How to read this:"."""
    return (f'<div style="display:flex;gap:8px;margin:10px 0 0;padding:10px 12px;border-radius:12px;background:var(--s-line);'
            f'color:var(--s-muted);font-size:.8rem;line-height:1.55">{ic("info")}<div><b style="color:var(--s-text)">How to read this:</b> '
            f'{_safe(text)}</div></div>')


def _lab_summary_html(m, best, ts):
    """Section 1 + 2. Report card of the deployed model, using the hand-written test
    (messages the model had never seen), then the 4 test sets."""
    # find the "Hand-written external" row in the two-stage results file
    hand = None
    if ts is not None:
        hit = ts[ts.test_set.str.startswith("Hand-written")]
        hand = hit.iloc[0] if len(hit) else None
    n_alg = len(m) if m is not None else 1
    head = (f"We trained <b>{n_alg} algorithms</b> on the same data and <b>{_safe(best)}</b> scored best, "
            "so it is the model used in Scan SMS.")
    tiles = ""
    if hand is not None:
        # each tile: (icon, colour, title, score 0-1, sentence)
        spec = [("shield_ok", "#22d39b", "Catches scams", hand.stage1_scam_recall, "About <b>{n} of every 10</b> scams are caught."),
                ("target", "#22e5ff", "Scam or not — correct", hand.stage1_binary_accuracy, "Correct for about <b>{n} of every 10</b> messages."),
                ("tag", "#8b5cf6", "Names the scam type", hand.stage2_category_accuracy, "Names the right type for about <b>{n} of every 10</b> scams."),
                ("flag", "#ec4899", "Top-3 scam type", hand.stage2_top3_accuracy, "The right type is in its first 3 guesses <b>{n} of every 10</b> times.")]
        tiles = '<div class="sx-grid sx-g4" style="margin:0">' + "".join(
            f'<div class="sx-type-box" style="--k:{k}"><h5>{ic(i)}{t}</h5>'
            f'<div style="font:700 1.5rem Poppins,sans-serif;color:var(--s-text)">{v * 100:.0f}%</div>'
            f'{_lab_dots(v)}<p>{x.format(n=int(round(v * 10)))}</p></div>' for i, k, t, v, x in spec) + "</div>"
        tiles += (f'<p style="margin:12px 0 0;color:var(--s-muted);font-size:.78rem">Results on the hand-written test: '
                  f'{int(hand.messages)} messages the model had never seen. '
                  f'False alarms (normal messages called a scam): <b style="color:var(--s-text)">{hand.stage1_false_alarm_rate * 100:.0f}%</b>.</p>')
    tests = "".join(f'<div class="sx-type-box" style="--k:{k}"><h5>{ic("info")}{_safe(t)}</h5>'
                    f'<p><b style="color:var(--s-text)">{_safe(a)}</b><br>{_safe(d)}</p></div>' for t, k, a, d in LAB_TESTS)
    return ('<div class="sx"><div class="sx-card sx-type" style="margin-bottom:16px">'
            f'{_card_head("info", "In simple words", "Start here")}'
            f'<p style="margin:0 0 14px;color:var(--s-text);font-size:.9rem;line-height:1.6">{head}</p>{tiles}</div>'
            '<div class="sx-card sx-type" style="margin-bottom:16px">'
            f'{_card_head("search", "How the model was tested", "4 test sets, like 4 exams")}'
            f'<div class="sx-grid sx-g4" style="margin:0">{tests}</div></div></div>')


def _lab_algorithms_html(m, best):
    """Section 3 (left). Compare the 3 algorithms. Highest selection score first; it is the deployed one."""
    rows = []
    for _, rr in m.sort_values("selection_score", ascending=False).iterrows():
        star = ' <span class="sx-pill" style="--k:#22e5ff;margin-left:6px">★ deployed</span>' if rr.model == best else ""
        parts = [("Unseen templates", rr.get("f1_unseen_templates"), "linear-gradient(90deg,#22e5ff,#8b5cf6)"),
                 ("Hand-written test", rr.get("macro_f1_external"), "linear-gradient(90deg,#8b5cf6,#ec4899)")]
        inner = "".join(f'<div class="sx-prog" style="--g:{g};margin-bottom:8px"><div class="sx-prog-h"><span>{t}</span><span>{v * 100:.1f}%</span></div>'
                        f'<div class="sx-bar"><i style="--w:{v * 100:.1f}%"></i></div></div>' for t, v, g in parts if pd.notna(v))
        rows.append(f'<div style="padding:12px 0;border-bottom:1px solid var(--s-line)"><div style="font-weight:600;margin-bottom:8px;color:var(--s-text)">'
                    f'{_safe(rr.model)}{star}<span style="float:right;color:var(--s-muted);font-weight:400;font-size:.78rem">'
                    f'selection score <b style="color:var(--s-text)">{rr.get("selection_score", 0) * 100:.1f}%</b></span></div>{inner}</div>')
    return (f'<div class="sx-card">{_card_head("bars", "Which algorithm is best?", "Macro-F1 · higher is better")}{"".join(rows)}'
            + _lab_read("Each algorithm gets two marks (Macro-F1). Their average is the selection score; the highest one is deployed.") + "</div>")


def _lab_ci_html():
    """Section 3 (right). Deployed model on the hand-written test, with the 95% confidence range."""
    f = C.REPORT_DIR / "external_bootstrap_ci.csv"
    if not f.exists():
        return "<div></div>"
    ci = pd.read_csv(f)
    # friendlier names for the metric column
    nice = {"accuracy": "Accuracy (15 classes)", "binary_accuracy": "Scam or not — correct", "scam_recall": "Scams caught (recall)",
            "false_alarm_rate": "False alarms", "macro_f1": "Macro-F1"}
    rows = "".join(
        f'<div class="sx-prog" style="--g:linear-gradient(90deg,#22e5ff,#8b5cf6)"><div class="sx-prog-h">{_safe(nice.get(x.metric, str(x.metric)))}'
        f'<span>{x.value * 100:.1f}% <small style="opacity:.75">(range {x.ci95_low * 100:.0f}–{x.ci95_high * 100:.0f}%)</small></span></div>'
        f'<div class="sx-bar"><i style="--w:{x.value * 100:.1f}%"></i></div></div>' for x in ci.itertuples())
    return (f'<div class="sx-card">{_card_head("target", "Deployed model on the hand-written test", "with 95% range")}{rows}'
            + _lab_read("The bar is the score. The range in brackets is where the true score is likely to be (95% confidence interval).") + "</div>")


def _lab_types_html():
    """Section 4. For each message type: how many hand-written test messages were named correctly (e.g. 3/3)."""
    f = C.REPORT_DIR / "deployed_external_predictions.csv"
    if not f.exists():
        return ""
    d = pd.read_csv(f)
    # count correct answers per real type: sum = correct, count = total
    g = d.groupby("true").correct.agg(["sum", "count"]).reset_index()
    g["rate"] = g["sum"] / g["count"]
    g = g.sort_values(["rate", "true"], ascending=[False, True])
    items = []
    for x in g.itertuples():
        dots = "".join(f'<i style="width:11px;height:11px;border-radius:50%;background:{"#22d39b" if j < x.sum else "var(--s-line)"}"></i>'
                       for j in range(min(int(x.count), 15)))
        items.append(f'<div style="display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid var(--s-line)">'
                     f'<span style="flex:1;color:var(--s-text);font-size:.83rem">{_safe(x.true)}</span>'
                     f'<span style="display:flex;gap:3px;flex-wrap:wrap;max-width:200px">{dots}</span>'
                     f'<b style="width:44px;text-align:right;color:var(--s-text);font-size:.83rem">{int(x.sum)}/{int(x.count)}</b></div>')
    half = (len(items) + 1) // 2      # split the list into two columns
    return ('<div class="sx"><div class="sx-card" style="margin:16px 0">'
            f'{_card_head("tag", "Results by message type", "Hand-written test · deployed model")}'
            f'<div class="sx-grid sx-g2" style="margin:0;gap:0 28px"><div>{"".join(items[:half])}</div><div>{"".join(items[half:])}</div></div>'
            + _lab_read("Each dot is one test message of that type. Green = the model named the type correctly.") + "</div></div>")


def page_evaluation(_user):
    """Model Lab page: builds sections 1-7 in order."""
    ui.html(_page_head("Model Lab", "Model Lab", "How ScamTrace's model was trained, tested and chosen."))
    ui.html(f'<div class="sx sx-note">{ic("info")}<div><b>15 classes</b> (Legitimate + 14 scam types). <b>3 algorithms</b> '
            '(Naive Bayes, SVM, Random Forest) were trained on the same TF-IDF features and data split. '
            f'<b>Selection rule:</b> {_safe(C.SELECTION_RULE)}. The selected model is then retrained on all data for the app.</div></div>')
    # load the saved results
    R = C.REPORT_DIR                                     # reports folder
    m = pd.read_csv(C.METRICS_CSV) if C.METRICS_CSV.exists() else None
    best = best_model_name()                             # name of the deployed model, e.g. "SVM"
    ts = pd.read_csv(R / "two_stage_summary.csv") if (R / "two_stage_summary.csv").exists() else None

    # 1 + 2. simple summary and the 4 test sets
    ui.html(_lab_summary_html(m, best, ts))
    # 3. algorithm comparison (left) and 95% ranges (right)
    if m is not None and len(m):
        ui.html(f'<div class="sx sx-grid sx-g2">{_lab_algorithms_html(m, best)}{_lab_ci_html()}</div>')
    # 4. results by message type
    ui.html(_lab_types_html())

    # 5. two-stage table: step 1 = scam or not, step 2 = which scam type
    if ts is not None:
        names = {"test_set": "Test set", "messages": "Messages", "stage1_binary_accuracy": "Scam or not — correct",
                 "stage1_scam_recall": "Scams caught", "stage1_false_alarm_rate": "False alarms",
                 "stage2_category_accuracy": "Type correct", "stage2_top3_accuracy": "Type in top 3",
                 "overall_15class_accuracy": "Fully correct (15 classes)"}
        t2 = ts[[c for c in names if c in ts.columns]].rename(columns=names)
        pcols = [c for c in t2.columns if t2[c].dtype.kind == "f"]
        ui.html(f'<div class="sx"><div class="sx-card" style="margin-bottom:16px">{_card_head("trend", "Results on every test set", "Deployed model")}'
                + _table(t2, numeric_pct=pcols)
                + _lab_read("Step 1: is it a scam or not? Step 2: if it is a scam, which type? "
                            "'Fully correct' means both steps were right.") + "</div></div>")

    # 6. evaluation charts, one tab each (only charts whose image file exists)
    figs = [(f, t, h) for f, t, h in LAB_CHARTS if (C.FIG_DIR / f).exists()]
    if figs:
        with st.container(key="sxbox_figs"):
            ui.html(f'<div class="sx">{_card_head("pie", "Evaluation charts", "Click a tab")}</div>')
            tabs = st.tabs([t for _, t, _ in figs])
            for tab, (f, t, h) in zip(tabs, figs):
                with tab:
                    ui.html(f'<div class="sx">{_lab_read(h)}</div>')
                    st.image(str(C.FIG_DIR / f))

    # 7. detailed reports for the FYP report: glossary + raw tables (closed expanders)
    ui.html('<div class="sx" style="margin:20px 0 8px;font-weight:600;color:var(--s-text)">Detailed reports '
            '<span style="font-weight:400;color:var(--s-muted);font-size:.8rem">· raw numbers for the FYP report</span></div>')
    with st.expander("What the words mean (glossary)"):
        ui.html('<div class="sx">' + "".join(
            f'<div style="padding:8px 0;border-bottom:1px solid var(--s-line)"><b style="color:var(--s-text)">{_safe(t)}</b>'
            f'<div style="color:var(--s-muted);font-size:.8rem;line-height:1.55;margin-top:2px">{_safe(d)}</div></div>' for t, d in LAB_TERMS) + "</div>")
    for f, cap, desc in LAB_REPORTS:
        path = C.METRICS_CSV if f == "model_comparison.csv" else R / f
        if path.exists():
            with st.expander(cap):
                ui.html(f'<div class="sx"><p style="margin:0 0 10px;color:var(--s-muted);font-size:.8rem">{_safe(desc)}</p></div>')
                df = pd.read_csv(path).round(3).rename(columns={"Unnamed: 0": ""})
                st.markdown(_table(df), unsafe_allow_html=True)


# ------------------------------------------------------------------ Account
def page_account(user):
    ui.html(_page_head("Account", "Account", "Your profile, security and appearance."))
    rows = auth.history(user["id"])
    scams = sum(1 for r in rows if _verdict_of(r) == "scam")
    last = _time_ago(rows[0]["created_at"]) if rows else "never"
    left, right = st.columns([1, 1.35], gap="medium")
    with left:
        ui.html(f'<div class="sx"><div class="sx-card" style="text-align:center;padding:28px 22px">'
                f'<div class="sx-ava" style="width:78px;height:78px;border-radius:24px;font-size:1.6rem;margin:0 auto 14px">{_initials(user["name"])}</div>'
                f'<div style="font-weight:700;font-size:1.08rem;color:var(--s-text)">{_safe(user["name"])}</div>'
                f'<div style="color:var(--s-muted);font-size:.84rem;margin-top:2px">{_safe(user.get("email", ""))}</div>'
                '<div class="sx-grid sx-g3" style="margin:22px 0 0;gap:10px">'
                + "".join(f'<div style="padding:12px 6px;border-radius:14px;background:var(--s-hover);border:1px solid var(--s-line)">'
                          f'<div style="font-weight:700;color:var(--s-text);font-size:1.05rem">{v}</div>'
                          f'<div style="color:var(--s-muted);font-size:.7rem">{l}</div></div>'
                          for v, l in ((len(rows), "Scans"), (scams, "Scams caught"), (last, "Last scan")))
                + "</div></div></div>")
        with st.container(key="sxbox_theme"):
            theme = st.session_state.get("ui_theme", "dark")
            ui.html(f'<div class="sx">{_card_head("sun" if theme == "dark" else "moon", "Appearance", "Dark mode" if theme == "dark" else "Light mode")}'
                    '<p style="margin:0 0 12px;color:var(--s-muted);font-size:.82rem">Switch between light and dark mode for the signed-in pages. '
                    'You can also use the button at the bottom of the sidebar.</p></div>')
            st.button("Switch to light mode" if theme == "dark" else "Switch to dark mode", key="acct_theme",
                      on_click=_toggle_theme, use_container_width=True)
    with right:
        with st.container(key="sxbox_pw"):
            ui.html(f'<div class="sx">{_card_head("lock", "Change password", "At least 8 characters")}</div>')
            with st.form("change_password_form"):
                current = st.text_input("Current password", type="password", key="cp_old")
                new_password = st.text_input("New password", type="password", key="cp_new", help="At least 8 characters")
                confirm = st.text_input("Confirm new password", type="password", key="cp_new2")
                submitted = st.form_submit_button("Update password", type="primary", use_container_width=True)
            if submitted:
                if new_password != confirm:
                    st.error("The two new passwords do not match.")
                else:
                    try:
                        auth.change_password(user["id"], current, new_password)
                        st.success("Your password has been changed.")
                    except ValueError as error:
                        st.error(str(error))
            st.caption("Forgot your current password? Log out and use **Forgot Password?** on the login page "
                       "to get a reset code by email.")


def page_scam_guide(_user=None):
    ui.header(
        "Scam Guide",
        "Learn the warning signs of suspicious SMS before you reply or tap a link.",
    )

    signals = [
        (
            "⏱️", "Urgency",
            "Akaun anda akan disekat dalam 24 jam. Sahkan segera.",
            "Pause and check the claim through the organisation’s official app or website.",
        ),
        (
            "🎁", "Reward or prize",
            "Tahniah! Anda menang hadiah. Bayar yuran untuk tuntut hadiah.",
            "Verify the promotion through the organiser’s official channel before paying.",
        ),
        (
            "🔐", "Account verification",
            "Akses akaun digantung. Sahkan maklumat anda sekarang.",
            "Open the official app directly to check your account status.",
        ),
        (
            "🔑", "Sensitive information",
            "Balas SMS ini dengan kod OTP anda untuk pengesahan.",
            "Keep your OTP, TAC, PIN and password private.",
        ),
        (
            "🔗", "Suspicious link",
            "Bungkusan anda ditahan. Klik pautan untuk kemas kini alamat.",
            "Check the delivery status in the courier’s official tracking app or website.",
        ),
        (
            "💸", "Unexpected payment",
            "Bayar RM10 sekarang untuk lepaskan bungkusan anda.",
            "Verify any fee with the company through its official contact details.",
        ),
        (
            "🏛️", "Impersonation",
            "Ini notis rasmi. Hubungi nombor ini untuk elak tindakan.",
            "Find the organisation’s official number independently to verify the notice.",
        ),
    ]

    ui.html(
        '<div class="grid g3">'
        + "".join(
            f'<div class="card"><div class="ic">{icon}</div>'
            f'<h4>{title}</h4>'
            f'<p><b>Example SMS</b><br>{example}</p>'
            f'<p><b>What to do</b><br>{action}</p></div>'
            for icon, title, example, action in signals
        )
        + '</div>'
    )


PAGES = {
    "Home": page_home,
    "Scan SMS": page_analyse,
    "Dashboard": page_dashboard,
    "History": page_history,
    "Model Lab": page_evaluation,
    "Scam Guide": page_scam_guide,
    "Account": page_account,
}

user = st.session_state.get("user")

if user:
    # ---------- signed-in interface: new sidebar (Home and Scam Guide are public pages only)
    choice = st.session_state.get("nav_user", "Dashboard")
    if choice not in dict(SIGNED_IN_MENU):
        choice = "Dashboard"
    ui.html(shell_css())
    with st.sidebar:
        render_sidebar(user, choice)
    PAGES[choice](user)
else:
    # ---------- public interface (unchanged)
    nav_key = "nav_pub"
    menu = {"Home": "⌂", "Scam Guide": "ⓘ", "Access Portal": "⇥"}
    choice = st.session_state.get(nav_key, "Home")
    if choice not in menu:
        choice = "Home"

    with st.sidebar:
        ui.html(
            f'<div class="brand">{ui.LOGO}<div>'
            '<span style="font-size:1.3rem;">ScamTrace</span>'
            '<small>AI THREAT SHIELD</small></div></div>'
        )
        for page, icon in menu.items():
            st.button(
                f"{icon}  {page}",
                key=f"sidebar_{page}",
                type="primary" if page == choice else "secondary",
                use_container_width=True,
                on_click=go,
                args=(page,),
            )

    if choice in ("Home", "Scam Guide"):
        PAGES[choice]()
    else:
        auth_page()
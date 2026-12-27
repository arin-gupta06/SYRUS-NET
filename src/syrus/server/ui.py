"""Local operator dashboard for SYRUS-NET — Network Command HUD.

The browser never receives the admin token. It exchanges the token for an HttpOnly
session cookie and a CSRF token held only in page memory. State-changing requests
authenticated by cookie must include the CSRF token.
"""
from __future__ import annotations

import hashlib
import secrets
import time
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse

SESSION_COOKIE = "syrus_session"
SESSION_TTL_S = 12 * 3600
_SESSIONS: dict[str, dict[str, Any]] = {}


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def create_session() -> tuple[str, str]:
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    _SESSIONS[_hash(sid)] = {"csrf": csrf, "expires_at": time.time() + SESSION_TTL_S}
    return sid, csrf


def lookup_session(sid: str) -> dict[str, Any] | None:
    key = _hash(sid)
    session = _SESSIONS.get(key)
    if session is None:
        return None
    if session["expires_at"] < time.time():
        _SESSIONS.pop(key, None)
        return None
    return session


def clear_session(sid: str) -> None:
    _SESSIONS.pop(_hash(sid), None)


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SYRUS-NET · Network Command</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpath d='M16 2L6 12l10 5 10-5L16 2zM6 20l10 10 10-10-10-5-10 5z' fill='none' stroke='%237dd3fc' stroke-width='2'/%3E%3C/svg%3E">
<style>
:root{
  color-scheme:dark;
  --bg:#040407;
  --surface:#0c0c11;
  --surface-2:#13131a;
  --line:rgba(255,255,255,0.08);
  --line-strong:rgba(255,255,255,0.16);
  --text:#f4f4f5;
  --sub:#a1a1aa;
  --muted:#71717a;
  --accent:#ff4d42;
  --accent-soft:rgba(255,77,66,0.22);
  --accent-glow:rgba(255,69,58,0.14);
  --ok:#34d399;
  --warn:#f59e0b;
  --bad:#f43f5e;
  --violet:#a78bfa;
  --cyan:#7dd3fc;
}
body.theme-cyan{
  --accent:#38bdf8;
  --accent-soft:rgba(56,189,248,0.22);
  --accent-glow:rgba(56,189,248,0.14);
}
*{box-sizing:border-box}
html,body{height:100%;margin:0;background:radial-gradient(ellipse 62% 56% at 50% 44%,var(--accent-glow) 0%,#08060a 48%,#030305 100%);color:var(--text);font:13.5px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","Inter",system-ui,sans-serif;overflow-x:hidden;-webkit-font-smoothing:antialiased;transition:background .35s ease}
.hidden{display:none!important}

/* Login */
#loginWrap{min-height:100vh;display:grid;place-items:center;padding:24px}
.login-card{width:100%;max-width:390px;background:rgba(16,16,19,0.85);backdrop-filter:blur(24px);border:1px solid var(--line-strong);border-radius:16px;padding:30px;box-shadow:0 24px 64px rgba(0,0,0,0.6)}
.login-card h2{margin:0 0 4px;font-size:16px;font-weight:600;color:var(--text);letter-spacing:-0.01em}
.login-card label{display:grid;gap:8px;margin:20px 0 16px;color:var(--sub);font-size:12px;font-weight:500}

/* Controls */
button,input,select{font:inherit;background:var(--surface-2);color:var(--text);border:1px solid var(--line);border-radius:9px;padding:8px 12px;transition:border-color .15s,background .15s,color .15s,opacity .15s}
button{cursor:pointer;background:rgba(255,255,255,0.04);font-size:12px;font-weight:500;color:#e4e4e7}
button:hover{background:rgba(255,255,255,0.09);border-color:var(--line-strong)}
button.primary{background:#f4f4f5;color:#09090b;border-color:#f4f4f5;font-weight:600}
button.primary:hover{background:#ffffff;border-color:#ffffff}
button.danger{background:rgba(244,63,94,0.1);color:#fda4af;border-color:rgba(244,63,94,0.25)}
button.danger:hover{background:rgba(244,63,94,0.2);border-color:rgba(244,63,94,0.45)}
button.icon-btn{width:34px;height:34px;padding:0;display:grid;place-items:center;border-radius:999px;background:transparent;border:1px solid transparent;color:var(--sub)}
button.icon-btn:hover{background:rgba(255,255,255,0.07);color:var(--text)}
button.icon-btn.active{background:rgba(255,255,255,0.12);color:#ffffff;border-color:var(--line-strong)}

/* App Shell */
#hud{min-height:100vh;display:grid;grid-template-rows:58px 1fr auto auto;padding:0 28px 18px;gap:12px;max-width:1440px;margin:0 auto}
header.topbar{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px}
.brand-sep{display:none}
.brand-title{font-size:14px;font-weight:600;letter-spacing:-0.01em;color:#fafafa;line-height:1.1}
.brand-sub{font-size:11px;color:var(--muted);font-weight:400;margin-top:1px}
.top-meta{display:flex;align-items:center;gap:14px;font-size:12px;color:var(--sub)}
.top-status{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:#d4d4d8}
.top-divider{width:1px;height:14px;background:var(--line)}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block;background:var(--ok);flex-shrink:0}
.dot.warn{background:var(--warn)}
.dot.bad{background:var(--bad)}
.dot.violet{background:var(--violet)}
.dot.muted{background:#3f3f46}
.bars{display:none}

/* Stage */
.stage{display:grid;grid-template-columns:276px 1fr 276px;gap:24px;align-items:center;min-height:480px}
.col{display:flex;flex-direction:column;gap:14px}
.card{background:rgba(16,16,19,0.68);backdrop-filter:blur(16px);border:1px solid var(--line);border-radius:14px;padding:16px}
.card-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;font-size:11px;font-weight:600;letter-spacing:.05em;color:var(--muted);text-transform:uppercase}
.card-head .left{display:flex;align-items:center;gap:7px}
.card-head svg{opacity:.75}

/* Network & Events */
.node-list{display:flex;flex-direction:column;gap:6px;max-height:240px;overflow:auto}
.node-item{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:9px;background:rgba(255,255,255,0.025);border:1px solid transparent;transition:background .15s,border-color .15s}
.node-item:hover{background:rgba(255,255,255,0.05);border-color:var(--line)}
.node-item .info{flex:1;min-width:0}
.node-item .name{font-weight:500;font-size:13px;color:#f4f4f5;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.node-item .sub{font-size:11px;color:var(--muted);margin-top:1px}
.event-list{display:flex;flex-direction:column;gap:9px;max-height:175px;overflow:auto}
.event-row{display:flex;align-items:center;gap:9px;font-size:12px;color:var(--sub)}
.event-row .msg{flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.event-row .ts{font-size:11px;color:var(--muted);font-variant-numeric:tabular-nums}

/* Centerpiece Fluid Orb */
.core-zone{display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:460px;padding:8px 0}
#coreCanvas{width:100%;max-width:440px;height:360px;display:block;cursor:pointer}
.core-speech{max-width:520px;text-align:center;margin-top:4px;padding:10px 18px;border-radius:12px;background:rgba(255,255,255,0.03);border:1px solid var(--line);font-size:14px;line-height:1.5;color:#e4e4e7;min-height:42px}
.approval-overlay{margin-top:12px;max-width:520px;width:100%;background:rgba(245,158,11,0.08);border:1px solid rgba(245,158,11,0.32);border-radius:14px;padding:14px 16px}
.approval-overlay .title{font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:#fcd34d;margin-bottom:5px}

/* Objective & Metrics */
.obj-title{font-size:14px;font-weight:500;color:#fafafa;margin-bottom:2px}
.obj-sub{font-size:11px;color:var(--muted);margin-bottom:12px}
.progress-wrap{display:flex;align-items:center;gap:10px;margin-bottom:10px;font-size:11px;color:var(--sub);font-variant-numeric:tabular-nums}
.progress-bar{flex:1;height:4px;border-radius:99px;background:rgba(255,255,255,0.08);overflow:hidden}
.progress-bar > i{display:block;height:100%;background:#e4e4e7;border-radius:99px;transition:width .35s ease}
.metric{display:flex;align-items:center;justify-content:space-between;padding:9px 0;border-bottom:1px solid var(--line)}
.metric:last-child{border-bottom:0;padding-bottom:2px}
.metric .label{font-size:11px;color:var(--muted)}
.metric .val{font-size:13px;font-weight:600;color:#f4f4f5;margin-top:1px;font-variant-numeric:tabular-nums}

/* Bottom Command Bar */
.cmd-wrap{display:flex;justify-content:center}
.cmd-bar{width:100%;max-width:680px;display:flex;align-items:center;gap:8px;padding:6px 8px 6px 14px;border-radius:999px;background:#131317;border:1px solid var(--line-strong);box-shadow:0 16px 40px rgba(0,0,0,0.48);transition:border-color .18s}
.cmd-bar:focus-within{border-color:rgba(255,255,255,0.32)}
#waveCanvas{width:56px;height:24px;flex-shrink:0}
.cmd-divider{width:1px;height:18px;background:var(--line)}
#askInput{flex:1;border:0;background:transparent;padding:7px 6px;font-size:14px;outline:none;color:#fafafa}
#askInput::placeholder{color:#52525b}
#sendAsk.primary{border-radius:999px;width:34px;height:34px}

/* Footer */
footer.statusbar{display:flex;align-items:center;justify-content:space-between;font-size:11px;color:var(--muted);padding:0 2px}
.footer-left{display:inline-flex;align-items:center;gap:7px}
.footer-left svg{color:var(--ok)}
.status-pill{display:inline-flex;align-items:center;gap:8px;padding:4px 11px;border-radius:999px;background:rgba(255,255,255,0.03);border:1px solid var(--line);color:#d4d4d8;font-size:11px}

/* Operations Drawer */
#opsDrawer{position:fixed;inset:0;background:rgba(0,0,0,0.72);backdrop-filter:blur(10px);z-index:20;display:grid;place-items:center;padding:24px}
.drawer-panel{width:100%;max-width:940px;max-height:86vh;overflow:auto;background:#101013;border:1px solid var(--line-strong);border-radius:16px;padding:22px;display:grid;gap:16px;box-shadow:0 32px 80px rgba(0,0,0,0.7)}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top;font-size:12.5px}
th{color:var(--muted);font-weight:500;font-size:11px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.small{font-size:11.5px}.muted{color:var(--muted)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}

::-webkit-scrollbar{width:6px;height:6px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:rgba(255,255,255,0.1);border-radius:99px}

@media (max-width:980px){
  .stage{grid-template-columns:1fr}
  .core-zone{order:-1;min-height:320px}
  #coreCanvas{height:280px}
}
</style>
</head>
<body>

<div id="loginWrap">
  <div class="login-card">
    <div class="brand" style="margin-bottom:14px">
      <svg width="26" height="26" viewBox="0 0 32 32" fill="none"><path d="M16 3L6 13l10 6 10-6L16 3zm0 26l10-10-10-6-10 6 10 10z" stroke="#7dd3fc" stroke-width="1.8"/></svg>
      <div><div class="brand-title">SYRUS-NET</div><div class="brand-sub">Network Command</div></div>
    </div>
    <h2>Operator Sign In</h2>
    <label>Admin token<input id="token" type="password" autocomplete="off" placeholder="Paste token from ~/.syrus/server/admin_token"></label>
    <div class="row"><button id="signin" class="primary">Initialize Session</button></div>
    <p id="loginError" class="bad small"></p>
  </div>
</div>

<div id="hud" class="hidden">
  <header class="topbar">
    <div class="brand">
      <svg width="26" height="26" viewBox="0 0 32 32" fill="none">
        <path d="M18.5 3L8 14l9 5.5-5.5 9.5L24 18l-9-5.5L18.5 3z" stroke="#bae6fd" stroke-width="1.6" stroke-linejoin="round"/>
      </svg>
      <div class="brand-sep"></div>
      <div>
        <div class="brand-title">SYRUS-NET</div>
        <div class="brand-sub">NETWORK COMMAND</div>
      </div>
    </div>
    <div class="top-meta">
      <span class="top-status"><i id="authDot" class="dot"></i> <span id="authLabel">AUTHORITY ONLINE</span></span>
      <span class="top-divider"></span>
      <span id="fabricLabel">LOCAL FABRIC</span>
      <span class="bars" aria-hidden="true"><i style="height:5px"></i><i style="height:8px"></i><i style="height:10px"></i><i style="height:13px"></i></span>
      <span class="top-divider"></span>
      <button id="themeBtn" class="small" title="Toggle Ultron Crimson / Stark Cyan">Crimson</button>
      <button id="openOps" class="small">Console</button>
      <button id="emergencyStop" class="danger small">Stop</button>
      <button id="logout" class="small">Sign out</button>
    </div>
  </header>

  <main class="stage">
    <div class="col">
      <section class="card">
        <div class="card-head"><span class="left"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg><span>NETWORK STATE</span></span><span id="nodeCount" class="muted">0</span></div>
        <div id="networkState" class="node-list"><span class="muted small">No devices enrolled</span></div>
      </section>
      <section class="card">
        <div class="card-head"><span class="left"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8a6 6 0 0 1 0 8.4M7.8 16.2a6 6 0 0 1 0-8.4M19.1 4.9a10 10 0 0 1 0 14.2M4.9 19.1a10 10 0 0 1 0-14.2"/></svg><span>LIVE EVENTS</span></span><span class="muted">AUDIT</span></div>
        <div id="liveEvents" class="event-list"><span class="muted small">Waiting for events…</span></div>
      </section>
    </div>

    <div class="core-zone">
      <canvas id="coreCanvas" width="680" height="460" title="SYRUS Neural Core"></canvas>
      <div id="coreSpeech" class="core-speech">SYRUS observing local fabric.</div>
      <div id="approvalOverlay" class="approval-overlay hidden"></div>
    </div>

    <div class="col">
      <section class="card">
        <div class="card-head"><span class="left"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="2"/><line x1="12" y1="2" x2="12" y2="6"/><line x1="12" y1="18" x2="12" y2="22"/><line x1="2" y1="12" x2="6" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/></svg><span>ACTIVE OBJECTIVE</span></span><button id="newGoalBtn" class="small" style="padding:3px 8px">+ Goal</button></div>
        <div id="activeObjective"><span class="muted small">No active objective</span></div>
      </section>
      <section class="card">
        <div class="card-head"><span class="left"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg><span>PERMITS</span></span><span id="auditBadge" class="ok small">VERIFIED</span></div>
        <div id="permitsSummary">
          <div class="metric"><div><div class="label">Permits</div><div id="pendingCount" class="val">0 PENDING</div></div></div>
          <div class="metric"><div><div class="label">Blast Radius</div><div id="blastRadius" class="val">0 DEVICES</div></div></div>
          <div class="metric"><div><div class="label">Tasks Active</div><div id="activeTasksCount" class="val">0 RUNNING</div></div></div>
        </div>
      </section>
    </div>
  </main>

  <div class="cmd-wrap">
    <div class="cmd-bar">
      <canvas id="waveCanvas" width="84" height="28"></canvas>
      <span class="cmd-divider"></span>
      <input id="askInput" placeholder="Ask SYRUS to coordinate an outcome..." autocomplete="off">
      <button id="micBtn" class="icon-btn" title="Speak command"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="9" y="2" width="6" height="12" rx="3"/><path d="M5 10v2a7 7 0 0 0 14 0v-2M12 19v3M8 22h8"/></svg></button>
      <button id="ttsToggle" class="icon-btn active" title="Toggle spoken voice responses"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.5 8.5a5 5 0 0 1 0 7M19 5a9 9 0 0 1 0 14"/></svg></button>
      <button id="sendAsk" class="icon-btn primary" title="Send"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg></button>
    </div>
  </div>

  <footer class="statusbar">
    <div class="footer-left"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg><span id="auditFooter">LOCAL AUTHORITY · AUDIT VERIFIED</span></div>
    <div class="status-pill"><i id="coreDot" class="dot"></i><span id="coreStateLabel">SYRUS OBSERVING</span></div>
  </footer>
</div>

<div id="opsDrawer" class="hidden">
  <div class="drawer-panel">
    <div class="row" style="justify-content:space-between">
      <h2 style="margin:0;letter-spacing:.12em;text-transform:uppercase;font-size:14px">Operations Console</h2>
      <div class="row">
        <button id="verifyBtn">Verify Audit Chain</button>
        <span id="auditResult" class="small muted"></span>
        <button id="closeOps">Close</button>
      </div>
    </div>
    <section class="card">
      <div class="card-head"><span>Direct Capability Execution</span></div>
      <div class="row">
        <select id="targetType"><option value="device">Device</option><option value="agent">Agent</option></select>
        <input id="targetName" placeholder="target name" size="16">
        <input id="capability" placeholder="capability" size="18">
        <input id="args" placeholder='{"path":"D:/Shared"}' style="flex:1">
        <button id="runTask" class="primary">Run</button>
      </div>
      <p id="taskError" class="bad small"></p>
    </section>
    <section class="card">
      <div class="card-head"><span>Pending Approvals</span></div>
      <div id="approvals" class="muted small">None</div>
    </section>
    <section class="card">
      <div class="card-head"><span>Consent Grants</span></div>
      <div id="grants" class="muted small">None</div>
    </section>
    <section class="card">
      <div class="card-head"><span>Recent Tasks</span></div>
      <div id="tasks" class="muted small">None</div>
    </section>
  </div>
</div>

<script>
let csrf=null, timer=null, ttsEnabled=true, coreMode='observing', speakLevel=0, isSpeaking=false;
let watchedTaskId=null, lastSpokenApprovalId=null, pendingVoiceChallenge=null, chatHistory=[];
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

async function api(path,opts={}){
  opts.headers=Object.assign({'Content-Type':'application/json'},opts.headers||{});
  if(opts.method&&opts.method!=='GET') opts.headers['X-CSRF-Token']=csrf||'';
  const r=await fetch(path,opts);
  if(r.status===401){showLogin();throw new Error('unauthorized')}
  if(!r.ok){throw new Error(await r.text())}
  return r.json();
}

function showLogin(){$('loginWrap').classList.remove('hidden');$('hud').classList.add('hidden');if(timer)clearInterval(timer)}
function showHud(){$('loginWrap').classList.add('hidden');$('hud').classList.remove('hidden')}

function setCoreState(mode,msg){
  coreMode=mode;
  const label={observing:'SYRUS OBSERVING',listening:'SYRUS LISTENING',thinking:'SYRUS COORDINATING',speaking:'SYRUS SPEAKING',attention:'ATTENTION NEEDED'}[mode]||'SYRUS OBSERVING';
  $('coreStateLabel').textContent=label;
  $('coreDot').className='dot'+(mode==='attention'?' warn':mode==='listening'||mode==='speaking'?'':'');
  if(msg)$('coreSpeech').textContent=msg;
}

function pickVoice(){
  const voices=window.speechSynthesis.getVoices()||[];
  const prefs=[
    v=>/ryan|george|daniel|google uk english male/i.test(v.name)&&/natural|online|google/i.test(v.name),
    v=>/natural|neural|online/i.test(v.name)&&/en[-_]/i.test(v.lang)&&!/aria|jenny|sonia|libby|zira/i.test(v.name),
    v=>/ryan|george|daniel|guy|steffan|brian|christopher|google uk english male/i.test(v.name),
    v=>/natural|neural|online/i.test(v.name)&&/en[-_]/i.test(v.lang),
    v=>/en[-_]gb/i.test(v.lang),
    v=>/en[-_]/i.test(v.lang),
  ];
  for(const fn of prefs){const m=voices.find(fn);if(m)return m;}
  return voices[0]||null;
}
if('speechSynthesis' in window){window.speechSynthesis.onvoiceschanged=()=>{pickVoice()}}

let currentAudio=null;
async function speak(text,onDone){
  if(!text){if(onDone)onDone();return;}
  $('coreSpeech').textContent=text;
  if(!ttsEnabled){
    isSpeaking=true;setCoreState('speaking',text);
    setTimeout(()=>{isSpeaking=false;setCoreState('observing');if(onDone)onDone()},Math.min(4000,Math.max(1200,text.length*45)));
    return;
  }
  try{
    if(currentAudio){currentAudio.pause();currentAudio=null}
    const r=await fetch('/v1/voice/tts',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf||''},body:JSON.stringify({text})});
    if(r.status===200){
      const url=URL.createObjectURL(await r.blob());
      const audio=new Audio(url);
      currentAudio=audio;
      audio.onplay=()=>{isSpeaking=true;setCoreState('speaking',text)};
      audio.onended=()=>{isSpeaking=false;speakLevel=0;URL.revokeObjectURL(url);setCoreState('observing');if(onDone)onDone()};
      audio.onerror=()=>{isSpeaking=false;speakLevel=0;URL.revokeObjectURL(url);setCoreState('observing');if(onDone)onDone()};
      await audio.play();
      return;
    }
  }catch(e){}
  if(!('speechSynthesis' in window)){if(onDone)onDone();return;}
  try{
    window.speechSynthesis.cancel();
    const u=new SpeechSynthesisUtterance(text);
    const v=pickVoice();
    if(v)u.voice=v;
    u.rate=0.96;u.pitch=0.92;
    u.onstart=()=>{isSpeaking=true;setCoreState('speaking',text)};
    u.onboundary=()=>{speakLevel=0.95};
    u.onend=()=>{isSpeaking=false;speakLevel=0;setCoreState('observing');if(onDone)onDone()};
    u.onerror=()=>{isSpeaking=false;speakLevel=0;setCoreState('observing');if(onDone)onDone()};
    window.speechSynthesis.speak(u);
  }catch(e){isSpeaking=false;if(onDone)onDone()}
}

$('signin').onclick=async()=>{
  $('loginError').textContent='';
  try{
    const tok=$('token').value.trim();
    const r=await fetch('/v1/session',{method:'POST',headers:{'Authorization':'Bearer '+tok,'Content-Type':'application/json'},body:'{}'});
    if(!r.ok) throw new Error('sign-in failed: '+r.status+' (check admin_token)');
    csrf=(await r.json()).csrf; $('token').value=''; showHud(); await loadAll(); timer=setInterval(loadAll,2000);
  }catch(e){$('loginError').textContent=e.message}
};
$('token').onkeydown=e=>{if(e.key==='Enter')$('signin').click()};
$('logout').onclick=async()=>{try{await api('/v1/session/logout',{method:'POST',body:'{}'})}catch(e){}csrf=null;showLogin()};
$('openOps').onclick=()=>$('opsDrawer').classList.remove('hidden');
$('closeOps').onclick=()=>$('opsDrawer').classList.add('hidden');
$('ttsToggle').onclick=()=>{ttsEnabled=!ttsEnabled;$('ttsToggle').classList.toggle('active',ttsEnabled)};
$('verifyBtn').onclick=async()=>{const r=await api('/v1/audit/verify');$('auditResult').textContent=r.ok?'OK ('+r.entries+' entries)':'TAMPERED';$('auditBadge').textContent=r.ok?'VERIFIED':'ALERT'};
$('emergencyStop').onclick=async()=>{if(confirm('Trigger emergency stop for all active goals and tasks?')){await api('/v1/admin/emergency-stop',{method:'POST',body:'{}'});speak('Emergency stop engaged. All active goals halted.');await loadAll()}};
$('newGoalBtn').onclick=async()=>{const obj=prompt('New bounded objective:');if(!obj)return;await api('/v1/goals',{method:'POST',body:JSON.stringify({objective:obj,autonomy:'bounded'})});speak('Objective registered.');await loadAll()};

function pushHistory(role,content){
  if(!content)return;
  chatHistory.push({role,content:String(content).slice(0,380)});
  if(chatHistory.length>6)chatHistory=chatHistory.slice(-6);
}

function summarizeTaskResult(t){
  if(t.clarification)return t.clarification;
  if(t.status!=='completed'){
    const stepErr=(t.steps||[]).map(s=>s.error).find(Boolean);
    return stepErr?`Failed: ${stepErr}`:`Task ${t.status}: ${t.error||'stopped'}`;
  }
  const parts=[];
  for(const s of (t.steps||[])){
    const r=s.result; if(!r)continue;
    if(s.capability==='net.wifi_info'){
      const w=r.wifi||{};
      const ifs=(r.interfaces||[]).filter(i=>i.ipv4&&i.ipv4.length).map(i=>`${i.name}: ${i.ipv4[0]}`).slice(0,3).join(', ');
      parts.push(w.connected?`Wi-Fi connected to ${w.ssid||'network'} (${w.signal||'good signal'})${ifs?'. Interfaces: '+ifs:''}`:`Wi-Fi disconnected.${ifs?' Interfaces: '+ifs:''}`);
    }else if(s.capability==='net.lan_devices'){
      const ips=(r.devices||[]).slice(0,5).map(d=>d.ip).join(', ');
      parts.push(`Found ${r.count||0} LAN devices${ips?': '+ips:''}.`);
    }else if(s.capability==='system.info'){
      parts.push(`${r.hostname||s.device}: ${r.cpu_count||'?'} CPUs at ${r.cpu_percent??'?'}%, ${r.memory_available_mb??'?'} MB free RAM, ${r.disk_free_gb??'?'} GB free disk.`);
    }else if(s.capability==='fs.list'){
      parts.push(`Listed ${(r.entries||[]).length} items in ${r.path||'folder'}.`);
    }else if(s.capability==='fs.read'){
      parts.push(`Read ${r.path||'file'}: ${String(r.content||'').slice(0,160)}`);
    }else if(s.capability==='fs.find'){
      const first=(r.matches||[]).slice(0,3).map(m=>m.path).join(', ');
      parts.push(r.count?`Found ${r.count} match${r.count===1?'':'es'} for ${r.query}: ${first}`:`No matches found for ${r.query}.`);
    }else if(s.capability==='pilot.ui.inspect'){
      parts.push(`Inspected ${r.window||'window'}: ${r.count||0} controls found.`);
    }else if(s.capability==='web.weather'){
      parts.push(`Weather in ${r.location||'your area'}: ${r.temp_c??'?'} degrees Celsius, ${r.condition||''}, humidity ${r.humidity??'?'} percent.`);
    }else if(s.capability==='web.search'){
      parts.push(`${r.summary||'No summary found.'}`);
    }else if(s.capability==='system.media'){
      parts.push(`Media ${r.action||'updated'}.`);
    }else if(s.capability==='system.clipboard'){
      parts.push(r.text?`Clipboard: ${String(r.text).slice(0,160)}`:'Clipboard is empty.');
    }else if(s.capability==='pilot.app.launch'){
      parts.push(`Launched ${r.app_id||'application'}.`);
    }else{
      parts.push(`${s.capability} completed on ${s.device}.`);
    }
  }
  return parts.length?parts.join(' '):'Task completed.';
}

async function submitNaturalIntent(text){
  const q=(text||'').trim(); if(!q)return;
  $('askInput').value='';
  setCoreState('thinking','Planning: '+q);
  try{
    const t=await api('/v1/tasks',{method:'POST',body:JSON.stringify({intent:q,context:chatHistory})});
    pushHistory('user',q);
    watchedTaskId=t.id;
    await loadAll();
  }catch(e){speak('Could not submit request: '+e.message)}
}
$('sendAsk').onclick=()=>submitNaturalIntent($('askInput').value);
$('askInput').onkeydown=e=>{if(e.key==='Enter')submitNaturalIntent($('askInput').value)};

const SR=window.SpeechRecognition||window.webkitSpeechRecognition;
let speechRec=null, mediaRecState=null;

async function startWhisperMic(){
  if(mediaRecState){
    mediaRecState.stop();
    return;
  }
  try{
    const stream=await navigator.mediaDevices.getUserMedia({audio:true});
    const ctx=new AudioContext({sampleRate:16000});
    const src=ctx.createMediaStreamSource(stream);
    const proc=ctx.createScriptProcessor(4096,1,1);
    const chunks=[];
    let silentFrames=0, hadSpeech=false;
    $('micBtn').classList.add('active');setCoreState('listening','Listening… (click mic to finish)');
    const finish=async()=>{
      if(!mediaRecState)return;
      mediaRecState=null;
      proc.disconnect();src.disconnect();stream.getTracks().forEach(t=>t.stop());ctx.close();
      $('micBtn').classList.remove('active');setCoreState('thinking','Transcribing…');
      const total=chunks.reduce((a,b)=>a+b.length,0);
      const merged=new Float32Array(total);
      let off=0;for(const c of chunks){merged.set(c,off);off+=c.length;}
      const bytes=new Uint8Array(merged.buffer);
      let bin='';for(let i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]);
      try{
        const res=await api('/v1/voice/transcribe',{method:'POST',body:JSON.stringify({pcm_f32_b64:btoa(bin),sample_rate:16000})});
        const text=(res.text||'').trim();
        if(!text){setCoreState('observing','No speech detected.');return;}
        if(pendingVoiceChallenge){await submitVoicePermitReply(text);}else{await submitNaturalIntent(text);}
      }catch(e){speak('Microphone transcription error: '+e.message)}
    };
    proc.onaudioprocess=e=>{
      const buf=e.inputBuffer.getChannelData(0);
      chunks.push(new Float32Array(buf));
      let rms=0;for(let i=0;i<buf.length;i++)rms+=buf[i]*buf[i];
      rms=Math.sqrt(rms/buf.length);
      if(rms>0.015){hadSpeech=true;silentFrames=0;}
      else if(hadSpeech){silentFrames++;if(silentFrames>6)finish();}
      if(chunks.length>60)finish();
    };
    src.connect(proc);proc.connect(ctx.destination);
    mediaRecState={stop:finish};
  }catch(e){$('micBtn').classList.remove('active');speak('Microphone access denied: '+e.message)}
}

if(SR && !/Electron/i.test(navigator.userAgent)){
  speechRec=new SR(); speechRec.lang='en-US'; speechRec.interimResults=false;
  speechRec.onstart=()=>{$('micBtn').classList.add('active');setCoreState('listening','Listening…')};
  speechRec.onend=()=>{$('micBtn').classList.remove('active');if(coreMode==='listening')setCoreState('observing')};
  speechRec.onresult=async e=>{
    const text=e.results[0][0].transcript;
    if(pendingVoiceChallenge){await submitVoicePermitReply(text);}else{await submitNaturalIntent(text);}
  };
  $('micBtn').onclick=()=>{try{speechRec.start()}catch(e){}};
}else{
  speechRec={start:startWhisperMic};
  $('micBtn').onclick=startWhisperMic;
}

async function submitVoicePermitReply(text){
  const ch=pendingVoiceChallenge; if(!ch)return;
  try{
    const res=await api('/v1/voice/permits',{method:'POST',body:JSON.stringify({
      challenge_id:ch.challenge_id,nonce:ch.nonce,transcript:text,require_biometric_for_high_risk:false
    })});
    if(res.action==='explain'){speak(res.explanation||'');return;}
    pendingVoiceChallenge=null;
    speak(res.approved?'Approved. Continuing.':'Denied.');
    await loadAll();
  }catch(e){speak('Could not process voice permit: '+e.message)}
}

$('runTask').onclick=async()=>{
  $('taskError').textContent='';
  try{
    const args=JSON.parse($('args').value||'{}');
    const agent=$('targetType').value==='agent';
    await api(agent?'/v1/tasks/agent':'/v1/tasks/direct',{method:'POST',body:JSON.stringify(agent?{agent:$('targetName').value,capability:$('capability').value,args}:{device:$('targetName').value,capability:$('capability').value,args})});
    await loadAll();
  }catch(e){$('taskError').textContent=e.message}
};

function relTime(ts){const s=Math.max(0,Math.floor(Date.now()/1000-ts));if(s<5)return 'now';if(s<60)return s+'s';if(s<3600)return Math.floor(s/60)+'m';return Math.floor(s/3600)+'h'}
function table(rows,cols,actions){if(!rows.length)return '<span class="muted small">None</span>';let h='<table><tr>'+cols.map(c=>'<th>'+esc(c[0])+'</th>').join('')+'<th></th></tr>';for(const r of rows){h+='<tr>'+cols.map(c=>'<td>'+esc(c[1](r))+'</td>').join('')+'<td>'+(actions?actions(r):'')+'</td></tr>'}return h+'</table>'}

async function loadAll(){
  try{
    const [devices,agents,tasks,approvals,grants,goals,audit]=await Promise.all([
      api('/v1/devices'),api('/v1/agents'),api('/v1/tasks'),api('/v1/approvals'),api('/v1/grants'),api('/v1/goals'),api('/v1/audit?limit=10')
    ]);

    // Network State
    const nodes=[
      ...devices.map(d=>({name:d.name,online:d.online,sub:(d.online?'ONLINE':'OFFLINE')+' · '+(d.capabilities||[]).length+' CAPS',dot:d.online?'':'muted'})),
      ...agents.map(a=>({name:a.name,online:a.online,sub:'AGENT · '+(a.online?'DELEGATED':'OFFLINE'),dot:a.online?'violet':'muted'}))
    ];
    $('nodeCount').textContent=nodes.length;
    $('networkState').innerHTML=nodes.length?nodes.map(n=>`<div class="node-item"><i class="dot ${n.dot}"></i><div class="info"><div class="name">${esc(n.name)}</div><div class="sub">${esc(n.sub)}</div></div></div>`).join(''):'<span class="muted small">No devices enrolled</span>';

    // Live Events
    const recent=audit.slice(0,6);
    $('liveEvents').innerHTML=recent.length?recent.map(ev=>`<div class="event-row"><i class="dot ${ev.event.includes('fail')||ev.event.includes('revoke')?'bad':ev.event.includes('approval')?'warn':''}"></i><span class="msg">${esc(ev.actor+' · '+ev.event)}</span><span class="ts">${relTime(ev.ts)}</span></div>`).join(''):'<span class="muted small">No events</span>';

    // Active Objective
    const g=goals.find(x=>!['completed','cancelled','stopped','failed'].includes(x.status))||goals[0];
    if(g){
      const pct=Math.min(100,Math.round((g.spent_steps||0)/Math.max(1,g.max_steps||1)*100));
      $('activeObjective').innerHTML=`<div class="obj-title">${esc(g.objective)}</div><div class="obj-sub">${esc(g.id)} · ${esc(g.autonomy)} · ${esc(g.status)}</div><div class="progress-wrap"><div class="progress-bar"><i style="width:${pct}%"></i></div><span class="small">${pct}%</span></div><div class="row small muted"><span>Steps ${g.spent_steps}/${g.max_steps}</span><span>Tasks ${g.spent_tasks}/${g.max_tasks}</span></div>`;
    }else{
      $('activeObjective').innerHTML='<span class="muted small">No active objective</span>';
    }

    // Permits & Blast Radius
    const running=tasks.filter(t=>!t.finished_at).length;
    const onlineCount=nodes.filter(n=>n.online).length;
    $('pendingCount').textContent=approvals.length+' PENDING';
    $('blastRadius').textContent=onlineCount+' ONLINE';
    $('activeTasksCount').textContent=running+' RUNNING';

    // Attention Overlay for Pending Approvals
    if(approvals.length){
      const a=approvals[0];
      const promptText=a.plain_prompt||`${a.capability} on ${a.device_id} (${a.risk} risk)`;
      $('approvalOverlay').classList.remove('hidden');
      $('approvalOverlay').innerHTML=`<div class="title">Permit Required · ${esc(a.risk)} risk</div><div style="margin-bottom:10px">${esc(promptText)}</div><div class="row"><button class="primary" data-approve="${esc(a.id)}">Approve</button><button class="danger" data-deny="${esc(a.id)}">Deny</button></div>`;
      if(lastSpokenApprovalId!==a.id){
        lastSpokenApprovalId=a.id;
        setCoreState('attention',promptText);
        api('/v1/voice/challenges',{method:'POST',body:JSON.stringify({approval_id:a.id})})
          .then(ch=>{pendingVoiceChallenge=ch})
          .catch(()=>{pendingVoiceChallenge=null});
        speak(promptText,()=>{if(speechRec&&pendingVoiceChallenge){try{speechRec.start()}catch(e){}}});
      }
    }else{
      pendingVoiceChallenge=null;
      $('approvalOverlay').classList.add('hidden');
      if(watchedTaskId){
        const wt=tasks.find(t=>t.id===watchedTaskId);
        if(wt&&wt.finished_at){
          watchedTaskId=null;
          const summary=summarizeTaskResult(wt);
          pushHistory('assistant',summary);
          speak(summary);
        }
      }else if(running>0 && !isSpeaking){setCoreState('thinking','Executing coordinated steps…')}
      else if(!isSpeaking && coreMode!=='listening'){setCoreState('observing')}
    }

    // Operations Drawer tables
    $('approvals').innerHTML=approvals.length?approvals.map(a=>`<div style="margin-bottom:8px"><b>${esc(a.capability)}</b> on ${esc(a.device_id)} <div class="small muted">${esc(a.plain_prompt||'')}</div><div class="row" style="margin-top:4px"><button data-approve="${esc(a.id)}">Approve</button><button class="danger" data-deny="${esc(a.id)}">Deny</button></div></div>`).join(''):'<span class="muted small">None</span>';
    $('grants').innerHTML=table(grants,[['Subject',g=>g.subject_type+': '+g.subject_id],['Capability',g=>g.capability],['Purpose',g=>g.purpose],['Uses',g=>g.uses+(g.max_uses?' / '+g.max_uses:'')]],g=>`<button class="danger" data-grant-revoke="${esc(g.id)}">Revoke</button>`);
    $('tasks').innerHTML=table(tasks.slice(0,20),[['ID',t=>t.id],['Status',t=>t.status],['Intent',t=>t.intent],['Steps',t=>(t.steps||[]).map(s=>s.capability+': '+s.status).join(', ')]],t=>!t.finished_at?`<button class="danger" data-cancel="${esc(t.id)}">Cancel</button>`:`<button data-attempts="${esc(t.id)}">Attempts</button>`);
    return true;
  }catch(e){return false}
}

document.addEventListener('click',async e=>{
  const b=e.target.closest('button'); if(!b)return;
  try{
    if(b.dataset.grantRevoke) await api('/v1/grants/'+b.dataset.grantRevoke+'/revoke',{method:'POST',body:'{}'});
    if(b.dataset.approve) await api('/v1/approvals/'+b.dataset.approve+'/approve',{method:'POST',body:'{}'});
    if(b.dataset.deny) await api('/v1/approvals/'+b.dataset.deny+'/deny',{method:'POST',body:'{}'});
    if(b.dataset.cancel) await api('/v1/tasks/'+b.dataset.cancel+'/cancel',{method:'POST',body:'{}'});
    if(b.dataset.attempts){const a=await api('/v1/tasks/'+b.dataset.attempts+'/attempts');alert(JSON.stringify(a,null,2))}
    await loadAll();
  }catch(err){alert(err.message)}
});

// ---------------- 3D Neural Synapse Sphere (Ultron Core) + Speech Waveform ----------------
(function initCore(){
  const c=$('coreCanvas'), ctx=c.getContext('2d');
  const wc=$('waveCanvas'), wctx=wc.getContext('2d');
  const dpr=Math.min(2,window.devicePixelRatio||1);
  const CW=480, CH=390, WW=56, WH=24;
  c.width=CW*dpr; c.height=CH*dpr; ctx.scale(dpr,dpr);
  c.style.maxWidth=CW+'px'; c.style.height=CH+'px';
  wc.width=WW*dpr; wc.height=WH*dpr; wctx.scale(dpr,dpr);

  let theme='crimson';
  const tb=$('themeBtn');
  if(tb){tb.onclick=()=>{theme=theme==='crimson'?'cyan':'crimson';document.body.classList.toggle('theme-cyan',theme==='cyan');tb.textContent=theme==='crimson'?'Crimson':'Cyan';};}

  // Dense Fibonacci sphere of 340 glowing neural particles (no wireframe lines)
  const N=340, neurons=[];
  const golden=Math.PI*(3-Math.sqrt(5));
  for(let i=0;i<N;i++){
    const y=1-(i/(N-1))*2;
    const r=Math.sqrt(Math.max(0,1-y*y));
    const th=golden*i;
    neurons.push({x:Math.cos(th)*r,y,z:Math.sin(th)*r,phase:i*0.37,size:0.7+(i%5)*0.18});
  }

  let t=0, smoothDistort=0.025, smoothSpeak=0;
  function colors(){
    if(coreMode==='attention') return {rgb:'251,191,36',hot:'254,243,199',hex:'#fbbf24'};
    if(coreMode==='listening') return {rgb:'45,212,191',hot:'204,251,241',hex:'#2dd4bf'};
    if(theme==='cyan') return {rgb:'56,189,248',hot:'224,242,254',hex:'#38bdf8'};
    return {rgb:'255,68,51',hot:'255,218,196',hex:'#ff4433'};
  }

  function frame(){
    t+=0.015;
    if(isSpeaking){speakLevel=Math.max(0.28,speakLevel*0.88+(Math.sin(t*11)*0.28+0.48)*0.2)}
    else{speakLevel*=0.9}
    smoothSpeak+=(speakLevel-smoothSpeak)*0.09;

    const cx=CW/2, cy=CH/2;
    ctx.clearRect(0,0,CW,CH);
    const col=colors();
    const speed=coreMode==='thinking'?1.85:isSpeaking?1.35:coreMode==='listening'?1.15:0.5;
    const baseR=104*(1+smoothSpeak*0.085+Math.sin(t*1.5)*0.014);
    const targetDistort=isSpeaking?(0.065+smoothSpeak*0.13):coreMode==='listening'?0.05:coreMode==='thinking'?0.06:0.022;
    smoothDistort+=(targetDistort-smoothDistort)*0.07;

    // Deep atmospheric aura
    const amb=ctx.createRadialGradient(cx,cy,8,cx,cy,baseR*1.95);
    amb.addColorStop(0,`rgba(${col.rgb},${isSpeaking?0.36:0.2})`);
    amb.addColorStop(0.45,`rgba(${col.rgb},${isSpeaking?0.1:0.05})`);
    amb.addColorStop(1,'rgba(0,0,0,0)');
    ctx.fillStyle=amb;ctx.beginPath();ctx.arc(cx,cy,baseR*1.95,0,Math.PI*2);ctx.fill();

    // Precision outer iris rings (dashed arcs + ticks)
    ctx.save();
    ctx.translate(cx,cy);
    ctx.rotate(t*0.18*speed);
    ctx.strokeStyle=`rgba(${col.rgb},${isSpeaking?0.42:0.22})`;
    ctx.lineWidth=0.9;
    ctx.setLineDash([18,9,4,9]);
    ctx.beginPath();ctx.arc(0,0,baseR*1.46,0,Math.PI*2);ctx.stroke();
    ctx.setLineDash([]);
    ctx.rotate(-t*0.42*speed);
    for(let k=0;k<48;k++){
      const a=(k/48)*Math.PI*2;
      const len=k%6===0?9:4;
      const r0=baseR*1.32;
      ctx.beginPath();
      ctx.moveTo(Math.cos(a)*r0,Math.sin(a)*r0);
      ctx.lineTo(Math.cos(a)*(r0+len),Math.sin(a)*(r0+len));
      ctx.strokeStyle=`rgba(${col.hot},${k%6===0?(isSpeaking?0.55:0.3):(isSpeaking?0.24:0.12)})`;
      ctx.lineWidth=k%6===0?1.1:0.7;
      ctx.stroke();
    }
    ctx.restore();

    // Tilted 3D halo ring — back half
    ctx.save();
    ctx.translate(cx,cy);ctx.rotate(-0.24+Math.sin(t*0.45)*0.04);
    ctx.beginPath();ctx.ellipse(0,0,baseR*1.66,baseR*0.42,0,Math.PI,Math.PI*2);
    ctx.strokeStyle=`rgba(${col.rgb},${isSpeaking?0.45:0.22})`;ctx.lineWidth=1.1;ctx.stroke();
    ctx.restore();

    // Project 3D neural particles with smooth organic wave distortion
    const ax=0.35+t*0.18*speed, ay=t*0.42*speed;
    const c1=Math.cos(ax),s1=Math.sin(ax),c2=Math.cos(ay),s2=Math.sin(ay);
    const proj=neurons.map(n=>{
      const w=Math.sin(n.x*2.6+t*1.6*speed)*Math.cos(n.y*2.4-t*1.3*speed)+Math.sin(n.z*3.1+t*1.9*speed+n.phase*0.3)*0.4;
      const rr=baseR*(1+w*smoothDistort);
      let x=n.x*rr, y=n.y*rr, z=n.z*rr;
      let y1=y*c1-z*s1, z1=y*s1+z*c1;
      let x2=x*c2+z1*s2, z2=-x*s2+z1*c2;
      const sc=360/(360+z2);
      return {x:cx+x2*sc,y:cy+y1*sc,z:z2,depth:1-Math.min(1,Math.max(0,(z2+baseR)/(baseR*2))),size:n.size};
    });

    // Molten plasma heart
    const heartR=(26+smoothSpeak*14)*(1+Math.sin(t*3.2)*0.045);
    const heart=ctx.createRadialGradient(cx,cy,1,cx,cy,heartR*2.2);
    heart.addColorStop(0,`rgba(255,255,255,${isSpeaking?0.92:0.72})`);
    heart.addColorStop(0.28,`rgba(${col.hot},${isSpeaking?0.8:0.52})`);
    heart.addColorStop(0.55,`rgba(${col.rgb},${isSpeaking?0.44:0.24})`);
    heart.addColorStop(1,'rgba(0,0,0,0)');
    ctx.fillStyle=heart;ctx.beginPath();ctx.arc(cx,cy,heartR*2.2,0,Math.PI*2);ctx.fill();

    // Pure glowing 3D particle globe (no connecting wireframe lines)
    ctx.save();
    ctx.globalCompositeOperation='lighter';
    for(const p of proj){
      const r=p.size*(0.55+p.depth*(isSpeaking?1.15:0.85));
      const a=(0.18+p.depth*0.72)*(isSpeaking?1.1:0.95);
      ctx.fillStyle=p.depth>0.72?`rgba(${col.hot},${Math.min(1,a)})`:`rgba(${col.rgb},${Math.min(0.9,a*0.88)})`;
      ctx.beginPath();ctx.arc(p.x,p.y,r,0,Math.PI*2);ctx.fill();
    }
    ctx.restore();

    // Tilted 3D halo ring — front half + glowing bead
    ctx.save();
    ctx.translate(cx,cy);ctx.rotate(-0.24+Math.sin(t*0.45)*0.04);
    ctx.beginPath();ctx.ellipse(0,0,baseR*1.66,baseR*0.42,0,0,Math.PI);
    ctx.strokeStyle=`rgba(${col.hot},${isSpeaking?0.78:0.4})`;
    ctx.lineWidth=isSpeaking?1.6:1.2;
    ctx.shadowColor=col.hex;ctx.shadowBlur=isSpeaking?14:7;
    ctx.stroke();
    const ba=t*0.9*speed;
    if(Math.sin(ba)>=0){
      ctx.fillStyle='#ffffff';ctx.shadowBlur=14;
      ctx.beginPath();ctx.arc(Math.cos(ba)*baseR*1.66,Math.sin(ba)*baseR*0.42,isSpeaking?3.2:2.2,0,Math.PI*2);ctx.fill();
    }
    ctx.restore();

    // Expanding shockwave pulse when speaking / listening
    if(isSpeaking||coreMode==='listening'){
      const rp=(t*0.95)%1;
      ctx.save();
      ctx.strokeStyle=`rgba(${col.rgb},${(1-rp)*(isSpeaking?0.4:0.22)})`;
      ctx.lineWidth=1.1;
      ctx.beginPath();ctx.arc(cx,cy,baseR*1.05+rp*64,0,Math.PI*2);ctx.stroke();
      ctx.restore();
    }

    // Minimal mirrored pill waveform
    wctx.clearRect(0,0,WW,WH);
    const bn=7, mid=WH/2;
    for(let i=0;i<bn;i++){
      const env=1-Math.abs(i-(bn-1)/2)/((bn-1)/2)*0.45;
      const amp=isSpeaking?(0.28+0.72*Math.abs(Math.sin(t*15+i*0.8))*speakLevel*env):(coreMode==='listening'?0.24+0.5*Math.abs(Math.sin(t*9+i*0.7))*env:(0.14+0.1*Math.sin(t*2.4+i*0.7))*env);
      const bh=Math.max(3,amp*18);
      wctx.fillStyle=col.hex;
      wctx.globalAlpha=0.4+amp*0.6;
      wctx.beginPath();wctx.roundRect(i*7.5+3,mid-bh/2,3,bh,2);wctx.fill();
    }
    wctx.globalAlpha=1;
    requestAnimationFrame(frame);
  }
  frame();
})();

// Check existing session cookie on page load with a single lightweight call.
// On this laptop the server signs the page in by itself (no token). Elsewhere it refuses
// and the token form is shown as before.
async function localSignIn(){
  try{
    const r=await fetch('/v1/session/local',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    if(!r.ok) return false;
    csrf=(await r.json()).csrf; return true;
  }catch(e){return false}
}
(async()=>{
  if(await localSignIn()){showHud();await loadAll();timer=setInterval(loadAll,2000);return}
  api('/v1/devices').then(()=>loadAll()).then(ok=>{if(ok){showHud();timer=setInterval(loadAll,2000)}}).catch(()=>{showLogin()});
})();
</script>
</body>
</html>"""


LOOPBACK_CLIENTS = {"127.0.0.1", "::1"}
LOOPBACK_NAMES = {"127.0.0.1", "::1", "localhost"}


def local_signin_refusal(request: Request, enabled: bool = True) -> str | None:
    """Why this request may NOT get a token-free session (None means it may).

    Allowed only for the owner's own laptop: the TCP peer is loopback, the page was
    loaded from https://localhost or 127.0.0.1 (Host header, which defeats DNS
    rebinding), and the browser says the call comes from that same page (Origin and
    Sec-Fetch-Site), so no other website can trigger it.
    """
    from urllib.parse import urlsplit

    if not enabled:
        return "local sign-in is turned off in config.json"
    client = request.client.host if request.client else ""
    if client not in LOOPBACK_CLIENTS:
        return "only available on this computer"
    host = request.headers.get("host", "")
    if (urlsplit("//" + host).hostname or "") not in LOOPBACK_NAMES:
        return "open the dashboard at https://localhost or https://127.0.0.1"
    origin = request.headers.get("origin", "")
    o = urlsplit(origin)
    if o.scheme != "https" or o.netloc.lower() != host.lower():
        return "request did not come from the SYRUS dashboard"
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None and fetch_site != "same-origin":
        return "request did not come from the SYRUS dashboard"
    return None


def _issue_session(response: Response) -> dict[str, Any]:
    sid, csrf = create_session()
    response.set_cookie(
        SESSION_COOKIE, sid, max_age=SESSION_TTL_S, httponly=True,
        secure=True, samesite="strict", path="/",
    )
    return {"ok": True, "csrf": csrf, "expires_in_s": SESSION_TTL_S}


def add_ui(app: FastAPI, admin_dependency, local_signin_enabled: bool = True,
           audit: Any = None) -> None:
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def index() -> str:
        return PAGE

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        return Response(status_code=204)

    @app.post("/v1/session", dependencies=[Depends(admin_dependency)])
    async def session(response: Response) -> dict[str, Any]:
        return _issue_session(response)

    @app.post("/v1/session/local")
    async def local_session(request: Request, response: Response) -> dict[str, Any]:
        why = local_signin_refusal(request, local_signin_enabled)
        if why:
            raise HTTPException(403, why)
        if audit is not None:
            audit("user", "session.local_signin", {"client": request.client.host if request.client else ""})
        return _issue_session(response)

    @app.post("/v1/session/logout")
    async def logout(request: Request, response: Response) -> dict[str, bool]:
        sid = request.cookies.get(SESSION_COOKIE)
        if sid:
            clear_session(sid)
        response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return {"ok": True}

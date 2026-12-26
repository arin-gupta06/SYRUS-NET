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

from fastapi import Depends, FastAPI, Request, Response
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
  --bg:#02050a;
  --panel:rgba(7,12,22,0.66);
  --panel-solid:#060b14;
  --line:rgba(130,190,255,0.14);
  --line-bright:rgba(125,211,252,0.48);
  --text:#e8f0fa;
  --muted:#6d7f96;
  --cyan:#7dd3fc;
  --ice:#e0f2fe;
  --teal:#5eead4;
  --violet:#a78bfa;
  --ok:#34d399;
  --warn:#fbbf24;
  --bad:#fb7185;
  --mono:"Cascadia Code","JetBrains Mono","SFMono-Regular",ui-monospace,Consolas,monospace;
}
*{box-sizing:border-box}
html,body{height:100%;margin:0;background:radial-gradient(ellipse 68% 60% at 50% 45%,#0b1a2e 0%,#050a14 52%,#020408 100%);color:var(--text);font:13px/1.45 "Inter","Segoe UI",system-ui,-apple-system,sans-serif;overflow-x:hidden;-webkit-font-smoothing:antialiased}
body::before{content:"";position:fixed;inset:0;pointer-events:none;background-image:linear-gradient(rgba(125,211,252,0.03) 1px,transparent 1px),linear-gradient(90deg,rgba(125,211,252,0.03) 1px,transparent 1px);background-size:48px 48px;-webkit-mask-image:radial-gradient(circle at 50% 46%,#000 0%,transparent 72%);mask-image:radial-gradient(circle at 50% 46%,#000 0%,transparent 72%)}
.hidden{display:none!important}

/* Login */
#loginWrap{min-height:100vh;display:grid;place-items:center;padding:24px;position:relative;z-index:2}
.login-card{width:100%;max-width:420px;background:var(--panel);backdrop-filter:blur(22px);border:1px solid var(--line);border-radius:12px;padding:30px;box-shadow:inset 0 1px 0 rgba(186,230,253,0.16),0 30px 90px rgba(0,0,0,.78);position:relative}
.login-card::before,.login-card::after{content:"";position:absolute;width:14px;height:14px;border-color:rgba(125,211,252,0.55);border-style:solid;pointer-events:none}
.login-card::before{top:-1px;left:-1px;border-width:1px 0 0 1px;border-radius:12px 0 0 0}
.login-card::after{bottom:-1px;right:-1px;border-width:0 1px 1px 0;border-radius:0 0 12px 0}
.login-card h2{margin:0 0 4px;font-family:var(--mono);font-size:12px;letter-spacing:.18em;text-transform:uppercase;color:var(--cyan)}
.login-card label{display:grid;gap:8px;margin:18px 0;color:var(--muted);font-family:var(--mono);font-size:10px;letter-spacing:.14em;text-transform:uppercase}

/* Inputs & Buttons */
button,input,select{font:inherit;background:rgba(4,9,18,0.88);color:var(--text);border:1px solid var(--line);border-radius:6px;padding:8px 12px;transition:border-color .18s,background .18s,box-shadow .18s,color .18s}
button{cursor:pointer;background:rgba(13,22,38,0.72);font-family:var(--mono);font-size:11px;letter-spacing:.08em;text-transform:uppercase}
button:hover{border-color:var(--line-bright);background:rgba(20,35,60,0.9);color:#f0f9ff;box-shadow:0 0 16px rgba(125,211,252,0.12)}
button.primary{border-color:rgba(125,211,252,.5);background:linear-gradient(180deg,rgba(14,116,144,.38),rgba(8,47,73,.48));color:#e0f2fe}
button.primary:hover{box-shadow:0 0 20px rgba(56,189,248,0.28)}
button.danger{border-color:rgba(251,113,133,.32);color:#fda4af;background:rgba(76,5,25,0.28)}
button.danger:hover{border-color:var(--bad);background:rgba(136,19,55,.45);color:#ffe4e6}
button.icon-btn{width:34px;height:34px;padding:0;display:grid;place-items:center;border-radius:999px;background:rgba(12,19,34,0.7);border-color:rgba(125,211,252,0.18);color:#94a3b8}
button.icon-btn:hover{color:#e0f2fe;border-color:var(--line-bright)}
button.icon-btn.active{border-color:var(--cyan);box-shadow:0 0 16px rgba(125,211,252,.38);color:var(--cyan);background:rgba(14,116,144,0.22)}

/* HUD Shell */
#hud{min-height:100vh;display:grid;grid-template-rows:62px 1fr auto auto;padding:0 26px 14px;gap:8px;position:relative;z-index:1}
header.topbar{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding:0 2px;position:relative}
header.topbar::after{content:"";position:absolute;left:0;right:0;bottom:-1px;height:1px;background:linear-gradient(90deg,rgba(125,211,252,0.45),transparent 28%,transparent 72%,rgba(125,211,252,0.45))}
.brand{display:flex;align-items:center;gap:14px}
.brand-sep{width:1px;height:26px;background:linear-gradient(180deg,transparent,rgba(125,211,252,0.45),transparent)}
.brand-title{font-size:15px;font-weight:500;letter-spacing:.34em;color:#f1f5f9;line-height:1.1}
.brand-sub{font-family:var(--mono);font-size:9px;letter-spacing:.28em;color:var(--muted);text-transform:uppercase;margin-top:2px}
.top-meta{display:flex;align-items:center;gap:16px;font-family:var(--mono);font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:#94a3b8}
.top-status{display:inline-flex;align-items:center;gap:8px}
.top-divider{width:1px;height:16px;background:var(--line)}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block;background:var(--ok);box-shadow:0 0 10px var(--ok)}
.dot.warn{background:var(--warn);box-shadow:0 0 10px var(--warn)}
.dot.bad{background:var(--bad);box-shadow:0 0 10px var(--bad)}
.dot.violet{background:var(--violet);box-shadow:0 0 10px var(--violet)}
.dot.muted{background:#334155;box-shadow:none}
.bars{display:flex;align-items:flex-end;gap:2.5px;height:13px}
.bars i{display:block;width:2.5px;border-radius:1px;background:var(--cyan);opacity:.88;box-shadow:0 0 6px rgba(125,211,252,0.5)}

/* Main 3-column Stage */
.stage{display:grid;grid-template-columns:292px 1fr 292px;gap:20px;align-items:center;position:relative;min-height:510px}
.col{display:flex;flex-direction:column;gap:16px;z-index:2}
.card{background:var(--panel);backdrop-filter:blur(18px);border:1px solid var(--line);border-radius:10px;padding:15px 16px;box-shadow:inset 0 1px 0 rgba(186,230,253,0.12),0 20px 50px rgba(0,0,0,.52);position:relative}
.card::before,.card::after{content:"";position:absolute;width:10px;height:10px;border-color:rgba(125,211,252,0.42);border-style:solid;pointer-events:none}
.card::before{top:-1px;left:-1px;border-width:1px 0 0 1px;border-radius:10px 0 0 0}
.card::after{bottom:-1px;right:-1px;border-width:0 1px 1px 0;border-radius:0 0 10px 0}
.card-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:13px;padding-bottom:9px;border-bottom:1px solid rgba(148,163,184,0.1);font-family:var(--mono);font-size:10px;letter-spacing:.16em;color:#cbd5e1;text-transform:uppercase}
.card-head .left{display:flex;align-items:center;gap:8px}
.card-head svg{color:var(--cyan);opacity:.9}

/* Network State & Events */
.node-list{display:flex;flex-direction:column;gap:8px;max-height:255px;overflow:auto}
.node-item{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:7px;background:rgba(15,25,42,0.42);border:1px solid rgba(125,211,252,0.08);transition:border-color .16s}
.node-item:hover{border-color:rgba(125,211,252,0.28)}
.node-item .info{flex:1;min-width:0}
.node-item .name{font-weight:500;font-size:13px;color:#f1f5f9;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.node-item .sub{font-family:var(--mono);font-size:9px;letter-spacing:.1em;color:var(--muted);text-transform:uppercase;margin-top:2px}
.event-list{display:flex;flex-direction:column;gap:9px;max-height:175px;overflow:auto}
.event-row{display:flex;align-items:center;gap:9px;font-family:var(--mono);font-size:11px;color:#b8c7db}
.event-row .msg{flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.event-row .ts{font-size:10px;color:#55657d;font-variant-numeric:tabular-nums}

/* Centerpiece Neural Core */
.core-zone{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:480px}
#coreCanvas{width:100%;max-width:680px;height:460px;display:block;cursor:pointer}
.core-speech{max-width:560px;text-align:center;margin-top:-22px;padding:9px 18px;border-radius:8px;background:rgba(6,11,22,0.78);border:1px solid rgba(125,211,252,0.2);backdrop-filter:blur(12px);font-size:13px;color:#dbeafe;min-height:38px;z-index:3;box-shadow:inset 0 1px 0 rgba(186,230,253,0.12),0 10px 30px rgba(0,0,0,0.45)}
.approval-overlay{margin-top:10px;max-width:560px;width:100%;background:rgba(20,15,6,0.9);border:1px solid rgba(251,191,36,0.55);border-radius:10px;padding:13px 16px;z-index:4;box-shadow:inset 0 1px 0 rgba(253,230,138,0.2),0 0 36px rgba(251,191,36,0.16)}
.approval-overlay .title{font-family:var(--mono);font-size:10px;letter-spacing:.16em;text-transform:uppercase;color:var(--warn);margin-bottom:5px}

/* Right Column */
.obj-title{font-size:15px;font-weight:500;color:#f8fafc;margin-bottom:3px;letter-spacing:.01em}
.obj-sub{font-family:var(--mono);font-size:10px;letter-spacing:.12em;color:var(--muted);text-transform:uppercase;margin-bottom:12px}
.progress-wrap{display:flex;align-items:center;gap:10px;margin-bottom:10px;font-family:var(--mono);font-size:11px;color:#bae6fd}
.progress-bar{flex:1;height:4px;border-radius:99px;background:rgba(148,163,184,0.16);overflow:hidden}
.progress-bar > i{display:block;height:100%;background:linear-gradient(90deg,#0284c7,#7dd3fc,#e0f2fe);border-radius:99px;box-shadow:0 0 10px rgba(125,211,252,0.7);transition:width .35s ease}
.metric{display:flex;align-items:center;justify-content:space-between;padding:9px 0;border-bottom:1px solid rgba(148,163,184,0.08)}
.metric:last-child{border-bottom:0;padding-bottom:2px}
.metric .label{font-family:var(--mono);font-size:9.5px;letter-spacing:.14em;color:var(--muted);text-transform:uppercase}
.metric .val{font-family:var(--mono);font-size:12px;font-weight:600;color:#e0f2fe;letter-spacing:.06em;margin-top:2px}

/* Bottom Command Bar */
.cmd-wrap{display:flex;justify-content:center;z-index:5;padding-top:2px}
.cmd-bar{width:100%;max-width:780px;display:flex;align-items:center;gap:12px;padding:7px 10px 7px 18px;border-radius:999px;background:rgba(8,14,26,0.82);backdrop-filter:blur(20px);border:1px solid rgba(125,211,252,0.22);box-shadow:inset 0 1px 0 rgba(186,230,253,0.14),0 18px 48px rgba(0,0,0,.62);transition:border-color .2s,box-shadow .2s}
.cmd-bar:focus-within{border-color:rgba(125,211,252,0.58);box-shadow:inset 0 1px 0 rgba(186,230,253,0.2),0 0 28px rgba(56,189,248,0.16),0 18px 48px rgba(0,0,0,.65)}
#waveCanvas{width:84px;height:28px;flex-shrink:0}
.cmd-divider{width:1px;height:22px;background:rgba(125,211,252,0.16)}
#askInput{flex:1;border:0;background:transparent;padding:7px 4px;font-size:13.5px;letter-spacing:.01em;outline:none;color:#f1f5f9}
#askInput::placeholder{color:#5a6d85}

/* Footer */
footer.statusbar{display:flex;align-items:center;justify-content:space-between;font-family:var(--mono);font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:#64748b;padding:4px 2px 0}
.footer-left{display:inline-flex;align-items:center;gap:8px}
.footer-left svg{color:var(--ok)}
.status-pill{display:inline-flex;align-items:center;gap:9px;padding:6px 14px;border-radius:999px;background:rgba(8,14,26,0.88);border:1px solid rgba(125,211,252,0.2);color:#dbeafe;box-shadow:inset 0 1px 0 rgba(186,230,253,0.1)}

/* Operations Drawer */
#opsDrawer{position:fixed;inset:0;background:rgba(2,4,9,0.82);backdrop-filter:blur(12px);z-index:20;display:grid;place-items:center;padding:24px}
.drawer-panel{width:100%;max-width:980px;max-height:86vh;overflow:auto;background:#070c16;border:1px solid var(--line-bright);border-radius:12px;padding:22px;display:grid;gap:16px;box-shadow:0 30px 90px rgba(0,0,0,.8)}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:8px 9px;border-bottom:1px solid var(--line);vertical-align:top;font-size:12px}
th{font-family:var(--mono);color:var(--muted);text-transform:uppercase;font-size:9.5px;letter-spacing:.12em}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.small{font-size:11px}.muted{color:var(--muted)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}

::-webkit-scrollbar{width:5px;height:5px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:rgba(125,211,252,0.2);border-radius:99px}

@media (max-width:1040px){
  .stage{grid-template-columns:1fr}
  .core-zone{order:-1;min-height:380px}
  #coreCanvas{height:350px}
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

// ---------------- 3D Holographic Gyroscopic Neural Core + Speech Waveform ----------------
(function initCore(){
  const c=$('coreCanvas'), ctx=c.getContext('2d');
  const wc=$('waveCanvas'), wctx=wc.getContext('2d');
  const dpr=Math.min(2,window.devicePixelRatio||1);
  c.width=680*dpr; c.height=460*dpr; ctx.scale(dpr,dpr);
  wc.width=84*dpr; wc.height=28*dpr; wctx.scale(dpr,dpr);
  let t=0;

  // Precompute geodesic icosahedron core
  const phi=(1+Math.sqrt(5))/2;
  const rawV=[[-1,phi,0],[1,phi,0],[-1,-phi,0],[1,-phi,0],[0,-1,phi],[0,1,phi],[0,-1,-phi],[0,1,-phi],[phi,0,-1],[phi,0,1],[-phi,0,-1],[-phi,0,1]];
  const icoV=rawV.map(([x,y,z])=>{const l=Math.hypot(x,y,z);return [x/l,y/l,z/l]});
  const icoE=[];
  for(let i=0;i<icoV.length;i++)for(let j=i+1;j<icoV.length;j++){
    const d=Math.hypot(icoV[i][0]-icoV[j][0],icoV[i][1]-icoV[j][1],icoV[i][2]-icoV[j][2]);
    if(d<1.12)icoE.push([i,j]);
  }

  function rot3(p,ax,ay,az){
    let [x,y,z]=p;
    let c1=Math.cos(ax),s1=Math.sin(ax);
    [y,z]=[y*c1-z*s1,y*s1+z*c1];
    let c2=Math.cos(ay),s2=Math.sin(ay);
    [x,z]=[x*c2+z*s2,-x*s2+z*c2];
    let c3=Math.cos(az),s3=Math.sin(az);
    [x,y]=[x*c3-y*s3,x*s3+y*c3];
    return [x,y,z];
  }

  function drawGimbal(cx,cy,radius,ax,ay,az,color,thickness,segs){
    const pts=[];
    for(let i=0;i<=segs;i++){
      const a=(i/segs)*Math.PI*2;
      const p=rot3([Math.cos(a)*radius,Math.sin(a)*radius,0],ax,ay,az);
      const scale=460/(460+p[2]);
      pts.push({x:cx+p[0]*scale,y:cy+p[1]*scale,z:p[2]});
    }
    for(let i=0;i<segs;i++){
      const a=pts[i],b=pts[i+1];
      const depth=1-Math.min(1,Math.max(0,(a.z+radius)/(radius*2)));
      ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);
      ctx.strokeStyle=color;
      ctx.globalAlpha=0.14+depth*0.76;
      ctx.lineWidth=thickness*(0.6+depth*0.75);
      ctx.stroke();
      if(i%6===0){
        ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(a.x+(a.x-cx)*0.045,a.y+(a.y-cy)*0.045);
        ctx.globalAlpha=depth*0.5;ctx.lineWidth=1;ctx.stroke();
      }
    }
  }

  function frame(){
    t+=0.015;
    if(isSpeaking){speakLevel=Math.max(0.28,speakLevel*0.86+(Math.sin(t*19)*0.35+0.48)*0.26)}
    else{speakLevel*=0.86}

    const W=680,H=460,cx=W/2,cy=H/2-18;
    ctx.clearRect(0,0,W,H);

    const speed=coreMode==='thinking'?2.4:isSpeaking?1.95:coreMode==='listening'?1.45:0.65;
    const pulse=isSpeaking?1+speakLevel*0.1:coreMode==='listening'?1+Math.sin(t*6)*0.035:1+Math.sin(t*1.8)*0.015;
    const rgb=coreMode==='attention'?'251,191,36':coreMode==='listening'?'94,234,212':'125,211,252';
    const mainColor=`rgb(${rgb})`;

    // Vertical axial beam
    const beamGlow=ctx.createLinearGradient(cx-24,0,cx+24,0);
    beamGlow.addColorStop(0,`rgba(${rgb},0)`);
    beamGlow.addColorStop(0.5,`rgba(${rgb},${isSpeaking?0.22:0.11})`);
    beamGlow.addColorStop(1,`rgba(${rgb},0)`);
    ctx.fillStyle=beamGlow;ctx.fillRect(cx-24,0,48,H-36);
    const beamCore=ctx.createLinearGradient(cx,0,cx,H);
    beamCore.addColorStop(0,`rgba(224,242,254,0)`);
    beamCore.addColorStop(0.45,`rgba(224,242,254,${isSpeaking?0.7:0.42})`);
    beamCore.addColorStop(0.9,`rgba(224,242,254,${isSpeaking?0.5:0.25})`);
    beamCore.addColorStop(1,`rgba(224,242,254,0)`);
    ctx.fillStyle=beamCore;ctx.fillRect(cx-1.2,0,2.4,H-30);

    // Holographic pedestal
    ctx.save();
    const pedGrad=ctx.createRadialGradient(cx,H-42,6,cx,H-42,190);
    pedGrad.addColorStop(0,`rgba(${rgb},0.28)`);
    pedGrad.addColorStop(0.5,`rgba(${rgb},0.07)`);
    pedGrad.addColorStop(1,`rgba(${rgb},0)`);
    ctx.fillStyle=pedGrad;
    ctx.beginPath();ctx.ellipse(cx,H-42,190,26,0,0,Math.PI*2);ctx.fill();
    for(const [rx,ry,al] of [[86,11,0.55],[128,16,0.34],[172,22,0.18]]){
      ctx.strokeStyle=`rgba(${rgb},${al})`;ctx.lineWidth=1.1;
      ctx.beginPath();ctx.ellipse(cx,H-42,rx,ry,0,0,Math.PI*2);ctx.stroke();
    }
    ctx.restore();

    // Outer orbital plane
    ctx.save();
    ctx.translate(cx,cy);ctx.rotate(-0.14);
    ctx.strokeStyle=`rgba(${rgb},0.18)`;ctx.lineWidth=1;
    ctx.beginPath();ctx.ellipse(0,0,235*pulse,82*pulse,0,0,Math.PI*2);ctx.stroke();
    ctx.setLineDash([4,8]);ctx.strokeStyle=`rgba(${rgb},0.14)`;
    ctx.beginPath();ctx.ellipse(0,0,204*pulse,66*pulse,0,0,Math.PI*2);ctx.stroke();
    ctx.restore();

    // 3D Gimbal Rings
    ctx.save();
    drawGimbal(cx,cy,134*pulse,0.95+t*0.25*speed,t*0.55*speed,0.35,mainColor,3.0,72);
    drawGimbal(cx,cy,116*pulse,-0.65-t*0.4*speed,t*0.85*speed,-0.45,'#bae6fd',2.4,68);
    drawGimbal(cx,cy,98*pulse,1.25,t*0.35*speed,0.9-t*0.65*speed,mainColor,1.7,60);
    drawGimbal(cx,cy,74*pulse,t*0.7*speed,0.8-t*0.5*speed,0.2,'#e0f2fe',1.2,48);
    ctx.restore();

    // 3D Geodesic Core Lattice
    const coreR=(44+speakLevel*14)*pulse;
    const proj=icoV.map(v=>{
      const p=rot3(v,t*0.5*speed,t*0.85*speed,t*0.25*speed);
      const s=320/(320+p[2]*coreR);
      return {x:cx+p[0]*coreR*s,y:cy+p[1]*coreR*s,z:p[2]};
    });
    const aura=ctx.createRadialGradient(cx,cy,2,cx,cy,coreR*2.1);
    aura.addColorStop(0,'rgba(255,255,255,0.92)');
    aura.addColorStop(0.28,`rgba(${rgb},0.55)`);
    aura.addColorStop(0.62,`rgba(${rgb},0.12)`);
    aura.addColorStop(1,`rgba(${rgb},0)`);
    ctx.fillStyle=aura;ctx.beginPath();ctx.arc(cx,cy,coreR*2.1,0,Math.PI*2);ctx.fill();

    for(const [i,j] of icoE){
      const a=proj[i],b=proj[j];
      const depth=0.25+(1-(a.z+b.z)/2)*0.4;
      ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);
      ctx.strokeStyle=`rgba(224,242,254,${Math.min(0.95,depth)})`;
      ctx.lineWidth=1.1;ctx.stroke();
    }
    for(const p of proj){
      ctx.fillStyle=`rgba(255,255,255,${0.4+(1-p.z)*0.3})`;
      ctx.beginPath();ctx.arc(p.x,p.y,1.6,0,Math.PI*2);ctx.fill();
    }

    // Orbiting mini wireframe satellite nodes
    for(let k=0;k<2;k++){
      const ang=t*0.7*speed+k*Math.PI;
      const sx=cx+Math.cos(ang)*226*pulse, sy=cy+Math.sin(ang)*78*pulse-Math.cos(ang)*28;
      ctx.save();ctx.translate(sx,sy);ctx.rotate(t*0.9+k);
      ctx.strokeStyle=`rgba(${rgb},0.65)`;ctx.lineWidth=1;
      ctx.beginPath();ctx.moveTo(0,-14);ctx.lineTo(13,0);ctx.lineTo(0,14);ctx.lineTo(-13,0);ctx.closePath();ctx.stroke();
      ctx.beginPath();ctx.moveTo(-13,0);ctx.lineTo(13,0);ctx.moveTo(0,-14);ctx.lineTo(0,14);ctx.stroke();
      ctx.restore();
    }

    // Crisp mirrored speech waveform equalizer
    wctx.clearRect(0,0,84,28);
    const bars=15, mid=14;
    for(let i=0;i<bars;i++){
      const edge=1-Math.abs(i-(bars-1)/2)/((bars-1)/2)*0.55;
      const amp=isSpeaking?(0.22+0.78*Math.abs(Math.sin(t*16+i*0.65))*speakLevel*edge):(coreMode==='listening'?0.22+0.55*Math.abs(Math.sin(t*10+i*0.55))*edge:(0.12+0.12*Math.sin(t*2.8+i*0.6))*edge);
      const bh=Math.max(2.5,amp*24);
      wctx.fillStyle=i%2===0?mainColor:'#e0f2fe';
      wctx.globalAlpha=0.55+amp*0.45;
      wctx.fillRect(i*5.6+1,mid-bh/2,2.6,bh);
    }
    wctx.globalAlpha=1;
    requestAnimationFrame(frame);
  }
  frame();
})();

// Check existing session cookie on page load with a single lightweight call.
api('/v1/devices').then(()=>loadAll()).then(ok=>{if(ok){showHud();timer=setInterval(loadAll,2000)}}).catch(()=>{showLogin()});
</script>
</body>
</html>"""


def add_ui(app: FastAPI, admin_dependency) -> None:
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def index() -> str:
        return PAGE

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        return Response(status_code=204)

    @app.post("/v1/session", dependencies=[Depends(admin_dependency)])
    async def session(response: Response) -> dict[str, Any]:
        sid, csrf = create_session()
        response.set_cookie(
            SESSION_COOKIE, sid, max_age=SESSION_TTL_S, httponly=True,
            secure=True, samesite="strict", path="/",
        )
        return {"ok": True, "csrf": csrf, "expires_in_s": SESSION_TTL_S}

    @app.post("/v1/session/logout")
    async def logout(request: Request, response: Response) -> dict[str, bool]:
        sid = request.cookies.get(SESSION_COOKIE)
        if sid:
            clear_session(sid)
        response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return {"ok": True}

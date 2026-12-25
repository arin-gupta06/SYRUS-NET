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
  --bg:#04070d;
  --panel:rgba(11,16,27,0.72);
  --panel-solid:#0b101b;
  --line:rgba(120,175,255,0.16);
  --line-bright:rgba(125,211,252,0.42);
  --text:#e6edf7;
  --muted:#7f8ea3;
  --cyan:#7dd3fc;
  --teal:#5eead4;
  --violet:#a78bfa;
  --ok:#34d399;
  --warn:#fbbf24;
  --bad:#fb7185;
}
*{box-sizing:border-box}
html,body{height:100%;margin:0;background:radial-gradient(circle at 50% 44%,#0e1b2e 0%,#060a13 46%,#03050a 100%);color:var(--text);font:13px/1.45 "Inter",system-ui,-apple-system,"Segoe UI",sans-serif;overflow-x:hidden}
.hidden{display:none!important}

/* Login */
#loginWrap{min-height:100vh;display:grid;place-items:center;padding:24px}
.login-card{width:100%;max-width:410px;background:var(--panel);backdrop-filter:blur(18px);border:1px solid var(--line);border-radius:16px;padding:28px;box-shadow:0 24px 80px rgba(0,0,0,.65)}
.login-card h2{margin:0 0 6px;font-size:16px;letter-spacing:.12em;text-transform:uppercase}
.login-card label{display:grid;gap:6px;margin:16px 0;color:var(--muted);font-size:12px}

/* Inputs & Buttons */
button,input,select{font:inherit;background:rgba(7,11,20,0.85);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px 11px;transition:border-color .18s,background .18s,transform .12s}
button{cursor:pointer;background:rgba(19,28,46,0.8)}
button:hover{border-color:var(--line-bright);background:rgba(28,41,66,0.9)}
button.primary{border-color:rgba(125,211,252,.45);background:rgba(14,116,144,.32);color:#e0f2fe}
button.danger{border-color:rgba(251,113,133,.35);color:#fecdd3}
button.danger:hover{border-color:var(--bad);background:rgba(159,18,57,.35)}
button.icon-btn{width:36px;height:36px;padding:0;display:grid;place-items:center;border-radius:50%;background:rgba(17,24,39,0.75)}
button.icon-btn.active{border-color:var(--cyan);box-shadow:0 0 14px rgba(125,211,252,.45);color:var(--cyan)}

/* HUD Shell */
#hud{min-height:100vh;display:grid;grid-template-rows:64px 1fr auto auto;padding:0 22px 14px;gap:10px;position:relative}
header.topbar{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding:0 4px}
.brand{display:flex;align-items:center;gap:12px}
.brand-title{font-size:15px;font-weight:600;letter-spacing:.22em;color:#f1f5f9}
.brand-sub{font-size:10px;letter-spacing:.22em;color:var(--muted);text-transform:uppercase}
.top-meta{display:flex;align-items:center;gap:18px;font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;background:var(--ok);box-shadow:0 0 10px currentColor}
.dot.warn{background:var(--warn);color:var(--warn)}
.dot.bad{background:var(--bad);color:var(--bad)}
.dot.violet{background:var(--violet);color:var(--violet)}
.dot.muted{background:#475569;box-shadow:none}
.bars{display:flex;align-items:flex-end;gap:2px;height:14px}
.bars i{display:block;width:3px;border-radius:1px;background:var(--cyan);opacity:.85}

/* Main 3-column Grid */
.stage{display:grid;grid-template-columns:300px 1fr 300px;gap:18px;align-items:center;position:relative;min-height:500px}
.col{display:flex;flex-direction:column;gap:16px;z-index:2}
.card{background:var(--panel);backdrop-filter:blur(16px);border:1px solid var(--line);border-radius:14px;padding:15px 16px;box-shadow:0 16px 40px rgba(0,0,0,.45)}
.card-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;font-size:11px;letter-spacing:.14em;color:#cbd5e1;text-transform:uppercase}
.card-head .left{display:flex;align-items:center;gap:8px}

/* Network State & Events */
.node-list{display:flex;flex-direction:column;gap:10px;max-height:245px;overflow:auto}
.node-item{display:flex;align-items:center;gap:10px;padding:6px 8px;border-radius:9px;background:rgba(15,23,42,0.45);border:1px solid rgba(148,163,184,0.08)}
.node-item .info{flex:1;min-width:0}
.node-item .name{font-weight:500;color:#f1f5f9;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.node-item .sub{font-size:10px;letter-spacing:.08em;color:var(--muted);text-transform:uppercase}
.event-list{display:flex;flex-direction:column;gap:8px;max-height:175px;overflow:auto}
.event-row{display:flex;align-items:center;gap:8px;font-size:12px;color:#cbd5e1}
.event-row .msg{flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.event-row .ts{font-size:11px;color:var(--muted);font-variant-numeric:tabular-nums}

/* Centerpiece Neural Core */
.core-zone{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:460px}
#coreCanvas{width:100%;max-width:620px;height:440px;display:block;cursor:pointer}
.core-speech{max-width:540px;text-align:center;margin-top:-18px;padding:8px 16px;border-radius:12px;background:rgba(8,13,24,0.72);border:1px solid var(--line);backdrop-filter:blur(10px);font-size:13px;color:#dbeafe;min-height:38px;z-index:3}
.approval-overlay{margin-top:10px;max-width:540px;width:100%;background:rgba(24,18,10,0.86);border:1px solid rgba(251,191,36,0.5);border-radius:12px;padding:12px 14px;z-index:4;box-shadow:0 0 30px rgba(251,191,36,0.18)}
.approval-overlay .title{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--warn);margin-bottom:4px}

/* Right Column: Objective & Permits */
.obj-title{font-size:15px;font-weight:500;color:#f8fafc;margin-bottom:2px}
.obj-sub{font-size:11px;letter-spacing:.1em;color:var(--muted);text-transform:uppercase;margin-bottom:10px}
.progress-wrap{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.progress-bar{flex:1;height:6px;border-radius:99px;background:rgba(148,163,184,0.16);overflow:hidden}
.progress-bar > i{display:block;height:100%;background:linear-gradient(90deg,#38bdf8,#a5f3fc);border-radius:99px;transition:width .35s ease}
.metric{display:flex;align-items:center;gap:12px;padding:7px 0;border-bottom:1px solid rgba(148,163,184,0.08)}
.metric:last-child{border-bottom:0}
.metric .label{font-size:10px;letter-spacing:.1em;color:var(--muted);text-transform:uppercase}
.metric .val{font-size:13px;font-weight:500;color:#f1f5f9}

/* Bottom Command Bar */
.cmd-wrap{display:flex;justify-content:center;z-index:5}
.cmd-bar{width:100%;max-width:740px;display:flex;align-items:center;gap:12px;padding:8px 12px 8px 16px;border-radius:999px;background:rgba(11,16,28,0.82);backdrop-filter:blur(16px);border:1px solid var(--line);box-shadow:0 12px 40px rgba(0,0,0,.55)}
.cmd-bar:focus-within{border-color:var(--line-bright)}
#waveCanvas{width:76px;height:28px;flex-shrink:0}
#askInput{flex:1;border:0;background:transparent;padding:6px 4px;font-size:14px;outline:none;color:#f8fafc}
#askInput::placeholder{color:#64748b}

/* Footer */
footer.statusbar{display:flex;align-items:center;justify-content:space-between;font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);padding:4px 4px 0}
.status-pill{display:inline-flex;align-items:center;gap:8px;padding:5px 12px;border-radius:999px;background:rgba(11,16,28,0.85);border:1px solid var(--line);color:#cbd5e1}

/* Operations Drawer */
#opsDrawer{position:fixed;inset:0;background:rgba(3,5,10,0.75);backdrop-filter:blur(8px);z-index:20;display:grid;place-items:center;padding:20px}
.drawer-panel{width:100%;max-width:960px;max-height:86vh;overflow:auto;background:#0a0f1a;border:1px solid var(--line-bright);border-radius:16px;padding:20px;display:grid;gap:16px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top;font-size:12px}
th{color:var(--muted);text-transform:uppercase;font-size:10px;letter-spacing:.08em}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.small{font-size:11px}.muted{color:var(--muted)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}

@media (max-width:1020px){
  .stage{grid-template-columns:1fr}
  .core-zone{order:-1;min-height:360px}
  #coreCanvas{height:340px}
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
      <svg width="28" height="28" viewBox="0 0 32 32" fill="none">
        <path d="M16 2L6 12l10 5 10-5L16 2z" stroke="#7dd3fc" stroke-width="1.7"/>
        <path d="M6 20l10 10 10-10-10-5-10 5z" stroke="#bae6fd" stroke-width="1.7"/>
      </svg>
      <div>
        <div class="brand-title">SYRUS-NET</div>
        <div class="brand-sub">NETWORK COMMAND</div>
      </div>
    </div>
    <div class="top-meta">
      <span><i id="authDot" class="dot"></i> <span id="authLabel">AUTHORITY ONLINE</span></span>
      <span id="fabricLabel">LOCAL FABRIC</span>
      <span class="bars" aria-hidden="true"><i style="height:5px"></i><i style="height:8px"></i><i style="height:11px"></i><i style="height:14px"></i></span>
      <button id="openOps" class="small">Console</button>
      <button id="emergencyStop" class="danger small">Stop</button>
      <button id="logout" class="small">Sign out</button>
    </div>
  </header>

  <main class="stage">
    <div class="col">
      <section class="card">
        <div class="card-head"><span class="left"><span>NETWORK STATE</span></span><span id="nodeCount" class="muted">0</span></div>
        <div id="networkState" class="node-list"><span class="muted small">No devices enrolled</span></div>
      </section>
      <section class="card">
        <div class="card-head"><span class="left"><span>LIVE EVENTS</span></span><span class="muted">AUDIT</span></div>
        <div id="liveEvents" class="event-list"><span class="muted small">Waiting for events…</span></div>
      </section>
    </div>

    <div class="core-zone">
      <canvas id="coreCanvas" width="620" height="440" title="Click to toggle voice status"></canvas>
      <div id="coreSpeech" class="core-speech">SYRUS observing local fabric.</div>
      <div id="approvalOverlay" class="approval-overlay hidden"></div>
    </div>

    <div class="col">
      <section class="card">
        <div class="card-head"><span class="left"><span>ACTIVE OBJECTIVE</span></span><button id="newGoalBtn" class="small" style="padding:3px 8px">+ Goal</button></div>
        <div id="activeObjective"><span class="muted small">No active objective</span></div>
      </section>
      <section class="card">
        <div class="card-head"><span class="left"><span>PERMITS</span></span><span id="auditBadge" class="ok small">VERIFIED</span></div>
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
      <canvas id="waveCanvas" width="76" height="28"></canvas>
      <input id="askInput" placeholder="Ask SYRUS to coordinate an outcome..." autocomplete="off">
      <button id="micBtn" class="icon-btn" title="Speak command (Web Speech)">🎤</button>
      <button id="ttsToggle" class="icon-btn active" title="Toggle spoken voice responses">🔊</button>
      <button id="sendAsk" class="icon-btn primary" title="Send">➤</button>
    </div>
  </div>

  <footer class="statusbar">
    <div><span id="auditFooter">LOCAL AUTHORITY · AUDIT VERIFIED</span></div>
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

// ---------------- Gyroscopic Neural Core + Speech-Reactive Waveform ----------------
(function initCore(){
  const c=$('coreCanvas'), ctx=c.getContext('2d');
  const wc=$('waveCanvas'), wctx=wc.getContext('2d');
  let t=0;

  function drawRing(cx,cy,rx,ry,rot,glow,alpha){
    ctx.save();
    ctx.translate(cx,cy);
    ctx.rotate(rot);
    ctx.beginPath();
    ctx.ellipse(0,0,rx,ry,0,0,Math.PI*2);
    ctx.strokeStyle=glow;
    ctx.globalAlpha=alpha;
    ctx.lineWidth=3.2;
    ctx.shadowColor=glow;
    ctx.shadowBlur=18;
    ctx.stroke();
    ctx.beginPath();
    ctx.ellipse(0,0,rx-7,ry-7,0,0,Math.PI*2);
    ctx.lineWidth=1;
    ctx.globalAlpha=alpha*0.55;
    ctx.stroke();
    ctx.restore();
  }

  function frame(){
    t+=0.016;
    if(isSpeaking){speakLevel=Math.max(0.25,speakLevel*0.88+(Math.sin(t*18)*0.35+0.45)*0.25)}
    else{speakLevel*=0.85}

    const W=c.width, H=c.height, cx=W/2, cy=H/2-12;
    ctx.clearRect(0,0,W,H);

    const speed=coreMode==='thinking'?2.6:isSpeaking?2.1:coreMode==='listening'?1.6:0.75;
    const pulse=isSpeaking?1+speakLevel*0.11:coreMode==='listening'?1+Math.sin(t*6)*0.04:1+Math.sin(t*2)*0.018;
    const mainColor=coreMode==='attention'?'#fbbf24':coreMode==='listening'?'#5eead4':'#7dd3fc';

    // Vertical energy beam
    const beam=ctx.createLinearGradient(cx,0,cx,H);
    beam.addColorStop(0,'rgba(125,211,252,0)');
    beam.addColorStop(0.5,isSpeaking?'rgba(125,211,252,0.34)':'rgba(125,211,252,0.16)');
    beam.addColorStop(1,'rgba(125,211,252,0)');
    ctx.fillStyle=beam;
    ctx.fillRect(cx-3,0,6,H-28);

    // Pedestal rings
    ctx.save();
    ctx.strokeStyle=mainColor;ctx.globalAlpha=0.35;ctx.lineWidth=1.5;
    ctx.beginPath();ctx.ellipse(cx,H-36,135,18,0,0,Math.PI*2);ctx.stroke();
    ctx.globalAlpha=0.18;
    ctx.beginPath();ctx.ellipse(cx,H-36,175,24,0,0,Math.PI*2);ctx.stroke();
    ctx.restore();

    // Outer orbital track
    ctx.save();
    ctx.strokeStyle='rgba(148,163,184,0.22)';ctx.lineWidth=1;
    ctx.beginPath();ctx.ellipse(cx,cy,210*pulse,84*pulse,-0.16,0,Math.PI*2);ctx.stroke();
    ctx.restore();

    // Gyroscopic rings
    drawRing(cx,cy,128*pulse,128*pulse,t*0.4*speed,mainColor,0.75);
    drawRing(cx,cy,112*pulse,52*pulse,0.58+t*0.9*speed,'#bae6fd',0.85);
    drawRing(cx,cy,112*pulse,52*pulse,-0.58-t*0.75*speed,mainColor,0.85);
    drawRing(cx,cy,76*pulse,76*pulse,-t*1.1*speed,'#e0f2fe',0.6);

    // Inner glowing geodesic core
    const rCore=(34+speakLevel*12)*pulse;
    const grad=ctx.createRadialGradient(cx,cy,2,cx,cy,rCore*1.9);
    grad.addColorStop(0,'#ffffff');
    grad.addColorStop(0.35,mainColor);
    grad.addColorStop(1,'rgba(14,165,233,0)');
    ctx.fillStyle=grad;
    ctx.beginPath();ctx.arc(cx,cy,rCore*1.9,0,Math.PI*2);ctx.fill();

    // Orbiting satellites
    for(let i=0;i<2;i++){
      const ang=t*0.9*speed+(i*Math.PI);
      const ox=cx+Math.cos(ang)*168*pulse, oy=cy+Math.sin(ang)*58*pulse;
      ctx.fillStyle='#e0f2fe';
      ctx.beginPath();ctx.arc(ox,oy,6,0,Math.PI*2);ctx.fill();
    }

    // Bottom waveform equalizer
    wctx.clearRect(0,0,wc.width,wc.height);
    const bars=13;
    for(let i=0;i<bars;i++){
      const amp=isSpeaking?(0.25+0.75*Math.abs(Math.sin(t*14+i*0.65))*speakLevel):(coreMode==='listening'?0.25+0.5*Math.abs(Math.sin(t*9+i*0.5)):0.14+0.12*Math.sin(t*3+i*0.6));
      const bh=Math.max(3,amp*wc.height*0.9);
      wctx.fillStyle=mainColor;
      wctx.fillRect(i*6, (wc.height-bh)/2, 3, bh);
    }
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

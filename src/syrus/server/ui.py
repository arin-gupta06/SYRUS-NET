"""Local operator dashboard for SYRUS-NET.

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
<title>SYRUS-NET</title>
<style>
:root{color-scheme:dark;--bg:#07090f;--panel:#10141f;--line:#242b3b;--text:#e7ecf5;--muted:#8c97ab;--accent:#5eead4;--bad:#fb7185;--warn:#fbbf24}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 system-ui,Segoe UI,sans-serif}
header{display:flex;align-items:center;gap:14px;padding:16px 24px;border-bottom:1px solid var(--line);position:sticky;top:0;background:#07090fee;backdrop-filter:blur(8px)}
h1{font-size:18px;margin:0;letter-spacing:.08em}h2{font-size:14px;margin:0 0 12px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}
main{padding:20px 24px;display:grid;gap:18px;grid-template-columns:repeat(auto-fit,minmax(340px,1fr))}section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px;overflow:auto}
.wide{grid-column:1/-1}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:500;font-size:12px}
button,input,select,textarea{font:inherit;background:#0b0f18;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:7px 9px}
button{cursor:pointer;background:#182132}button:hover{border-color:var(--accent)}button.danger:hover{border-color:var(--bad)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.muted{color:var(--muted)}.ok{color:var(--accent)}.bad{color:var(--bad)}.warn{color:var(--warn)}
.pill{display:inline-block;padding:2px 7px;border-radius:99px;background:#182132;font-size:12px}.hidden{display:none}
#login{max-width:420px;margin:12vh auto}label{display:grid;gap:5px;margin:10px 0;color:var(--muted)}pre{white-space:pre-wrap;word-break:break-word;max-height:260px;overflow:auto;background:#090c14;padding:10px;border-radius:6px}
.approval{border-left:3px solid var(--warn);padding-left:10px;margin:10px 0}.small{font-size:12px}.grow{flex:1}
</style>
</head>
<body>
<header><h1>SYRUS-NET</h1><span id="status" class="muted">connecting…</span><span class="grow"></span><button id="refresh">Refresh</button><button id="logout" class="hidden">Log out</button></header>
<section id="login" class="hidden">
  <h2>Operator sign in</h2>
  <label>Admin token<input id="token" type="password" autocomplete="off"></label>
  <button id="signin">Sign in</button>
  <p id="loginError" class="bad"></p>
  <p class="muted small">The token is in <code>~/.syrus/server/admin_token</code> on the control-plane host.</p>
</section>
<main id="app" class="hidden">
  <section class="wide"><h2>Pending approvals</h2><div id="approvals" class="muted">None</div></section>
  <section class="wide"><h2>Consent grants</h2><div id="grants" class="muted">None</div></section>
  <section class="wide"><h2>Run a task</h2>
    <div class="row">
      <select id="targetType"><option value="device">Device</option><option value="agent">Agent</option></select>
      <input id="targetName" placeholder="target name" size="18">
      <input id="capability" placeholder="capability" size="20">
      <input id="args" placeholder='args JSON, e.g. {"path":"D:/Shared"}' class="grow">
      <button id="runTask">Run</button>
    </div>
    <p id="taskError" class="bad small"></p>
  </section>
  <section><h2>Devices</h2><div id="devices"></div></section>
  <section><h2>Independent agents</h2><div id="agents"></div></section>
  <section class="wide"><h2>Tasks</h2><div id="tasks"></div></section>
  <section class="wide"><h2>Audit</h2><button id="verify">Verify chain</button> <span id="auditResult" class="muted"></span></section>
</main>
<script>
let csrf=null, timer=null;
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(path,opts={}){
  opts.headers=Object.assign({'Content-Type':'application/json'},opts.headers||{});
  if(opts.method&&opts.method!=='GET') opts.headers['X-CSRF-Token']=csrf||'';
  const r=await fetch(path,opts);
  if(r.status===401){showLogin();throw new Error('unauthorized')}
  if(!r.ok){let msg=await r.text();throw new Error(msg)}
  return r.json();
}
function showLogin(){$('login').classList.remove('hidden');$('app').classList.add('hidden');$('logout').classList.add('hidden');if(timer)clearInterval(timer)}
function showApp(){$('login').classList.add('hidden');$('app').classList.remove('hidden');$('logout').classList.remove('hidden')}
$('signin').onclick=async()=>{
  try{
    const r=await fetch('/v1/session',{method:'POST',headers:{'Authorization':'Bearer '+$('token').value,'Content-Type':'application/json'},body:'{}'});
    if(!r.ok) throw new Error('sign-in failed: '+r.status);
    csrf=(await r.json()).csrf; $('token').value=''; showApp(); await loadAll(); timer=setInterval(loadAll,2000);
  }catch(e){$('loginError').textContent=e.message}
};
$('logout').onclick=async()=>{try{await api('/v1/session/logout',{method:'POST',body:'{}'})}catch(e){}csrf=null;showLogin()};
$('refresh').onclick=loadAll;
$('verify').onclick=async()=>{$('auditResult').textContent=JSON.stringify(await api('/v1/audit/verify'))};
$('runTask').onclick=async()=>{
  $('taskError').textContent='';
  try{
    const args=JSON.parse($('args').value||'{}');
    const agent=$('targetType').value==='agent';
    await api(agent?'/v1/tasks/agent':'/v1/tasks/direct',{method:'POST',body:JSON.stringify(agent?{agent:$('targetName').value,capability:$('capability').value,args}:{device:$('targetName').value,capability:$('capability').value,args})});
    await loadAll();
  }catch(e){$('taskError').textContent=e.message}
};
function table(rows,cols,actions){if(!rows.length)return '<span class="muted">None</span>';let h='<table><tr>'+cols.map(c=>'<th>'+esc(c[0])+'</th>').join('')+'<th></th></tr>';for(const r of rows){h+='<tr>'+cols.map(c=>'<td>'+esc(c[1](r))+'</td>').join('')+'<td>'+(actions?actions(r):'')+'</td></tr>'}return h+'</table>'}
async function loadAll(){
  try{
    const [devices,agents,tasks,approvals,grants]=await Promise.all([api('/v1/devices'),api('/v1/agents'),api('/v1/tasks'),api('/v1/approvals'),api('/v1/grants')]);
    $('status').textContent='online · '+new Date().toLocaleTimeString();
    $('devices').innerHTML=table(devices,[
      ['Name',d=>d.name],['Status',d=>d.status],['Online',d=>d.online?'yes':'no'],['Tags',d=>(d.tags||[]).join(', ')],['Capabilities',d=>(d.capabilities||[]).map(c=>c.name).join(', ')]],
      d=>d.status==='active'?'<button class="danger" data-revoke="'+esc(d.id)+'">Revoke</button>':'');
    $('agents').innerHTML=table(agents,[
      ['Name',a=>a.name],['Host',a=>a.host_device_id],['Status',a=>a.status],['Online',a=>a.online?'yes':'no'],['Capabilities',a=>(a.capabilities||[]).map(c=>c.name).join(', ')]],
      a=>a.status==='active'?'<button class="danger" data-agent-revoke="'+esc(a.id)+'">Revoke</button>':'');
    $('approvals').innerHTML=approvals.length?approvals.map(a=>'<div class="approval"><b>'+esc(a.capability)+'</b> on '+esc(a.device_id)+' <span class="pill">'+esc(a.risk)+'</span><pre>'+esc(JSON.stringify(a.args,null,2))+'</pre><div class="row"><button data-approve="'+esc(a.id)+'">Approve</button><button class="danger" data-deny="'+esc(a.id)+'">Deny</button></div></div>').join(''):'<span class="muted">None</span>';
    $('grants').innerHTML=table(grants,[
      ['Subject',g=>g.subject_type+': '+g.subject_id],['Capability',g=>g.capability],['Constraints',g=>JSON.stringify(g.constraints)],['Purpose',g=>g.purpose],['Expires',g=>new Date(g.expires_at*1000).toLocaleString()],['Uses',g=>g.uses+(g.max_uses?' / '+g.max_uses:'')]],
      g=>'<button class="danger" data-grant-revoke="'+esc(g.id)+'">Revoke</button>');
    $('tasks').innerHTML=table(tasks,[
      ['ID',t=>t.id],['Status',t=>t.status],['Intent',t=>t.intent],['Created',t=>new Date(t.created_at*1000).toLocaleTimeString()],['Steps',t=>(t.steps||[]).map(s=>s.capability+': '+s.status).join('\n')]],
      t=>!t.finished_at?'<button class="danger" data-cancel="'+esc(t.id)+'">Cancel</button>':'<button data-attempts="'+esc(t.id)+'">Attempts</button>');
  }catch(e){$('status').textContent='error: '+e.message}
}
document.addEventListener('click',async e=>{
  const b=e.target.closest('button'); if(!b)return;
  try{
    if(b.dataset.revoke&&confirm('Revoke this device?')) await api('/v1/devices/'+b.dataset.revoke+'/revoke',{method:'POST',body:'{}'});
    if(b.dataset.agentRevoke&&confirm('Revoke this agent?')) await api('/v1/agents/'+b.dataset.agentRevoke+'/revoke',{method:'POST',body:'{}'});
    if(b.dataset.grantRevoke) await api('/v1/grants/'+b.dataset.grantRevoke+'/revoke',{method:'POST',body:'{}'});
    if(b.dataset.approve) await api('/v1/approvals/'+b.dataset.approve+'/approve',{method:'POST',body:'{}'});
    if(b.dataset.deny) await api('/v1/approvals/'+b.dataset.deny+'/deny',{method:'POST',body:'{}'});
    if(b.dataset.cancel) await api('/v1/tasks/'+b.dataset.cancel+'/cancel',{method:'POST',body:'{}'});
    if(b.dataset.attempts){const a=await api('/v1/tasks/'+b.dataset.attempts+'/attempts');alert(JSON.stringify(a,null,2))}
    await loadAll();
  }catch(err){alert(err.message)}
});
</script>
</body>
</html>"""


def add_ui(app: FastAPI, admin_dependency) -> None:
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def index() -> str:
        return PAGE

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

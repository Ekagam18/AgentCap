"""Live admin dashboard for AgentCap.

``GET /dashboard`` serves a single static HTML page (no data, no secrets). The
page calls ``GET /admin/dashboard-data`` with the ``X-Admin-Key`` header every
two seconds and lets an admin approve or deny pending requests through the
existing ``/approvals/{id}/approve|deny`` endpoints.

The admin key never travels in a URL that reaches the server: ``local_up.sh``
prints ``/dashboard#key=...``; the fragment stays in the browser, the page moves
it into ``sessionStorage`` and clears it from the address bar.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from broker import risk_store
from broker.approvals import list_approvals
from broker.audit_chain import verify_table
from broker.database import connect

_EVENT_COLUMNS = (
    "timestamp", "timestamp_utc", "event_type", "action", "resource", "outcome", "lease_id", "agent_id", "detail",
)
_DECISION_COLUMNS = (
    "timestamp", "timestamp_utc", "agent_id", "workload_id", "action", "resource", "decision", "reasons",
    "engine", "approval_id",
)


def _rows(conn, table: str, columns: tuple[str, ...], limit: int) -> list[dict[str, Any]]:
    cols = ", ".join(columns)
    rows = conn.execute(f"SELECT {cols} FROM {table} ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
    return [dict(zip(columns, tuple(r))) for r in rows]


def _counts(conn, table: str, column: str) -> dict[str, int]:
    rows = conn.execute(f"SELECT {column}, COUNT(*) FROM {table} GROUP BY {column}").fetchall()
    return {str(r[0]): int(r[1]) for r in rows}


def dashboard_snapshot(db_path: Path, limit: int = 50) -> dict[str, Any]:
    now = time.time()
    with connect(db_path) as conn:
        decisions = _rows(conn, "decision_log", _DECISION_COLUMNS, limit)
        events = _rows(conn, "audit_events", _EVENT_COLUMNS, limit)
        decision_counts = _counts(conn, "decision_log", "decision")
        event_counts = _counts(conn, "audit_events", "event_type")
        try:
            active = conn.execute(
                "SELECT COUNT(*) FROM leases WHERE status = 'issued' AND expires_at > ?", (now,)
            ).fetchone()[0]
        except Exception:  # lease table absent when leases live in Redis
            active = None
        try:
            lease_rows = conn.execute(
                "SELECT lease_id, action, resource, status, expires_at, agent_id FROM leases "
                "ORDER BY expires_at DESC LIMIT ?", (min(limit, 30),)
            ).fetchall()
            leases = [
                {
                    "lease_id": str(r[0])[:12], "action": r[1], "resource": r[2], "agent_id": r[5],
                    "expires_at": r[4],
                    "status": "consumed" if r[3] == "consumed" else ("active" if r[4] > now else "expired"),
                }
                for r in lease_rows
            ]
        except Exception:
            leases = []
        audit = verify_table(conn, "audit_events")
        dlog = verify_table(conn, "decision_log")
        rlog = verify_table(conn, "risk_assessments")
        ai_counts = {
            "assessed": conn.execute("SELECT COUNT(*) FROM risk_assessments").fetchone()[0],
            "ai_stopped": conn.execute(
                "SELECT COUNT(*) FROM risk_assessments WHERE policy_decision = 'allow' AND final_decision != 'allow'"
            ).fetchone()[0],
            "ai_tightened": conn.execute(
                "SELECT COUNT(*) FROM risk_assessments WHERE policy_decision != final_decision"
            ).fetchone()[0],
            "shadow_disagreements": conn.execute(
                "SELECT COUNT(*) FROM risk_assessments WHERE mode = 'shadow' AND risk_decision != 'allow' "
                "AND policy_decision = 'allow'"
            ).fetchone()[0],
            "injections_flagged": conn.execute(
                "SELECT COUNT(*) FROM audit_events WHERE event_type = 'content_injection_flagged'"
            ).fetchone()[0],
        }
        intents = {r[0]: r[1] for r in conn.execute("SELECT intent_id, text FROM intents").fetchall()}
    assessments = risk_store.list_assessments(db_path=db_path, limit=min(limit, 40))
    ai_rows = [
        {
            "timestamp": a["timestamp"], "agent_id": a["agent_id"], "action": a["action"], "resource": a["resource"],
            "intent": intents.get(a["intent_id"] or "", None), "policy": a["policy_decision"],
            "ai": a["risk_decision"], "final": a["final_decision"], "mode": a["mode"], "score": a["risk_score"],
            "reasons": a["reasons"], "explanation": a["explanation"], "approval_id": a["approval_id"],
            "latency_ms": a["latency_ms"],
        }
        for a in assessments
    ]
    briefs = {a["approval_id"]: (a["components"] or {}).get("brief") for a in assessments if a["approval_id"]}
    quarantines = risk_store.list_quarantines(db_path=db_path)
    approvals = list_approvals(None, db_path=db_path, limit=20)
    public_approvals = [
        {
            "approval_id": a["approval_id"], "status": a["status"], "action": a["action"],
            "resource": a["resource"], "reasons": a["reasons"], "agent_id": a["agent_id"],
            "created_at": a["created_at"], "expires_at": a["expires_at"], "decided_by": a.get("decided_by"),
            "ai_brief": briefs.get(a["approval_id"]) or _brief(db_path, a["approval_id"]),
        }
        for a in approvals
    ]
    return {
        "generated_at": now,
        "counts": {
            "decisions": decision_counts,
            "events": event_counts,
            "active_leases": active,
            "pending_approvals": sum(1 for a in approvals if a["status"] == "pending"),
        },
        "audit": {"ok": audit.ok and dlog.ok and rlog.ok, "audit_events": dict(audit), "decision_log": dict(dlog),
                  "risk_assessments": dict(rlog)},
        "ai": {"counts": {**ai_counts, "quarantined": sum(1 for q in quarantines if q["active"])},
               "assessments": ai_rows, "quarantines": quarantines, "mode": _risk_mode()},
        "decisions": decisions,
        "events": events,
        "approvals": public_approvals,
        "leases": leases,
        "lease_ttl_seconds": _lease_ttl(),
    }


def _brief(db_path: Path, approval_id: str) -> str | None:
    a = risk_store.assessment_for_approval(approval_id, db_path=db_path)
    return (a["components"] or {}).get("brief") if a else None


def _risk_mode() -> str:
    from risk.engine import RiskConfig

    return RiskConfig.from_env().mode


def _lease_ttl() -> int | None:
    try:
        from broker import main as _main

        return int(_main.LEASE_TTL_SECONDS)
    except Exception:
        return None


DASHBOARD_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AgentCap Live Dashboard</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--text:#e6edf3;--muted:#8b949e;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--info:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;align-items:center;justify-content:space-between;padding:14px 22px;border-bottom:1px solid var(--line)}
h1{font-size:18px;margin:0}h1 span{color:var(--info)}h2{font-size:14px;margin:0 0 10px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
main{padding:18px 22px;display:grid;gap:18px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:26px;margin-top:4px}.card small{color:var(--muted)}
.grid2{display:grid;grid-template-columns:1fr;gap:18px}
section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;overflow:auto;max-height:520px}
table{width:100%;border-collapse:collapse;font-size:12.5px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;position:sticky;top:0;background:var(--panel)}
td.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere;min-width:280px}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;font-weight:600}
.allow,.ok,.approved,.released,.active,.consumed,.lease_issued,.lease_consumed,.s3_execution_succeeded,.success{background:#12361f;color:var(--ok)}
.deny,.denied,.fail,.lease_denied,.lease_execution_rejected,.s3_execution_failed,.lease_expired,.rejected,.failure,.expired{background:#3d1416;color:var(--bad)}
.approval_required,.pending{background:#3a2c0b;color:var(--warn)}
.other{background:#0c2d4d;color:var(--info)}
button{background:#21262d;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:4px 10px;cursor:pointer;font-size:12px}
button.ap{border-color:var(--ok);color:var(--ok)}button.dn{border-color:var(--bad);color:var(--bad)}
#status{font-size:12px;color:var(--muted)}#status.err{color:var(--bad)}
.keybox{display:none;gap:8px;align-items:center}.keybox input{background:#0d1117;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:5px 8px;width:320px}
tr.new{animation:flash 1.5s}@keyframes flash{from{background:#1f3a5f}to{background:transparent}}
.empty{color:var(--muted);padding:10px}
</style></head><body>
<header><h1>Agent<span>Cap</span> Live Dashboard</h1>
<div class="keybox" id="keybox"><input id="key" type="password" placeholder="Admin API key (deploy/.secrets/admin-api-key)"><button id="save">Connect</button></div>
<div id="status">connecting...</div></header>
<main>
<div class="cards" id="cards"></div>
<section><h2>AI Risk Engine &mdash; policy alone vs with AI <span id="aimode"></span></h2><div id="ai"></div></section>
<section><h2>Pending approvals (with AI copilot brief)</h2><div id="approvals"></div></section>
<section><h2>Quarantined agents (anomaly detection)</h2><div id="quar"></div></section>
<div class="grid2">
<section><h2>Leases (one-use, short-lived)</h2><div id="leases"></div></section>
<section><h2>Policy decisions (live)</h2><div id="decisions"></div></section>
<section><h2>Lease &amp; execution events (live)</h2><div id="events"></div></section>
</div>
</main>
<script>
(function(){
const m=location.hash.match(/key=([^&]+)/);
if(m){sessionStorage.setItem("agentcap_admin_key",decodeURIComponent(m[1]));history.replaceState(null,"",location.pathname);}
let key=sessionStorage.getItem("agentcap_admin_key")||"";
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const t=ts=>ts?new Date(ts*1000).toLocaleTimeString():"";
const pill=v=>{const c=esc(v);return `<span class="pill ${/^[a-z_]+$/.test(v||"")?c:"other"}">${c}</span>`};
const seen={d:new Set(),e:new Set()};let first=true;
function showKeyBox(){ $("keybox").style.display="flex"; }
$("save").onclick=()=>{key=$("key").value.trim();sessionStorage.setItem("agentcap_admin_key",key);$("keybox").style.display="none";tick();};
async function decide(id,ok){
  const r=await fetch(`/approvals/${encodeURIComponent(id)}/${ok?"approve":"deny"}`,{method:"POST",headers:{"X-Admin-Key":key,"Content-Type":"application/json"},body:JSON.stringify({decided_by:"dashboard"})});
  if(!r.ok) alert("Failed: HTTP "+r.status); tick();
}
window.__decide=decide;
async function release(agent){
  const r=await fetch(`/risk/quarantines/${encodeURIComponent(agent)}/release`,{method:"POST",headers:{"X-Admin-Key":key}});
  if(!r.ok) alert("Failed: HTTP "+r.status); tick();
}
window.__release=release;
function left(ts){if(!ts)return"";const s=Math.floor(ts-Date.now()/1000);if(s<=0)return"expired";return Math.floor(s/60)+"m "+(s%60)+"s left";}
function card(label,val,cls){return `<div class="card"><small>${esc(label)}</small><b style="color:var(--${cls||"text"})">${esc(val)}</b></div>`}
function render(d){
  const dc=d.counts.decisions||{}, ec=d.counts.events||{};
  $("cards").innerHTML=card("Allowed",dc.allow||0,"ok")+card("Denied",dc.deny||0,"bad")+card("Needs approval",dc.approval_required||0,"warn")
   +card("Pending approvals",d.counts.pending_approvals,"warn")+card("Active leases",d.counts.active_leases==null?"redis":d.counts.active_leases,"info")
   +card("Leases issued",ec.lease_issued||0,"info")+card("Leases consumed",ec.lease_consumed||0,"ok")
   +card("Rejected / replay / expired",(ec.lease_execution_rejected||0)+(ec.lease_denied||0)+(ec.lease_expired||0),"bad")
   +card("S3 reads OK",ec.s3_execution_succeeded||0,"ok")+card("Audit chain",d.audit.ok?"INTACT":"TAMPERED",d.audit.ok?"ok":"bad")
   +card("AI: policy allowed, AI stopped",d.ai.counts.ai_stopped,"info")+card("AI: injections flagged",d.ai.counts.injections_flagged,"warn")
   +card("AI: agents quarantined",d.ai.counts.quarantined,"bad")+(d.ai.mode==="shadow"?card("Shadow: AI would stop",d.ai.counts.shadow_disagreements,"warn"):"");
  $("aimode").textContent="(mode: "+d.ai.mode+")";
  const ar=d.ai.assessments||[];
  $("ai").innerHTML=ar.length?`<table><tr><th>Time</th><th>User task (intent)</th><th>Agent asked for</th><th>Policy alone</th><th>AI</th><th>Final</th><th>Risk</th><th>Why</th></tr>${ar.map(x=>`<tr><td>${t(x.timestamp)}</td><td>${x.intent?esc(x.intent):"<i>none</i>"}</td><td>${esc(x.action)}<br><small class="mono">${esc(x.resource)}</small></td><td>${pill(x.policy)}</td><td>${pill(x.ai)}</td><td>${pill(x.final)}${x.policy!==x.final?" &#9888;":""}</td><td>${Number(x.score).toFixed(2)}</td><td>${esc(x.explanation)}<br><small>${esc((x.reasons||[]).join(", "))} &middot; ${Number(x.latency_ms).toFixed(1)} ms</small></td></tr>`).join("")}</table>`:`<div class="empty">No AI assessments yet. Run: python -m agent demo-ai</div>`;
  const qs=d.ai.quarantines||[];
  $("quar").innerHTML=qs.length?`<table><tr><th>Agent</th><th>Status</th><th>Signals</th><th>Since</th><th></th></tr>${qs.map(q=>`<tr><td>${esc(q.agent_id)}</td><td>${pill(q.active?"deny":"released")}</td><td>${esc(q.reason)}</td><td>${t(q.since)}</td><td>${q.active?`<button class="ap" onclick="__release('${esc(q.agent_id)}')">Release</button>`:""}</td></tr>`).join("")}</table>`:`<div class="empty">No agent is quarantined.</div>`;
  const ap=d.approvals;
  $("approvals").innerHTML=ap.length?`<table><tr><th>Time</th><th>Status</th><th>Action</th><th>Resource</th><th>Reasons</th><th>AI copilot</th><th>Approval window</th><th>Agent</th><th></th></tr>${ap.map(a=>`<tr><td>${t(a.created_at)}</td><td>${pill(a.status)}</td><td>${esc(a.action)}</td><td class="mono">${esc(a.resource)}</td><td>${esc((a.reasons||[]).join(", "))}</td><td style="min-width:260px">${esc(a.ai_brief||"")}</td><td>${left(a.expires_at)}</td><td>${esc(a.agent_id)}</td><td>${a.status==="pending"?`<button class="ap" onclick="__decide('${esc(a.approval_id)}',true)">Approve</button> <button class="dn" onclick="__decide('${esc(a.approval_id)}',false)">Deny</button>`:esc(a.decided_by||"")}</td></tr>`).join("")}</table>`:`<div class="empty">No approval requests yet.</div>`;
  const ls=d.leases||[];
  $("leases").innerHTML=`<div class="empty" style="text-align:left">Every allowed action gets its own lease, valid ${esc(d.lease_ttl_seconds||60)}s and usable once. The agent spends it at once, so most show <b>consumed</b>.</div>`+(ls.length?`<table><tr><th>Lease</th><th>Status</th><th>Action</th><th>Resource</th><th>Expires</th><th>Time left</th><th>Agent</th></tr>${ls.map(l=>`<tr><td class="mono">${esc(l.lease_id)}</td><td>${pill(l.status)}</td><td>${esc(l.action)}</td><td class="mono">${esc(l.resource)}</td><td>${t(l.expires_at)}</td><td>${l.status==="active"?left(l.expires_at):"-"}</td><td>${esc(l.agent_id)}</td></tr>`).join("")}</table>`:"");
  $("decisions").innerHTML=d.decisions.length?`<table><tr><th>Time</th><th>Decision</th><th>Action</th><th>Resource</th><th>Reasons</th><th>Agent / pod</th></tr>${d.decisions.map(x=>{const k=x.timestamp+x.action+x.resource;const n=!first&&!seen.d.has(k);seen.d.add(k);return `<tr class="${n?"new":""}"><td>${t(x.timestamp)}</td><td>${pill(x.decision)}</td><td>${esc(x.action)}</td><td class="mono">${esc(x.resource)}</td><td>${esc(x.reasons)}</td><td>${esc(x.agent_id)}<br><small>${esc(x.workload_id)}</small></td></tr>`}).join("")}</table>`:`<div class="empty">No decisions yet. Run: python -m agent ask "Get q3-report.pdf from S3"</div>`;
  $("events").innerHTML=d.events.length?`<table><tr><th>Time</th><th>Event</th><th>Outcome</th><th>Action</th><th>Resource</th><th>Lease</th><th>Detail</th></tr>${d.events.map(x=>{const k=x.timestamp+x.event_type+(x.lease_id||"");const n=!first&&!seen.e.has(k);seen.e.add(k);return `<tr class="${n?"new":""}"><td>${t(x.timestamp)}</td><td>${pill(x.event_type)}</td><td>${pill(x.outcome)}</td><td>${esc(x.action)}</td><td class="mono">${esc(x.resource)}</td><td class="mono">${esc((x.lease_id||"").slice(0,12))}</td><td>${esc(x.detail)}</td></tr>`}).join("")}</table>`:`<div class="empty">No lease events yet.</div>`;
  first=false;
}
async function tick(){
  if(!key){$("status").textContent="enter admin key";$("status").className="err";showKeyBox();return;}
  try{
    const r=await fetch("/admin/dashboard-data",{headers:{"X-Admin-Key":key},cache:"no-store"});
    if(r.status===401||r.status===403){$("status").textContent="admin key rejected";$("status").className="err";showKeyBox();return;}
    if(!r.ok) throw new Error("HTTP "+r.status);
    render(await r.json());$("status").textContent="live, updated "+new Date().toLocaleTimeString();$("status").className="";
  }catch(e){$("status").textContent="broker unreachable ("+e.message+")";$("status").className="err";}
}
tick();setInterval(tick,2000);
})();
</script></body></html>
"""

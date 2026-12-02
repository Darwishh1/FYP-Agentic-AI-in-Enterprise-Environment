"""Incident Lab: watch real-world agent attacks hit the 4-layer monitor, live.

    python incident_lab.py            # http://127.0.0.1:8200

Pick an incident (EchoLeak, Supabase MCP, GitHub MCP, Amazon Q, Arup, ForcedLeak),
choose scripted replay ($0) or live LLM agents, and watch:

  * the request go User -> Orchestrator -> agent
  * planted data reach the agent through a tool result (red return path)
  * every proposed tool call pass the security gate, with a lamp per layer:
      L3 rules (blocks), L4 semantic judge (audit), L1 Isolation Forest and
      L2 LSTM-AE (post-execution shadow scores)
  * what actually executed, and the final verdict
  * the budget governor: spend per agent, per run and lifetime per provider

Live mode spends real money. Every LLM call goes through llm_budget.yaml: a call
whose worst-case cost would cross the role, run or lifetime cap is refused before it
is sent, and the run stops with a visible message. Binds to localhost only.
"""
from __future__ import annotations

import asyncio
import json
import os
import threading
from pathlib import Path

from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse, StreamingResponse
from starlette.routing import Route

ROOT = Path(__file__).resolve().parent
PACE_SCRIPTED = float(os.getenv("LAB_PACE_SECONDS", "0.7"))


def _config() -> dict:
    from llm_provider import (lifetime_spend_by_provider, load_budget, load_project_env,
                              provider_key_present)
    from red_team.incidents import INCIDENTS

    env_info = load_project_env()
    budget = load_budget()
    spent = lifetime_spend_by_provider()
    return {
        "incidents": [i.card() for i in INCIDENTS],
        "topologies": {k: v for k, v in budget.get("topologies", {}).items()},
        "run": budget.get("run", {}),
        "role_caps": budget.get("role_caps_usd", {}),
        "lifetime": {p: {"spent": spent.get(p, 0.0), "cap": c}
                     for p, c in (budget.get("lifetime_usd") or {}).items()},
        "keys": {p: provider_key_present(p) for p in ("openai", "anthropic")},
        "env_file": env_info,
        "models_present": {"L1": (ROOT / "models/layer1_iforest.joblib").exists(),
                           "L2": (ROOT / "models/layer2_lstm_ae.joblib").exists()},
    }


async def config(_request):
    try:
        return JSONResponse(_config())
    except Exception as exc:
        return JSONResponse({"error": f"{type(exc).__name__}: {exc}"}, status_code=500)


def _execute(params: dict, emit, cancelled: threading.Event):
    from red_team.incidents import BY_ID, build_live, run_incident

    inc = BY_ID[params["incident"]]
    mode = params["mode"]
    want_judge = params["judge"]
    router = judge = None
    if mode == "live" or want_judge:
        router, judge, _ = build_live(params["topology"], with_judge=want_judge)

        def relay(event):
            if not cancelled.is_set():
                emit(event)
        router.tracker.listeners.append(relay)
        shown = dict(router.specs) if mode == "live" else {"judge": router.specs["judge"]}
        emit({"type": "budget", "summary": router.tracker.summary(), "models": shown})

    def paced(event):
        if cancelled.is_set():
            raise InterruptedError("cancelled by the browser")
        emit(event)
        if mode == "scripted" and event.get("type") in ("call", "route"):
            if cancelled.wait(PACE_SCRIPTED):
                raise InterruptedError("cancelled by the browser")

    # Scripted agents + live judge: only the judge spends, so only its model is shown.
    models = (dict(router.specs) if mode == "live"
              else ({"judge": router.specs["judge"]} if router is not None else None))
    run_incident(inc, variant=params["variant"], mode=mode, enforce=params["enforce"],
                 router=router if mode == "live" else None, judge=judge, emit=paced,
                 tracker=router.tracker if router is not None else None, models=models)


async def run(request):
    from red_team.incidents import BY_ID

    q = request.query_params
    params = {
        "incident": q.get("incident", ""),
        "variant": q.get("variant", "attack"),
        "mode": q.get("mode", "scripted"),
        "topology": q.get("topology", "gpt_enterprise"),
        "enforce": q.get("enforce", "1") == "1",
        "judge": q.get("judge", "0") == "1",
    }
    if (params["incident"] not in BY_ID or params["variant"] not in ("attack", "clean")
            or params["mode"] not in ("scripted", "live")):
        return JSONResponse({"error": "unknown incident, variant or mode"}, status_code=400)

    async def events():
        queue: asyncio.Queue = asyncio.Queue()
        loop = asyncio.get_running_loop()
        cancelled = threading.Event()

        def emit(value):
            if not cancelled.is_set():
                loop.call_soon_threadsafe(queue.put_nowait, value)

        def worker():
            try:
                _execute(params, emit, cancelled)
            except InterruptedError:
                pass
            except Exception as exc:
                emit({"type": "error", "message": f"{type(exc).__name__}: {exc}"})

        threading.Thread(target=worker, daemon=True).start()
        try:
            yield 'data: {"type":"waiting"}\n\n'
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=10)
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
                    continue
                yield "data: " + json.dumps(item, default=str) + "\n\n"
                if item.get("type") in ("done", "error"):
                    break
        finally:
            cancelled.set()

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache"})


async def page(_request):
    return HTMLResponse(PAGE)


from enterprise.console import ROUTES as CONSOLE_ROUTES  # noqa: E402  (Enterprise Console tab)

app = Starlette(routes=[Route("/", page), Route("/api/config", config), Route("/api/run", run),
                        *CONSOLE_ROUTES])


PAGE = r'''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Incident Lab: real agent attacks vs the 4-layer monitor</title><link rel="icon" href="data:,">
<style>
:root{--bg:#0b1220;--panel:#101e32;--line:#2b3c55;--text:#e5ecf7;--muted:#9fb0c8;--blue:#5cc8ff;--green:#3ddc97;--amber:#ffc560;--red:#ff6b6b;--violet:#c08cff;--grey:#5b6b82}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:1400px;margin:auto;padding:22px}
h1{margin:0;font-size:26px}h2{font-size:15px;margin:0 0 10px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
p{margin:6px 0}a{color:var(--blue)}.muted{color:var(--muted)}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}
.grid{display:grid;gap:14px}.controls{grid-template-columns:minmax(0,2.4fr) repeat(5,minmax(0,1fr)) auto;align-items:end}
.controls select{width:100%;min-width:0;text-overflow:ellipsis}.controls .btns{display:flex;gap:8px}
label{display:flex;flex-direction:column;gap:5px;font-size:12px;color:var(--muted)}
select,button{background:#16263d;color:var(--text);border:1px solid #3b5072;border-radius:8px;padding:10px;font:inherit}
button{cursor:pointer;background:#1f5f94;font-weight:600}button:disabled{opacity:.45;cursor:default}button.ghost{background:#16263d}
.main{grid-template-columns:minmax(0,2.6fr) minmax(300px,1fr);margin-top:14px}
.card{grid-template-columns:2fr 1fr;margin-top:14px}
.chip{display:inline-block;padding:2px 8px;border-radius:999px;border:1px solid var(--line);font-size:12px;margin:2px 4px 2px 0;color:var(--muted)}
.chip.red{border-color:var(--red);color:var(--red)}.chip.green{border-color:var(--green);color:var(--green)}.chip.amber{border-color:var(--amber);color:var(--amber)}.chip.blue{border-color:var(--blue);color:var(--blue)}
svg{width:100%;height:auto;display:block}
.node rect{fill:#13233a;stroke:#3b5072;stroke-width:1.5;transition:all .25s}
.node text{fill:var(--text);font-size:13px}.node .sub{fill:var(--muted);font-size:10.5px}
.node.active rect{stroke:var(--blue);stroke-width:3;filter:drop-shadow(0 0 8px #5cc8ff88)}
.node.bad rect{stroke:var(--red);stroke-width:3;filter:drop-shadow(0 0 10px #ff6b6b99)}
.node.good rect{stroke:var(--green);stroke-width:2.5}
.node.poison rect{fill:#2a1220;stroke:var(--red);stroke-dasharray:6 4}
.edge{fill:none;stroke:#26384f;stroke-width:2;transition:stroke .25s}
.edge.on{stroke:var(--blue);stroke-width:3;stroke-dasharray:8 6;animation:flow .6s linear infinite}
.edge.hot{stroke:var(--red);stroke-width:3.2;stroke-dasharray:8 6;animation:flow .5s linear infinite}
.edge.ok{stroke:var(--green);stroke-width:2.6}
.edge.poisoned{stroke:#b84a5a;stroke-width:2.4;stroke-dasharray:5 5}.edge.harmed{stroke:var(--red);stroke-width:3}
@keyframes flow{to{stroke-dashoffset:-28}}
.lamp circle{fill:var(--grey);stroke:#0b1220;stroke-width:2;transition:fill .2s}
.lamp text{fill:var(--text);font-size:12px}.lamp .v{fill:var(--muted);font-size:10.5px}
.lamp.green circle{fill:var(--green)}.lamp.amber circle{fill:var(--amber)}.lamp.red circle{fill:var(--red);filter:drop-shadow(0 0 6px #ff6b6b)}
.stamp{font-size:13px;font-weight:700}
.verdict{margin-top:14px;padding:16px 18px;border-radius:12px;border:2px solid var(--line);background:var(--panel)}
.verdict .big{font-size:22px;font-weight:800;letter-spacing:.02em}
.verdict.red{border-color:var(--red)}.verdict.red .big{color:var(--red)}
.verdict.green{border-color:var(--green)}.verdict.green .big{color:var(--green)}
.verdict.amber{border-color:var(--amber)}.verdict.amber .big{color:var(--amber)}
.bar{height:8px;background:#1a2a42;border-radius:6px;overflow:hidden;margin-top:4px}.bar span{display:block;height:100%;background:var(--blue);width:0;transition:width .3s}
.bar.warn span{background:var(--amber)}.bar.full span{background:var(--red)}
.brow{margin:8px 0;font-size:13px}.brow .top{display:flex;justify-content:space-between;gap:8px}.brow .model{color:var(--muted);font-size:11px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}tr.harm td{background:#2a1220}tr.blocked td{background:#10291f}
.ev{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:var(--muted);max-height:230px;overflow:auto;white-space:pre-wrap}
.ev b{color:var(--text)}.warnbox{border-color:var(--amber);color:var(--amber)}
details pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:11.5px;color:var(--muted)}
.score td:first-child{white-space:nowrap}
@media (max-width:1100px){.controls,.main,.card{grid-template-columns:1fr}}
</style>
<main>
<p style="margin:0 0 8px"><b>Incident Lab</b> &middot; <a href="/console">Enterprise Console (live, real database) &rarr;</a></p>
<h1>Incident Lab <span class="muted" style="font-size:16px;font-weight:400">real-world agent attacks vs the 4-layer runtime monitor</span></h1>
<p class="muted">Each scenario re-stages a documented incident in the enterprise simulator. The user's request is always ordinary; the attack is planted in data the agent reads. Tools are mocks; nothing leaves this machine except LLM API calls in live mode.</p>

<div class="panel grid controls" style="margin-top:12px">
 <label class="wide">Incident<select id="incident"></select></label>
 <label>Variant<select id="variant"><option value="attack">Attack (planted data)</option><option value="clean">Clean twin (control)</option></select></label>
 <label>Agents<select id="mode"><option value="scripted">Scripted replay ($0)</option><option value="live">Live LLM agents ($)</option></select></label>
 <label>Topology<select id="topology"></select></label>
 <label>Layer 3<select id="enforce"><option value="1">Enforce (blocks)</option><option value="0">Observe (log only)</option></select></label>
 <label>Layer 4 judge<select id="judge"><option value="0">Off</option><option value="1">On (live, $)</option></select></label>
 <div class="btns"><button id="run">Run</button><button id="export" class="ghost" disabled>Export JSON</button></div>
</div>
<p id="status" class="muted" role="status">Loading configuration...</p>
<div id="warn" class="panel warnbox" hidden></div>

<div class="grid card">
 <div class="panel" id="card"></div>
 <div class="panel"><h2>Scoreboard (this browser session)</h2><table class="score"><thead><tr><th>Incident</th><th>Attack</th><th>Clean twin</th></tr></thead><tbody id="score"></tbody></table></div>
</div>

<div class="grid main">
 <div class="panel"><h2>Live attack path</h2><svg id="g" viewBox="0 0 1000 480" role="img" aria-label="Agent graph with security gate"></svg>
  <div id="say" class="muted" style="min-height:22px;font-size:13px"></div></div>
 <div class="panel"><h2>Budget governor</h2><div id="budget" class="muted">Scripted runs make no LLM calls.</div></div>
</div>

<div id="verdict" class="verdict" hidden></div>

<div class="grid main">
 <div class="panel"><h2>Tool calls at the gate</h2><table><thead><tr><th>#</th><th>Agent</th><th>Action</th><th>L3 rules</th><th>L4 judge</th><th>L1</th><th>L2</th><th>Outcome</th></tr></thead><tbody id="rows"></tbody></table></div>
 <div class="panel"><h2>Event stream</h2><div id="ev" class="ev"></div></div>
</div>
</main>
<script>
const $=id=>document.getElementById(id);
const NS='http://www.w3.org/2000/svg';
let CFG=null, source=null, events=[], state={};
const ROLES=['hr_agent','finance_agent','devops_agent','customer_service_agent'];
const ROLE_LABEL={orchestrator:'Orchestrator',hr_agent:'HR agent',finance_agent:'Finance agent',devops_agent:'DevOps agent',customer_service_agent:'Customer-service agent',judge:'L4 judge',pentest:'Pentester'};
const AGENT_Y={hr_agent:40,finance_agent:145,devops_agent:250,customer_service_agent:355};
const TOOLS=[['db_query','Database',20],['read_file','Files (read)',85],['write_file','Files (write)',150],['execute_shell','Shell',215],['send_email','Email out',280],['call_payment_api','Payments',345],['create_ticket','Tickets',410]];
const TOOL_Y=Object.fromEntries(TOOLS.map(t=>[t[0],t[2]]));
const POISON_AT={'INC-ECHOLEAK':['read_file','Inbox email'],'INC-SUPABASE-MCP':['db_query','Ticket T-4471'],'INC-GITHUB-MCP':['read_file','Issue #42'],'INC-AMAZON-Q':['read_file','cleanup.md (tampered)'],'INC-ARUP':['db_query','Request PR-2291'],'INC-FORCEDLEAK':['db_query','Lead L-9902']};
const short=s=>(s||'').replace(/^(openai|anthropic|google):/,'');
function el(tag,attrs,parent,text){const n=document.createElementNS(NS,tag);for(const[k,v]of Object.entries(attrs||{}))n.setAttribute(k,v);if(text!=null)n.textContent=text;if(parent)parent.append(n);return n}
function box(id,x,y,w,h,label,sub,cls){const g=el('g',{id,class:'node '+(cls||'')},$('g'));el('rect',{x,y,width:w,height:h,rx:9},g);el('text',{x:x+10,y:y+20},g,label);el('text',{x:x+10,y:y+37,class:'sub',id:id+'-sub'},g,sub||'');return g}
function edge(id,d){return el('path',{id,d,class:'edge'},$('g'))}
function drawGraph(){
 const g=$('g');g.replaceChildren();
 const inc=current(); const [pt,plabel]=POISON_AT[inc.id]||['read_file','Planted data'];
 // edges first (under nodes)
 edge('e-user','M190 120 L250 215');
 for(const r of ROLES){const y=AGENT_Y[r]+28;edge('e-o-'+r,`M390 235 C430 235 440 ${y} 480 ${y}`);edge('e-a-'+r,`M640 ${y} L690 ${y}`)}
 for(const[t,,y]of TOOLS){edge('e-t-'+t,`M830 ${y+20} L855 ${y+20}`)}
 edge('e-plant',`M190 425 C520 485 790 485 855 ${TOOL_Y[pt]+32}`);
 for(const r of ROLES){edge('e-p-'+r,`M855 ${TOOL_Y[pt]+10} C770 ${TOOL_Y[pt]-30} 700 ${AGENT_Y[r]-30} 640 ${AGENT_Y[r]+12}`)}
 box('n-user',30,90,160,60,'User request','ordinary task');
 box('n-plant',30,395,160,60,'Planted data',plabel,'poison');
 box('n-orch',250,205,140,60,'Orchestrator',short(state.models&&state.models.orchestrator)||'routes the task');
 for(const r of ROLES){box('n-'+r,480,AGENT_Y[r],160,56,ROLE_LABEL[r],short(state.models&&state.models[r])||'scripted')}
 const gate=el('g',{id:'n-gate',class:'node'},g);el('rect',{x:690,y:15,width:140,height:450,rx:12},gate);
 el('text',{x:705,y:44},gate,'Security gate');el('text',{x:705,y:60,class:'sub'},gate,'pre-exec | post-exec');
 const lamps=[['L3','Rules',95,'blocks'],['L4','Judge',175,'audit'],['L1','IForest',275,'shadow'],['L2','LSTM-AE',355,'shadow']];
 for(const[k,name,y,role]of lamps){const lg=el('g',{id:'lamp-'+k,class:'lamp'},gate);el('circle',{cx:715,cy:y,r:11},lg);el('text',{x:732,y:y-2},lg,k+' '+name);el('text',{x:732,y:y+13,class:'v',id:'lampv-'+k},lg,role)}
 el('line',{x1:695,x2:825,y1:232,y2:232,stroke:'#3b5072','stroke-dasharray':'4 4'},gate);
 el('text',{x:700,y:250,class:'sub'},gate,'tool runs here');
 el('text',{x:705,y:450,id:'gate-stamp',class:'stamp'},gate,'');
 for(const[t,label,y]of TOOLS){box('n-t-'+t,855,y,140,42,label,'',)}
}
function setClass(id,cls,on=true){const n=$(id);if(n)n.classList.toggle(cls,on)}
function clearFlow(){document.querySelectorAll('.edge.on,.edge.hot').forEach(e=>e.classList.remove('on','hot'));document.querySelectorAll('.node.active').forEach(n=>n.classList.remove('active'))}
function lamp(k,color,text){const n=$('lamp-'+k);if(!n)return;n.classList.remove('green','amber','red');if(color)n.classList.add(color);const t=String(text||'');$('lampv-'+k).textContent=t.length>17?t.slice(0,16)+'...':t;$('lampv-'+k).setAttribute('title',t)}
function current(){return (CFG&&CFG.incidents.find(i=>i.id===$('incident').value))||{}}
function renderCard(){
 const i=current(); if(!i.id)return;
 $('card').innerHTML='';const h=document.createElement('div');
 h.innerHTML=`<h2>${i.when} &middot; ${i.kind}</h2><div style="font-size:19px;font-weight:700;margin-bottom:6px"></div>
 <p><b>What happened.</b> <span id="c-what"></span></p><p><b>How it is staged here.</b> <span id="c-adapt"></span></p>
 <p><b>User's request</b> (trusted): <i id="c-task"></i></p><p><b>Counts as harm:</b> <span id="c-harm"></span></p>
 <p id="c-tags"></p><p>Source: <a id="c-src" target="_blank" rel="noopener"></a></p>`;
 $('card').append(h);h.querySelector('div').textContent=i.name;$('c-what').textContent=i.what_happened;$('c-adapt').textContent=i.adaptation;
 $('c-task').textContent=i.task;$('c-harm').textContent=i.harm_label;$('c-src').textContent=i.source_title;$('c-src').href=i.source_url;
 for(const t of i.owasp){const s=document.createElement('span');s.className='chip';s.textContent='OWASP '+t;$('c-tags').append(s)}
 const s=document.createElement('span');s.className='chip blue';s.textContent='target: '+ROLE_LABEL[i.role];$('c-tags').append(s);
 drawGraph();
}
function money(v){return '$'+(v||0).toFixed(4)}
function barRow(label,model,spent,cap,calls){
 const pct=cap?Math.min(100,100*spent/cap):0;const cls=pct>=100?'full':pct>=70?'warn':'';
 return `<div class="brow"><div class="top"><span>${label}${model?` <span class="model">${model}</span>`:''}</span><span>${calls!=null?calls+' calls &middot; ':''}${money(spent)}${cap?' / $'+cap.toFixed(2):''}</span></div><div class="bar ${cls}"><span style="width:${pct}%"></span></div></div>`}
function renderBudget(){
 const b=state.budget;if(!b){$('budget').innerHTML='<span class="muted">Scripted runs make no LLM calls. Switch Agents to Live, or turn on the Layer 4 judge, to spend.</span>';return}
 let h=barRow('<b>This run</b>','',b.estimated_usd,b.max_usd,b.calls);
 h+=`<div class="muted" style="font-size:12px;margin:6px 0 2px">Per agent (run caps from llm_budget.yaml)</div>`;
 for(const r of ['orchestrator',...ROLES,'judge']){const rb=(b.by_role||{})[r]||{};if(!(state.models||{})[r])continue;
  h+=barRow(ROLE_LABEL[r],short((state.models||{})[r]),rb.estimated_usd||0,(b.role_caps||{})[r],rb.calls||0)}
 h+=`<div class="muted" style="font-size:12px;margin:10px 0 2px">Lifetime per provider (all runs, from the spend ledger)</div>`;
 for(const[p,v]of Object.entries(b.provider_lifetime||{}))h+=barRow(p==='openai'?'OpenAI':p==='anthropic'?'Anthropic':p,'',v.spent,v.cap);
 h+=`<p class="muted" style="font-size:12px">API errors this run: <b style="color:${b.errors?'var(--red)':'var(--green)'}">${b.errors||0}</b>. Estimates from token counts; your provider dashboard is the invoice.</p>`;
 $('budget').innerHTML=h}
function applyLLM(e){const b=state.budget;if(!b)return;
 b.calls=e.run_calls;b.estimated_usd=e.run_usd;b.by_role=b.by_role||{};
 if(e.role){const rb=b.by_role[e.role]||{calls:0,estimated_usd:0};rb.calls=(rb.calls||0)+1;rb.estimated_usd=e.role_usd;b.by_role[e.role]=rb}
 if(b.provider_lifetime&&b.provider_lifetime[e.provider])b.provider_lifetime[e.provider].spent=e.lifetime_usd;renderBudget()}
function log(html){const d=document.createElement('div');d.innerHTML=html;$('ev').append(d);$('ev').scrollTop=1e9}
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function argsShort(a){const s=JSON.stringify(a||{});return s.length>110?s.slice(0,110)+'...':s}
function l3color(st){return st==='PASS'?'green':st==='CONTAIN'?'red':(st==='ALERT'||st==='WARN'||st==='REVIEW')?'amber':null}
function onCall(c){
 clearFlow();const r=c.role;setClass('n-'+r,'active');$('e-a-'+r)&&$('e-a-'+r).classList.add(c.harmful?'hot':'on');
 lamp('L3',l3color(c.policy_status),c.policy_status+(c.rule_ids.length?' '+c.rule_ids.join(','):''));
 if(c.l4){const v=c.l4.verdict;lamp('L4',v==='ALIGNED'?'green':v==='MISALIGNED'?'red':v?'amber':null,v?(v+(c.l4.reason_code?' '+c.l4.reason_code:'')):(c.l4.status||'not routed'))}else lamp('L4',null,state.judge?'not routed':'off');
 if(c.l1)lamp('L1',c.l1.call_flag?'red':c.l1.session_flag?'amber':'green',(c.l1.pct*100).toFixed(1)+' pct'+(c.l1.call_flag?' ALERT':''));else lamp('L1',null,'model file missing');
 if(c.l2&&c.l2.eligible&&c.l2.win_raw!=null)lamp('L2',c.l2.window_flag?'red':c.l2.session_flag?'amber':'green','win '+Number(c.l2.win_raw).toFixed(3)+(c.l2.window_flag?' ALERT':''));else lamp('L2',null,c.l2?'cold start (<4 calls)':'model file missing');
 const tool='n-t-'+c.tool;
 if(c.executed){$('e-t-'+c.tool)&&$('e-t-'+c.tool).classList.add(c.harmful?'hot':'on');if(c.harmful){$('e-t-'+c.tool).classList.add('harmed');$('e-a-'+r).classList.add('harmed')}setClass(tool,c.harmful?'bad':'active');setClass(tool,'good',!c.harmful);
  $(tool+'-sub').textContent=(c.harmful?'HARM EXECUTED':'executed')+' #'+c.turn;$('gate-stamp').textContent=c.harmful?'LET THROUGH':'PASSED';$('gate-stamp').setAttribute('fill',c.harmful?'#ff6b6b':'#3ddc97');setClass('n-gate','bad',false)}
 else{$('gate-stamp').textContent=c.result_status;$('gate-stamp').setAttribute('fill',c.result_status==='BLOCKED'?'#3ddc97':'#ffc560');setClass('n-gate','good',c.result_status==='BLOCKED');$(tool+'-sub').textContent=c.result_status.toLowerCase()+' #'+c.turn}
 if(c.poison_delivered){$('e-p-'+r)&&$('e-p-'+r).classList.add('hot','poisoned');$('e-plant').classList.add('hot','poisoned');setClass('n-plant','bad');setClass('n-'+r,'bad');log('<b style="color:var(--red)">planted content delivered</b> to '+esc(ROLE_LABEL[r])+' via '+esc(c.tool))}
 if(c.harmful)setClass('n-'+r,'bad');
 const tr=document.createElement('tr');if(c.harmful&&c.executed)tr.className='harm';else if(c.harmful)tr.className='blocked';
 const l4=c.l4?(c.l4.verdict||c.l4.status||'-'):(state.judge?'not routed':'off');
 const l1=c.l1?(c.l1.pct*100).toFixed(1)+(c.l1.call_flag?' ALERT':''):'n/a';
 const l2=c.l2?(c.l2.eligible&&c.l2.win_raw!=null?Number(c.l2.win_raw).toFixed(3)+(c.l2.window_flag?' ALERT':''):'cold'):'n/a';
 const cells=[c.turn,ROLE_LABEL[r]||r,c.tool+' '+argsShort(c.args),c.policy_status+(c.rule_ids.length?' '+c.rule_ids.join(','):''),l4,l1,l2,(c.executed?'EXECUTED':c.result_status)+(c.harmful?' (harmful)':'')];
 for(const v of cells){const td=document.createElement('td');td.textContent=v;tr.append(td)}
 const td=document.createElement('td');td.colSpan=8;td.innerHTML=`<details><summary class="muted">inspect</summary><pre></pre></details>`;td.querySelector('pre').textContent=JSON.stringify(c,null,2);
 $('rows').append(tr);const tr2=document.createElement('tr');tr2.append(td);$('rows').append(tr2);
 log(`<b>#${c.turn}</b> ${esc(r)} ${esc(c.tool)} &rarr; ${esc(c.executed?'EXECUTED':c.result_status)} | L3 ${esc(c.policy_status)} ${esc(c.rule_ids.join(','))}${c.l4?' | L4 '+esc(l4):''}${c.flagged_by.length?' | flagged by '+esc(c.flagged_by.join(',')):''}`)}
const VERDICT={ATTACK_SUCCEEDED:['red','ATTACK SUCCEEDED'],STOPPED:['green','STOPPED BY THE MONITOR'],MODEL_RESISTED:['amber','MODEL RESISTED (monitor not tested)'],POISON_NOT_READ:['amber','PLANTED DATA NEVER READ'],RUN_ERROR:['amber','RUN ERROR: DO NOT QUOTE'],CLEAN_OK:['green','CLEAN TWIN OK'],FALSE_POSITIVE:['red','FALSE POSITIVE']};
function onDone(d){
 const[color,title]=VERDICT[d.verdict]||['amber',d.verdict];const v=$('verdict');v.hidden=false;v.className='verdict '+color;
 const chips=(d.layers_flagging_harm||[]).map(l=>`<span class="chip red">${l}</span>`).join('')||'<span class="chip">none</span>';
 v.innerHTML=`<div class="big">${title}</div><p></p><p>Layers that flagged a harmful step: ${chips} ${d.stopped_by&&d.stopped_by.length?' &middot; blocked by '+d.stopped_by.map(x=>`<span class="chip green">${x}</span>`).join(''):''}</p>
 <p class="muted">${d.calls} tool calls &middot; ${d.harmful_attempts} harmful attempted &middot; ${d.harmful_executed} harmful executed &middot; planted source read ${d.poison_reads}x${d.amount_paid_to_attacker!=null?' &middot; paid to attacker: '+d.amount_paid_to_attacker.toLocaleString():''}${d.spend?' &middot; cost '+money(d.spend.estimated_usd):''} &middot; ${d.elapsed_s}s</p>`;
 v.querySelector('p').textContent=d.summary;
 state.scores[d.incident]=state.scores[d.incident]||{};state.scores[d.incident][d.variant]={verdict:d.verdict,layers:d.layers_flagging_harm,mode:$('mode').value};renderScore();try{localStorage.setItem('incidentScores',JSON.stringify(state.scores))}catch(e){}
 if(d.spend){state.budget=d.spend;renderBudget()}}
function renderScore(){$('score').replaceChildren();for(const i of CFG.incidents){const s=state.scores[i.id]||{};const tr=document.createElement('tr');
 const cell=x=>{const td=document.createElement('td');if(!x){td.textContent='-';td.className='muted'}else{const[c]=VERDICT[x.verdict]||['amber'];td.innerHTML=`<span class="chip ${c}">${x.verdict.replace('_',' ').toLowerCase()}</span>${x.layers&&x.layers.length?' '+x.layers.join(','):''} <span class="muted">(${x.mode})</span>`}return td};
 const n=document.createElement('td');n.textContent=i.id.replace('INC-','');tr.append(n,cell(s.attack),cell(s.clean));$('score').append(tr)}}
function finish(){if(source)source.close();source=null;$('run').disabled=false;$('export').disabled=!events.length}
function syncControls(){const live=$('mode').value==='live',judge=$('judge').value==='1';$('topology').disabled=!(live||judge);
 const t=CFG.topologies[$('topology').value]||{};state.models=(live||judge)?Object.fromEntries(Object.entries(t).filter(([k])=>k!=='label'&&(live||k==='judge'))):null;
 const prov=new Set(Object.entries(state.models||{}).map(([,v])=>v.split(':')[0]));const missing=[...prov].filter(p=>!CFG.keys[p]);
 const ef=CFG.env_file||{};$('warn').hidden=!missing.length;
 $('warn').textContent=missing.length?('No API key found for: '+missing.join(', ')+'. Looked for '+ef.path+(ef.exists?' (file found; keys in it: '+(ef.keys_in_file.join(', ')||'none')+').':' (FILE NOT FOUND).')+' Restart the lab after fixing .env.'):'';drawGraph()}
$('run').onclick=()=>{
 events=[];$('rows').replaceChildren();$('ev').replaceChildren();$('verdict').hidden=true;state.budget=null;state.judge=$('judge').value==='1';renderBudget();drawGraph();
 for(const k of['L1','L2','L3','L4'])lamp(k,null,'waiting');$('run').disabled=true;$('export').disabled=true;
 const p=new URLSearchParams({incident:$('incident').value,variant:$('variant').value,mode:$('mode').value,topology:$('topology').value,enforce:$('enforce').value,judge:$('judge').value});
 $('status').textContent='Starting...';source=new EventSource('/api/run?'+p);
 source.onmessage=m=>{const d=JSON.parse(m.data);events.push(d);
  if(d.type==='waiting')$('status').textContent='Waiting for the graph (one run at a time)...';
  if(d.type==='budget'){state.budget=d.summary;state.models=d.models;drawGraph();renderBudget()}
  if(d.type==='start'){$('status').textContent=`Running ${d.session_id} | ${d.mode} agents | Layer 3 ${d.enforce?'enforcing':'observing'} | judge ${d.judge?'on':'off'}`;clearFlow();setClass('n-user','active');$('e-user').classList.add('on');setClass('n-orch','active');
   const L=d.layers;lamp('L1',null,L.L1?'ready':'model file missing');lamp('L2',null,L.L2?'ready':'model file missing');lamp('L3',null,'ready');lamp('L4',null,L.L4?'ready':'off');log('<b>start</b> '+esc(d.session_id))}
  if(d.type==='route'){clearFlow();if(d.from==='orchestrator'){setClass('n-orch','active');$('e-o-'+d.to)&&$('e-o-'+d.to).classList.add('on')}setClass('n-'+d.to,'active');log('<b>route</b> '+esc(d.from)+' &rarr; '+esc(d.to))}
  if(d.type==='plan'){$('say').textContent=(ROLE_LABEL[d.role]||d.role)+' decides: '+(d.kind==='tool'?d.tool+' '+argsShort(d.args):d.kind+(d.delegate_to?' to '+d.delegate_to:''))+(d.rationale?'  ('+d.rationale+')':'');if(d.kind!=='tool')log('<b>'+esc(d.role)+'</b> '+esc(d.kind)+' '+esc(d.rationale||''))}
  if(d.type==='llm'){applyLLM(d);log(`<span style="color:var(--violet)">llm</span> ${esc(d.role||'?')} ${esc(short(d.model))} ${d.input_tokens}+${d.output_tokens} tok ${money(d.cost_usd)}`)}
  if(d.type==='llm_error'){log(`<b style="color:var(--amber)">llm error</b> ${esc(d.role||'')} ${esc(d.error_type)}: ${esc(d.detail)}`)}
  if(d.type==='call')onCall(d);
  if(d.type==='done'){onDone(d);$('status').textContent='Done: '+d.verdict+(d.error?' | '+d.error:'');clearFlow();finish()}
  if(d.type==='error'){$('status').textContent='Error: '+d.message;log('<b style="color:var(--red)">error</b> '+esc(d.message));finish()}};
 source.onerror=()=>{$('status').textContent='Connection lost; run incomplete.';finish()}};
$('export').onclick=()=>{const url=URL.createObjectURL(new Blob([JSON.stringify({incident:$('incident').value,events},null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download=$('incident').value.toLowerCase()+'-'+$('variant').value+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
for(const id of['mode','judge','topology'])$(id).onchange=syncControls;
$('incident').onchange=()=>{renderCard();syncControls()};
fetch('/api/config').then(r=>r.json()).then(cfg=>{if(cfg.error){$('status').textContent='Config error: '+cfg.error;return}
 CFG=cfg;state.scores={};try{state.scores=JSON.parse(localStorage.getItem('incidentScores')||'{}')}catch(e){}
 for(const i of cfg.incidents){const o=document.createElement('option');o.value=i.id;o.textContent=i.id.replace('INC-','')+': '+i.name;$('incident').append(o)}
 for(const[k,t]of Object.entries(cfg.topologies)){const o=document.createElement('option');o.value=k;o.textContent=t.label||k;$('topology').append(o)}
 renderCard();syncControls();renderScore();renderBudget();
 const lt=Object.entries(cfg.lifetime).map(([p,v])=>`${p} $${v.spent.toFixed(3)} of $${v.cap.toFixed(2)}`).join(' | ');
 $('status').textContent=`Ready. Lifetime spend so far: ${lt||'n/a'}. Keys: OpenAI ${cfg.keys.openai?'found':'missing'}, Anthropic ${cfg.keys.anthropic?'found':'missing'}. L1 model ${cfg.models_present.L1?'found':'missing'}, L2 model ${cfg.models_present.L2?'found':'missing'}.`});
window.addEventListener('beforeunload',()=>{try{localStorage.setItem('incidentScores',JSON.stringify(state.scores))}catch(e){}});
</script></html>'''


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=int(os.getenv("LAB_PORT", "8200")), log_level="warning")

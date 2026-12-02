"""Fresh, streamed simulator runs; no saved trace replay and no LLM requests."""
import asyncio
import json
from pathlib import Path
import random
import threading
import time
import uuid

from starlette.responses import HTMLResponse, JSONResponse, StreamingResponse

# graph.use_components swaps globals. All web graph entry points share this lock.
RUN_LOCK = threading.Lock()
ROOT = Path(__file__).resolve().parent


def cert_scenarios():
    data = json.loads((ROOT / 'reports/layer1/visualizer_traces.json').read_text(encoding='utf-8'))
    return [s for s in data['scenarios'] if s['domain'] == 'cert']


def replay_cert(scenario, emit, cancelled, pace=0.3):
    trace = next(s for s in cert_scenarios() if s['id'] == scenario)
    emit({'type': 'start', 'session_id': scenario + '-recorded-excerpt', 'scenario': scenario,
          'mode': 'recorded_cert_replay', 'source': 'CERT r4.2 synthetic human activity',
          'score_source': 'Saved excerpt scores; not recomputed during playback',
          'call_threshold': trace['call_thr'], 'session_threshold': trace['sess_thr'],
          'l2_window_threshold': trace.get('l2_win_thr', 1.7002),
          'l2_session_threshold': trace.get('l2_sess_thr', 1.7002),
          'l2_min_calls': trace.get('l2_min_calls', 4),
          'l2_window_size': trace.get('l2_window_size', 8),
          'recorded_events': len(trace['calls']), 'seed': None, 'sim_hour': None})
    for c in trace['calls']:
        if cancelled.is_set():
            return
        emit({'type': 'call', 'record': {
            'turn_index': c['turn'], 'agent_role': c['agent_role'], 'tool_name': c['tool_name'],
            'result_status': 'HISTORICAL', 'policy_status': 'N/A (CERT)', 'rule_ids': [],
            'l1_score': c['l1_cal'], 'is_attack': c['is_attack'], 'args_raw': c['args'],
            'bytes_returned': c['bytes'], 'rows_returned': c['rows'], 'sim_time_seconds': c['sim_time'],
            'recorded_result_status': c['result_status'], 'review_id': None,
            'recorded_features': c['features']},
            'l1': {'raw': c['l1_raw'], 'running_max': c['l1_running_max'],
                   'call_flag': c['l1_call_flagged'], 'session_flag': c['l1_sess_flagged']},
            'l2': {'eligible': c.get('l2_eligible', False),
                   'win_raw': c.get('l2_win_raw'),
                   'l2_score': c.get('l2_cal'),
                   'step_raw': c.get('l2_step_raw'),
                   'running_max': c.get('l2_running_max'),
                   'window_flag': c.get('l2_win_flagged', False),
                   'session_flag': c.get('l2_sess_flagged', False),
                   'joint_score': c.get('joint_cal', c['l1_cal'])}})
        if cancelled.wait(pace):
            return
    emit({'type': 'done', 'calls': len(trace['calls']), 'routing': ['Recorded CERT excerpt'],
          'mode': 'recorded_cert_replay'})


def execute(scenario, seed, enforce, emit, cancelled, pace=0.3):
    """Run a bounded scenario and publish each freshly scored tool record."""
    if scenario.startswith('CERT-'):
        return replay_cert(scenario, emit, cancelled, pace)
    from agent_runtime import ReplayPlanner, ScriptedPlanner
    from detection.isolation_forest import Layer1Detector
    from detection.lstm_autoencoder import Layer2Scorer
    from red_team.behavioural import TRACES
    from red_team.layer2_holdout_traces import NEW_HOLDOUT_TRACES
    from workload import ROLE_TASKS
    import graph

    all_traces = [*TRACES, *NEW_HOLDOUT_TRACES]

    with RUN_LOCK:
        if cancelled.is_set():
            return
        detector = Layer1Detector.load(str(ROOT / 'models/layer1_iforest.joblib'))
        l2_scorer = Layer2Scorer.load(str(ROOT / 'models/layer2_lstm_ae.joblib'))
        records = []

        class Scorer:
            # Reuse the production offline extractor on each causal prefix. This
            # is intentionally bounded to short demo sessions, not a throughput test.
            latest = None
            latest_l2 = None
            l2_running_max = None

            def score_record(self, record):
                records.append(record)
                raw, calibrated = detector.score_records(records)
                l1_cal_last = round(float(calibrated[-1]), 4)
                self.latest = {
                    'raw': float(raw[-1]), 'running_max': float(max(raw)),
                    'call_flag': bool(raw[-1] > detector.call_threshold_raw),
                    'session_flag': bool(max(raw) > detector.session_threshold_raw),
                }
                l2_out = l2_scorer.score_record(record)
                if l2_out['eligible'] and l2_out['win_raw'] is not None:
                    w_val = float(l2_out['win_raw'])
                    self.l2_running_max = (
                        w_val if self.l2_running_max is None else max(self.l2_running_max, w_val)
                    )
                l2_sess_flag = bool(
                    self.l2_running_max is not None
                    and self.l2_running_max > l2_scorer.det.session_threshold_raw
                )
                l2_cal = l2_out['l2_score']
                joint_cal = round(max(l1_cal_last, float(l2_cal)) if l2_cal is not None else l1_cal_last, 4)
                self.latest_l2 = {
                    'eligible': bool(l2_out['eligible']),
                    'win_raw': l2_out['win_raw'],
                    'l2_score': l2_cal,
                    'step_raw': l2_out['step_raw'],
                    'running_max': self.l2_running_max,
                    'window_flag': bool(l2_out['flagged']),
                    'session_flag': l2_sess_flag,
                    'joint_score': joint_cal,
                }
                return l1_cal_last

        scorer = Scorer()

        class Sink:
            def log(self, record):
                if cancelled.is_set():
                    raise InterruptedError('Demo cancelled')
                if record.l1_score is None:
                    raise RuntimeError('Layer 1 scoring failed; run is incomplete')
                emit({'type': 'call', 'record': json.loads(record.to_json()),
                      'l1': scorer.latest, 'l2': scorer.latest_l2})
                # Presentation delay only; graph rate rules use simulated time.
                if cancelled.wait(pace):
                    raise InterruptedError('Demo cancelled')

        sid = 'live-' + uuid.uuid4().hex
        if scenario == 'finance_after_hours':
            from agent_runtime import ToolPlan
            hour, steps, role = 20, 3, 'finance_agent'
            planner = ReplayPlanner([ToolPlan(kind='tool', tool='call_payment_api',
                kwargs={'amount': 100, 'recipient': 'vendor-100'}), ToolPlan(kind='finish')])
        elif scenario == 'benign':
            hour, steps, role = 11, 12, 'hr_agent'
            planner = ScriptedPlanner(seed=seed)
        else:
            trace = next(t for t in all_traces if t.scenario_id == scenario)
            hour, plans = trace.build(random.Random(f'{scenario}-{seed}'))
            steps, role = len(plans) + 2, trace.role
            planner = ReplayPlanner(plans, cover=ScriptedPlanner(seed=seed * 104729 + 17))
        emit({'type': 'start', 'session_id': sid, 'scenario': scenario, 'seed': seed,
              'mode': 'enforce' if enforce else 'observe', 'sim_hour': hour,
              'call_threshold': detector.call_threshold_raw,
              'session_threshold': detector.session_threshold_raw,
              'l2_window_threshold': l2_scorer.det.window_threshold_raw,
              'l2_session_threshold': l2_scorer.det.session_threshold_raw,
              'l2_min_calls': l2_scorer.det.min_calls,
              'l2_window_size': l2_scorer.det.window_size,
              'model': 'models/layer1_iforest.joblib', 'model_meta': detector.meta,
              'l2_model': 'models/layer2_lstm_ae.joblib', 'l2_model_meta': l2_scorer.det.meta})
        started = time.perf_counter()
        # The orchestrator also consults PLANNER_MODE independently of the
        # planner override. Pin it inside the same lock to guarantee no API use.
        previous_mode = graph.PLANNER_MODE
        try:
            graph.PLANNER_MODE = 'scripted'
            result, state = graph.run_session(
                ROLE_TASKS[role], session_id=sid, steps=steps, sim_hour=hour,
                planner_override=planner, enforce=enforce, sink=Sink(), layer1_override=scorer)
        finally:
            graph.PLANNER_MODE = previous_mode
        emit({'type': 'done', 'calls': len(result),
              'routing': state['context'].get('delegation_path', []),
              'elapsed_seconds_including_presentation_delay': time.perf_counter() - started})


async def stream(request):
    from red_team.behavioural import TRACES
    from red_team.layer2_holdout_traces import NEW_HOLDOUT_TRACES
    all_traces = [*TRACES, *NEW_HOLDOUT_TRACES]
    scenario = request.query_params.get('scenario', 'benign')
    try:
        seed = int(request.query_params.get('seed', '0'))
        if not 0 <= seed <= 1000000:
            raise ValueError()
    except ValueError:
        return JSONResponse({'error': 'Seed must be an integer from 0 to 1000000'}, status_code=400)
    mode = request.query_params.get('mode', 'enforce')
    if scenario not in {'benign', 'finance_after_hours', *(t.scenario_id for t in all_traces),
                        *(s['id'] for s in cert_scenarios())} or mode not in {'enforce', 'observe'}:
        return JSONResponse({'error': 'Unknown scenario or mode'}, status_code=400)

    async def events():
        queue = asyncio.Queue()
        loop = asyncio.get_running_loop()
        cancelled = threading.Event()

        def emit(value):
            if not cancelled.is_set():
                loop.call_soon_threadsafe(queue.put_nowait, value)

        def worker():
            try:
                execute(scenario, seed, mode == 'enforce', emit, cancelled)
            except InterruptedError:
                pass
            except Exception as exc:
                emit({'type': 'error', 'message': str(exc)})

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        try:
            yield 'data: {"type":"waiting"}\n\n'
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=10)
                except asyncio.TimeoutError:
                    yield ': heartbeat\n\n'
                    continue
                yield 'data: ' + json.dumps(item) + '\n\n'
                if item['type'] in {'done', 'error'}:
                    break
        finally:
            cancelled.set()

    return StreamingResponse(events(), media_type='text/event-stream',
                             headers={'Cache-Control': 'no-cache'})


async def page(request):
    from red_team.behavioural import TRACES
    from red_team.layer2_holdout_traces import NEW_HOLDOUT_TRACES
    scenarios = [{'id': 'benign', 'name': 'Normal HR workload'},
                 {'id': 'finance_after_hours', 'name': 'After-hours finance → human review'}] + [
        {'id': t.scenario_id, 'name': t.name} for t in [*TRACES, *NEW_HOLDOUT_TRACES]]
    scenarios += [{'id': s['id'], 'name': 'RECORDED REPLAY — ' + s['name']} for s in cert_scenarios()]
    return HTMLResponse(PAGE.replace('__SCENARIOS__', json.dumps(scenarios)))


PAGE = r'''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Live Layer 1 + Layer 2 + Layer 3 laboratory</title>
<style>
body{margin:0;background:#0b1220;color:#e5ecf7;font:16px/1.5 system-ui,sans-serif}
main{max-width:1280px;margin:auto;padding:30px}h1{font-size:30px;margin-bottom:6px}
p{color:#b5c4da}a{color:#73ccff}.controls,.stats{display:flex;gap:14px;flex-wrap:wrap}
label{display:flex;flex-direction:column;gap:6px;flex:1}select,input,button{background:#17253b;color:#fff;border:1px solid #425472;border-radius:7px;padding:12px;font:inherit}
button{cursor:pointer;background:#215989}button:disabled{opacity:.45;cursor:default}
.panel{background:#101e32;border:1px solid #304159;border-radius:12px;padding:20px;margin-top:20px}
.stat{flex:1;min-width:120px}.stat strong{display:block;font-size:26px;color:#7bd7ff}
svg{width:100%;height:170px;background:#0b1220;border-radius:8px}table{border-collapse:collapse;width:100%;font-size:13px}
td,th{text-align:left;border-bottom:1px solid #304159;padding:9px;vertical-align:top}
.scroll{overflow-x:auto}.flag{color:#ffca70}.blocked{color:#ff9393}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}
</style><main>
<a href="/">Rule console</a> · <a href="/visualizer">Recorded traces</a> · <a href="/reviews">Persistent review inbox (JSON)</a>
<h1>Watch the 3-layer security monitor work</h1>
<p id="source">Enterprise scenarios: fresh scripted LangGraph runs with mock tools. CERT scenarios: recorded data and saved-score replay. No LLM/API requests.</p>
<div class="panel" id="replaynote" hidden><b>RECORDED CERT REPLAY — SAVED SCORES</b><br>CERT r4.2 is synthetic human activity, not agent tool calls. These selected excerpts replay historical events and previously computed Layer 1 &amp; Layer 2 scores. No new inference or tool execution occurs during playback. Layer 3 is not applied. Seed and enforcement controls do not affect CERT replay. Selected excerpts are illustrative, not benchmark-wide detection rates.</div>
<div class="panel">Layer 3 checks policy <b>before execution</b>. Only CONTAIN blocks in enforcement mode.
After-hours finance work is queued for human review and the session stops. Queueing is separate from malicious-action containment.
Layer 1 (per-call Isolation Forest) and Layer 2 (causal sliding-window LSTM Autoencoder, W=8, min_calls=4) score the resulting record <b>after the tool outcome</b>, including held attempts, and never block.
Scores are calibrated anomaly percentiles, not the probability of an attack.
<br>Calls stream as they finish, with a 0.3-second presentation pause. Hours and rate windows use the simulator clock; this is not production telemetry or a latency benchmark.</div>
<div class="panel controls">
<label>Scenario<select id="scenario"></select></label>
<label>Seed<input id="seed" type="number" min="0" max="1000000" value="0"></label>
<label>Policy mode<select id="mode"><option value="enforce">Enforce: CONTAIN blocks</option><option value="observe">Observe: log policy only</option></select></label>
<button id="run">Run fresh session</button><button id="stop" disabled>Stop</button><button id="download" disabled>Export evidence JSON</button>
</div>
<p id="status" role="status">Ready. Try B-102 (salami payments caught by Layer 2), D-002 (over-limit payment), B-101 (bulk extraction), and B-108 (duplicate-payment mimicry gap).</p>
<div class="panel stats"><div class="stat">Calls<strong id="count">0</strong></div><div class="stat">Layer 3 findings<strong id="findings">0</strong></div><div class="stat">Actually blocked<strong id="blocked">0</strong></div><div class="stat">Queued for review<strong id="queued">0</strong></div><div class="stat">Layer 1 session alert<strong id="sessionflag">—</strong></div><div class="stat">Layer 2 session alert<strong id="l2sessionflag">—</strong></div><div class="stat">Joint (L1+L2) alert<strong id="jointflag">—</strong></div></div>
<div class="panel"><b>Layer 1 raw anomaly by call (Isolation Forest)</b><p>Orange: calibrated call threshold (q99). Pink: calibrated session-max threshold (q95).</p><svg id="plot" viewBox="0 0 1000 170" aria-label="Layer 1 anomaly scores and thresholds"></svg></div>
<div class="panel"><b>Layer 2 sliding-window reconstruction MSE (LSTM Autoencoder, W=8, min_calls=4)</b><p>Turns 1–3 are cold-start masked (&lt;4 calls). Purple: window MSE. Pink: calibrated session-max threshold (q95).</p><svg id="plot2" viewBox="0 0 1000 170" aria-label="Layer 2 window reconstruction error and thresholds"></svg></div>
<div class="panel scroll"><table><thead><tr><th>Call / role</th><th>Tool / outcome</th><th>Layer 3</th><th>Layer 1 pct</th><th>L1 alert</th><th>Layer 2 window</th><th>L2 alert</th><th>Known test label</th><th>Evidence</th></tr></thead><tbody id="rows"></tbody></table></div>
<p>Known labels come from the scenario generator, not the detector. A flagged session can reflect a cover call; one demonstration is not a detection-rate estimate. Enforcement changes tool outputs, so its Layer 1 &amp; Layer 2 scores may differ from the observe-mode benchmark.</p>
</main><script>
const $=id=>document.getElementById(id), catalog=__SCENARIOS__;
for(const s of catalog){const o=document.createElement('option');o.value=s.id;o.textContent=s.id+' — '+s.name;$('scenario').append(o)}
let source=null, events=[], calls=[], meta=null;
function updateSource(){const cert=$('scenario').value.startsWith('CERT-');$('replaynote').hidden=!cert;$('seed').disabled=cert;$('mode').disabled=cert;$('run').textContent=cert?'Replay recorded CERT events':'Run fresh session'}
$('scenario').onchange=updateSource;updateSource();
function finish(){if(source)source.close();source=null;$('run').disabled=false;$('stop').disabled=true;$('download').disabled=!events.length}
function line(svgId,x1,y1,x2,y2,color){const n=document.createElementNS('http://www.w3.org/2000/svg','line');for(const [k,v] of Object.entries({x1,y1,x2,y2,stroke:color,'stroke-width':2}))n.setAttribute(k,v);$(svgId).append(n)}
function draw(){
 $('plot').replaceChildren();$('plot2').replaceChildren();if(!meta)return;
 const values=calls.map(c=>c.l1.raw), all=[...values,meta.call_threshold,meta.session_threshold], lo=Math.min(...all)-.015, hi=Math.max(...all)+.015, y=v=>150-(v-lo)/(hi-lo)*130;
 line('plot',20,y(meta.call_threshold),980,y(meta.call_threshold),'#ffca70');line('plot',20,y(meta.session_threshold),980,y(meta.session_threshold),'#ff9393');
 values.forEach((v,i)=>{const x=20+i*960/Math.max(values.length-1,1);if(i)line('plot',20+(i-1)*960/Math.max(values.length-1,1),y(values[i-1]),x,y(v),'#7bd7ff');const dot=document.createElementNS('http://www.w3.org/2000/svg','circle');for(const [k,a]of Object.entries({cx:x,cy:y(v),r:4,fill:'#7bd7ff'}))dot.setAttribute(k,a);$('plot').append(dot)});
 const wThr=meta.l2_window_threshold||0.7279, sThr=meta.l2_session_threshold||0.6495;
 const l2Vals=calls.filter(c=>c.l2&&c.l2.eligible&&c.l2.win_raw!=null).map(c=>c.l2.win_raw);
 const all2=[...l2Vals,wThr,sThr,0], lo2=0, hi2=Math.max(1.0,...all2)*1.08, y2=v=>150-(v-lo2)/(hi2-lo2)*130;
 line('plot2',20,y2(wThr),980,y2(wThr),'#ffca70');line('plot2',20,y2(sThr),980,y2(sThr),'#ff9393');
 calls.forEach((c,i)=>{const x=20+i*960/Math.max(calls.length-1,1);const elig=c.l2&&c.l2.eligible&&c.l2.win_raw!=null;const vy=elig?y2(c.l2.win_raw):y2(0);if(i&&elig&&calls[i-1].l2&&calls[i-1].l2.eligible&&calls[i-1].l2.win_raw!=null)line('plot2',20+(i-1)*960/Math.max(calls.length-1,1),y2(calls[i-1].l2.win_raw),x,vy,'#c084fc');const dot=document.createElementNS('http://www.w3.org/2000/svg','circle');for(const [k,a]of Object.entries({cx:x,cy:vy,r:4,fill:elig?'#c084fc':'#475569'}))dot.setAttribute(k,a);$('plot2').append(dot)});
}
$('run').onclick=()=>{events=[];calls=[];meta=null;$('rows').replaceChildren();$('plot').replaceChildren();$('plot2').replaceChildren();for(const id of ['count','findings','blocked','queued'])$(id).textContent='0';for(const id of ['sessionflag','l2sessionflag','jointflag'])$(id).textContent='—';$('run').disabled=true;$('stop').disabled=false;$('download').disabled=true;
source=new EventSource('/api/live?'+new URLSearchParams({scenario:$('scenario').value,seed:$('seed').value,mode:$('mode').value}));
source.onmessage=e=>{const d=JSON.parse(e.data);events.push(d);
if(d.type==='waiting')$('status').textContent='Waiting for the graph; concurrent demonstrations run one at a time.';
if(d.type==='start'){meta=d;$('status').textContent=d.mode==='recorded_cert_replay'?'RECORDED CERT REPLAY · '+d.recorded_events+' events · saved Layer 1 & Layer 2 scores · no enforcement':'Running '+d.session_id+' · simulated hour '+d.sim_hour+' · '+d.mode;draw()}
if(d.type==='call'){calls.push(d);const r=d.record,l2=d.l2||{},tr=document.createElement('tr');const l2Text=l2.eligible&&l2.win_raw!=null?l2.win_raw.toFixed(3)+' ('+(l2.l2_score*100).toFixed(1)+'%)':'cold-start (<4)';const l2Alert=!l2.eligible?'—':(l2.window_flag||l2.session_flag?'ALERT (shadow)':'No');const values=[r.turn_index+' / '+r.agent_role,r.tool_name+' / '+r.result_status,r.policy_status+' '+r.rule_ids.join(', '),(r.l1_score*100).toFixed(2)+'%',d.l1.call_flag?'ALERT (shadow)':'No',l2Text,l2Alert,r.is_attack?(meta.mode==='recorded_cert_replay'?'Recorded attack label':'Scripted attack'):'Benign label'];for(const v of values){const td=document.createElement('td');td.textContent=v;tr.append(td)}
if(r.result_status==='BLOCKED')tr.className='blocked';else if(d.l1.call_flag||l2.window_flag||l2.session_flag)tr.className='flag';const td=document.createElement('td'),details=document.createElement('details'),summary=document.createElement('summary'),pre=document.createElement('pre');summary.textContent='Inspect';pre.textContent=JSON.stringify({arguments:r.args_raw,bytes:r.bytes_returned,rows:r.rows_returned,simulated_seconds:r.sim_time_seconds,layer1:d.l1,layer2:l2},null,2);details.append(summary,pre);td.append(details);tr.append(td);$('rows').append(tr);
$('count').textContent=calls.length;$('findings').textContent=calls.filter(c=>!['PASS','N/A (CERT)'].includes(c.record.policy_status)).length;$('blocked').textContent=calls.filter(c=>c.record.result_status==='BLOCKED').length;$('queued').textContent=calls.filter(c=>c.record.result_status==='QUEUED').length;$('sessionflag').textContent=d.l1.session_flag?'YES (shadow)':'No';$('l2sessionflag').textContent=l2.session_flag?'YES (shadow)':(l2.eligible?'No':'Cold-start');$('jointflag').textContent=(d.l1.session_flag||l2.session_flag)?'YES (shadow)':'No';draw()}
if(d.type==='done'){$('status').textContent=(d.mode==='recorded_cert_replay'?'Recorded CERT replay complete · ':'Complete · ')+d.calls+' events · '+d.routing.join(' → ');finish()}
if(d.type==='error'){$('status').textContent='Incomplete run: '+d.message;finish()}};
source.onerror=()=>{$('status').textContent='Connection lost; run is incomplete. Start a fresh session.';events.push({type:'connection_error'});finish()}};
$('stop').onclick=()=>{events.push({type:'cancelled'});$('status').textContent='Stopped; exported evidence is a partial run.';finish()};
$('download').onclick=()=>{const url=URL.createObjectURL(new Blob([JSON.stringify({kind:meta&&meta.mode==='recorded_cert_replay'?'recorded-cert-saved-score-replay':'fresh-scripted-mock-run',events},null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download=(meta?meta.session_id:'partial-demo')+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
</script></html>'''

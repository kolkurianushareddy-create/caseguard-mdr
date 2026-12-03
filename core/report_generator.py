"""Export evidence and recorded analyst decisions; never invent a verdict."""
import json
from dataclasses import asdict
from .models import now
from .process_tree import flatten
from .exposure import evaluate,load_exposure

def report(repo,case_id,result,results=None):
    from .advanced import scope
    case=repo.case(case_id)
    if result['alert'].case_id!=case_id: raise ValueError('Investigation does not match case')
    return {'project':'CaseGuard','disclaimer':'Educational simulation. All endpoint records and intelligence are synthetic; not a live incident or Sophos product.', 'generated_at':now(),'alert':asdict(result['alert']),'status':case['status'],'verdict':case['verdict'] or 'Pending human decision','justification':case['justification'],'assessment':result['assessment'],'timeline':[asdict(e) for e in result['timeline']],'process_tree':flatten(result['process_tree']),'findings':result['findings'],'indicators':result['iocs'],'mitre':result['mitre'],'evidence_gaps':result['gaps'],'notes':repo.history(case_id,'notes'),'decisions':repo.history(case_id,'decisions'),'audit':repo.history(case_id),'exposure':evaluate(result['alert'].host,*load_exposure()),'evidence_requests':repo.evidence_requests(case_id),'scope':scope(case_id,results if results is not None else {case_id:result}),'response_actions':repo.response_actions(case_id),'evidence_files':repo.evidence_files(case_id),'evidence_checks':repo.evidence_checks(case_id)}

def to_json(r): return json.dumps(r,indent=2,ensure_ascii=False)

def to_markdown(r):
    a=r['alert']; lines=[f'# CaseGuard investigation | {a["case_id"]}',r['disclaimer'],f'Generated: {r["generated_at"]}',f'## Executive summary',f'{a["title"]} — {a["description"]}',f'Endpoint: {a["host"]} | User: {a["user"]}',f'Original severity: {a["severity"]} | Recommended: {r["assessment"]["severity"]}',f'Status: {r["status"]} | Verdict: {r["verdict"]}',f'Latest justification: {r["justification"] or "None recorded"}',f'Next step: {r["assessment"]["action"]} (heuristic; review against analyst decision)', '## Timeline']
    lines += [f'- {e["timestamp"]} | {e["event_id"]} | {e["description"]}' for e in r['timeline']]
    lines += ['## Process relationships']+[f'- {e["Process"]} | instance {e["Instance"]} | parent {e["Parent"]} | {e["Evidence"]}' for e in r['process_tree']]
    lines += ['## Findings']+[f'- [{f["kind"]}; {f["strength"]}] {f["description"]} Evidence: {", ".join(f["event_ids"])}' for f in r['findings']]
    lines += ['## Indicator correlation']+[f'- {x["type"]}: {x["value"]} — {x["status"]}; evidence: {", ".join(x["event_ids"])}; source: {(x["reference"] or {}).get("source","No local reference match")}' for x in r['indicators']['observed']]
    lines += ['## MITRE ATT&CK context']+[f'- {m["id"]} {m["name"]} — {m["status"]}: {m["rationale"]} ({m["url"]})' for m in r['mitre']]
    lines += ['## Evidence gaps']+[f'- {g}' for g in r['evidence_gaps']]
    lines += ['## Scoring rationale']+[f'- {x["type"]}: {x["points"]:+}' for x in r['assessment']['contributions']]
    lines += ['## Software exposure (fictional training references)',r['exposure']['disclaimer']]+[f'- {x["product"]} {x["version"] or "unknown"}: {x["status"]} | {x["reference"] or "No local reference"} | {x["mitigation"] or "No reference mitigation"}' for x in r['exposure']['rows']]
    lines += ['## Evidence requests']+[f'- #{x["id"]} {x["status"]}: {x["question"]} | Resolution: {x["resolution"] or "Pending"} | Evidence: {x["evidence_json"]}' for x in r['evidence_requests']]
    lines += ['## Analyst notes']+[f'- {n["timestamp"]}: {n["body"]}' for n in r['notes']]
    lines += ['## Decisions and escalation history']+[f'- {d["timestamp"]}: {d["status"]} | {d["verdict"] or "Pending"} | {d["justification"]} | Evidence: {d["evidence_json"]}' for d in r['decisions']]
    lines += ['## Incident scope and root-cause hypotheses',r['scope']['disclaimer'],r['scope']['root_cause']]+[json.dumps(r['scope'][k],ensure_ascii=False) for k in ('observed_hosts','observed_users','links','hypotheses','related_case_leads','gaps')]
    lines += ['## Simulated response actions']+[f'- {x["title"]} | {x["status"]} | {x["justification"]} | Evidence: {x["evidence_json"]}' for x in r['response_actions']]
    lines += ['## Evidence fingerprints (not tamper-proof)']+[json.dumps(x,ensure_ascii=False) for x in r['evidence_files']]+[json.dumps(x,ensure_ascii=False) for x in r['evidence_checks']]
    lines += ['## Audit history']+[f'- {d["timestamp"]}: {d["action"]} — {d["detail"]}' for d in r['audit']]
    return '\n\n'.join(lines)+'\n'

def to_html(r):
    """Self-contained, inert HTML report; escape every imported value."""
    from html import escape
    # Render plain text paragraphs and headings; never interpret untrusted markup.
    parts=[]
    for line in to_markdown(r).splitlines():
        if line.startswith('# '): parts.append('<h1>'+escape(line[2:])+'</h1>')
        elif line.startswith('## '): parts.append('<h2>'+escape(line[3:])+'</h2>')
        elif line: parts.append('<p>'+escape(line)+'</p>')
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>CaseGuard investigation report</title><style>body{font:15px/1.6 system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 24px;color:#172337}h1{border-bottom:3px solid #0e7490;padding-bottom:12px}h2{margin-top:28px;border-bottom:1px solid #cbd5e1}p{overflow-wrap:anywhere}@media print{body{margin:0}}</style></head><body>'+''.join(parts)+'</body></html>'

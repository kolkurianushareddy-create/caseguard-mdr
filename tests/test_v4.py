import json, hashlib
from dataclasses import replace
import pytest
from core.advanced import hunt,scope,playbook,soc_metrics
from core.investigation import investigate
from core.ioc_analyzer import load_intel
from core.ingestion import DATA
from core.imports import parse_upload
from core.report_generator import report,to_html
from database.db import Repository

def results(repo):
    return {c['case_id']:investigate(repo.alert(c['case_id']),repo.events(c['case_id']),load_intel()) for c in repo.cases()}

def test_hunt_template_filters(repo):
    r=results(repo); rows=hunt(r,'Office to PowerShell',host='fin-ws07')
    assert {x['event_id'] for x in rows}=={'CG-001-E02','CG-001-E03'}
    assert hunt(r,'Authentication failures')
    assert all(x['category']=='auth_failure' for x in hunt(r,'Authentication failures'))
    assert not hunt(r,'All matching telemetry',user='missing')

def test_hunt_indicator_and_time(repo):
    r=results(repo); rows=hunt(r,'All matching telemetry',kind='domain',value='REVIEW.INVALID.')
    assert [x['event_id'] for x in rows]==['CG-001-E04']
    assert not hunt(r,'All matching telemetry',start='2026-12-03T00:00:00Z')
    for filters in ({'kind':'ip','value':'invalid'},{'start':'2026-12-03'},{'start':'2026-12-03T00:00:00Z','end':'2026-12-01T00:00:00Z'}):
        with pytest.raises(ValueError): hunt(r,'All matching telemetry',**filters)

def test_hunt_snapshot_persists(repo):
    rows=hunt(results(repo),'Known indicator observations'); rid=repo.save_hunt('Review observed indicators',{'template':'Known indicator observations'},rows)
    rec=Repository(repo.path).hunts()[0]
    assert rec['id']==rid and json.loads(rec['results_json'])==rows
    with pytest.raises(ValueError): repo.save_hunt('x',{},[])

def test_scope_explicit_links(repo):
    sc=scope('CG-001',results(repo))
    assert any(x['from']=='CG-001-E03' and x['to']=='CG-001-E04' for x in sc['links'])
    assert sc['observed_hosts']==['FIN-WS07'] and sc['root_cause'].startswith('Not established')
    assert not any(x['from']=='CG-001-E01' for x in sc['links'])

def test_scope_ambiguous_and_future_references(repo):
    r=results(repo); ev=r['CG-001']['timeline']; e=next(x for x in ev if x.event_id=='CG-001-E03')
    r['CG-001']['timeline']=[*ev,replace(e,event_id='duplicate')]
    sc=scope('CG-001',r)
    assert not any(x['to']=='CG-001-E04' for x in sc['links'])
    assert any('CG-001-E04' in g and 'ambiguous' in g for g in sc['gaps'])

def test_scope_shared_indicator(repo):
    raw=(DATA/'example_pivot_import.json').read_bytes(); cid='CG-003'
    repo.import_events(cid,parse_upload(raw,'sample.json',repo.alert(cid)))
    leads=scope('CG-001',results(repo))['related_case_leads']
    assert any(x['case_id']==cid and x['value']=='review.invalid' for x in leads)

def test_playbook_dedup_and_approval(repo):
    r=results(repo); actions=playbook(r['CG-002']); assert len({x['title'] for x in actions})==len(actions)
    a=actions[0]; rid=repo.propose_action('CG-002',a)
    with pytest.raises(ValueError): repo.propose_action('CG-002',a)
    with pytest.raises(ValueError): repo.update_action('CG-002',rid,'Simulated complete','not yet approved')
    with pytest.raises(ValueError): repo.update_action('CG-001',rid,'Approved','wrong case reference')
    repo.update_action('CG-002',rid,'Approved','Training approval recorded')
    repo.update_action('CG-002',rid,'Simulated complete','Simulated action reviewed')
    assert Repository(repo.path).response_actions('CG-002')[0]['status']=='Simulated complete'
    assert len(repo.history('CG-002'))==3

def test_playbook_cross_case_and_closed(repo):
    action=playbook(results(repo)['CG-001'])[0]
    with pytest.raises(ValueError): repo.propose_action('CG-003',action)
    repo.transition('CG-001','Under Investigation','Starting training review')
    repo.transition('CG-001','Closed','Training review inconclusive','Inconclusive')
    with pytest.raises(ValueError): repo.propose_action('CG-001',action)

def test_integrity_atomic_import_and_compare(repo):
    cid='CG-004';raw=(DATA/'example_mfa_import.json').read_bytes(); rows=parse_upload(raw,'evidence.json',repo.alert(cid))
    repo.import_events(cid,rows,raw=raw,filename='evidence.json'); f=repo.evidence_files(cid)[0]
    assert f['sha256']==hashlib.sha256(raw).hexdigest() and json.loads(f['event_ids_json'])==[x.event_id for x in rows]
    assert repo.verify_file(cid,f['id'],raw)
    assert not repo.verify_file(cid,f['id'],raw+b' ')
    with pytest.raises(ValueError): repo.verify_file('CG-003',f['id'],raw)
    with pytest.raises(ValueError): repo.import_events(cid,rows,raw=raw,filename='evidence.json')
    assert len(repo.evidence_files(cid))==1
    assert [x['matches'] for x in Repository(repo.path).evidence_checks(cid)]==[1,0]

def test_integrity_reject_mismatched_bytes(repo):
    cid='CG-004';raw=(DATA/'example_mfa_import.json').read_bytes(); rows=parse_upload(raw,'evidence.json',repo.alert(cid))
    with pytest.raises(ValueError): repo.import_events(cid,[replace(rows[0],description='different')],raw=raw,filename='evidence.json')
    assert not repo.evidence_files(cid)

def test_metrics_valid_denominators():
    start='2026-01-01T00:00:00Z'; end='2026-01-02T00:00:00Z'
    cases=[{'case_id':'a','alert_time':start,'status':'Closed','verdict':'False Positive'},{'case_id':'b','alert_time':start,'status':'New','verdict':None},{'case_id':'c','alert_time':None,'status':'Closed','verdict':'Inconclusive'}]
    hist={'a':[{'status':'Under Investigation','timestamp':'2026-01-01T01:00:00Z'},{'status':'Escalated','timestamp':'2026-01-01T02:00:00Z'},{'status':'Closed','timestamp':'2026-01-01T03:00:00Z'}]}
    m=soc_metrics(cases,hist,end,12)
    assert m['means_hours']=={'triage':1,'escalate':2,'resolve':3}
    assert m['false_positive_rate']==1 and m['definitive_count']==1 and m['backlog']==1
    assert (m['sla_breaches'],m['sla_eligible'],m['sla_unknown'])==(1,2,1)

def test_metrics_empty_and_invalid_intervals():
    end='2026-01-02T00:00:00Z'; m=soc_metrics([],{},end)
    assert m['false_positive_rate'] is None and m['means_hours']['resolve'] is None
    cases=[{'case_id':'a','alert_time':end,'status':'New'}]
    hist={'a':[{'status':'Under Investigation','timestamp':'2026-01-01T00:00:00Z'}]}
    assert soc_metrics(cases,hist,end)['means_hours']['triage'] is None

def test_v4_reports(repo):
    r=results(repo); cid='CG-001'; repo.propose_action(cid,playbook(r[cid])[0]); payload=report(repo,cid,r[cid],r)
    assert payload['scope']['links'] and payload['response_actions']
    html=to_html(payload); assert 'Simulated response actions' in html and 'Evidence fingerprints' in html

def test_v3_migration_preserves_notes(repo):
    repo.add_note('CG-001','Existing investigation history')
    with repo.connection() as c:
        for t in ('evidence_checks','evidence_files','response_actions','hunt_history'): c.execute('DROP TABLE '+t)
    repo.initialize(); assert repo.history('CG-001','notes')[0]['body']=='Existing investigation history'
    assert repo.hunts()==[] and repo.evidence_files('CG-001')==[]

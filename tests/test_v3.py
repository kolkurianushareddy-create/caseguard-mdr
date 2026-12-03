import json
import pytest
from core.exposure import evaluate,load_exposure,version
from core.pivot import indicator_index,pivot,shared
from core.investigation import investigate
from core.ioc_analyzer import load_intel
from core.imports import parse_upload
from core.ingestion import DATA
from core.report_generator import report,to_markdown,to_html
from database.db import Repository

@pytest.mark.parametrize('raw,expected',[('2.4',(2,4,0,0)),('2.10',(2,10,0,0)),('2.4-beta',None),(None,None),('1.2.3.4.5',None)])
def test_version(raw,expected): assert version(raw)==expected

def test_exposure_ranges():
    inv,refs=load_exposure()
    assert evaluate('fin-ws07',inv,refs)['rows'][0]['status']=='Affected version match'
    assert evaluate('HR-WS03',inv,refs)['rows'][0]['status']=='Outside reference range'
    assert evaluate('VPN-WS04',inv,refs)['rows'][0]['status']=='Unknown version'
    assert {r['status'] for r in evaluate('IT-WS05',inv,refs)['rows']}=={'No local reference','Outside reference range'}
    assert evaluate('missing',inv,refs)['rows']==[]

def test_invalid_range():
    inv,refs=load_exposure();refs[0]['to_exclusive']='1.0'
    with pytest.raises(ValueError): evaluate('FIN-WS07',inv,refs)

def results(repo):
    return {c['case_id']:investigate(repo.alert(c['case_id']),repo.events(c['case_id']),load_intel()) for c in repo.cases()}

def test_pivot(repo):
    idx=indicator_index(results(repo))
    assert pivot(idx,'domain','REVIEW.INVALID.')[0]['case_id']=='CG-001'
    assert pivot(idx,'ip','203.0.113.10')[0]['case_id']=='CG-004'
    assert pivot(idx,'domain','missing.invalid')==[]
    with pytest.raises(ValueError): pivot(idx,'ip','bad')
    assert shared(idx)==[]

def test_cross_case_import(repo):
    c='CG-003'; before=results(repo)[c]['assessment']['score']
    records=parse_upload((DATA/'example_pivot_import.json').read_bytes(),'example.json',repo.alert(c),[e.event_id for e in repo.events(c)])
    repo.import_events(c,records);r=results(repo);idx=indicator_index(r)
    assert {x['case_id'] for x in pivot(idx,'domain','review.invalid')}=={'CG-001','CG-003'}
    assert shared(idx)[0]['cases']==2 and shared(idx)[0]['hosts']==2
    assert r[c]['assessment']['score']==before

def test_requests_persistence(repo):
    c='CG-004';i=repo.request_evidence(c,'Collect MFA outcome and confirm user identity')
    with pytest.raises(ValueError): repo.resolve_request(c,i,'Reviewed the available evidence',['CG-001-E04'])
    with pytest.raises(ValueError): repo.resolve_request(c,i,'Reviewed the available evidence',[])
    repo.resolve_request(c,i,'Reviewed authentication evidence',['CG-004-E08'])
    reopened=Repository(repo.path);reopened.initialize();row=reopened.evidence_requests(c)[0]
    assert row['status']=='Resolved' and json.loads(row['evidence_json'])==['CG-004-E08']
    assert len(reopened.history(c))==2
    with pytest.raises(ValueError): reopened.resolve_request(c,i,'Repeat resolution is not permitted',['CG-004-E08'])

def test_request_case_isolation(repo):
    i=repo.request_evidence('CG-004','Confirm the identity of the user')
    with pytest.raises(ValueError): repo.resolve_request('CG-001',i,'Unrelated case evidence',['CG-001-E04'])
    assert repo.evidence_requests('CG-004')[0]['status']=='Open'

def test_definitive_close_guard(repo):
    c='CG-004';repo.transition(c,'Under Investigation','Review authentication evidence');repo.request_evidence(c,'Collect missing authentication details')
    with pytest.raises(ValueError): repo.transition(c,'Closed','Attempt premature closure','True Positive')
    repo.transition(c,'Closed','Evidence remains insufficient','Inconclusive')
    assert repo.evidence_requests(c)[0]['status']=='Open'
    with pytest.raises(ValueError): repo.request_evidence(c,'Another request after closure')

def test_report_extensions(repo):
    c='CG-001';repo.request_evidence(c,'Collect <script> content safely')
    payload=report(repo,c,results(repo)[c]);md=to_markdown(payload);html=to_html(payload)
    assert 'SIM-VULN-001' in md and 'Evidence requests' in md and 'Pending' in md
    assert '<script>' not in html and '&lt;script&gt;' in html

def test_v2_upgrade_preserves_state(tmp_path):
    import sqlite3
    path=tmp_path/'old.sqlite3'
    repo=Repository(path);repo.initialize();repo.transition('CG-001','Under Investigation','Preserve existing case history');repo.add_note('CG-001','Existing v2 investigation note')
    # Recreate v2 schema state by dropping only the new table.
    with sqlite3.connect(path) as c: c.execute('DROP TABLE evidence_requests')
    repo.initialize()
    assert repo.case('CG-001')['status']=='Under Investigation'
    assert repo.history('CG-001','notes')[0]['body']=='Existing v2 investigation note'
    assert repo.evidence_requests('CG-001')==[]
    assert repo.request_evidence('CG-001','Obtain additional script provenance')>0

def test_evidence_followup_demo(repo):
    c='CG-004';i=repo.request_evidence(c,'Obtain retained MFA outcome from identity provider')
    records=parse_upload((DATA/'example_mfa_import.json').read_bytes(),'example.json',repo.alert(c),[e.event_id for e in repo.events(c)])
    repo.import_events(c,records)
    repo.resolve_request(c,i,'MFA outcome not retained; uncertainty remains',['CG-004-MFA-01'])
    assert repo.evidence_requests(c)[0]['status']=='Resolved'
    assert results(repo)[c]['assessment']['severity']=='Medium'

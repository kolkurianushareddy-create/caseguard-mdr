import json,pytest
from dataclasses import replace
from core.triage import assess
from core.investigation import investigate
from core.visualization import process_chart
from core.imports import parse_upload
from core.report_generator import report,to_html
from core.ioc_analyzer import load_intel

def finding(t,ids=('e1',),subjects=(),strength='Moderate'):
    return dict(type=t,event_ids=list(ids),subjects=list(subjects),strength=strength)

def test_ioc_confidence():
    assert [assess([finding('ioc_match',strength=s)])['score'] for s in ('Weak','Moderate','Strong')]==[1,2,3]

def test_approval_scoped():
    base=finding('office_shell',subjects=['p1']); unrelated=finding('authorized',subjects=['p2']); related=finding('authorized',subjects=['p1'])
    assert assess([base,unrelated])['score']==2
    assert assess([base,related,finding('ioc_match',strength='Strong')])['score']==3

def test_overlapping_chain():
    assert assess([finding('office_shell',('e1','e2')),finding('attachment_chain',('e2','e3'))])['score']==2
    assert assess([finding('office_shell',('e1','e2')),finding('attachment_chain',('e3','e4'))])['score']==4

def test_process_chart(demo):
    a,e,i=demo;r=investigate(a[0],e,i); fig=process_chart(r['process_tree']);assert len(fig.data[1].x)==2 and len(fig.data[0].x)==3
    assert len(process_chart({'roots':[]}).data[1].x)==0

def test_import_persistence(repo):
    c='CG-001'; a=repo.alert(c); e=replace(repo.events(c)[0],event_id='imported-1'); raw=json.dumps([e.to_dict()]).encode(); parsed=parse_upload(raw,'events.json',a)
    repo.import_events(c,parsed);assert 'imported-1' in [x.event_id for x in repo.events(c)]
    assert repo.history(c)[-1]['action']=='Evidence imported'
    with pytest.raises(ValueError):repo.import_events(c,[replace(e,event_id='imported-2'),e])
    assert 'imported-2' not in [x.event_id for x in repo.events(c)]

def test_import_scope_and_duplicate(repo):
    a=repo.alert('CG-001'); e=repo.events(a.case_id)[0]
    with pytest.raises(ValueError):parse_upload(json.dumps([replace(e,host='other').to_dict()]).encode(),'events.json',a)
    with pytest.raises(ValueError):parse_upload(json.dumps([e.to_dict()]).encode(),'events.json',a,[e.event_id])
    with pytest.raises(ValueError):parse_upload(b'x'*1048577,'events.csv',a)

def test_csv_import(repo):
    import csv,io
    a=repo.alert('CG-001');e=replace(repo.events(a.case_id)[0],event_id='csv-new');s=io.StringIO();w=csv.DictWriter(s,fieldnames=list(e.to_dict()));w.writeheader();w.writerow(e.to_dict());assert parse_upload(s.getvalue().encode(),'events.csv',a)==[e]

def test_html_escapes(repo):
    c='CG-001';repo.add_note(c,'<script>alert(1)</script>');r=investigate(repo.alert(c),repo.events(c),load_intel());h=to_html(report(repo,c,r));assert '<script>' not in h and '&lt;script&gt;' in h

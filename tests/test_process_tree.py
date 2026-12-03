from dataclasses import replace
from core.process_tree import process_forest,flatten
from core.ingestion import related_events

def test_tree(demo):
    a,e,_=demo; f=process_forest(related_events(a[0],e)); rows=flatten(f)
    assert rows[0]['Process']=='winword.exe'
    assert rows[1]['Process'].strip()=='powershell.exe'
    assert rows[1]['Parent']==rows[0]['Instance']

def test_reused_pid_missing_parent(demo):
    e=next(x for x in demo[1] if x.category=='process_start'); other=replace(e,event_id='other',process_id='other',parent_id='missing')
    f=process_forest([e,other]); assert len(flatten(f))==2 and f['warnings']

def test_cycle_and_duplicate(demo):
    e=next(x for x in demo[1] if x.category=='process_start'); a=replace(e,process_id='a',parent_id='b');b=replace(e,event_id='b',process_id='b',parent_id='a')
    f=process_forest([a,b,a]);assert len(flatten(f))==2;assert any('Cycle' in s for s in f['warnings']);assert any('Duplicate' in s for s in f['warnings'])

def test_cross_host(demo):
    e=next(x for x in demo[1] if x.category=='process_start');a=replace(e,process_id='a'); b=replace(e,host='OTHER',event_id='b',process_id='b',parent_id='a')
    assert len(process_forest([a,b])['roots'])==2

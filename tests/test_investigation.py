import pytest
from dataclasses import replace
from core.investigation import investigate
from core.triage import assess

@pytest.mark.parametrize('idx,severity,technique',[(0,'High','T1059.001'),(1,'Critical','T1486'),(2,'High','T1566.001'),(3,'Medium','T1110'),(4,'Low',None)])
def test_scenarios(demo,idx,severity,technique):
    a,e,i=demo;r=investigate(a[idx],e,i)
    assert r['assessment']['severity']==severity
    assert all(x['case_id']==a[idx].case_id for x in [e.to_dict() for e in r['timeline']])
    if technique:assert technique in [x['id'] for x in r['mitre']]
    else:assert not r['mitre'] and any(x['kind']=='Benign context' for x in r['findings'])
    if idx==3: assert any('MFA' in x for x in r['gaps'])
    assert 'verdict' not in r['assessment']

def test_no_case_id_shortcuts(demo):
    a,e,i=demo;r=investigate(a[0],[],i);assert r['assessment']['severity']=='Low' and any('No related' in g for g in r['gaps'])
    altered=replace(a[0],title='Completely unrelated title');assert investigate(altered,e,i)['assessment']==investigate(a[0],e,i)['assessment']

def test_repeat_evidence_not_scored_twice(demo):
    a,e,i=demo;f=investigate(a[2],e,i)['findings'];assert assess(f)==assess(f+f)

def test_auth_source_mismatch(demo):
    a,e,i=demo;edited=[replace(x,ip='203.0.113.99') if x.case_id==a[3].case_id and x.category=='auth_success' else x for x in e];r=investigate(a[3],edited,i);assert not any(x['type']=='auth_pattern' for x in r['findings'])

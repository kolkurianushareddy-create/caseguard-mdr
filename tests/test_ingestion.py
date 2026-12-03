import json
from dataclasses import asdict,replace
import pytest
from core.ingestion import load_records,related_events
from core.models import Event,Alert

def test_demo(demo):
    alerts,events,_=demo
    assert len(alerts)==5 and len(events)==38
    assert len({e.event_id for e in events})==38

@pytest.mark.parametrize('field,value',[('timestamp','bad'),('timestamp','2026-12-02T12:00:00'),('host',''),('pid',-1),('category',None)])
def test_bad_event(demo,field,value):
    r=asdict(demo[1][0]);r[field]=value
    with pytest.raises(ValueError): Event.parse(r)

def test_missing(demo):
    r=asdict(demo[1][0]);del r['event_id']
    with pytest.raises(ValueError): Event.parse(r)

def test_duplicate(demo,tmp_path):
    r=asdict(demo[1][0]);p=tmp_path/'bad.json';p.write_text(json.dumps([r,r]))
    with pytest.raises(ValueError,match='Row 2'): load_records(p,Event.parse,lambda x:x.event_id)

def test_empty_and_malformed(tmp_path):
    p=tmp_path/'events.json';p.write_text('[]');assert load_records(p,Event.parse,lambda x:x.event_id)==[]
    p.write_text('broken')
    with pytest.raises(ValueError):load_records(p,Event.parse,lambda x:x.event_id)

def test_scope_and_order(demo):
    a,events,_=demo; other=replace(events[0],event_id='wrong',host='OTHER'); far=replace(events[0],event_id='far',timestamp='2026-11-01T00:00:00+00:00')
    result=related_events(a[0],[other,far,*reversed(events)])
    assert all(e.host==a[0].host and e.case_id==a[0].case_id for e in result)
    assert 'far' not in {e.event_id for e in result}
    assert [e.timestamp for e in result]==sorted(e.timestamp for e in result)

def test_invalid_severity(demo):
    a=asdict(demo[0][0]);a['severity']='Unknown'
    with pytest.raises(ValueError):Alert.parse(a)

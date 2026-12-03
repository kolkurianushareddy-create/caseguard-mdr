from dataclasses import replace
import pytest
from core.ioc_analyzer import normalize,correlate

@pytest.mark.parametrize('kind,value,expected',[('ip','192.0.2.1','192.0.2.1'),('ip','not-an-ip',None),('domain','TEST.INVALID.','test.invalid'),('domain','bad domain',None),('sha256','A'*64,'a'*64),('sha256','xyz',None)])
def test_normalize(kind,value,expected):assert normalize(kind,value)==expected

def test_exact_and_deduplicated(demo):
    e=demo[1][0];a=replace(e,ip='192.0.2.77',domain='ATTACHMENT-TEST.INVALID.',sha256='B'*64); b=replace(a,event_id='b');c=replace(e,event_id='c',ip='203.0.113.9',domain='sub.attachment-test.invalid')
    r=correlate([a,b,c],demo[2]);assert len(r['matches'])==3
    assert all(len(x['event_ids'])==2 for x in r['matches']);assert len([x for x in r['observed'] if x['status']=='No match'])==2

def test_invalid_observations(demo):
    r=correlate([replace(demo[1][0],ip='bad')],demo[2]);assert r['invalid'] and not r['matches']

"""Cross-case search over normalized, already correlated training evidence."""
from collections import defaultdict
from .ioc_analyzer import normalize

def indicator_index(results):
    index=defaultdict(list)
    for case_id,r in sorted(results.items()):
        a=r['alert']
        by_id={e.event_id:e for e in r['timeline']}
        for item in r['iocs']['observed']:
            index[(item['type'],item['value'])].append({'case_id':case_id,'host':a.host,'title':a.title,'event_ids':list(item['event_ids']),'timestamps':sorted(by_id[i].timestamp for i in item['event_ids']),'reference_status':item['status']})
    return dict(index)

def pivot(index,kind,value):
    normalized=normalize(kind,value)
    if normalized is None: raise ValueError('Invalid indicator for selected type')
    return index.get((kind,normalized),[])

def shared(index):
    return [{'type':kind,'value':value,'cases':len({x['case_id'] for x in rows}),'hosts':len({x['host'].casefold() for x in rows}),'occurrences':rows} for (kind,value),rows in sorted(index.items()) if len({x['case_id'] for x in rows})>1]

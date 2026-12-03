"""Exact indicator matching against local, explicitly synthetic intelligence."""
import ipaddress, re, json
from .ingestion import DATA

def normalize(kind,value):
    if not isinstance(value,str): return None
    value=value.strip().lower()
    if kind=='ip':
        try: return str(ipaddress.ip_address(value))
        except ValueError: return None
    if kind=='sha256': return value if re.fullmatch(r'[0-9a-f]{64}',value) else None
    if kind=='domain':
        value=value.rstrip('.')
        if len(value)<=253 and '.' in value and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',x) for x in value.split('.')): return value
    return None

def load_intel():
    return json.loads((DATA/'threat_intelligence.json').read_text(encoding='utf-8'))

def correlate(events,intel):
    index={}
    for item in intel:
        key=(item['type'],normalize(item['type'],item['value']))
        if key[1] is None or key in index: raise ValueError('Invalid or duplicate reference indicator')
        index[key]=item
    observed={}; invalid=[]
    for e in events:
        for kind in ('ip','domain','sha256'):
            raw=getattr(e,kind)
            if not raw: continue
            val=normalize(kind,raw)
            if val is None: invalid.append({'event_id':e.event_id,'type':kind,'value':raw}); continue
            observed.setdefault((kind,val),set()).add(e.event_id)
    result=[]
    for (kind,val),ids in sorted(observed.items()):
        ref=index.get((kind,val))
        result.append({'type':kind,'value':val,'status':'Match' if ref else 'No match','event_ids':sorted(ids),'reference':ref})
    return {'observed':result,'invalid':invalid,'matches':[x for x in result if x['status']=='Match']}

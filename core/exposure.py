"""Offline training vulnerability exposure; never infer exploitation."""
import json,re
from .ingestion import DATA

def version(value):
    if not isinstance(value,str) or not re.fullmatch(r'[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}',value.strip()): return None
    parts=tuple(map(int,value.strip().split('.')))
    return parts+(0,)*(4-len(parts))

def load_exposure():
    return tuple(json.loads((DATA/name).read_text(encoding='utf-8')) for name in ('software_inventory.json','vulnerability_reference.json'))

def evaluate(host,inventory,catalog):
    """Inclusive lower and exclusive upper bounds for fictional numeric versions."""
    rows=[]
    for item in inventory:
        if item['host'].casefold()!=host.casefold(): continue
        matches=[v for v in catalog if v['product'].casefold()==item['product'].casefold()]
        installed=version(item.get('version'))
        if not matches:
            rows.append({'host':host,'product':item['product'],'version':item.get('version'),'reference':None,'status':'No local reference','severity':None,'mitigation':None,'inventory_source':item['source'],'observed_at':item['observed_at']});continue
        for ref in matches:
            lower,upper=version(ref['from_inclusive']),version(ref['to_exclusive'])
            if lower is None or upper is None or lower>=upper: raise ValueError('Invalid vulnerability reference range')
            status='Unknown version' if installed is None else 'Affected version match' if lower<=installed<upper else 'Outside reference range'
            rows.append({'host':host,'product':item['product'],'version':item.get('version'),'reference':ref['id'],'status':status,'severity':ref['severity'],'mitigation':ref['mitigation'],'description':ref['description'],'affected_range':f">= {ref['from_inclusive']}, < {ref['to_exclusive']}",'inventory_source':item['source'],'observed_at':item['observed_at'],'reference_source':ref['source'],'reviewed_at':ref['reviewed_at']})
    return {'host':host,'rows':rows,'disclaimer':'Fictional training inventory and vulnerability references only. Version exposure does not establish exploitation; absence of a match does not establish safety. Not included in incident severity.'}

"""Potential technique associations, not proof of attacker intent."""
import json
from .ingestion import DATA

def map_findings(findings):
    techniques=json.loads((DATA/'mitre_techniques.json').read_text(encoding='utf-8'))
    result=[]
    for f in findings:
        key=f.get('technique')
        if key in techniques:
            result.append({**techniques[key],'id':key,'status':'Suspected association','event_ids':f['event_ids'],'rationale':f['description']})
    return result

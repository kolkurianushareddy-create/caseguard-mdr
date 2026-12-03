"""Validated normalized event and alert records (not native Windows log exports)."""
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional

SEVERITIES = ('Low','Medium','High','Critical')
STATUSES = ('New','Under Investigation','Awaiting Evidence','Escalated','Closed')
VERDICTS = ('True Positive','False Positive','Inconclusive')

def utc(value: str) -> str:
    if not isinstance(value,str): raise ValueError('Timestamp must be text')
    dt = datetime.fromisoformat(value.replace('Z','+00:00'))
    if dt.tzinfo is None: raise ValueError('Timestamp requires a timezone')
    return dt.astimezone(timezone.utc).isoformat()

def now() -> str:
    return datetime.now(timezone.utc).isoformat()

def required(record, keys):
    if not isinstance(record,dict): raise ValueError('Record must be an object')
    for k in keys:
        if not isinstance(record.get(k),str) or not record[k].strip(): raise ValueError(f'Missing or invalid {k}')

@dataclass(frozen=True)
class Alert:
    case_id: str
    alert_id: str
    title: str
    timestamp: str
    host: str
    user: str
    severity: str
    description: str
    @classmethod
    def parse(cls, r):
        required(r, cls.__dataclass_fields__)
        if r['severity'] not in SEVERITIES: raise ValueError('Invalid alert severity')
        return cls(**{**{k:r[k] for k in cls.__dataclass_fields__},'timestamp':utc(r['timestamp'])})

@dataclass(frozen=True)
class Event:
    event_id: str
    case_id: str
    timestamp: str
    host: str
    user: str
    category: str
    description: str
    event_code: Optional[str]=None
    process: Optional[str]=None
    process_id: Optional[str]=None
    parent_id: Optional[str]=None
    pid: Optional[int]=None
    ip: Optional[str]=None
    domain: Optional[str]=None
    sha256: Optional[str]=None
    context: Optional[str]=None
    @classmethod
    def parse(cls,r):
        required(r, ('event_id','case_id','timestamp','host','user','category','description'))
        vals={k:r[k] for k in cls.__dataclass_fields__ if k in r}
        for k,v in vals.items():
            if k=='pid':
                if v is not None and (type(v) is not int or v<0): raise ValueError('Invalid pid')
            elif v is not None and not isinstance(v,str): raise ValueError(f'Invalid {k}')
        vals['timestamp']=utc(r['timestamp'])
        return cls(**vals)
    def to_dict(self): return asdict(self)

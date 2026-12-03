"""Strict validation: bad rows are rejected with row-specific errors."""
import json
from pathlib import Path
from datetime import datetime, timedelta
from .models import Alert, Event
DATA=Path(__file__).resolve().parents[1]/'data'

def load_records(path, parser, unique):
    try: rows=json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError,ValueError) as exc: raise ValueError(f'Cannot read {path}: {exc}') from exc
    if not isinstance(rows,list): raise ValueError('Expected a JSON array')
    result=[]; seen=set()
    for i,row in enumerate(rows,1):
        try:
            obj=parser(row); key=unique(obj)
            if key in seen: raise ValueError(f'Duplicate identifier {key}')
            seen.add(key); result.append(obj)
        except (ValueError,TypeError,KeyError) as exc: raise ValueError(f'Row {i}: {exc}') from exc
    return result

def load_demo():
    alerts=load_records(DATA/'alerts.json',Alert.parse,lambda a:a.case_id)
    events=load_records(DATA/'endpoint_events.json',Event.parse,lambda e:e.event_id)
    if len({a.alert_id for a in alerts})!=len(alerts): raise ValueError('Duplicate alert ID')
    valid={a.case_id for a in alerts}
    if any(e.case_id not in valid for e in events): raise ValueError('Unknown case ID in events')
    return alerts,events

def related_events(alert, events, hours=24):
    """Scope by case AND endpoint and explicit time window; not by PID alone."""
    center=datetime.fromisoformat(alert.timestamp)
    return sorted((e for e in events if e.case_id==alert.case_id and e.host.casefold()==alert.host.casefold() and abs(datetime.fromisoformat(e.timestamp)-center)<=timedelta(hours=hours)),key=lambda e:(e.timestamp,e.event_id))

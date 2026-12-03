"""Import normalized training events, never native EVTX or executable content."""
import csv, io, json
from .models import Event
from .ingestion import related_events
MAX_BYTES=1024*1024
MAX_ROWS=1000

def parse_upload(raw, filename, alert, existing_ids=()):
    if len(raw)>MAX_BYTES: raise ValueError('File exceeds 1 MiB limit')
    try: text=raw.decode('utf-8-sig')
    except UnicodeError as exc: raise ValueError('Expected UTF-8 text') from exc
    if filename.lower().endswith('.json'):
        try: rows=json.loads(text)
        except ValueError as exc: raise ValueError('Malformed JSON') from exc
    elif filename.lower().endswith('.csv'):
        reader=csv.DictReader(io.StringIO(text))
        if not reader.fieldnames or len(reader.fieldnames)!=len(set(reader.fieldnames)): raise ValueError('Missing or duplicate CSV headers')
        rows=list(reader)
        for row in rows:
            if None in row or any(v is None for v in row.values()): raise ValueError('CSV row does not match header')
            for k,v in list(row.items()):
                if v=='': row[k]=None
                elif k=='pid':
                    try: row[k]=int(v)
                    except ValueError as exc: raise ValueError('PID must be an integer') from exc
    else: raise ValueError('Choose a CSV or JSON file')
    if not isinstance(rows,list) or not 1<=len(rows)<=MAX_ROWS: raise ValueError('Expected 1–1000 event objects')
    result=[]; seen=set(existing_ids)
    for i,row in enumerate(rows,1):
        try:
            if not isinstance(row,dict): raise ValueError('Expected an object')
            unknown=set(row)-set(Event.__dataclass_fields__)
            if unknown: raise ValueError('Unknown fields: '+', '.join(sorted(unknown)))
            e=Event.parse(row)
            if e.event_id in seen: raise ValueError('Duplicate event ID')
            if not related_events(alert,[e]): raise ValueError('Case, endpoint or time window mismatch')
            seen.add(e.event_id);result.append(e)
        except (ValueError,TypeError,KeyError) as exc: raise ValueError(f'Row {i}: {exc}') from exc
    return result

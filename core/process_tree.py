"""Build a forest using process instance identifiers, not reusable numeric PIDs."""
def process_forest(events):
    nodes={}; warnings=[]
    for e in sorted(events,key=lambda x:(x.timestamp,x.event_id)):
        if e.category!='process_start' or not e.process_id: continue
        key=(e.host.casefold(),e.process_id)
        if key in nodes:
            warnings.append(f'Duplicate process instance {e.process_id}; earliest retained')
            continue
        nodes[key]={'instance':e.process_id,'host':e.host,'process':e.process,'pid':e.pid,'parent_id':e.parent_id,'event_id':e.event_id,'children':[]}
    parents={}
    for k,n in nodes.items():
        p=(k[0],n['parent_id'])
        if n['parent_id'] and p not in nodes: warnings.append(f'Missing parent for {n["instance"]}')
        parents[k]=p if p in nodes else None
    for k in sorted(nodes):
        seen={k}; p=parents[k]
        while p is not None:
            if p in seen:
                warnings.append(f'Cycle broken at {k[1]}'); parents[k]=None; break
            seen.add(p); p=parents[p]
    roots=[]
    for k,n in nodes.items():
        if parents[k] is None: roots.append(n)
        else: nodes[parents[k]]['children'].append(n)
    return {'roots':roots,'warnings':warnings}

def flatten(forest):
    rows=[]; stack=[(n,0) for n in reversed(forest['roots'])]
    while stack:
        n,depth=stack.pop()
        rows.append({'Process':('  '*depth)+str(n['process']),'PID':n['pid'],'Instance':n['instance'],'Parent':n['parent_id'],'Evidence':n['event_id']})
        stack.extend((child,depth+1) for child in reversed(n['children']))
    return rows

"""Root-local evidence for a single bounded resample of an enrolled contradiction.

No substitute/fabricated topology observations. The decision below can only
discard a contradictory sample, never authorize a witness. Compare protected
network complete endpoint view, full static container metadata previously
verified, and physical Linux process continuity. Any new/wrong endpoint,
restart, untrusted foreign holder or genuine stopped kernel process refuses.
"""
import hashlib,json
from holder_kernel_continuity import prove,KernelContinuityRefused

def digest(v):return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')).hexdigest()

def need(ok):
    if not ok:raise KernelContinuityRefused('coherent-observation-refused')

def _unordered(rows,key):
    """Docker collection identities, never arbitrary arrays or partial rows.
    The admitted topology verifier already rejects ambiguous duplicate
    network IDs, volume names and mount destinations. Preserve every field
    of every row and only eliminate iteration order of that exact set.
    """
    need(type(rows) is list and all(type(x) is dict and type(x.get(key)) is str and x[key] for x in rows))
    ids=[x[key] for x in rows];need(len(ids)==len(set(ids)))
    return sorted(rows,key=lambda x:x[key])

def _rows(snapshot,plan):
    rows={c['Id']:c for c in snapshot['containers']}
    need(len(rows)==len(snapshot['containers']))
    roles={r:rows[x['id']] for r,x in plan['roles'].items()}
    need(len(roles)==8)
    # Never sort Config/HostConfig/NetworkSettings arrays: command/entrypoint,
    # Env, binding lists, etc. retain their exact order. Only the top-level
    # Mounts collection has unique Destination identity.
    normalized={cid:{**{k:c[k] for k in ('Id','Image','Config','HostConfig','NetworkSettings','RestartCount')},
                     'Mounts':_unordered(c['Mounts'],'Destination')} for cid,c in rows.items()}
    static={cid:digest(v) for cid,v in normalized.items()}
    static_fields={cid:{k:digest(v) for k,v in row.items()} for cid,row in normalized.items()}
    normalized_inventory={**{k:snapshot[k] for k in ('host_id','host_boot_id','docker_root')},
                          'networks':_unordered(snapshot['networks'],'Id'),
                          'volumes':_unordered(snapshot['volumes'],'Name')}
    inventory=digest(normalized_inventory)
    inventory_fields={k:digest(v) for k,v in normalized_inventory.items()}
    return roles,static,inventory,static_fields,inventory_fields

def mismatch_categories(first,second):
    """Only static allowlisted category names. No holder IDs, digests,
    process values or Docker inspect content may leave the verifier."""
    result=[]
    for k in ('mapping','states','static','inventory','kernel'):
        if first[k]!=second[k]:result.append(k)
    for k in ('Id','Image','Config','HostConfig','Mounts','NetworkSettings','RestartCount'):
        if ({cid:d[k] for cid,d in first['static_fields'].items()} != {cid:d[k] for cid,d in second['static_fields'].items()}):result.append('static-'+k)
    for k in ('host_id','host_boot_id','docker_root','networks','volumes'):
        if first['inventory_fields'][k]!=second['inventory_fields'][k]:result.append('inventory-'+k)
    for k in ('Running','Status','Pid','StartedAt','FinishedAt','OOMKilled','Restarting','Paused'):
        if {r:v[k] for r,v in first['states'].items()}!={r:v[k] for r,v in second['states'].items()}:result.append('state-'+k)
    return tuple(result)
def _state(c):
    s=c['State']
    return {k:s[k] for k in ('Running','Status','Pid','StartedAt','FinishedAt','OOMKilled','Restarting','Paused')}

def capture(snapshot,plan,kernel=prove):
    roles,static,inventory,static_fields,inventory_fields=_rows(snapshot,plan)
    states={r:_state(c) for r,c in roles.items()}
    need(all(x['Running'] is True and x['Status']=='running' and type(x['Pid']) is int and x['Pid']>0 for x in states.values()))
    mapping={r:(roles[r]['Id'],x['Pid']) for r,x in states.items()}
    return {'mapping':mapping,'states':states,'static':static,'inventory':inventory,'kernel':kernel(mapping),'static_fields':static_fields,'inventory_fields':inventory_fields}

def eligible(snapshot,plan,prior,kernel=prove):
    try:
        roles,static,inventory,static_fields,inventory_fields=_rows(snapshot,plan)
        need(static==prior['static'] and inventory==prior['inventory'] and static_fields==prior['static_fields'] and inventory_fields==prior['inventory_fields'])
        contradictions=[]
        for role,c in roles.items():
            actual=_state(c);old=prior['states'][role]
            need(actual['OOMKilled'] is False and actual['Restarting'] is False and actual['Paused'] is False)
            if actual==old:continue
            # A contradictory stopped view may report PID 0, but only the
            # exact previously observed process incarnation and endpoint can
            # support a new observation. A new timestamp, PID or status has
            # never been accepted and is not a plausible snapshot omission.
            need(type(actual['Pid']) is int and actual['Pid']==0 and
                 ((actual['Running'] is False and actual['Status'] in ('exited','created')) or
                  (actual['Running'] is True and actual['Status']=='running')))
            need(actual['StartedAt']==old['StartedAt'] and actual['FinishedAt']==old['FinishedAt'])
            contradictions.append(role)
        need(contradictions and kernel(prior['mapping'])==prior['kernel'])
        return tuple(sorted(contradictions))
    except (KernelContinuityRefused,KeyError,TypeError,ValueError,OSError):
        return ()

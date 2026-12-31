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

def _rows(snapshot,plan):
    rows={c['Id']:c for c in snapshot['containers']}
    need(len(rows)==len(snapshot['containers']))
    roles={r:rows[x['id']] for r,x in plan['roles'].items()}
    need(len(roles)==8)
    static={cid:digest({k:c[k] for k in ('Id','Image','Config','HostConfig','Mounts','NetworkSettings','RestartCount')}) for cid,c in rows.items()}
    # Full network inspection and volume inventory were validated on the
    # healthy sample. For this narrow retry they must remain byte exact.
    inventory=digest({k:snapshot[k] for k in ('host_id','host_boot_id','docker_root','networks','volumes')})
    return roles,static,inventory

def _state(c):
    s=c['State']
    return {k:s[k] for k in ('Running','Status','Pid','StartedAt','FinishedAt','OOMKilled','Restarting','Paused')}

def capture(snapshot,plan,kernel=prove):
    roles,static,inventory=_rows(snapshot,plan)
    states={r:_state(c) for r,c in roles.items()}
    need(all(x['Running'] is True and x['Status']=='running' and type(x['Pid']) is int and x['Pid']>0 for x in states.values()))
    mapping={r:(roles[r]['Id'],x['Pid']) for r,x in states.items()}
    return {'mapping':mapping,'states':states,'static':static,'inventory':inventory,'kernel':kernel(mapping)}

def eligible(snapshot,plan,prior,kernel=prove):
    try:
        roles,static,inventory=_rows(snapshot,plan)
        need(static==prior['static'] and inventory==prior['inventory'])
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

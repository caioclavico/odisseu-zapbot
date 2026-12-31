"""Unprivileged, opaque, fixed one-shot relay for prior restore packets."""
import os,pathlib,sys,time,re
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from plan_contract import canonical,decode,require
from machine_v2 import forwardable,MAX
from release_transport import read
from transport_v2 import send
ROUTES={'executor-code-runtime-reconcile-v1-stage':'release/executor-code-runtime-reconcile-v1-stage','executor-code-runtime-reconcile-v1-complete':'release/executor-code-runtime-reconcile-v1-complete','executor-code-v1-stage':'release/executor-code-v1-stage','executor-code-v1-complete':'release/executor-code-v1-complete','incident-v1-stage':'release/runtime-incident-v1-stage','incident-v1-complete':'release/runtime-incident-v1-complete','stage':'release/prior-recovery-stage','complete':'release/prior-recovery-complete','cancel-unclaimed':'release/prior-recovery-cancel-unclaimed','v3-stage':'release/prior-recovery-v3-stage','v3-complete':'release/prior-recovery-v3-complete','v3-cancel-unclaimed':'release/prior-recovery-v3-cancel-unclaimed','bootstrap-v4-stage':'release/recovery-bootstrap-v4-stage','bootstrap-v4-complete':'release/recovery-bootstrap-v4-complete','bootstrap-v4-cold-stage':'release/recovery-bootstrap-v4-cold-stage','bootstrap-v4-cold-complete':'release/recovery-bootstrap-v4-cold-complete'}
ROUTES.update({f'coherent-frozen-v2-{p}':f'release/coherent-frozen-v2-{p}' for p in ('prepared','ready','complete')})
ROUTES.update({f'emergency-witness-image-v1-{p}':f'release/emergency-witness-image-v1-{p}' for p in ('prepared','ready','complete')})
ROUTES.update({f'coherent-frozen-repair-v1-{p}':f'release/coherent-frozen-repair-v1-{p}' for p in ('prepared','ready','complete')})
def relay(phase,raw,token,clock=lambda:int(time.time()),http=send):
    require(phase in ROUTES and type(raw) is bytes and len(raw)<=MAX and re.fullmatch('[A-Za-z0-9_-]{43}',token),'prior-relay-request')
    route=ROUTES[phase];forwardable(route,raw,clock())
    status,response=http(route,raw,token)
    require(status in (200,409,503) and type(response) is dict,'prior-relay-response')
    return {'http':status,'response':response}
def main():
    require(os.geteuid()!=0 and len(sys.argv)==2 and sys.argv[1] in ROUTES,'prior-relay-unprivileged')
    cred=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY'])
    token=read(cred/'site-token',(0,os.getuid()),(0o400,0o440),512).decode('ascii')
    print(canonical(relay(sys.argv[1],sys.stdin.buffer.read(MAX+1),token)).decode('ascii'),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as exc:print('PRIOR_RECOVERY_RELAY_REFUSED',type(exc).__name__,flush=True);raise SystemExit(2)

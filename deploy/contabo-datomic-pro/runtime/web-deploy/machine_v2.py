"""Fixed route-bound Ed25519 machine envelopes; no authority in transport."""
import base64,secrets,re,time
from plan_contract import canonical,decode,require,matches,TICKET,HEX64
PREFIX='/api/contabo/v2/'
PROTOCOL='odisseu-contabo-release-machine-v1'
POLL={'prepare/poll':'prepare-poll','proofs/poll':'proof-poll','release/poll':'release-poll','prepare/artifact':'prepare-artifact','release/abandon-poll':'abandon-poll'}
ROOT={'prepare/progress':'root-prep-progress','prepare/receipt':'root-prep-receipt-v2',
      'proofs/progress':'root-proof-progress-v2','proofs/receipt':'root-proof-receipt-v2',
      'release/progress':'root-release-progress','release/receipt':'root-receipt',
      'release/readiness':'root-readiness-v2','release/genesis':'root-genesis-v2','release/recovered-genesis':'root-recovered-genesis-v2','release/prior-recovery-v4-stage':'root-prior-recovery-stage-v4','release/prior-recovery-v4-complete':'root-prior-recovery-complete-v4','release/prior-recovery-v3-stage':'root-prior-recovery-stage-v3','release/prior-recovery-v3-complete':'root-prior-recovery-complete-v3','release/prior-recovery-v3-cancel-unclaimed':'root-prior-recovery-unclaimed-v3','release/recovered-genesis-v3':'root-recovered-genesis-v3','release/recovered-genesis-v4':'root-recovered-genesis-v4','release/recovery-bootstrap-genesis-v4':'root-recovery-bootstrap-genesis-v4','release/recovery-bootstrap-genesis-v4-cold':'root-recovery-bootstrap-genesis-v4-cold','release/runtime-incident-v1-stage':'root-runtime-incident-stage-v1','release/runtime-incident-v1-complete':'root-runtime-incident-complete-v1','release/runtime-incident-genesis-v1':'root-runtime-incident-genesis-v1','release/executor-code-v1-stage':'root-executor-code-stage-v1','release/executor-code-v1-complete':'root-executor-code-complete-v1','release/executor-code-v1-genesis':'root-executor-code-genesis-v1','release/recovered-genesis-v5':'root-healthy-checkpoint-genesis-v5','release/recovery-bootstrap-v4-stage':'root-recovery-bootstrap-stage-v4','release/recovery-bootstrap-v4-complete':'root-recovery-bootstrap-complete-v4','release/recovery-bootstrap-v4-cold-stage':'root-recovery-bootstrap-stage-v4-cold','release/recovery-bootstrap-v4-cold-complete':'root-recovery-bootstrap-complete-v4-cold','release/prior-recovery-stage':'root-prior-recovery-stage-v2','release/prior-recovery-complete':'root-prior-recovery-complete-v2','release/prior-recovery-cancel-unclaimed':'root-prior-recovery-unclaimed-v2','release/baseline':'root-baseline-rotation-v2','release/heartbeat':'root-v2-heartbeat','release/abandon-complete':'root-candidate-abandoned-v2'}
ROOT.update({'release/executor-code-runtime-reconcile-v1-stage':'root-executor-code-runtime-reconcile-stage-v1','release/executor-code-runtime-reconcile-v1-complete':'root-executor-code-runtime-reconcile-complete-v1','release/executor-code-runtime-reconcile-v1-genesis':'root-executor-code-runtime-reconcile-genesis-v1'})
ROOT.update({'release/coherent-frozen-v2-prepared':'root-coherent-frozen-prepared-v2','release/coherent-frozen-v2-ready':'root-coherent-frozen-ready-v2','release/coherent-frozen-v2-complete':'root-coherent-frozen-complete-v2','release/coherent-frozen-v2-genesis':'root-coherent-frozen-host-genesis-v2'})
ROOT.update({f'release/coherent-frozen-repair-v1-{p}':f'root-coherent-frozen-repair-{p}-v1' for p in ('prepared','ready','complete','genesis')})
ROOT.update({f'release/emergency-witness-image-v1-{p}':f'root-emergency-witness-image-v1-{p}' for p in ('prepared','ready','complete','genesis')})
GENESIS_ROUTES={'release/emergency-witness-image-v1-genesis','release/coherent-frozen-repair-v1-genesis','release/coherent-frozen-v2-genesis','release/executor-code-runtime-reconcile-v1-genesis','release/genesis','release/recovered-genesis','release/recovered-genesis-v3','release/recovered-genesis-v4','release/recovery-bootstrap-genesis-v4','release/recovery-bootstrap-genesis-v4-cold','release/recovered-genesis-v5','release/runtime-incident-genesis-v1','release/executor-code-v1-genesis'}
NORMAL_OUTBOX_ROUTES=GENESIS_ROUTES|{'release/heartbeat','release/baseline','release/receipt','release/progress','release/readiness','release/abandon-complete','prepare/receipt','prepare/progress','proofs/progress','proofs/receipt'}
NORMAL_OUTBOX_FILES={route.replace('/','-')+'.json' for route in NORMAL_OUTBOX_ROUTES}|{'release-recovered-genesis-v2.json'}
ALL={**POLL,**ROOT}
MAX=131072
ARTIFACT_MAX=16*1024*1024

def envelope(route,data,key,now,nonce=None):
    require(route in ALL and data.get('kind')==ALL[route] and type(now) is int,'v2-machine-route')
    nonce=secrets.token_hex(24) if nonce is None else nonce
    require(matches(TICKET,nonce),'v2-machine-nonce')
    raw=canonical(data).decode('ascii')
    sig=key.sign('\n'.join((PROTOCOL,'POST '+PREFIX+route,str(now),nonce,raw,'')).encode('ascii'))
    require(type(sig) is bytes and len(sig)==64,'v2-machine-signature')
    out=canonical({'protocol':PROTOCOL,'at':now,'nonce':nonce,'data':raw,'signature':base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')})
    require(len(out)<=MAX,'v2-machine-size');return out

def forwardable(route,raw,now):
    e=decode(raw,MAX)
    require(set(e)=={'protocol','at','nonce','data','signature'} and e['protocol']==PROTOCOL and
      type(e['at']) is int and abs(now-e['at'])<=25 and matches(TICKET,e['nonce']) and
      type(e['signature']) is str and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']) and
      decode(e['data'].encode('ascii'),MAX).get('kind')==ROOT[route],'v2-forwardable')
    return raw

def filename(route):require(route in ALL,'v2-machine-route');return route.replace('/','-')+'.json'

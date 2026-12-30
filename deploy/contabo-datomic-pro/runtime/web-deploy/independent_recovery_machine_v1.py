"""Independent recovery route/domain; no normal deploy ticket acceptance."""
import base64,secrets,re
from plan_contract import canonical,decode,require,fields,matches,TICKET,HEX64
PROTOCOL='odisseu-contabo-independent-recovery-machine-v1'
PREFIX='/api/contabo/recovery/v1/'
MAX=65536
ROUTES={'heartbeat-root':('root','recovery-root-heartbeat-v1'),'heartbeat-transport':('transport','recovery-transport-heartbeat-v1'),'poll':('transport','recovery-poll-v1'),'receipt':('root','recovery-root-receipt-v1'),'progress':('root','recovery-root-progress-v1'),'review-ready':('root','recovery-root-review-v1'),'review-stage':('root','recovery-root-v3-stage-v1'),'review-complete':('root','recovery-root-v3-complete-v1'),'resume':('root','recovery-root-resume-v1'),'normal-advance':('root','recovery-root-normal-advance-v1'),'recovery-unclaimed':('root','recovery-root-unclaimed-v1'),**{'checkpoint-'+n:('root','recovery-root-checkpoint-'+n+'-v1') for n in ('ready','stage','complete','resume','unclaimed')}}

def limit(route):return 131072 if route=='normal-advance' else MAX

def envelope(route,data,key,now,nonce=None):
    require(route in ROUTES and type(data) is dict and data.get('kind')==ROUTES[route][1] and type(now) is int,'recovery-machine-route')
    nonce=secrets.token_hex(24) if nonce is None else nonce
    require(matches(TICKET,nonce),'recovery-machine-nonce')
    text=canonical(data).decode('ascii')
    sig=key.sign('\n'.join((PROTOCOL,'POST '+PREFIX+route,str(now),nonce,text,'')).encode('ascii'))
    require(type(sig) is bytes and len(sig)==64,'recovery-machine-signature')
    out=canonical({'protocol':PROTOCOL,'at':now,'nonce':nonce,'data':text,'signature':base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')})
    require(len(out)<=limit(route),'recovery-machine-size')
    return out

def parse(route,raw,now,verify=None):
    require(route in ROUTES and type(now) is int,'recovery-machine-route')
    e=decode(raw,limit(route))
    require(fields(e,{'protocol','at','nonce','data','signature'}) and e['protocol']==PROTOCOL and type(e['at']) is int and abs(now-e['at'])<=25 and matches(TICKET,e['nonce']) and type(e['signature']) is str and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']) and type(e['data']) is str,'recovery-machine-envelope')
    d=decode(e['data'].encode('ascii'),limit(route));require(type(d) is dict and d.get('kind')==ROUTES[route][1],'recovery-machine-kind')
    if verify is not None:
        sig=base64.urlsafe_b64decode(e['signature']+'==')
        require(verify('\n'.join((PROTOCOL,'POST '+PREFIX+route,str(e['at']),e['nonce'],e['data'],'')).encode('ascii'),sig) is True,'recovery-machine-signature')
    return d

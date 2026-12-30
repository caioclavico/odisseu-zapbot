"""Opaque, unprivileged one-shot relay for root-signed migration packets.

Not installed or invoked by existing V2 timer. Use only after separate owner
approval under systemd's restricted transport user and existing LoadCredential
scope. No Docker/sudo, no root signing key, no mutable host paths.
"""
import json,os,pathlib,re,ssl,time,urllib.request,urllib.error
from plan_contract import canonical,decode,require,matches,TICKET
from machine_v2 import PREFIX,MAX,PROTOCOL
from release_transport import ORIGIN,NoRedirect,read

ROUTES={'prepare':('release/profile-transition','root-profile-transition-v2'),
        'complete':('release/profile-transition-complete','root-profile-transition-complete-v2')}
def relay(phase,raw,token,*,clock=lambda:int(time.time()),http=None):
    require(phase in ROUTES and type(raw) is bytes and len(raw)<=MAX and
            re.fullmatch('[A-Za-z0-9_-]{43}',token),'profile-relay-request')
    route,kind=ROUTES[phase]
    d=decode(raw,MAX)
    require(set(d)=={'protocol','at','nonce','data','signature'} and d['protocol']==PROTOCOL and
       type(d['at']) is int and abs(clock()-d['at'])<=25 and matches(TICKET,d['nonce']) and
       re.fullmatch('[A-Za-z0-9_-]{86}',d['signature']) and decode(d['data'].encode('ascii'),MAX).get('kind')==kind,'profile-relay-envelope')
    # Site independently verifies actual root signature. Opaque response is
    # never interpreted here as authority; root validates signed ACK separately.
    if http is not None:return http(route,raw,token)
    url=ORIGIN+PREFIX+route
    req=urllib.request.Request(url,data=raw,method='POST',headers={'Content-Type':'application/json','OAI-Sites-Authorization':'Bearer '+token})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:r=opener.open(req,timeout=30)
    except urllib.error.HTTPError as e:r=e
    with r:
        require(r.status in (200,409,503) and r.url==url,'profile-relay-response')
        b=r.read(MAX+1);require(len(b)<=MAX,'profile-relay-size')
        return {'http':r.status,'response':json.loads(b)}
def main():
    import argparse,sys
    p=argparse.ArgumentParser();p.add_argument('--phase',choices=ROUTES,required=True);a=p.parse_args()
    require(os.geteuid()!=0,'profile-relay-unprivileged')
    cred=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY'])
    token=read(cred/'site-token',(0,os.getuid()),(0o400,0o440),512).decode('ascii')
    raw=sys.stdin.buffer.read(MAX+1)
    # Return only the Site response; never echo credentials. Root rechecks
    # response's signed approval and explicit owner-pinned digest before switch.
    print(canonical(relay(a.phase,raw,token)).decode('ascii'),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as exc:print('PROFILE_TRANSITION_RELAY_REFUSED',type(exc).__name__,flush=True);raise SystemExit(2)

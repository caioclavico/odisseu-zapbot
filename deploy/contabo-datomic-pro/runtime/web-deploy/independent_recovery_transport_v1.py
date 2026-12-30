"""Unprivileged independent recovery transport; no subprocess or runtime access."""
import os,pathlib,ssl,re,urllib.request,urllib.error,json,stat
from independent_recovery_machine_v1 import envelope,parse,MAX,ROUTES,PREFIX
from independent_recovery_v1 import PROTOCOL as OWNER,ROOT_PROTOCOL
from release_transport import ORIGIN,NoRedirect,read
from plan_contract import canonical,decode,require,fields,matches,sha,HEX64,TICKET
from candidate_builder import sync

def send(route,raw,token):
    require(route in ROUTES and type(raw) is bytes and 0<len(raw)<=MAX and type(token) is str and re.fullmatch('[A-Za-z0-9_-]{43}',token),'recovery-http-request')
    url=ORIGIN+PREFIX+route
    req=urllib.request.Request(url,data=raw,method='POST',headers={'Content-Type':'application/json','OAI-Sites-Authorization':'Bearer '+token})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:r=opener.open(req,timeout=20)
    except urllib.error.HTTPError as e:r=e
    with r:
        require(r.status in (200,409,503) and r.url==url,'recovery-http-response')
        b=r.read(MAX+1);require(0<len(b)<=MAX,'recovery-http-size')
        d=json.loads(b);require(type(d) is dict,'recovery-http-body')
        return r.status,d

def inbox_once(inbox,raw,uid,actions=('diagnose',)):
    # Opaque and bounded; only the root worker authenticates owner signature.
    d=inbox.lstat();require(inbox.resolve()==inbox and stat.S_ISDIR(d.st_mode) and d.st_uid==uid and stat.S_IMODE(d.st_mode)==0o700,'recovery-inbox-dir')
    e=decode(raw,MAX);require(fields(e,{'payload','signature'}) and type(e['payload']) is str and type(e['signature']) is str and re.fullmatch('[A-Za-z0-9+/]{86}==',e['signature']),'recovery-opaque-envelope')
    p=decode(e['payload'].encode('ascii'));require(p['protocol']==OWNER and p['action'] in actions and matches(TICKET,p['ticket']) and p['releaseAuthority'] is False,'recovery-opaque-ticket')
    file=inbox/(p['ticket']+'.json')
    if os.path.lexists(file):
        require(read(file,(uid,),(0o600,),MAX)==raw,'recovery-inbox-conflict')
        return p['ticket']
    fd=os.open(file,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    sync(inbox);return p['ticket']

def cycle(key,token,profile_sha,manifest_sha,outbox,inbox,*,clock,http=send,uid=None,root_uid=0,actions=('diagnose',)):
    uid=os.getuid() if uid is None else uid
    require(matches(HEX64,profile_sha) and matches(HEX64,manifest_sha),'recovery-transport-pins')
    # Root events are signed by independent root, never fabricated or
    # re-signed by transport. Root refreshes outer signatures from its durable
    # exact nested receipt. Stale root event is not a new success.
    for route in ('heartbeat-root','progress','receipt'):
        try:
            raw=read(outbox/(route+'.json'),(root_uid,),(0o444,),MAX)
            d=parse(route,raw,clock())
        except (FileNotFoundError,ValueError):continue
        require(d.get('profileSha256')==profile_sha and d.get('codeManifestSha256')==manifest_sha,'recovery-root-event-pin')
        status,response=http(route,raw,token)
        require(status in (200,409,503),'recovery-forward-response')
        if route=='receipt' and status==200:
            nested=d.get('receiptEnvelope')
            require(type(nested) is str,'recovery-receipt-envelope')
            rr=decode(nested.encode('ascii'),MAX);body=decode(rr['payload'].encode('ascii'))
            ticket=body['ticket'];require(matches(TICKET,ticket) and body['releaseAuthority'] is False and response=={'state':'receipt-recorded','ticket':ticket,'receiptSha256':sha(nested.encode('ascii'))},'recovery-receipt-ack')
            path=inbox/(ticket+'.json')
            if os.path.lexists(path):
                raw_ticket=read(path,(uid,),(0o600,),MAX)
                require(sha(raw_ticket)==body['approvalSha256'],'recovery-receipt-owner-pin')
                os.unlink(path);sync(inbox)
    status,response=http('heartbeat-transport',envelope('heartbeat-transport',{'kind':'recovery-transport-heartbeat-v1','profileSha256':profile_sha,'codeManifestSha256':manifest_sha,'releaseAuthority':False},key,clock()),token)
    require(status==200 and response=={'state':'heartbeat-recorded'},'recovery-transport-heartbeat')
    status,response=http('poll',envelope('poll',{'kind':'recovery-poll-v1','profileSha256':profile_sha,'codeManifestSha256':manifest_sha,'releaseAuthority':False},key,clock()),token)
    require(status==200 and fields(response,{'state','envelope'}) and response['state']=='recovery-poll','recovery-poll-response')
    if response['envelope'] is None:return None
    require(type(response['envelope']) is str,'recovery-poll-envelope')
    raw=response['envelope'].encode('ascii');e=decode(raw,MAX);p=decode(e['payload'].encode('ascii'))
    require(p['profileSha256']==profile_sha and p['codeManifestSha256']==manifest_sha and type(p['expiresAt']) is int and clock()<p['expiresAt'],'recovery-poll-pins')
    return inbox_once(inbox,raw,uid,actions)

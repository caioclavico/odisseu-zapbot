"""Unprivileged V2 transport only; opaque Site tickets and artifact bytes.

No root key, subprocess, Docker or sudo. Independent root validates every
ticket, uploaded artifact and plan. Fixed origin and V2 route allowlist.
"""
import os,pathlib,ssl,re,json,stat,tempfile,time,urllib.request,urllib.error
from machine_v2 import *
from release_transport import ORIGIN,NoRedirect,read
from candidate_builder import sync
from plan_contract import fields,sha,HEX40

def send(route,body,token):
    require(route in ALL and type(body) is bytes and 0<len(body)<=MAX and re.fullmatch('[A-Za-z0-9_-]{43}',token),'v2-transport-request')
    url=ORIGIN+PREFIX+route
    req=urllib.request.Request(url,data=body,method='POST',headers={'Content-Type':'application/json','OAI-Sites-Authorization':'Bearer '+token})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:r=opener.open(req,timeout=30)
    except urllib.error.HTTPError as e:r=e
    with r:
        require(r.status in (200,409,503) and r.url==url,'v2-transport-response')
        limit=ARTIFACT_MAX if route=='prepare/artifact' and r.status==200 else MAX
        raw=r.read(limit+1);require(len(raw)<=limit,'v2-transport-size')
        if route=='prepare/artifact' and r.status==200:
            require(r.headers.get_content_type()=='application/zip','v2-artifact-type');return r.status,raw
        return r.status,json.loads(raw)

def atomic(directory,name,raw,owner,mode=0o600):
    allowed={'prepare-ticket.json','proofs-ticket.json','release-ticket.json','prepare-artifact.zip','profile.json','proofs-receipt-ack.json','abandon-ticket.json'}
    require(name in allowed and type(raw) is bytes and 0<len(raw)<=(ARTIFACT_MAX if name.endswith('.zip') else MAX),'v2-inbox-name')
    st=directory.lstat();require(directory.resolve()==directory and stat.S_ISDIR(st.st_mode) and st.st_uid==owner and stat.S_IMODE(st.st_mode)==0o700,'v2-inbox-directory')
    fd,tmp=tempfile.mkstemp(prefix='.opaque-',dir=directory)
    try:
        with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        os.replace(tmp,directory/name);sync(directory)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)

def ticket_info(raw,action,now):
    require(type(raw) is str and len(raw)<=MAX,'v2-opaque-ticket')
    b=raw.encode('ascii');e=decode(b,MAX)
    require(fields(e,{'payload','signature'}) and type(e['signature']) is str and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']),'v2-opaque-envelope')
    p=decode(e['payload'].encode('ascii'),MAX)
    require(p['action']==action and matches(TICKET,p['ticket']) and matches(HEX40,p['sourceSha']) and
      type(p['expiresAt']) is int and now<p['expiresAt'],'v2-opaque-expiry')
    return b,p

def cycle(key,token,profile_sha,out,inbox,*,clock=lambda:int(time.time()),http=send,owner_uid=None,root_uid=0):
    owner_uid=os.getuid() if owner_uid is None else owner_uid
    require(matches(HEX64,profile_sha),'v2-transport-profile')
    # Progress is optional. Terminal proof always precedes readiness. A stale
    # signed envelope cannot be refreshed by this unprivileged process.
    ordered=('prepare/progress','prepare/receipt','proofs/progress','proofs/receipt','release/progress','release/receipt','release/readiness','release/genesis','release/recovered-genesis','release/recovered-genesis-v3','release/recovered-genesis-v4','release/recovery-bootstrap-genesis-v4','release/recovery-bootstrap-genesis-v4-cold','release/recovered-genesis-v5','release/runtime-incident-genesis-v1','release/heartbeat','release/baseline','release/abandon-complete')
    for route in ordered:
        try:
            raw=read(out/filename(route),(root_uid,),(0o444,),MAX)
            raw=forwardable(route,raw,clock())
        except (FileNotFoundError,ValueError):continue
        try:
            status,response=http(route,raw,token)
            require(status in (200,409,503) and type(response) is dict,'v2-forward-response')
        except Exception:
            if route.endswith('/progress'):continue
            raise
        if route=='proofs/receipt' and status==200 and response=={'state':'receipt-recorded'}:
            e=decode(raw,MAX);d=decode(e['data'].encode('ascii'),MAX)
            if d['state']=='completed-no-release':atomic(inbox,'proofs-receipt-ack.json',canonical({'ticket':d['ticket'],'receiptSha256':d['receiptSha256'],'at':e['at']}),owner_uid)
    route='release/abandon-poll'
    status,r=http(route,envelope(route,{'kind':'abandon-poll','profileSha256':profile_sha},key,clock()),token)
    if status!=503:
        require(status==200 and fields(r,{'state','envelope'}) and r['state']=='abandon-poll','v2-abandon-poll')
        if r['envelope'] is not None:
            b=r['envelope'].encode('ascii');e=decode(b,16384)
            require(fields(e,{'payload','signature'}) and type(e['signature']) is str and
                re.fullmatch(r'[A-Za-z0-9+/]{86}==',e['signature']),'v2-abandon-opaque-envelope')
            p=decode(e['payload'].encode('ascii'),8192)
            require(p['action']=='abandon' and matches(TICKET,p['ticket']) and
                p['profileSha256']==profile_sha and p['releaseAuthority'] is False and
                type(p['expiresAt']) is int and clock()<p['expiresAt'],'v2-abandon-opaque-ticket')
            atomic(inbox,'abandon-ticket.json',b,owner_uid)
    for kind,action,state in (('prepare','prepare','prepare-poll'),('proofs','prove','proof-poll'),('release','publish','sealed-poll')):
        route=kind+'/poll'
        status,r=http(route,envelope(route,{'kind':POLL[route],'profileSha256':profile_sha},key,clock()),token)
        if status==503:continue
        require(status==200 and type(r) is dict and r['state']==state,'v2-poll')
        if kind=='prepare':
            require(set(r)=={'state','job'},'v2-prepare-poll')
            j=r['job']
            if j is None:continue
            require(fields(j,{'ticket','envelope'}),'v2-poll-job')
            b,p=ticket_info(j['envelope'],action,clock())
            require(j['ticket']==p['ticket'] and type(p['artifactSize']) is int and 0<p['artifactSize']<=ARTIFACT_MAX and matches(HEX64,p['artifactSha256']),'v2-artifact-pin')
            st,blob=http('prepare/artifact',envelope('prepare/artifact',{'kind':'prepare-artifact','ticket':p['ticket']},key,clock()),token)
            require(st==200 and type(blob) is bytes and len(blob)==p['artifactSize'] and sha(blob)==p['artifactSha256'],'v2-artifact-drift')
            atomic(inbox,'prepare-artifact.zip',blob,owner_uid)
            atomic(inbox,'prepare-ticket.json',b,owner_uid)
        else:
            require(set(r)=={'state','envelope'},'v2-poll-envelope')
            if r['envelope'] is None:continue
            b,p=ticket_info(r['envelope'],action,clock());atomic(inbox,kind+'-ticket.json',b,owner_uid)
    return 'V2_TRANSPORT_CYCLE_NO_AUTHORITY'

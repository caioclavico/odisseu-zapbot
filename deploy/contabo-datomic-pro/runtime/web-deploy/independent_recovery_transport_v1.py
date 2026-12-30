"""Unprivileged independent recovery transport; no subprocess or runtime access."""
import os,pathlib,ssl,re,urllib.request,urllib.error,json,stat
from independent_recovery_machine_v1 import envelope,parse,MAX,ROUTES,PREFIX,limit
from independent_recovery_v1 import PROTOCOL as OWNER,ROOT_PROTOCOL,NORMAL_PROTOCOL
from repeated_recovery_v3 import PROTOCOL as V3,ACK_PROTOCOL
from normal_prior_restore_v4 import PROTOCOL as V4,ACK_PROTOCOL as V4_ACK
from independent_recovery_reconcile_v1 import RESUME_PROTOCOL
from healthy_checkpoint_v5 import PROTOCOL as V5,ACK_PROTOCOL as V5_ACK,RESUME_PROTOCOL as V5_RESUME
from release_transport import ORIGIN,NoRedirect,read
from plan_contract import canonical,decode,require,fields,matches,sha,HEX64,TICKET
from candidate_builder import sync

def send(route,raw,token):
    require(route in ROUTES and type(raw) is bytes and 0<len(raw)<=limit(route) and type(token) is str and re.fullmatch('[A-Za-z0-9_-]{43}',token),'recovery-http-request')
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
    p=decode(e['payload'].encode('ascii'));require(matches(TICKET,p['ticket']) and p['releaseAuthority'] is False,'recovery-opaque-ticket')
    if p['protocol'] in (OWNER,NORMAL_PROTOCOL) and p['action'] in actions:prefix=''
    elif 'full-recovery' in actions and p['protocol'] in (V3,V4) and p['action']=='reconcile-prior-restored':prefix='v3-stage-'
    elif 'full-recovery' in actions and p['protocol'] in (ACK_PROTOCOL,V4_ACK) and p['action']=='activate-recovered-profile':prefix='v3-complete-'
    elif 'full-recovery' in actions and p['protocol']==RESUME_PROTOCOL and p['action']=='resume-executor':prefix='resume-'
    elif 'full-recovery' in actions and p['protocol']==V5 and p['action']=='checkpoint-healthy-prior':prefix='checkpoint-stage-'
    elif 'full-recovery' in actions and p['protocol']==V5_ACK and p['action']=='activate-healthy-checkpoint':prefix='checkpoint-complete-'
    elif 'full-recovery' in actions and p['protocol']==V5_RESUME and p['action']=='resume-healthy-checkpoint':prefix='checkpoint-resume-'
    else:raise ValueError('recovery-opaque-action')
    file=inbox/(prefix+p['ticket']+'.json')
    if os.path.lexists(file):
        require(read(file,(uid,),(0o600,),MAX)==raw,'recovery-inbox-conflict')
        return p['ticket']
    fd=os.open(file,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    sync(inbox);return p['ticket']

def cycle(key,token,profile_sha,manifest_sha,outbox,inbox,*,clock,http=send,uid=None,root_uid=0,actions=('diagnose',),previous_profile=None):
    uid=os.getuid() if uid is None else uid
    require(matches(HEX64,profile_sha) and matches(HEX64,manifest_sha),'recovery-transport-pins')
    # Root events are signed by independent root, never fabricated or
    # re-signed by transport. Root refreshes outer signatures from its durable
    # exact nested receipt. Stale root event is not a new success.
    for route in ('normal-advance','receipt','review-ready','review-stage','review-complete','resume','recovery-unclaimed','checkpoint-ready','checkpoint-stage','checkpoint-complete','checkpoint-resume','checkpoint-unclaimed','progress','heartbeat-root'):
        try:
            raw=read(outbox/(route+'.json'),(root_uid,),(0o444,),limit(route))
            d=parse(route,raw,clock())
        except (FileNotFoundError,ValueError):continue
        require(d.get('codeManifestSha256')==manifest_sha,'recovery-root-event-manifest')
        # An immutable root-owned old epoch event may remain after multiple
        # transitions; never forward it or let it block current heartbeat.
        # Current-profile events must still satisfy all exact ACK checks.
        require(matches(HEX64,d.get('profileSha256')),'recovery-root-event-profile')
        if d['profileSha256']!=profile_sha:continue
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
        if route=='normal-advance' and status==200:require(response=={'state':'normal-lineage-recorded','normalLineageSha256':d['normalLineageSha256'],'releaseAuthority':False},'checkpoint-normal-lineage-ack')
        if route=='checkpoint-ready' and status==200:require(response=={'state':'checkpoint-review-ready','reviewRequestSha256':d['reviewRequestSha256'],'releaseAuthority':False},'checkpoint-ready-ack')
        if route=='recovery-unclaimed' and status==200:
            t=d['ticket'];phase=d['phase'];approval_sha=d['ownerEnvelopeSha256'];require(matches(TICKET,t) and phase in ('diagnose','restore-prior','review','activate','resume') and matches(HEX64,approval_sha) and response=={'state':'recovery-unclaimed-recorded','ticket':t,'phase':phase,'ownerEnvelopeSha256':approval_sha,'releaseAuthority':False},'recovery-unclaimed-ack')
            prefix={'diagnose':'','restore-prior':'','review':'v3-stage-','activate':'v3-complete-','resume':'resume-'}[phase];path=inbox/(prefix+t+'.json')
            if os.path.lexists(path) and sha(read(path,(uid,),(0o600,),MAX))==approval_sha:os.unlink(path);sync(inbox)
        if route=='checkpoint-unclaimed' and status==200:
            t=d['ticket'];phase=d['phase'];approval_sha=d['ownerEnvelopeSha256'];require(matches(TICKET,t) and phase in ('stage','activate','resume') and matches(HEX64,approval_sha) and response=={'state':'checkpoint-unclaimed-recorded','ticket':t,'phase':phase,'ownerEnvelopeSha256':approval_sha,'releaseAuthority':False},'checkpoint-unclaimed-ack')
            prefix={'stage':'checkpoint-stage-','activate':'checkpoint-complete-','resume':'checkpoint-resume-'}[phase]
            path=inbox/(prefix+t+'.json')
            # ACK and resume may be explicitly renewed under the same V5
            # stage ticket. An archived old no-claim receipt must never
            # remove or block the new signed owner mailbox.
            if os.path.lexists(path) and sha(read(path,(uid,),(0o600,),MAX))==approval_sha:os.unlink(path);sync(inbox)
        if route in ('checkpoint-stage','checkpoint-complete','checkpoint-resume') and status==200:
            t=d['ticket'];require(matches(TICKET,t),'checkpoint-ack-ticket')
            if route=='checkpoint-stage':
                inner=d['rootReceiptEnvelope'].encode('ascii');rr=decode(decode(inner)['payload'].encode('ascii'));require(response=={'state':'root-checkpoint-staged','rootReceiptSha256':sha(inner),'releaseAuthority':False},'checkpoint-stage-ack');approval_sha=rr['approvalSha256']
            elif route=='checkpoint-complete':
                inner=d['completionEnvelope'].encode('ascii');rr=decode(decode(inner)['payload'].encode('ascii'));require(response.get('state') in ('github-verified','genesis-verified','completed') and response.get('activationCompleteSha256')==sha(inner) and response.get('releaseAuthority') is False,'checkpoint-complete-ack');approval_sha=rr['ackSha256']
            else:require(response=={'state':'checkpoint-resume-recorded','ticket':t,'releaseAuthority':False},'checkpoint-resume-ack');approval_sha=d['approvalSha256']
            path=inbox/(route+'-'+t+'.json')
            if os.path.lexists(path):require(sha(read(path,(uid,),(0o600,),MAX))==approval_sha,'checkpoint-owner-pin');os.unlink(path);sync(inbox)
        if route in ('review-stage','review-complete','resume') and status==200:
            t=d['ticket'];require(matches(TICKET,t),'recovery-v3-ack-ticket')
            if route=='review-stage':
                inner=d['rootReceiptEnvelope'].encode('ascii');root=decode(decode(inner)['payload'].encode('ascii'))
                require(response=={'state':'root-staged','rootReceiptSha256':sha(inner),'releaseAuthority':False},'recovery-stage-ack')
                prefix='v3-stage-';approval_sha=root['approvalSha256']
            elif route=='review-complete':
                inner=d['completionEnvelope'].encode('ascii');root=decode(decode(inner)['payload'].encode('ascii'))
                require(response.get('state') in ('github-verified','genesis-verified','completed') and response.get('activationCompleteSha256')==sha(inner) and response.get('releaseAuthority') is False,'recovery-complete-ack')
                prefix='v3-complete-';approval_sha=root['ackSha256']
            else:
                require(response=={'state':'resume-recorded','ticket':t,'releaseAuthority':False},'recovery-resume-ack')
                prefix='resume-';approval_sha=d['approvalSha256']
            path=inbox/(prefix+t+'.json')
            if os.path.lexists(path):
                require(sha(read(path,(uid,),(0o600,),MAX))==approval_sha,'recovery-v3-owner-pin')
                os.unlink(path);sync(inbox)
    status,response=http('heartbeat-transport',envelope('heartbeat-transport',{'kind':'recovery-transport-heartbeat-v1','profileSha256':profile_sha,'codeManifestSha256':manifest_sha,'releaseAuthority':False},key,clock()),token)
    require(status==200 and response=={'state':'heartbeat-recorded'},'recovery-transport-heartbeat')
    status,response=http('poll',envelope('poll',{'kind':'recovery-poll-v1','profileSha256':profile_sha,'codeManifestSha256':manifest_sha,'releaseAuthority':False},key,clock()),token)
    require(status==200 and fields(response,{'state','envelope'}) and response['state']=='recovery-poll','recovery-poll-response')
    if response['envelope'] is None:return None
    require(type(response['envelope']) is str,'recovery-poll-envelope')
    raw=response['envelope'].encode('ascii');e=decode(raw,MAX);p=decode(e['payload'].encode('ascii'))
    if p['protocol'] in (OWNER,NORMAL_PROTOCOL):
        require(p['profileSha256']==profile_sha and p['codeManifestSha256']==manifest_sha,'recovery-poll-pins')
    elif p['protocol'] in (V3,V4,ACK_PROTOCOL,V4_ACK,RESUME_PROTOCOL,V5,V5_ACK,V5_RESUME):
        require((p.get('profileSha256') or p.get('oldProfileSha256'))==profile_sha,'recovery-poll-v3-profile')
        if p['protocol']==RESUME_PROTOCOL:require(p['codeManifestSha256']==manifest_sha,'recovery-poll-resume-manifest')
        if p['protocol'] in (V5,V5_ACK,V5_RESUME):require(p['independentCodeManifestSha256']==manifest_sha,'checkpoint-poll-manifest')
    else:raise ValueError('recovery-poll-domain')
    require(type(p['expiresAt']) is int and (clock()<p['expiresAt'] or p['protocol'] in (OWNER,NORMAL_PROTOCOL,V3,V4,ACK_PROTOCOL,V4_ACK,RESUME_PROTOCOL,V5,V5_ACK,V5_RESUME)),'recovery-poll-expiry')
    return inbox_once(inbox,raw,uid,actions)

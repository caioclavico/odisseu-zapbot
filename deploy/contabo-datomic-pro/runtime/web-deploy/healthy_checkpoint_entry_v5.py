"""Fixed independent-root adapter. Healthy checkpoint does not touch bot,
physical claims, database, session, or code bytes. Only deploy epoch metadata.
"""
import os,pwd,subprocess,time,pathlib
from plan_contract import canonical,decode,require,sha,matches,HEX40,HEX64,TICKET
from candidate_builder import exclusive,sync
from phase_journal import Journal
from prior_restore_activation_v2 import manifest,stage_files
from prior_restore_host_v2 import require_idle,TIMERS,module_from
from repeated_recovery_entry_v3 import read,key,pub,verifier,slot_reader
from repeated_recovery_archive_v3 import parent_chain
from recovery_bootstrap_entry_v4 import current,stable,write_code,clock
from github_node_pack_v2 import ENROLLMENT,verify_enrollment
from baseline_rotation_v2 import _signed
from entry_v2 import BASE,CODE,CONFIG,IN,OUT
from normal_release_lineage_v4 import verify_chain
from healthy_checkpoint_v5 import REQUEST,PROTOCOL,ROOT_PROTOCOL,COMPLETE_PROTOCOL,approval,stage,signed,history_digest,reenrollment_evidence,verify_request
from healthy_checkpoint_activation_v5 import activate as activate_epoch

def folder(q):require(matches(HEX64,q),'checkpoint-review-pin');return BASE/('checkpoint-review-'+q)
def codefolder(q):require(matches(HEX64,q),'checkpoint-review-pin');return CODE.with_name(CODE.name+'-checkpoint-'+q)
def stagefolder(t):require(matches(TICKET,t),'checkpoint-ticket');return BASE/('prior-recovery-stage-'+t)
def actual(h,oldraw,oldm,j,vs,root,bp,bpin):
    require(j.locked and not any(os.path.lexists(j.path/n) for n in ('active.json','candidate-pipeline-active.json')) and not any(IN.iterdir()),'checkpoint-pending-normal')
    a=parent_chain(BASE,BASE,vs,verifier(root),installed_manifest=oldm,baseline_public=bp,baseline_pin=bpin,include_history=True);history=a.pop('history')
    lineage=verify_chain(BASE,j,sha(oldraw),a,bp,bpin);st,live=stable(h,{**a,'current':lineage['current']})
    return a,lineage,history,st,live
def source():
    g=decode(read(BASE/'prior-recovery.json'));p=decode(decode(g['approvalEnvelope'].encode('ascii'))['payload'].encode('ascii'));return p['reviewedSourceSha']
def review(independent_manifest):
    require(matches(HEX64,independent_manifest),'checkpoint-independent-code')
    oldraw,old,om,h,hc,a,vs,root,bp,bpin=current();j=Journal(BASE/'journal')
    with j.lock():
        a,l,history,st,live=actual(h,oldraw,om,j,vs,root,bp,bpin)
        reason='normal-bound' if len(l['edges'])==8 else 'ancestry-bound' if a['depth']>=7 else None;require(reason is not None,'checkpoint-bound-not-reached')
        src=source();require(matches(HEX40,src),'checkpoint-source')
        # The active normal code and reviewed builder remain byte-identical.
        ev=read(BASE/'admitted_host_v2.py',limit=1024*1024)
        nh=canonical({**decode(hc),'initial':l['current'],'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialStage':l['lastStage'],'initialExporterSha256':l['lastExporterSha256']}) if l['edges'] else hc
        n={**{k:v for k,v in old.items() if k not in ('bootstrapEvidenceSha256','coldEvidenceSha256','incidentEvidenceSha256','runtimeFenceEvidenceSha256','ancestorEvidenceSha256','normalLineageSha256','normalPriorReleaseReceiptSha256','oldBaselineSeedSha256','independentCodeManifestSha256')},'recoveryProtocol':'v5-checkpoint','parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'normalLineageSha256':l['normalLineageSha256'],'normalPriorReleaseReceiptSha256':l['normalPriorReleaseReceiptSha256'],'oldBaselineSeedSha256':sha(l['seedBaseline']),'independentCodeManifestSha256':independent_manifest,'ancestorEvidenceSha256':history_digest(history),'hostProfileSha256':sha(nh)}
        nr=canonical(n);b,_=verify_enrollment(l['effectiveBaseline'],bp,bpin);nb=canonical(_signed(ENROLLMENT,{**b,'profileSha256':sha(nr)},key('baseline-signing.der').sign,bp,bpin))
        p={'oldProfileSha256':sha(oldraw),'parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'priorIdentity':l['current'],'normalLineageSha256':l['normalLineageSha256'],'normalPriorReleaseReceiptSha256':l['normalPriorReleaseReceiptSha256'],'oldBaselineSeedSha256':sha(l['seedBaseline']),'oldBaselineSha256':sha(l['effectiveBaseline']),'newBaselineSha256':sha(nb),'normalCodeManifestSha256':sha(om),'independentCodeManifestSha256':independent_manifest,'builderTreeSha':old['builderTreeSha'],'reviewedSourceSha':src,'newProfileSha256':sha(nr),'ancestorDepth':a['depth'],'ancestorEvidenceSha256':history_digest(history),'reason':reason,'releaseAuthority':False}
        p['newEvidenceSha256']=reenrollment_evidence(p,a,l,history,st,oldraw,nr,hc,nh,l['seedBaseline'],nb,om,ev,bp,bpin,slot_reader(h,live));verify_request(p)
        q=sha(canonical(p));d=folder(q);nc=codefolder(q);require(not os.path.lexists(d) and not os.path.lexists(nc),'checkpoint-review-existing');d.mkdir(mode=0o700);sync(BASE)
        files={k:read(CODE/k,0o444,1024*1024) for k in decode(om)['files']};write_code(nc,files,om);manifest(om,nc,0)
        for k,b in [('review.json',canonical(p)),('new-profile.json',nr),('new-host-profile.json',nh),('new-evidence.py',ev),('new-baseline.json',nb),('old-manifest.json',om),('new-manifest.json',om)]:exclusive(d/k,b)
        require(actual(h,oldraw,om,j,vs,root,bp,bpin)[:4]==(a,l,history,st),'checkpoint-review-drift')
        return {'reviewRequest':canonical(p).decode('ascii'),'reviewRequestSha256':q,'newBaselineEnvelope':nb.decode('ascii'),'releaseAuthority':False}
def reviewed(q,p,s,h,oldraw,old,om,hc,j,vs,root,bp,bpin):
    d=folder(q);require(sha(read(d/'review.json'))==q and decode(read(d/'review.json'))=={k:p[k] for k in REQUEST} and p['reviewedSourceSha']==source() and p['builderTreeSha']==old['builderTreeSha'] and om==s['old-manifest.json']==s['new-manifest.json'],'checkpoint-review-pin')
    manifest(om,codefolder(q),0)
    a,l,history,st,live=actual(h,oldraw,om,j,vs,root,bp,bpin)
    proof=reenrollment_evidence(p,a,l,history,st,oldraw,s['new-profile.json'],hc,s['new-host-profile.json'],l['seedBaseline'],s['new-baseline.json'],om,s['new-evidence.py'],bp,bpin,slot_reader(h,live))
    return a,l,history,st,proof
def adjudicate(q,raw):
    d=folder(q);oldraw,old,om,h,hc,a,vs,root,bp,bpin=current();p=approval(raw,vs,clock());j=Journal(BASE/'journal')
    s={k:read(d/k,limit=1024*1024) for k in ('new-profile.json','new-host-profile.json','new-evidence.py','new-baseline.json','old-manifest.json','new-manifest.json')}
    with j.lock():
        require(reviewed(q,p,s,h,oldraw,old,om,hc,j,vs,root,bp,bpin)[4]==p['newEvidenceSha256'],'checkpoint-review-proven')
        claimed=clock();require(p['approvedAt']<=claimed<p['expiresAt'],'checkpoint-pause-expired');exclusive(d/'pause.intent',canonical({'ticket':p['ticket'],'approvalSha256':sha(raw),'claimedAt':claimed,'releaseAuthority':False}))
    subprocess.run(['/usr/bin/systemctl','stop',*TIMERS],check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:require_idle(h);break
        except Exception:time.sleep(1)
    require_idle(h);t=stagefolder(p['ticket']);require(not os.path.lexists(t),'checkpoint-stage-existing')
    def obs(p):return reviewed(q,p,s,h,oldraw,old,om,hc,j,vs,root,bp,bpin)[:4]
    r=stage(j,raw,vs,obs,lambda p,*args:reviewed(q,p,s,h,oldraw,old,om,hc,j,vs,root,bp,bpin)[4],clock,root.sign,verifier(root))
    t.mkdir(mode=0o700);sync(BASE)
    for k,b in {**s,'owner-approval.json':raw,'root-receipt.json':r}.items():exclusive(t/k,b)
    return r,s['new-baseline.json']
def activate(ticket,ack):
    t=stagefolder(ticket);s=stage_files(t,0);oldraw,old,om,h,hc,a,vs,root,bp,bpin=current();p=signed(s['owner-approval.json'],PROTOCOL,vs);q=sha(canonical({k:p[k] for k in REQUEST}));j=Journal(BASE/'journal');require_idle(h)
    with j.lock():a,l,history,st,proof=reviewed(q,p,s,h,oldraw,old,om,hc,j,vs,root,bp,bpin)
    require(proof==p['newEvidenceSha256'],'checkpoint-reviewed-proof')
    def new_ready(s,r,archive):
        np=decode(s['new-profile.json']);nh=module_from(BASE/'admitted_host_v2.py',np['evidenceSha256'],'checkpoint_new_host').Host(BASE,np,decode(s['new-host-profile.json']))
        return stable(nh,{**a,'current':l['current']})[0]
    return activate_epoch(t,j,base=BASE,code=CODE,config=CONFIG,new_code=codefolder(q),inbox=IN,outbox=OUT,transport_uid=pwd.getpwnam('odisseu-release-v2-transport').pw_uid,ack_raw=ack,verify_site=vs,verify_root=verifier(root),sign_root=root.sign,verify_staged=lambda *args:reviewed(q,p,s,h,oldraw,old,om,hc,j,vs,root,bp,bpin)[4]==p['newEvidenceSha256'],verify_authority=lambda:stable(h,{**a,'current':l['current']})[0],verify_new=new_ready,history=history,quiescent=lambda:require_idle(h),clock=clock)

def unclaimed(q,raw,phase):
    """Expired stage/ACK only: prove durable normal-root claim absence.
    Never stops/starts a timer or creates a stage/activation intent here."""
    from healthy_checkpoint_v5 import ACK_PROTOCOL,verify_ack
    d=folder(q);oldraw,old,om,h,hc,a,vs,root,bp,bpin=current();j=Journal(BASE/'journal')
    u=decode(decode(raw)['payload'].encode('ascii'));t=stagefolder(u['ticket'])
    require(u['oldProfileSha256']==sha(oldraw) and clock()>=u['expiresAt'],'checkpoint-unclaimed-expiry')
    with j.lock():
        if phase=='stage':
            p=approval(raw,vs,u['approvedAt']);require(not any(os.path.lexists(x) for x in (d/'pause.intent',j.path/('healthy-checkpoint-'+p['ticket']+'-intent.json'),j.path/('healthy-checkpoint-'+p['ticket']+'-terminal.json'),t)),'checkpoint-stage-claimed')
            s={n:read(d/n,limit=1024*1024) for n in ('new-profile.json','new-host-profile.json','new-evidence.py','new-baseline.json','old-manifest.json','new-manifest.json')};root_sha=None
        else:
            require(phase=='activate','checkpoint-unclaimed-phase');s=stage_files(t,0);p=signed(s['owner-approval.json'],PROTOCOL,vs);verify_ack(raw,vs,s['root-receipt.json'],verifier(root),s['owner-approval.json'],u['approvedAt'],s['new-baseline.json'],s['new-manifest.json'])
            require_idle(h);require(not any(os.path.lexists(t/n) for n in ('activation.intent','activation.complete','site-activation-ack.json','old-epoch')),'checkpoint-activation-claimed')
            root_sha=sha(s['root-receipt.json']);r=j._checked('healthy-checkpoint-'+p['ticket']+'-terminal.json');require(r['envelopeSha256']==root_sha and r['envelope'].encode('ascii')==s['root-receipt.json'],'checkpoint-unclaimed-stage-pin')
        a,l,history,st,proof=reviewed(q,p,s,h,oldraw,old,om,hc,j,vs,root,bp,bpin);require(proof==p['newEvidenceSha256'],'checkpoint-unclaimed-authority')
        return sha(canonical({'phase':phase,'ownerEnvelopeSha256':sha(raw),'reviewRequestSha256':q,'oldProfileSha256':sha(oldraw),'rootReceiptSha256':root_sha,'normalLineageSha256':l['normalLineageSha256'],'ancestorEvidenceSha256':history_digest(history),'physicalEvidenceSha256':st,'releaseAuthority':False}))

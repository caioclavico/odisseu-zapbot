"""Reviewed one-time root prior-recovery entry. Explicit owner signed phases.

No automatic service/timer starts. review stages inert public code and
canonical review metadata. stage only journals the distinct recovery. activate
uses separately signed Site ACK; emitter can resend same signed terminal after
network refusal without repeating a mutation. Never pass credentials in args.
"""
import argparse,base64,os,pathlib,sys,time,types
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from plan_contract import canonical,decode,fields,require,sha,matches,HEX40,HEX64,TICKET,pinned_ed25519_verifier
from candidate_builder import exclusive,sync
from preparation_bridge import read_exact,directory
from phase_journal import Journal
from prior_restore_activation_v2 import activate,manifest,stage_files
from repeated_recovery_archive_v3 import parent_chain
from repeated_recovery_v3 import recovery_digest
CHANGED_CODE={'entry_v2.py','machine_v2.py','transport_v2.py','root_service_v2.py','root_node_controls_v2.py','prior_restore_activation_v2.py'}
ADDED_CODE={'repeated_recovery_v3.py','repeated_recovery_archive_v3.py','repeated_recovery_host_v3.py','repeated_recovery_entry_v3.py','prior_restore_host_v2.py','prior_restore_relay_v2.py'}
from repeated_recovery_v3 import approval,stage,evidence as verify_recovery_contract,reenrollment_evidence,signed,PROTOCOL
from repeated_recovery_host_v3 import evidence as host_evidence
from prior_restore_host_v2 import require_idle,module_from
from github_node_pack_v2 import ENROLLMENT,verify_enrollment
from github_node_provenance_v2 import BASE as GH,BUILDER_PATH,WORKFLOW,repository
from baseline_rotation_v2 import _signed
from node_successor_v2 import NodeDocker
from machine_v2 import envelope
from entry_v2 import BASE,CODE,CONFIG,IN,OUT

def read(path,mode=0o400,limit=131072):
    require(path.resolve()==path,'prior-entry-path');return read_exact(path,0,mode,limit)
def val(path,mode=0o400,limit=131072):return decode(read(path,mode,limit),limit)
def clock():return int(time.time())
def key(name):
    from cryptography.hazmat.primitives.serialization import load_der_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    require(name in ('root-signing.der','baseline-signing.der'),'prior-entry-key')
    k=load_der_private_key(read(BASE/'identity'/name,0o600,256),None)
    require(isinstance(k,Ed25519PrivateKey),'prior-entry-key-type');return k
def pub(k):
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    b=k.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(b).decode('ascii'),sha(b)
def verifier(k):
    def verify(b,s):
        try:k.public_key().verify(s,b);return True
        except Exception:return False
    return verify
def current(epoch=BASE,verify_install=True):
    raw=read(epoch/'profile.json');p=decode(raw)
    m=read((CODE if verify_install else epoch/'code')/'manifest.json',0o444)
    manifest(m,CODE if verify_install else epoch/'code',0)
    if verify_install:
        require(val(CONFIG/'transport-profile.json',0o444)=={'protocol':'odisseu-contabo-service-v2','profileSha256':sha(raw),'codeManifestSha256':sha(m)},'prior-entry-installed-profile')
    hcfg=read(epoch/'host-profile.json');require(sha(hcfg)==p['hostProfileSha256'],'prior-entry-host-pin')
    hostmod=module_from(epoch/'admitted_host_v2.py',p['evidenceSha256'],'prior_entry_old_host')
    h=hostmod.Host(BASE,p,decode(hcfg));require_idle(h)
    return raw,p,m,h,hcfg
def get_source(api,source,path,limit=1024*1024):
    f=api(GH+'/contents/'+path+'?ref='+source);require(f['path']==path and f['type']=='file' and f['encoding']=='base64','prior-entry-reviewed-file')
    b=base64.b64decode(f['content'].replace('\n',''),validate=True)
    require(type(f['size']) is int and len(b)==f['size'] and 0<len(b)<=limit,'prior-entry-reviewed-file-size');return b
def tree_at(api,source):
    require(matches(HEX40,source) and repository(api(GH)),'prior-entry-reviewed-repo')
    c=api(GH+'/git/commits/'+source);require(c['sha']==source,'prior-entry-reviewed-commit');tree=c['tree']['sha']
    for component in BUILDER_PATH:
        rows=api(GH+'/git/trees/'+tree);require(rows['sha']==tree and rows['truncated'] is False,'prior-entry-tree')
        q=[x for x in rows['tree'] if x['path']==component]
        require(len(q)==1 and q[0]['type']=='tree' and q[0]['mode']=='040000','prior-entry-tree-entry');tree=q[0]['sha']
    require(matches(HEX40,tree),'prior-entry-tree-digest');return tree
def slot_reader(h,live):
    docker=NodeDocker()
    return lambda k,policy:docker.read_slot(live['node'],k,policy)
def review_path(request):
    require(matches(HEX64,request),'repeat-entry-review-pin')
    return BASE/('repeat-recovery-review-'+request)
def new_code_path(request):
    require(matches(HEX64,request),'repeat-entry-review-pin')
    return CODE.with_name(CODE.name+'-repeat-recovery-'+request)
def stage_path(ticket):
    require(matches(TICKET,ticket),'prior-entry-ticket');return BASE/('prior-recovery-stage-'+ticket)

def parent(h):
    p=h.profile
    bp,bpin=pub(key('baseline-signing.der'))
    return parent_chain(BASE,BASE,pinned_ed25519_verifier(p['siteSPKI'],p['siteKeySha256']),verifier(key('root-signing.der')),installed_manifest=read(CODE/'manifest.json',0o444),baseline_public=bp,baseline_pin=bpin)
def evidence(h,epoch=BASE,verified=None):
    return host_evidence(h,verified if verified is not None else parent(h),epoch)
def verify_reviewed_manifest(p,old,new,om,nm,ev,api):
    a=decode(om);b=decode(nm)
    require(fields(a,{'protocol','files'}) and fields(b,{'protocol','files'}) and a['protocol']==b['protocol']=='odisseu-root-code-v2' and set(a['files'])<=set(b['files']) and set(b['files'])-set(a['files'])<=ADDED_CODE and ADDED_CODE<=set(b['files']) and {k for k in a['files'] if a['files'][k]!=b['files'][k]}<=CHANGED_CODE|ADDED_CODE and sha(nm)==p['newCodeManifestSha256'] and tree_at(api,p['reviewedSourceSha'])==new['builderTreeSha']==p['newBuilderTreeSha'] and old['builderTreeSha']==p['oldBuilderTreeSha'],'repeat-review-code-scope')
    require(b['files']['root_node_controls_v2.py']=='2d05ac49700cf194fc846c1b7b6bcc9f6f96765829d2052050767a3c4df6d087','repeat-review-tested-systemd-fix-required')
    for k in CHANGED_CODE|ADDED_CODE:
        require(sha(get_source(api,p['reviewedSourceSha'],'/'.join(BUILDER_PATH)+'/'+k))==b['files'][k],'repeat-review-source')
    return sha(get_source(api,p['reviewedSourceSha'],'/'.join(BUILDER_PATH)+'/admitted_host_v2.py'))==sha(ev)==new['evidenceSha256'] and sha(get_source(api,p['reviewedSourceSha'],WORKFLOW))==new['workflowSha256']
def review(source):
    oldraw,old,oldm,h,oldhost=current();j=Journal(BASE/'journal')
    bkey=key('baseline-signing.der');pubkey,pubpin=pub(bkey)
    require(matches(HEX40,source),'repeat-entry-source')
    with j.lock():
        authority=parent(h);plan,raw,live,stable=evidence(h,verified=authority);r={k:decode(v,65536) for k,v in raw[-1].items()}
        failed=j._checked('active.json');candidate=j._checked('candidate-pipeline-active.json')
        require(failed==r['failed-active'] and candidate['stage']=='proved' and candidate['current']==plan['current'],'prior-entry-failed-candidate')
        actual=decode(oldm,65536);api=h.github();tree=tree_at(api,source)
        code={n:get_source(api,source,'/'.join(BUILDER_PATH)+'/'+n) for n in CHANGED_CODE|ADDED_CODE}
        nm=canonical({'protocol':actual['protocol'],'files':{**actual['files'],**{k:sha(v) for k,v in code.items()}}})
        newhost=canonical({**decode(oldhost), 'initial':live['identity'],'initialStage':r['readmitted']['stage'],
           'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':r['telemetry-complete']['exporterSha256']})
        ev=get_source(api,source,'/'.join(BUILDER_PATH)+'/admitted_host_v2.py')
        recovery_sha=recovery_digest(raw)
        new={**{k:v for k,v in old.items() if k not in ('normalLineageSha256','normalPriorReleaseReceiptSha256','oldBaselineSeedSha256','bootstrapEvidenceSha256','coldEvidenceSha256','incidentEvidenceSha256','runtimeFenceEvidenceSha256','independentCodeManifestSha256','ancestorEvidenceSha256')},'recoveryProtocol':'v3','parentRootReceiptSha256':authority['rootReceiptSha256'],'parentActivationCompleteSha256':authority['activationCompleteSha256'],'priorRestoreEvidenceSha256':recovery_sha,'evidenceSha256':sha(ev),'hostProfileSha256':sha(newhost),
             'builderTreeSha':tree,'workflowSha256':sha(get_source(api,source,WORKFLOW))};nr=canonical(new)
        ob=read(BASE/'public-baseline.json');baseline,policy=verify_enrollment(ob,pubkey,pubpin)
        nb=canonical(_signed(ENROLLMENT,{**baseline,'profileSha256':sha(nr)},bkey.sign,pubkey,pubpin))
        public={'profileSha256':sha(oldraw),'failedReleaseTicket':failed['ticket'],'failedReleaseSha256':sha(canonical(failed)),
          'planSha256':failed['planSha256'],'candidateProofSha256':sha(canonical(candidate)),
          'parentRootReceiptSha256':authority['rootReceiptSha256'],'parentActivationCompleteSha256':authority['activationCompleteSha256'],'failedSourceSha':failed['sourceSha'],'recoveryEvidenceSha256':recovery_sha,
          'oldBaselineSha256':sha(ob),'newProfileSha256':sha(nr),'newCodeManifestSha256':sha(nm),
          'newBaselineSha256':sha(nb),'oldBuilderTreeSha':old['builderTreeSha'],'newBuilderTreeSha':tree,'reviewedSourceSha':source,'releaseAuthority':False}
        # Run the exact pure stage contract during owner review, not only
        # after owner signs; any protocol encoding/claim mismatch fails before
        # a new approval is issued.
        require(verify_recovery_contract(public,failed,plan,candidate,raw,live,authority)==live['identity'],'prior-entry-reviewed-contract')
        release_claim=j._checked(failed['ticket']+'.json')
        require(release_claim['ticket']==failed['ticket'] and release_claim['planSha256']==failed['planSha256']
            and release_claim['claimedAt']==failed['claimedAt'] and release_claim['sourceSha']==failed['sourceSha']
            and release_claim['phase']=='claimed' and release_claim['receipts']==[]
            and j._checked('candidate-proved-'+candidate['proofTicket']+'.json')==candidate
            and not any(os.path.lexists(j.path/('candidate-consumed-'+t+'.json')) for t in (candidate['prepareTicket'],candidate['proofTicket']))
            and not os.path.lexists(j.path/(failed['ticket']+'-complete.json')) and not any(j.path.glob('prior-reconcile-*-intent.json')) and not any(j.path.glob('repeat-reconcile-*-intent.json')),
            'prior-entry-reviewed-journal')
        new_evidence=reenrollment_evidence(public,live['identity'],stable,oldraw,nr,oldhost,newhost,ob,nb,nm,raw,pubkey,pubpin,
          lambda p,n,m:verify_reviewed_manifest(p,old,n,oldm,m,ev,api),slot_reader(h,live))
        public['newEvidenceSha256']=new_evidence
        request=sha(canonical(public));a=review_path(request);nc=new_code_path(request)
        require(not os.path.lexists(a) and not os.path.lexists(nc),'repeat-entry-review-attempt-preserved')
        # Inert file staging only. Installed code and runtime unchanged.
        a.mkdir(mode=0o700);sync(BASE);nc.mkdir(mode=0o755);os.chmod(nc,0o755);sync(nc.parent)
        for n,digest in decode(nm)['files'].items():
            b=code[n] if n in code else read(CODE/n,0o444,1024*1024);require(sha(b)==digest,'prior-entry-reviewed-code-pin');exclusive(nc/n,b,0o444)
        exclusive(nc/'manifest.json',nm,0o444);manifest(nm,nc,0);sync(nc)
        for n,b in (('review.json',canonical(public)),('new-profile.json',nr),('new-host-profile.json',newhost),('new-evidence.py',ev),
                    ('new-baseline.json',nb),('old-manifest.json',oldm),('new-manifest.json',nm)):exclusive(a/n,b)
        sync(a);require(evidence(h)[3]==stable,'prior-entry-authority-drift')
        return {'reviewRequest':canonical(public).decode('ascii'),'reviewRequestSha256':sha(canonical(public)),
                'newBaselineEnvelope':nb.decode('ascii'),'releaseAuthority':False}

def adjudicate(request,approval_sha):
    a=review_path(request);directory(a,0,0o700)
    raw=read(a/'owner-approval.json');require(sha(raw)==approval_sha,'prior-entry-explicit-approval-sha')
    oldraw,old,oldm,h,oldhost=current();verify_site=pinned_ed25519_verifier(old['siteSPKI'],old['siteKeySha256'])
    p=approval(raw,verify_site,clock());public=val(a/'review.json')
    source=p['reviewedSourceSha'];require(sha(canonical(public))==request and {k:p[k] for k in public}==public,'prior-entry-reviewed-request')
    nr,nh,ev,nb,nm=[read(a/n,limit=1024*1024 if n=='new-evidence.py' else 131072) for n in
      ('new-profile.json','new-host-profile.json','new-evidence.py','new-baseline.json','new-manifest.json')]
    ob=read(BASE/'public-baseline.json');nc=new_code_path(request);manifest(nm,nc,0)
    bkey=key('baseline-signing.der');bp,bpin=pub(bkey);root=key('root-signing.der');vr=verifier(root)
    # Fresh physical evidence every time, digest stable across native bases.
    def observe():
        x=evidence(h);return x[:3]
    def physical(p,f,pl,c,raw,l):
        x=evidence(h);require(x[:2]==(pl,raw) and x[2]['identity']==l['identity'],'prior-entry-physical-drift');return x[3]
    def proposed(p,new,stable):
        pl,raw,l,d=evidence(h);require(d==stable and l['identity']==new,'prior-entry-proposed-drift')
        return reenrollment_evidence(p,new,stable,oldraw,nr,oldhost,nh,ob,nb,nm,raw,bp,bpin,
          lambda p,n,m:verify_reviewed_manifest(p,old,n,oldm,m,ev,h.github()),slot_reader(h,l))
    target=stage_path(p['ticket']);require(not os.path.lexists(target),'prior-entry-stage-attempt')
    rootenv=stage(Journal(BASE/'journal'),raw,verify_site,observe,lambda p:parent(h),physical,proposed,clock,root.sign,vr)
    target.mkdir(mode=0o700);sync(BASE)
    for n,b in (('owner-approval.json',raw),('root-receipt.json',rootenv),('new-profile.json',nr),('new-host-profile.json',nh),
        ('new-evidence.py',ev),('new-baseline.json',nb),('old-manifest.json',oldm),('new-manifest.json',nm)):exclusive(target/n,b)
    sync(target)
    return emit(p['ticket'],'stage')

def activate_review(ticket,ack_sha):
    stagepath=stage_path(ticket);s=stage_files(stagepath,0);ack=read(stagepath/'owner-activation-ack.json')
    require(sha(ack)==ack_sha,'prior-entry-explicit-ack-sha')
    oldraw,old,oldm,h,oldhost=current();ob=read(BASE/'public-baseline.json')
    verify_site=pinned_ed25519_verifier(old['siteSPKI'],old['siteKeySha256']);root=key('root-signing.der');vr=verifier(root)
    p=signed(s['owner-approval.json'],PROTOCOL,verify_site);source=p['reviewedSourceSha'];bp,bpin=pub(key('baseline-signing.der'));authority=parent(h)
    from repeated_recovery_v3 import REQUEST
    request=sha(canonical({k:p[k] for k in REQUEST}))
    def verify_staged(p,s,r):
        pl,raw,live,stable=evidence(h)
        return reenrollment_evidence(p,live['identity'],stable,oldraw,s['new-profile.json'],oldhost,s['new-host-profile.json'],
          ob,s['new-baseline.json'],s['new-manifest.json'],raw,bp,bpin,
          lambda p,n,m:verify_reviewed_manifest(p,old,n,oldm,m,s['new-evidence.py'],h.github()),slot_reader(h,live))==p['newEvidenceSha256']
    def verify_new(s,r,archive):
        # New independently pinned host adapter must see EXACT restored prior.
        pnew=decode(s['new-profile.json']);mod=module_from(BASE/'admitted_host_v2.py',pnew['evidenceSha256'],'prior_entry_new_host')
        e=mod.enroll(BASE,pnew);l=e.heartbeat();require(l['identity']==r['current'] and l['ready'] is True and l['writerOpen'] is True and l['sourceRetired'] is True,'prior-entry-new-live')
        return evidence(h,archive,authority)[3]
    import pwd
    activate(stagepath,Journal(BASE/'journal'),base=BASE,code=CODE,config=CONFIG,new_code=new_code_path(request),
      inbox=IN,outbox=OUT,transport_uid=pwd.getpwnam('odisseu-release-v2-transport').pw_uid,ack_raw=ack,
      verify_site=verify_site,verify_root=vr,sign_root=root.sign,verify_staged=verify_staged,verify_authority=lambda:evidence(h)[3],
      verify_new=verify_new,quiescent=lambda:require_idle(h),clock=clock,repeat=True)
    return emit(ticket,'complete')

def emit(ticket,phase):
    # Send no root network request: return a fresh signed public envelope to
    # independently unprivileged fixed relay. Never repeat the mutation.
    target=stage_path(ticket);root=key('root-signing.der');vr=verifier(root)
    if phase=='stage':
        raw=read(target/'root-receipt.json');r=signed(raw,PROTOCOL+'-root',vr)
        nb=read(target/'new-baseline.json');require(r['ticket']==ticket and r['newBaselineSha256']==sha(nb),'prior-entry-stage-resend')
        data={'kind':'root-prior-recovery-stage-v3','receiptEnvelope':raw.decode('ascii'),'newBaselineEnvelope':nb.decode('ascii')}
        return envelope('release/prior-recovery-v3-stage',data,root,clock()).decode('ascii')
    raw=read(target/'activation.complete');r=signed(raw,PROTOCOL+'-complete',vr)
    require(r['ticket']==ticket and r['releaseAuthority'] is False,'prior-entry-complete-resend')
    return envelope('release/prior-recovery-v3-complete',{'kind':'root-prior-recovery-complete-v3','completionEnvelope':raw.decode('ascii')},root,clock()).decode('ascii')

def cancel(request,approval_sha):
    from repeated_recovery_v3 import cancel_unclaimed
    oldraw,old,oldm,h,oldhost=current()
    a=review_path(request);raw=read(a/'owner-approval.json');require(sha(raw)==approval_sha,'repeat-cancel-explicit-approval')
    verify_site=pinned_ed25519_verifier(old['siteSPKI'],old['siteKeySha256'])
    p=signed(raw,PROTOCOL,verify_site)
    from repeated_recovery_v3 import REQUEST
    require(sha(canonical({k:p[k] for k in REQUEST}))==request,'repeat-cancel-request')
    j=Journal(BASE/'journal');root=key('root-signing.der')
    def markers(ticket):
        stage=stage_path(ticket)
        return {k:os.path.lexists(f) for k,f in {'reconciliation-intent':j.path/('repeat-reconcile-'+ticket+'-intent.json'),'reconciliation-terminal':j.path/('repeat-reconcile-'+ticket+'-terminal.json'),'stage-directory':stage,'root-receipt':stage/'root-receipt.json','activation-intent':stage/'activation.intent','activation-complete':stage/'activation.complete'}.items()}
    fresh=cancel_unclaimed(j,raw,verify_site,lambda:evidence(h),lambda p:parent(h),markers,root,clock)
    target=a/('expired-unclaimed-'+p['ticket']+'.json')
    # Re-emit the exact original signed data after freshly checking the same
    # no-claim facts. Never mint another durable cancellation after ambiguity.
    if os.path.lexists(target):
        from machine_v2 import PROTOCOL as MACHINE,PREFIX,MAX
        e=decode(read(target),MAX);f=decode(fresh,MAX);route='release/prior-recovery-v3-cancel-unclaimed'
        require(fields(e,{'protocol','at','nonce','data','signature'}) and e['protocol']==MACHINE and matches(TICKET,e['nonce']) and type(e['at']) is int,'repeat-cancel-old-envelope')
        root.public_key().verify(base64.urlsafe_b64decode(e['signature']+'=='),'\n'.join((MACHINE,'POST '+PREFIX+route,str(e['at']),e['nonce'],e['data'],'')).encode('ascii'))
        x,y=decode(e['data'].encode('ascii')),decode(f['data'].encode('ascii'))
        require(set(x)==set(y) and all(x[k]==y[k] for k in x if k not in ('observedAt','noClaimEvidenceSha256')) and x['observedAt']<=e['at'] and x['observedAt']<=y['observedAt'],'repeat-cancel-resend')
        fresh=envelope(route,x,root,clock())
    else:exclusive(target,fresh);sync(a)
    return fresh.decode('ascii')
def main():
    require(os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode,'prior-entry-root')
    a=argparse.ArgumentParser();a.add_argument('phase',choices=('review','stage','activate','emit-stage','emit-complete','cancel'))
    a.add_argument('id');a.add_argument('approval_sha',nargs='?');q=a.parse_args()
    if q.phase=='review':
        require(q.approval_sha is None,'prior-entry-args');out=review(q.id);print(canonical(out).decode('ascii'))
    elif q.phase in ('stage','activate','cancel'):
        require(matches(HEX64,q.approval_sha),'prior-entry-explicit-approval');print({'stage':adjudicate,'activate':activate_review,'cancel':cancel}[q.phase](q.id,q.approval_sha))
    else:
        require(q.approval_sha is None,'prior-entry-args');print(emit(q.id,q.phase.removeprefix('emit-')))
if __name__=='__main__':
    try:main()
    except Exception as exc:print('PRIOR_RECOVERY_ENTRY_REFUSED_PRESERVED',type(exc).__name__,flush=True);raise SystemExit(2)

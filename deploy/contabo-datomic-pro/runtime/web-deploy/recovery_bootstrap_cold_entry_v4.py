"""Fixed root helper for once-only healthy V4 bootstrap. The reviewed helper
is staged independently before use; only an exact owner approval can pause
the normal executor timers. The bot/controller/holders remain untouched.
Machine relay is separate and may resend original durable signed receipts.
"""
import os,pathlib,pwd,subprocess,time,sys,re,base64
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from plan_contract import canonical,decode,require,sha,matches,HEX40,HEX64,TICKET,pinned_ed25519_verifier
from candidate_builder import exclusive,sync
from preparation_bridge import read_exact,directory
from phase_journal import Journal
from prior_restore_activation_v2 import manifest,stage_files
from repeated_recovery_entry_v3 import read,key,pub,verifier,get_source,tree_at,slot_reader
from repeated_recovery_archive_v3 import parent_chain
from prior_restore_host_v2 import module_from,require_idle,TIMERS,SERVICES
from github_node_pack_v2 import ENROLLMENT,verify_enrollment
from github_node_provenance_v2 import BUILDER_PATH,WORKFLOW
from baseline_rotation_v2 import _signed
from entry_v2 import BASE,CODE,CONFIG,IN,OUT
from recovery_bootstrap_cold_v4 import REQUEST,PROTOCOL,ROOT_PROTOCOL,COMPLETE_PROTOCOL,approval,stage,signed,verify_request,reenrollment_evidence,verify_resume
from recovery_bootstrap_cold_activation_v4 import activate
from recovery_bootstrap_installer_v4 import BASE as IB,UNIT_NAMES,verify_bundle,checked_token,install
from machine_v2 import envelope

from recovery_bootstrap_entry_v4 import current,stable,normal_empty,sources,write_code,clock,folder,codefolder,stagefolder,STAGE_FIELDS
from cold_bootstrap_host_v4 import observe as coldobserve
from cold_bootstrap_evidence_v4 import PROTOCOL as EVIDENCE_PROTOCOL,verify_envelope
def signed_cold(body,root):
    raw=canonical(body)
    return canonical({'payload':raw.decode('ascii'),'signature':base64.b64encode(root.sign(EVIDENCE_PROTOCOL.encode()+b'\n'+raw)).decode('ascii')})
def review(source,site_spki,site_pin,token_envelope):
    oldraw,old,om,h,hc,a,vs,root,bp,bpin=current();require(old.get('recoveryProtocol')=='v3' and not os.path.lexists(IB/'install.intent'),'bootstrap-old-epoch')
    with Journal(BASE/'journal').lock() as j:
        normal_empty(j);require_idle(h);body,nh,newhc,newanchor,st,live,ot,nt=coldobserve(BASE,hc,oldraw,h,a,stable);cold=signed_cold(body,root);verify_envelope(cold,verifier(root),a,sha(oldraw),newanchor['current']);tree,normal,nm,indep,im,units,ev,wf=sources(h,source,om)
        identity=decode(read(IB/'identity-public.json'));ob=read(BASE/'public-baseline.json');b,policy=verify_enrollment(ob,bp,bpin)
        p={**{k:v for k,v in identity.items() if k!='releaseAuthority'},'independentSiteSPKI':site_spki,'independentSiteKeySha256':site_pin,'independentTokenEnvelopeSha256':sha(token_envelope),'oldProfileSha256':sha(oldraw),'parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'previousPriorIdentity':a['current'],'priorIdentity':newanchor['current'],'coldEvidenceSha256':sha(cold),'oldCodeManifestSha256':sha(om),'newCodeManifestSha256':sha(nm),'oldBaselineSha256':sha(ob),'oldBuilderTreeSha':old['builderTreeSha'],'newBuilderTreeSha':tree,'reviewedSourceSha':source,'independentCodeManifestSha256':sha(im),'releaseAuthority':False}
        checked_token(IB,p,token_envelope)
        require(not {p['independentRootKeySha256'],p['independentTransportKeySha256'],site_pin}&{old['siteKeySha256'],pub(root)[1],bpin},'bootstrap-separate-trust')
        n={**old,'recoveryProtocol':'v4-cold-bootstrap','coldEvidenceSha256':sha(cold),'hostProfileSha256':sha(newhc),'parentRootReceiptSha256':a['rootReceiptSha256'],'parentActivationCompleteSha256':a['activationCompleteSha256'],'bootstrapEvidenceSha256':sha(canonical({'physicalEvidenceSha256':st,'unitHashes':{k:sha(v) for k,v in units.items()},'reviewedSourceSha':source,'independentCodeManifestSha256':sha(im)})),'independentCodeManifestSha256':sha(im),'builderTreeSha':tree,'workflowSha256':sha(wf),'evidenceSha256':sha(ev)}
        nr=canonical(n);p['newProfileSha256']=sha(nr);nb=canonical(_signed(ENROLLMENT,{**b,'profileSha256':sha(nr)},key('baseline-signing.der').sign,bp,bpin));p['newBaselineSha256']=sha(nb)
        p['newEvidenceSha256']=reenrollment_evidence(p,st,oldraw,nr,hc,newhc,ob,nb,om,nm,ev,bp,bpin,lambda q,n,m:q['reviewedSourceSha']==source and n['builderTreeSha']==tree and m==nm,slot_reader(nh,live));verify_request(p)
        request=sha(canonical(p));d=folder(request);nc=codefolder(request);require(not os.path.lexists(d) and not os.path.lexists(nc),'bootstrap-review-existing')
        d.mkdir(mode=0o700);sync(BASE);write_code(nc,normal,nm);write_code(d/'independent-code',indep,im);(d/'units').mkdir(mode=0o700)
        for k,v in units.items():exclusive(d/'units'/k,v,0o444)
        for k,v in zip(STAGE_FIELDS,(nr,newhc,ev,nb,om,nm)):exclusive(d/k,v)
        exclusive(d/'review.json',canonical(p));exclusive(d/'token-envelope.bin',token_envelope);exclusive(d/'cold-evidence.json',cold);exclusive(d/'old-cold-topology.json',ot);exclusive(d/'new-cold-topology.json',nt)
        require(coldobserve(BASE,hc,oldraw,h,a,stable)[4]==st,'bootstrap-review-authority-drift')
        return {'reviewRequest':canonical(p).decode('ascii'),'reviewRequestSha256':request,'newBaselineEnvelope':nb.decode('ascii'),'coldEvidenceEnvelope':cold.decode('ascii'),'releaseAuthority':False}
def reviewed(q,p,s,h,oldraw,old,om,hc,a,bp,bpin):
    d=folder(q);require(sha(read(d/'review.json'))==q and decode(read(d/'review.json'))=={k:p[k] for k in REQUEST},'bootstrap-reviewed-request')
    tree,normal,nm,indep,im,units,ev,wf=sources(h,p['reviewedSourceSha'],om)
    nr=decode(s['new-profile.json']);require(tree==p['newBuilderTreeSha'] and nm==s['new-manifest.json'] and im and sha(im)==p['independentCodeManifestSha256'] and ev==s['new-evidence.py'] and sha(wf)==nr['workflowSha256'],'bootstrap-source-pins')
    manifest(nm,codefolder(q),0);verify_bundle(d/'independent-code',sha(im))
    require(all(read(d/'units'/k,0o444,16384)==v for k,v in units.items()),'bootstrap-unit-reviewed-source')
    checked_token(IB,p,read(d/'token-envelope.bin',limit=4096));body,nh,newhc,newanchor,st,live,ot,nt=coldobserve(BASE,hc,oldraw,h,a,stable);cold=read(d/'cold-evidence.json');require(sha(cold)==p['coldEvidenceSha256'] and verify_envelope(cold,verifier(key('root-signing.der')),a,sha(oldraw),newanchor['current'])==body and p['previousPriorIdentity']==a['current'] and p['priorIdentity']==newanchor['current'] and newhc==s['new-host-profile.json'] and ot==read(d/'old-cold-topology.json') and nt==read(d/'new-cold-topology.json'),'cold-bootstrap-reviewed-evidence')
    require(nr['bootstrapEvidenceSha256']==sha(canonical({'physicalEvidenceSha256':st,'unitHashes':{k:sha(v) for k,v in units.items()},'reviewedSourceSha':p['reviewedSourceSha'],'independentCodeManifestSha256':sha(im)})),'bootstrap-unit-evidence')
    return reenrollment_evidence(p,st,oldraw,s['new-profile.json'],hc,s['new-host-profile.json'],read(BASE/'public-baseline.json'),s['new-baseline.json'],om,nm,ev,bp,bpin,lambda q,n,m:q['reviewedSourceSha']==p['reviewedSourceSha'] and n['builderTreeSha']==tree and m==nm,slot_reader(nh,live)),units
def adjudicate(q,approval_sha):
    d=folder(q);raw=read(d/'owner-approval.json');require(sha(raw)==approval_sha,'bootstrap-approval-pin');oldraw,old,om,h,hc,a,vs,root,bp,bpin=current();p=approval(raw,vs,clock());s={n:read(d/n,limit=1024*1024) for n in STAGE_FIELDS}
    require(reviewed(q,p,s,h,oldraw,old,om,hc,a,bp,bpin)[0]==p['newEvidenceSha256'],'bootstrap-review-proven')
    # Only explicit owner approval authorizes stopping the otherwise healthy
    # normal deploy timers; never stop controller or runtime services.
    with Journal(BASE/'journal').lock() as j:
        normal_empty(j);claimed=clock();require(p['approvedAt']<=claimed<p['expiresAt'],'bootstrap-pause-expired')
        exclusive(d/'bootstrap-pause.intent',canonical({'ticket':p['ticket'],'approvalSha256':sha(raw),'claimedAt':claimed,'oldProfileSha256':p['oldProfileSha256'],'priorIdentity':p['priorIdentity'],'normalTimers':list(TIMERS),'releaseAuthority':False}))
    require_idle(h) # storage recovery already explicitly paused these timers
    for _ in range(60):
        try:require_idle(h);break
        except Exception:time.sleep(1)
    require_idle(h)
    with Journal(BASE/'journal').lock() as j:normal_empty(j)
    t=stagefolder(p['ticket']);require(not os.path.lexists(t),'bootstrap-stage-existing')
    result=stage(Journal(BASE/'journal'),raw,vs,lambda p:coldobserve(BASE,hc,oldraw,h,a,stable)[4],lambda p,st:reviewed(q,p,s,h,oldraw,old,om,hc,a,bp,bpin)[0],clock,root.sign,verifier(root))
    t.mkdir(mode=0o700);sync(BASE)
    for n,b in {**s,'owner-approval.json':raw,'root-receipt.json':result,**{n:read(d/n) for n in ('cold-evidence.json','old-cold-topology.json','new-cold-topology.json')}}.items():exclusive(t/n,b)
    return emit(p['ticket'],'stage')
def activate_review(ticket,ack_sha):
    t=stagefolder(ticket);s=stage_files(t,0);ack=read(t/'owner-activation-ack.json');require(sha(ack)==ack_sha,'bootstrap-activation-pin')
    oldraw,old,om,h,hc,a,vs,root,bp,bpin=current();p=signed(s['owner-approval.json'],PROTOCOL,vs);q=sha(canonical({k:p[k] for k in REQUEST}))
    require_idle(h);digest,units=reviewed(q,p,s,h,oldraw,old,om,hc,a,bp,bpin);require(digest==p['newEvidenceSha256'],'bootstrap-review-drift')
    d=folder(q);token=read(d/'token-envelope.bin',limit=4096);rspki,rpin=pub(root)
    def staged_cold():return all(read(t/n)==read(d/n) for n in ('cold-evidence.json','old-cold-topology.json','new-cold-topology.json'))
    require(staged_cold(),'cold-bootstrap-stage-reviewed-files')
    def new_ready(s,r,archive):
        np=decode(s['new-profile.json']);nh=module_from(BASE/'admitted_host_v2.py',np['evidenceSha256'],'bootstrap_new_host').Host(BASE,np,decode(s['new-host-profile.json']))
        return stable(nh,{**a,'current':p['priorIdentity']})[0]
    activate(t,Journal(BASE/'journal'),base=BASE,code=CODE,config=CONFIG,new_code=codefolder(q),inbox=IN,outbox=OUT,transport_uid=pwd.getpwnam('odisseu-release-v2-transport').pw_uid,ack_raw=ack,verify_site=vs,verify_root=verifier(root),sign_root=root.sign,verify_staged=lambda *args:staged_cold() and reviewed(q,p,s,h,oldraw,old,om,hc,a,bp,bpin)[0]==p['newEvidenceSha256'],verify_authority=lambda:coldobserve(BASE,hc,oldraw,h,a,stable)[4],verify_new=new_ready,install_independent=lambda p,r:install(p,r,base=IB,staged_code=d/'independent-code',staged_units=d/'units',token_envelope=token,normal_root_spki=rspki,normal_root_pin=rpin,unit_hashes={k:sha(v) for k,v in units.items()},root_envelope_sha=sha(s['root-receipt.json'])),quiescent=lambda:require_idle(h),clock=clock)
    return emit(ticket,'complete')
def emit(ticket,phase):
    t=stagefolder(ticket);root=key('root-signing.der');vr=verifier(root)
    if phase=='stage':
        raw=read(t/'root-receipt.json');r=signed(raw,ROOT_PROTOCOL,vr);nb=read(t/'new-baseline.json');require(r['ticket']==ticket and r['newBaselineSha256']==sha(nb),'bootstrap-stage-resend')
        return envelope('release/recovery-bootstrap-v4-cold-stage',{'kind':'root-recovery-bootstrap-stage-v4-cold','receiptEnvelope':raw.decode('ascii'),'newBaselineEnvelope':nb.decode('ascii'),'coldEvidenceEnvelope':read(t/'cold-evidence.json').decode('ascii')},root,clock())
    require(phase=='complete','bootstrap-phase')
    raw=read(t/'activation.complete');r=signed(raw,COMPLETE_PROTOCOL,vr);require(r['ticket']==ticket and r['releaseAuthority'] is False,'bootstrap-complete-resend')
    return envelope('release/recovery-bootstrap-v4-cold-complete',{'kind':'root-recovery-bootstrap-complete-v4-cold','completionEnvelope':raw.decode('ascii')},root,clock())
def resume(ticket,resume_raw):
    t=stagefolder(ticket);s=stage_files(t,0);c=read(t/'activation.complete');ack=read(t/'site-activation-ack.json');oldraw,old,om,h,hc,a,vs,root,bp,bpin=current()
    p=verify_resume(resume_raw,vs,c,verifier(root),ack,s['root-receipt.json'],s['owner-approval.json'],s['new-baseline.json'],s['new-manifest.json'],clock())
    require(p['ticket']==ticket and sha(oldraw)==p['newProfileSha256'] and sha(om)==p['newCodeManifestSha256'] and a['rootReceiptSha256']==p['rootReceiptSha256'] and a['activationCompleteSha256']==p['activationCompleteSha256'],'bootstrap-resume-current')
    from recovery_bootstrap_installer_v4 import CODE as IC,CONFIG as IP
    verify_bundle(IC,p['independentCodeManifestSha256'])
    e=decode(read(IB/'enrollment.json'));cfg=decode(read(IP/'transport-profile.json',0o444));i=decode(read(IB/'install.complete'))
    require(e['profileSha256']==cfg['profileSha256']==i['profileSha256']==p['newProfileSha256'] and e['parentRootReceiptSha256']==p['rootReceiptSha256'] and e['codeManifestSha256']==cfg['codeManifestSha256']==i['independentCodeManifestSha256']==p['independentCodeManifestSha256'] and e['normalCodeManifestSha256']==p['newCodeManifestSha256'],'bootstrap-resume-independent')
    from independent_epoch_journal_v1 import open_epoch
    open_epoch(IB,p['newProfileSha256'],p['rootReceiptSha256'],p['independentCodeManifestSha256'])
    require_idle(h);stable(h,a)
    # Unit files are exact immutable reviewed bytes, not merely matching
    # service names. Normal service ExecStart/user remains bound to the
    # original fixed root and unprivileged transport executables.
    from recovery_bootstrap_installer_v4 import UNITS,IN as II,OUT as IO
    from systemd_executor_guard_v1 import static_unit
    ap=signed(s['owner-approval.json'],PROTOCOL,vs);d=folder(sha(canonical({k:ap[k] for k in REQUEST})))
    for name in UNIT_NAMES:
        expected=read(d/'units'/name,0o444,16384)
        require(read(UNITS/name,0o644,16384)==expected,'bootstrap-resume-unit-bytes')
        row=static_unit(name,UNITS/name,runner=h.call)
        require(row['FragmentPath']==str(UNITS/name) and row['DropInPaths']=='' and (row['ActiveState'],row['SubState']) in {('inactive','dead'),('failed','failed')},'bootstrap-independent-unit-state')
        if name.endswith('.service'):
            role='root' if name.endswith('-root.service') else 'transport'
            require(row['MainPID']=='0' and row['ExecStartPre']==row['ExecStartPost']=='' and row['ExecStart'].count('argv[]=')==1 and re.search(r'argv\[\]=/usr/bin/python3 -I -B /opt/odisseu-independent-recovery-code-v1/independent_recovery_entry_v1.py '+role+r' ;',row['ExecStart']) and row['User']==('root' if role=='root' else 'odisseu-recovery-v1-transport'),'bootstrap-independent-unit-command')
        else:require(row['ActiveState']=='inactive' and row['Unit']==name.removesuffix('.timer')+'.service','bootstrap-independent-timer-target')
    require(not any(II.iterdir()) and not any(IO.iterdir()),'bootstrap-independent-mailbox')
    for name,target in zip(TIMERS,SERVICES):
        row=static_unit(name,UNITS/name,runner=h.call)
        require(row['Unit']==target and row['DropInPaths']=='' and row['ActiveState']=='inactive','bootstrap-resume-normal-timer')
    for name,role in zip(SERVICES,('root','transport')):
        row=static_unit(name,UNITS/name,runner=h.call)
        require(row['DropInPaths']==row['ExecStartPre']==row['ExecStartPost']=='' and row['ExecStart'].count('argv[]=')==1 and re.search(r'argv\[\]=/usr/bin/python3 -I -B /opt/odisseu-contabo-release-code-v2/entry_v2.py '+role+r' ;',row['ExecStart']) and (row['User'] in ('','root') if role=='root' else row['User']=='odisseu-release-v2-transport'),'bootstrap-resume-normal-unit')
    require(not any(IN.iterdir()) and not any(OUT.iterdir()),'bootstrap-resume-mailbox')
    with Journal(BASE/'journal').lock() as j:normal_empty(j)
    require(not os.path.lexists(t/'resume.intent'),'bootstrap-resume-existing')
    exclusive(t/'resume.intent',canonical({'permissionSha256':sha(resume_raw),'claimedAt':clock(),'releaseAuthority':False}))
    require(clock()<p['expiresAt'],'bootstrap-resume-expired')
    exact_timers=(*TIMERS,*[n for n in UNIT_NAMES if n.endswith('.timer')])
    subprocess.run(['/usr/bin/systemctl','enable','--now',*exact_timers],check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for n in exact_timers:require(h.call(['/usr/bin/systemctl','is-active',n]).strip()==b'active','bootstrap-timer-active')
    stable(h,a);exclusive(t/'resume.complete',canonical({'permissionSha256':sha(resume_raw),'timers':list(exact_timers),'releaseAuthority':False}));return True

def main():
    import argparse,sys
    require(os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode,'bootstrap-root-entry')
    a=argparse.ArgumentParser();a.add_argument('phase',choices=('identity','review','stage','activate','emit-stage','emit-complete','resume'));a.add_argument('pin',nargs='?');a.add_argument('digest',nargs='?');args=a.parse_args()
    if args.phase=='identity':
        require(args.pin is None and args.digest is None,'bootstrap-identity-args')
        from recovery_bootstrap_installer_v4 import prepare_identity
        result=prepare_identity()
    elif args.phase=='review':
        require(matches(HEX40,args.pin) and args.digest is None,'bootstrap-review-args')
        # Separately staged public Site key + opaque RSA envelope only.
        site=decode(read(IB/'site-public.json'));require(set(site)=={'siteSPKI','sitePin'},'bootstrap-site-public')
        result=review(args.pin,site['siteSPKI'],site['sitePin'],read(IB/'site-token-envelope.bin',limit=4096))
    elif args.phase=='stage':
        require(matches(HEX64,args.pin) and matches(HEX64,args.digest),'bootstrap-stage-args');result=adjudicate(args.pin,args.digest)
    elif args.phase=='activate':
        require(matches(TICKET,args.pin) and matches(HEX64,args.digest),'bootstrap-activate-args');result=activate_review(args.pin,args.digest)
    elif args.phase.startswith('emit-'):
        require(matches(TICKET,args.pin) and args.digest is None,'bootstrap-emit-args');result=emit(args.pin,args.phase.removeprefix('emit-'))
    else:
        require(matches(TICKET,args.pin) and matches(HEX64,args.digest),'bootstrap-resume-args');m=read(stagefolder(args.pin)/'site-resume.json');require(sha(m)==args.digest,'bootstrap-resume-payload');result=resume(args.pin,m)
    print(result.decode('ascii') if isinstance(result,bytes) else canonical(result).decode('ascii'),flush=True)

if __name__=='__main__':
    main()

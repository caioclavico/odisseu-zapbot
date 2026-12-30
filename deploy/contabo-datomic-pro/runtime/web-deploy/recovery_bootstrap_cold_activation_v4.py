"""One-time healthy bootstrap archive + normal executor switch. Independent
service installer callback is fixed by reviewed root package; runtime untouched."""
import base64,os,pathlib
from plan_contract import canonical,decode,require,sha
from candidate_builder import exclusive,sync
from preparation_bridge import directory
from phase_journal import Journal
from prior_restore_activation_v2 import exact,manifest,inventory,replace,EPOCH_DIRS,EPOCH_FILES,stage_files
from recovery_bootstrap_cold_v4 import verify_ack,signed,PROTOCOL,ROOT_PROTOCOL,COMPLETE_PROTOCOL

def activate(stage,journal,*,base,code,config,new_code,inbox,outbox,transport_uid,ack_raw,verify_site,verify_root,sign_root,verify_staged,verify_authority,verify_new,install_independent,quiescent,clock,owner_uid=0):
    stage,base,code,config,new_code,inbox,outbox=map(pathlib.Path,(stage,base,code,config,new_code,inbox,outbox))
    require(type(journal) is Journal and journal.path==base/'journal','bootstrap-activate-journal')
    for p,u,m in ((base,owner_uid,0o700),(code,owner_uid,0o755),(new_code,owner_uid,0o755),(config,owner_uid,0o755),(inbox,transport_uid,0o700),(outbox,owner_uid,0o755)):directory(p,u,m)
    s=stage_files(stage,owner_uid);now=clock();a=verify_ack(ack_raw,verify_site,s['root-receipt.json'],verify_root,s['owner-approval.json'],now,s['new-baseline.json'],s['new-manifest.json'])
    r=signed(s['root-receipt.json'],ROOT_PROTOCOL,verify_root);p=signed(s['owner-approval.json'],PROTOCOL,verify_site)
    cold=exact(stage/'cold-evidence.json',owner_uid,0o400,131072);require(sha(cold)==p['coldEvidenceSha256'],'cold-bootstrap-stage-evidence')
    from cold_bootstrap_evidence_v4 import verify_envelope,topology_transition
    parent={'profileSha256':p['oldProfileSha256'],'rootReceiptSha256':p['parentRootReceiptSha256'],'activationCompleteSha256':p['parentActivationCompleteSha256'],'current':p['previousPriorIdentity']}
    evidence=verify_envelope(cold,verify_root,parent,p['oldProfileSha256'],p['priorIdentity'])
    ot=decode(exact(stage/'old-cold-topology.json',owner_uid,0o400,131072));nt=decode(exact(stage/'new-cold-topology.json',owner_uid,0o400,131072))
    require(all(evidence[k]==v for k,v in topology_transition(ot,nt,p['previousPriorIdentity'],p['priorIdentity']).items()),'cold-bootstrap-stage-topology')
    require(stage==base/('prior-recovery-stage-'+a['ticket']) and sha(s['new-profile.json'])==a['newProfileSha256'] and sha(s['new-host-profile.json'])==decode(s['new-profile.json'])['hostProfileSha256'] and sha(s['new-evidence.py'])==decode(s['new-profile.json'])['evidenceSha256'],'bootstrap-stage-pins')
    require(code.parent==new_code.parent and base.stat().st_dev==code.stat().st_dev==stage.stat().st_dev and not any(os.path.lexists(stage/n) for n in ('activation.intent','activation.complete','old-epoch')),'bootstrap-activate-attempt-preserved')
    archive=stage/'old-epoch';oldin=inbox.with_name(inbox.name+'-retired-'+a['ticket']);oldout=outbox.with_name(outbox.name+'-retired-'+a['ticket'])
    require(not os.path.lexists(oldin) and not os.path.lexists(oldout),'bootstrap-old-mailbox')
    oldtrans=canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':p['oldProfileSha256'],'codeManifestSha256':p['oldCodeManifestSha256']})
    newtrans=canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':p['newProfileSha256'],'codeManifestSha256':p['newCodeManifestSha256']})
    with journal.lock() as j:
        name='bootstrap-'+a['ticket']
        require({f.name for f in j.path.iterdir()}=={'lock',name+'-intent.json',name+'-terminal.json'} and quiescent() is True,'bootstrap-activation-epoch')
        term=j._checked(name+'-terminal.json');require(term['envelope'].encode('ascii')==s['root-receipt.json'] and term['envelopeSha256']==a['rootReceiptSha256'],'bootstrap-root-terminal')
        require(sha(exact(base/'profile.json',owner_uid,0o400))==p['oldProfileSha256'] and sha(exact(base/'public-baseline.json',owner_uid,0o400))==p['oldBaselineSha256'] and exact(config/'transport-profile.json',owner_uid,0o444)==oldtrans and manifest(s['old-manifest.json'],code,owner_uid) and manifest(s['new-manifest.json'],new_code,owner_uid),'bootstrap-activate-old')
        dirs=tuple(n for n in EPOCH_DIRS if not (n=='recovery-code' and not os.path.lexists(base/n)))
        old_inventory={}
        for n in dirs:
            directory(base/n,owner_uid,0o700);old_inventory[n]=inventory(base/n,owner_uid)
            if n in ('candidates','transactions','plans','terminal','baseline-rotations'):require(not any((base/n).iterdir()),'bootstrap-nonempty-normal-history')
        old_inventory['code']=inventory(code,owner_uid)
        files=EPOCH_FILES+('prior-recovery.json',)
        for n in files:exact(base/n,owner_uid,0o400,1024*1024)
        require(not any(inbox.iterdir()) and all(f.name in ('release-heartbeat.json','release-recovered-genesis-v2.json','release-recovered-genesis-v3.json') and f.is_file() and not f.is_symlink() for f in outbox.iterdir()) and verify_staged(p,s,r) is True and verify_authority()==r['physicalEvidenceSha256'] and quiescent() is True,'bootstrap-activate-proof')
        claimed=clock();require(now<=claimed<a['expiresAt'],'bootstrap-activate-expired')
        exclusive(stage/'activation.intent',canonical({'ticket':a['ticket'],'claimedAt':claimed,'rootReceiptSha256':a['rootReceiptSha256'],'ackSha256':sha(ack_raw),'releaseAuthority':False}))
        exclusive(stage/'site-activation-ack.json',ack_raw)
        require(quiescent() is True and verify_authority()==r['physicalEvidenceSha256'],'bootstrap-activate-drift')
        archive.mkdir(mode=0o700);sync(stage)
        for n in files+dirs:os.rename(base/n,archive/n);sync(base);sync(archive)
        os.rename(code,archive/'code');sync(code.parent);sync(archive);exclusive(archive/'transport-profile.json',oldtrans)
        os.rename(inbox,oldin);sync(inbox.parent);os.rename(outbox,oldout);sync(outbox.parent)
        for q,u,m in ((inbox,transport_uid,0o700),(outbox,owner_uid,0o755)):q.mkdir(mode=m);os.chown(q,u,-1);os.chmod(q,m);sync(q.parent)
        for n in EPOCH_DIRS:
            if n!='recovery-code':(base/n).mkdir(mode=0o700)
        sync(base);os.rename(new_code,code);sync(code.parent)
        for n,source in (('profile.json','new-profile.json'),('host-profile.json','new-host-profile.json'),('admitted_host_v2.py','new-evidence.py'),('public-baseline.json','new-baseline.json')):exclusive(base/n,s[source])
        require(all(inventory(archive/n,owner_uid)==d for n,d in old_inventory.items()),'bootstrap-archive-drift')
        archive_sha=inventory(archive,owner_uid)
        require(quiescent() is True and verify_new(s,r,archive)==r['physicalEvidenceSha256'] and manifest(s['new-manifest.json'],code,owner_uid),'bootstrap-new-authority')
        require(install_independent(p,r) is True,'bootstrap-independent-install')
        c={'protocol':COMPLETE_PROTOCOL,'kind':'root-recovery-bootstrap-activated-v4-cold-no-release','ticket':a['ticket'],'rootReceiptSha256':a['rootReceiptSha256'],'ackSha256':sha(ack_raw),'oldProfileSha256':a['oldProfileSha256'],'newProfileSha256':a['newProfileSha256'],'newCodeManifestSha256':a['newCodeManifestSha256'],'newBaselineSha256':a['newBaselineSha256'],'newBuilderTreeSha':a['newBuilderTreeSha'],'independentCodeManifestSha256':a['independentCodeManifestSha256'],'oldEpochArchiveSha256':archive_sha,'claimedAt':claimed,'releaseAuthority':False}
        b=canonical(c);env=canonical({'payload':b.decode('ascii'),'signature':base64.b64encode(sign_root(COMPLETE_PROTOCOL.encode()+b'\n'+b)).decode('ascii')});require(signed(env,COMPLETE_PROTOCOL,verify_root)==c,'bootstrap-complete-signature')
        exclusive(base/'prior-recovery.json',canonical({'approvalEnvelope':s['owner-approval.json'].decode('ascii'),'rootReceiptEnvelope':s['root-receipt.json'].decode('ascii'),'ackEnvelope':ack_raw.decode('ascii'),'completionEnvelope':env.decode('ascii'),'archiveName':str(archive),'releaseAuthority':False}))
        replace(config/'transport-profile.json',newtrans,0o444,owner_uid,a['ticket'])
        require(quiescent() is True,'bootstrap-post-switch-not-idle')
        exclusive(stage/'activation.complete',env);sync(base);sync(stage);return env

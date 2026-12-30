"""Healthy checkpoint archive and same-code profile switch. No physical writes, no key rotation, no candidate release."""
import base64,os,pathlib
from plan_contract import canonical,decode,require,sha
from candidate_builder import exclusive,sync
from preparation_bridge import directory
from phase_journal import Journal
from prior_restore_activation_v2 import exact,manifest,inventory,replace,EPOCH_DIRS,EPOCH_FILES,stage_files
from healthy_checkpoint_v5 import verify_ack,signed,PROTOCOL,ROOT_PROTOCOL,COMPLETE_PROTOCOL,history_digest

def activate(stage,journal,*,base,code,config,new_code,inbox,outbox,transport_uid,ack_raw,verify_site,verify_root,sign_root,verify_staged,verify_authority,verify_new,history,quiescent,clock,owner_uid=0):
    stage,base,code,config,new_code,inbox,outbox=map(pathlib.Path,(stage,base,code,config,new_code,inbox,outbox))
    require(type(journal) is Journal and journal.path==base/'journal','checkpoint-activate-journal')
    for p,u,m in ((base,owner_uid,0o700),(code,owner_uid,0o755),(new_code,owner_uid,0o755),(config,owner_uid,0o755),(inbox,transport_uid,0o700),(outbox,owner_uid,0o755)):directory(p,u,m)
    s=stage_files(stage,owner_uid);now=clock();a=verify_ack(ack_raw,verify_site,s['root-receipt.json'],verify_root,s['owner-approval.json'],now,s['new-baseline.json'],s['new-manifest.json'])
    r=signed(s['root-receipt.json'],ROOT_PROTOCOL,verify_root);p=signed(s['owner-approval.json'],PROTOCOL,verify_site)
    require(stage==base/('prior-recovery-stage-'+a['ticket']) and sha(s['new-profile.json'])==a['newProfileSha256'] and sha(s['new-host-profile.json'])==decode(s['new-profile.json'])['hostProfileSha256'] and sha(s['new-evidence.py'])==decode(s['new-profile.json'])['evidenceSha256'],'checkpoint-stage-pins')
    require(code.parent==new_code.parent and base.stat().st_dev==code.stat().st_dev==stage.stat().st_dev and not any(os.path.lexists(stage/n) for n in ('activation.intent','activation.complete','old-epoch')),'checkpoint-activate-attempt-preserved')
    archive=stage/'old-epoch';oldin=inbox.with_name(inbox.name+'-retired-'+a['ticket']);oldout=outbox.with_name(outbox.name+'-retired-'+a['ticket'])
    require(not os.path.lexists(oldin) and not os.path.lexists(oldout),'checkpoint-old-mailbox')
    oldtrans=canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':p['oldProfileSha256'],'codeManifestSha256':p['normalCodeManifestSha256']})
    newtrans=canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':p['newProfileSha256'],'codeManifestSha256':p['normalCodeManifestSha256']})
    with journal.lock() as j:
        name='healthy-checkpoint-'+a['ticket']
        require(not any(os.path.lexists(j.path/n) for n in ('active.json','candidate-pipeline-active.json')) and quiescent() is True and history_digest(history)==p['ancestorEvidenceSha256'],'checkpoint-activation-epoch')
        term=j._checked(name+'-terminal.json');require(term['envelope'].encode('ascii')==s['root-receipt.json'] and term['envelopeSha256']==a['rootReceiptSha256'],'checkpoint-root-terminal')
        require(sha(exact(base/'profile.json',owner_uid,0o400))==p['oldProfileSha256'] and sha(exact(base/'public-baseline.json',owner_uid,0o400))==p['oldBaselineSeedSha256'] and exact(config/'transport-profile.json',owner_uid,0o444)==oldtrans and manifest(s['old-manifest.json'],code,owner_uid) and manifest(s['new-manifest.json'],new_code,owner_uid),'checkpoint-activate-old')
        dirs=tuple(n for n in EPOCH_DIRS if not (n=='recovery-code' and not os.path.lexists(base/n)))
        old_inventory={}
        for n in dirs:
            directory(base/n,owner_uid,0o700);old_inventory[n]=inventory(base/n,owner_uid)
        old_inventory['code']=inventory(code,owner_uid)
        files=EPOCH_FILES+('prior-recovery.json',)
        for n in files:exact(base/n,owner_uid,0o400,1024*1024)
        require(not any(inbox.iterdir()) and all(f.name in ('release-heartbeat.json','release-recovered-genesis-v2.json','release-recovered-genesis-v3.json','release-recovered-genesis-v4.json','release-recovery-bootstrap-genesis-v4.json','release-recovery-bootstrap-genesis-v4-cold.json','release-recovered-genesis-v5.json','release-runtime-incident-genesis-v1.json','release-baseline.json','release-receipt.json','release-progress.json','release-readiness.json','prepare-receipt.json','prepare-progress.json','proofs-progress.json','proofs-receipt.json') and f.is_file() and not f.is_symlink() for f in outbox.iterdir()) and verify_staged(p,s,r) is True and verify_authority()==r['physicalEvidenceSha256'] and quiescent() is True,'checkpoint-activate-proof')
        claimed=clock();require(now<=claimed<a['expiresAt'],'checkpoint-activate-expired')
        exclusive(stage/'activation.intent',canonical({'ticket':a['ticket'],'claimedAt':claimed,'rootReceiptSha256':a['rootReceiptSha256'],'ackSha256':sha(ack_raw),'releaseAuthority':False}))
        exclusive(stage/'site-activation-ack.json',ack_raw)
        require(quiescent() is True and verify_authority()==r['physicalEvidenceSha256'],'checkpoint-activate-drift')
        archive.mkdir(mode=0o700);sync(stage)
        for n in files+dirs:os.rename(base/n,archive/n);sync(base);sync(archive)
        os.rename(code,archive/'code');sync(code.parent);sync(archive);exclusive(archive/'transport-profile.json',oldtrans)
        os.rename(inbox,oldin);sync(inbox.parent);os.rename(outbox,oldout);sync(outbox.parent)
        for q,u,m in ((inbox,transport_uid,0o700),(outbox,owner_uid,0o755)):q.mkdir(mode=m);os.chown(q,u,-1);os.chmod(q,m);sync(q.parent)
        for n in EPOCH_DIRS:
            if n!='recovery-code':(base/n).mkdir(mode=0o700)
        sync(base);os.rename(new_code,code);sync(code.parent)
        for n,source in (('profile.json','new-profile.json'),('host-profile.json','new-host-profile.json'),('admitted_host_v2.py','new-evidence.py'),('public-baseline.json','new-baseline.json')):exclusive(base/n,s[source])
        require(all(inventory(archive/n,owner_uid)==d for n,d in old_inventory.items()),'checkpoint-archive-drift')
        archive_sha=inventory(archive,owner_uid)
        require(quiescent() is True and verify_new(s,r,archive)==r['physicalEvidenceSha256'] and manifest(s['new-manifest.json'],code,owner_uid),'checkpoint-new-authority')
        exclusive(stage/'ancestor-history.json',canonical(history))
        c={'protocol':COMPLETE_PROTOCOL,'kind':'root-healthy-checkpoint-activated-v5-no-release','ticket':a['ticket'],'rootReceiptSha256':a['rootReceiptSha256'],'ackSha256':sha(ack_raw),'oldProfileSha256':a['oldProfileSha256'],'newProfileSha256':a['newProfileSha256'],'normalCodeManifestSha256':a['normalCodeManifestSha256'],'newBaselineSha256':a['newBaselineSha256'],'builderTreeSha':a['builderTreeSha'],'ancestorEvidenceSha256':a['ancestorEvidenceSha256'],'independentCodeManifestSha256':a['independentCodeManifestSha256'],'oldEpochArchiveSha256':archive_sha,'claimedAt':claimed,'releaseAuthority':False}
        b=canonical(c);env=canonical({'payload':b.decode('ascii'),'signature':base64.b64encode(sign_root(COMPLETE_PROTOCOL.encode()+b'\n'+b)).decode('ascii')});require(signed(env,COMPLETE_PROTOCOL,verify_root)==c,'checkpoint-complete-signature')
        exclusive(base/'prior-recovery.json',canonical({'approvalEnvelope':s['owner-approval.json'].decode('ascii'),'rootReceiptEnvelope':s['root-receipt.json'].decode('ascii'),'ackEnvelope':ack_raw.decode('ascii'),'completionEnvelope':env.decode('ascii'),'archiveName':str(archive),'releaseAuthority':False}))
        replace(config/'transport-profile.json',newtrans,0o444,owner_uid,a['ticket'])
        require(quiescent() is True,'checkpoint-post-switch-not-idle')
        exclusive(stage/'activation.complete',env);sync(base);sync(stage);return env

"""Epoch-only activation of an already READY coherent same-holder runtime.
Archives both reviewed code/config histories, retains independent journals
and keys, no service start/stop, no runtime mutation, no candidate release.
"""
import os,pathlib
from plan_contract import canonical,decode,require,sha
from candidate_builder import exclusive,sync
from preparation_bridge import directory
from prior_restore_activation_v2 import exact,manifest,inventory,replace,stage_files,EPOCH_DIRS,EPOCH_FILES
from recovery_bootstrap_installer_v4 import verify_bundle
from independent_epoch_journal_v1 import new_epoch
from coherent_frozen_repair_transition_v1 import ack,ready,sign,COMPLETE,ACTIVATION_PINS
from prior_restore_reconciliation_v2 import signed

from machine_v2 import NORMAL_OUTBOX_FILES as NORMAL_OUT

def activate(stage,j,ij,*,base,code,config,new_code,inbox,outbox,transport_uid,ibase,icode,iconfig,new_icode,ii,io,independent_uid,ack_raw,verify_site,verify_root,sign_root,verify_current,verify_staged,verify_new,quiet,key_digest,clock,uid=0):
    stage,base,code,config,new_code,inbox,outbox,ibase,icode,iconfig,new_icode,ii,io=map(pathlib.Path,(stage,base,code,config,new_code,inbox,outbox,ibase,icode,iconfig,new_icode,ii,io));s=stage_files(stage,uid)
    evraw=exact(stage/'frozen-evidence.json',uid,0o400);review=decode(exact(stage/'review.json',uid,0o400))
    pr=exact(stage/'prepared-receipt.json',uid,0o400);sr=exact(stage/'start-approval.json',uid,0o400)
    r=ready(s['root-receipt.json'],verify_root,pr,s['owner-approval.json'],verify_site,evraw,review,sr);now=clock()
    a=ack(ack_raw,verify_site,s['root-receipt.json'],r,now);r={**r,'oldProfileSha256':r['profileSha256'],'oldIndependentCodeManifestSha256':r['independentCodeManifestSha256']}
    require(j.path==base/'journal' and ij.path==ibase/'journals'/r['oldProfileSha256'] and stage==base/('prior-recovery-stage-'+r['ticket']) and not any(os.path.lexists(stage/n) for n in ('activation.intent','activation.complete','old-epoch','old-independent')),'coherent-activate-stage')
    require(sha(s['new-profile.json'])==r['newProfileSha256'] and sha(s['new-baseline.json'])==r['newBaselineSha256'] and sha(s['new-manifest.json'])==r['newNormalCodeManifestSha256'] and sha(s['old-manifest.json'])==r['oldNormalCodeManifestSha256'] and sha(s['new-host-profile.json'])==r['newHostProfileSha256'] and sha(s['new-evidence.py'])==r['newEvidenceCodeSha256'],'coherent-activate-staged')
    oldim=exact(icode/'manifest.json',uid,0o444);newim=exact(new_icode/'manifest.json',uid,0o444);require(sha(oldim)==r['oldIndependentCodeManifestSha256'] and sha(newim)==r['newIndependentCodeManifestSha256'],'coherent-activate-independent-manifests')
    # Exact paths, owners, old and new code manifests before any rename.
    for p,u,m in ((base,uid,0o700),(code,uid,0o755),(new_code,uid,0o755),(config,uid,0o755),(inbox,transport_uid,0o700),(outbox,uid,0o755),(ibase,uid,0o700),(icode,uid,0o755),(new_icode,uid,0o755),(iconfig,uid,0o755),(ii,independent_uid,0o700),(io,uid,0o755)):directory(p,u,m)
    require(manifest(s['old-manifest.json'],code,uid) and manifest(s['new-manifest.json'],new_code,uid),'coherent-activate-normal-code');require(verify_bundle(icode,sha(oldim),uid=uid) and verify_bundle(new_icode,sha(newim),uid=uid),'coherent-activate-independent-code')
    oldtrans=exact(config/'transport-profile.json',uid,0o444);oldt=decode(oldtrans);require(oldt=={'protocol':'odisseu-contabo-service-v2','profileSha256':r['oldProfileSha256'],'codeManifestSha256':r['oldNormalCodeManifestSha256']},'coherent-activate-old-normal-config')
    olde=exact(ibase/'enrollment.json',uid,0o400);oldit=exact(iconfig/'transport-profile.json',uid,0o444);e=decode(olde);it=decode(oldit)
    require(e['profileSha256']==it['profileSha256']==r['oldProfileSha256'] and e['parentRootReceiptSha256']==r['parentRootReceiptSha256'] and e['normalCodeManifestSha256']==r['oldNormalCodeManifestSha256'] and e['codeManifestSha256']==it['codeManifestSha256']==r['oldIndependentCodeManifestSha256'] and e['mode']==it['mode']=='full-recovery','coherent-activate-old-independent-config')
    require(key_digest()==r['unchangedKeysSha256'] and sha(exact(base/'profile.json',uid,0o400))==r['oldProfileSha256'] and sha(exact(base/'public-baseline.json',uid,0o400))==r['oldBaselineSha256'],'coherent-activate-old-pins')
    arc=stage/'old-epoch';iarc=stage/'old-independent';dirs=tuple(n for n in EPOCH_DIRS if n!='recovery-code' or os.path.lexists(base/n));files=EPOCH_FILES+('prior-recovery.json',)
    require(code.parent==new_code.parent and icode.parent==new_icode.parent and base.stat().st_dev==stage.stat().st_dev==code.stat().st_dev==icode.stat().st_dev,'coherent-activate-filesystem')
    destinations=[(p,p.with_name(p.name+'-retired-'+r['ticket'])) for p in (inbox,outbox,ii,io)];require(not any(os.path.lexists(q) for p,q in destinations),'coherent-activate-mailbox-archive')
    with j.lock(),ij.lock():
        require(sha(canonical(j._checked('active.json')))==r['failedReleaseSha256'] and sha(canonical(j._checked('candidate-pipeline-active.json')))==r['candidateProofSha256'] and not os.path.lexists(j.path/(r['failedReleaseTicket']+'-complete.json')),'coherent-activate-original-failure')
        name='coherent-frozen-repair-'+r['ticket'];term=j._checked(name+'-ready.json');require(term['envelope'].encode('ascii')==s['root-receipt.json'] and term['envelopeSha256']==sha(s['root-receipt.json']),'coherent-activate-root-terminal')
        require(quiet() is True and not any(inbox.iterdir()) and not any(ii.iterdir()) and all(f.name in NORMAL_OUT and f.is_file() and not f.is_symlink() for f in outbox.iterdir()) and verify_staged(r,s) is True and verify_current()==r['physicalEvidenceSha256'] and key_digest()==r['unchangedKeysSha256'],'coherent-activate-current')
        before={n:inventory(base/n,uid) for n in dirs};before['code']=inventory(code,uid);ijsha=inventory(ij.path,uid);icsha=inventory(icode,uid);mail={str(p):inventory(p,u) for p,u in ((inbox,transport_uid),(outbox,uid),(ii,independent_uid),(io,uid))}
        for n in files:exact(base/n,uid,0o400,1024*1024)
        at=clock();require(now<=at<a['expiresAt'],'coherent-activate-expired');exclusive(stage/'activation.intent',canonical({'ticket':r['ticket'],'rootReceiptSha256':sha(s['root-receipt.json']),'ackSha256':sha(ack_raw),'claimedAt':at,'releaseAuthority':False}));exclusive(stage/'site-activation-ack.json',ack_raw);sync(stage)
        require(quiet() is True and verify_current()==r['physicalEvidenceSha256'],'coherent-activate-drift');arc.mkdir(mode=0o700);iarc.mkdir(mode=0o700);sync(stage)
        for n in files+dirs:os.rename(base/n,arc/n);sync(base);sync(arc)
        os.rename(code,arc/'code');sync(code.parent);sync(arc);exclusive(arc/'transport-profile.json',oldtrans)
        os.rename(icode,iarc/'code');sync(icode.parent);sync(iarc);exclusive(iarc/'old-enrollment.json',olde);exclusive(iarc/'old-transport-profile.json',oldit);exclusive(iarc/'old-independent-journal.json',canonical({'profileSha256':r['oldProfileSha256'],'inventorySha256':ijsha,'releaseAuthority':False}))
        for p,q in destinations:os.rename(p,q);sync(p.parent)
        for p,q in destinations:require(inventory(q,transport_uid if p==inbox else independent_uid if p==ii else uid)==mail[str(p)],'coherent-activate-mailbox-drift')
        exclusive(arc/'old-mailboxes.json',canonical({str(q):mail[str(p)] for p,q in destinations[:2]}));exclusive(iarc/'old-mailboxes.json',canonical({str(q):mail[str(p)] for p,q in destinations[2:]}))
        for p,u,m in ((inbox,transport_uid,0o700),(outbox,uid,0o755),(ii,independent_uid,0o700),(io,uid,0o755)):p.mkdir(mode=m);os.chown(p,u,-1);os.chmod(p,m);sync(p.parent)
        for n in EPOCH_DIRS:
            if n!='recovery-code':(base/n).mkdir(mode=0o700)
        sync(base);os.rename(new_code,code);sync(code.parent);os.rename(new_icode,icode);sync(icode.parent)
        for n,k in (('profile.json','new-profile.json'),('host-profile.json','new-host-profile.json'),('admitted_host_v2.py','new-evidence.py'),('public-baseline.json','new-baseline.json')):exclusive(base/n,s[k])
        require(all(inventory(arc/n,uid)==h for n,h in before.items()) and inventory(iarc/'code',uid)==icsha and inventory(ij.path,uid)==ijsha and quiet() is True and verify_new(s,r,arc)==r['physicalEvidenceSha256'] and key_digest()==r['unchangedKeysSha256'],'coherent-activate-new-authority')
        c={**{k:a[k] for k in ACTIVATION_PINS|{'readyReceiptSha256'}},'protocol':COMPLETE,'kind':'root-coherent-prior-epoch-active-no-release','ackSha256':sha(ack_raw),'oldNormalArchiveSha256':inventory(arc,uid),'oldIndependentArchiveSha256':inventory(iarc,uid),'claimedAt':at};env=sign(c,COMPLETE,sign_root,verify_root)
        exclusive(base/'prior-recovery.json',canonical({'approvalEnvelope':s['owner-approval.json'].decode('ascii'),'rootReceiptEnvelope':s['root-receipt.json'].decode('ascii'),'ackEnvelope':ack_raw.decode('ascii'),'completionEnvelope':env.decode('ascii'),'archiveName':str(arc),'releaseAuthority':False}))
        require(sha(exact(arc/'journal'/'active.json',uid,0o600))==r['failedReleaseSha256'] and sha(exact(arc/'journal'/'candidate-pipeline-active.json',uid,0o600))==r['candidateProofSha256'],'coherent-activate-archived-failure')
        rootsha=sha(s['root-receipt.json']);new_epoch(ibase,r['newProfileSha256'],rootsha,r['newIndependentCodeManifestSha256'],r['oldProfileSha256'],sha(env),uid)
        newe=canonical({**e,'profileSha256':r['newProfileSha256'],'parentRootReceiptSha256':rootsha,'normalCodeManifestSha256':r['newNormalCodeManifestSha256'],'codeManifestSha256':r['newIndependentCodeManifestSha256']});newit=canonical({**it,'profileSha256':r['newProfileSha256'],'codeManifestSha256':r['newIndependentCodeManifestSha256'],'previousProfileSha256':r['oldProfileSha256']})
        replace(config/'transport-profile.json',canonical({**oldt,'profileSha256':r['newProfileSha256'],'codeManifestSha256':r['newNormalCodeManifestSha256']}),0o444,uid,r['ticket']);replace(ibase/'enrollment.json',newe,0o400,uid,r['ticket']);replace(iconfig/'transport-profile.json',newit,0o444,uid,r['ticket'])
        require(quiet() is True and key_digest()==r['unchangedKeysSha256'] and exact(ibase/'enrollment.json',uid,0o400)==newe and exact(iconfig/'transport-profile.json',uid,0o444)==newit,'coherent-activate-post-swap');exclusive(stage/'activation.complete',env);sync(stage);sync(base);return env

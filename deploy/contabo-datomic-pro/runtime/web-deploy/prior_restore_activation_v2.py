"""Epoch switch for previously recovered prior runtime, no release authority.

All paths are fixed by privileged local caller; no remote executable or path.
This contract is tested on synthetic filesystem only. No systemd or Docker
mutation, no production/session/DB restoration or replacement. Site must
remain frozen until signed completion + exact baseline CAS + live readback.
"""
import base64,os,pathlib,stat
from plan_contract import canonical,decode,require,fields,sha,matches,HEX64,TICKET
from candidate_builder import exclusive,sync
from preparation_bridge import read_exact,directory
from prior_restore_reconciliation_v2 import verify_activation_ack,signed,ROOT_PROTOCOL,PROTOCOL
from phase_journal import Journal

COMPLETE_PROTOCOL=PROTOCOL+'-complete'
EPOCH_DIRS=('journal','candidates','transactions','plans','terminal','baseline-rotations','recovery-code')
EPOCH_FILES=('profile.json','host-profile.json','admitted_host_v2.py','public-baseline.json')
STAGE_FILES=('owner-approval.json','root-receipt.json','new-profile.json','new-host-profile.json','new-evidence.py','new-baseline.json','old-manifest.json','new-manifest.json')

def exact(path,uid,mode,limit=131072):
    require(path.resolve()==path,'prior-activate-path');return read_exact(path,uid,mode,limit)

def manifest(raw,code,uid):
    m=decode(raw,65536);directory(code,uid,0o755)
    require(fields(m,{'protocol','files'}) and m['protocol']=='odisseu-root-code-v2' and type(m['files']) is dict
        and set(m['files'])|{'manifest.json'}=={x.name for x in code.iterdir()},'prior-activate-code-inventory')
    import re
    for n,d in m['files'].items():
        require(re.fullmatch('[a-z][a-z0-9_]*\\.py',n) and matches(HEX64,d) and sha(exact(code/n,uid,0o444,1024*1024))==d,'prior-activate-code-pin')
    require(exact(code/'manifest.json',uid,0o444)==raw,'prior-activate-manifest-pin')
    return m

def stage_files(stage,uid):
    directory(stage,uid,0o700)
    return {n:exact(stage/n,uid,0o400,1024*1024 if n=='new-evidence.py' else 131072) for n in STAGE_FILES}

def inventory(folder,uid):
    """Hash immutable root-owned journal/archive metadata, not secret keys.
    Whole epoch directories are atomically moved including retained backup
    data. Reject non-regular/non-directory paths, symlinks and hardlinks.
    Hash each byte (including ciphertext only local), no contents emitted.
    """
    import hashlib
    rows=[]
    require(folder.resolve()==folder,'prior-archive-path')
    for p in sorted(folder.rglob('*')):
        s=p.lstat();name=str(p.relative_to(folder))
        require(p.resolve()==p and s.st_uid==uid and not s.st_mode&0o022,'prior-archive-metadata')
        if stat.S_ISDIR(s.st_mode):rows.append({'path':name,'type':'directory','mode':stat.S_IMODE(s.st_mode)});continue
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'prior-archive-type')
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno());require(st.st_ino==s.st_ino and st.st_size==s.st_size and st.st_uid==uid,'prior-archive-race')
            h=hashlib.sha256()
            while True:
                chunk=f.read(1024*1024)
                if not chunk:break
                h.update(chunk)
            require(os.fstat(f.fileno()).st_size==s.st_size,'prior-archive-size-drift')
        rows.append({'path':name,'type':'file','mode':stat.S_IMODE(s.st_mode),'size':s.st_size,'sha256':h.hexdigest()})
    return sha(canonical(rows))

def replace(path,raw,mode,uid,ticket):
    tmp=path.with_name('.prior-recovery-'+ticket+'-'+path.name)
    exclusive(tmp,raw,mode);os.replace(tmp,path);sync(path.parent)
    require(exact(path,uid,mode,1024*1024)==raw,'prior-activate-readback')

def activate(stage,journal,*,base,code,config,new_code,inbox,outbox,transport_uid,ack_raw,
             verify_site,verify_root,sign_root,verify_staged,verify_authority,verify_new,quiescent,clock,owner_uid=0,repeat=False,normal_advance=False):
    """One explicit local archive + switch after owner ACK. Fail preserved.
    verify_staged: root independent provenance/old and new signed baselines,
    new host profile/evidence code and current native runtime. verify_authority:
    stable physical fingerprint before/after changes, independently refreshed.
    verify_new: validate loaded new root profile and recovered-prior authority
    without executing coordinator or starting services.
    """
    stage,base,code,config,new_code,inbox,outbox=map(pathlib.Path,(stage,base,code,config,new_code,inbox,outbox))
    require(type(journal) is Journal and journal.path==base/'journal','prior-activate-journal')
    for p,uid,mode in ((base,owner_uid,0o700),(code,owner_uid,0o755),(new_code,owner_uid,0o755),
                        (config,owner_uid,0o755),(inbox,transport_uid,0o700),(outbox,owner_uid,0o755)):
        directory(p,uid,mode)
    s=stage_files(stage,owner_uid);now=clock()
    ackcheck=verify_activation_ack;root_domain=ROOT_PROTOCOL;owner_domain=PROTOCOL;complete_domain=COMPLETE_PROTOCOL
    epoch_files=EPOCH_FILES;terminal_prefix='prior-reconcile-';complete_kind='root-prior-recovery-activated-no-release'
    require(not (repeat and normal_advance),'prior-activate-exclusive-mode')
    if repeat:
        from repeated_recovery_v3 import verify_activation_ack as ackcheck,ROOT_PROTOCOL as root_domain,PROTOCOL as owner_domain,COMPLETE_PROTOCOL as complete_domain
        epoch_files=EPOCH_FILES+('prior-recovery.json',);terminal_prefix='repeat-reconcile-';complete_kind+='-v3'
    if normal_advance:
        from normal_prior_restore_v4 import verify_activation_ack as ackcheck,ROOT_PROTOCOL as root_domain,PROTOCOL as owner_domain,COMPLETE_PROTOCOL as complete_domain
        epoch_files=EPOCH_FILES+('prior-recovery.json',);terminal_prefix='normal-reconcile-';complete_kind+='-v4'
    a=ackcheck(ack_raw,verify_site,s['root-receipt.json'],verify_root,s['owner-approval.json'],now,s['new-baseline.json'],s['new-manifest.json'])
    require(stage==base/('prior-recovery-stage-'+a['ticket']),'prior-activate-stage-path')
    root=signed(s['root-receipt.json'],root_domain,verify_root);p=signed(s['owner-approval.json'],owner_domain,verify_site)
    require(root['newProfileSha256']==sha(s['new-profile.json']) and decode(s['new-profile.json'],32768)['hostProfileSha256']==sha(s['new-host-profile.json'])
        and decode(s['new-profile.json'],32768)['evidenceSha256']==sha(s['new-evidence.py']),'prior-activate-stage-profile')
    oldtransport=canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':a['oldProfileSha256'],'codeManifestSha256':sha(s['old-manifest.json'])})
    newtransport=canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':a['newProfileSha256'],'codeManifestSha256':a['newCodeManifestSha256']})
    require(not os.path.lexists(stage/'activation.intent') and not os.path.lexists(stage/'activation.complete'),'prior-activation-attempt-preserved')
    require(code.parent==new_code.parent and base.stat().st_dev==code.stat().st_dev==stage.stat().st_dev,'prior-activate-atomic-filesystem')
    archive=stage/'old-epoch';oldin=inbox.with_name(inbox.name+'-retired-'+a['ticket']);oldout=outbox.with_name(outbox.name+'-retired-'+a['ticket'])
    require(not any(os.path.lexists(x) for x in (archive,oldin,oldout)),'prior-activate-archive-exists')
    with journal.lock() as j:
        require(quiescent() is True and sha(canonical(j._checked('active.json')))==p['failedReleaseSha256']
            and sha(canonical(j._checked('candidate-pipeline-active.json')))==p['candidateProofSha256']
            and not os.path.lexists(j.path/(p['failedReleaseTicket']+'-complete.json')),'prior-activate-failure-pin')
        terminal=j._checked(terminal_prefix+a['ticket']+'-terminal.json')
        require(terminal['envelope'].encode('ascii')==s['root-receipt.json'] and terminal['envelopeSha256']==a['rootReceiptSha256'],'prior-activate-root-terminal')
        require(sha(exact(base/'profile.json',owner_uid,0o400))==a['oldProfileSha256']
            and sha(exact(base/'public-baseline.json',owner_uid,0o400))==p['oldBaselineSeedSha256' if normal_advance else 'oldBaselineSha256']
            and exact(config/'transport-profile.json',owner_uid,0o444)==oldtransport and
            manifest(s['old-manifest.json'],code,owner_uid) and manifest(s['new-manifest.json'],new_code,owner_uid),'prior-activate-old-pins')
        old_inventory={}
        epoch_dirs=tuple(n for n in EPOCH_DIRS if not ((repeat or normal_advance) and n=='recovery-code' and not os.path.lexists(base/n)))
        for n in epoch_dirs:
            directory(base/n,owner_uid,0o700);old_inventory[n]=inventory(base/n,owner_uid)
        old_inventory['code']=inventory(code,owner_uid)
        for n in epoch_files:exact(base/n,owner_uid,0o400,1024*1024)
        require(verify_staged(p,s,root) is True and verify_authority()==root['physicalEvidenceSha256'] and quiescent() is True,'prior-activate-independent-proof')
        claimed=clock();require(now<=claimed<a['expiresAt'],'prior-activate-expired-before-intent')
        exclusive(stage/'activation.intent',canonical({'ticket':a['ticket'],'claimedAt':claimed,
            'rootReceiptSha256':a['rootReceiptSha256'],'ackSha256':sha(ack_raw),'releaseAuthority':False}))
        exclusive(stage/'site-activation-ack.json',ack_raw)
        require(quiescent() is True and verify_authority()==root['physicalEvidenceSha256'],'prior-activate-pre-switch-drift')
        archive.mkdir(mode=0o700);sync(stage)
        # Preserve entire old epoch, including original failed active and
        # candidate, proofs/backup, abandoned history, and old code. No fake
        # terminal, no deletion. Lock remains held on old journal inode.
        for n in epoch_files+epoch_dirs:
            os.rename(base/n,archive/n);sync(base);sync(archive)
        os.rename(code,archive/'code');sync(code.parent);sync(archive)
        exclusive(archive/'transport-profile.json',oldtransport)
        os.rename(inbox,oldin);sync(inbox.parent)
        os.rename(outbox,oldout);sync(outbox.parent)
        for path,uid,mode in ((inbox,transport_uid,0o700),(outbox,owner_uid,0o755)):
            path.mkdir(mode=mode);os.chown(path,uid,-1);os.chmod(path,mode);sync(path.parent)
        for n in EPOCH_DIRS:
            if n!='recovery-code':(base/n).mkdir(mode=0o700)
        sync(base)
        # New code/profile and recovery evidence only. Existing native
        # observations/templates/identity and real production are untouched.
        os.rename(new_code,code);sync(code.parent)
        for n,source in (('profile.json','new-profile.json'),('host-profile.json','new-host-profile.json'),
                         ('admitted_host_v2.py','new-evidence.py'),('public-baseline.json','new-baseline.json')):
            exclusive(base/n,s[source])
        # Old outbox is volatile and old inbox transport-owned; neither is
        # trusted for root execution. Exact archived root journal hashes below.
        require(all(inventory(archive/n,owner_uid)==digest for n,digest in old_inventory.items()),'prior-activate-archive-tree-drift')
        archive_sha=inventory(archive,owner_uid)
        require(sha(exact(archive/'journal'/'active.json',owner_uid,0o600))==p['failedReleaseSha256']
            and sha(exact(archive/'journal'/'candidate-pipeline-active.json',owner_uid,0o600))==p['candidateProofSha256'],
            'prior-activate-archive-failure')
        r={'protocol':complete_domain,'kind':complete_kind,'ticket':a['ticket'],
           'ackSha256':sha(ack_raw),'rootReceiptSha256':a['rootReceiptSha256'],'oldProfileSha256':a['oldProfileSha256'],
           'newProfileSha256':a['newProfileSha256'],'newBaselineSha256':a['newBaselineSha256'],
           'newCodeManifestSha256':a['newCodeManifestSha256'],'oldEpochArchiveSha256':archive_sha,'claimedAt':claimed,'releaseAuthority':False}
        # Before completion, entry must refuse the candidate generation even
        # if someone accidentally starts a timer. Verify new host reader
        # without starting it and independently check real prior authority.
        require(quiescent() is True and verify_new(s,root,archive)==root['physicalEvidenceSha256']
            and manifest(s['new-manifest.json'],code,owner_uid),'prior-activate-post-switch-proof')
        if repeat or normal_advance:r.update(parentRootReceiptSha256=root['parentRootReceiptSha256'],parentActivationCompleteSha256=root['parentActivationCompleteSha256'])
        if normal_advance:r.update(normalLineageSha256=root['normalLineageSha256'],normalPriorReleaseReceiptSha256=root['normalPriorReleaseReceiptSha256'])
        b=canonical(r);sig=sign_root(complete_domain.encode()+b'\n'+b)
        env=canonical({'payload':b.decode('ascii'),'signature':base64.b64encode(sig).decode('ascii')})
        require(signed(env,complete_domain,verify_root)==r,'prior-activate-complete-signature')
        # Fixed file containing signed historical evidence, never a release.
        exclusive(base/'prior-recovery.json',canonical({'approvalEnvelope':s['owner-approval.json'].decode('ascii'),
            'rootReceiptEnvelope':s['root-receipt.json'].decode('ascii'),'ackEnvelope':ack_raw.decode('ascii'),
            'completionEnvelope':env.decode('ascii'),'archiveName':str(archive),'releaseAuthority':False}))
        replace(config/'transport-profile.json',newtransport,0o444,owner_uid,a['ticket'])
        require(quiescent() is True,'prior-activate-post-switch-not-idle')
        exclusive(stage/'activation.complete',env)
        sync(base);sync(stage)
        return env

def activated_receipt(base,profile,profile_sha,verify_site,verify_root,owner_uid=0,code_manifest_sha=None):
    """Verify recovered epoch before root can offer any new candidate.
    Old historical lineage is independently retained, not forged as complete.
    Uses archive metadata and immutable journal receipts; full archive hash
    was verified during signed activation (does not hash backup each cycle).
    """
    base=pathlib.Path(base);raw=exact(base/'prior-recovery.json',owner_uid,0o400,131072);g=decode(raw,131072)
    require(fields(g,{'approvalEnvelope','rootReceiptEnvelope','ackEnvelope','completionEnvelope','archiveName','releaseAuthority'})
        and g['releaseAuthority'] is False and all(type(g[k]) is str for k in g if k!='releaseAuthority'),'prior-epoch-record')
    ap,root,ack,complete=[g[k].encode('ascii') for k in ('approvalEnvelope','rootReceiptEnvelope','ackEnvelope','completionEnvelope')]
    r=signed(root,ROOT_PROTOCOL,verify_root);c=signed(complete,COMPLETE_PROTOCOL,verify_root)
    p=signed(ap,PROTOCOL,verify_site);a=signed(ack,PROTOCOL+'-activate',verify_site)
    require(fields(c,{'protocol','kind','ticket','ackSha256','rootReceiptSha256','oldProfileSha256','newProfileSha256',
        'newBaselineSha256','newCodeManifestSha256','oldEpochArchiveSha256','claimedAt','releaseAuthority'})
        and c['protocol']==COMPLETE_PROTOCOL and c['kind']=='root-prior-recovery-activated-no-release'
        and c['releaseAuthority'] is False and c['ticket']==r['ticket']==a['ticket']==p['ticket']
        and matches(TICKET,c['ticket']) and all(matches(HEX64,c[k]) for k in c if k.endswith('Sha256'))
        and c['ackSha256']==sha(ack) and c['rootReceiptSha256']==sha(root)
        and a['approvedAt']<=c['claimedAt']<a['expiresAt'] and c['newProfileSha256']==profile_sha==sha(canonical(profile))
        and profile['priorRestoreEvidenceSha256']==p['recoveryEvidenceSha256']==r['recoveryEvidenceSha256']
        and c['newBaselineSha256']==a['newBaselineSha256']==p['newBaselineSha256']
        and c['newCodeManifestSha256']==a['newCodeManifestSha256']==p['newCodeManifestSha256']==code_manifest_sha,'prior-epoch-completion-pin')
    stage=base/('prior-recovery-stage-'+c['ticket']);archive=stage/'old-epoch'
    require(g['archiveName']==str(archive) and exact(stage/'activation.complete',owner_uid,0o400)==complete
        and exact(stage/'site-activation-ack.json',owner_uid,0o400)==ack
        and exact(stage/'root-receipt.json',owner_uid,0o400)==root
        and exact(stage/'owner-approval.json',owner_uid,0o400)==ap,'prior-epoch-stage-path')
    baseline=exact(base/'public-baseline.json',owner_uid,0o400)
    manifest_raw=exact(stage/'new-manifest.json',owner_uid,0o400)
    require(verify_activation_ack(ack,verify_site,root,verify_root,ap,c['claimedAt'],baseline,manifest_raw)==a,
        'prior-epoch-ack-proof')
    require(sha(exact(archive/'journal'/'active.json',owner_uid,0o600))==p['failedReleaseSha256']
        and sha(exact(archive/'journal'/'candidate-pipeline-active.json',owner_uid,0o600))==p['candidateProofSha256']
        and not os.path.lexists(archive/'journal'/(p['failedReleaseTicket']+'-complete.json')),'prior-epoch-old-failure-proof')
    # New root's reported prior is SHA of distinct root recovery envelope,
    # not old legacy terminal and never failed candidate success.
    return {'kind':'root-recovered-genesis-v2','profileSha256':profile_sha,'rootReceiptSha256':sha(root),
            'activationCompleteSha256':sha(complete),'current':r['current'],'releaseAuthority':False}

# Installed recovery transition is not arbitrary root code replacement.
# Independent review pins the exact commit, tree, workflow and every changed
# byte; all untouched installed module hashes must remain identical.
CHANGED_CODE={'entry_v2.py','machine_v2.py','transport_v2.py','root_service_v2.py','root_node_controls_v2.py'}
ADDED_CODE={'prior_restore_activation_v2.py','prior_restore_reconciliation_v2.py'}

def verify_reviewed_manifest(p,old_profile,new_profile,old_manifest,new_manifest,new_evidence,api):
    from github_node_provenance_v2 import BASE,BUILDER_PATH,WORKFLOW,repository
    from plan_contract import HEX40
    old=decode(old_manifest,65536);new=decode(new_manifest,65536)
    require(fields(old,{'protocol','files'}) and fields(new,{'protocol','files'}) and
        old['protocol']==new['protocol']=='odisseu-root-code-v2' and
        set(new['files'])-set(old['files'])==ADDED_CODE and set(old['files'])<=set(new['files'])
        and {k for k in old['files'] if old['files'][k]!=new['files'][k]}==CHANGED_CODE
        and sha(new_manifest)==p['newCodeManifestSha256']
        and old_profile['builderTreeSha']==p['oldBuilderTreeSha'] and new_profile['builderTreeSha']==p['newBuilderTreeSha']
        and sha(new_evidence)==new_profile['evidenceSha256'],'prior-review-code-scope')
    source=p['reviewedSourceSha'];require(matches(HEX40,source) and repository(api(BASE)),'prior-review-repository')
    commit=api(BASE+'/git/commits/'+source);tree=commit['tree']['sha']
    require(commit['sha']==source,'prior-review-commit')
    for component in BUILDER_PATH:
        require(matches(HEX40,tree),'prior-review-tree-shape');listing=api(BASE+'/git/trees/'+tree)
        require(listing['sha']==tree and listing['truncated'] is False,'prior-review-tree')
        row=[x for x in listing['tree'] if x['path']==component]
        require(len(row)==1 and row[0]['type']=='tree' and row[0]['mode']=='040000','prior-review-tree-entry');tree=row[0]['sha']
    require(tree==new_profile['builderTreeSha'],'prior-review-tree-pin')
    expected={('/'.join(BUILDER_PATH)+'/'+k):new['files'][k] for k in CHANGED_CODE|ADDED_CODE}
    expected['/'.join(BUILDER_PATH)+'/admitted_host_v2.py']=new_profile['evidenceSha256'];expected[WORKFLOW]=new_profile['workflowSha256']
    for path,digest in expected.items():
        f=api(BASE+'/contents/'+path+'?ref='+source)
        require(f['path']==path and f['type']=='file' and f['encoding']=='base64','prior-review-file')
        raw=base64.b64decode(f['content'].replace('\n',''),validate=True)
        require(type(f['size']) is int and len(raw)==f['size'] and 0<len(raw)<=1024*1024 and sha(raw)==digest,'prior-review-file-digest')
    return True

"""Bootstrap-only signed executor profile transition; no release authority.

Preparation/activation require independently authenticated Site owner receipts,
fresh root evidence and the same exact public slots. The initial V2 generation
must still be unused. No production control, DB, writer or session is changed.
The caller must quiesce only the two V2 executor timers before staging/activation.
A partially activated transition is durably refused, never automatically replayed.
"""
import base64
import os
import pathlib
import stat
from plan_contract import canonical,decode,require,fields,matches,sha,HEX40,HEX64,TICKET,VERSION,pinned_ed25519_verifier
from github_node_pack_v2 import ENROLLMENT,verify_enrollment
from github_node_provenance_v2 import REPO,REPO_ID
from candidate_builder import exclusive,sync
from preparation_bridge import directory,read_exact
from phase_journal import Journal
from baseline_rotation_v2 import _signed

PROTOCOL='odisseu-contabo-profile-transition-v2'
SITE_PROTOCOL='odisseu-contabo-profile-transition-site-v2'
PROFILE_FIELDS={'protocol','capabilities','slots','fixtureSha256','evidenceSha256','hostProfileSha256',
    'priorLegacyReceiptSha256','siteSPKI','siteKeySha256','workflowSha256','builderTreeSha'}
APPROVAL_FIELDS={'protocol','action','transitionId','oldProfileSha256','newProfileSha256','oldGenesisSha256',
    'newGenesisSha256','terminalReceiptSha256','oldBaselineSha256','oldBuilderTreeSha','newBuilderTreeSha',
    'oldWorkflowSha256','newWorkflowSha256','oldCodeManifestSha256','newCodeManifestSha256','reviewedSourceSha','approvedAt','expiresAt','releaseAuthority'}
TRANSITION_FIELDS={'protocol','repository','repositoryId','transitionId','oldProfileSha256','newProfileSha256',
    'oldGenesisSha256','newGenesisSha256','terminalReceiptSha256','sourceSha','version','oldBaselineSha256',
    'newBaselineSha256','oldCodeManifestSha256','newCodeManifestSha256','oldBuilderTreeSha','newBuilderTreeSha',
    'oldWorkflowSha256','newWorkflowSha256','reviewedSourceSha','createdAt','releaseAuthority'}
ACK_EXTRA={'transitionSha256','newBaselineSha256'}
LIMIT=131072

def site_receipt(raw,action,public,pin,now):
    e=decode(raw,LIMIT)
    require(fields(e,{'payload','signature'}) and all(type(x) is str for x in e.values()),'profile-site-envelope')
    b=e['payload'].encode('ascii');sig=base64.b64decode(e['signature'],validate=True)
    require(len(sig)==64 and pinned_ed25519_verifier(public,pin)(SITE_PROTOCOL.encode()+b'\n'+b,sig),'profile-site-signature')
    p=decode(b,16384)
    require(action in ('prepare','activate') and fields(p,APPROVAL_FIELDS|(ACK_EXTRA if action=='activate' else set())) and
      p['protocol']==SITE_PROTOCOL and p['action']==action and p['releaseAuthority'] is False and
      matches(TICKET,p['transitionId']) and type(p['approvedAt']) is int and type(p['expiresAt']) is int and
      p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800 and
      all(matches(HEX64,p[k]) for k in p if k.endswith('Sha256')) and
      all(matches(HEX40,p[k]) for k in ('oldBuilderTreeSha','newBuilderTreeSha','reviewedSourceSha')),'profile-site-approval')
    require(p['oldProfileSha256']!=p['newProfileSha256'] and p['oldGenesisSha256']!=p['newGenesisSha256'] and
      p['oldBuilderTreeSha']!=p['newBuilderTreeSha'] and p['oldWorkflowSha256']!=p['newWorkflowSha256'],'profile-noop')
    return p

def profile_pair(old_raw,new_raw,p):
    old,new=decode(old_raw,32768),decode(new_raw,32768)
    require(fields(old,PROFILE_FIELDS) and fields(new,PROFILE_FIELDS) and
      old['protocol']==new['protocol']=='odisseu-contabo-local-node-service-v2' and old['capabilities']==new['capabilities']==['node'] and
      all(new[k]==old[k] for k in PROFILE_FIELDS-{'workflowSha256','builderTreeSha'}) and
      (sha(old_raw),sha(new_raw),old['workflowSha256'],new['workflowSha256'],old['builderTreeSha'],new['builderTreeSha'])==
      tuple(p[k] for k in ('oldProfileSha256','newProfileSha256','oldWorkflowSha256','newWorkflowSha256','oldBuilderTreeSha','newBuilderTreeSha')),
      'profile-only-builder-workflow-change')
    return old,new

def manifest(raw,code,uid):
    m=decode(raw,65536)
    require(fields(m,{'protocol','files'}) and m['protocol']=='odisseu-root-code-v2' and
      type(m['files']) is dict and len(m['files'])>0 and all(matches(HEX64,v) for v in m['files'].values()),'profile-code-manifest')
    directory(code,uid,0o755)
    require({p.name for p in code.iterdir()}==set(m['files'])|{'manifest.json'},'profile-code-inventory')
    for n,v in m['files'].items():
        require(type(n) is str and n.endswith('.py') and n[:-3].replace('_','').isalnum() and '/' not in n and
            sha(read_exact(code/n,uid,0o444,1024*1024))==v,'profile-code-hash')
    require(read_exact(code/'manifest.json',uid,0o444,65536)==raw,'profile-code-manifest-file')
    return m

def verify_reviewed_source(p,old_raw,new_raw,api):
    # Independent GitHub repository metadata, exact reviewed commit+tree, and
    # exact reviewed public packer bytes. Site approval does not itself prove
    # code identity. No arbitrary URL or caller-supplied file path.
    from github_node_provenance_v2 import BASE,BUILDER_PATH,WORKFLOW,repository
    require(repository(api(BASE)),'profile-reviewed-repo')
    source=p['reviewedSourceSha'];require(matches(HEX40,source),'profile-reviewed-source')
    commit=api(BASE+'/git/commits/'+source)
    require(commit.get('sha')==source,'profile-reviewed-commit')
    tree=commit.get('tree',{}).get('sha')
    for component in BUILDER_PATH:
        require(matches(HEX40,tree),'profile-reviewed-tree')
        d=api(BASE+'/git/trees/'+tree)
        require(d.get('sha')==tree and d.get('truncated') is False and type(d.get('tree')) is list,'profile-reviewed-tree-metadata')
        a=[x for x in d['tree'] if x.get('path')==component]
        require(len(a)==1 and a[0].get('type')=='tree' and a[0].get('mode')=='040000','profile-reviewed-tree-entry')
        tree=a[0]['sha']
    require(tree==p['newBuilderTreeSha'],'profile-reviewed-builder-tree')
    old,new=decode(old_raw,65536),decode(new_raw,65536)
    require(fields(old,{'protocol','files'}) and fields(new,{'protocol','files'}) and
      old['protocol']==new['protocol']=='odisseu-root-code-v2' and type(old['files']) is dict and type(new['files']) is dict and
      set(old['files'])==set(new['files']) and {k for k in new['files'] if new['files'][k]!=old['files'][k]}=={'github_node_pack_v2.py'},'profile-reviewed-code-scope')
    for path,h in ((WORKFLOW,p['newWorkflowSha256']),('/'.join(BUILDER_PATH)+'/github_node_pack_v2.py',new['files']['github_node_pack_v2.py'])):
        f=api(BASE+'/contents/'+path+'?ref='+source)
        require(f.get('path')==path and f.get('type')=='file' and f.get('encoding')=='base64','profile-reviewed-file')
        raw=base64.b64decode(f['content'].replace('\n',''),validate=True)
        require(type(f.get('size')) is int and len(raw)==f['size'] and 0<len(raw)<=1024*1024 and sha(raw)==h,'profile-reviewed-byte-pin')

def unused(journal):
    require(journal.locked and {p.name for p in journal.path.iterdir()}=={'lock'},'profile-v2-generation-not-unused')

def live_identity(approval,genesis,live,old_baseline,policy,read_slot,verify_terminal):
    w=genesis['wrapper'];c=w['current'];x=live['identity']
    require(genesis['kind']=='root-genesis-v2' and genesis['profileSha256']==approval['oldProfileSha256'] and
      sha(canonical(genesis))==approval['oldGenesisSha256'] and
      w['status']=='LOCAL_OWNER_AUTHORIZED_CANONICAL_RELEASE_COMPLETED' and w['v2Authority'] is False and w['announcement']=='none' and
      w['terminalReceiptSha256']==approval['terminalReceiptSha256'] and live['node']==c['node'] and
      (w['sourceSha'],c['version'])==(old_baseline['previousSourceSha'],old_baseline['previousVersion']) and
      (x['revision'],x['version'],x['images']['node'],x['images']['writer'],x['enrollmentSha256'],x['claimSha256'],x['topologySha256'])==
      (w['sourceSha'],c['version'],c['nodeImage'],c['writerImage'],c['enrollmentSha256'],c['claimSha256'],c['topologySha256']) and
      live['ready'] is True and live['writerOpen'] is True and live['sourceRetired'] is True and
      verify_terminal(approval['terminalReceiptSha256'],live) is True,'profile-legacy-authority')
    require({k:sha(read_slot(c['node'],k,policy)) for k in policy.slots}==old_baseline['baselineFileHashes'],'profile-live-signed-slots')
    new_genesis={**genesis,'profileSha256':approval['newProfileSha256']}
    require(sha(canonical(new_genesis))==approval['newGenesisSha256'],'profile-genesis-drift')
    return new_genesis

def prepare(stage,journal,*,approval_raw,old_profile,new_profile,old_manifest,new_manifest,old_baseline,
            genesis,observe,read_slot,verify_terminal,baseline_public,baseline_pin,baseline_sign,quiescent,authority,api,now,clock,
            owner_uid=0):
    """Stage only. quiescent() is an independent Site-frozen+executor-idle guard.
    The root caller must supply actual profile/manifest bytes, root evidence and
    actual public slot reader; no command is run in this pure phase.
    """
    stage=pathlib.Path(stage);directory(stage.parent,owner_uid,0o700)
    old=decode(old_profile,32768);ap=site_receipt(approval_raw,'prepare',old['siteSPKI'],old['siteKeySha256'],now)
    old,new=profile_pair(old_profile,new_profile,ap)
    require(sha(old_baseline)==ap['oldBaselineSha256'] and sha(old_manifest)==ap['oldCodeManifestSha256'] and sha(new_manifest)==ap['newCodeManifestSha256'] and sha(old_manifest)!=sha(new_manifest),'profile-old-pins')
    verify_reviewed_source(ap,old_manifest,new_manifest,api)
    d,policy=verify_enrollment(old_baseline,baseline_public,baseline_pin)
    require(d['profileSha256']==ap['oldProfileSha256'] and d['slots']==old['slots'] and d['fixtureSha256']==old['fixtureSha256'],'profile-old-baseline-binding')
    with journal.lock():
        unused(journal);require(quiescent() is True,'profile-not-quiescent')
        stable=authority();require(matches(HEX64,stable),'profile-authority-fingerprint')
        live=observe();new_genesis=live_identity(ap,genesis,live,d,policy,read_slot,verify_terminal)
        nxt=canonical(_signed(ENROLLMENT,{**d,'profileSha256':ap['newProfileSha256']},baseline_sign,baseline_public,baseline_pin))
        nd,_=verify_enrollment(nxt,baseline_public,baseline_pin)
        require(nd=={**d,'profileSha256':ap['newProfileSha256']},'profile-new-baseline-binding')
        t={k:ap[k] for k in ('transitionId','oldProfileSha256','newProfileSha256','oldGenesisSha256',
            'newGenesisSha256','terminalReceiptSha256','oldBaselineSha256','oldBuilderTreeSha','newBuilderTreeSha',
            'oldWorkflowSha256','newWorkflowSha256','reviewedSourceSha')}
        t.update(protocol=PROTOCOL,repository=REPO,repositoryId=REPO_ID,sourceSha=d['previousSourceSha'],
            version=d['previousVersion'],newBaselineSha256=sha(nxt),oldCodeManifestSha256=sha(old_manifest),
            newCodeManifestSha256=sha(new_manifest),createdAt=now,releaseAuthority=False)
        require(fields(t,TRANSITION_FIELDS),'profile-transition-shape')
        require(quiescent() is True and authority()==stable,'profile-quiescence-or-authority-lost')
        observed_at=clock();require(type(observed_at) is int and now<=observed_at<ap['expiresAt'],'profile-prepare-expired-before-intent')
        t['createdAt']=observed_at
        # Write-once records; unresolved initial stage cannot be replayed.
        stage.mkdir(mode=0o700);sync(stage.parent)
        for n,b in (('approval.json',approval_raw),('old-profile.json',old_profile),('new-profile.json',new_profile),
          ('old-manifest.json',old_manifest),('new-manifest.json',new_manifest),('old-baseline.json',old_baseline),
          ('new-baseline.json',nxt),('old-genesis.json',canonical(genesis)),('new-genesis.json',canonical(new_genesis)),
          ('transition.json',canonical(t)),('initial-authority.json',canonical({'sha256':stable}))):exclusive(stage/n,b)
        sync(stage)
        return {'kind':'root-profile-transition-v2','transition':canonical(t).decode('ascii'),'newBaseline':nxt.decode('ascii')}

def checked_stage(stage,owner_uid):
    directory(stage,owner_uid,0o700)
    names=('approval','old-profile','new-profile','old-manifest','new-manifest','old-baseline','new-baseline','old-genesis','new-genesis','transition','initial-authority')
    return {k:read_exact(stage/(k+'.json'),owner_uid,0o400,LIMIT) for k in names}

def activation(stage,journal,*,ack_raw,base,code,config,new_code,observe,read_slot,verify_terminal,
             baseline_public,baseline_pin,quiescent,authority,api,now,clock,owner_uid=0):
    """Executor-only file switch. Caller separately freezes Site + stops V2
    timers, never the bot. No restart. All previous public metadata/code are
    retained. Any interrupted write blocks automatic replay and requires
    owner reconciliation; receipt not emitted before exact post-validation.
    """
    stage=pathlib.Path(stage);base,code,config,new_code=map(pathlib.Path,(base,code,config,new_code))
    directory(base,owner_uid,0o700);directory(config,owner_uid,0o755)
    s=checked_stage(stage,owner_uid);t=decode(s['transition']);old=decode(s['old-profile'])
    ack=site_receipt(ack_raw,'activate',old['siteSPKI'],old['siteKeySha256'],now)
    require(fields(t,TRANSITION_FIELDS) and t['protocol']==PROTOCOL and t['releaseAuthority'] is False and
      all(t[k]==ack[k] for k in ACK_EXTRA-{'transitionSha256'} | {'transitionId','oldProfileSha256','newProfileSha256','oldGenesisSha256',
        'newGenesisSha256','terminalReceiptSha256','oldBaselineSha256','oldBuilderTreeSha','newBuilderTreeSha','oldWorkflowSha256','newWorkflowSha256','oldCodeManifestSha256','newCodeManifestSha256','reviewedSourceSha'}) and
      ack['transitionSha256']==sha(s['transition']) and t['createdAt']<=ack['approvedAt'],'profile-activation-ack-binding')
    ap=site_receipt(s['approval'],'prepare',old['siteSPKI'],old['siteKeySha256'],t['createdAt'])
    require(all(ap[k]==ack[k] for k in APPROVAL_FIELDS-{'action','approvedAt','expiresAt'}),'profile-prepare-activation-binding')
    require(not os.path.lexists(stage/'activation.intent') and not os.path.lexists(stage/'activation.complete'),'profile-activation-already-attempted')
    old,new=profile_pair(s['old-profile'],s['new-profile'],ack)
    require(sha(s['old-manifest'])==t['oldCodeManifestSha256'] and sha(s['new-manifest'])==t['newCodeManifestSha256'] and
      sha(s['old-baseline'])==t['oldBaselineSha256'] and sha(s['new-baseline'])==t['newBaselineSha256'],'profile-stage-drift')
    verify_reviewed_source(ack,s['old-manifest'],s['new-manifest'],api)
    d,policy=verify_enrollment(s['old-baseline'],baseline_public,baseline_pin)
    nd,_=verify_enrollment(s['new-baseline'],baseline_public,baseline_pin)
    require(nd=={**d,'profileSha256':ack['newProfileSha256']},'profile-activation-baseline')
    old_transport=canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':ack['oldProfileSha256'],'codeManifestSha256':t['oldCodeManifestSha256']})
    new_transport=canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':ack['newProfileSha256'],'codeManifestSha256':t['newCodeManifestSha256']})
    with journal.lock():
        unused(journal);require(quiescent() is True,'profile-not-quiescent')
        expected_authority=decode(s['initial-authority'])['sha256'];require(matches(HEX64,expected_authority) and authority()==expected_authority,'profile-authority-drift')
        m=manifest(s['old-manifest'],code,owner_uid);n=manifest(s['new-manifest'],new_code,owner_uid)
        # This repair requires only the CI packer adapter byte change. Every
        # installed root module except it must be identical; no arbitrary code.
        require(set(n['files'])==set(m['files']) and
          {k for k in n['files'] if n['files'][k]!=m['files'][k]}=={'github_node_pack_v2.py'},'profile-code-scope')
        require(read_exact(base/'profile.json',owner_uid,0o400,32768)==s['old-profile'] and
          read_exact(base/'public-baseline.json',owner_uid,0o400,LIMIT)==s['old-baseline'] and
          read_exact(config/'transport-profile.json',owner_uid,0o444,8192)==old_transport,'profile-installed-old-pin')
        g=decode(s['old-genesis'],LIMIT);live=observe()
        require(canonical(live_identity(ap,g,live,d,policy,read_slot,verify_terminal))==s['new-genesis'],'profile-live-before')
        # Archives are private, same data only; never move identity keys,
        # native snapshots, production/controller directories or journals.
        backup=stage/'previous-code';require(not os.path.lexists(backup),'profile-archive-exists')
        require(code.parent==new_code.parent and code.stat().st_dev==new_code.stat().st_dev==stage.stat().st_dev,'profile-atomic-code-filesystem')
        claimed_at=clock();require(type(claimed_at) is int and now<=claimed_at<ack['expiresAt'],'profile-activation-expired-before-intent')
        exclusive(stage/'activation.intent',canonical({'transitionSha256':sha(s['transition']),'ackSha256':sha(ack_raw),'claimedAt':claimed_at,'releaseAuthority':False}))
        exclusive(stage/'site-activation-ack.json',ack_raw);exclusive(stage/'old-transport.json',old_transport)
        sync(stage)
        require(quiescent() is True and authority()==expected_authority,'profile-quiescence-or-authority-lost')
        os.rename(code,backup);sync(code.parent);sync(stage)
        os.rename(new_code,code);sync(code.parent)
        # Write exact replacement alongside each current file, fsync/rename.
        for dest,b,mode in ((base/'profile.json',s['new-profile'],0o400),(base/'public-baseline.json',s['new-baseline'],0o400),
                           (config/'transport-profile.json',new_transport,0o444)):
            require(quiescent() is True and authority()==expected_authority,'profile-quiescence-or-authority-lost')
            tmp=dest.with_name('.profile-transition-'+ack['transitionId']+'-'+dest.name)
            exclusive(tmp,b,mode);os.replace(tmp,dest);sync(dest.parent)
        require(quiescent() is True and authority()==expected_authority and manifest(s['new-manifest'],code,owner_uid)==n and
          read_exact(base/'profile.json',owner_uid,0o400,32768)==s['new-profile'] and
          read_exact(base/'public-baseline.json',owner_uid,0o400,LIMIT)==s['new-baseline'] and
          read_exact(config/'transport-profile.json',owner_uid,0o444,8192)==new_transport,'profile-installed-new-pin')
        require(canonical(live_identity(ap,g,observe(),d,policy,read_slot,verify_terminal))==s['new-genesis'],'profile-live-after')
        r={'status':'EXECUTOR_PROFILE_SWITCHED_NO_BOT_RESTART_NO_RELEASE','transitionId':ack['transitionId'],
           'transitionSha256':sha(s['transition']),'profileSha256':ack['newProfileSha256'],
           'oldProfileSha256':ack['oldProfileSha256'],'terminalReceiptSha256':ack['terminalReceiptSha256'],'claimedAt':claimed_at,'releaseAuthority':False}
        h=exclusive(stage/'activation.complete',canonical(r));sync(stage)
        return {'kind':'root-profile-transition-complete-v2','transitionId':ack['transitionId'],'transitionSha256':sha(s['transition']),
                'activationReceiptSha256':h,'profileSha256':ack['newProfileSha256'],'claimedAt':claimed_at,'releaseAuthority':False}

def machine_message(route,data,sign,now,nonce):
    """One-shot externally forwarded root envelope. No token/network.
    Kept outside the installed root/transport executable closure so that the
    bootstrap repair changes only the reviewed packer adapter itself.
    """
    allowed={'release/profile-transition':'root-profile-transition-v2',
      'release/profile-transition-complete':'root-profile-transition-complete-v2'}
    require(route in allowed and data.get('kind')==allowed[route] and type(now) is int and matches(TICKET,nonce),'profile-machine-route')
    from machine_v2 import PROTOCOL as MACHINE,PREFIX
    b=canonical(data).decode('ascii')
    sig=sign('\n'.join((MACHINE,'POST '+PREFIX+route,str(now),nonce,b,'')).encode('ascii'))
    require(type(sig) is bytes and len(sig)==64,'profile-machine-signature')
    raw=canonical({'protocol':MACHINE,'at':now,'nonce':nonce,'data':b,'signature':base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')})
    require(len(raw)<=LIMIT,'profile-machine-size')
    return raw

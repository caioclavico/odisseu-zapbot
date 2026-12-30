"""Distinct healthy cold-bootstrap for reviewed V4 normal executor + independent
recovery plane. Not a failed release, not a publication, no physical mutation.
Root helper and installer must be separately staged and owner authorized.
"""
import base64,os
from plan_contract import canonical,decode,fields,require,matches,sha,HEX64,HEX40,TICKET,pinned_ed25519_verifier
from lifecycle_v2 import _identity
from prior_restore_reconciliation_v2 import signed
from phase_journal import Journal

PROTOCOL='odisseu-contabo-recovery-bootstrap-v4-cold'
ROOT_PROTOCOL=PROTOCOL+'-root';ACK_PROTOCOL=PROTOCOL+'-activate';COMPLETE_PROTOCOL=PROTOCOL+'-complete'
REQUEST={'oldProfileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','priorIdentity','oldCodeManifestSha256','newCodeManifestSha256','oldBaselineSha256','newBaselineSha256','oldBuilderTreeSha','newBuilderTreeSha','newProfileSha256','newEvidenceSha256','reviewedSourceSha','independentCodeManifestSha256','independentRootSPKI','independentRootKeySha256','independentTransportSPKI','independentTransportKeySha256','independentSiteSPKI','independentSiteKeySha256','independentEnvelopePublicSPKI','independentEnvelopeKeySha256','independentTokenEnvelopeSha256','releaseAuthority','previousPriorIdentity','coldEvidenceSha256'}
APPROVAL=REQUEST|{'protocol','action','ticket','approvedAt','expiresAt'}
ROOT_FIELDS=REQUEST|{'protocol','kind','ticket','approvalSha256','claimedAt','physicalEvidenceSha256','current'}
ACK_FIELDS={'protocol','action','ticket','rootReceiptSha256','oldProfileSha256','newProfileSha256','newCodeManifestSha256','newBaselineSha256','newBuilderTreeSha','independentCodeManifestSha256','approvedAt','expiresAt','releaseAuthority'}
COMPLETE_FIELDS={'protocol','kind','ticket','rootReceiptSha256','ackSha256','oldProfileSha256','newProfileSha256','newCodeManifestSha256','newBaselineSha256','newBuilderTreeSha','independentCodeManifestSha256','oldEpochArchiveSha256','claimedAt','releaseAuthority'}

def verify_request(p):
    require(fields(p,REQUEST) and p['releaseAuthority'] is False and all(matches(HEX64,p[k]) for k in p if k.endswith('Sha256')) and all(matches(HEX40,p[k]) for k in ('oldBuilderTreeSha','newBuilderTreeSha','reviewedSourceSha')) and p['oldProfileSha256']!=p['newProfileSha256'] and p['oldCodeManifestSha256']!=p['newCodeManifestSha256'] and p['oldBuilderTreeSha']!=p['newBuilderTreeSha'],'bootstrap-pins')
    from cold_bootstrap_evidence_v4 import identity_transition
    identity_transition(p['previousPriorIdentity'],p['priorIdentity'])
    keys=[]
    for role in ('Root','Transport','Site'):
        public=p['independent'+role+'SPKI'];pin=p['independent'+role+'KeySha256'];pinned_ed25519_verifier(public,pin);keys.append(pin)
    require(len(set(keys))==3,'bootstrap-independent-key-alias')
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
    raw=base64.b64decode(p['independentEnvelopePublicSPKI'],validate=True)
    key=load_der_public_key(raw);require(sha(raw)==p['independentEnvelopeKeySha256'] and isinstance(key,RSAPublicKey) and key.key_size>=3072,'bootstrap-envelope-key')
    return p

def approval(raw,verify_site,now):
    p=signed(raw,PROTOCOL,verify_site)
    require(fields(p,APPROVAL) and p['protocol']==PROTOCOL and p['action']=='enroll-independent-recovery' and matches(TICKET,p['ticket']) and all(type(x) is int for x in (now,p['approvedAt'],p['expiresAt'])) and p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800,'bootstrap-owner-approval')
    verify_request({k:p[k] for k in REQUEST});return p

def empty_epoch(j):
    require(j.locked and not any(os.path.lexists(j.path/n) for n in ('active.json','candidate-pipeline-active.json')) and {f.name for f in j.path.iterdir()}=={'lock'},'bootstrap-epoch-not-empty')

def stage(j,raw,verify_site,observe,verify_new,clock,sign_root,verify_root):
    require(type(j) is Journal,'bootstrap-journal')
    p=approval(raw,verify_site,clock());name='bootstrap-'+p['ticket']
    with j.lock():
        empty_epoch(j);stable=observe(p)
        require(matches(HEX64,stable) and verify_new(p,stable)==p['newEvidenceSha256'],'bootstrap-independent-proof')
        at=clock();require(p['approvedAt']<=at<p['expiresAt'],'bootstrap-expired')
        j._write(name+'-intent.json',{'approval':p,'approvalSha256':sha(raw),'claimedAt':at,'physicalEvidenceSha256':stable,'releaseAuthority':False},True)
        require(observe(p)==stable and verify_new(p,stable)==p['newEvidenceSha256'] and {f.name for f in j.path.iterdir()}=={'lock',name+'-intent.json'},'bootstrap-postclaim-drift')
        receipt={k:p[k] for k in REQUEST};receipt.update(protocol=ROOT_PROTOCOL,kind='root-recovery-bootstrap-v4-cold-no-release',ticket=p['ticket'],approvalSha256=sha(raw),claimedAt=at,physicalEvidenceSha256=stable,current=p['priorIdentity'])
        body=canonical(receipt);env=canonical({'payload':body.decode('ascii'),'signature':base64.b64encode(sign_root(ROOT_PROTOCOL.encode()+b'\n'+body)).decode('ascii')})
        require(signed(env,ROOT_PROTOCOL,verify_root)==receipt,'bootstrap-root-signature')
        j._write(name+'-terminal.json',{'envelope':env.decode('ascii'),'envelopeSha256':sha(env)},True);return env

def verify_ack(raw,verify_site,root_raw,verify_root,approval_raw,now,new_baseline,new_manifest):
    r=signed(root_raw,ROOT_PROTOCOL,verify_root);p=approval(approval_raw,verify_site,r['claimedAt']);a=signed(raw,ACK_PROTOCOL,verify_site)
    require(fields(r,ROOT_FIELDS) and r['protocol']==ROOT_PROTOCOL and r['kind']=='root-recovery-bootstrap-v4-cold-no-release' and r['ticket']==p['ticket'] and r['approvalSha256']==sha(approval_raw) and all(r[k]==p[k] for k in REQUEST) and r['current']==p['priorIdentity'] and matches(HEX64,r['physicalEvidenceSha256']),'bootstrap-root-pins')
    require(fields(a,ACK_FIELDS) and a['protocol']==ACK_PROTOCOL and a['action']=='activate-recovery-bootstrap' and a['releaseAuthority'] is False and a['ticket']==p['ticket'] and a['rootReceiptSha256']==sha(root_raw) and all(a[k]==r[k] for k in ACK_FIELDS&REQUEST) and a['newBaselineSha256']==sha(new_baseline) and a['newCodeManifestSha256']==sha(new_manifest) and all(type(x) is int for x in (now,a['approvedAt'],a['expiresAt'])) and r['claimedAt']<=a['approvedAt']<=now<a['expiresAt']<=a['approvedAt']+1800,'bootstrap-activation-ack')
    return a

def verify_completion(raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,new_baseline,new_manifest):
    c=signed(raw,COMPLETE_PROTOCOL,verify_root);a=verify_ack(ack_raw,verify_site,root_raw,verify_root,approval_raw,c['claimedAt'],new_baseline,new_manifest)
    require(fields(c,COMPLETE_FIELDS) and c['protocol']==COMPLETE_PROTOCOL and c['kind']=='root-recovery-bootstrap-activated-v4-cold-no-release' and c['releaseAuthority'] is False and c['ticket']==a['ticket'] and c['ackSha256']==sha(ack_raw) and c['rootReceiptSha256']==sha(root_raw) and all(c[k]==a[k] for k in COMPLETE_FIELDS&ACK_FIELDS-{'protocol','kind','claimedAt','releaseAuthority'}) and matches(HEX64,c['oldEpochArchiveSha256']),'bootstrap-completion')
    return c

RESUME_PROTOCOL=PROTOCOL+'-resume'
RESUME_FIELDS={'protocol','action','ticket','rootReceiptSha256','ackSha256','activationCompleteSha256','oldProfileSha256','newProfileSha256','newCodeManifestSha256','newBaselineSha256','newBuilderTreeSha','independentCodeManifestSha256','approvedAt','expiresAt','releaseAuthority'}

def verify_resume(raw,verify_site,completion_raw,verify_root,ack_raw,root_raw,approval_raw,new_baseline,new_manifest,now):
    c=verify_completion(completion_raw,verify_root,ack_raw,verify_site,root_raw,approval_raw,new_baseline,new_manifest)
    p=signed(raw,RESUME_PROTOCOL,verify_site)
    require(fields(p,RESUME_FIELDS) and p['protocol']==RESUME_PROTOCOL and p['action']=='resume-bootstrap-executors' and p['releaseAuthority'] is False and p['activationCompleteSha256']==sha(completion_raw) and all(p[k]==c[k] for k in ('ticket','rootReceiptSha256','ackSha256','oldProfileSha256','newProfileSha256','newCodeManifestSha256','newBaselineSha256','newBuilderTreeSha','independentCodeManifestSha256')) and all(type(x) is int for x in (now,p['approvedAt'],p['expiresAt'])) and c['claimedAt']<=p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+300,'bootstrap-resume-permission')
    return p

def reenrollment_evidence(p,stable,old_profile,new_profile,old_host,new_host,old_baseline,new_baseline,old_manifest,new_manifest,new_evidence,baseline_public,baseline_pin,verify_reviewed,read_slot):
    """Healthy bootstrap changes only code/profile metadata; exact current
    holder images/source and baseline slots unchanged. Only historical host
    identity/current stage/exporter metadata changes to proven cold evidence."""
    from github_node_pack_v2 import verify_enrollment
    old=decode(old_profile);nxt=decode(new_profile);before=decode(old_host);after=decode(new_host)
    require(sha(old_profile)==p['oldProfileSha256'] and sha(new_profile)==p['newProfileSha256'] and sha(old_manifest)==p['oldCodeManifestSha256'] and sha(new_manifest)==p['newCodeManifestSha256'] and old['builderTreeSha']==p['oldBuilderTreeSha'] and nxt['builderTreeSha']==p['newBuilderTreeSha'] and sha(old_host)==old['hostProfileSha256'] and sha(new_host)==nxt['hostProfileSha256'] and before['initial']==p['previousPriorIdentity'] and after['initial']==p['priorIdentity'] and sha(new_evidence)==nxt['evidenceSha256'],'bootstrap-profile-pins')
    allow={'initial','initialStage','initialStatus','initialExporterSha256'}
    require(set(before)==set(after) and all(before[k]==after[k] for k in before if k not in allow) and before['initialStage']!=after['initialStage'] and after['initialStatus']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE' and before['initialExporterSha256']!=after['initialExporterSha256'],'cold-bootstrap-host-scope')
    require(old.get('recoveryProtocol')=='v3' and nxt['recoveryProtocol']=='v4-cold-bootstrap' and nxt['coldEvidenceSha256']==p['coldEvidenceSha256'] and nxt['parentRootReceiptSha256']==p['parentRootReceiptSha256'] and nxt['parentActivationCompleteSha256']==p['parentActivationCompleteSha256'] and nxt['priorRestoreEvidenceSha256']==old['priorRestoreEvidenceSha256'] and nxt['independentCodeManifestSha256']==p['independentCodeManifestSha256'] and matches(HEX64,nxt['bootstrapEvidenceSha256']),'bootstrap-profile-parent')
    mutable={'workflowSha256','builderTreeSha','evidenceSha256','recoveryProtocol','parentRootReceiptSha256','parentActivationCompleteSha256','bootstrapEvidenceSha256','independentCodeManifestSha256','coldEvidenceSha256','hostProfileSha256'}
    require(set(nxt)-mutable==set(old)-mutable and all(old[k]==nxt[k] for k in old if k not in mutable),'bootstrap-profile-scope')
    require(sha(old_baseline)==p['oldBaselineSha256'] and sha(new_baseline)==p['newBaselineSha256'],'bootstrap-baseline-pins')
    b,policy=verify_enrollment(old_baseline,baseline_public,baseline_pin);nb,np=verify_enrollment(new_baseline,baseline_public,baseline_pin)
    require(nb=={**b,'profileSha256':p['newProfileSha256']} and policy.profile_sha==p['oldProfileSha256'] and np.profile_sha==p['newProfileSha256'] and (b['previousSourceSha'],b['previousVersion'])==(p['priorIdentity']['revision'],p['priorIdentity']['version']) and {k:sha(read_slot(k,policy)) for k in policy.slots}==b['baselineFileHashes'],'bootstrap-baseline-same')
    require(matches(HEX64,stable) and verify_reviewed(p,nxt,new_manifest) is True,'bootstrap-reviewed-code')
    return sha(canonical({'protocol':ROOT_PROTOCOL,'physicalEvidenceSha256':stable,'oldProfileSha256':p['oldProfileSha256'],'newProfileSha256':p['newProfileSha256'],'coldEvidenceSha256':p['coldEvidenceSha256'],'newHostProfileSha256':sha(new_host),'newCodeManifestSha256':p['newCodeManifestSha256'],'newBaselineSha256':p['newBaselineSha256'],'reviewedSourceSha':p['reviewedSourceSha'],'independentCodeManifestSha256':p['independentCodeManifestSha256'],'independentTokenEnvelopeSha256':p['independentTokenEnvelopeSha256'],'parentRootReceiptSha256':p['parentRootReceiptSha256'],'parentActivationCompleteSha256':p['parentActivationCompleteSha256'],'releaseAuthority':False}))

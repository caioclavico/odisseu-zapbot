"""Distinct signed supersession of an already claimed, fenced frozen start.

This module authenticates historical receipts and actual unchanged frozen
physical evidence. It grants no start, code change or epoch activation by
itself. The original failed start remains immutable, never marked successful.
"""
import os,pathlib,re,stat
from plan_contract import canonical,decode,fields,require,sha,matches,HEX40,HEX64,TICKET
from lifecycle_v2 import _identity,checkpoint
from prior_restore_reconciliation_v2 import signed
from coherent_frozen_host_upgrade_v2 import PINS as BASE_PINS,FLAGS,REQUEST as BASE_REQUEST
from coherent_frozen_transition_v2 import sign,start as prior_start,PREPARED_FIELDS
from candidate_builder import exclusive,sync
from preparation_bridge import directory,read_exact
from repeated_recovery_entry_v3 import read,verifier
from admitted_host_v2 import ROOT,CUT,CTRL,COHERENT_HOST_CODE,COHERENT_HOST_CODE_V1,valid_host_code
from root_node_controls_v2 import roles
from entry_v2 import BASE

# Receipt verification is used by the intentionally smaller normal root
# manifest. Physical operations live in the independent/owner tool only;
# importing these lazily preserves the pure verification dependency closure.
def storage_identity(h,top):
    from coherent_frozen_runtime_v2 import storage_identity as check
    return check(h,top)
def quiet(h):
    from runtime_incident_entry_v1 import quiet as check
    return check(h)
def stagefolder(ticket):
    from coherent_frozen_entry_v2 import stagefolder as check
    return check(ticket)
def staged_context(ticket):
    from coherent_frozen_entry_v2 import staged_context as check
    return check(ticket)
PROTOCOL='odisseu-contabo-frozen-coherent-repair-v1';EVIDENCE=PROTOCOL+'-evidence'
EXTRA={'supersededTicket','supersededPreparedReceiptSha256','supersededStartApprovalSha256','supersededStartIntentSha256','supersededStartLogSha256','supersededProfileSha256'}
PINS=BASE_PINS|EXTRA;REQUEST=BASE_REQUEST|EXTRA
EVIDENCE_FIELDS=PINS|FLAGS|{'protocol','kind','hostBootSha256','checkpointFloor','observedAt','releaseAuthority'}

def evidence(raw,verify,now):
    x=signed(raw,EVIDENCE,verify)
    require(fields(x,EVIDENCE_FIELDS) and x['protocol']==EVIDENCE and x['kind']=='root-exact-frozen-prior-no-release' and x['releaseAuthority'] is False and all(x[k] is True for k in FLAGS) and all(matches(HEX64,v) for k,v in x.items() if k.endswith('Sha256')) and matches(TICKET,x['supersededTicket']) and matches(TICKET,x['failedReleaseTicket']) and x['supersededTicket']!=x['failedReleaseTicket'] and x['supersededProfileSha256']!=x['profileSha256'] and type(x['observedAt']) is int and x['observedAt']<=now<=x['observedAt']+3600,'coherent-repair-evidence')
    _identity(x['previousIdentity'],True);_identity(x['frozenIdentity'],True);checkpoint(x['checkpointFloor'])
    require(all(x['previousIdentity'][k]==x['frozenIdentity'][k] for k in x['previousIdentity'] if k not in ('claimSha256','enrollmentSha256')) and all(x['previousIdentity'][k]!=x['frozenIdentity'][k] for k in ('claimSha256','enrollmentSha256')),'coherent-repair-same-holders')
    return x

def approval(raw,vs,er,vr,now,review):
    p=signed(raw,PROTOCOL,vs);e=evidence(er,vr,now)
    require(fields(p,REQUEST) and p['protocol']==PROTOCOL and p['action']=='install-reviewed-coherent-host-code-frozen-only' and p['releaseAuthority'] is False and matches(TICKET,p['ticket']) and p['ticket'] not in (e['failedReleaseTicket'],e['supersededTicket']) and all(matches(HEX64,v) for k,v in p.items() if k.endswith('Sha256')) and all(matches(HEX40,p[k]) for k in ('reviewedSourceSha','reviewedBuilderTreeSha','oldBuilderTreeSha')) and type(p['approvedAt']) is int and type(p['expiresAt']) is int and e['observedAt']<=p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800 and p['approvedAt']<=e['observedAt']+1800,'coherent-repair-owner')
    require(p['frozenEvidenceSha256']==sha(er) and all(p[k]==e[k] for k in PINS),'coherent-repair-owner-pins')
    require(p['oldHostCodeManifestSha256']==sha(canonical(review['oldCode'])) and p['newHostCodeManifestSha256']==sha(canonical(review['newCode'])) and p['oldTemplateSha256']==sha(canonical(review['oldTemplates'])) and p['newTemplateSha256']==sha(canonical(review['newTemplates'])) and review['releaseAuthority'] is False,'coherent-repair-owner-review')
    return p,e

def failed_start(t,old_owner,old_evidence,old_review,old_prepared,r,vs,vr,*,base=None,uid=0):
    """Root-only local immutable inputs, no retries or history alteration."""
    base=BASE if base is None else base
    def get(path,mode=0o400,limit=131072):return read(path,mode,limit) if uid==0 else read_exact(path,uid,mode,limit)
    sr=get(t/'start-approval.json');intent_raw=get(t/'start.intent');from plan_contract import decode
    intent=decode(intent_raw);require(fields(intent,{'approvalSha256','preparedReceiptSha256','claimedAt','releaseAuthority'}) and intent['approvalSha256']==sha(sr) and intent['preparedReceiptSha256']==sha(old_prepared) and intent['releaseAuthority'] is False,'coherent-repair-claimed-start')
    start=prior_start(sr,vs,old_prepared,vr,old_owner,old_evidence,old_review,intent['claimedAt'])
    require(start['ticket']==r['ticket'] and decode(get(t/'frozen.intent'))=={'phase':'frozen','identity':r['current'],'releaseAuthority':False} and not any(os.path.lexists(t/n) for n in ('frozen.complete','prior-ready.intent','prior-ready.complete','telemetry.intent','telemetry.complete','ready-receipt.json','root-receipt.json','activation.intent','activation.complete','owner-ack-input.json')),'coherent-repair-start-not-completed')
    arc=base/('coherent-frozen-upgrade-'+r['ticket']);log=get(arc/'start-frozen.log',0o600,2*1024*1024)
    require(not re.search(rb'^NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE [1-9][0-9]*$',log,re.M) and re.search(rb'^STEADY_CONTROLLER_FENCED_NO_RELEASE(?: |$)',log,re.M) and re.search(rb'^FROZEN_START_REFUSED_PRESERVED(?: |$)',log,re.M) and not any(os.path.lexists(arc/n) for n in ('fresh-release-proof.log','prior-release.log','telemetry-repin')),'coherent-repair-sealed-failed-start')
    return {'supersededTicket':r['ticket'],'supersededPreparedReceiptSha256':sha(old_prepared),'supersededStartApprovalSha256':sha(sr),'supersededStartIntentSha256':sha(intent_raw),'supersededStartLogSha256':sha(log),'supersededProfileSha256':r['newProfileSha256']}

def native_marker_pins(h,x,r):
    """Preflight exact old observer mailbox before any code/claim mutation.
    Only a complete known previous response may be archived. Fresh proof
    afterwards always uses current prepared claim; old witness is not reused.
    """
    ready=ROOT/'native-proof'/'ready.txt';req=ROOT/'native-requests'/'request.txt'
    proof_dir=ready.parent;request_dir=req.parent
    if not any(proof_dir.iterdir()) and not any(request_dir.iterdir()):return None
    require(read_exact(ready,10001,0o600,128)==b'READY_NO_AUTHORITY\n','coherent-repair-native-ready')
    raw=read_exact(req,0,0o444,128);m=re.fullmatch(rb'nonce=([a-f0-9]{64})\n',raw);require(m,'coherent-repair-native-request')
    response=proof_dir/(m[1].decode()+'.txt');expected={ready}
    if not response.exists():
        require(set(proof_dir.iterdir())==expected and set(request_dir.iterdir())=={req},'coherent-repair-native-marker-inventory');return {'pins':x['pins'],'files':{'ready':sha(read_exact(ready,10001,0o600,128)),'request':sha(raw)}}
    expected.add(response);require(set(proof_dir.iterdir())==expected and set(request_dir.iterdir())=={req},'coherent-repair-native-marker-inventory')
    # Prior physical archive explicitly pins the claim used for the prior
    # read-only checkpoint before the already-prepared holder rotation.
    arc=BASE/('coherent-frozen-upgrade-'+r['ticket']);old=decode(read(arc/'old-claim.json'))
    require(old['sha256']==r['frozenIdentity']['claimSha256'] and sha(h.c._canonical(old['claim']))==old['sha256'],'coherent-repair-native-old-claim')
    oldpins=h.c.witness_pins(old)
    require(all(oldpins[k]==x['pins'][k] for k in ('pokemon-db-id','platform-db-id')),'coherent-repair-native-db-identity')
    raw_response=h.no._read(response,10001);h.no.parse_response(raw_response,m[1].decode(),x['pins'])
    # Native observer messages identify databases, not claim IDs; this is
    # merely an archive of the previously known same DB response, never proof.
    return {'pins':x['pins'],'files':{'ready':sha(read_exact(ready,10001,0o600,128)),'request':sha(raw),'response':sha(raw_response)}}

def boot_hash():return sha(pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes())

def observe_context(ctx,clock):
    t,o,er,review,rr,r,np,h,parent,vs,root,bp,bpin,j,ij=ctx
    ticket=r['ticket'];require(t==stagefolder(ticket),'coherent-repair-observe-stage')
    require(j.locked and ij.locked,'coherent-repair-observe-lock')
    anchors=failed_start(t,o,er,review,rr,r,vs,verifier(root))
    require(j._checked('coherent-frozen-'+ticket+'-prepared.json')=={'envelope':rr.decode(),'envelopeSha256':sha(rr),'releaseAuthority':False} and sha(canonical(j._checked('active.json')))==r['failedReleaseSha256'] and sha(canonical(j._checked('candidate-pipeline-active.json')))==r['candidateProofSha256'] and {f.name for f in ij.path.iterdir()}=={'epoch-anchor.json','lock'},'coherent-repair-journal')
    x=h.context();h.staged_top=lambda _:None
    require(x['identity']==r['current'] and x['stage'].name==r['stage'] and sha(read(x['stage']/'seal.json'))==r['sealSha256'] and valid_host_code(h.cfg['hostCode']) and all(h.cfg['hostCode'][n]==v for n,v in COHERENT_HOST_CODE_V1.items()),'coherent-repair-prepared-host')
    svc=h.service();require(quiet(h) is True and svc.get('ActiveState')=='inactive' and svc.get('MainPID')=='0' and svc.get('Result')=='success' and h.marker_frozen() and h.node_quiescent() and not any(os.path.lexists(p) for p in (x['stage']/'REVOKED',ROOT/'witness-public'/'frame.edn',ROOT/'node-release'/'release.json',CUT/'release-attempt.json')),'coherent-repair-physically-frozen')
    require(h.verify_frozen(x)==roles(x['top']) and h.verify_frozen(x)==roles(x['top']),'coherent-repair-frozen-topology');h.source(x)
    require(not os.path.lexists(CUT/'node-maintenance-before-release.json'),'coherent-repair-old-release-before-marker');native_marker_pins(h,x,r)
    storage=storage_identity(h,x['top']);require(storage==r['storageContinuitySha256'],'coherent-repair-storage-continuity')
    boot=boot_hash();old_ev=signed(er,'odisseu-contabo-frozen-coherent-host-upgrade-v2-evidence',verifier(root));require(boot==old_ev['hostBootSha256'],'coherent-repair-same-boot')
    body={**{k:r[k] for k in BASE_PINS if k!='frozenIdentity'},**anchors,'protocol':EVIDENCE,'kind':'root-exact-frozen-prior-no-release','frozenIdentity':r['current'],'hostBootSha256':boot,'storageContinuitySha256':storage,'checkpointFloor':r['checkpoint'],'observedAt':clock(),'releaseAuthority':False,**{k:True for k in FLAGS}}
    return body,x

def observe_failed_start(ticket,clock):
    ctx=staged_context(ticket);root=ctx[10];j,ij=ctx[-2:]
    with j.lock(),ij.lock():
        body,x=observe_context(ctx,clock);env=sign(body,EVIDENCE,root.sign,verifier(root));require(evidence(env,verifier(root),clock())==body,'coherent-repair-signed-evidence')
        return env

def plan(old_code,old_templates,reviewed):
    from topology_guard_wiring import repair_coherent_templates
    require(valid_host_code(old_code) and all(old_code[n]==v for n,v in COHERENT_HOST_CODE_V1.items()) and set(reviewed)==set(COHERENT_HOST_CODE) and all(sha(reviewed[n])==v for n,v in COHERENT_HOST_CODE.items()),'coherent-repair-code-closure')
    new_code={**old_code,**COHERENT_HOST_CODE}
    oldpins={k:sha(v) for k,v in old_templates.items()};nt=repair_coherent_templates(old_templates['controller.py'],old_templates['prove-release.py'],old_templates['start-frozen.py'],oldpins,old_code,new_code)
    return {'oldCode':old_code,'newCode':new_code,'oldTemplates':oldpins,'newTemplates':{k:sha(v) for k,v in nt.items()},'releaseAuthority':False},nt

def install_repair_frozen_only(archive,controller_root,templates_root,review,old_templates,new_templates,reviewed,*,owner_raw,verify_site,evidence_raw,verify_root,clock,journal,independent_journal,verify_frozen,provenance,uid=0):
    """Exclusive filesystem transaction, not operational entry. Any interruption
    preserves intent and archive; no automatic rollback or retry. Fixed caller
    must authenticate physical current state and use an isolated fresh probe.
    """
    EXISTING=('physical_topology.py','coherent_topology_observation.py');ADDED=();TEMPLATES=('controller.py','prove-release.py','start-frozen.py')
    ar,cr,tr=map(pathlib.Path,(archive,controller_root,templates_root));directory(ar.parent,uid,0o700)
    directory(tr,uid,0o700)
    cs=cr.lstat();require(cr.resolve()==cr and stat.S_ISDIR(cs.st_mode) and cs.st_uid==uid and stat.S_IMODE(cs.st_mode) in (0o700,0o755),'coherent-frozen-controller-directory')
    require(journal.locked and independent_journal.locked and journal.path!=independent_journal.path,'coherent-frozen-exclusive-locks')
    at=clock();p,e=approval(owner_raw,verify_site,evidence_raw,verify_root,at,review)
    require(ar.name=='coherent-frozen-repair-'+p['ticket'] and not os.path.lexists(ar),'coherent-frozen-attempt')
    require(provenance(p['reviewedSourceSha'],p['reviewedBuilderTreeSha'])==reviewed,'coherent-frozen-provenance')
    expected,nt=plan(review['oldCode'],old_templates,reviewed);require(expected==review and nt==new_templates,'coherent-frozen-plan-rederive')
    anchor=decode(read_exact(independent_journal.path/'epoch-anchor.json',uid,0o400,4096))
    require({x.name for x in independent_journal.path.iterdir()}=={'epoch-anchor.json','lock'} and anchor['profileSha256']==p['profileSha256'] and anchor['parentRootReceiptSha256']==p['parentRootReceiptSha256'] and anchor['activationCompleteSha256']==p['parentActivationCompleteSha256'] and anchor['codeManifestSha256']==p['independentCodeManifestSha256'] and anchor['releaseAuthority'] is False,'coherent-frozen-independent-empty')
    require(journal._checked('coherent-frozen-'+e['supersededTicket']+'-prepared.json')['envelopeSha256']==e['supersededPreparedReceiptSha256'],'coherent-repair-predecessor-preserved')
    f=journal._checked('active.json');require(sha(canonical(f))==e['failedReleaseSha256'] and f['planSha256']==e['failedPlanSha256'] and f['state']=='failed-preserved' and f['phase']=='candidate_readmitted' and f['ticket']==e['failedReleaseTicket'] and f['ticket']!=p['ticket'] and sha(canonical(journal._checked('candidate-pipeline-active.json')))==e['candidateProofSha256'] and not os.path.lexists(journal.path/('coherent-frozen-repair-'+p['ticket']+'-intent.json')),'coherent-frozen-original-failure')
    frozen={k:e[k] for k in FLAGS};frozen.update(identity=e['frozenIdentity'],hostBootSha256=e['hostBootSha256'],releaseAuthority=False)
    require(verify_frozen(review['oldCode'])==frozen,'coherent-frozen-preflight')
    def code_read(n):
        s=(cr/n).lstat();require(not s.st_mode&0o022,'coherent-frozen-code-writable')
        return read_exact(cr/n,uid,stat.S_IMODE(s.st_mode),1024*1024)
    old={n:code_read(n) for n in review['oldCode']}
    require({n:sha(v) for n,v in old.items()}==review['oldCode'] and all(not os.path.lexists(cr/n) for n in ADDED) and all(read_exact(tr/n,uid,0o400,131072)==v for n,v in old_templates.items()) and cr.stat().st_dev==tr.stat().st_dev==ar.parent.stat().st_dev,'coherent-frozen-old-files')
    require(clock()<p['expiresAt'] and verify_frozen(review['oldCode'])==frozen,'coherent-frozen-before-claim')
    at=clock();require(approval(owner_raw,verify_site,evidence_raw,verify_root,at,review)==(p,e),'coherent-frozen-final-claim-window')
    claim={'ticket':p['ticket'],'approvalSha256':sha(owner_raw),'evidenceSha256':sha(evidence_raw),'claimedAt':at,'identity':e['frozenIdentity'],'releaseAuthority':False}
    journal._write('coherent-frozen-repair-'+p['ticket']+'-intent.json',claim,True)
    ar.mkdir(mode=0o700);sync(ar.parent)
    exclusive(ar/'intent.json',canonical({'claim':claim,'review':review,'failedReleaseSha256':e['failedReleaseSha256'],'releaseAuthority':False}))
    exclusive(ar/'owner-approval.json',owner_raw);exclusive(ar/'frozen-evidence.json',evidence_raw);sync(ar)
    backup=ar/'old';backup.mkdir(mode=0o700);sync(ar)
    require(verify_frozen(review['oldCode'])==frozen,'coherent-frozen-post-claim-pre-swap')
    for n in EXISTING:
        require(code_read(n)==old[n],'coherent-frozen-code-drift')
        os.rename(cr/n,backup/n);sync(cr);sync(backup);exclusive(cr/n,reviewed[n],0o444);sync(cr)
    for n in ADDED:
        exclusive(cr/n,reviewed[n],0o444);sync(cr)
    for n in TEMPLATES:
        require(read_exact(tr/n,uid,0o400,131072)==old_templates[n],'coherent-frozen-template-drift')
        os.rename(tr/n,backup/n);sync(tr);sync(backup);exclusive(tr/n,new_templates[n]);sync(tr)
    require({n:sha(code_read(n)) for n in review['newCode']}==review['newCode'] and all(sha(read_exact(tr/n,uid,0o400,131072))==review['newTemplates'][n] for n in TEMPLATES) and sha(canonical(journal._checked('active.json')))==p['failedReleaseSha256'] and verify_frozen(review['newCode'])==frozen,'coherent-frozen-post-swap')
    require(set(x.name for x in backup.iterdir())==set(EXISTING)|set(TEMPLATES) and all(sha(read_exact(backup/n,uid,stat.S_IMODE((backup/n).lstat().st_mode),1024*1024))==review['oldCode'][n] for n in EXISTING) and all(sha(read_exact(backup/n,uid,0o400,131072))==review['oldTemplates'][n] for n in TEMPLATES),'coherent-frozen-archive-exact')
    done={'status':'COHERENT_HOST_CODE_INSTALLED_FROZEN_NO_RELEASE','ticket':p['ticket'],'identity':e['frozenIdentity'],'failedReleaseSha256':p['failedReleaseSha256'],'oldArchiveSha256':sha(canonical({n:sha(old[n]) for n in EXISTING}|review['oldTemplates'])),'newHostCodeManifestSha256':p['newHostCodeManifestSha256'],'newTemplateSha256':p['newTemplateSha256'],'releaseAuthority':False}
    exclusive(ar/'complete.json',canonical(done));sync(ar);return done

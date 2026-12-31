"""Strict frozen-only first-guard -> coherent-guard file transition.
No CLI, service, Docker, release, claim rotation or epoch activation code.
A reviewed operational adapter must authenticate the current signed epoch and
prove the physical frozen state under both executor locks. File completion
is NOT a release, a running host, or authority to resume an executor.
"""
import os,pathlib,stat
from plan_contract import canonical,decode,fields,require,sha,HEX40,HEX64,TICKET,matches
from lifecycle_v2 import _identity,checkpoint
from prior_restore_reconciliation_v2 import signed
from preparation_bridge import directory,read_exact
from candidate_builder import exclusive,sync
from admitted_host_v2 import HOST_CODE,GUARD_MODULE,GUARDED_TOPOLOGY_SHA,GUARD_SHA,COHERENT_HOST_CODE,valid_host_code
PROTOCOL='odisseu-contabo-frozen-coherent-host-upgrade-v2'
EVIDENCE=PROTOCOL+'-evidence'
TEMPLATES=('controller.py','prove-release.py','start-frozen.py')
EXISTING=('physical_topology.py',GUARD_MODULE)
ADDED=('holder_kernel_continuity.py','coherent_topology_observation.py')
FLAGS={'controllerInactive','frameAbsent','writerFrozen','nodeQuiescent','sourceRetired','topologyVerified','candidateAbsent','storageAlive','executorsPaused'}
PINS={'profileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','independentCodeManifestSha256','storageContinuitySha256','failedReleaseTicket','candidateProofSha256','failedReleaseSha256','failedPlanSha256','previousIdentity','frozenIdentity'}
EVIDENCE_FIELDS=PINS|FLAGS|{'protocol','kind','hostBootSha256','checkpointFloor','observedAt','releaseAuthority'}
REQUEST=PINS|{'protocol','action','ticket','frozenEvidenceSha256','oldHostCodeManifestSha256','newHostCodeManifestSha256','oldTemplateSha256','newTemplateSha256','oldNormalCodeManifestSha256','newNormalCodeManifestSha256','newIndependentCodeManifestSha256','oldBaselineSha256','oldBuilderTreeSha','unchangedKeysSha256','reviewedSourceSha','reviewedBuilderTreeSha','approvedAt','expiresAt','releaseAuthority'}
def plan(old_code,old_templates,reviewed):
    from topology_guard_wiring import upgrade_guarded_templates
    require(set(old_code)==set(HOST_CODE)|{GUARD_MODULE} and valid_host_code(old_code) and old_code['physical_topology.py']==GUARDED_TOPOLOGY_SHA and old_code[GUARD_MODULE]==GUARD_SHA and set(old_templates)==set(TEMPLATES) and set(reviewed)==set(COHERENT_HOST_CODE) and all(sha(reviewed[n])==v for n,v in COHERENT_HOST_CODE.items()),'coherent-frozen-reviewed-closure')
    new={**old_code,**COHERENT_HOST_CODE};require(valid_host_code(new),'coherent-frozen-host-code')
    oldtp={n:sha(v) for n,v in old_templates.items()};nt=upgrade_guarded_templates(*(old_templates[n] for n in TEMPLATES),oldtp,old_code,new)
    return {'oldCode':old_code,'newCode':new,'oldTemplates':oldtp,'newTemplates':{n:sha(v) for n,v in nt.items()},'releaseAuthority':False},nt
def evidence(raw,verify_root,now):
    x=signed(raw,EVIDENCE,verify_root)
    require(fields(x,EVIDENCE_FIELDS) and x['protocol']==EVIDENCE and x['kind']=='root-exact-frozen-prior-no-release' and x['releaseAuthority'] is False and matches(TICKET,x['failedReleaseTicket']) and all(x[k] is True for k in FLAGS) and all(matches(HEX64,v) for k,v in x.items() if k.endswith('Sha256')) and type(x['observedAt']) is int and x['observedAt']<=now<=x['observedAt']+3600,'coherent-frozen-evidence')
    _identity(x['previousIdentity'],True);_identity(x['frozenIdentity'],True);checkpoint(x['checkpointFloor'])
    require(all(x['previousIdentity'][k]==x['frozenIdentity'][k] for k in x['previousIdentity'] if k not in ('claimSha256','enrollmentSha256')) and all(x['previousIdentity'][k]!=x['frozenIdentity'][k] for k in ('claimSha256','enrollmentSha256')),'coherent-frozen-same-holders')
    return x
def approval(raw,verify_site,evidence_raw,verify_root,now,review):
    p=signed(raw,PROTOCOL,verify_site);e=evidence(evidence_raw,verify_root,now)
    require(fields(p,REQUEST) and p['protocol']==PROTOCOL and p['action']=='install-reviewed-coherent-host-code-frozen-only' and p['releaseAuthority'] is False and matches(TICKET,p['ticket']) and p['ticket']!=e['failedReleaseTicket'] and all(matches(HEX64,v) for k,v in p.items() if k.endswith('Sha256')) and all(matches(HEX40,p[k]) for k in ('reviewedSourceSha','reviewedBuilderTreeSha','oldBuilderTreeSha')) and type(p['approvedAt']) is int and type(p['expiresAt']) is int and p['approvedAt']<=now<p['expiresAt']<=p['approvedAt']+1800 and e['observedAt']<=p['approvedAt']<=e['observedAt']+1800,'coherent-frozen-owner-approval')
    require(p['frozenEvidenceSha256']==sha(evidence_raw) and all(p[k]==e[k] for k in PINS),'coherent-frozen-owner-evidence')
    require(p['oldHostCodeManifestSha256']==sha(canonical(review['oldCode'])) and p['newHostCodeManifestSha256']==sha(canonical(review['newCode'])) and p['oldTemplateSha256']==sha(canonical(review['oldTemplates'])) and p['newTemplateSha256']==sha(canonical(review['newTemplates'])) and review['releaseAuthority'] is False,'coherent-frozen-owner-review')
    return p,e
def reviewed_source(api,source,builder):
    """Read exact reviewed commit/tree through authorized existing GitHub API.
    Fetched files are not executed. Local wiring must match reviewed bytes.
    CI/source approval is an upstream admission step.
    """
    from repeated_recovery_entry_v3 import get_source,tree_at
    import topology_guard_wiring
    require(tree_at(api,source)==builder,'coherent-frozen-reviewed-builder')
    path='deploy/contabo-datomic-pro/runtime/'
    require(pathlib.Path(topology_guard_wiring.__file__).read_bytes()==get_source(api,source,path+'topology_guard_wiring.py'),'coherent-frozen-reviewed-wiring')
    code={n:get_source(api,source,path+n) for n in COHERENT_HOST_CODE}
    require(all(sha(code[n])==v for n,v in COHERENT_HOST_CODE.items()),'coherent-frozen-reviewed-source')
    return code
def install_frozen_only(archive,controller_root,templates_root,review,old_templates,new_templates,reviewed,*,owner_raw,verify_site,evidence_raw,verify_root,clock,journal,independent_journal,verify_frozen,provenance,uid=0):
    """Exclusive filesystem transaction, not operational entry. Any interruption
    preserves intent and archive; no automatic rollback or retry. Fixed caller
    must authenticate physical current state and use an isolated fresh probe.
    """
    ar,cr,tr=map(pathlib.Path,(archive,controller_root,templates_root));directory(ar.parent,uid,0o700)
    directory(tr,uid,0o700)
    cs=cr.lstat();require(cr.resolve()==cr and stat.S_ISDIR(cs.st_mode) and cs.st_uid==uid and stat.S_IMODE(cs.st_mode) in (0o700,0o755),'coherent-frozen-controller-directory')
    require(journal.locked and independent_journal.locked and journal.path!=independent_journal.path,'coherent-frozen-exclusive-locks')
    at=clock();p,e=approval(owner_raw,verify_site,evidence_raw,verify_root,at,review)
    require(ar.name=='coherent-frozen-upgrade-'+p['ticket'] and not os.path.lexists(ar),'coherent-frozen-attempt')
    require(provenance(p['reviewedSourceSha'],p['reviewedBuilderTreeSha'])==reviewed,'coherent-frozen-provenance')
    expected,nt=plan(review['oldCode'],old_templates,reviewed);require(expected==review and nt==new_templates,'coherent-frozen-plan-rederive')
    anchor=decode(read_exact(independent_journal.path/'epoch-anchor.json',uid,0o400,4096))
    require({x.name for x in independent_journal.path.iterdir()}=={'epoch-anchor.json','lock'} and anchor['profileSha256']==p['profileSha256'] and anchor['parentRootReceiptSha256']==p['parentRootReceiptSha256'] and anchor['activationCompleteSha256']==p['parentActivationCompleteSha256'] and anchor['codeManifestSha256']==p['independentCodeManifestSha256'] and anchor['releaseAuthority'] is False,'coherent-frozen-independent-empty')
    f=journal._checked('active.json');require(sha(canonical(f))==e['failedReleaseSha256'] and f['planSha256']==e['failedPlanSha256'] and f['state']=='failed-preserved' and f['phase']=='candidate_readmitted' and f['ticket']==e['failedReleaseTicket'] and f['ticket']!=p['ticket'] and sha(canonical(journal._checked('candidate-pipeline-active.json')))==e['candidateProofSha256'] and not os.path.lexists(journal.path/('coherent-frozen-'+p['ticket']+'-intent.json')),'coherent-frozen-original-failure')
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
    journal._write('coherent-frozen-'+p['ticket']+'-intent.json',claim,True)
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

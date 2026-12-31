"""Fixed frozen late-readmission repair, not arbitrary runtime restart.
No invocation at import. Old failed deployment, exact original holder IDs,
manual staged-node discard receipt and current prior claim are independently
bound before any new owner-approved change. All service-control/epoch actions
remain separate from this initial frozen-only stage.
"""
import os,pathlib,ast,copy,types,uuid,sys,re
from plan_contract import canonical,decode,require,sha,matches,HEX64
from candidate_builder import exclusive,sync
from prior_restore_activation_v2 import exact
from admitted_host_v2 import ROOT,CUT,CTRL,module_from,code_bytes
from coherent_frozen_host_upgrade_v2 import plan,approval,install_frozen_only,reviewed_source,FLAGS,TEMPLATES
from guarded_runtime_adapter_v1 import FixedRuntime
from root_node_controls_v2 import roles
from claim_promotion_v2 import pin_edn
from lifecycle_v2 import covers
from cold_bootstrap_host_v4 import archived_node_marker

BASE=pathlib.Path('/opt/odisseu-contabo-sealed-release-v2')
REVOKED=b'authorized root lifecycle maintenance\n'

def archived_late_context(h,parent):
    """Only the exact preserved candidate_readmitted failure with successful
    inert candidate discard and subsequent manual same-holder readmission.
    No h.context() fallback to an invented successful candidate plan.
    """
    failure=h.journal();require(type(failure) is dict and failure['state']=='failed-preserved' and failure['phase']=='candidate_readmitted' and [r['phase'] for r in failure['receipts']]==['preflight','backup_verified','writer_drained','checkpoint_verified'],'coherent-late-failure')
    ps=failure['planSha256'];require(matches(HEX64,ps),'coherent-late-plan');tx=h.base/'transactions'/ps
    raw=exact(h.base/'plans'/(ps+'.json'),0,0o400);p=decode(raw)
    require(sha(raw)==ps and p['current']==parent['current'] and p['profileSha256']==parent['profileSha256'] and p['operation']=='publish' and p['changedRoles']==['node'] and p['schemaChange'] is False and p['announcement']['mode']=='none' and p['candidate']['images']['writer']==p['current']['images']['writer'],'coherent-late-plan-pin')
    for r in failure['receipts']:require(sha(exact(tx/ps/(r['phase']+'.json'),0,0o400))==r['sha256'],'coherent-late-phase')
    require(not os.path.lexists(tx/'promotion') and not os.path.lexists(CUT/('release-'+ps)),'coherent-late-no-promotion')
    a=h.base/('prior-restore-readmission-'+ps);r=decode(exact(a/'readmitted.json',0,0o400))
    require(exact(a/'failed-active.json',0,0o400)==canonical(failure) and exact(a/'failed-plan.json',0,0o400)==raw and decode(exact(a/'intent.json',0,0o400))['oldIdentity']==p['current'] and r['status']=='PRIOR_0245_SAME_HOLDERS_READMITTED_NO_RELEASE' and r['failedReleaseSha256']==sha(canonical(failure)) and r['oldClaimSha256']==p['current']['claimSha256'] and r['topologySha256']==p['current']['topologySha256'] and r['releaseAuthority'] is False,'coherent-late-readmitted')
    discard=decode(exact(a/'remove-staged-node.complete',0,0o400));discard_intent=decode(exact(a/'remove-staged-node.intent',0,0o400));stagedraw=exact(a/'staged-node-preserved.json',0,0o400);staged=decode(stagedraw);s=decode(exact(tx/'staged'/'node-staged.json',0,0o400))
    require(discard=={'id':s['newNode'],'oldTopologySha256':p['current']['topologySha256'],'candidateImagePreserved':True,'releaseAuthority':False} and discard_intent=={'id':s['newNode'],'image':p['candidate']['images']['node'],'planSha256':ps,'evidenceSha256':sha(stagedraw),'releaseAuthority':False} and staged['stagedNode']==s['newNode'] and staged['stagedStatus']=='created-never-started' and s['releaseAuthority'] is False and s['oldTopologySha256']==p['current']['topologySha256'],'coherent-late-discard-receipts')
    require(s['newNode'] not in h.docker.call('container','ls','-aq','--no-trunc').decode().splitlines() and h.docker.inspect('image',p['candidate']['images']['node'])['Id']==p['candidate']['images']['node'],'coherent-late-candidate-absent')
    en=h.h._read(CUT/'enrollment.json');claim=h.c.read_root_claim();pins=h.c.witness_pins(claim);new={**p['current'],'claimSha256':claim['sha256'],'enrollmentSha256':sha(canonical(en))}
    require(claim==decode(exact(a/'new-claim.json',0,0o400)) and claim['sha256']==r['newClaimSha256']==en['claimSha256'] and new['enrollmentSha256']==r['enrollmentSha256'] and en['topologySha256']==r['topologySha256']==pins['topology-sha256'] and en['releaseAuthority'] is False,'coherent-late-current-claim')
    top=h.h._read(ROOT/'topology.json',new['topologySha256']);require(top==decode(exact(a/'old-topology.json',0,0o400)) and p['current']['images']=={k:top['roles'][k]['image_id'] for k in ('node','writer')},'coherent-late-topology')
    stage,rr=h.locate_stage(en);require(stage.name==r['stage'] and rr['status']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE','coherent-late-stage')
    seal=h.h._read(stage/'seal.json');ret=h.h._read(stage/'retirement.json',seal['retirementSha256'])
    require(seal['claimSha256']==claim['sha256'] and seal['controllerSha256']==rr['controllerSha256'] and seal['retirementSha256']==rr['retirementSha256'] and rr['enrollmentSha256']==r['enrollmentSha256'] and rr['releaseProofSha256']==r['releaseProofSha256'] and ret['bases']==rr['bases'] and rr['newNode']==top['roles']['node']['id'] and rr['newWriter']==top['roles']['writer']['id'] and rr['newWriterTunnel']==top['roles']['writer-tunnel']['id'] and rr['nodeImage']==top['roles']['node']['image_id'] and rr['writerImage']==top['roles']['writer']['image_id'],'coherent-late-stage-seal')
    steady=module_from(stage/'controller.py',rr['controllerSha256'],'coherent_old_steady');proof=module_from(stage/'prove-release.py',rr['releaseProofSha256'],'coherent_old_proof')
    steady.require_code();steady.historical_closure(h.h,pins,ret)
    cp=decode(exact(a/'native-checkpoint.json',0,0o400))['checkpoint'];require(cp==r['checkpoint'] and covers(cp,decode(exact(tx/ps/'checkpoint_verified.json',0,0o400))['checkpoint']),'coherent-late-checkpoint-floor')
    x={'enrollment':en,'claim':claim,'pins':pins,'top':top,'stage':stage,'receipt':rr,'retirement':ret,'steady':steady,'proof':proof,'identity':new}
    h.source(x)
    return failure,p,a,x,cp,s['newNode']

def storage_identity(h,top):
    out={}
    for role in ('postgres','transactor'):
        d=h.docker.inspect('container',top['roles'][role]['id']);s=d['State']
        require(d['Id']==top['roles'][role]['id'] and d['Image']==top['roles'][role]['image_id'] and s['Running'] is True and type(s['Pid']) is int and s['Pid']>0 and d['RestartCount']==0,'coherent-frozen-storage')
        # Root local process incarnation; no command line/env or secret read.
        proc=pathlib.Path('/proc')/str(s['Pid'])/'stat';raw=proc.read_bytes()
        row=raw.rsplit(b')',1)[1].split();require(row[0] not in (b'T',b't',b'Z',b'X',b'x') and row[19].isdigit(),'coherent-frozen-storage-incarnation')
        out[role]={'id':d['Id'],'image':d['Image'],'pid':s['Pid'],'birth':row[19].decode(),'startedAt':s['StartedAt']}
    return sha(canonical(out))

class FixedFrozenRuntime(FixedRuntime):
    """First typed action only: install reviewed coherent guard and rotate
    same-holder claim while frozen, without writer drain or runtime start.
    Existing physical readmit implementation is reused with distinct guards.
    """
    def __init__(self,h,parent,j,ij,owner_raw,verify_site,evidence_raw,verify_root,review,old_templates,new_templates,reviewed,quiet,clock):
        require(os.geteuid()==0 and h.base==BASE and j.path==BASE/'journal' and j.locked and ij.locked and quiet() is True,'coherent-runtime-exclusive-root')
        self.h=h;self.j=j;self.ij=ij;self.raw=owner_raw;self.verify_site=verify_site;self.e_raw=evidence_raw;self.verify_root=verify_root;self.review=review;self.ot=old_templates;self.nt=new_templates;self.reviewed=reviewed;self.quiet=quiet;self.clock=clock
        self.failure,self.plan,self.late_archive,self.x,self.floor,self.removed=archived_late_context(h,parent)
        self.prior=self.x['identity'];self.top=self.x['top'];self.app=roles(self.top);self.original_claim=self.x['claim'];self.original_stage=self.x['stage'];self.old_exporter=h.exporter_hash();self.exporter_identity=parent['current'];self.storage=storage_identity(h,self.top)
        p,e=approval(owner_raw,verify_site,evidence_raw,verify_root,clock(),review)
        require(e['frozenIdentity']==self.prior and e['previousIdentity']==parent['current'] and e['failedReleaseSha256']==sha(canonical(self.failure)) and e['failedPlanSha256']==self.failure['planSha256'] and e['failedReleaseTicket']==self.failure['ticket'] and e['candidateProofSha256']==sha(exact(h.base/'journal'/'candidate-pipeline-active.json',0,0o600)) and e['profileSha256']==parent['profileSha256'] and e['parentRootReceiptSha256']==parent['rootReceiptSha256'] and e['parentActivationCompleteSha256']==parent['activationCompleteSha256'] and e['storageContinuitySha256']==self.storage and e['checkpointFloor']==self.floor,'coherent-runtime-approved-evidence')
        self.p=p;self.e=e;self.a=h.base/('coherent-frozen-upgrade-'+p['ticket'])
        require(not os.path.lexists(self.a),'coherent-runtime-existing')
        # Durable stale staged receipt is historical only: it must not cause
        # native scanner to expect the already-proven absent candidate.
        h.staged_top=lambda y:None
    def frozen_snapshot(self,new=False):
        h=self.h;x=self.x
        require(self.quiet() is True and h.c.read_root_claim()==self.original_claim and sha(exact(CUT/'enrollment.json',0,0o400))==self.prior['enrollmentSha256'] and storage_identity(h,self.top)==self.storage,'coherent-runtime-current-identity')
        svc=h.service();require(svc.get('ActiveState')=='inactive' and svc.get('MainPID')=='0' and svc.get('Result')=='success' and h.marker_frozen() and h.node_quiescent() and not os.path.lexists(ROOT/'witness-public'/'frame.edn') and self.removed not in h.docker.call('container','ls','-aq','--no-trunc').decode().splitlines(),'coherent-runtime-frozen')
        h.source(x)
        if new:
            # Independent exact new modules, never reuse old collector cache.
            for n,d in self.review['newCode'].items():require(code_bytes(CTRL/n,d) is not None,'coherent-runtime-new-host-code')
            t=module_from(CTRL/'physical_topology.py',self.review['newCode']['physical_topology.py'],'coherent_frozen_new_topology')
            require(t.verify_local_preflight(self.top,'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','coherent-runtime-new-topology')
        else:
            require(h.verify_frozen(x)==self.app and h.verify_frozen(x)==self.app,'coherent-runtime-old-topology')
        boot=sha(pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes())
        require(boot==self.e['hostBootSha256'],'coherent-runtime-boot')
        return {**{k:True for k in FLAGS},'identity':self.prior,'hostBootSha256':boot,'releaseAuthority':False}
    def frozen_view(self,new=False):
        require(exact(self.original_stage/'REVOKED',0,0o400)==REVOKED,'coherent-runtime-old-stage-revoked')
        return self.frozen_snapshot(new)
    def install_and_readmit(self):
        p=self.p;require(self.j.locked and self.ij.locked and self.quiet() is True,'coherent-runtime-lock')
        install_frozen_only(self.a,CTRL,BASE/'templates',self.review,self.ot,self.nt,self.reviewed,owner_raw=self.raw,verify_site=self.verify_site,evidence_raw=self.e_raw,verify_root=self.verify_root,clock=self.clock,journal=self.j,independent_journal=self.ij,verify_frozen=lambda code:self.frozen_snapshot(code==self.review['newCode']),provenance=lambda source,tree:reviewed_source(self.h.github(),source,tree))
        self.frozen_snapshot(True)
        # This prior stage was already fenced; never attempt its restart.
        marker=self.original_stage/'REVOKED';require(not os.path.lexists(marker),'coherent-runtime-old-revocation-unexpected')
        exclusive(self.a/'old-stage-revocation.intent',canonical({'stage':self.original_stage.name,'identity':self.prior,'releaseAuthority':False}));exclusive(marker,REVOKED);sync(self.original_stage)
        from admitted_host_v2 import COHERENT_HOST_CODE
        for n in ('holder_kernel_continuity','coherent_topology_observation','physical_topology','topology_cycle_guard'):
            if n in sys.modules:del sys.modules[n]
        self.h.t=module_from(CTRL/'physical_topology.py',COHERENT_HOST_CODE['physical_topology.py'],'coherent_fresh_topology')
        self.h.cached_checkpoint=lambda *args,**kwargs:None
        exclusive(self.a/'native-checkpoint.intent',canonical({'priorIdentity':self.prior,'minimumCheckpoint':self.floor,'releaseAuthority':False}))
        obs=self.h.scan(self.x);self.cp=obs['checkpoint'];require(covers(self.cp,self.floor),'coherent-runtime-fresh-checkpoint')
        exclusive(self.a/'native-checkpoint.json',canonical({'checkpoint':self.cp,'receiptSha256':obs['receiptSha256'],'releaseAuthority':False}))
        # The inherited readmit only generates fixed audited templates,
        # rotates the exact same-holder claim, and writes a prepared seal.
        self.frozen_view(True)
        rec=self.readmit(p,None,self.clock())
        require(rec['phase']=='readmitted' and rec['releaseAuthority'] is False and self.current['images']==self.prior['images'] and self.current['topologySha256']==self.prior['topologySha256'],'coherent-runtime-no-release')
        return rec

def observe_frozen(h,parent,quiet,profile,independent_manifest,now):
    """Read-only physical evidence after a fully verified late discard.
    Called under both normal/independent journal locks by owner entry.
    """
    from coherent_frozen_host_upgrade_v2 import EVIDENCE
    f,p,a,x,cp,removed=archived_late_context(h,parent);h.staged_top=lambda y:None
    svc=h.service();require(quiet() is True and svc.get('ActiveState')=='inactive' and svc.get('MainPID')=='0' and svc.get('Result')=='success' and h.marker_frozen() and h.node_quiescent() and not os.path.lexists(ROOT/'witness-public'/'frame.edn') and not os.path.lexists(x['stage']/'REVOKED'),'coherent-observe-frozen')
    require(h.verify_frozen(x)==roles(x['top']) and h.verify_frozen(x)==roles(x['top']),'coherent-observe-prepared')
    old=x['identity'];en=x['enrollment'];top=x['top']
    release=decode(exact(ROOT/'node-release'/'release.json',0,0o444));attempt=decode(exact(CUT/'release-attempt.json',0,0o400))
    require(release=={'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'releaseAuthority':True} and attempt=={'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'sourceFrozen':True} and exact(ROOT/'witness-public'/'pins.edn',0,0o444)==pin_edn(x['pins']),'coherent-observe-prior-marker')
    archived_node_marker(exact(CUT/'node-maintenance-before-release.json',0,0o400));h.source(x)
    evidence={'protocol':EVIDENCE,'kind':'root-exact-frozen-prior-no-release','profileSha256':profile,'parentRootReceiptSha256':parent['rootReceiptSha256'],'parentActivationCompleteSha256':parent['activationCompleteSha256'],'independentCodeManifestSha256':independent_manifest,'storageContinuitySha256':storage_identity(h,top),'failedReleaseTicket':f['ticket'],'candidateProofSha256':sha(exact(h.base/'journal'/'candidate-pipeline-active.json',0,0o600)),'failedReleaseSha256':sha(canonical(f)),'failedPlanSha256':f['planSha256'],'previousIdentity':p['current'],'frozenIdentity':old,'hostBootSha256':sha(pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes()),'checkpointFloor':cp,'observedAt':now,'releaseAuthority':False,**{k:True for k in FLAGS}}
    return evidence,x,cp

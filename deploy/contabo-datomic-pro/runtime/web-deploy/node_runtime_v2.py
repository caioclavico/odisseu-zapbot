"""Concrete V2 Node orchestration of admitted root-local operations.

The installation supplies only independent evidence readers and immutable
host/profile configuration; actual build, KVS proof, drain, staged Docker
replacement, claim promotion, frozen start/release and telemetry repin
are invoked here. No network command supplied by a Site job is executed.
"""
from dataclasses import dataclass
from pathlib import Path
import os,subprocess,re
from plan_contract import require,canonical,decode,sha,matches,HEX64
from preparation_bridge import directory,read_exact
from candidate_builder import exclusive,sync,LocalDocker
from candidate_pipeline_v2 import CandidatePipeline,TrustedPipeline
from lifecycle_v2 import Lifecycle,FixedAdapters
from lifecycle_proofs_v2 import RootProofs
from node_successor_v2 import build,NodePolicy
from node_proofs_v2 import prove,plan_from_proofs
from node_phases_v2 import Controls,NodePhases
from root_node_controls_v2 import LinuxOps,drain_verified,repin_telemetry,roles
from node_readmit_staged_v2 import stage_node
from stage_code_v2 import render
from claim_promotion_v2 import promote,Paths,PhysicalInventoryVerifier
from phase_journal import Journal

@dataclass(frozen=True)
class Evidence:
    # These are fixed, independently installed local readers. None accepts a
    # remote executable, path, argv, privilege or purported approval.
    observe: object
    observe_phase: object
    native_observe: object
    verify_native_restore: object
    exact_pg: object
    verify_provenance: object
    verify_master: object
    verify_prior: object
    reconcile_terminal: object
    verify_consumed: object
    generation: object
    verify_legacy_terminal: object

@dataclass(frozen=True)
class Generation:
    pins: object
    old_topology: dict
    old_stage: Path
    source_expected: dict
    source_observe: object
    observe_incumbent: object
    observe_stopped: object
    prepared_check: object
    observe_staged: object
    validate_staged: object
    verify_seccomp: object
    verify_inverse: object
    historical_closure: object
    verify_target: object
    claim_api: object
    topology_module: object
    template_root: Path
    template_pins: dict
    template_prior_claim: str
    template_prior_bases: dict
    template_prior_stage: str
    template_prior_status: str
    template_prior_frozen_marker: str
    probe_sha: str
    exporter_root: Path
    exporter_old_pins: dict

class NodeRuntime:
    def __init__(self,root,journal,profile,node_policy,fixture,evidence,verify_site,owner_uid=0):
        self.root=Path(root);self.j=journal;self.profile=profile;self.policy=node_policy
        self.fixture=fixture;self.e=evidence;self.verify=verify_site;self.uid=owner_uid
        require(type(evidence) is Evidence and all(callable(x) for x in vars(evidence).values()) and
                type(node_policy) is NodePolicy and node_policy.profile_sha==profile.sha256 and
                profile.capabilities==frozenset({'node'}) and sha(fixture)==node_policy.fixture_sha,'v2-runtime-profile')
        self.candidates=self.root/'candidates';self.transactions=self.root/'transactions'
        for p in (self.candidates,self.transactions):directory(p,owner_uid,0o700)
        self.pipeline=CandidatePipeline(journal,profile,TrustedPipeline(
            lambda q,a,b,p:matches(HEX64,self.e.verify_provenance(q,a,b,node_policy)),
            self.observe,self.prepare,self.proofs,self.e.verify_consumed),verify_site)
    def observe(self):
        return {k:v for k,v in self.e.observe().items() if k!='node'}
    def prepare(self,q,a,b,p):
        r=build(self.candidates,q,a,self.policy,self.e.observe,
             lambda q,a,b,p:self.e.verify_provenance(q,a,b,p),owner_uid=self.uid)
        d=self.candidates/q['sourceSha'];require(exclusive(d/'artifact.zip',a)==q['artifactSha256'],'v2-runtime-retained-artifact');sync(d)
        return r
    def proofs(self,s,b,p):
        d=self.candidates/s['sourceSha'];raw=read_exact(d/'built-v2.json',self.uid,0o400,32768)
        require(sha(raw)==s['buildReceiptSha256'],'v2-runtime-build-pin')
        return prove(d,decode(raw,32768),self.policy,self.fixture,self.e.observe,self.e.verify_native_restore,
            self.e.exact_pg,owner_uid=self.uid,on_stage=lambda phase,state,digest:self.pipeline.progress(
                {'action':'prove','ticket':s['proofTicket'],'sourceSha':s['sourceSha']},s['proofClaimedAt'],phase,state,digest))
    def verify_master(self,source,version,images):
        # Re-check immutable GitHub provenance independently at readiness and
        # immediately before accepting signed release; do not trust Site's
        # assertion or a previously downloaded artifact alone.
        require(self.j.locked,'v2-runtime-provenance-lock')
        from candidate_pipeline_v2 import ACTIVE
        s=self.j._checked(ACTIVE);require(s['sourceSha']==source and s['version']==version and
                s['candidate']['images']==images,'v2-runtime-provenance-candidate')
        q=self.j._checked('candidate-ticket-'+s['prepareTicket']+'.json')
        require(q['sourceSha']==source and q['version']==version,'v2-runtime-provenance-ticket')
        d=self.candidates/source;artifact=read_exact(d/'artifact.zip',self.uid,0o400,16*1024*1024)
        raw=read_exact(d/'built-v2.json',self.uid,0o400,32768);b=decode(raw,32768)
        require(sha(raw)==s['buildReceiptSha256'] and sha(artifact)==q['artifactSha256'],'v2-runtime-provenance-artifact')
        state=self.e.observe();require(state['identity']==s['current'],'v2-runtime-provenance-incumbent')
        ticket={k:v for k,v in q.items() if k!='claimedAt'}
        return self.e.verify_provenance(ticket,artifact,state,self.policy)==b['provenanceSha256'] and self.e.verify_master(source,version,images) is True

    def make_plan(self,active,now):
        return plan_from_proofs(active,self.candidates/active['sourceSha']/'proofs',self.profile,now,self.uid)
    def guard_journal(self,p,name):
        state=self.j._checked('active.json')
        return self.j.locked and state['phase']==name and state['state']=='in-progress' and state['planSha256']==sha(canonical(p))

    def engine(self,p,on_progress=None):
        g=self.e.generation(p);require(type(g) is Generation,'v2-runtime-generation')
        old=roles(g.old_topology)
        require(sha(canonical(g.old_topology))==p['current']['topologySha256'],'v2-runtime-topology')
        t=self.transactions/sha(canonical(p))
        if not t.exists():t.mkdir(mode=0o700);sync(t.parent)
        directory(t,self.uid,0o700)
        proof=self.candidates/p['sourceSha']/'proofs'
        # Construction invokes no privileged actions. This engine is also
        # used to validate readiness; controls only run under phase journal.
        def check(name):require(self.guard_journal(p,name),'v2-runtime-journal-phase')
        def drain(q):
            check('writer_drained')
            ops=LinuxOps(g.pins,old['writer'])
            return drain_verified(q,g.pins,t/'drain',g.old_stage,g.observe_incumbent,g.source_expected,
               ops.writer_http,ops.service,g.prepared_check,stop=ops.stop,source_observe=g.source_observe,owner_uid=self.uid)
        def readmit(q,frozen):
            check('candidate_readmitted')
            folder=t/'staged';folder.mkdir(mode=0o700);sync(t)
            docker=LocalDocker()
            stage_node(q,g.old_topology,folder,g.observe_staged,g.source_expected,docker,
                   g.validate_staged,g.verify_inverse,g.verify_seccomp,owner_uid=self.uid)
            bases={k+'-db-basis':frozen['basis'][k] for k in ('pokemon','platform')}
            code=render(t,g.template_root,g.template_pins,q,g.template_prior_stage,g.template_prior_status,
               g.template_prior_claim,g.template_prior_bases,bases,g.template_prior_frozen_marker,owner_uid=self.uid)
            staged=t/code['stage']
            old_receipt=g.claim_api.read_root_claim()
            inventory=PhysicalInventoryVerifier(g.topology_module,g.old_topology,old_receipt)
            return promote(q,frozen,Paths.production(),t/'promotion',staged,folder,g.old_stage,
               g.source_expected,g.source_observe,g.observe_stopped,self.e.native_observe,g.claim_api,docker,
               inventory,self.guard_journal,g.historical_closure,g.probe_sha,owner_uid=self.uid)
        def stage_path():
            return Paths.production().root/'cutover'/('release-'+sha(canonical(p)))
        def stage_call(name,args,marker,phase,timeout):
            check(phase)
            d=stage_path();s=decode(read_exact(d/'readmission.json',self.uid,0o400,32768),32768)
            stage=decode(read_exact(t/d.name/'stage-code.json',self.uid,0o400,32768),32768)
            code=read_exact(d/name,self.uid,0o400,1024*1024)
            require(sha(code)==stage['stageHashes'][name] and s['status']=='NODE_SUCCESSOR_READMITTED_NO_RELEASE','v2-runtime-stage-pin')
            pin=s['enrollmentSha256'];require(matches(HEX64,pin),'v2-runtime-enrollment')
            log=t/(phase+'.log');fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as f:
                proc=subprocess.run(['/usr/bin/python3','-I','-B',str(d/name),*args,pin],stdout=f,stderr=subprocess.DEVNULL,timeout=timeout)
                f.flush();os.fsync(f.fileno())
            out=read_exact(log,self.uid,0o600,2*1024*1024)
            require(proc.returncode==0 and re.search(marker,out,re.M),'v2-runtime-stage-refused')
            return sha(out)
        def start(q,frozen):return stage_call('start-frozen.py',[],rb'^NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE [1-9][0-9]*$','frozen_verified',450)
        def release(q,frozen):return stage_call('prove-release.py',['release'],rb'^NODE_RELEASE_MARKER_PUBLISHED$','release_attempted',350)
        def repin(q,frozen):
            check('telemetry_restored')
            s=self.e.observe_phase();target=s['identity']
            top=decode(read_exact(Paths.production().root/'topology.json',self.uid,0o400,1024*1024),1024*1024)
            new={'enrollmentSha256':target['enrollmentSha256'],'claimSha256':target['claimSha256'],'topologySha256':target['topologySha256'],
                 'node':top['roles']['node']['id'],'nodeImage':target['images']['node']}
            ops=LinuxOps(g.pins,old['writer'])
            return repin_telemetry(g.exporter_root,t/'repin',g.pins,g.exporter_old_pins,new,g.verify_target,ops.status,ops.export_dry,ops.export_once,ops.start_timer,owner_uid=self.uid)
        phases=NodePhases(t,proof,Controls(self.e.observe_phase,drain,self.e.exact_pg,readmit,start,release,repin),self.uid)
        def verify_proofs(q):
            return self.pipeline.verified_plan(q) and RootProofs(self.candidates/q['sourceSha'],self.uid).verify(q)
        return Lifecycle(self.j,self.profile,FixedAdapters(phases.phases(),phases.fresh_release_guard,self.observe,
                    verify_proofs,self.verify_master,self.e.verify_prior,self.e.reconcile_terminal),self.verify,on_progress)

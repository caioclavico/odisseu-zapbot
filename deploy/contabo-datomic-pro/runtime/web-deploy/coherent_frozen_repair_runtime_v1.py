"""Fixed physical repair of a consumed coherent frozen-start refusal.
No candidate, no drain, no release of prior until separately authorized.
"""
import os,pathlib,uuid,copy,types,ast,re,sys
from plan_contract import canonical,decode,require,sha,matches,HEX64
from candidate_builder import exclusive,sync
from root_node_controls_v2 import roles
from stage_code_v2 import literals,assignment,emit
from claim_promotion_v2 import pin_edn
from lifecycle_v2 import covers
from admitted_host_v2 import module_from,CTRL,ROOT,CUT,COHERENT_HOST_CODE,code_bytes
from prior_restore_activation_v2 import exact
from guarded_runtime_adapter_v1 import FixedRuntime
from coherent_frozen_repair_v1 import approval,install_repair_frozen_only,observe_context,native_marker_pins
from coherent_frozen_host_upgrade_v2 import reviewed_source,FLAGS,TEMPLATES
from coherent_frozen_runtime_v2 import storage_identity,REVOKED
from repeated_recovery_entry_v3 import read
from runtime_incident_entry_v1 import quiet
from coherent_frozen_entry_v2 import BASE

def render_new_stage(templates,cfg,old_claim,bases,name):
    """Pure deterministic render; same function checked before owner claim."""
    require(name.startswith('release-') and matches(HEX64,name[8:]) and matches(HEX64,old_claim) and matches(HEX64,cfg['priorClaim']) and set(templates)==set(TEMPLATES) and set(bases)==set(cfg['priorBases'])=={'pokemon-db-basis','platform-db-basis'} and all(type(bases[k]) is int and cfg['priorBases'][k]<=bases[k]<2**63 for k in bases),'coherent-repair-render-stage')
    trees={k:ast.parse(templates[k]) for k in TEMPLATES};oldstage=cfg['stage'];oldstatus=cfg['status'];c=trees['controller.py'];literals(c,oldstage,name,1);assignment(c,'OLD_CLAIM',cfg['priorClaim'],old_claim);assignment(c,'BASES',cfg['priorBases'],bases);controller=emit(c);cs=sha(controller)
    pr=trees['prove-release.py'];literals(pr,oldstage,name,2);literals(pr,oldstatus,'NODE_SUCCESSOR_READMITTED_NO_RELEASE',1);proof=emit(pr);ps=sha(proof)
    st=trees['start-frozen.py'];literals(st,oldstage,name,1);literals(st,oldstatus,'NODE_SUCCESSOR_READMITTED_NO_RELEASE',1);literals(st,sha(templates['controller.py']),cs,1);literals(st,sha(templates['prove-release.py']),ps,1);literals(st,cfg['frozenMarker'],'NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE',1);start=emit(st)
    return controller,proof,start

def render_preflight(templates,h,x,cp):
    basis={k+'-db-basis':v for k,v in cp['basis'].items()}
    render_new_stage(templates,h.cfg['template'],x['claim']['sha256'],basis,'release-'+'f'*64)
    return True

class FixedRepairRuntime(FixedRuntime):
    def __init__(self,ctx,owner_raw,eraw,review,ot,nt,reviewed,clock):
        from repeated_recovery_entry_v3 import verifier
        t,old_o,old_er,old_review,rr,r,np,h,parent,vs,root,bp,bpin,j,ij=ctx
        require(os.geteuid()==0 and j.locked and ij.locked and quiet(h) is True,'coherent-repair-runtime-exclusive')
        self.h=h;self.j=j;self.ij=ij;self.raw=owner_raw;self.verify_site=vs;self.e_raw=eraw;self.verify_root=verifier(root);self.review=review;self.ot=ot;self.nt=nt;self.reviewed=reviewed;self.quiet=lambda:quiet(h);self.clock=clock
        self.p,self.e=approval(owner_raw,vs,eraw,self.verify_root,clock(),review)
        evidence,x=observe_context(ctx,clock);require(all(evidence[k]==self.e[k] for k in evidence if k!='observedAt'),'coherent-repair-runtime-evidence')
        self.x=x;self.prior=x['identity'];self.original_claim=x['claim'];self.original_stage=x['stage'];self.top=x['top'];self.app=roles(self.top);self.floor=r['checkpoint'];self.storage=storage_identity(h,self.top);self.exporter_identity=parent['current']
        # Previous executor still owns the original telemetry profile; never
        # pretend the superseded prepared exporter was actually installed.
        original=decode(read(BASE/'host-profile.json'));raw=exact(pathlib.Path('/opt/odisseu-site-telemetry-v1/exporter.py'),0,0o600,1024*1024);self.old_exporter=sha(raw)
        require(original['initial']==parent['current'] and original['initialExporterSha256']==self.old_exporter,'coherent-repair-old-exporter')
        require(render_preflight(nt,h,x,self.floor),'coherent-repair-render-preflight');self.superseded=r;self.native_pins=native_marker_pins(h,x,r);self.a=BASE/('coherent-frozen-repair-'+self.p['ticket']);require(not os.path.lexists(self.a),'coherent-repair-existing')
        h.staged_top=lambda _:None
    def frozen_snapshot(self,new=False):
        h=self.h;x=self.x
        svc=h.service();require(self.quiet() and svc.get('ActiveState')=='inactive' and svc.get('MainPID')=='0' and svc.get('Result')=='success' and h.marker_frozen() and h.node_quiescent() and not any(os.path.lexists(f) for f in (ROOT/'witness-public'/'frame.edn',ROOT/'node-release'/'release.json',CUT/'release-attempt.json',CUT/'node-maintenance-before-release.json')),'coherent-repair-runtime-frozen')
        require(h.c.read_root_claim()==self.original_claim and sha(exact(CUT/'enrollment.json',0,0o400))==self.prior['enrollmentSha256'] and storage_identity(h,self.top)==self.storage and storage_identity(h,self.top)==self.e['storageContinuitySha256'],'coherent-repair-runtime-continuity')
        h.source(x)
        if new:
            for n,d in self.review['newCode'].items():code_bytes(CTRL/n,d)
            t=module_from(CTRL/'physical_topology.py',self.review['newCode']['physical_topology.py'],'coherent_repair_new_topology')
            require(t.verify_local_preflight(self.top,'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','coherent-repair-new-topology')
        else:require(h.verify_frozen(x)==self.app and h.verify_frozen(x)==self.app,'coherent-repair-old-topology')
        boot=sha(pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes());require(boot==self.e['hostBootSha256'],'coherent-repair-runtime-boot')
        return {**{k:True for k in FLAGS},'identity':self.prior,'hostBootSha256':boot,'releaseAuthority':False}
    def frozen_view(self,new=False):
        require(exact(self.original_stage/'REVOKED',0,0o400)==REVOKED,'coherent-repair-old-revoked');return self.frozen_snapshot(new)
    def install_and_readmit(self):
        p=self.p
        install_repair_frozen_only(self.a,CTRL,BASE/'templates',self.review,self.ot,self.nt,self.reviewed,owner_raw=self.raw,verify_site=self.verify_site,evidence_raw=self.e_raw,verify_root=self.verify_root,clock=self.clock,journal=self.j,independent_journal=self.ij,verify_frozen=lambda code:self.frozen_snapshot(code==self.review['newCode']),provenance=lambda source,tree:reviewed_source(self.h.github(),source,tree))
        self.frozen_snapshot(True);marker=self.original_stage/'REVOKED';require(not os.path.lexists(marker),'coherent-repair-old-revocation')
        exclusive(self.a/'old-stage-revocation.intent',canonical({'stage':self.original_stage.name,'identity':self.prior,'releaseAuthority':False}));exclusive(marker,REVOKED);sync(self.original_stage)
        for n in ('holder_kernel_continuity','coherent_topology_observation','physical_topology','topology_cycle_guard'):
            if n in sys.modules:del sys.modules[n]
        self.h.t=module_from(CTRL/'physical_topology.py',COHERENT_HOST_CODE['physical_topology.py'],'coherent_repair_fresh_topology');self.h.cached_checkpoint=lambda *a,**kw:None
        exclusive(self.a/'native-checkpoint.intent',canonical({'priorIdentity':self.prior,'minimumCheckpoint':self.floor,'releaseAuthority':False}))
        # Archive exactly recognized old reader response, if any, only
        # after a fresh preflight. New scan is pinned to x/current claim.
        require(native_marker_pins(self.h,self.x,self.superseded)==self.native_pins,'coherent-repair-native-marker-drift')
        archive=self.h.archive_native_markers
        def preserve_native(x):
            require(native_marker_pins(self.h,x,self.superseded)==self.native_pins,'coherent-repair-native-marker-drift')
            if self.native_pins is not None:archive({**x,'pins':self.native_pins['pins']})
        self.h.archive_native_markers=preserve_native
        # A failed reader warmup happens before the scanner's internal
        # finally; stop only the originally stopped enrolled observer if
        # needed, then preserve failure. Never retry or start other holders.
        reader=self.top['roles']['native-reader'];before=self.h.docker.inspect('container',reader['id'])
        require(before['Id']==reader['id'] and before['Image']==reader['image_id'] and before['State']['Running'] is False and before['State']['Pid']==0,'coherent-repair-reader-preflight')
        try:obs=self.h.scan(self.x)
        except BaseException:
            after=self.h.docker.inspect('container',reader['id']);require(after['Id']==reader['id'] and after['Image']==reader['image_id'],'coherent-repair-reader-drift')
            if after['State']['Running'] is True:self.h.h._stop_exact(self.top,'native-reader')
            self.frozen_view(True);raise
        finally:self.h.archive_native_markers=archive
        self.cp=obs['checkpoint'];require(covers(self.cp,self.floor),'coherent-repair-native-floor');exclusive(self.a/'native-checkpoint.json',canonical({'checkpoint':self.cp,'receiptSha256':obs['receiptSha256'],'releaseAuthority':False}))
        rec=self.readmit(p,None,self.clock());require(rec['phase']=='readmitted' and rec['releaseAuthority'] is False and self.current['images']==self.prior['images'] and self.current['topologySha256']==self.prior['topologySha256'],'coherent-repair-no-release');return rec
    def readmit(self,p,previous,at):
        self.frozen_view(True);h=self.h;x=self.x;old=self.original_claim;top=self.top;cfg=h.cfg['template'];bases={k+'-db-basis':v for k,v in self.cp['basis'].items()}
        record={'operation':'coherent-frozen-claimed-start-repair','ticket':p['ticket'],'oldIdentity':self.prior,'checkpoint':self.cp,'hostCodeManifestSha256':p['newHostCodeManifestSha256'],'releaseAuthority':False};name='release-'+sha(canonical(record));dest=CUT/name;require(not os.path.lexists(dest),'guarded-runtime-new-stage')
        controller,proof,start=render_new_stage(self.nt,cfg,old['sha256'],bases,name);cs=sha(controller);ps=sha(proof)
        cn=copy.deepcopy(old['claim']);cn.update(instance_id=str(uuid.uuid4()),lease_id=str(uuid.uuid4()));nr={'status':'CLAIMED_NO_AUTHORITY','claim':cn,'sha256':sha(h.c._canonical(cn))};np=h.c.witness_pins(nr)
        t=module_from(CTRL/'physical_topology.py',self.review['newCode']['physical_topology.py'],'guarded_topology_readmit');require(t.verify_topology(top,nr,t.collect_local_inventory(top),'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','guarded-runtime-provisional-claim')
        ret={**x['retirement'],'oldClaimSha256':old['sha256'],'claimSha256':nr['sha256'],'recordedSourceState':h.source(x),'bases':bases};sm=types.ModuleType('guarded_steady');exec(compile(controller,'controller.py','exec'),sm.__dict__);sm.require_code();sm.historical_closure(h.h,np,ret)
        require(not any(os.path.lexists(f) for f in (ROOT/'node-release'/'release.json',CUT/'release-attempt.json',CUT/'node-maintenance-before-release.json')),'coherent-repair-no-old-release')
        markers={'enrollment':(CUT/'enrollment.json',0o400),'pins':(ROOT/'witness-public'/'pins.edn',0o444)}
        raw={k:exact(f,0,m) for k,(f,m) in markers.items()}
        require(sha(raw['enrollment'])==self.prior['enrollmentSha256'] and raw['pins']==pin_edn(x['pins']),'coherent-repair-old-unreleased-markers');self.frozen_view(True)
        exclusive(self.a/'recovery-statement.json',canonical(record));exclusive(self.a/'old-claim.json',canonical(old));exclusive(self.a/'new-claim.json',canonical(nr));exclusive(self.a/'old-topology.json',canonical(top));dest.mkdir(mode=0o700);sync(CUT)
        for k,v in (('controller.py',controller),('prove-release.py',proof),('start-frozen.py',start)):exclusive(dest/k,v)
        rs=exclusive(dest/'retirement.json',canonical(ret));exclusive(dest/'seal.json',canonical({'retirementSha256':rs,'controllerSha256':cs,'claimSha256':nr['sha256']}));probe=exact(self.original_stage/'probe-node-hydration.cjs',0,0o400);require(sha(probe)==h.cfg['probeSha256'],'guarded-runtime-probe');exclusive(dest/'probe-node-hydration.cjs',probe);sync(dest);sync(self.a)
        archive=h.c.ROOT_JOURNAL.with_name(h.c.ROOT_JOURNAL.name+'-retired-'+old['sha256']);require(not os.path.lexists(archive),'guarded-runtime-old-claim-archive');self.frozen_view(True)
        exclusive(self.a/'rotate.intent',canonical({'oldClaimSha256':old['sha256'],'newClaimSha256':nr['sha256'],'releaseAuthority':False}));sync(self.a)
        for k,(f,m) in markers.items():
            require(exact(f,0,m)==raw[k],'guarded-runtime-marker-drift');os.rename(f,self.a/('original-'+k));sync(f.parent);sync(self.a)
        os.rename(h.c.ROOT_JOURNAL,archive);sync(archive.parent);h.c.ROOT_JOURNAL.mkdir(mode=0o700);sync(archive.parent);require(h.c.claim_first_holder(cn)==nr,'guarded-runtime-claim-cas')
        exclusive(ROOT/'witness-public'/'pins.edn',pin_edn(np),0o444);require(t.verify_local_preflight(top,'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','guarded-runtime-new-claim-topology')
        en={'status':'FINAL_CUTOVER_ENROLLED_NO_RELEASE','claimSha256':nr['sha256'],'topologySha256':self.prior['topologySha256'],'sourceFenceSha256':x['enrollment']['sourceFenceSha256'],'targetImportSha256':x['enrollment']['targetImportSha256'],'releaseAuthority':False};es=exclusive(CUT/'enrollment.json',canonical(en));rr={'status':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','enrollmentSha256':es,'retirementSha256':rs,'controllerSha256':cs,'releaseProofSha256':ps,'bases':bases,'newNode':top['roles']['node']['id'],'newWriter':top['roles']['writer']['id'],'newWriterTunnel':top['roles']['writer-tunnel']['id'],'nodeImage':top['roles']['node']['image_id'],'writerImage':top['roles']['writer']['image_id']};exclusive(dest/'readmission.json',canonical(rr));sync(dest);sync(CUT);sync(ROOT/'witness-public')
        self.current={**self.prior,'claimSha256':nr['sha256'],'enrollmentSha256':es};self.dest=dest;self.nr=nr;self.rr=rr;self.startsha=sha(start);self.ret=ret;self.new_t=t
        readmitted={'status':'GUARDED_SAME_HOLDERS_READMITTED_NO_RELEASE','stage':name,'current':self.current,'checkpoint':self.cp,'startSha256':sha(start),'releaseProofSha256':ps,'releaseAuthority':False};exclusive(self.a/'readmitted.json',canonical(readmitted));sync(self.a);return self.receipt('readmitted',canonical(readmitted),self.current,self.cp)

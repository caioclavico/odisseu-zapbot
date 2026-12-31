"""Concrete root-local same-holder guard maintenance physical phases.
Only reviewed fixed files, existing controller, source, native scanner and
same-holder claim machinery. No candidate plan/backup restore or arbitrary
commands. Not registered as a live entry until epoch activation is complete.
"""
import os,pathlib,uuid,copy,types,ast,re
from plan_contract import canonical,decode,require,sha,matches,HEX64
from candidate_builder import exclusive,sync
from preparation_bridge import read_exact
from root_node_controls_v2 import LinuxOps,roles,drain_verified
from independent_recovery_restore_v1 import run,replace_two
from stage_code_v2 import literals,assignment,emit
from claim_promotion_v2 import pin_edn
from lifecycle_v2 import covers
from guarded_controller_maintenance_v1 import plan,validate_plan,install_after_drain,TEMPLATES
from admitted_host_v2 import module_from,CTRL,ROOT,CUT
from runtime_incident_execution_v1 import LocalGuardMaintenance
from prior_restore_activation_v2 import exact
from repeated_recovery_entry_v3 import get_source,tree_at

BASE=pathlib.Path('/opt/odisseu-contabo-sealed-release-v2')
RUNTIME_PATH='deploy/contabo-datomic-pro/runtime/'

def reviewed_guard(h,source,old_templates):
    api=h.github();tree=tree_at(api,source)
    src={n:get_source(api,source,RUNTIME_PATH+n) for n in ('physical_topology.py','topology_cycle_guard.py','topology_guard_wiring.py')}
    # Fetch exact reviewed source in immutable Git commit. Wiring code is
    # invoked locally after its separate code manifest approval, not fetched
    # and executed as a remote-selected module.
    from topology_guard_wiring import wire_templates
    import topology_guard_wiring
    require(pathlib.Path(topology_guard_wiring.__file__).read_bytes()==src['topology_guard_wiring.py'],'guarded-reviewed-wiring-code')
    rp,new=plan(h.cfg['hostCode'],old_templates,src['physical_topology.py'],src['topology_cycle_guard.py'],wire_templates)
    return tree,rp,new,src['physical_topology.py'],src['topology_cycle_guard.py']

class FixedRuntime:
    def __init__(self,h,j,owner_raw,verify_site,e,e_sha,review,old_templates,new_templates,collector,guard,quiet,final_profile):
        require(os.geteuid()==0 and h.base==BASE and j.path==BASE/'journal','guarded-runtime-root')
        self.h=h;self.j=j;self.raw=owner_raw;self.verify_site=verify_site;self.e=e;self.e_sha=e_sha;self.review=review;self.ot=old_templates;self.nt=new_templates;self.collector=collector;self.guard=guard;self.quiet=quiet;self.final_profile=final_profile
        self.x=h.context();self.prior=self.x['identity'];require(self.prior==e['newPriorIdentity'],'guarded-runtime-prior')
        self.g=h.generation({'current':self.prior});self.ops=LinuxOps(self.g.pins,self.x['top']['roles']['writer']['id'])
        self.top=self.x['top'];self.app=roles(self.top);self.original_claim=self.x['claim'];self.original_stage=self.x['stage'];self.old_exporter=h.exporter_hash();self.a=None
    def observe(self):
        l=self.h.live_light(self.h.context());require(l['identity']==self.prior,'guarded-runtime-ready-identity');return {'identity':l['identity'],'ready':l['ready'],'writerOpen':l['writerOpen'],'sourceRetired':l['sourceRetired']}
    def check_review(self,p):
        require(self.quiet() is True and self.observe()['ready'] is True and validate_plan(p,self.review),'guarded-runtime-review')
        tree,rp,nt,c,g=reviewed_guard(self.h,p['reviewedSourceSha'],self.ot)
        require(tree==p['newBuilderTreeSha'] and rp==self.review and nt==self.nt and c==self.collector and g==self.guard,'guarded-runtime-provenance')
        self.a=BASE/('runtime-guard-maintenance-'+p['ticket']);require(not os.path.lexists(self.a),'guarded-runtime-attempt-preserved');return True
    def receipt(self,phase,raw,current=None,cp=None):
        return {'phase':phase,'priorIdentity':self.prior,'current':self.prior if current is None else current,'checkpoint':cp,'evidenceSha256':sha(raw),'releaseAuthority':False}
    def frozen_view(self,new=False):
        h=self.h;require(self.quiet() is True and h.c.read_root_claim()==self.original_claim and exact(self.original_stage/'REVOKED',0,0o400)==b'authorized root lifecycle maintenance\n','guarded-runtime-revocation')
        if new:
            # Independent exact new module bytes, loaded under a distinct name;
            # no reliance on old imported collector after the guarded swap.
            t=module_from(CTRL/'physical_topology.py',self.review['newCode']['physical_topology.py'],'verified_guarded_topology');require(t.verify_local_preflight(self.top,'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','guarded-runtime-new-frozen-topology')
        else:require(h.verify_frozen(self.x)==self.app,'guarded-runtime-old-frozen-topology')
        binding=decode(exact(self.a/'drain'/'intent.json',0,0o400))['controllerBinding'];s=self.ops.revocation_service(binding)
        require(s=={'state':'inactive','pid':0,'stage':self.g.pins.stage,'result':'success','writerPid':0,'writerId':self.app['writer'],'writerRunning':False,'stopEvidenceSha256':self.drain_data['controllerStopEvidenceSha256']} and h.marker_frozen() and h.node_quiescent() and not os.path.lexists(ROOT/'witness-public'/'frame.edn'),'guarded-runtime-frozen-state');h.source(self.x)
        return {'identity':self.prior,'controllerInactive':True,'frameAbsent':True,'writerFrozen':True,'nodeQuiescent':True,'sourceRetired':True,'topologyVerified':True,'releaseAuthority':False}
    def drain(self,p,previous,at):
        require(self.j.locked and previous is None and self.a is not None and self.quiet() is True,'guarded-runtime-drain-state');self.a.mkdir(mode=0o700);sync(BASE)
        q={'operation':'guarded-runtime-maintenance','ticket':p['ticket'],'current':self.prior,'releaseAuthority':False}
        drain_verified(q,self.g.pins,self.a/'drain',self.g.old_stage,self.g.observe_incumbent,self.g.source_expected,self.ops.writer_http,self.ops.service,self.g.prepared_check,stop=self.ops.stop,source_observe=self.g.source_observe,bind_controller=self.ops.bind_controller,revocation_service=self.ops.revocation_service)
        self.drain_data=decode(exact(self.a/'drain'/'drained.json',0,0o400));require(self.drain_data['planSha256']==sha(canonical(q)),'guarded-runtime-drain-identity');self.frozen_view()
        # Capture exact fresh native checkpoint while old Host code is still
        # admitted. The writer and all app holders are frozen; no new claim.
        self.h.cached_checkpoint=lambda *a,**kw:None;obs=self.h.scan(self.x);self.cp=obs['checkpoint'];require(covers(self.cp,self.e['checkpoint']),'guarded-runtime-native-floor');self.frozen_view()
        exclusive(self.a/'native-checkpoint.json',canonical({'checkpoint':self.cp,'receiptSha256':obs['receiptSha256'],'releaseAuthority':False}));sync(self.a);return self.receipt('drained',canonical(self.drain_data))
    def install(self,p,previous,at):
        d=install_after_drain(self.a/'guarded-code',CTRL,BASE/'templates',self.review,self.ot,self.nt,self.collector,self.guard,owner_raw=self.raw,verify_site=self.verify_site,incident_evidence=self.e,incident_evidence_sha=self.e_sha,journal=self.j,claimed_at=at,verify_frozen=lambda:self.frozen_view(os.path.lexists(CTRL/'topology_cycle_guard.py')),drain_receipt=self.drain_data,expected_identity=self.prior)
        return self.receipt('guard-installed',canonical(d))
    def readmit(self,p,previous,at):
        self.frozen_view(True);h=self.h;x=self.x;old=self.original_claim;top=self.top;cfg=h.cfg['template'];bases={k+'-db-basis':v for k,v in self.cp['basis'].items()}
        record={'operation':'guarded-runtime-maintenance','ticket':p['ticket'],'oldIdentity':self.prior,'checkpoint':self.cp,'hostCodeManifestSha256':p['newHostCodeManifestSha256'],'releaseAuthority':False};name='release-'+sha(canonical(record));dest=CUT/name;require(not os.path.lexists(dest),'guarded-runtime-new-stage')
        trees={k:ast.parse(self.nt[k]) for k in TEMPLATES};oldstage=cfg['stage'];oldstatus=cfg['status'];c=trees['controller.py'];literals(c,oldstage,name,1);assignment(c,'OLD_CLAIM',cfg['priorClaim'],old['sha256']);assignment(c,'BASES',cfg['priorBases'],bases);controller=emit(c);cs=sha(controller)
        pr=trees['prove-release.py'];literals(pr,oldstage,name,2);literals(pr,oldstatus,'NODE_SUCCESSOR_READMITTED_NO_RELEASE',1);proof=emit(pr);ps=sha(proof)
        st=trees['start-frozen.py'];literals(st,oldstage,name,1);literals(st,oldstatus,'NODE_SUCCESSOR_READMITTED_NO_RELEASE',1);literals(st,sha(self.nt['controller.py']),cs,1);literals(st,sha(self.nt['prove-release.py']),ps,1);literals(st,cfg['frozenMarker'],'NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE',1);start=emit(st)
        cn=copy.deepcopy(old['claim']);cn.update(instance_id=str(uuid.uuid4()),lease_id=str(uuid.uuid4()));nr={'status':'CLAIMED_NO_AUTHORITY','claim':cn,'sha256':sha(h.c._canonical(cn))};np=h.c.witness_pins(nr)
        t=module_from(CTRL/'physical_topology.py',self.review['newCode']['physical_topology.py'],'guarded_topology_readmit');require(t.verify_topology(top,nr,t.collect_local_inventory(top),'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','guarded-runtime-provisional-claim')
        ret={**x['retirement'],'oldClaimSha256':old['sha256'],'claimSha256':nr['sha256'],'recordedSourceState':h.source(x),'bases':bases};sm=types.ModuleType('guarded_steady');exec(compile(controller,'controller.py','exec'),sm.__dict__);sm.require_code();sm.historical_closure(h.h,np,ret)
        markers={'release':(ROOT/'node-release'/'release.json',0o444),'attempt':(CUT/'release-attempt.json',0o400),'before':(CUT/'node-maintenance-before-release.json',0o400),'enrollment':(CUT/'enrollment.json',0o400),'pins':(ROOT/'witness-public'/'pins.edn',0o444)};raw={k:exact(f,0,m) for k,(f,m) in markers.items()}
        require(decode(raw['release'])=={'claimSha256':old['sha256'],'topologySha256':self.prior['topologySha256'],'releaseAuthority':True} and decode(raw['attempt'])=={'claimSha256':old['sha256'],'topologySha256':self.prior['topologySha256'],'sourceFrozen':True} and sha(raw['enrollment'])==self.prior['enrollmentSha256'] and raw['pins']==pin_edn(x['pins']),'guarded-runtime-old-markers')
        from cold_bootstrap_host_v4 import archived_node_marker
        archived_node_marker(raw['before']);self.frozen_view(True)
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
    def pre_release(self):
        require(self.quiet() is True and self.h.c.read_root_claim()==self.nr and sha(exact(CUT/'enrollment.json',0,0o400))==self.current['enrollmentSha256'] and sha(exact(self.dest/'start-frozen.py',0,0o400))==self.startsha and sha(exact(self.dest/'prove-release.py',0,0o400))==self.rr['releaseProofSha256'] and not any(os.path.lexists(p) for p in (self.dest/'REVOKED',ROOT/'node-release'/'release.json',CUT/'release-attempt.json')),'guarded-runtime-pre-release')
    def frozen(self,p,previous,at):
        self.pre_release();b=run(self.dest/'start-frozen.py',[self.current['enrollmentSha256']],rb'^NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE [1-9][0-9]*$',450,self.a/'start-frozen.log');self.pre_release();return self.receipt('frozen',b,self.current,self.cp)
    def ready(self,p,previous,at):
        self.pre_release();run(self.dest/'prove-release.py',['prove',self.current['enrollmentSha256']],rb'^FROZEN_WRITER_HEALTHY_NODE_CHILD_ABSENT [a-f0-9]{64}$',120,self.a/'fresh-release-proof.log');self.pre_release();b=run(self.dest/'prove-release.py',['release',self.current['enrollmentSha256']],rb'^NODE_RELEASE_MARKER_PUBLISHED$',350,self.a/'prior-release.log');require(re.search(rb'^ODISSEU_CONTABO_WHATSAPP_READY$',b,re.M) and decode(exact(ROOT/'node-release'/'release.json',0,0o444))=={'claimSha256':self.current['claimSha256'],'topologySha256':self.current['topologySha256'],'releaseAuthority':True},'guarded-runtime-prior-ready');return self.receipt('prior-ready',b,self.current,self.cp)
    def telemetry(self,p,previous,at):
        from root_node_controls_v2 import HostPins,exact_exec_start,TIMER,EXPORT
        S=pathlib.Path('/opt/odisseu-site-telemetry-v1');h=self.h;top=self.top
        exporter_identity=getattr(self,'exporter_identity',self.prior);require(all(exporter_identity[k]==self.prior[k] for k in ('images','topologySha256','version','revision','schemaSha256')),'guarded-telemetry-old-exporter-identity')
        old={'node':top['roles']['node']['id'],'nodeImage':top['roles']['node']['image_id'],**{k:exporter_identity[k] for k in ('claimSha256','enrollmentSha256','topologySha256')}};new={**old,**{k:self.current[k] for k in ('claimSha256','enrollmentSha256')}}
        proof=module_from(self.dest/'prove-release.py',self.rr['releaseProofSha256'],'guarded_telemetry_proof');steady=module_from(self.dest/'controller.py',self.rr['controllerSha256'],'guarded_telemetry_controller')
        hp=HostPins(h.cfg['hostSha256'],new['enrollmentSha256'],new['claimSha256'],new['topologySha256'],self.dest.name,self.rr['controllerSha256'],self.rr['releaseProofSha256'],self.old_exporter,h.cfg['telemetrySchemaSha256']);ops=LinuxOps(hp,top['roles']['writer']['id'])
        def current_ready():
            require(self.quiet() is True and h.c.read_root_claim()==self.nr and sha(exact(CUT/'enrollment.json',0,0o400))==new['enrollmentSha256'] and not os.path.lexists(self.dest/'REVOKED'),'guarded-telemetry-authority')
            svc=h.service();require(svc['ActiveState']=='active' and svc['Result']=='success' and exact_exec_start(svc['ExecStart'],hp)==self.dest/'controller.py','guarded-telemetry-controller')
            require(self.new_t.verify_local_preflight(top,'active')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','guarded-telemetry-topology')
            w=h.docker.inspect('container',top['roles']['writer']['id']);n=h.docker.inspect('container',new['node'])
            require(w['State']['Running'] and n['State']['Running'] and w['Id']==top['roles']['writer']['id'] and n['Id']==new['node'] and w['Image']==self.prior['images']['writer'] and n['Image']==new['nodeImage'] and ops.writer_http(w['State']['Pid'],'status')['phase']=='open' and proof.http(n['State']['Pid'],'node')=={'status':'ok','whatsapp':'READY','chromium':True},'guarded-telemetry-ready')
            require(decode(exact(ROOT/'node-release'/'release.json',0,0o444))=={'claimSha256':new['claimSha256'],'topologySha256':new['topologySha256'],'releaseAuthority':True},'guarded-telemetry-release');h.source({'steady':steady});require(re.fullmatch('[a-f0-9]{64}',proof.frame(h.c.witness_pins(self.nr),top,self.ret['bases'])),'guarded-telemetry-witness');return True
        require(current_ready(),'guarded-telemetry-before')
        def export_idle():
            rows={u:dict(v.split('=',1) for v in h.call(['/usr/bin/systemctl','show',u,'-p','ActiveState','-p','MainPID']).decode().splitlines()) for u in (TIMER,EXPORT)}
            jobs=h.call(['/usr/bin/systemctl','list-jobs','--no-legend','--no-pager']).decode().splitlines()
            return rows[TIMER]['ActiveState']=='inactive' and rows[EXPORT]['ActiveState'] in ('inactive','failed') and rows[EXPORT]['MainPID']=='0' and not any(u in line.split() for u in (TIMER,EXPORT) for line in jobs)
        require(export_idle(),'guarded-telemetry-not-idle')
        orig=exact(S/'exporter.py',0,0o600,1024*1024);cfgraw=exact(S/'enrollment.json',0,0o600,32768);cfg=decode(cfgraw);schema=exact(S/'schema.json',0,0o600,1024*1024)
        require(sha(orig)==self.old_exporter and sha(schema)==hp.schema_sha and cfg['enrollmentSha256']==old['enrollmentSha256'] and cfg['schemaSha256']==hp.schema_sha,'guarded-telemetry-pins');out=replace_two(orig,old,new);cfg['enrollmentSha256']=new['enrollmentSha256']
        a=self.a/'telemetry-repin';require(not os.path.lexists(a),'guarded-telemetry-attempt');a.mkdir(mode=0o700);sync(self.a);exclusive(a/'exporter.py',orig);exclusive(a/'enrollment.json',cfgraw);exclusive(a/'intent.json',canonical({'old':old,'new':new,'oldExporterSha256':sha(orig),'exporterSha256':sha(out),'schemaSha256':hp.schema_sha,'releaseAuthority':False}));sync(a)
        ex=S/'exporter.guard-next';cf=S/'enrollment.guard-next';exclusive(ex,out,0o600);exclusive(cf,canonical(cfg),0o600);require(current_ready() and export_idle() and exact(S/'exporter.py',0,0o600,1024*1024)==orig and exact(S/'enrollment.json',0,0o600,32768)==cfgraw,'guarded-telemetry-drift')
        os.replace(ex,S/'exporter.py');os.replace(cf,S/'enrollment.json');sync(S);sync(a)
        require(ops.export_dry() and current_ready() and ops.export_once() and ops.start_timer() and current_ready(),'guarded-telemetry-export')
        done={'status':'GUARDED_PRIOR_TELEMETRY_READY_NO_RELEASE','new':new,'exporterSha256':sha(out),'schemaSha256':hp.schema_sha,'timerActive':True,'releaseAuthority':False};exclusive(a/'complete.json',canonical(done));sync(a);self.new_exporter=sha(out);self.current_ready=current_ready
        return self.receipt('telemetry',canonical(done),self.current,self.cp)
    def final_evidence(self,p,receipts):
        require(self.current_ready() is True,'guarded-runtime-final-ready')
        cfg={**self.h.cfg,'hostCode':self.review['newCode'],'initial':self.current,'initialStage':self.dest.name,'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':self.new_exporter,'template':{**self.h.cfg['template'],'hashes':self.review['newTemplates']}}
        result=self.final_profile(p,receipts,cfg,self.current,self.cp)
        require(result['current']==self.current and result['checkpoint']==self.cp and self.current_ready() is True,'guarded-runtime-final-pins');return result
    def adapter(self):
        return LocalGuardMaintenance(self.quiet,self.observe,self.check_review,self.drain,self.install,self.readmit,self.frozen,self.ready,self.telemetry,self.final_evidence)

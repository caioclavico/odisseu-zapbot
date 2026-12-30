'''Fixed same-holder prior recovery adapter. Only root coordinator invokes.
Derives exact plan/failure/prior identity from verified owner ticket and journal.
No CLI, no candidate replacement or backup restore; local tests only.'''
import os,pathlib,json,hashlib,re,stat,subprocess,time,copy,uuid,ast,types
P=pathlib.Path
B=P('/opt/odisseu-contabo-sealed-release-v2');R=P('/opt/odisseu-contabo-production');D=R/'cutover'
TIMERS=('odisseu-release-v2-root.timer','odisseu-release-v2-transport.timer')
def need(v,c):
 if not v:raise ValueError(c)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def val(raw):
 d=json.loads(raw);need(canonical(d)==raw,'canonical');return d
def read(p,uid=0,mode=(0o400,),limit=1024*1024):
 need(p.resolve()==p,'path')
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as f:
  s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode) in mode and 0<s.st_size<=limit,'metadata')
  b=f.read(limit+1);need(len(b)==s.st_size,'size');return b
def sync(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def put(p,b,mode=0o400):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
 with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
 sync(p.parent);return sha(b)
def cmd(args,timeout=30):
 x=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout)
 need(x.returncode==0,'command-refused');return x.stdout
def idle(h):
 for unit in TIMERS+('odisseu-release-v2-root.service','odisseu-release-v2-transport.service'):
  x=dict(v.split('=',1) for v in h.call(['/usr/bin/systemctl','show',unit,'-p','ActiveState','-p','SubState','-p','MainPID']).decode('ascii').splitlines())
  if unit in TIMERS:
   if x['ActiveState']!='inactive' or x['SubState']!='dead':return False
  elif x['MainPID']!='0' or (x['ActiveState'],x['SubState']) not in (('inactive','dead'),('failed','failed')):return False
 return True
def readmit(h,request,failed,candidate,normal,RECOVERY):
 need(os.geteuid()==0 and normal.locked and normal.path==B/'journal','recovery-normal-lock')
 from stage_code_v2 import literals,assignment,emit
 from lifecycle_v2 import covers
 from claim_promotion_v2 import pin_edn
 FAILURE=request['failedReleaseSha256'];PLAN=request['planSha256'];TICKET=request['failedReleaseTicket'];CANDIDATE=request['failedSourceSha'];prior=request['priorIdentity'];candidate_proof=request['candidateProofSha256']
 need(sha(canonical(failed))==FAILURE and sha(canonical(candidate))==candidate_proof and RECOVERY==B/('prior-restore-'+PLAN+'-1'),'recovery-exact-input')
 tx=B/'transactions'/PLAN;dp=tx/'drain'
 failed=read(B/'journal'/'active.json',mode=(0o600,));a=val(failed)
 need(sha(failed)==FAILURE and a['ticket']==TICKET and a['planSha256']==PLAN and a['phase']=='writer_drained' and a['state']=='failed-preserved' and a['sourceSha']==CANDIDATE and [r['phase'] for r in a['receipts']]==['preflight','backup_verified'],'failed-pin')
 raw=read(B/'plans'/(PLAN+'.json'));p=val(raw)
 need(sha(raw)==PLAN and p['current']==prior and p['sourceSha']==CANDIDATE and p['announcement']['mode']=='none','plan-pin')
 for r in a['receipts']:need(sha(read(tx/PLAN/(r['phase']+'.json')))==r['sha256'],'prior-receipt')
 need({x.name for x in dp.iterdir()}=={'intent.json','topology.json','drain.json'} and not (tx/PLAN/'writer_drained.json').exists() and
     not any((tx/n).exists() for n in ('staged','promotion','repin')),'no-later-phase')
 drainraw=read(dp/'drain.json');drain=val(drainraw);need(set(drain)=={'phase','activeReads','activeWrites','failedWrites','admittedWrites','completedWrites'} and drain['phase']=='frozen' and drain['activeReads']==drain['activeWrites']==drain['failedWrites']==0 and type(drain['admittedWrites']) is int and drain['admittedWrites']==drain['completedWrites'],'drain-exact')
 intent=val(read(dp/'intent.json'));need(intent['planSha256']==PLAN and intent['releaseAuthority'] is False,'drain-intent')
 x=h.context();old=x['claim'];oldpins=x['pins'];top=x['top'];stage=x['stage'];oldclaim=old['sha256']
 need(x['identity']==p['current'] and oldclaim==intent['claimSha256'] and x['identity']['enrollmentSha256']==intent['enrollmentSha256'] and
     x['identity']['topologySha256']==intent['topologySha256'] and val(read(dp/'topology.json'))==top and h.verify_frozen(x)=={k:top['roles'][k]['id'] for k in ('node','writer','writer-tunnel','peer','peer-tunnel','native-reader')},'old-authority-frozen')
 revoked=read(stage/'REVOKED');need(revoked==b'authorized root lifecycle maintenance\n','exact-revocation')
 paths={'release':(R/'node-release'/'release.json',(0o444,)),'attempt':(D/'release-attempt.json',(0o400,)),
       'before':(D/'node-maintenance-before-release.json',(0o400,)),'enrollment':(D/'enrollment.json',(0o400,)),
       'pins':(R/'witness-public'/'pins.edn',(0o444,))}
 oldraw={k:read(f,mode=mode) for k,(f,mode) in paths.items()}
 need(val(oldraw['release'])=={'claimSha256':oldclaim,'topologySha256':x['identity']['topologySha256'],'releaseAuthority':True} and
      val(oldraw['attempt'])=={'claimSha256':oldclaim,'topologySha256':x['identity']['topologySha256'],'sourceFrozen':True} and oldraw['pins']==pin_edn(oldpins),'prior-release-marker')
 need(not os.path.lexists(RECOVERY),'prior-recovery-attempt-preserved')
 RECOVERY.mkdir(mode=0o700);sync(RECOVERY.parent)
 receipt={'status':'PRIOR_0245_DRAIN_RECOVERY_INTENT_NO_RELEASE','failedReleaseSha256':FAILURE,'planSha256':PLAN,
    'oldClaimSha256':oldclaim,'oldIdentity':p['current'],'releaseAuthority':False}
 put(RECOVERY/'intent.json',canonical(receipt));put(RECOVERY/'failed-active.json',failed);put(RECOVERY/'failed-plan.json',raw)
 # Stop only V2 executor timers; the old bot and writer are already stopped.
 cmd(['/usr/bin/systemctl','stop',*TIMERS])
 deadline=time.monotonic()+120
 while not idle(h):
  need(time.monotonic()<deadline,'v2-executor-not-idle');time.sleep(2)
 need(read(B/'journal'/'active.json',mode=(0o600,))==failed and sha(read(B/'journal'/'candidate-pipeline-active.json',mode=(0o600,)))==candidate_proof,'failed-journal-preserved')
 need(h.verify_frozen(x)=={k:top['roles'][k]['id'] for k in ('node','writer','writer-tunnel','peer','peer-tunnel','native-reader')},'frozen-pre-scan')
 obs=h.scan(x);cp=obs['checkpoint'];need(covers(cp,p['checkpoint']),'fresh-native-checkpoint')
 fresh={k+'-db-basis':v for k,v in cp['basis'].items()}
 put(RECOVERY/'native-checkpoint.json',canonical({'checkpoint':cp,'receiptSha256':obs['receiptSha256'],'releaseAuthority':False}))
 need(h.verify_frozen(x)=={k:top['roles'][k]['id'] for k in ('node','writer','writer-tunnel','peer','peer-tunnel','native-reader')},'frozen-post-scan')
 source=h.source(x)

 # A distinct recovery statement, NOT a successful release plan.
 record={'operation':'restore-prior-same-holders','failedReleaseSha256':FAILURE,'priorIdentity':p['current'],'checkpoint':cp,'releaseAuthority':False}
 name='release-'+sha(canonical(record));dest=D/name;need(not os.path.lexists(dest),'recovery-stage-exists')
 cfg=h.cfg['template'];pins=cfg['hashes'];oldstage=cfg['stage'];oldstatus=cfg['status'];templates=B/'templates'
 trees={}
 for n in ('controller.py','prove-release.py','start-frozen.py'):
  b=read(templates/n);need(sha(b)==pins[n],'template-pin');trees[n]=ast.parse(b)
 c=trees['controller.py'];literals(c,oldstage,name,1);assignment(c,'OLD_CLAIM',cfg['priorClaim'],oldclaim);assignment(c,'BASES',cfg['priorBases'],fresh)
 controller=emit(c);cs=sha(controller)
 pr=trees['prove-release.py'];literals(pr,oldstage,name,2);literals(pr,oldstatus,'NODE_SUCCESSOR_READMITTED_NO_RELEASE',1);proof=emit(pr);ps=sha(proof)
 st=trees['start-frozen.py'];literals(st,oldstage,name,1);literals(st,oldstatus,'NODE_SUCCESSOR_READMITTED_NO_RELEASE',1)
 literals(st,pins['controller.py'],cs,1);literals(st,pins['prove-release.py'],ps,1);literals(st,cfg['frozenMarker'],'NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE',1);start=emit(st)
 new=copy.deepcopy(old['claim']);new.update(instance_id=str(uuid.uuid4()),lease_id=str(uuid.uuid4()))
 nr={'status':'CLAIMED_NO_AUTHORITY','claim':new,'sha256':sha(h.c._canonical(new))};np=h.c.witness_pins(nr)
 need(h.t.verify_topology(top,nr,h.t.collect_local_inventory(top),'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','new-same-holder-topology')
 retirement={**x['retirement'],'oldClaimSha256':oldclaim,'claimSha256':nr['sha256'],'recordedSourceState':source,'bases':fresh}
 sm=types.ModuleType('recovered_steady');exec(compile(controller,'controller.py','exec'),sm.__dict__)
 sm.require_code();sm.historical_closure(h.h,np,retirement)
 put(RECOVERY/'recovery-statement.json',canonical(record));put(RECOVERY/'old-claim.json',canonical(old));put(RECOVERY/'old-topology.json',canonical(top));put(RECOVERY/'old-revoked-marker',revoked)
 put(RECOVERY/'new-claim.json',canonical(nr))
 dest.mkdir(mode=0o700);sync(dest.parent)
 put(dest/'controller.py',controller);put(dest/'prove-release.py',proof);put(dest/'start-frozen.py',start)
 rs=put(dest/'retirement.json',canonical(retirement));put(dest/'seal.json',canonical({'retirementSha256':rs,'controllerSha256':cs,'claimSha256':nr['sha256']}))
 probe=read(stage/'probe-node-hydration.cjs');need(sha(probe)==h.cfg['probeSha256'],'probe-pin');put(dest/'probe-node-hydration.cjs',probe)
 need(h.c.read_root_claim()==old and h.verify_frozen(x)=={k:top['roles'][k]['id'] for k in ('node','writer','writer-tunnel','peer','peer-tunnel','native-reader')} and
   read(B/'journal'/'active.json',mode=(0o600,))==failed,'pre-rotation-frozen')
 put(RECOVERY/'rotate.intent',canonical({'oldClaimSha256':oldclaim,'newClaimSha256':nr['sha256'],'releaseAuthority':False}))
 for k,(f,mode) in paths.items():
  need(read(f,mode=mode)==oldraw[k],'old-marker-drift')
  os.rename(f,RECOVERY/('original-'+k));sync(f.parent);sync(RECOVERY)
 journal=h.c.ROOT_JOURNAL;ret=journal.with_name(journal.name+'-retired-'+oldclaim);need(not os.path.lexists(ret),'old-claim-archive')
 os.rename(journal,ret);sync(journal.parent);journal.mkdir(mode=0o700);sync(journal.parent)
 need(h.c.claim_first_holder(new)==nr,'new-claim-cas')
 put(R/'witness-public'/'pins.edn',pin_edn(np),0o444)
 need(h.t.verify_local_preflight(top,'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','new-prepared')
 en={'status':'FINAL_CUTOVER_ENROLLED_NO_RELEASE','claimSha256':nr['sha256'],'topologySha256':x['identity']['topologySha256'],
      'sourceFenceSha256':x['enrollment']['sourceFenceSha256'],'targetImportSha256':x['enrollment']['targetImportSha256'],'releaseAuthority':False}
 es=put(D/'enrollment.json',canonical(en))
 rr={'status':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','enrollmentSha256':es,'retirementSha256':rs,'controllerSha256':cs,'releaseProofSha256':ps,
     'bases':fresh,'newNode':top['roles']['node']['id'],'newWriter':top['roles']['writer']['id'],'newWriterTunnel':top['roles']['writer-tunnel']['id'],
     'nodeImage':top['roles']['node']['image_id'],'writerImage':top['roles']['writer']['image_id']}
 put(dest/'readmission.json',canonical(rr))
 need(read(B/'journal'/'active.json',mode=(0o600,))==failed and not (R/'node-release'/'release.json').exists() and not (D/'release-attempt.json').exists() and not (R/'witness-public'/'frame.edn').exists(),'no-release-preserved')
 done={'status':'PRIOR_0245_SAME_HOLDERS_READMITTED_NO_RELEASE','failedReleaseSha256':FAILURE,'stage':name,'enrollmentSha256':es,
       'oldClaimSha256':oldclaim,'newClaimSha256':nr['sha256'],'topologySha256':en['topologySha256'],'checkpoint':cp,'startSha256':sha(start),
       'releaseProofSha256':ps,'releaseAuthority':False}
 put(RECOVERY/'readmitted.json',canonical(done));return done

def run(code,args,marker,timeout,log):
 # A privileged phase may be launched from sudo with umask 022 or from a
 # service with its own umask. Create the immutable evidence at its required
 # metadata before running any subprocess, not after the physical side effect.
 fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as f:
  os.fchmod(f.fileno(),0o600);os.fsync(f.fileno());sync(log.parent)
  try:q=subprocess.run(['/usr/bin/python3','-I','-B',str(code),*args],stdout=f,stderr=subprocess.DEVNULL,timeout=timeout)
  finally:f.flush();os.fsync(f.fileno())
 sync(log.parent)
 raw=read(log,mode=(0o600,),limit=2*1024*1024)
 need(q.returncode==0 and re.search(marker,raw,re.M),'sealed-phase-refused-preserved');return raw

def check(A,FAILURE):
 rraw=read(A/'readmitted.json');r=val(rraw)
 need(r['status']=='PRIOR_0245_SAME_HOLDERS_READMITTED_NO_RELEASE' and r['failedReleaseSha256']==FAILURE and r['releaseAuthority'] is False and sha(read(B/'journal'/'active.json',mode=(0o600,)))==FAILURE and
      re.fullmatch('release-[a-f0-9]{64}',r['stage']) and re.fullmatch('[a-f0-9]{64}',r['enrollmentSha256']),'recovery-pin')
 d=D/r['stage'];e=read(D/'enrollment.json');need(sha(e)==r['enrollmentSha256'],'enrollment')
 en=val(e);need(en['claimSha256']==r['newClaimSha256'] and en['topologySha256']==r['topologySha256'] and en['releaseAuthority'] is False,'claim-topology')
 need(sha(read(R/'topology.json'))==r['topologySha256'],'unchanged-topology')
 need(sha(read(d/'start-frozen.py'))==r['startSha256'] and sha(read(d/'prove-release.py'))==r['releaseProofSha256'] and not os.path.lexists(d/'REVOKED'),'stage-code')
 need(not os.path.lexists(R/'node-release'/'release.json') and not os.path.lexists(D/'release-attempt.json'),'already-released')
 return r,d

def frozen(h,request,normal,A):
 need(os.geteuid()==0 and normal.locked and normal.path==B/'journal' and idle(h),'recovery-normal-lock')
 FAILURE=request['failedReleaseSha256'];r,d=check(A,FAILURE)
 put(A/'start-frozen.intent',canonical({'enrollmentSha256':r['enrollmentSha256'],'releaseAuthority':False}))
 raw=run(d/'start-frozen.py',[r['enrollmentSha256']],rb'^NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE [1-9][0-9]*$',450,A/'start-frozen.log')
 check(A,FAILURE)
 put(A/'start-frozen.complete',canonical({'enrollmentSha256':r['enrollmentSha256'],'logSha256':sha(raw),'releaseAuthority':False}))
 return val(read(A/'start-frozen.complete'))

def prior_ready(h,request,normal,A):
 need(os.geteuid()==0 and normal.locked and normal.path==B/'journal' and idle(h),'recovery-normal-lock')
 FAILURE=request['failedReleaseSha256'];r,d=check(A,FAILURE)
 f=val(read(A/'start-frozen.complete'));need(f['releaseAuthority'] is False and f['enrollmentSha256']==r['enrollmentSha256'] and sha(read(A/'start-frozen.log',mode=(0o600,),limit=2*1024*1024))==f['logSha256'],'frozen-proof')
 put(A/'release.intent',canonical({'enrollmentSha256':r['enrollmentSha256'],'noCandidate':True,'releaseAuthority':False}))
 proof=run(d/'prove-release.py',['prove',r['enrollmentSha256']],rb'^FROZEN_WRITER_HEALTHY_NODE_CHILD_ABSENT [a-f0-9]{64}$',90,A/'fresh-release-proof.log')
 check(A,FAILURE)
 raw=run(d/'prove-release.py',['release',r['enrollmentSha256']],rb'^NODE_RELEASE_MARKER_PUBLISHED$',350,A/'prior-release.log')
 need(re.search(rb'^ODISSEU_CONTABO_WHATSAPP_READY$',raw,re.M) and val(read(R/'node-release'/'release.json',mode=(0o444,)))=={'claimSha256':r['newClaimSha256'],'topologySha256':r['topologySha256'],'releaseAuthority':True} and
     sha(read(B/'journal'/'active.json',mode=(0o600,)))==FAILURE,'prior-ready')
 put(A/'release.complete',canonical({'status':'PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE','enrollmentSha256':r['enrollmentSha256'],
     'releaseLogSha256':sha(raw),'freshProofSha256':sha(proof),'failedReleaseSha256':FAILURE,'releaseAuthority':False}))
 return val(read(A/'release.complete'))

def replace_two(raw,old,new):
 need(set(old)==set(new)=={'enrollmentSha256','claimSha256','topologySha256','node','nodeImage'},'pin-shape')
 need(all(re.fullmatch('(?:sha256:)?[a-f0-9]{64}',v) for d in (old,new) for v in d.values()),'pin-format')
 need(all(old[k]!=new[k] for k in ('enrollmentSha256','claimSha256')) and all(old[k]==new[k] for k in ('topologySha256','node','nodeImage')),'same-holder-pin-shape')
 need(len(set(old.values()))==5 and len(set(new.values()))==5 and not set(new.values())&{old[k] for k in ('enrollmentSha256','claimSha256')},'pin-alias')
 tree=ast.parse(raw);out=raw
 for k,v in old.items():
  nodes=[n for n in ast.walk(tree) if isinstance(n,ast.Constant) and n.value==v]
  need(len(nodes)==1 and raw.count(v.encode())==1,'pin-unique')
  if k in ('enrollmentSha256','claimSha256'):
   nodes[0].value=new[k];out=out.replace(v.encode(),new[k].encode())
 need(ast.dump(tree)==ast.dump(ast.parse(out)),'repin-ast-change')
 compile(out,'exporter.py','exec');return out


def repin(h,request,normal,A):
 need(os.geteuid()==0 and normal.locked and normal.path==B/'journal' and idle(h),'recovery-normal-lock')
 from root_node_controls_v2 import HostPins,LinuxOps,UNIT,TIMER,EXPORT,exact_exec_start
 FAILURE=request['failedReleaseSha256'];S=P('/opt/odisseu-site-telemetry-v1')
 need(idle(h),'v2-timers-must-stay-paused')
 failure=read(B/'journal'/'active.json',mode=(0o600,));need(sha(failure)==FAILURE and failure==read(A/'failed-active.json'),'failed-preserved')
 q=val(read(A/'readmitted.json'));done=val(read(A/'release.complete'));prior=val(read(A/'intent.json'))['oldIdentity']
 need(q['status']=='PRIOR_0245_SAME_HOLDERS_READMITTED_NO_RELEASE' and q['failedReleaseSha256']==FAILURE and q['releaseAuthority'] is False and prior==request['priorIdentity'],'recovery-pin')
 need(done['status']=='PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE' and done['failedReleaseSha256']==FAILURE and done['releaseAuthority'] is False and done['enrollmentSha256']==q['enrollmentSha256'] and sha(read(A/'prior-release.log',mode=(0o600,),limit=2*1024*1024))==done['releaseLogSha256'],'prior-release-complete')
 need(q['oldClaimSha256']==prior['claimSha256'] and q['topologySha256']==prior['topologySha256'] and re.fullmatch('release-[a-f0-9]{64}',q['stage']),'same-topology')
 d=D/q['stage'];e=val(read(D/'enrollment.json'));need(sha(canonical(e))==q['enrollmentSha256'] and e['claimSha256']==q['newClaimSha256'] and e['topologySha256']==q['topologySha256'] and e['releaseAuthority'] is False,'new-enrollment')
 top=val(read(R/'topology.json'));need(sha(canonical(top))==q['topologySha256'] and top==val(read(A/'old-topology.json')),'same-topology-exact')
 r=val(read(d/'readmission.json'));seal=val(read(d/'seal.json'));ret=val(read(d/'retirement.json'))
 need(r['enrollmentSha256']==q['enrollmentSha256'] and r['controllerSha256']==seal['controllerSha256'] and r['releaseProofSha256']==q['releaseProofSha256'] and sha(canonical(ret))==seal['retirementSha256']==r['retirementSha256'] and seal['claimSha256']==q['newClaimSha256'],'new-stage-pin')
 def module(path,digest):
  b=read(path);need(sha(b)==digest,'stage-code-pin');obj=types.ModuleType(path.stem);obj.__file__=str(path);exec(compile(b,str(path),'exec'),obj.__dict__);return obj
 steady=module(d/'controller.py',seal['controllerSha256']);proof=module(d/'prove-release.py',q['releaseProofSha256'])
 claim=h.c.read_root_claim();need(claim==val(read(A/'new-claim.json')),'new-claim')
 pins=h.c.witness_pins(claim);steady.require_code();steady.historical_closure(h.h,pins,ret)
 old={'enrollmentSha256':prior['enrollmentSha256'],'claimSha256':prior['claimSha256'],'topologySha256':prior['topologySha256'],'node':top['roles']['node']['id'],'nodeImage':top['roles']['node']['image_id']}
 new={**old,'enrollmentSha256':q['enrollmentSha256'],'claimSha256':q['newClaimSha256']}
 need(prior['images']['node']==old['nodeImage'] and prior['images']['writer']==top['roles']['writer']['image_id'],'same-images')
 oldhash=h.exporter_hash();schemahash=h.cfg['telemetrySchemaSha256']
 hp=HostPins(h.cfg['hostSha256'],new['enrollmentSha256'],new['claimSha256'],new['topologySha256'],q['stage'],seal['controllerSha256'],q['releaseProofSha256'],oldhash,schemahash)
 ops=LinuxOps(hp,top['roles']['writer']['id'])
 def verify():
  need(idle(h) and sha(read(B/'journal'/'active.json',mode=(0o600,)))==FAILURE and h.c.read_root_claim()==claim and val(read(D/'enrollment.json'))==e and val(read(R/'topology.json'))==top and not os.path.lexists(d/'REVOKED'),'authority-drift')
  svc=h.service();need(svc['ActiveState']=='active' and svc['Result']=='success' and exact_exec_start(svc['ExecStart'],hp)==d/'controller.py' and sha(read(d/'controller.py'))==seal['controllerSha256'],'active-controller')
  need(h.t.verify_local_preflight(top,'active')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY','active-topology')
  w=h.docker.inspect('container',top['roles']['writer']['id']);n=h.docker.inspect('container',new['node'])
  need(w['State']['Running'] and n['State']['Running'] and w['Image']==prior['images']['writer'] and n['Image']==old['nodeImage'],'active-holders')
  status=ops.writer_http(w['State']['Pid'],'status');need(status['phase']=='open','writer-open')
  need(proof.http(n['State']['Pid'],'node')=={'status':'ok','whatsapp':'READY','chromium':True},'whatsapp-ready')
  need(val(read(R/'node-release'/'release.json',mode=(0o444,)))=={'claimSha256':new['claimSha256'],'topologySha256':new['topologySha256'],'releaseAuthority':True},'release-marker')
  h.source({'steady':steady});need(re.fullmatch('[a-f0-9]{64}',proof.frame(pins,top,ret['bases'])),'fresh-witness')
  return True
 need(verify(),'target-ready-live')
 cmd(['/usr/bin/systemctl','stop',TIMER,EXPORT])
 def export_idle():
  rows={}
  for unit in (TIMER,EXPORT):
   row=dict(x.split('=',1) for x in cmd(['/usr/bin/systemctl','show',unit,'-p','ActiveState','-p','MainPID']).decode('ascii').splitlines())
   rows[unit]=row
  jobs=cmd(['/usr/bin/systemctl','list-jobs','--no-legend','--no-pager']).decode('ascii')
  return rows[TIMER]['ActiveState']=='inactive' and rows[EXPORT]['ActiveState'] in ('inactive','failed') and rows[EXPORT].get('MainPID')=='0' and not any(unit in line.split() for line in jobs.splitlines() for unit in (TIMER,EXPORT))
 need(export_idle() and verify(),'target-ready-export-idle')
 orig=read(S/'exporter.py',mode=(0o600,));cfgraw=read(S/'enrollment.json',mode=(0o600,));cfg=val(cfgraw)
 need(sha(orig)==oldhash and sha(read(S/'schema.json',mode=(0o600,)))==schemahash and cfg['enrollmentSha256']==old['enrollmentSha256'] and cfg['schemaSha256']==schemahash,'exporter-enrollment')
 out=replace_two(orig,old,new);cfg['enrollmentSha256']=new['enrollmentSha256']
 arc=A/'telemetry-repin';need(not os.path.lexists(arc),'repin-attempt-preserved');arc.mkdir(mode=0o700);sync(A)
 put(arc/'exporter.py',orig);put(arc/'enrollment.json',cfgraw)
 put(arc/'intent.json',canonical({'old':old,'new':new,'oldExporterSha256':oldhash,'exporterSha256':sha(out),'schemaSha256':schemahash,'releaseAuthority':False}))
 ex=S/'exporter.recovery.next';cf=S/'enrollment.recovery.next'
 put(ex,out,0o600);put(cf,canonical(cfg),0o600)
 need(verify() and export_idle() and read(S/'exporter.py',mode=(0o600,))==orig and read(S/'enrollment.json',mode=(0o600,))==cfgraw,'repin-drift')
 os.replace(ex,S/'exporter.py');os.replace(cf,S/'enrollment.json');sync(S);sync(arc)
 need(ops.export_dry() and verify(),'repin-dry')
 need(ops.export_once(),'repin-outbound')
 need(ops.start_timer() and verify(),'repin-timer')
 digest=put(arc/'complete.json',canonical({'status':'PRIOR_0245_TELEMETRY_RECOVERED','new':new,'exporterSha256':sha(out),'schemaSha256':schemahash,'failedReleaseSha256':FAILURE,'timerActive':True,'releaseAuthority':False}))
 return val(read(arc/'complete.json'))

class FixedRestore:
 """Root entry initializes this only for explicitly enrolled restore capability."""
 def __init__(self,h,parent,normal_lineage=None):
  self.h=h;self.parent=parent;self.normal_lineage=normal_lineage
 def __call__(self,phase,p,f,c,j):
  A=B/('prior-restore-'+p['planSha256']+'-1')
  if phase=='readmitted':return readmit(self.h,p,f,c,j,A)
  if phase=='frozen-verified':return frozen(self.h,p,j,A)
  if phase=='prior-ready':return prior_ready(self.h,p,j,A)
  if phase=='telemetry-restored':return repin(self.h,p,j,A)
  if phase=='final':
   from repeated_recovery_host_v3 import evidence
   from repeated_recovery_v3 import evidence as contract,recovery_digest
   plan,links,live,stable=evidence(self.h,self.parent,normal_lineage=self.normal_lineage)
   pin={**p,'parentActivationCompleteSha256':self.parent['activationCompleteSha256'],'recoveryEvidenceSha256':recovery_digest(links)}
   authority={**self.parent,'current':self.normal_lineage['current']} if self.normal_lineage is not None else self.parent
   return contract(pin,f,plan,c,links,live,authority),pin['recoveryEvidenceSha256']
  raise ValueError('recovery-phase-unsupported')

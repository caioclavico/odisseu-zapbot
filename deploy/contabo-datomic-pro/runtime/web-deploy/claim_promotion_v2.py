"""Transactional no-authority claim rollover from an exactly staged Node.

No activation, start, signer, release or automatic rollback/retry. Every
irreversible step has a durable intent. Uncertain or partial transitions stay
preserved for independent reconciliation; a second call is rejected.

Production composition must use the installed, independently code-pinned
physical_claim/topology and native observer. The root lifecycle journal lock
must remain held through the entire transaction.
"""
from dataclasses import dataclass
from pathlib import Path
import os,stat,uuid,copy,fcntl,json,re
from plan_contract import canonical,decode,require,sha,matches,HEX64,IMAGE
from preparation_bridge import directory,read_exact
from candidate_builder import exclusive,sync
from lifecycle_v2 import checkpoint,covers
from root_node_controls_v2 import roles,verify_source
from node_readmit_staged_v2 import stopped

@dataclass(frozen=True)
class Paths:
    root: Path
    journal: Path
    @classmethod
    def production(cls):
        require(os.geteuid()==0,'promotion-root')
        return cls(Path('/opt/odisseu-contabo-production'),Path('/var/lib/odisseu-pro-physical-claim'))

def safe_dir(path,uid,mode):
    directory(path,uid,mode)

def expect(path,raw,uid,mode):
    require(read_exact(path,uid,mode,1024*1024)==raw,'promotion-file-drift')

def absent(path):return not os.path.lexists(path)

def pin_edn(pins):
    require(type(pins) is dict and all(re.fullmatch('[a-z][a-z0-9-]*',k) and type(v) in (str,int) for k,v in pins.items()),
      'promotion-pins-shape')
    return ('{'+ ' '.join(':'+k+' '+(str(v) if type(v) is int else json.dumps(v,ensure_ascii=True)) for k,v in sorted(pins.items()))+'}\n').encode('ascii')

# These paths are from existing fixed local controller, never remotely supplied.
def published(paths):
    r=paths.root;d=r/'cutover'
    return {'topology':(r/'topology.json',0o400),'enrollment':(d/'enrollment.json',0o400),
      'attempt':(d/'release-attempt.json',0o400),'before':(d/'node-maintenance-before-release.json',0o400),
      'release':(r/'node-release'/'release.json',0o444),'pins':(r/'witness-public'/'pins.edn',0o444)}

def verify_staged(p,stage_dir,proof_dir,uid):
    source=decode(read_exact(proof_dir/'node-staged.json',uid,0o400,32768),32768)
    new_raw=read_exact(proof_dir/'candidate-topology.json',uid,0o400,1024*1024);top=decode(new_raw,1024*1024)
    require(source['status']=='EXACT_NODE_STAGED_NO_RELEASE' and source['releaseAuthority'] is False and
      source['oldTopologySha256']==p['current']['topologySha256'] and source['candidateTopologySha256']==sha(new_raw) and
      source['newImage']==p['candidate']['images']['node'] and source['newNode']==top['roles']['node']['id'],
      'promotion-stage-receipt')
    code_raw=read_exact(stage_dir/'stage-code.json',uid,0o400,32768);code=decode(code_raw,32768)
    name='release-'+sha(canonical(p))
    require(code['status']=='NODE_SUCCESSOR_STAGE_CODE_PREPARED_NO_RELEASE' and code['stage']==stage_dir.name==name and
      code['planSha256']==sha(canonical(p)) and code['releaseAuthority'] is False and
      code['sourceFenceUnchanged'] is True,'promotion-stage-code')
    require(set(code['stageHashes'])=={'controller.py','prove-release.py','start-frozen.py'},'promotion-stage-files')
    raw={k:read_exact(stage_dir/k,uid,0o400,1024*1024) for k in code['stageHashes']}
    require(all(sha(raw[k])==code['stageHashes'][k] for k in raw),'promotion-stage-code-pin')
    return source,top,code,raw

def check_native(row,cp,claim):
    require(set(row)=={'checkpoint','nativeIds','receiptSha256'} and matches(HEX64,row['receiptSha256']) and
      row['nativeIds']=={'pokemon':claim['pokemon_db_id'],'platform':claim['platform_db_id']} and
      row['checkpoint']==cp,'promotion-native-checkpoint')
    checkpoint(cp);return row

def promote(p,frozen,paths,archive,stage_dir,proof_dir,old_stage,source_expected,source_observe,
            observe_stopped,native_observe,claim_api,docker,verify_inventory,check_journal,
            historical_closure,probe_sha,*,owner_uid=0,emergency=None):
    """Root-local single-holder promotion; only a prepared enrollment returned.

    claim_api is the installed physical_claim module, pinned outside this
    operation; test fixtures use the same local primitive with relocated path.
    verify_inventory must validate all containers, network, mounts and native
    stores via exact physical_topology; no filtering permitted on final call.
    """
    phase_name='candidate_readmitted'
    if emergency is not None:
        from emergency_frozen_authority_v1 import FrozenPromotion,OPERATION,PHASE
        from emergency_oci_continuation_contract_v1 import ContinuationPromotion
        require(type(emergency) in (FrozenPromotion,ContinuationPromotion) and p['operation']==OPERATION and emergency.check(p),'promotion-emergency-authority')
        phase_name=PHASE
    else:require(p.get('operation','publish') in ('publish','rollback'),'promotion-normal-operation')
    root=paths.root;archive,stage_dir,proof_dir,old_stage=map(Path,(archive,stage_dir,proof_dir,old_stage))
    require(root.is_absolute() and paths.journal.is_absolute() and claim_api.ROOT_JOURNAL==paths.journal,'promotion-path')
    require(p['changedRoles']==['node'] and p['schemaChange'] is False and p['announcement']['mode']=='none' and
      p['current']['images']['writer']==p['candidate']['images']['writer'] and
      covers(frozen,p['checkpoint']),'promotion-node-scope')
    require(check_journal(p,phase_name) is True,'promotion-journal')
    safe_dir(archive.parent,owner_uid,0o700);safe_dir(stage_dir,owner_uid,0o700);safe_dir(proof_dir,owner_uid,0o700)
    safe_dir(old_stage,owner_uid,0o700)
    require(old_stage.parent==root/'cutover' and old_stage.name!=stage_dir.name and
            absent(root/'cutover'/stage_dir.name),'promotion-stage-path')
    # Lock is outside the journal directory because that directory is renamed.
    lockpath=archive.parent/'claim-promotion.lock'
    fd=os.open(lockpath,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
      s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==owner_uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'promotion-lock')
      fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
      require(absent(archive),'promotion-already-attempted')
      source,newtop,code,code_raw=verify_staged(p,stage_dir,proof_dir,owner_uid)
      files=published(paths);oldraw={k:read_exact(path,owner_uid,mode,1024*1024) for k,(path,mode) in files.items()}
      oldtop=decode(oldraw['topology'],1024*1024);enr=decode(oldraw['enrollment']);oldclaim=claim_api.read_root_claim()
      oldpins=claim_api.witness_pins(oldclaim);oc=oldclaim['claim'];old=roles(oldtop)
      require(sha(oldraw['topology'])==p['current']['topologySha256']==enr['topologySha256']==oc['topology_sha256'] and
        sha(oldraw['enrollment'])==p['current']['enrollmentSha256'] and
        oldclaim['sha256']==enr['claimSha256']==p['current']['claimSha256'] and
        enr['status']=='FINAL_CUTOVER_ENROLLED_NO_RELEASE' and enr['releaseAuthority'] is False and
        enr['sourceFenceSha256']==oc['source_fence_sha256'] and enr['targetImportSha256']==oc['import_proof_sha256'] and
        oldraw['pins']==pin_edn(oldpins) and
        oc['writer_container_id']==old['writer'] and oc['peer_container_id']==old['peer'],'promotion-current-claim')
      release={'claimSha256':oldclaim['sha256'],'topologySha256':enr['topologySha256'],'releaseAuthority':True}
      attempt={'claimSha256':oldclaim['sha256'],'topologySha256':enr['topologySha256'],'sourceFrozen':True}
      # Only the historical Node marker is JSON.stringify insertion order.
      # Authenticate original exact bytes/keys/timestamps via the existing
      # reviewed codec; all other receipts remain canonical and unchanged.
      from cold_bootstrap_host_v4 import archived_node_marker
      require(decode(oldraw['release'])==release and decode(oldraw['attempt'])==attempt and archived_node_marker(oldraw['before'])['phase']=='quiescent','promotion-prior-release')
      old_node=old['node'];new_node=source['newNode']
      require(source['oldNode']==old_node and new_node not in old.values() and matches(HEX64,new_node),'promotion-node-id')
      expected=copy.deepcopy(oldtop);expected['roles']['node']={**expected['roles']['node'],'id':new_node,'image_id':p['candidate']['images']['node']}
      require(newtop==expected and oldtop['roles']['node']['image_id']==p['current']['images']['node'],'promotion-topology-delta')
      oldseal=decode(read_exact(old_stage/'seal.json',owner_uid,0o400,32768))
      oldret_raw=read_exact(old_stage/'retirement.json',owner_uid,0o400,32768);oldret=decode(oldret_raw)
      oldadmit=decode(read_exact(old_stage/'readmission.json',owner_uid,0o400,32768))
      oldctrl=read_exact(old_stage/'controller.py',owner_uid,0o400,1024*1024)
      oldproof=read_exact(old_stage/'prove-release.py',owner_uid,0o400,1024*1024)
      require(oldadmit['enrollmentSha256']==p['current']['enrollmentSha256'] and
        oldadmit['newNode']==old['node'] and oldadmit['newWriter']==old['writer'] and
        oldadmit['newWriterTunnel']==old['writer-tunnel'] and
        oldadmit['nodeImage']==p['current']['images']['node'] and oldadmit['writerImage']==p['current']['images']['writer'] and
        oldadmit['controllerSha256']==oldseal['controllerSha256']==sha(oldctrl) and
        oldadmit['releaseProofSha256']==sha(oldproof),'promotion-old-code-binding')
      require(oldseal['claimSha256']==oldclaim['sha256'] and oldseal['retirementSha256']==sha(oldret_raw) and
        oldret['claimSha256']==oldclaim['sha256'] and oldret['sourceFenceSha256']==oc['source_fence_sha256'] and
        oldret['targetImportSha256']==oc['import_proof_sha256'] and historical_closure(oldpins,oldret) is True,
        'promotion-old-retirement')
      revoked=read_exact(old_stage/'REVOKED',owner_uid,0o400,4096)
      if emergency is not None:
          require(emergency.check(p) and revoked==b'authorized root lifecycle maintenance\n' and sha(oldraw['release'])==emergency.evidence['priorReleaseSha256'] and sha(oldraw['attempt'])==emergency.evidence['priorReleaseAttemptSha256'] and sha(oldraw['before'])==emergency.evidence['priorNodeMarkerSha256'] and old_stage.name==emergency.evidence['stage'] and sha(read_exact(old_stage/'seal.json',owner_uid,0o400,32768))==emergency.evidence['sealSha256'],'promotion-emergency-fence-evidence')
      probe=read_exact(old_stage/'probe-node-hydration.cjs',owner_uid,0o400,128000)
      require(matches(HEX64,probe_sha) and sha(probe)==probe_sha,'promotion-hydration-probe')
      # Read-only independently verified native identity/basis, exact frozen
      # checkpoint. No synthesized bases or inferred KVS count equivalence.
      native=check_native(native_observe(),frozen,oc)
      bases={k+'-db-basis':frozen['basis'][k] for k in ('pokemon','platform')}
      require(all(bases[k]>=oldret['bases'][k] for k in bases),'promotion-retirement-basis')
      def precheck(expected_ids,*,claim_current=True):
        require(check_journal(p,phase_name) is True,'promotion-journal')
        verify_source(source_observe(),source_expected)
        observed=observe_stopped()
        require(observed=={'controllerInactive':True,'frameAbsent':True,'writerFrozen':True,'nodeQuiescent':True,
          'holdersStopped':expected_ids},'promotion-frozen-physical')
        for cid in expected_ids.values():
          item=docker.inspect('container',cid);require(item['Id']==cid and stopped(item),'promotion-holder-running')
        check_native(native_observe(),frozen,oc)
        if claim_current:require(claim_api.read_root_claim()==oldclaim,'promotion-claim-drift')
        if emergency is not None:require(emergency.check(p),'promotion-emergency-live-authority')
      all_ids={**old,'staged-node':new_node};new_ids=roles(newtop)
      precheck(all_ids)
      new=copy.deepcopy(oc);new.update(instance_id=str(uuid.uuid4()),lease_id=str(uuid.uuid4()),topology_sha256=sha(canonical(newtop)))
      newreceipt={'status':'CLAIMED_NO_AUTHORITY','claim':new,'sha256':sha(claim_api._canonical(new))}
      newpins=claim_api.witness_pins(newreceipt)
      require(verify_inventory(newtop,newreceipt,old_node) is True,'promotion-staged-inventory')
      # Native checkpoint and physical closure must be revalidated independently
      # for the candidate claim before any mutation.
      state=source_observe();verify_source(state,source_expected)
      retirement={**oldret,'oldClaimSha256':oldclaim['sha256'],'claimSha256':newreceipt['sha256'],
        'topologySha256':newpins['topology-sha256'],'recordedSourceState':state,'bases':bases,'releaseAuthority':False}
      require(historical_closure(newpins,retirement) is True,'promotion-new-retirement')
      archive.mkdir(mode=0o700);sync(archive.parent)
      exclusive(archive/'intent.json',canonical({'planSha256':sha(canonical(p)),'oldClaimSha256':oldclaim['sha256'],
        'newClaimSha256':newreceipt['sha256'],'checkpoint':frozen,'nativeReceiptSha256':native['receiptSha256'],
        'oldNode':old_node,'newNode':new_node,'releaseAuthority':False}))
      exclusive(archive/'old-claim-receipt.json',canonical(oldclaim));exclusive(archive/'old-retirement.json',oldret_raw)
      exclusive(archive/'candidate-claim.json',canonical(newreceipt));exclusive(archive/'candidate-topology.json',canonical(newtop))
      for k,raw in oldraw.items():exclusive(archive/('preserved-'+k),raw,files[k][1])
      # Record exact container metadata commitments, not plaintext environment.
      for k,cid in old.items():
        item=docker.inspect('container',cid);require(item['Id']==cid and stopped(item),'promotion-old-metadata')
        exclusive(archive/(k+'-metadata.json'),canonical({'id':cid,'image':item['Image'],'configSha256':sha(canonical(item['Config']))}))
      sync(archive)
      def phase(n,fn):
        require(check_journal(p,phase_name) is True,'promotion-journal')
        exclusive(archive/(n+'.intent'),canonical({'step':n,'claimSha256':newreceipt['sha256']}));sync(archive)
        out=fn();exclusive(archive/(n+'.done'),canonical({'step':n,'receipt':out}));sync(archive)
      d=root/'cutover'/stage_dir.name
      def install_code():
        precheck(all_ids);d.mkdir(mode=0o700);sync(d.parent)
        for name,b in code_raw.items():exclusive(d/name,b)
        exclusive(d/'probe-node-hydration.cjs',probe)
        rsha=exclusive(d/'retirement.json',canonical(retirement))
        exclusive(d/'seal.json',canonical({'retirementSha256':rsha,'controllerSha256':code['stageHashes']['controller.py'],'claimSha256':newreceipt['sha256']}))
        sync(d);return {'stage':stage_dir.name,'retirementSha256':rsha}
      phase('stage-code',install_code)
      def retire_old():
        precheck(all_ids)
        require(docker.inspect('container',old_node)['Image']==p['current']['images']['node'],'promotion-retire-image')
        # Remove exactly the stopped old holder, without -f or volume removal.
        require(docker.call('rm',old_node).decode().strip()==old_node,'promotion-retire-old')
        require(verify_inventory(newtop,newreceipt,None) is True,'promotion-sole-holder')
        return {'removedOldNode':old_node,'retainedImage':p['current']['images']['node']}
      phase('retire-old-node',retire_old)
      def archive_markers():
        precheck(new_ids)
        for k,(path,mode) in files.items():
          expect(path,oldraw[k],owner_uid,mode)
          dest=archive/('original-'+k);require(absent(dest),'promotion-marker-archive-exists')
          os.rename(path,dest);sync(path.parent);sync(archive)
        return {'archived':sorted(files)}
      phase('archive-markers',archive_markers)
      def rotate():
        precheck(new_ids)
        j=paths.journal;safe_dir(j,owner_uid,0o700)
        dest=j.with_name(j.name+'-retired-'+oldclaim['sha256']);require(absent(dest),'promotion-old-journal-exists')
        os.rename(j,dest);sync(j.parent);j.mkdir(mode=0o700);sync(j.parent)
        actual=claim_api.claim_first_holder(new);require(actual==newreceipt,'promotion-new-claim')
        return {'newClaimSha256':actual['sha256'],'oldClaimPreserved':True}
      phase('rotate-claim',rotate)
      def publish_pins():
        precheck(new_ids,claim_current=False);require(claim_api.read_root_claim()==newreceipt,'promotion-new-claim-drift')
        require(all(absent(path) for path,_ in files.values()),'promotion-old-markers-reappeared')
        require(exclusive(files['topology'][0],canonical(newtop))==newpins['topology-sha256'],'promotion-new-topology')
        exclusive(files['pins'][0],pin_edn(newpins),0o444);sync(files['topology'][0].parent);sync(files['pins'][0].parent)
        require(verify_inventory(newtop,newreceipt,None) is True,'promotion-final-topology')
        en={'status':'FINAL_CUTOVER_ENROLLED_NO_RELEASE','claimSha256':newreceipt['sha256'],'topologySha256':newpins['topology-sha256'],
            'sourceFenceSha256':oc['source_fence_sha256'],'targetImportSha256':oc['import_proof_sha256'],'releaseAuthority':False}
        es=exclusive(files['enrollment'][0],canonical(en));sync(files['enrollment'][0].parent)
        rr={'status':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','enrollmentSha256':es,'retirementSha256':sha(canonical(retirement)),
            'controllerSha256':code['stageHashes']['controller.py'],'releaseProofSha256':code['stageHashes']['prove-release.py'],'bases':bases,
            'newNode':new_node,'newWriter':old['writer'],'newWriterTunnel':old['writer-tunnel'],
            'nodeImage':p['candidate']['images']['node'],'writerImage':p['current']['images']['writer']}
        exclusive(d/'readmission.json',canonical(rr));sync(d)
        require(absent(files['release'][0]) and absent(files['attempt'][0]),'promotion-release-marker')
        return {'enrollmentSha256':es,'readmissionSha256':sha(canonical(rr)),'releaseAuthority':False}
      phase('publish-frozen-pins',publish_pins)
      return exclusive(archive/'completed-no-release.json',canonical({'status':'NODE_SUCCESSOR_READMITTED_NO_RELEASE',
        'newClaimSha256':newreceipt['sha256'],'newTopologySha256':newpins['topology-sha256'],'checkpoint':frozen,'releaseAuthority':False}))
    finally:
      os.close(fd)

class PhysicalInventoryVerifier:
    """Concrete installed physical_topology adapter; filter exactly one retired
    old holder only during staged check. Final check always uses full inventory.
    Old holder must be independently validated as the exact pinned stopped Node.
    """
    def __init__(self,topology_module,old_topology,old_receipt):
        self.t=topology_module;self.old=old_topology;self.old_receipt=old_receipt
    def __call__(self,new_topology,new_receipt,old_node):
        snap=self.t.collect_local_inventory(new_topology)
        require(type(snap['containers']) is list,'promotion-inventory-shape')
        ids=[x['Id'] for x in snap['containers']]
        require(len(ids)==len(set(ids)),'promotion-inventory-duplicate')
        if old_node is not None:
            require(old_node==self.old['roles']['node']['id'] and ids.count(old_node)==1,'promotion-inventory-old-node')
            successor=new_topology['roles']['node']['id']
            require(ids.count(successor)==1 and successor!=old_node,'promotion-inventory-new-node')
            old=[x for x in snap['containers'] if x['Id']==old_node][0]
            require(stopped(old) and old['Image']==self.old['roles']['node']['image_id'],'promotion-inventory-old-image')
            # Validate both complete topologies individually, excluding only
            # the one other stopped holder at each stage.
            old_view={**snap,'containers':[x for x in snap['containers'] if x['Id']!=successor]}
            require(self.t.verify_topology(self.old,self.old_receipt,old_view,'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY',
               'promotion-inventory-old-topology')
            snap={**snap,'containers':[x for x in snap['containers'] if x['Id']!=old_node]}
        return self.t.verify_topology(new_topology,new_receipt,snap,'prepared')['status']=='TOPOLOGY_VERIFIED_NO_AUTHORITY'

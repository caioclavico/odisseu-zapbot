import tempfile,os,unittest,base64,copy
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from plan_contract import canonical,sha,Refused
from phase_journal import Journal,PHASES
from github_node_pack_v2 import ENROLLMENT
from github_node_provenance_v2 import REPO,REPO_ID
from baseline_rotation_v2 import PROTOCOL,_signed
from node_successor_v2 import REQUIRED
from test_node_successor_v2 import FIXTURE,files
from test_lifecycle_v2 import live,candidate,plan,H,R,NOW
from candidate_builder import exclusive
from normal_release_lineage_v4 import verify_chain,advance_event

class NormalLineage(unittest.TestCase):
 def setUp(self):
    t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.b=Path(t.name).resolve()
    for n in ('journal','plans','transactions','baseline-rotations'):(self.b/n).mkdir(mode=0o700)
    self.j=Journal(self.b/'journal',os.getuid());self.key=Ed25519PrivateKey.generate();der=self.key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo);self.pub=base64.b64encode(der).decode();self.pin=sha(der)
    self.current=live();self.profile=H('7');self.anchor={'profileSha256':self.profile,'rootReceiptSha256':H('2'),'activationCompleteSha256':H('3'),'current':self.current['identity']}
    self.baseline={'protocol':ENROLLMENT,'repository':REPO,'repositoryId':REPO_ID,'previousSourceSha':self.current['identity']['revision'],'previousVersion':self.current['identity']['version'],'profileSha256':self.profile,'fixtureSha256':sha(FIXTURE),'slots':REQUIRED,'baselineFileHashes':{k:sha(v) for k,v in files('0.24.4').items()}}
    self.raw=canonical(_signed(ENROLLMENT,self.baseline,self.key.sign,self.pub,self.pin));exclusive(self.b/'public-baseline.json',self.raw)
 def append(self,n):
    old=self.current;new=live('v0.24.'+str(4+n),str(n),str(n),basis=10+5*n)
    from prior_restore_reconciliation_v2 import physical_claim_digest
    self.top={'roles':{'node':{'id':sha(f'node-{n}'.encode())}}};self.claim={'topology_sha256':sha(canonical(self.top)),'instance_id':f'normal-instance-{n}','lease_id':f'normal-lease-{n}','writer_container_id':H('d'),'peer_container_id':H('e'),'pokemon_db_id':'synthetic-pokemon','platform_db_id':'synthetic-platform'}
    new['identity'].update(claimSha256=physical_claim_digest(self.claim),enrollmentSha256=sha(f'normal-enroll-{n}'.encode()),topologySha256=self.claim['topology_sha256'])
    p=plan(old,candidate(new));p['profileSha256']=self.profile
    ph=sha(canonical(p));exclusive(self.b/'plans'/(ph+'.json'),canonical(p));dest=self.b/'transactions'/ph/ph;dest.mkdir(parents=True,mode=0o700)
    repin=canonical({'status':'SITE_TELEMETRY_REPIN_COMPLETE','exporterSha256':H('6')});(self.b/'transactions'/ph/'repin').mkdir();exclusive(self.b/'transactions'/ph/'repin'/'complete.json',repin)
    receipts=[]
    for step in PHASES:
        body={'phase':step,'planSha256':ph,'stateReceiptSha256':H('6'),'checkpoint':new['checkpoint'],'nativeLive':new['nativeLive'],'identity':new['identity'],'extra':{'repinSha256':sha(repin)} if step=='telemetry_restored' else None}
        b=canonical(body);exclusive(dest/(step+'.json'),b);receipts.append({'phase':step,'sha256':sha(b)})
    t={'ticket':str(n)*48,'planSha256':ph,'sourceSha':p['sourceSha'],'version':p['version'],'announcement':'none','claimedAt':NOW+n,'phase':'completed','state':'complete','receipts':receipts}
    c={'prepared':{'stage':'proved','prepareTicket':sha(f'normal-prepare-{n}'.encode())[:48],'proofTicket':sha(f'normal-proof-{n}'.encode())[:48],'proofsSha256':sha(canonical(p['proofs'])),**{k:p[k] for k in ('current','candidate','sourceSha','version','profileSha256','checkpoint')}},'planSha256':ph,'terminalSha256':sha(canonical(t)),'state':'consumed'}
    with self.j.lock():
      self.j._write(t['ticket']+'.json',{**t,'phase':'claimed','receipts':[]},True);self.j._write(t['ticket']+'-complete.json',t,True)
      for k in ('prepareTicket','proofTicket'):self.j._write('candidate-consumed-'+c['prepared'][k]+'.json',c,True)
    self.baseline={**self.baseline,'previousSourceSha':p['sourceSha'],'previousVersion':p['version']};nb=canonical(_signed(ENROLLMENT,self.baseline,self.key.sign,self.pub,self.pin))
    r={'protocol':PROTOCOL,'repository':REPO,'repositoryId':REPO_ID,'previousEnvelopeSha256':sha(self.raw),'nextEnvelopeSha256':sha(nb),'sourceSha':p['sourceSha'],'version':p['version'],'profileSha256':self.profile,'releaseTicket':t['ticket'],'releaseReceiptSha256':sha(canonical(t)),'consumeReceiptSha256':sha(canonical(c))}
    rot=canonical({**_signed(PROTOCOL,r,self.key.sign,self.pub,self.pin),'nextEnvelope':nb.decode()});exclusive(self.b/'baseline-rotations'/(t['ticket']+'.json'),rot)
    self.raw=nb;self.current=new;return t,p
 def fail(self):
    p=plan(self.current,candidate(live('v0.24.7','f','f',basis=30)));p['profileSha256']=self.profile
    ph=sha(canonical(p));exclusive(self.b/'plans'/(ph+'.json'),canonical(p));f={'ticket':'9'*48,'planSha256':ph,'sourceSha':p['sourceSha'],'version':p['version'],'announcement':'none','claimedAt':NOW+99,'phase':'writer_drained','state':'failed-preserved','receipts':[{'phase':phase,'sha256':H('a')} for phase in ('preflight','backup_verified')],'reason':'synthetic'}
    with self.j.lock():self.j._write('active.json',f,True);self.j._write(f['ticket']+'.json',{**f,'phase':'claimed','receipts':[]},True)
    return f
 def run_chain(self,failed=None):
    with self.j.lock():return verify_chain(self.b,self.j,self.profile,self.anchor,self.pub,self.pin,failed=failed)
 def test_two_successes_then_later_failed_candidate(self):
    t1,_=self.append(1);t2,_=self.append(2);f=self.fail()
    v=self.run_chain(f);self.assertEqual(v['current'],self.current['identity']);self.assertEqual(v['normalPriorReleaseReceiptSha256'],sha(canonical(t2)));self.assertEqual(v['edges'][0]['previousReceiptSha256'],self.anchor['rootReceiptSha256']);self.assertEqual(v['edges'][1]['previousReceiptSha256'],sha(canonical(t1)));self.assertEqual(v['effectiveBaseline'],self.raw)
    ev=advance_event(v,self.anchor,H('9'));self.assertEqual(len(ev['edges']),2);self.assertFalse(ev['releaseAuthority'])
 def test_missing_pair_or_phase_tamper_refuses(self):
    t,p=self.append(1);f=self.b/'transactions'/t['planSha256']/t['planSha256']/'completed.json';f.chmod(0o600);f.write_bytes(b'changed');f.chmod(0o400)
    with self.assertRaisesRegex(Refused,'normal-lineage-phase'):self.run_chain()
 def test_failed_predecessor_mismatch_refuses(self):
    self.append(1);f=self.fail();self.anchor['current']=self.current['identity']
    with self.assertRaises(Refused):self.run_chain(f)

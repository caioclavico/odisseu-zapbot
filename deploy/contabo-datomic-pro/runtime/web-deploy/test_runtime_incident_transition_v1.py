import os,pathlib,tempfile,unittest
from copy import deepcopy
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from plan_contract import canonical,sha,Refused
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R
from phase_journal import Journal
import runtime_incident_evidence_v1 as evidence
import runtime_incident_transition_v1 as transition
from runtime_incident_execution_v1 import LocalGuardMaintenance,execute,PHASES
from runtime_incident_host_v1 import validate_receipts,RAW_NAMES,OP

class Incident(unittest.TestCase):
 def setUp(self):
    roles={k:{'id':H(str(i)),'image_id':'sha256:'+H(str(i+1)),'mounts_sha256':H('c')} for i,k in enumerate(('postgres','transactor','peer','peer-tunnel','writer','writer-tunnel','native-reader','node'),1)}
    self.top={'host_boot_id':'10000000-0000-0000-0000-000000000001','host_id':'fixture','roles':roles,'storage_id':'fixture-volume'}
    self.old={'revision':R('1'),'version':'v0.24.5','images':{k:roles[k]['image_id'] for k in ('node','writer')},'schemaSha256':H('0'),'claimSha256':H('a'),'enrollmentSha256':H('b'),'topologySha256':sha(canonical(self.top))}
    self.repaired={**self.old,'claimSha256':H('c'),'enrollmentSha256':H('d')};self.final={**self.old,'claimSha256':H('e'),'enrollmentSha256':H('f')}
    self.cp={'databases':{'pokemon':H('a'),'platform':H('b')},'basis':{'platform':452488,'pokemon':74866},'snapshotSha256':H('c')};self.newcp={**self.cp,'basis':{'platform':452489,'pokemon':74866},'snapshotSha256':H('d')}
    self.e={'protocol':evidence.PROTOCOL,'kind':evidence.KIND,'classification':'same-boot-fenced','oldProfileSha256':H('1'),'parentRootReceiptSha256':H('2'),'parentActivationCompleteSha256':H('3'),'oldPriorIdentity':self.old,'newPriorIdentity':self.repaired,**evidence.topology(self.top,self.top,self.old,self.repaired),'checkpoint':self.cp,'sourceRetired':True,'writerOpen':True,'whatsappReady':True,'releaseAuthority':False,'storageReceiptSha256':None}
    self.e.update({k:H('9') for k in evidence.FIELDS-set(self.e)});self.site=Ed25519PrivateKey.generate();self.root=Ed25519PrivateKey.generate();self.independent=Ed25519PrivateKey.generate();self.eraw=envelope(self.root,evidence.PROTOCOL,self.e);self.esh=sha(self.eraw)
    self.req={k:H('1') for k in transition.REQUEST if k.endswith('Sha256')};self.req.update({k:H('2') for k in self.req if k.startswith('new') or k=='guardedTemplateSha256'});self.req.update({k:self.e[k] for k in ('oldProfileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','oldPriorIdentity')});self.req.update(repairedPriorIdentity=self.repaired,incidentEvidenceSha256=self.esh,oldBuilderTreeSha=R('1'),newBuilderTreeSha=R('2'),reviewedSourceSha=R('3'),operation='install-reviewed-topology-guard',releaseAuthority=False)
    self.p={**self.req,'protocol':transition.PROTOCOL,'action':'maintain-recovered-prior','ticket':'9'*48,'approvedAt':100,'expiresAt':400};self.raw=envelope(self.site,transition.PROTOCOL,self.p)
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);d=pathlib.Path(self.tmp.name).resolve();self.j=Journal(d,os.getuid());self.calls=[]
 def adapter(self):
    def action(phase):
        def f(p,old,at):
            self.calls.append(phase);cur=self.repaired if phase in ('drained','guard-installed') else self.final;cp=None if cur==self.repaired else self.newcp
            return {'phase':phase,'priorIdentity':self.repaired,'current':cur,'checkpoint':cp,'evidenceSha256':H('6'),'releaseAuthority':False}
        return f
    return LocalGuardMaintenance(lambda:True,lambda:{'identity':self.repaired,'ready':True,'writerOpen':True,'sourceRetired':True},lambda p:True,*(action(x) for x in PHASES),lambda p,rs:{'current':self.final,'checkpoint':self.newcp,'newProfileSha256':H('4'),'newBaselineSha256':H('5'),'newEvidenceSha256':H('6'),'physicalEvidenceSha256':H('7'),'ready':True,'writerOpen':True,'sourceRetired':True,'releaseAuthority':False})
 def execute(self,a):return execute(self.j,a,self.raw,verify(self.site),self.e,self.esh,lambda:150,self.root.sign,verify(self.root))
 def test_authentic_two_decision_chain(self):
    a=self.adapter();rraw=self.execute(a);r=transition.root_receipt(rraw,verify(self.root),self.raw,verify(self.site),self.e,self.esh);self.assertEqual(r['current'],self.final);self.assertEqual(self.calls,list(PHASES));self.assertFalse((self.j.path/'active.json').exists())
    with self.assertRaises(Refused):self.execute(a)
    pins={k:r[k] for k in transition.PINS-{'rootReceiptSha256'}};pins['rootReceiptSha256']=sha(rraw)
    ar=envelope(self.site,transition.ACK,{**pins,'protocol':transition.ACK,'action':'activate-incident-epoch','approvedAt':200,'expiresAt':400})
    c=envelope(self.root,transition.COMPLETE,{**pins,'protocol':transition.COMPLETE,'kind':'root-runtime-incident-epoch-active-no-release','ackSha256':sha(ar),'oldNormalArchiveSha256':H('7'),'oldIndependentArchiveSha256':H('8'),'claimedAt':250})
    p={**pins,'protocol':transition.RESUME,'action':'resume-incident-epoch','approvalSha256':sha(self.raw),'ackSha256':sha(ar),'activationCompleteSha256':sha(c),'approvedAt':260,'expiresAt':500};rr=envelope(self.independent,transition.RESUME,p)
    self.assertEqual(transition.resume(rr,verify(self.independent),c,verify(self.root),ar,verify(self.site),rraw,self.raw,self.e,self.esh,270),p)
    for bad in ({**p,'newProfileSha256':H('8')},{**p,'releaseAuthority':True}):
        with self.assertRaises(Refused):transition.resume(envelope(self.independent,transition.RESUME,bad),verify(self.independent),c,verify(self.root),ar,verify(self.site),rraw,self.raw,self.e,self.esh,270)
 def test_wrong_evidence_digest_or_source_never_claims(self):
    for v in ({**self.p,'incidentEvidenceSha256':H('8')},{**self.p,'repairedPriorIdentity':{**self.repaired,'version':'v0.24.6'}},{**self.p,'releaseAuthority':True}):
        with self.assertRaises(Refused):transition.approval(envelope(self.site,transition.PROTOCOL,v),verify(self.site),150,self.e,self.esh)
    self.assertEqual(self.calls,[])
 def test_partial_operation_preserved_and_no_repeat(self):
    a=self.adapter();a=replace(a,readmit=lambda *v:(_ for _ in ()).throw(Refused('fixture-failure')))
    with self.assertRaises(Refused):self.execute(a)
    self.assertEqual(self.calls,['drained','guard-installed']);self.assertTrue(any(self.j.path.glob('*readmitted-intent.json')));self.assertFalse(any(self.j.path.glob('*terminal.json')))
    with self.assertRaises(Refused):self.execute(self.adapter())
 def test_same_boot_and_cold_disjoint(self):
    self.assertEqual(evidence.validate(self.e),self.e)
    for bad in ({**self.e,'classification':'cold-boot-fenced'},{**self.e,'newPriorIdentity':{**self.repaired,'topologySha256':H('8')}},{**self.e,'newPriorIdentity':{**self.repaired,'images':{**self.repaired['images'],'node':'sha256:'+H('8')}}}):
       with self.assertRaises(Refused):evidence.validate(bad)
 def test_archive_legacy_exact_receipts(self):
    old,new,cp,root,profile=self.old,self.repaired,self.cp,self.e['parentRootReceiptSha256'],self.e['oldProfileSha256'];record={'operation':OP,'previousRootReceiptSha256':root,'priorIdentity':old,'checkpoint':cp,'releaseAuthority':False};old_en=canonical({'fixture':'enrollment'});old={**old,'enrollmentSha256':sha(old_en)};new={**new};record['priorIdentity']=old
    pins={'node':self.top['roles']['node']['id'],'nodeImage':self.top['roles']['node']['image_id'],**{k:new[k] for k in ('claimSha256','enrollmentSha256','topologySha256')}}
    d={'intent.json':{'operation':OP,'previousRootReceiptSha256':root,'priorIdentity':old,'profileSha256':profile,'releaseAuthority':False},'recovery-statement.json':record,'native-checkpoint.json':{'checkpoint':cp,'receiptSha256':H('1'),'releaseAuthority':False},'readmitted.json':{'status':'PRIOR_0245_RUNTIME_FENCE_READMITTED_NO_RELEASE','previousRootReceiptSha256':root,'stage':'release-'+sha(canonical(record)),'enrollmentSha256':new['enrollmentSha256'],'oldClaimSha256':old['claimSha256'],'newClaimSha256':new['claimSha256'],'topologySha256':new['topologySha256'],'checkpoint':cp,'startSha256':H('2'),'releaseProofSha256':H('3'),'releaseAuthority':False},'rotate.intent':{'oldClaimSha256':old['claimSha256'],'newClaimSha256':new['claimSha256'],'releaseAuthority':False},'original-release':{'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'releaseAuthority':True},'original-attempt':{'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'sourceFrozen':True},'start-frozen.complete':{'enrollmentSha256':new['enrollmentSha256'],'logSha256':H('4'),'releaseAuthority':False},'release.complete':{'status':'PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE','enrollmentSha256':new['enrollmentSha256'],'previousRootReceiptSha256':root,'freshProofSha256':H('5'),'releaseLogSha256':H('6'),'releaseAuthority':False},'telemetry-repin/complete.json':{'status':'PRIOR_0245_TELEMETRY_RECOVERED','new':pins,'previousRootReceiptSha256':root,'timerActive':True,'exporterSha256':H('7'),'schemaSha256':H('8'),'releaseAuthority':False},'old-topology.json':self.top,'old-claim.json':{},'new-claim.json':{}}
    raw={k:canonical(v) for k,v in d.items()};raw.update({'original-enrollment':old_en,'original-before':b'{"phase":"quiescent","startedAt":"2026-12-30T00:00:00.000Z","quiescentAt":"2026-12-30T00:00:01.000Z"}','original-pins':b'fixture','old-revoked-marker':b'authorized root lifecycle maintenance\n'});self.assertEqual(set(raw),RAW_NAMES)
    validate_receipts(raw,old,new,self.top,root,profile,cp)
    with self.assertRaises(Refused):validate_receipts({**raw,'original-before':raw['original-before']+b'\n'},old,new,self.top,root,profile,cp)

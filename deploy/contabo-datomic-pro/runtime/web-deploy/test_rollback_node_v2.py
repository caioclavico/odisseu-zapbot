import copy,os,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from test_lifecycle_v2 import H,I,R,live,candidate,plan,ticket,NOW,VERIFY,LifecycleTest
from lifecycle_v2 import LocalProfile,FixedAdapters,Lifecycle
from candidate_builder import exclusive
from phase_journal import Journal,PHASES
from plan_contract import canonical,sha,Refused
from rollback_node_v2 import RetainedNodeRollback

class RetainedRollbackTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name).resolve()
        for n in ('plans','transactions','candidates','rollback-proofs','journal'):(self.root/n).mkdir(mode=0o700)
        self.j=Journal(self.root/'journal',os.getuid())
        self.prior=plan(live(),candidate(live('v0.24.5','9','9')))
        p=self.prior;ph=sha(canonical(p));self.ph=ph
        exclusive(self.root/'plans'/(ph+'.json'),canonical(p))
        self.current=live('v0.24.5','9','9',basis=20)
        self.current['identity'].update(enrollmentSha256=H('8'),topologySha256=H('9'),claimSha256=H('0'))
        d=self.root/'transactions'/ph;d.mkdir(mode=0o700)
        cs=exclusive(d/'completed.json',canonical({'phase':'completed','planSha256':ph,'identity':self.current['identity'],'checkpoint':self.current['checkpoint']}))
        t={'ticket':'a'*48,'planSha256':ph,'sourceSha':p['sourceSha'],'version':p['version'],'claimedAt':NOW-20,
           'state':'complete','phase':'completed','receipts':[{'phase':v,'sha256':cs if v=='completed' else H('6')} for v in PHASES]}
        self.terminal=t;self.digest=sha(canonical(t))
        b={'status':'NODE_COPY_ONLY_BUILT_NO_RELEASE','releaseAuthority':False,'current':p['current'],'candidate':p['candidate'],
           'fixtureSha256':H('4'),'profileSha256':p['profileSha256'],'parentFileHashes':{'app':H('1')},'candidateFileHashes':{'app':H('2')}}
        d=self.root/'candidates'/p['sourceSha'];d.mkdir(mode=0o700)
        bs=exclusive(d/'built-v2.json',canonical(b))
        s={'stage':'proved','prepareTicket':'b'*48,'proofTicket':'c'*48,'current':p['current'],'candidate':p['candidate'],
           'checkpoint':p['checkpoint'],'proofsSha256':sha(canonical(p['proofs'])),'buildReceiptSha256':bs}
        r={'prepared':s,'terminalSha256':self.digest,'planSha256':ph,'state':'consumed'}
        with self.j.lock():
            self.j._write(t['ticket']+'.json',t,exclusive=True)
            self.j._write(t['ticket']+'-complete.json',t,exclusive=True)
            for tag in ('b','c'):self.j._write('candidate-consumed-'+tag*48+'.json',r,exclusive=True)
        self.rb=RetainedNodeRollback(self.root,self.j,LocalProfile(H('7'),frozenset({'node','rollback'})),
            SimpleNamespace(profile_sha=H('7'),fixture_sha=H('4'),slots={'app':'/app'}),b'',lambda:copy.deepcopy(self.current),None,None,owner_uid=os.getuid())
    def test_exact_latest_inverse_and_current_checkpoint(self):
        with self.j.lock():
            t,c,l,b=self.rb.prior()
            self.assertEqual(b['candidate'],candidate(live()))
            self.assertEqual(b['candidateFileHashes'],{'app':H('1')})
            self.assertEqual(l['checkpoint']['basis']['pokemon'],20)
            p=plan(self.current,b['candidate'],operation='rollback');p['priorReleaseReceiptSha256']=self.digest
            self.assertTrue(self.rb.verify_prior(p))
            p['candidate']['images']['node']=I('3')
            self.assertFalse(self.rb.verify_prior(p))
    def test_stale_admission_refused(self):
        self.current['identity']['claimSha256']=H('3')
        with self.j.lock(),self.assertRaises(Refused):self.rb.prior()
    def test_orphan_claim_and_candidate_active_refused(self):
        with self.j.lock():
            self.j._write('d'*48+'.json',{},exclusive=True)
            with self.assertRaises((Refused,FileNotFoundError)):self.rb.prior()
    def test_failed_proof_attempt_preserved_never_retried(self):
        with patch('rollback_node_v2.prove',side_effect=Refused('fixture')) as f:
            with self.assertRaises(Refused):self.rb.prepare(lambda:NOW)
            with self.assertRaises(Refused):self.rb.prepare(lambda:NOW)
            self.assertEqual(f.call_count,1)
        self.assertTrue((self.root/'rollback-proofs'/self.digest/'inverse.json').exists())

if __name__=='__main__':unittest.main()

import base64
import copy
import hashlib
import os
import pathlib
import tempfile
import unittest
from unittest.mock import Mock
from plan_contract import canonical,sha,Refused
from lifecycle_v2 import *
from lifecycle_proofs_v2 import verify_records
from announcement_scope_v2 import preview_sha, private_scope
from phase_journal import Journal, PHASES

H=lambda c:c*64
I=lambda c:'sha256:'+H(c)
R=lambda c:c*40
NOW=1000
NONE={'mode':'none','audience':None,'previewSha256':None}
SIGN=lambda b:hashlib.sha512(b+'-test-only'.encode()).digest()
VERIFY=lambda b,s:SIGN(b)==s

def envelope(protocol,q):
    raw=canonical(q)
    sig=base64.urlsafe_b64encode(SIGN(protocol.encode()+b'\n'+raw)).decode().rstrip('=')
    return canonical({'payload':raw.decode(),'signature':sig})

def live(version='v0.24.4',rev='a',node='a',writer='b',schema='c',basis=10):
    state={'identity':{'revision':R(rev),'version':version,'images':{'node':I(node),'writer':I(writer)},
        'enrollmentSha256':H('d'),'topologySha256':H('e'),'claimSha256':H('f'),'schemaSha256':H(schema)},
        'checkpoint':{'databases':{'pokemon':H('1'),'platform':H('2')},
                      'basis':{'pokemon':basis,'platform':basis+2},'snapshotSha256':H('3')},
        'ready':True,'writerOpen':True,'sourceRetired':True}
    state['nativeLive']=live_native(state['checkpoint']);return state

def live_native(cp):
    return {'kind':'signed-witness','databases':cp['databases'],'basis':cp['basis'],'evidenceSha256':H('9')}

class LiveAuthorityTest(unittest.TestCase):
    def test_current_signed_witness_can_advance_without_relabeling_proof(self):
        s=live();old=copy.deepcopy(s['checkpoint'])
        s['nativeLive']['basis']={'pokemon':11,'platform':20}
        self.assertTrue(live_covers(s,old));self.assertEqual(s['checkpoint'],old)
        self.assertFalse(covers({**old,'snapshotSha256':H('0')},old))
        with self.assertRaises(Refused):native_live(s['nativeLive'],old,exact=True)
        for broken in ({**s['nativeLive'],'basis':{'pokemon':9,'platform':20}},
                       {**s['nativeLive'],'databases':{'pokemon':H('0'),'platform':H('2')}},
                       {**s['nativeLive'],'evidenceSha256':'invalid'}):
            with self.assertRaises(Refused):native_live(broken,old)

def candidate(s):
    return {k:copy.deepcopy(s['identity'][k]) for k in CANDIDATE_FIELDS}

def plan(s,new,now=NOW,operation='publish',announcement=NONE):
    p={'protocol':PROTOCOL,'operation':operation,'sourceSha':new['revision'],'version':new['version'],
        'current':copy.deepcopy(s['identity']),'candidate':new,'profileSha256':H('7'),
        'changedRoles':sorted(x for x in ROLES if new['images'][x]!=s['identity']['images'][x]),
        'schemaChange':new['schemaSha256']!=s['identity']['schemaSha256'],'checkpoint':copy.deepcopy(s['checkpoint']),
        'proofs':{'candidate':H('1'),'restore':H('2'),'rollback':H('3'),
                  'schema':None,'announcement':None},'priorReleaseReceiptSha256':None,
        'createdAt':now-10,'expiresAt':now+300,'announcement':announcement.copy()}
    if p['schemaChange']:p['proofs']['schema']=H('4')
    if announcement['mode']!='none':p['proofs']['announcement']=H('5')
    if operation=='rollback':p['priorReleaseReceiptSha256']=H('6')
    return p

def ticket(p,t='8',now=NOW,changes=None):
    q={'protocol':PROTOCOL,'ticket':t*48,'action':p['operation'],'sourceSha':p['sourceSha'],
       'version':p['version'],'planSha256':sha(canonical(p)),'enrollmentSha256':p['current']['enrollmentSha256'],
       'announcement':p['announcement'],'issuedAt':now-1,'expiresAt':now+60}
    q.update(changes or {})
    return envelope(PROTOCOL,q)

class LifecycleTest(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.j=Journal(pathlib.Path(temp.name).resolve(),os.getuid())
        self.live=live();self.profile=LocalProfile(H('7'),frozenset(CAPABILITIES))
        self.calls=[];self.fail=None;self.guard=True;self.regress=None;self.events=[]
        self.target=None;self.records=[];self.drift=None;self.frozen_increase=None;self.guard_drift=False
        self.adapters=FixedAdapters({phase:self.phase(phase) for phase in PHASES},self.fresh_guard,
            lambda:copy.deepcopy(self.live),lambda p:True,lambda *a:True,lambda p:True,self.reconcile)
        self.engine=Lifecycle(self.j,self.profile,self.adapters,VERIFY,self.events.append)

    def reconcile(self,p,records):
        self.records=records
        return True

    def phase(self,step):
        def run(p,frozen):
            self.calls.append((p['version'],step))
            active=self.j._checked('active.json')
            assert active['phase']==step and active['state']=='in-progress'
            if self.fail==step:raise ValueError('synthetic fail')
            cp=copy.deepcopy(self.live['checkpoint'])
            if step=='checkpoint_verified':
                cp['basis']['pokemon']+=4;cp['basis']['platform']+=2
                return PhaseResult(H('1'),cp,guard=True,native_live=live_native(cp))
            if step in ('preflight','backup_verified','writer_drained'):return PhaseResult(H('1'))
            cp=copy.deepcopy(frozen)
            if step==self.regress:cp['basis']['pokemon']-=1
            i=self.admission(p)
            if step==self.drift:i['claimSha256']=H('0')
            if step==self.frozen_increase:cp['basis']['pokemon']+=1
            if step=='completed':self.live.update(identity=i,checkpoint=cp,nativeLive=live_native(cp))
            return PhaseResult(H('2'),cp,i,True,native_live=live_native(cp))
        return run

    def admission(self,p):
        return {**p['candidate'],**{k:sha(canonical([k,p['sourceSha'],p['current'][k]])) for k in ('enrollmentSha256','topologySha256','claimSha256')}}
    def fresh_guard(self,p,b):
        identity=self.admission(p)
        if self.guard_drift:identity['claimSha256']=H('0')
        return {'verified':self.guard,'identity':identity,'checkpoint':copy.deepcopy(b)}

    def test_full_admission_drift_before_release_refused(self):
        p=plan(self.live,candidate(live('v0.24.5','9','9')));self.drift='frozen_verified'
        with self.assertRaises(Refused):self.run_plan(p)
        self.assertNotIn((p['version'],'release_attempted'),self.calls)

    def test_frozen_basis_increase_before_release_refused(self):
        p=plan(self.live,candidate(live('v0.24.5','9','9')));self.frozen_increase='frozen_verified'
        with self.assertRaises(Refused):self.run_plan(p)
        self.assertNotIn((p['version'],'release_attempted'),self.calls)

    def test_fresh_guard_full_admission_drift_refused(self):
        p=plan(self.live,candidate(live('v0.24.5','9','9')));self.guard_drift=True
        with self.assertRaises(Refused):self.run_plan(p)
        self.assertNotIn((p['version'],'release_attempted'),self.calls)

    def run_plan(self,p,tid='8'):
        return self.engine.execute(canonical(p),ticket(p,tid),lambda:NOW)

    def test_successor_publication_and_explicit_rollback_preserve_native_basis(self):
        p=plan(self.live,candidate(live('v0.24.5','9','9')))
        self.assertEqual(self.engine.readiness(canonical(p),NOW)['planSha256'],sha(canonical(p)))
        a=self.run_plan(p)
        self.assertEqual(a['state'],'completed');self.assertEqual(self.live['identity']['version'],'v0.24.5')
        first_basis=self.live['checkpoint']['basis']['pokemon']
        p2=plan(self.live,candidate(live('v0.25.0','6','8','9','d')))
        self.assertTrue(p2['schemaChange'])
        b=self.run_plan(p2,'9');self.assertEqual(len(self.records),1)
        self.assertGreater(self.live['checkpoint']['basis']['pokemon'],first_basis)
        # Explicit rollback target is old code compatible with CURRENT schema.
        previous=candidate(live('v0.24.5','9','9','b','d'))
        rb=plan(self.live,previous,operation='rollback')
        self.run_plan(rb,'7')
        self.assertEqual(self.live['identity']['version'],'v0.24.5')
        self.assertEqual(len(self.records),2)
        self.assertGreater(self.live['checkpoint']['basis']['pokemon'],first_basis+4)
        self.assertEqual(len(self.calls),len(PHASES)*3)
        self.assertTrue(all(e['state'] in ('complete','in-progress') for e in self.events))

    def test_capabilities_shape_and_schema_rollback_fail_closed(self):
        p=plan(self.live,candidate(live('v0.25.0','6','8','9','d')))
        self.engine.profile=LocalProfile(H('7'),frozenset({'node'}))
        with self.assertRaises(Refused):self.run_plan(p)
        self.engine.profile=self.profile
        rb=plan(self.live,candidate(live('v0.24.3','6','8','9','d')),operation='rollback')
        with self.assertRaises(Refused):self.run_plan(rb)
        p['changedRoles']=['node']
        with self.assertRaises(Refused):self.run_plan(p)
        self.assertEqual(self.calls,[])

    def test_tamper_stale_ticket_or_source_not_retired_never_calls_adapter(self):
        p=plan(self.live,candidate(live('v0.24.5','9','9')))
        for changes in ({'planSha256':H('0')},{'expiresAt':NOW-1},{'action':'rollback'}):
            with self.assertRaises(Refused):
                self.engine.execute(canonical(p),ticket(p,changes=changes),lambda:NOW)
        self.live['sourceRetired']=False
        with self.assertRaises(Refused):self.run_plan(p)
        self.assertEqual(self.calls,[])

    def test_failure_after_release_preserves_journal_blocks_retry_and_successor(self):
        p=plan(self.live,candidate(live('v0.24.5','9','9')))
        self.fail='whatsapp_ready'
        with self.assertRaises(ValueError):self.run_plan(p)
        self.assertEqual(self.j._checked('active.json')['state'],'failed-preserved')
        self.fail=None
        for tid in ('8','7'):
            with self.assertRaises(Refused):self.run_plan(p,tid)
        self.assertEqual(self.calls.count((p['version'],'release_attempted')),1)

    def test_regression_and_guard_refused(self):
        p=plan(self.live,candidate(live('v0.24.5','9','9')))
        self.regress='candidate_readmitted'
        with self.assertRaises(Refused):self.run_plan(p)
        self.assertNotIn((p['version'],'release_attempted'),self.calls)

    def test_expired_plan_renewal_new_digest_fresh_ticket(self):
        p=plan(self.live,candidate(live('v0.24.5','9','9')))
        self.assertLess(p['expiresAt'],NOW+500)
        q={**p,'createdAt':NOW+500,'expiresAt':NOW+800}
        receipt=self.engine.renew(canonical(p),canonical(q),NOW+500)
        self.assertNotEqual(receipt['planSha256'],sha(canonical(p)))
        with self.assertRaises(Refused):
            self.engine.execute(canonical(q),ticket(p,now=NOW+500),lambda:NOW+500)
        with self.assertRaises(Refused):
            self.engine.renew(canonical(p),canonical({**q,'candidate':candidate(live('v0.24.6','1','1'))}),NOW+500)

    def test_orphan_claim_blocks_and_completion_failure_preserved(self):
        p=plan(self.live,candidate(live('v0.24.5','9','9')))
        self.fail='completed'
        with self.assertRaises(ValueError):self.run_plan(p)
        self.assertEqual(self.j._checked('active.json')['state'],'failed-preserved')
        self.assertEqual(self.j._checked('active.json')['phase'],'completed')

def proof_records(p):
    cp=p['checkpoint'];ann=p['announcement']
    r={
      'candidate':{'kind':'candidate-v2','sourceSha':p['sourceSha'],'candidate':p['candidate'],
         'current':p['current'],'offlineTestSha256':H('a'),'artifactSha256':H('b'),
         'provenanceSha256':H('c'),'configProofSha256':H('d'),'offlineTestsPassed':True,
         'provenanceVerified':True,'noRuntimeMutation':True},
      'restore':{'kind':'restore-v2','checkpoint':cp,'sourceKvsSha256':H('a'),
         'restoredKvsSha256':H('a'),'sealedBackupSha256':H('b'),'restoredCheckpoint':cp,
         'cipherAuthenticated':True,'isolatedRestore':True,'sameAuthorityResumed':True,'protectedObservationWindowSha256':H('c'),'sourceNativeReceiptSha256':H('d')},
      'rollback':{'kind':'rollback-readiness-v2','fromCandidate':p['candidate'],
         'targetImages':p['current']['images'],'targetSchemaSha256':p['candidate']['schemaSha256'],
         'inverseConfigSha256':H('a'),'offlineTestSha256':H('b'),'offlineTestsPassed':True,
         'currentSchemaCompatible':True,'restoreDatabase':False,'liveRollbackExecuted':False}}
    if p['schemaChange']:
        r['schema']={'kind':'schema-rehearsal-v2','beforeSchemaSha256':p['current']['schemaSha256'],
          'afterSchemaSha256':p['candidate']['schemaSha256'],'migrationManifestSha256':H('a'),
          'dryRunProofSha256':H('b'),'beforeCheckpoint':cp,'afterCheckpoint':cp,
          'restoredCloneOnly':True,'nonDestructive':True,'previousImagesCompatible':True}
    if ann['mode']!='none':
        r['announcement']={'kind':'announcement-rehearsal-v2','sourceSha':p['sourceSha'],
         'version':p['version'],'previewSha256':ann['previewSha256'],'audience':ann['audience'],
         'runtimeProofSha256':H('a'),'localPrivateAudience':True,'positiveActivity168h':True,
         'membershipRechecked':True,'optOutRechecked':True,'durableIdempotency':True,
         'readyRequired':True,'noRealSends':True}
    return r

def pin(p,records):
    b={k:canonical(v) for k,v in records.items()};p['proofs'].update({k:sha(v) for k,v in b.items()});return b

class ProofAndAnnouncementTests(unittest.TestCase):
    def test_independent_restore_schema_and_inverse_proof_must_match(self):
        p=plan(live(),candidate(live('v0.25.0','6','8','9','d')))
        r=proof_records(p);self.assertTrue(verify_records(p,pin(p,r)))
        for name,key,bad in [('restore','restoredKvsSha256',H('0')),
                             ('rollback','restoreDatabase',True),
                             ('rollback','currentSchemaCompatible',False),
                             ('schema','nonDestructive',False)]:
            copyr=copy.deepcopy(r);copyr[name][key]=bad
            with self.subTest(name=name,key=key),self.assertRaises(Refused):
                verify_records(p,pin(p,copyr))

    def test_announcement_only_after_exact_ready_terminal_and_positive_168h(self):
        t='Novidades + Pokémon 🚀';digest,_=preview_sha('0.24.5',t)
        p=plan(live(),candidate(live('v0.24.5','6','8')),
            announcement={'mode':'active-7d','audience':'confirmed-active-groups-168h','previewSha256':digest})
        records=proof_records(p);self.assertTrue(verify_records(p,pin(p,records)))
        plan_sha=sha(canonical(p))
        term={'ticket':'a'*48,'planSha256':plan_sha,'sourceSha':p['sourceSha'],'version':p['version'],
              'announcement':'active-7d','state':'complete','phase':'completed',
              'receipts':[{'phase':x,'sha256':H('5')} for x in PHASES]}
        state=live('v0.24.5','6','8');approved={'version':'0.24.5','text':t,'approvalMessageId':'owner-approval'}
        now=168*3600+20
        groups=['11111@g.us','22222@g.us','33333@g.us','44444@g.us','55555@g.us']
        activity=dict(zip(groups,[20,19,now+1,now,now]))
        selected=private_scope(p,plan_sha,term,state,approved,activity,groups[:-1],{'44444@g.us'},now)
        self.assertEqual(selected['approvedGroupIds'],['11111@g.us'])
        self.assertEqual(selected['confirmation']['release']['approvedText'],t)
        with self.assertRaises(Refused):
            private_scope(p,plan_sha,{**term,'phase':'whatsapp_ready'},state,approved,activity,groups,set(),now)
        with self.assertRaises(Refused):
            private_scope(p,plan_sha,term,{**state,'ready':False},approved,activity,groups,set(),now)
        with self.assertRaises(Refused):
            private_scope(p,plan_sha,term,state,{**approved,'text':t+'!'},activity,groups,set(),now)
        self.assertIsNone(private_scope(p,plan_sha,term,state,approved,{},groups,set(),now))
        with self.assertRaises(Refused):
            private_scope(p,plan_sha,term,state,approved,None,groups,set(),now)

if __name__=='__main__':unittest.main()

import copy,unittest
import repeated_recovery_v3 as v
from test_prior_restore_reconciliation_v2 import PriorRestoreTest,envelope,verify,H,R,NOW
from plan_contract import canonical,decode,sha,Refused

class RepeatTests(unittest.TestCase):
    def setUp(self):
        self.x=PriorRestoreTest();self.x.setUp();self.addCleanup(self.x.doCleanups)
        x=self.x
        x.p['priorReleaseReceiptSha256']=None
        x.failed['planSha256']=sha(canonical(x.p))
        f=sha(canonical(x.failed))
        for r in ('intent','readmitted','release.complete','telemetry-complete'):
            x.r[r]['failedReleaseSha256']=f
        x.r['intent']['planSha256']=x.failed['planSha256']
        x.r['readmitted']['stage']='release-'+H('1')
        self.q={k:x.q[k] for k in v.REQUEST if k in x.q}
        self.q.update(protocol=v.PROTOCOL,action='reconcile-prior-restored',ticket='4'*48,approvedAt=NOW-1,expiresAt=NOW+60,parentRootReceiptSha256=H('3'),parentActivationCompleteSha256=H('8'),failedSourceSha=x.p['sourceSha'],failedReleaseSha256=f,planSha256=x.failed['planSha256'])
        self.parent={'profileSha256':x.p['profileSha256'],'rootReceiptSha256':H('3'),'activationCompleteSha256':H('8'),'current':x.p['current'],'depth':1}
        self.r=[copy.deepcopy(x.r)]
        with x.j.lock():
            x.j._write('active.json',x.failed);x.j._write(x.failed['ticket']+'.json',{**x.failed,'phase':'claimed','receipts':[]})
    def links(self):
        l=[{k:canonical(val) for k,val in r.items()} for r in self.r];self.q['recoveryEvidenceSha256']=v.recovery_digest(l);return l
    def add(self,n):
        r=copy.deepcopy(self.r[-1]);old=r['intent']['oldIdentity'];old={**old,'claimSha256':r['readmitted']['newClaimSha256'],'enrollmentSha256':r['readmitted']['enrollmentSha256']}
        r['old-claim']=r['new-claim'];c={**r['old-claim']['claim'],'instance_id':f'synthetic-instance-{n}','lease_id':f'synthetic-lease-{n}'}
        claim=v.physical_claim_digest(c);enroll=sha(str(n).encode());new={**old,'claimSha256':claim,'enrollmentSha256':enroll}
        r['new-claim']={'status':'CLAIMED_NO_AUTHORITY','sha256':claim,'claim':c}
        r['intent'].update(oldIdentity=old,oldClaimSha256=old['claimSha256'])
        r['readmitted'].update(oldClaimSha256=old['claimSha256'],newClaimSha256=claim,enrollmentSha256=enroll,stage='release-'+sha(f'stage-{n}'.encode()))
        r['release.complete']['enrollmentSha256']=enroll;r['telemetry-complete']['new'].update(claimSha256=claim,enrollmentSha256=enroll)
        r['telemetry-complete']['exporterSha256']=sha(f'export-{n}'.encode())
        self.x.l['identity']=new;self.r.append(r)
    def evidence(self):
        l=self.links();return v.evidence(self.q,self.x.failed,self.x.p,self.x.c,l,self.x.l,self.parent)
    def test_chain_three_links_and_bound(self):
        for n in range(2,9):self.add(n)
        self.assertEqual(self.evidence(),self.x.l['identity'])
        self.add(9)
        with self.assertRaisesRegex(Refused,'repeat-chain-shape'):self.evidence()
    def test_wrong_parent(self):
        self.parent['rootReceiptSha256']=H('0')
        with self.assertRaisesRegex(Refused,'repeat-parent'):self.evidence()
    def test_holder_drift(self):
        self.add(2);self.r[1]['old-claim']=copy.deepcopy(self.r[0]['old-claim'])
        with self.assertRaisesRegex(Refused,'repeat-same-holders'):self.evidence()
    def test_replayed_claim(self):
        self.add(2);self.r[1]['readmitted']['newClaimSha256']=self.r[0]['old-claim']['sha256']
        with self.assertRaisesRegex(Refused,'repeat-readmission'):self.evidence()
    def test_stage_and_ack_no_release(self):
        self.add(2);links=self.links();x=self.x
        baseline=b'synthetic-baseline';manifest=b'synthetic-manifest'
        self.q.update(newBaselineSha256=sha(baseline),newCodeManifestSha256=sha(manifest))
        ap=envelope(x.site,v.PROTOCOL,self.q)
        def stage():return v.stage(x.j,ap,verify(x.site),lambda:(x.p,links,x.l),lambda p:self.parent,lambda *a:H('b'),lambda *a:self.q['newEvidenceSha256'],lambda:NOW,x.root.sign,verify(x.root))
        root=stage();r=v.signed(root,v.ROOT_PROTOCOL,verify(x.root));self.assertEqual(r['current'],x.l['identity'])
        self.assertEqual(decode((x.j.path/'active.json').read_bytes()),x.failed)
        with self.assertRaisesRegex(Refused,'repeat-fork'):stage()
        a={k:r[k] for k in ('ticket','parentRootReceiptSha256','oldProfileSha256','newProfileSha256','newEvidenceSha256','newBaselineSha256','newCodeManifestSha256','releaseAuthority')}
        a.update(protocol=v.ACK_PROTOCOL,action='activate-recovered-profile',rootReceiptSha256=sha(root),approvedAt=NOW,expiresAt=NOW+60)
        ack=envelope(x.site,v.ACK_PROTOCOL,a)
        self.assertEqual(v.verify_activation_ack(ack,verify(x.site),root,verify(x.root),ap,NOW,baseline,manifest),a)
        c={k:r[k] for k in ('ticket','parentRootReceiptSha256','parentActivationCompleteSha256','oldProfileSha256','newProfileSha256','newBaselineSha256','newCodeManifestSha256','releaseAuthority')}
        c.update(protocol=v.COMPLETE_PROTOCOL,kind='root-prior-recovery-activated-no-release-v3',ackSha256=sha(ack),rootReceiptSha256=sha(root),oldEpochArchiveSha256=H('6'),claimedAt=NOW)
        self.assertEqual(v.verify_completion(envelope(x.root,v.COMPLETE_PROTOCOL,c),verify(x.root),ack,verify(x.site),root,ap,baseline,manifest),c)
        with self.assertRaises(Refused):v.verify_completion(envelope(x.root,v.COMPLETE_PROTOCOL,{**c,'parentRootReceiptSha256':H('0')}),verify(x.root),ack,verify(x.site),root,ap,baseline,manifest)

    def test_expired_cancel_preserves_immutable_prefix(self):
        x=self.x
        self.links();raw=envelope(x.site,v.PROTOCOL,self.q)
        self.add(2);links=self.links()
        marker=lambda t:{'reconciliation-intent':False,'reconciliation-terminal':False,'stage-directory':False,'root-receipt':False,'activation-intent':False,'activation-complete':False}
        def run(clock=lambda:NOW+60,markers=marker):return v.cancel_unclaimed(x.j,raw,verify(x.site),lambda:(x.p,links,x.l,H('a')),lambda p:self.parent,markers,x.root,clock)
        e=decode(run());d=decode(e['data'].encode('ascii'));self.assertEqual(d['kind'],'root-prior-recovery-unclaimed-v3')
        self.assertEqual(d['recoveryEvidenceSha256'],v.signed(raw,v.PROTOCOL,verify(x.site))['recoveryEvidenceSha256'])
        self.assertFalse(d['releaseAuthority']);self.assertEqual(decode((x.j.path/'active.json').read_bytes()),x.failed)
        with self.assertRaisesRegex(Refused,'repeat-cancel-not-expired'):run(clock=lambda:NOW)
        with self.assertRaisesRegex(Refused,'repeat-cancel-durable-claim'):run(markers=lambda t:{**marker(t),'stage-directory':True})

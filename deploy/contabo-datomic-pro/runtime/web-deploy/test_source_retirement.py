"""Synthetic contract tests. No GCP, secrets, live I/O, or authority issuance."""
import base64
from dataclasses import replace
import hashlib
import hmac
import os
import unittest
from unittest.mock import patch

from plan_contract import canonical, sha, Refused
from source_retirement import PROTOCOL, TrustedRetirement, verify_retirement

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    Ed25519PrivateKey=None

SOURCE={'project':'synthetic-project','zone':'test-central1-a','instance':'synthetic-source','instanceId':'1001','originalDiskId':'1002'}
BASES={'pokemon-db-basis':51,'platform-db-basis':72}
DESTINATION={'enrollmentSha256':'1'*64,'topologySha256':'2'*64,'claimSha256':'3'*64,'sourceFenceSha256':'4'*64,'importProofSha256':'5'*64,'basesMinimum':BASES}
ASSETS=[{'kind':kind,'id':i,'name':name} for kind,i,name in (('disk','1002','legacy-disk'),('image','1004','legacy-machine-image'),('instance','1001','synthetic-source'),('snapshot','1003','legacy-snapshot'))]
KEY=b'never-real-synthetic-test-key'


def mock_sign(message):
    return hmac.digest(KEY,message,'sha512')


def fixture(mutator=None,sign=mock_sign,spki='synthetic-mock-spki',spki_sha='a'*64):
    # Mutators run before deriving every digest/signature; tests prove refusal
    # even when the malformed semantic evidence is signed and individually pinned.
    artifacts={}; raw_by_pin={}
    def add(kind,value):
        if mutator:mutator(kind,value)
        raw=canonical(value); pin=sha(raw); artifacts[kind]=raw; raw_by_pin[(kind,pin)]=raw; return pin
    inv=add('inventory',{'source':SOURCE,'capturedAt':10,'assets':ASSETS,'complete':True})
    archive=add('archive',{'source':SOURCE,'inventorySha256':inv,'sourceFenceSha256':DESTINATION['sourceFenceSha256'],'importProofSha256':DESTINATION['importProofSha256'],'createdAt':11,'verifiedAt':12,'storageProvider':'independent-offsite-provider','storageTargetSha256':'c'*64,'separateFaultDomain':True,'encrypted':True,'restoreVerified':True,'dataOnly':True,'archiveManifestSha256':'d'*64,'restoreReceiptSha256':'e'*64,'bases':dict(BASES)})
    auth=add('authorization',{'source':SOURCE,'inventorySha256':inv,'archiveSha256':archive,'approvedAt':13,'decision':'RETIRE_EXACT_SOURCE_ASSETS_PRESERVE_EXTERNAL_DATA_ARCHIVE','releaseAuthority':False})
    absence=add('absence',{'source':SOURCE,'inventorySha256':inv,'authorizationSha256':auth,'observedAt':14,'assets':[dict(x,state='ABSENT_CONFIRMED_BY_AUTHENTICATED_ADMIN',operationReceiptSha256='f'*64) for x in ASSETS],'authenticatedCompleteEnumeration':True})
    revoke=add('revocation',{'source':SOURCE,'authorizationSha256':auth,'observedAt':15,'state':'LEGACY_SOURCE_AUTHORITY_REVOKED','legacyExecutionDisabled':True,'legacyWriteAuthorityRevoked':True,'recreationForbidden':True,'evidenceSha256':'6'*64})
    receipt={'protocol':PROTOCOL,'state':'IRREVERSIBLE_SOURCE_RETIRED_NO_RELEASE','epoch':2,'previousReceiptSha256':'7'*64,'source':SOURCE,'destination':DESTINATION,'inventorySha256':inv,'archiveSha256':archive,'authorizationSha256':auth,'absenceSha256':absence,'revocationSha256':revoke,'verifiedAt':16,'releaseAuthority':False}
    if mutator:mutator('receipt',receipt)
    payload=canonical(receipt)
    envelope=canonical({'payload':payload.decode(),'signature':base64.urlsafe_b64encode(sign(PROTOCOL.encode()+b'\n'+payload)).rstrip(b'=').decode()})
    trust=TrustedRetirement(SOURCE,DESTINATION,2,'7'*64,sha(envelope),inv,'c'*64,spki,spki_sha)
    return envelope,trust,raw_by_pin,artifacts


class Contract(unittest.TestCase):
    def setUp(self):
        self.fake=patch('source_retirement.pinned_ed25519_verifier',return_value=lambda m,s:hmac.compare_digest(mock_sign(m),s))
        self.fake.start(); self.addCleanup(self.fake.stop)

    def run_fixture(self,mutator=None,change_trust=None,authenticate=None,reader=None):
        raw,trust,by_pin,artifacts=fixture(mutator)
        if change_trust:trust=change_trust(trust)
        read=reader or (lambda k,p:by_pin.get((k,p),b''))
        # True only represents independent authentication in this isolated test.
        return verify_retirement(raw,trusted=trust,now=17,read_evidence=read,authenticate_evidence=authenticate or (lambda k,b:b==artifacts[k]))

    def reject(self,kind,fn,reason):
        with self.assertRaisesRegex(Refused,reason):
            self.run_fixture(lambda k,x:fn(x) if k==kind else None)

    def test_receipt_only_no_authority(self):
        evidence=self.run_fixture()
        self.assertIs(evidence.release_authority,False)
        self.assertEqual(evidence.epoch,2)
        self.assertEqual(evidence.source_fence_sha256,DESTINATION['sourceFenceSha256'])

    def test_detached_terminated_is_not_irreversible(self):
        self.reject('absence',lambda x:x['assets'][0].update(state='DETACHED_PRESERVED'),'retirement-asset-not-absent')

    def test_permission_denial_is_not_absence(self):
        self.reject('absence',lambda x:x['assets'][0].update(state='403_PERMISSION_DENIED'),'retirement-asset-not-absent')
        self.reject('absence',lambda x:x.update(authenticatedCompleteEnumeration=False),'retirement-absence-unverified')

    def test_missing_snapshot_or_disk_refused(self):
        self.reject('absence',lambda x:x['assets'].pop(),'retirement-absence-incomplete')
        self.reject('inventory',lambda x:x.update(assets=[i for i in ASSETS if i['kind']!='disk']),'retirement-original-assets-missing')

    def test_repeated_asset_and_unordered_inventory_refused(self):
        self.reject('absence',lambda x:x['assets'].insert(0,x['assets'][0]),'retirement-asset-duplicate-or-order')
        self.reject('inventory',lambda x:x.update(assets=list(reversed(ASSETS))),'retirement-asset-duplicate-or-order')

    def test_cloud_local_or_unverified_backup_refused(self):
        for k,v in (('storageProvider','gcp'),('storageTargetSha256','a'*64),('separateFaultDomain',False),('restoreVerified',False),('dataOnly',False),('encrypted',False)):
            with self.subTest(field=k):self.reject('archive',lambda x:x.update({k:v}),'retirement-archive-not-independent')
        self.reject('archive',lambda x:x['bases'].update({'pokemon-db-basis':50}),'retirement-archive-stale')

    def test_authorization_is_bound_to_archive_and_precedes_deletion(self):
        self.reject('authorization',lambda x:x.update(decision='PAUSE_ONLY'),'retirement-authorization')
        self.reject('authorization',lambda x:x.update(archiveSha256='9'*64),'retirement-authorization')
        self.reject('absence',lambda x:x.update(observedAt=12),'retirement-absence-unverified')

    def test_revocation_required(self):
        for k in ('legacyExecutionDisabled','legacyWriteAuthorityRevoked','recreationForbidden'):
            self.reject('revocation',lambda x:x.update({k:False}),'retirement-authority-not-revoked')

    def test_exact_enrollment_topology_and_claim(self):
        for k in ('enrollmentSha256','topologySha256','claimSha256','sourceFenceSha256','importProofSha256'):
            self.reject('receipt',lambda x:x.update(destination=dict(DESTINATION,**{k:'a'*64})),'retirement-binding')
        self.reject('receipt',lambda x:x.update(releaseAuthority=True),'retirement-receipt-shape')

    def test_epoch_previous_pin_and_future(self):
        self.reject('receipt',lambda x:x.update(epoch=1),'retirement-rollback-or-lineage')
        self.reject('receipt',lambda x:x.update(previousReceiptSha256='9'*64),'retirement-rollback-or-lineage')
        self.reject('receipt',lambda x:x.update(verifiedAt=99),'retirement-future')
        with self.assertRaisesRegex(Refused,'retirement-receipt-pin'):
            self.run_fixture(change_trust=lambda t:replace(t,receipt_sha256='9'*64))
        with self.assertRaisesRegex(Refused,'retirement-rollback-or-lineage'):
            self.run_fixture(change_trust=lambda t:replace(t,epoch=3))

    def test_untrusted_or_corrupt_artifacts_refused(self):
        for kind in ('inventory','archive','authorization','absence','revocation'):
            with self.subTest(kind=kind),self.assertRaisesRegex(Refused,'retirement-evidence-unverified'):
                self.run_fixture(authenticate=lambda k,b:k!=kind)
        with self.assertRaisesRegex(Refused,'retirement-artifact-integrity'):
            self.run_fixture(reader=lambda k,p:b'not-original')


class NativeEd25519(unittest.TestCase):
    def test_native_signed_receipt(self):
        if Ed25519PrivateKey is None:
            if os.environ.get('CI')=='true':self.fail('CI requires cryptography for native Ed25519 verification')
            self.skipTest('portable host lacks cryptography')
        k=Ed25519PrivateKey.generate(); der=k.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
        raw,trust,by_pin,artifacts=fixture(sign=k.sign,spki=base64.b64encode(der).decode(),spki_sha=hashlib.sha256(der).hexdigest())
        kwargs=dict(now=17,read_evidence=lambda k,p:by_pin.get((k,p),b''),authenticate_evidence=lambda k,b:artifacts[k]==b)
        self.assertFalse(verify_retirement(raw,trusted=trust,**kwargs).release_authority)
        with self.assertRaises(Refused):verify_retirement(raw,trusted=replace(trust,signer_spki_sha256='0'*64),**kwargs)
        other=Ed25519PrivateKey.generate()
        forged,_,_,_=fixture(sign=other.sign)
        with self.assertRaisesRegex(Refused,'retirement-signature'):
            verify_retirement(forged,trusted=replace(trust,receipt_sha256=sha(forged)),**kwargs)

"""Synthetic cryptographic backup and evidence tests; no real DB data."""
import base64, os, tempfile, unittest
from pathlib import Path
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric import ed25519,rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.exceptions import InvalidTag

from plan_contract import canonical,sha,Refused
from source_retirement import ARCHIVE
from external_archive_v1 import *


def signed(key,kind,value):
    raw=canonical(value)
    signature=key.sign(kind.encode()+b'\n'+raw)
    return canonical({'payload':raw.decode(),'signature':base64.urlsafe_b64encode(signature).rstrip(b'=').decode()})


def public(key):
    return key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)


class TestExternalArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.receiver=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.source_key=ed25519.Ed25519PrivateKey.generate()
        cls.restore_key=ed25519.Ed25519PrivateKey.generate()

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        folder=Path(self.tmp.name).resolve();folder.chmod(0o700)
        self.raw=folder/'snapshot.dump';self.cipher=folder/'archive.gcm';self.output=folder/'restore.dump'
        data=b'PGDMP'+b'x'*500
        self.raw.write_bytes(data);self.raw.chmod(0o600)
        self.snap={'rows':7,'rowSha256':'a'*64,'dumpBytes':len(data),'dumpSha256':sha(data),'relationBytes':4096}
        self.obs={k:{'idSha256':str(i+1)*64,'basis':100+i,
                     'schema':{'count':3,'sha256':'2'*64},
                     'current':{'count':4,'sha256':'3'*64},
                     'history':{'count':5,'sha256':'4'*64}} for i,k in enumerate(DBS)}
        self.trust=Trust(source={'project':'synthetic-project','zone':'test-zone-a','instance':'synthetic-source',
                          'instanceId':'123','originalDiskId':'456'},
                          inventory_sha='e'*64,source_fence_sha='f'*64,import_proof_sha='d'*64,
                          native_ids={k:v['idSha256'] for k,v in self.obs.items()},
                          minimum_basis={k:90 for k in DBS},storage_provider='independent-offsite',
                          storage_target_sha='b'*64,recipient_public_sha=sha(public(self.receiver)),
                          source_signer_spki=base64.b64encode(public(self.source_key)).decode(),
                          source_signer_sha=sha(public(self.source_key)),
                          restore_signer_spki=base64.b64encode(public(self.restore_key)).decode(),
                          restore_signer_sha=sha(public(self.restore_key)),
                          pg_image='sha256:'+'8'*64,pro_image='sha256:'+'9'*64,
                          scanner_hashes={k:'c'*64 for k in SCANNERS})
        self.crypto=seal_dump(self.raw,self.cipher,public(self.receiver),self.snap)

    def source(self):
        t=self.trust
        return {'protocol':SOURCE_PROTOCOL,'source':t.source,'inventorySha256':t.inventory_sha,
                'sourceFenceSha256':t.source_fence_sha,'importProofSha256':t.import_proof_sha,
                'createdAt':10,'storageProvider':t.storage_provider,'storageTargetSha256':t.storage_target_sha,
                'snapshot':self.snap,'before':self.obs,'after':self.obs,'releaseAuthority':False,'dataOnly':True,
                **self.crypto}

    def restore(self,raw):
        t=self.trust
        return {'protocol':RESTORE_PROTOCOL,'archiveManifestSha256':sha(raw),'storageTargetSha256':t.storage_target_sha,
                'recipientPublicSha256':t.recipient_public_sha,'cipherSha256':self.crypto['cipherSha256'],
                'verifiedAt':11,'snapshot':self.snap,'observations':self.obs,'pgImage':t.pg_image,'proImage':t.pro_image,
                'scannerHashes':t.scanner_hashes,'restoreIsolation':'DISPOSABLE_NETWORK_NONE_READ_ONLY_NATIVE_CLONE',
                'keyCustodySeparate':True,'releaseAuthority':False}

    def run_pair(self,source=None,restore=None,trust=None):
        s=signed(self.source_key,SOURCE_PROTOCOL,source or self.source())
        r=self.restore(s)
        if restore:r.update(restore)
        return verify_archive(s,signed(self.restore_key,RESTORE_PROTOCOL,r),trusted=trust or self.trust,now=12,cipher=self.cipher)

    def test_aead_roundtrip_and_contract(self):
        s=signed(self.source_key,SOURCE_PROTOCOL,self.source())
        manifest=verify_source(s,trusted=self.trust,now=12,cipher=self.cipher)
        recover_dump(self.cipher,self.output,self.receiver,manifest)
        self.assertEqual(self.output.read_bytes(),self.raw.read_bytes())
        self.assertEqual(set(decode(self.run_pair())),ARCHIVE)
        self.assertEqual(decode(self.run_pair())['bases']['pokemon-db-basis'],self.obs['pokemon']['basis'])

    def test_wrong_native_history(self):
        import copy
        obs=copy.deepcopy(self.obs);obs['pokemon']['history']['sha256']='a'*64
        s=dict(self.source(),after=obs)
        with self.assertRaisesRegex(Refused,'native-bracket'):self.run_pair(source=s)
        with self.assertRaisesRegex(Refused,'restore-native-parity'):self.run_pair(restore={'observations':obs})

    def test_signer_same_or_disallowed_storage(self):
        with self.assertRaises(Refused):self.run_pair(trust=replace(self.trust,source_signer_sha=self.trust.restore_signer_sha))
        with self.assertRaises(Refused):self.run_pair(trust=replace(self.trust,storage_provider='contabo-production'))
        with self.assertRaises(Refused):self.run_pair(trust=replace(self.trust,storage_provider='gcp'))

    def test_source_relabel_or_stale(self):
        with self.assertRaises(Refused):self.run_pair(source=dict(self.source(),dataOnly=False))
        with self.assertRaises(Refused):self.run_pair(trust=replace(self.trust,minimum_basis={'pokemon':101,'platform':100}))
        with self.assertRaises(Refused):self.run_pair(source=dict(self.source(),releaseAuthority=True))

    def test_bad_restore(self):
        for changes in ({'restoreIsolation':'production'},{'keyCustodySeparate':False},{'verifiedAt':9},
                        {'archiveManifestSha256':'a'*64},{'pgImage':'sha256:'+'0'*64},
                        {'releaseAuthority':True}):
            with self.subTest(changes=changes),self.assertRaises(Refused): self.run_pair(restore=changes)

    def test_tampered_cipher_cannot_restore_even_with_new_hash(self):
        c=bytearray(self.cipher.read_bytes());c[-17]^=1
        self.cipher.chmod(0o600); self.cipher.write_bytes(c)
        with self.assertRaisesRegex(Refused,'cipher-integrity'):self.run_pair()
        m=dict(self.source(),cipherSha256=sha(c))
        with self.assertRaises(InvalidTag):recover_dump(self.cipher,self.output,self.receiver,m)
        self.assertFalse(self.output.exists())

    def test_no_overwrite(self):
        self.output.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):recover_dump(self.cipher,self.output,self.receiver,self.source())
        self.assertEqual(self.output.read_bytes(),b'keep')
        with self.assertRaises(FileExistsError):seal_dump(self.raw,self.cipher,public(self.receiver),self.snap)

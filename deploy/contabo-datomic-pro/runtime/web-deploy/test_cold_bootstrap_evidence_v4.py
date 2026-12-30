import unittest
from copy import deepcopy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from plan_contract import canonical,sha,Refused
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R
from cold_bootstrap_evidence_v4 import *

class ColdBootstrapEvidence(unittest.TestCase):
 def setUp(self):
    roles={k:{'id':H(str(i)),'image_id':'sha256:'+H(str(i+1)),'mounts_sha256':H('c')} for i,k in enumerate(('postgres','transactor','peer','peer-tunnel','writer','writer-tunnel','native-reader','node'),1)}
    top={'host_boot_id':'10000000-0000-0000-0000-000000000001','host_id':'fixture','roles':roles,'storage_id':'odisseu-final-postgres-v1'}
    nxt={**top,'host_boot_id':'10000000-0000-0000-0000-000000000002'}
    # Exact observed identity pins (old and new) are separately checked;
    # topology bytes in tests remain explicitly synthetic.
    old={'revision':'7529fe2aa9ca20906ae59d421015230072454eb0','version':'v0.24.5','images':{k:roles[k]['image_id'] for k in ('node','writer')},'schemaSha256':H('0'),'claimSha256':H('a'),'enrollmentSha256':H('b'),'topologySha256':sha(canonical(top))}
    new={**old,'claimSha256':H('d'),'enrollmentSha256':H('e'),'topologySha256':sha(canonical(nxt))}
    self.old,self.new,self.top,self.nxt=old,new,top,nxt
    self.parent={'profileSha256':H('1'),'rootReceiptSha256':H('2'),'activationCompleteSha256':H('3'),'current':old}
    self.body={'protocol':PROTOCOL,'kind':KIND,'oldProfileSha256':H('1'),'parentRootReceiptSha256':H('2'),'parentActivationCompleteSha256':H('3'),'oldPriorIdentity':old,'newPriorIdentity':new,**topology_transition(top,nxt,old,new),'checkpointBasis':{'platform':452206,'pokemon':74784},'sourceRetired':True,'writerOpen':True,'whatsappReady':True,'releaseAuthority':False}
    for k in FIELDS-set(self.body):self.body[k]=H('f')
 def test_exact_old_and_new_signed_identity(self):
    key=Ed25519PrivateKey.generate()
    self.assertEqual(verify_envelope(envelope(key,PROTOCOL,self.body),verify(key),self.parent,H('1'),self.new),self.body)
    for bad in ({**self.body,'oldPriorIdentity':self.new},{**self.body,'parentRootReceiptSha256':H('4')},{**self.body,'releaseAuthority':True},{**self.body,'writerOpen':False}):
        with self.assertRaises(Refused):verify_envelope(envelope(key,PROTOCOL,bad),verify(key),self.parent,H('1'),self.new)
 def test_only_boot_and_fresh_authority_may_change(self):
    for key,val in (('version','v0.24.6'),('revision',R('1')),('schemaSha256',H('5')),('claimSha256',self.old['claimSha256'])):
        with self.assertRaises(Refused):identity_transition(self.old,{**self.new,key:val})
    for key,val in (('host_id','other'),('storage_id','other'),('roles',{**self.nxt['roles'],'node':{**self.nxt['roles']['node'],'id':H('f')}}),('host_boot_id',self.top['host_boot_id'])):
        bad={**self.nxt,key:val};ni={**self.new,'topologySha256':sha(canonical(bad))}
        with self.assertRaises(Refused):topology_transition(self.top,bad,self.old,ni)
 def test_real_pin_relation_without_reconstructing_production_data(self):
    old={**self.old,'claimSha256':'4a1fe2cf1e21fdcbd2b334bbe33bade01f6441a32cbed1a53f429b7ee82480a6','enrollmentSha256':'68958d0b1c86e567a6cf85cb31386dd17b13d3f38dc4c2cfe10c87dbcfb0cc44','topologySha256':'5d036d2fbfac4e1362069118afc16530595fdad36d53124992a96415a863582c'}
    new={**old,'claimSha256':'bccc3b15d9edd7d2e67491f2f2ee8f5a526f2576ebb0ef01f37b1c315af7a413','enrollmentSha256':'9f32186ee3b2f129593d18ce05df2060925f182f5a960926496012e432cca19e','topologySha256':'57a780304f6ef387df9efc048e7725d45121bfdc20d7f85db353750b9387025d'}
    self.assertEqual(identity_transition(old,new),new)

import unittest
from emergency_frozen_transition_v1 import *
from test_emergency_frozen_authority_v1 import TestFrozenAuthority,sign,verify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
class TestTransition(unittest.TestCase):
 def setUp(self):
  self.f=TestFrozenAuthority();self.f.setUp();f=self.f;self.o=sign(f.site,PROTOCOL+'-owner',f.p);self.vr=verify(f.root);self.vs=verify(f.site);self.ind=Ed25519PrivateKey.generate()
  self.im={'protocol':IMAGE_DOMAIN,'kind':'root-emergency-supervisor-only-image-verified','ticket':f.p['ticket'],'ownerApprovalSha256':sha(self.o),'frozenEvidenceSha256':sha(f.er),'artifactSha256':f.p['artifactSha256'],'status':'EMERGENCY_SUPERVISOR_ONLY_IMAGE_VERIFIED_NO_RELEASE','sourceSha':FIXED_SOURCE,'version':'v0.24.5','oldImage':BASE_IMAGE,'newImage':'sha256:'+'9'*64,'oldSupervisorSha256':OLD,'newSupervisorSha256':NEW,'copyLayerSha256':'8'*64,'releaseAuthority':False};self.ir=sign(f.root,IMAGE_DOMAIN,self.im)
  r={k:'b'*64 for k in PREPARED_FIELDS if k.endswith('Sha256')};r.update({k:f.p[k] for k in O_FIELDS-{'protocol','action','approvedAt','expiresAt'}});r.update(protocol=PREPARED,kind='root-emergency-supervisor-image-readmitted-frozen',approvalSha256=sha(self.o),claimedAt=100,oldProfileSha256=f.p['profileSha256'],current={**f.e['priorIdentity'],'revision':FIXED_SOURCE,'images':{**f.e['priorIdentity']['images'],'node':self.im['newImage']},'claimSha256':'1'*64,'enrollmentSha256':'2'*64,'topologySha256':'3'*64},checkpoint=f.e['checkpointFloor'],stage='release-'+'4'*64,imageReceiptSha256=sha(self.ir),oldNodeId=f.e['nodeId'],newNodeId='7'*64,newNodeImage=self.im['newImage']);self.r=r;self.rr=sign(f.root,PREPARED,r)
  p={k:r[k] for k in ('ticket','oldProfileSha256','newProfileSha256','stage','startSha256','releaseProofSha256','releaseAuthority')};p.update(protocol=START,action='start-exact-emergency-supervisor-image',preparedReceiptSha256=sha(self.rr),claimSha256=r['current']['claimSha256'],enrollmentSha256=r['current']['enrollmentSha256'],approvedAt=105,expiresAt=125,emergencyImageAuthority=True);self.s=p;self.sr=sign(f.site,START,p)
  q={**r,'protocol':READY,'kind':'root-emergency-supervisor-image-ready','preparedReceiptSha256':sha(self.rr),'startApprovalSha256':sha(self.sr),'startClaimedAt':110,'readyEvidenceSha256':'b'*64,'physicalEvidenceSha256':'b'*64,'ready':True,'writerOpen':True,'sourceRetired':True,'telemetryReady':True};self.q=q;self.qr=sign(f.root,READY,q)
  a={**pins(q),'protocol':ACK,'action':'activate-emergency-supervisor-epoch','readyReceiptSha256':sha(self.qr),'approvedAt':115,'expiresAt':135};self.a=a;self.ar=sign(f.site,ACK,a)
  c={**pins(q),'protocol':COMPLETE,'kind':'root-emergency-supervisor-epoch-active','readyReceiptSha256':sha(self.qr),'ackSha256':sha(self.ar),'claimedAt':120,'oldNormalArchiveSha256':'b'*64,'oldIndependentArchiveSha256':'b'*64};self.c=c;self.cr=sign(f.root,COMPLETE,c)
  z={**pins(q),'protocol':RESUME,'action':'resume-emergency-supervisor-epoch','readyReceiptSha256':sha(self.qr),'activationCompleteSha256':sha(self.cr),'approvedAt':125,'expiresAt':145};self.z=z;self.zr=sign(self.ind,RESUME,z)
 def test_signed_whole_transition(self):
  f=self.f;self.assertEqual(prepared(self.rr,self.vr,self.o,self.vs,f.er,self.ir),self.r);self.assertEqual(start(self.sr,self.vs,self.rr,self.vr,self.o,f.er,self.ir,110),self.s);self.assertEqual(ready(self.qr,self.vr,self.rr,self.o,self.vs,f.er,self.ir,self.sr),self.q);self.assertEqual(completion(self.cr,self.vr,self.ar,self.vs,self.qr,self.q),self.c);self.assertEqual(resume(self.zr,verify(self.ind),self.cr,self.c,130),self.z)
 def test_no_fake_same_holder_or_version_and_no_wrong_image(self):
  f=self.f
  for k,v in [('revision',BASE_SOURCE),('version','v0.24.6'),('images',f.e['priorIdentity']['images']),('claimSha256',f.e['priorIdentity']['claimSha256'])]:
   with self.assertRaises(Exception):prepared(sign(f.root,PREPARED,{**self.r,'current':{**self.r['current'],k:v}}),self.vr,self.o,self.vs,f.er,self.ir)
  with self.assertRaises(Exception):prepared(sign(f.root,PREPARED,{**self.r,'newNodeId':self.r['oldNodeId']}),self.vr,self.o,self.vs,f.er,self.ir)
 def test_start_and_ready_no_implicit_authority(self):
  f=self.f
  with self.assertRaises(Exception):start(sign(f.site,START,{**self.s,'emergencyImageAuthority':False}),self.vs,self.rr,self.vr,self.o,f.er,self.ir,110)
  with self.assertRaises(Exception):start(self.sr,self.vs,self.rr,self.vr,self.o,f.er,self.ir,125)
  with self.assertRaises(Exception):ready(sign(f.root,READY,{**self.q,'telemetryReady':False}),self.vr,self.rr,self.o,self.vs,f.er,self.ir,self.sr)
  with self.assertRaises(Exception):resume(self.zr,self.vs,self.cr,self.c,130)

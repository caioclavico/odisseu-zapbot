import os,unittest,base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_repeated_recovery_archive_v3 import MultiEpoch
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R,NOW
from plan_contract import canonical,decode,sha,Refused
from phase_journal import Journal
from candidate_builder import exclusive
from prior_restore_activation_v2 import exact
from prior_restore_reconciliation_v2 import signed
from github_node_pack_v2 import ENROLLMENT
from repeated_recovery_archive_v3 import parent_chain
import recovery_bootstrap_v4 as b
from recovery_bootstrap_activation_v4 import activate

class HealthyBootstrap(unittest.TestCase):
 def setUp(self):
    t=MultiEpoch();t.setUp();self.addCleanup(t.doCleanups);t.extend(2);self.x=t.x;x=self.x;uid=os.getuid()
    self.parent=parent_chain(x.base,x.base,verify(x.site),verify(x.root),uid)
    self.op=exact(x.base/'profile.json',uid,0o400);self.oh=exact(x.base/'host-profile.json',uid,0o400);self.ob=exact(x.base/'public-baseline.json',uid,0o400);self.om=exact(x.code/'manifest.json',uid,0o444)
    self.nc=x.home/'bootstrap-code';self.nc.mkdir(mode=0o755);self.nm=x.make_manifest(self.nc,b'bootstrap-reviewed-v4')
    self.ev=b'bootstrap-evidence';self.independent_manifest=H('a')
    p=decode(self.op);p.update(recoveryProtocol='v4-bootstrap',parentRootReceiptSha256=self.parent['rootReceiptSha256'],parentActivationCompleteSha256=self.parent['activationCompleteSha256'],bootstrapEvidenceSha256=H('b'),independentCodeManifestSha256=self.independent_manifest,builderTreeSha=R('f'),evidenceSha256=sha(self.ev));self.np=canonical(p)
    oldb=signed(self.ob,ENROLLMENT,verify(x.bk));self.nb=envelope(x.bk,ENROLLMENT,{**oldb,'profileSha256':sha(self.np)})
    self.q={'protocol':b.PROTOCOL,'action':'enroll-independent-recovery','ticket':'a'*48,'approvedAt':NOW-1,'expiresAt':NOW+60,'oldProfileSha256':sha(self.op),'parentRootReceiptSha256':self.parent['rootReceiptSha256'],'parentActivationCompleteSha256':self.parent['activationCompleteSha256'],'priorIdentity':self.parent['current'],'oldCodeManifestSha256':sha(self.om),'newCodeManifestSha256':sha(self.nm),'oldBaselineSha256':sha(self.ob),'newBaselineSha256':sha(self.nb),'oldBuilderTreeSha':decode(self.op)['builderTreeSha'],'newBuilderTreeSha':p['builderTreeSha'],'newProfileSha256':sha(self.np),'reviewedSourceSha':R('e'),'independentCodeManifestSha256':self.independent_manifest,'independentTokenEnvelopeSha256':H('c'),'releaseAuthority':False}
    for role in ('Root','Transport','Site'):
        der=Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
        self.q['independent'+role+'SPKI']=base64.b64encode(der).decode();self.q['independent'+role+'KeySha256']=sha(der)
    der=generate_private_key(public_exponent=65537,key_size=3072).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    self.q.update(independentEnvelopePublicSPKI=base64.b64encode(der).decode(),independentEnvelopeKeySha256=sha(der))
    self.stable=H('7');self.q['newEvidenceSha256']=self.verified(self.q,self.stable)
    self.j=Journal(x.base/'journal',uid)
 def verified(self,p,s):
    x=self.x
    return b.reenrollment_evidence(p,s,self.op,self.np,self.oh,self.oh,self.ob,self.nb,self.om,self.nm,self.ev,x.bpub,x.bpin,lambda *a:True,lambda k,policy:x.data[k])
 def do_stage(self):
    x=self.x;ap=envelope(x.site,b.PROTOCOL,self.q)
    root=b.stage(self.j,ap,verify(x.site),lambda p:self.stable,verify_new=self.verified,clock=lambda:NOW,sign_root=x.root.sign,verify_root=verify(x.root))
    return ap,root
 def test_healthy_bootstrap_archive_and_signed_cas_resume(self):
    x=self.x;ap,root=self.do_stage();stage=x.base/('prior-recovery-stage-'+self.q['ticket']);stage.mkdir(mode=0o700)
    for n,z in (('owner-approval.json',ap),('root-receipt.json',root),('new-profile.json',self.np),('new-host-profile.json',self.oh),('new-evidence.py',self.ev),('new-baseline.json',self.nb),('old-manifest.json',self.om),('new-manifest.json',self.nm)):exclusive(stage/n,z)
    a={k:self.q[k] for k in ('ticket','oldProfileSha256','newProfileSha256','newCodeManifestSha256','newBaselineSha256','newBuilderTreeSha','independentCodeManifestSha256','releaseAuthority')}
    a.update(protocol=b.ACK_PROTOCOL,action='activate-recovery-bootstrap',rootReceiptSha256=sha(root),approvedAt=NOW,expiresAt=NOW+60);ack=envelope(x.site,b.ACK_PROTOCOL,a)
    calls=[]
    done=activate(stage,self.j,base=x.base,code=x.code,config=x.config,new_code=self.nc,inbox=x.inbox,outbox=x.out,transport_uid=os.getuid(),ack_raw=ack,verify_site=verify(x.site),verify_root=verify(x.root),sign_root=x.root.sign,verify_staged=lambda *a:True,verify_authority=lambda:self.stable,verify_new=lambda *a:self.stable,install_independent=lambda *a:(calls.append('install-inert') or True),quiescent=lambda:True,clock=lambda:NOW,owner_uid=os.getuid())
    self.assertEqual(calls,['install-inert']);self.assertFalse(list((x.base/'journal').iterdir()))
    g=parent_chain(x.base,x.base,verify(x.site),verify(x.root),os.getuid(),installed_manifest=self.nm)
    self.assertEqual(g['current'],self.parent['current']);self.assertEqual(g['depth'],3)
    c=b.verify_completion(done,verify(x.root),ack,verify(x.site),root,ap,self.nb,self.nm)
    q={k:c[k] for k in ('ticket','rootReceiptSha256','ackSha256','oldProfileSha256','newProfileSha256','newCodeManifestSha256','newBaselineSha256','newBuilderTreeSha','independentCodeManifestSha256','releaseAuthority')}
    q.update(protocol=b.RESUME_PROTOCOL,action='resume-bootstrap-executors',activationCompleteSha256=sha(done),approvedAt=NOW,expiresAt=NOW+60)
    self.assertEqual(b.verify_resume(envelope(x.site,b.RESUME_PROTOCOL,q),verify(x.site),done,verify(x.root),ack,root,ap,self.nb,self.nm,NOW),q)
    with self.assertRaises(Refused):b.verify_resume(envelope(x.site,b.RESUME_PROTOCOL,{**q,'newBuilderTreeSha':R('0')}),verify(x.site),done,verify(x.root),ack,root,ap,self.nb,self.nm,NOW)
 def test_bootstrap_nonempty_normal_epoch_refuses(self):
    with self.j.lock():self.j._write('active.json',{'test':True},True)
    with self.assertRaisesRegex(Refused,'bootstrap-epoch-not-empty'):self.do_stage()
 def test_key_alias_and_wrong_site_signature_refuse(self):
    q={**self.q,'independentTransportSPKI':self.q['independentRootSPKI'],'independentTransportKeySha256':self.q['independentRootKeySha256']}
    with self.assertRaisesRegex(Refused,'bootstrap-independent-key-alias'):b.approval(envelope(self.x.site,b.PROTOCOL,q),verify(self.x.site),NOW)

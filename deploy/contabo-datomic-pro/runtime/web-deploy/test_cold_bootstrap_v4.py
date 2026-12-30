"""Full synthetic V3 history -> a cold same-holder boot -> signed distinct
cold bootstrap -> immutable new epoch, with historical failure preserved.
No production, Docker, or live release authority."""
import os,unittest,base64,subprocess,tempfile,pathlib,shutil,json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_repeated_recovery_archive_v3 import MultiEpoch
from test_prior_restore_activation_v2 import ActivationE2E
from test_prior_restore_reconciliation_v2 import envelope,verify,H,R,NOW
from plan_contract import canonical,decode,sha,Refused
from phase_journal import Journal
from candidate_builder import exclusive
from prior_restore_activation_v2 import exact
from prior_restore_reconciliation_v2 import signed
from github_node_pack_v2 import ENROLLMENT
from repeated_recovery_archive_v3 import parent_chain
from cold_bootstrap_evidence_v4 import PROTOCOL as EVIDENCE,KIND,topology_transition,verify_envelope
from cold_bootstrap_host_v4 import validate_receipts,archived_node_marker,decode_receipt
import recovery_bootstrap_cold_v4 as b
from recovery_bootstrap_cold_activation_v4 import activate

class ColdBootstrap(unittest.TestCase):
 def setUp(self):
    uid=os.getuid();x=ActivationE2E();x.setUp();self.addCleanup(x.doCleanups)
    old=x.p['current'];roles={k:{'id':H(str(i)),'image_id':old['images'].get(k,'sha256:'+H(str(i+1))),'mounts_sha256':H('c')} for i,k in enumerate(('postgres','transactor','peer','peer-tunnel','writer','writer-tunnel','native-reader','node'),1)}
    top={'host_boot_id':'10000000-0000-0000-0000-000000000001','host_id':'synthetic-host','roles':roles,'storage_id':'synthetic-storage'}
    old['topologySha256']=sha(canonical(top))
    for name,identity in (('old-claim',old),('new-claim',x.new)):
        claim=x.r[name]['claim'];claim['topology_sha256']=old['topologySha256'];x.r[name]['sha256']=sha(x.physical._canonical(claim))
        identity['topologySha256']=old['topologySha256'];identity['claimSha256']=x.r[name]['sha256']
    x.r['old-topology']=top;x.r['intent']['oldIdentity']=old;x.r['intent']['oldClaimSha256']=old['claimSha256']
    x.r['readmitted'].update(oldClaimSha256=old['claimSha256'],newClaimSha256=x.new['claimSha256'],topologySha256=old['topologySha256'])
    x.r['telemetry-complete']['new'].update(claimSha256=x.new['claimSha256'],topologySha256=x.new['topologySha256'],node=roles['node']['id'])
    x.c['current']=old;x.l['identity']=x.new;x.l['node']=roles['node']['id'];x.repin();x.setup_epoch();x.execute()
    epoch=MultiEpoch();epoch.x=x;epoch.extend(2);self.x=x;self.top=top
    self.parent=parent_chain(x.base,x.base,verify(x.site),verify(x.root),uid)
    self.old=self.parent['current'];self.nt={**top,'host_boot_id':'10000000-0000-0000-0000-000000000006'}
    self.new={**self.old,'claimSha256':H('d'),'enrollmentSha256':H('e'),'topologySha256':sha(canonical(self.nt))}
    self.op=exact(x.base/'profile.json',uid,0o400);self.oh=exact(x.base/'host-profile.json',uid,0o400);self.ob=exact(x.base/'public-baseline.json',uid,0o400);self.om=exact(x.code/'manifest.json',uid,0o444)
    self.nc=x.home/'cold-bootstrap-code';self.nc.mkdir(mode=0o755);self.nm=x.make_manifest(self.nc,b'cold-reviewed-code');self.ev=b'cold-evidence-module';self.im=H('a');self.stable=H('7')
    self.receipts=self.synthetic_receipts()
    _,proof=validate_receipts(self.receipts,self.old,self.new,top,self.nt,self.parent['rootReceiptSha256'])
    body={'protocol':EVIDENCE,'kind':KIND,'oldProfileSha256':sha(self.op),'parentRootReceiptSha256':self.parent['rootReceiptSha256'],'parentActivationCompleteSha256':self.parent['activationCompleteSha256'],'oldPriorIdentity':self.old,'newPriorIdentity':self.new,**proof,'checkpointBasis':x.p['checkpoint']['basis'],'sourceRetired':True,'writerOpen':True,'whatsappReady':True,'releaseAuthority':False}
    from cold_bootstrap_host_v4 import RECEIPTS
    body.update({k:sha(self.receipts[n]) for k,n in RECEIPTS.items()});self.cold=envelope(x.root,EVIDENCE,body)
    readmit=decode(self.receipts['readmitted.json']);telem=decode(self.receipts['telemetry-repin/complete.json'])
    self.nh=canonical({**decode(self.oh),'initial':self.new,'initialStage':readmit['stage'],'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':telem['exporterSha256']})
    p=decode(self.op);p.update(recoveryProtocol='v4-cold-bootstrap',parentRootReceiptSha256=self.parent['rootReceiptSha256'],parentActivationCompleteSha256=self.parent['activationCompleteSha256'],bootstrapEvidenceSha256=H('b'),coldEvidenceSha256=sha(self.cold),hostProfileSha256=sha(self.nh),independentCodeManifestSha256=self.im,builderTreeSha=R('f'),evidenceSha256=sha(self.ev));self.np=canonical(p)
    oldb=signed(self.ob,ENROLLMENT,verify(x.bk));self.nb=envelope(x.bk,ENROLLMENT,{**oldb,'profileSha256':sha(self.np)})
    self.q={'protocol':b.PROTOCOL,'action':'enroll-independent-recovery','ticket':'a'*48,'approvedAt':NOW-1,'expiresAt':NOW+60,'oldProfileSha256':sha(self.op),'parentRootReceiptSha256':self.parent['rootReceiptSha256'],'parentActivationCompleteSha256':self.parent['activationCompleteSha256'],'previousPriorIdentity':self.old,'priorIdentity':self.new,'coldEvidenceSha256':sha(self.cold),'oldCodeManifestSha256':sha(self.om),'newCodeManifestSha256':sha(self.nm),'oldBaselineSha256':sha(self.ob),'newBaselineSha256':sha(self.nb),'oldBuilderTreeSha':decode(self.op)['builderTreeSha'],'newBuilderTreeSha':p['builderTreeSha'],'newProfileSha256':sha(self.np),'reviewedSourceSha':R('e'),'independentCodeManifestSha256':self.im,'independentTokenEnvelopeSha256':H('c'),'releaseAuthority':False}
    for role in ('Root','Transport','Site'):
        der=Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo);self.q['independent'+role+'SPKI']=base64.b64encode(der).decode();self.q['independent'+role+'KeySha256']=sha(der)
    der=generate_private_key(public_exponent=65537,key_size=3072).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo);self.q.update(independentEnvelopePublicSPKI=base64.b64encode(der).decode(),independentEnvelopeKeySha256=sha(der))
    self.q['newEvidenceSha256']=self.verify_config(self.q,self.stable)
    self.j=Journal(x.base/'journal',uid)
 def synthetic_receipts(self):
    old,new=self.old,self.new;cp=self.x.p['checkpoint'];root=self.parent['rootReceiptSha256'];r={'operation':'restore-prior-after-host-reboot','previousRootReceiptSha256':root,'oldIdentity':old,'newClaimSha256':new['claimSha256'],'newTopologySha256':new['topologySha256'],'checkpoint':cp,'releaseAuthority':False}
    pins={'node':self.top['roles']['node']['id'],'nodeImage':old['images']['node'],**{k:new[k] for k in ('enrollmentSha256','claimSha256','topologySha256')}}
    docs={'intent.json':{'priorIdentity':old,'oldTopologySha256':old['topologySha256'],'provisionalTopologySha256':new['topologySha256'],'sameBoot':False,'continuitySha256':H('4'),'releaseAuthority':False},'storage.complete':{'sourceRetired':True,'sameBoot':False,'provisionalTopologySha256':new['topologySha256'],'preparedContinuitySha256':H('5'),'releaseAuthority':False},'native-checkpoint.json':{'checkpoint':cp,'receiptSha256':H('6'),'releaseAuthority':False},'native-floors.json':{'basis':cp['basis'],'oldObserverResponsePresent':False,'releaseAuthority':False},'readmitted.json':{'status':'PRIOR_0245_COLD_READMITTED_NO_RELEASE','oldClaimSha256':old['claimSha256'],'newClaimSha256':new['claimSha256'],'oldTopologySha256':old['topologySha256'],'topologySha256':new['topologySha256'],'enrollmentSha256':new['enrollmentSha256'],'checkpoint':cp,'stage':'release-'+sha(canonical(r)),'startSha256':H('7'),'releaseProofSha256':H('8'),'releaseAuthority':False},'recovery-statement.json':r,'start-frozen.complete':{'enrollmentSha256':new['enrollmentSha256'],'logSha256':H('9'),'releaseAuthority':False},'release.complete':{'status':'PRIOR_0245_WHATSAPP_READY_NO_CANDIDATE','enrollmentSha256':new['enrollmentSha256'],'previousRootReceiptSha256':root,'freshProofSha256':H('1'),'releaseLogSha256':H('2'),'releaseAuthority':False},'telemetry-repin/complete.json':{'status':'PRIOR_0245_TELEMETRY_RECOVERED','previousRootReceiptSha256':root,'new':pins,'timerActive':True,'releaseAuthority':False,'exporterSha256':H('f'),'schemaSha256':H('3')},'old-release-marker.json':{'claimSha256':old['claimSha256'],'topologySha256':old['topologySha256'],'releaseAuthority':True}}
    for role in ('postgres','transactor'):
        cid=self.top['roles'][role]['id'];docs[role+'-start.intent']={'holderId':cid,'releaseAuthority':False};docs[role+'-start.complete']={'holderId':cid,'continuitySha256':H('5'),'releaseAuthority':False}
    return {k:canonical(v) for k,v in docs.items()}
 def verify_config(self,p,s):
    x=self.x;return b.reenrollment_evidence(p,s,self.op,self.np,self.oh,self.nh,self.ob,self.nb,self.om,self.nm,self.ev,x.bpub,x.bpin,lambda *a:True,lambda k,policy:x.data[k])
 def test_distinct_owner_archive_and_genesis_history(self):
    x=self.x;ap=envelope(x.site,b.PROTOCOL,self.q)
    root=b.stage(self.j,ap,verify(x.site),lambda p:self.stable,verify_new=self.verify_config,clock=lambda:NOW,sign_root=x.root.sign,verify_root=verify(x.root))
    t=x.base/('prior-recovery-stage-'+self.q['ticket']);t.mkdir(mode=0o700)
    for name,raw in (('owner-approval.json',ap),('root-receipt.json',root),('new-profile.json',self.np),('new-host-profile.json',self.nh),('new-evidence.py',self.ev),('new-baseline.json',self.nb),('old-manifest.json',self.om),('new-manifest.json',self.nm),('cold-evidence.json',self.cold),('old-cold-topology.json',canonical(self.top)),('new-cold-topology.json',canonical(self.nt))):exclusive(t/name,raw)
    a={k:self.q[k] for k in ('ticket','oldProfileSha256','newProfileSha256','newCodeManifestSha256','newBaselineSha256','newBuilderTreeSha','independentCodeManifestSha256','releaseAuthority')}
    a.update(protocol=b.ACK_PROTOCOL,action='activate-recovery-bootstrap',rootReceiptSha256=sha(root),approvedAt=NOW,expiresAt=NOW+60);ack=envelope(x.site,b.ACK_PROTOCOL,a)
    calls=[];done=activate(t,self.j,base=x.base,code=x.code,config=x.config,new_code=self.nc,inbox=x.inbox,outbox=x.out,transport_uid=os.getuid(),ack_raw=ack,verify_site=verify(x.site),verify_root=verify(x.root),sign_root=x.root.sign,verify_staged=lambda *a:True,verify_authority=lambda:self.stable,verify_new=lambda *a:self.stable,install_independent=lambda *a:(calls.append('install-inert') or True),quiescent=lambda:True,clock=lambda:NOW,owner_uid=os.getuid())
    self.assertEqual(calls,['install-inert']);self.assertFalse(list((x.base/'journal').iterdir()))
    g=parent_chain(x.base,x.base,verify(x.site),verify(x.root),os.getuid(),installed_manifest=self.nm,include_history=True)
    self.assertEqual(g['current'],self.new);self.assertEqual(g['depth'],3);self.assertEqual(g['history'][-1]['protocol'],b.ROOT_PROTOCOL);self.assertEqual(g['rootReceiptSha256'],sha(root))
    c=b.verify_completion(done,verify(x.root),ack,verify(x.site),root,ap,self.nb,self.nm)
    q={k:c[k] for k in ('ticket','rootReceiptSha256','ackSha256','oldProfileSha256','newProfileSha256','newCodeManifestSha256','newBaselineSha256','newBuilderTreeSha','independentCodeManifestSha256','releaseAuthority')}
    q.update(protocol=b.RESUME_PROTOCOL,action='resume-bootstrap-executors',activationCompleteSha256=sha(done),approvedAt=NOW,expiresAt=NOW+60)
    self.assertEqual(b.verify_resume(envelope(x.site,b.RESUME_PROTOCOL,q),verify(x.site),done,verify(x.root),ack,root,ap,self.nb,self.nm,NOW),q)
    self.assertFalse((t/'old-epoch'/'journal'/'active.json').exists())
 def test_actual_node_marker_producer_insertion_order_and_exact_archive(self):
    # Exercise the actual deployed historical producer, not a reconstructed
    # Python object. Node is available in the Linux CI and local runtime.
    node=shutil.which("node")
    self.assertIsNotNone(node,"Node must be available for the historical marker fixture")
    root=pathlib.Path(__file__).resolve().parents[4]
    source=root/"scripts/lib/a6-maintenance.cjs"
    with tempfile.TemporaryDirectory() as folder:
        marker=pathlib.Path(folder)/"a6-maintenance.json"
        code="const {create}=require(process.argv[1]);create({file:process.argv[2]}).enter().catch(e=>{console.error(e.name);process.exitCode=1;});"
        subprocess.run([node,"-e",code,str(source),str(marker)],check=True,timeout=10,capture_output=True)
        raw=marker.read_bytes()
        with self.assertRaisesRegex(Refused,"not-canonical"):decode(raw)
        doc=archived_node_marker(raw)
        self.assertEqual(list(doc),["phase","startedAt","quiescentAt"])
        self.assertEqual(doc["phase"],"quiescent")
        before=sha(raw)
        d,_=validate_receipts({**self.receipts,"original-before":raw},self.old,self.new,self.top,self.nt,self.parent["rootReceiptSha256"])
        self.assertEqual(d["original-before"],doc)
        self.assertEqual(marker.read_bytes(),raw);self.assertEqual(sha(marker.read_bytes()),before)
        for bad in (canonical(doc),raw+b"\n",raw.replace(b"quiescent\"",b"open\"",1),raw.replace(b"startedAt\"",b"extra\"",1),raw.replace(b"{",b"{\"phase\":\"quiescent\",",1),raw.replace(b":\"",b": \"",1),raw.replace(doc["startedAt"].encode(),b"2026-13-40T00:00:00.000Z")):
            with self.assertRaisesRegex(Refused,"cold-receipt-decode-original-before"):decode_receipt("original-before",bad)
        with self.assertRaisesRegex(Refused,"cold-receipt-decode-storage-complete"):decode_receipt("storage.complete",self.receipts["storage.complete"]+b"\n")
 def test_cold_receipt_and_owner_tamper_refused(self):
    x=self.x
    for name,change in (('storage.complete',{'sameBoot':True}),('native-floors.json',{'basis':{'pokemon':10**12,'platform':10**12}}),('release.complete',{'status':'not-ready'}),('telemetry-repin/complete.json',{'releaseAuthority':True})):
        raw={**self.receipts,name:canonical({**decode(self.receipts[name]),**change})}
        with self.assertRaises(Refused):validate_receipts(raw,self.old,self.new,self.top,self.nt,self.parent['rootReceiptSha256'])
    with self.assertRaises(Refused):b.approval(envelope(x.site,b.PROTOCOL,{**self.q,'previousPriorIdentity':self.new}),verify(x.site),NOW)
    with self.assertRaises(Refused):verify_envelope(self.cold,verify(x.root),{**self.parent,'current':self.new},sha(self.op),self.new)

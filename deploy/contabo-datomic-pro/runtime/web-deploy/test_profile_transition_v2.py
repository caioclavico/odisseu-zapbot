import base64,copy,os,pathlib,tempfile,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from profile_transition_v2 import *
from baseline_rotation_v2 import _signed
from test_node_successor_v2 import files,FIXTURE
from node_successor_v2 import REQUIRED

NOW=1798556400
H=lambda c:c*64
R=lambda c:c*40
def pub(k):
    b=k.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(b).decode(),sha(b)

class T(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.p=pathlib.Path(d.name).resolve();self.uid=os.getuid()
        self.b=self.p/'base';self.b.mkdir(mode=0o700)
        self.c=self.p/'code';self.c.mkdir(mode=0o755)
        self.nc=self.p/'code-new';self.nc.mkdir(mode=0o755)
        self.conf=self.p/'config';self.conf.mkdir(mode=0o755)
        self.jpath=self.b/'journal';self.jpath.mkdir(mode=0o700);self.j=Journal(self.jpath,self.uid)
        self.stage=self.p/'stage';self.sk=Ed25519PrivateKey.generate();self.bk=Ed25519PrivateKey.generate()
        self.spub,self.spin=pub(self.sk);self.bpub,self.bpin=pub(self.bk)
        self.old={'protocol':'odisseu-contabo-local-node-service-v2','capabilities':['node'],'slots':REQUIRED.copy(),
           'fixtureSha256':sha(FIXTURE),'evidenceSha256':H('a'),'hostProfileSha256':H('b'),
           'priorLegacyReceiptSha256':H('c'),'siteSPKI':self.spub,'siteKeySha256':self.spin,'workflowSha256':H('d'),'builderTreeSha':R('e')}
        self.new={**self.old,'workflowSha256':sha(b'new workflow'),'builderTreeSha':R('1')}
        self.oraw=canonical(self.old);self.nraw=canonical(self.new)
        self.oldm=self.m(self.c,b'old packer'); self.newm=self.m(self.nc,b'new packer')
        self.data=files('0.24.5');self.data={k:v for k,v in self.data.items() if k in REQUIRED}
        self.baseline={'protocol':ENROLLMENT,'repository':REPO,'repositoryId':REPO_ID,
            'previousSourceSha':R('2'),'previousVersion':'v0.24.5','profileSha256':sha(self.oraw),
            'fixtureSha256':self.old['fixtureSha256'],'slots':self.old['slots'],'baselineFileHashes':{k:sha(v) for k,v in self.data.items()}}
        self.bas=canonical(_signed(ENROLLMENT,self.baseline,self.bk.sign,self.bpub,self.bpin))
        exclusive(self.b/'profile.json',self.oraw);exclusive(self.b/'public-baseline.json',self.bas)
        exclusive(self.conf/'transport-profile.json',canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':sha(self.oraw),'codeManifestSha256':sha(self.oldm)}),0o444)
        self.g={'kind':'root-genesis-v2','profileSha256':sha(self.oraw),'masterTreeSha':R('3'),
            'wrapper':{'status':'LOCAL_OWNER_AUTHORIZED_CANONICAL_RELEASE_COMPLETED','sourceSha':R('2'),'terminalReceiptSha256':H('c'),
             'v2Authority':False,'announcement':'none','current':{'node':H('4'),'version':'v0.24.5','nodeImage':'sha256:'+H('5'),'writerImage':'sha256:'+H('6'),
             'enrollmentSha256':H('7'),'claimSha256':H('8'),'topologySha256':H('9')}}}
        self.ng={**self.g,'profileSha256':sha(self.nraw)}
        self.live={'identity':{'revision':R('2'),'version':'v0.24.5','images':{'node':'sha256:'+H('5'),'writer':'sha256:'+H('6')},
          'enrollmentSha256':H('7'),'claimSha256':H('8'),'topologySha256':H('9')},'ready':True,'writerOpen':True,'sourceRetired':True,'node':H('4')}
        self.ap={'protocol':SITE_PROTOCOL,'action':'prepare','transitionId':'a'*48,
            'oldProfileSha256':sha(self.oraw),'newProfileSha256':sha(self.nraw),'oldGenesisSha256':sha(canonical(self.g)),
            'newGenesisSha256':sha(canonical(self.ng)),'terminalReceiptSha256':H('c'),'oldBaselineSha256':sha(self.bas),
            'oldBuilderTreeSha':self.old['builderTreeSha'],'newBuilderTreeSha':self.new['builderTreeSha'],'oldWorkflowSha256':self.old['workflowSha256'],
            'newWorkflowSha256':self.new['workflowSha256'],'oldCodeManifestSha256':sha(self.oldm),'newCodeManifestSha256':sha(self.newm),'reviewedSourceSha':R('a'),'approvedAt':NOW-5,'expiresAt':NOW+1000,'releaseAuthority':False}
        self.good=True
    def api(self,path):
        from github_node_provenance_v2 import BASE,BUILDER_PATH,WORKFLOW
        if path==BASE:return {'id':REPO_ID,'full_name':REPO}
        if path==BASE+'/git/commits/'+R('a'):return {'sha':R('a'),'tree':{'sha':R('b')}}
        ids=[R(c) for c in 'bcde']+[R('1')]
        for i,x in enumerate(ids[:-1]):
            if path==BASE+'/git/trees/'+x:return {'sha':x,'truncated':False,'tree':[{'path':BUILDER_PATH[i],'sha':ids[i+1],'type':'tree','mode':'040000'}]}
        for f,b in ((WORKFLOW,b'new workflow'),('/'.join(BUILDER_PATH)+'/github_node_pack_v2.py',b'new packer')):
            if path==BASE+'/contents/'+f+'?ref='+R('a'):return {'path':f,'type':'file','encoding':'base64','size':len(b),'content':base64.b64encode(b).decode()}
        raise AssertionError(path)
    def m(self,p,b):
        src={'github_node_pack_v2.py':b,'entry_v2.py':b'unchanged'}
        for k,v in src.items():exclusive(p/k,v,0o444)
        raw=canonical({'protocol':'odisseu-root-code-v2','files':{k:sha(v) for k,v in src.items()}})
        exclusive(p/'manifest.json',raw,0o444);return raw
    def signed(self,p):return canonical(_signed(SITE_PROTOCOL,p,self.sk.sign,self.spub,self.spin))
    def prep(self,**kw):
        args=dict(approval_raw=self.signed(self.ap),old_profile=self.oraw,new_profile=self.nraw,old_manifest=self.oldm,new_manifest=self.newm,old_baseline=self.bas,
          genesis=self.g,observe=lambda:self.live,read_slot=lambda node,slot,p:self.data[slot],verify_terminal=lambda h,l:h==H('c'),
          baseline_public=self.bpub,baseline_pin=self.bpin,baseline_sign=self.bk.sign,quiescent=lambda:self.good,authority=lambda:H('2'),api=self.api,now=NOW,clock=lambda:NOW,owner_uid=self.uid)
        return prepare(self.stage,self.j,**{**args,**kw})
    def ack(self,t):
        a={**self.ap,'action':'activate','approvedAt':NOW+1,'expiresAt':NOW+1000,
            'transitionSha256':sha(t['transition'].encode()),'newBaselineSha256':sha(t['newBaseline'].encode())}
        return self.signed(a)
    def activate(self,t,**kw):
        args=dict(ack_raw=self.ack(t),base=self.b,code=self.c,config=self.conf,new_code=self.nc,observe=lambda:self.live,
            read_slot=lambda node,slot,p:self.data[slot],verify_terminal=lambda h,l:h==H('c'),baseline_public=self.bpub,baseline_pin=self.bpin,
            quiescent=lambda:self.good,authority=lambda:H('2'),api=self.api,now=NOW+2,clock=lambda:NOW+2,owner_uid=self.uid)
        return activation(self.stage,self.j,**{**args,**kw})
    def test_preserve_old_and_complete_exact(self):
        t=self.prep();self.assertEqual((self.b/'profile.json').read_bytes(),self.oraw)
        r=self.activate(t);self.assertEqual((self.b/'profile.json').read_bytes(),self.nraw)
        self.assertEqual((self.stage/'previous-code'/'github_node_pack_v2.py').read_bytes(),b'old packer')
        self.assertEqual((self.stage/'old-baseline.json').read_bytes(),self.bas)
        self.assertEqual(r['activationReceiptSha256'],sha((self.stage/'activation.complete').read_bytes()))
        self.assertFalse(r['releaseAuthority'])
        with self.assertRaises(Exception):self.activate(t)
    def test_active_ticket_or_orphan_refusal(self):
        with self.j.lock():self.j._write('candidate-ticket-'+'b'*48+'.json',{'state':'claimed'},True)
        with self.assertRaises(Exception):self.prep()
        self.assertFalse(self.stage.exists())
    def test_quiescence_authority_baseline_and_expiry(self):
        for kw in ({'now':NOW+1000},{'read_slot':lambda *a:b'wrong'},{'verify_terminal':lambda *a:False},{'quiescent':lambda:False},{'api':lambda _:{}},
            {'new_profile':canonical({**self.new,'hostProfileSha256':H('0')})}):
            with self.assertRaises(Exception):self.prep(**kw)
            self.assertFalse(self.stage.exists())
    def test_wrong_ack_replay_or_profile_drift(self):
        t=self.prep()
        bad={**self.ap,'action':'activate','approvedAt':NOW+1,'transitionSha256':H('2'),'newBaselineSha256':sha(t['newBaseline'].encode())}
        with self.assertRaises(Exception):self.activate(t,ack_raw=self.signed(bad))
        with self.assertRaises(Exception):self.activate(t,now=NOW+1000)
        self.assertFalse((self.stage/'activation.intent').exists())
        with self.assertRaises(Exception):self.activate(t,authority=lambda:H('3'))
        self.live['writerOpen']=False
        with self.assertRaises(Exception):self.activate(t)
        self.assertFalse((self.stage/'activation.intent').exists())
    def test_failures_after_intent_no_automatic_replay(self):
        t=self.prep();calls=0
        def guard():
            nonlocal calls
            calls+=1
            return calls<3
        with self.assertRaises(Exception):self.activate(t,quiescent=guard)
        self.assertTrue((self.stage/'activation.intent').exists())
        self.assertFalse((self.stage/'activation.complete').exists())
        with self.assertRaises(Exception):self.activate(t)
    def test_manifest_foreign_content_refused(self):
        t=self.prep();(self.nc/'entry_v2.py').chmod(0o644);(self.nc/'entry_v2.py').write_bytes(b'drift');(self.nc/'entry_v2.py').chmod(0o444)
        with self.assertRaises(Exception):self.activate(t)
        self.assertFalse((self.stage/'activation.intent').exists())
    def test_machine_fixed_route_and_signature(self):
        t=self.prep();r=machine_message('release/profile-transition',t,self.sk.sign,NOW,'a'*48)
        e=decode(r);body='\n'.join(('odisseu-contabo-release-machine-v1','POST /api/contabo/v2/release/profile-transition',str(NOW),'a'*48,e['data'],'')).encode()
        self.sk.public_key().verify(base64.urlsafe_b64decode(e['signature']+'=='),body)
        with self.assertRaises(Exception):machine_message('release/receipt',t,self.sk.sign,NOW,'a'*48)

    def test_relay_opaque_fixed_route_and_expiry(self):
        from profile_transition_relay_v2 import relay
        r=machine_message('release/profile-transition',self.prep(),self.sk.sign,NOW,'a'*48)
        calls=[]
        def http(route,b,token):calls.append((route,b));return {'http':200,'response':{'ack':'opaque'}}
        self.assertEqual(relay('prepare',r,'x'*43,clock=lambda:NOW,http=http)['http'],200)
        self.assertEqual(calls,[('release/profile-transition',r)])
        for phase,now in (('complete',NOW),('prepare',NOW+26)):
            with self.assertRaises(Exception):relay(phase,r,'x'*43,clock=lambda:now,http=http)
        self.assertEqual(len(calls),1)
    def test_inactive_executor_guard(self):
        from profile_transition_host_v2 import idle_metadata,V2_TIMERS
        self.assertTrue(idle_metadata(lambda unit:{'ActiveState':'inactive','SubState':'dead'} if unit in V2_TIMERS else
          {'ActiveState':'inactive','SubState':'dead','MainPID':'0','Result':'success','ExecMainStatus':'0'}))
        self.assertFalse(idle_metadata(lambda unit:{'ActiveState':'active','SubState':'waiting'}))

    def test_bundle_and_installed_inventory_exact(self):
        from profile_transition_entry_v2 import FILES,verify_bundle,verify_installed
        stage=self.p/'bundle';stage.mkdir(mode=0o755)
        m={'protocol':'odisseu-contabo-profile-transition-bundle-v2','files':{}}
        for n in FILES:m['files'][n]=exclusive(stage/n,n.encode(),0o444)
        raw=canonical(m);exclusive(stage/'manifest.json',raw,0o444)
        verify_bundle(stage,sha(raw),self.uid)
        verify_installed(self.c,self.conf,self.uid)
        with self.assertRaises(Exception):verify_bundle(stage,H('0'),self.uid)
        exclusive(stage/'extra.py',b'ignored?',0o444)
        with self.assertRaises(Exception):verify_bundle(stage,sha(raw),self.uid)

    def test_expiry_rechecked_after_slow_provenance_and_before_intent(self):
        with self.assertRaises(Exception):self.prep(clock=lambda:NOW+1000)
        self.assertFalse(self.stage.exists())
        t=self.prep()
        with self.assertRaises(Exception):self.activate(t,clock=lambda:NOW+1000)
        self.assertFalse((self.stage/'activation.intent').exists())
        self.assertEqual((self.b/'profile.json').read_bytes(),self.oraw)

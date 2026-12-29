import base64,copy,pathlib,tempfile,unittest,zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from github_node_pack_v2 import verify_enrollment,verify_and_pack,validate_changes,ENROLLMENT
from github_node_provenance_v2 import *
from node_successor_v2 import NodePolicy,REQUIRED,MANIFEST
from plan_contract import Refused,decode
from test_node_successor_v2 import files,pack,zipped,ticket,FIXTURE
from test_lifecycle_v2 import live,R,H

class GitHubNodeArtifact(unittest.TestCase):
    def setUp(self):
        self.old=files('0.24.4'); self.new=files('0.24.5')
        self.policy=NodePolicy(H('7'),REQUIRED.copy(),sha(FIXTURE))
        self.p=pack(self.policy,self.old,self.new)
        self.raw=zipped(self.p);self.ticket=ticket(self.p,self.raw);self.state=live()
        self.repo={'id':REPO_ID,'full_name':REPO}
        self.workflow=b'name: fixture\n'
        self.run={'id':55,'workflow_id':77,'head_sha':R('d'),'head_branch':'master',
                  'event':'push','path':WORKFLOW,'repository':self.repo,
                  'head_repository':self.repo,'run_attempt':1,'status':'completed','conclusion':'success'}
        self.a={'id':99,'name':'contabo-node-successor-'+R('d'),'expired':False,
                'size_in_bytes':len(self.raw),'digest':'sha256:'+sha(self.raw)}
        self.runs={'total_count':1,'workflow_runs':[self.run]}
        self.artifacts={'total_count':1,'artifacts':[self.a]}
        self.detail={**self.a,'workflow_run':{'id':55,'repository_id':REPO_ID,
            'head_repository_id':REPO_ID,'head_branch':'master','head_sha':R('d')}}
        self.responses={BASE:self.repo,BASE+'/git/ref/heads/master':{
            'ref':'refs/heads/master','object':{'type':'commit','sha':R('d')}},
            BASE+'/contents/'+WORKFLOW+'?ref='+R('d'):{'path':WORKFLOW,'type':'file',
                'encoding':'base64','content':base64.b64encode(self.workflow).decode()},
            BASE+'/actions/workflows/contabo-node-successor-v2.yml':{'id':77,'path':WORKFLOW,'state':'active'},
            BASE+'/actions/workflows/77/runs?branch=master&event=push&head_sha='+R('d')+'&per_page=100':self.runs,
            BASE+'/actions/runs/55/artifacts?per_page=100':self.artifacts,
            BASE+'/actions/artifacts/99':self.detail}
        self.responses[BASE+'/git/commits/'+R('d')]={'sha':R('d'),'tree':{'sha':R('0')}}
        for i,part in enumerate(BUILDER_PATH):
            self.responses[BASE+'/git/trees/'+R(str(i))]={'sha':R(str(i)),'truncated':False,
                'tree':[{'path':part,'mode':'040000','type':'tree','sha':R(str(i+1))}]}
        self.enrollment={'protocol':ENROLLMENT,'repository':REPO,'repositoryId':REPO_ID,
            'previousSourceSha':R('a'),'previousVersion':'v0.24.4','profileSha256':self.policy.profile_sha,
            'fixtureSha256':self.policy.fixture_sha,'slots':dict(self.policy.slots),
            'baselineFileHashes':{k:sha(v) for k,v in self.old.items()}}
        self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)

    def envelope(self,d):
        raw=canonical(d)
        return canonical({'payload':raw.decode(),'signature':base64.b64encode(self.key.sign(ENROLLMENT.encode()+b'\n'+raw)).decode()})
    def verify(self):
        return verify_candidate_provenance(self.ticket,self.raw,self.state,self.policy,
            api=lambda path:copy.deepcopy(self.responses[path]),expected_workflow_sha=sha(self.workflow),expected_builder_tree=R('4'))
    def enrollment_check(self,d=None):
        return verify_enrollment(self.envelope(d or self.enrollment),base64.b64encode(self.public).decode(),sha(self.public))
    def test_exact_independent_provenance(self):
        self.assertRegex(self.verify(),r'^[0-9a-f]{64}$')
    def test_repository_identity_master_source_workflow_pin(self):
        self.repo['id']=123
        with self.assertRaises(Refused):self.verify()
        self.repo['id']=REPO_ID
        self.responses[BASE+'/git/ref/heads/master']['object']['sha']=R('b')
        with self.assertRaises(Refused):self.verify()
        self.responses[BASE+'/git/ref/heads/master']['object']['sha']=R('d')
        self.responses[BASE+'/contents/'+WORKFLOW+'?ref='+R('d')]['content']='YWJj'
        with self.assertRaises(Refused):self.verify()
    def test_failed_pr_wrong_run_attempt_artifact_digest_or_expired(self):
        for key,value in [('event','pull_request'),('head_branch','dev'),('run_attempt',2),('conclusion','failure')]:
            old=self.run[key];self.run[key]=value
            with self.assertRaises(Refused):self.verify()
            self.run[key]=old
        for key,value in [('digest','sha256:'+H('0')),('expired',True),('size_in_bytes',0)]:
            old=self.a[key];self.a[key]=value
            with self.assertRaises(Refused):self.verify()
            self.a[key]=old
        self.detail['workflow_run']['head_repository_id']=999
        with self.assertRaises(Refused):self.verify()
    def test_incomplete_or_duplicate_api_inventory_refused(self):
        self.artifacts['total_count']=2
        with self.assertRaises(Refused):self.verify()
        self.artifacts['artifacts'].append(copy.deepcopy(self.a))
        with self.assertRaises(Refused):self.verify()
    def test_builder_tree_independently_pinned(self):
        self.responses[BASE+'/git/trees/'+R('3')]['tree'][0]['sha']=R('9')
        with self.assertRaises(Refused):self.verify()
    def test_state_baseline_binding(self):
        self.state['identity']['revision']=R('0')
        with self.assertRaises(Refused):self.verify()
    def test_baseline_enrollment_signed_and_required(self):
        self.assertEqual(self.enrollment_check()[0],self.enrollment)
        with self.assertRaises(Refused):verify_enrollment(b'','','')
        with self.assertRaises(Refused):verify_enrollment(self.envelope(self.enrollment),
            base64.b64encode(self.public).decode(),H('0'))
        bad=copy.deepcopy(self.enrollment);bad['repositoryId']=999
        with self.assertRaises(Refused):self.enrollment_check(bad)
    def test_pack_manifest_and_reproducibility_refusal(self):
        e,p=self.enrollment_check()
        with tempfile.TemporaryDirectory() as tmp:
            d=pathlib.Path(tmp).resolve()
            for tree,contents in [('old',self.old),('new',self.new)]:
                for slot,raw in contents.items():
                    f=d/tree/REQUIRED[slot].removeprefix('/app/');f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(raw)
            verify_and_pack(e,p,d/'old',d/'new',R('d'),'v0.24.5',d/'out')
            self.assertEqual(decode((d/'out'/MANIFEST).read_bytes(),64*1024*1024),self.p)
            (d/'old'/'target/main.js').write_bytes(b'not exact')
            with self.assertRaises(Refused):verify_and_pack(e,p,d/'old',d/'new',R('d'),'v0.24.5',d/'bad')
            self.assertFalse((d/'bad').exists())
    def test_node_only_changed_paths(self):
        validate_changes(['package.json','src/cljs/app/core.cljs','test/x.test.cjs'],self.policy)
        for path in ['src/js/runtime/control.cjs','src/clj/bank.clj','Dockerfile','schema/migration.edn']:
            with self.assertRaises(Refused):validate_changes([path],self.policy)

if __name__=='__main__':unittest.main()

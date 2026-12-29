import base64,copy,io,unittest,zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from jvm_schema_artifact_v2 import *
from plan_contract import Refused
H=lambda x:x*64
R=lambda x:x*40
def zipped(p):
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',compression=zipfile.ZIP_DEFLATED) as z:z.writestr(MANIFEST,canonical(p))
    return b.getvalue()

class JvmSchemaArtifact(unittest.TestCase):
    def setUp(self):
        self.old={**{k:b'fixed' for k in FIXED},'src/clj/example/core.clj':b'(ns example.core)',
                  'migrations/pokemon/001-old.edn':b'[{}]','migrations/platform/001-old.edn':b'[{}]'}
        self.new={**self.old,'src/clj/example/core.clj':b'(ns example.core) (def x 1)',
                  'migrations/pokemon/002-new.edn':b'[{:db/ident :x/new}]'}
        self.fixture=b'fixed-test-fixture';self.log=(MARKER+'\n').encode()
        self.baseline={'protocol':ENROLLMENT,'repository':REPO,'repositoryId':REPO_ID,
          'previousSourceSha':R('a'),'previousVersion':'v0.24.5','profileSha256':H('1'),
          'publicTreeSha256':sha(canonical(hashes(self.old))),
          'migrationInventorySha256':sha(canonical(migration_inventory(self.old))),'fixtureSha256':sha(self.fixture)}
        self.p=decode(manifest(self.old,self.new,self.baseline,R('b'),'v0.24.6',self.fixture,self.log),MAX)
        self.raw=zipped(self.p);self.ticket={'sourceSha':R('b'),'version':'v0.24.6','artifactSha256':sha(self.raw),'artifactSize':len(self.raw)}
    def test_manifest_exact_schema_and_nonrelease(self):
        p=decode_artifact(self.raw,self.ticket,self.baseline)
        self.assertFalse(p['rollbackExecutionVerified']);self.assertFalse(p['productionCompatibilityVerified'])
        self.assertEqual(p['migrationClassification']['pokemon']['appended'][0]['path'],'migrations/pokemon/002-new.edn')
    def test_reject_mutated_historical_schema_gap_deletion_dependency(self):
        for change in ({'migrations/pokemon/001-old.edn':b'[{:x 1}]'},
          {'migrations/pokemon/004-gap.edn':b'[]'},{'deps.edn':b'changed'}):
            with self.assertRaises(Refused):manifest(self.old,{**self.new,**change},self.baseline,R('b'),'v0.24.6',self.fixture,self.log)
        n=self.new.copy();n.pop('src/clj/example/core.clj')
        with self.assertRaises(Refused):manifest(self.old,n,self.baseline,R('b'),'v0.24.6',self.fixture,self.log)
    def test_refuse_provenance_or_fixture_missing(self):
        with self.assertRaises(Refused):manifest(self.old,self.new,self.baseline,R('b'),'v0.24.6',self.fixture,b'not a proof')
        with self.assertRaises(Refused):decode_artifact(self.raw,self.ticket,{**self.baseline,'profileSha256':H('9')})
        p=copy.deepcopy(self.p);p['releaseAuthority']=True;raw=zipped(p)
        with self.assertRaises(Refused):decode_artifact(raw,{**self.ticket,'artifactSize':len(raw),'artifactSha256':sha(raw)},self.baseline)
    def test_signed_enrollment_and_wrong_key(self):
        k=Ed25519PrivateKey.generate();public=k.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
        raw=canonical(self.baseline);env=canonical({'payload':raw.decode(),'signature':base64.b64encode(k.sign(ENROLLMENT.encode()+b'\n'+raw)).decode()})
        self.assertEqual(verify_baseline(env,base64.b64encode(public).decode(),sha(public)),self.baseline)
        with self.assertRaises(Refused):verify_baseline(env,base64.b64encode(public).decode(),H('0'))
    def test_exact_github_master_success_and_artifact_identity(self):
        src=R('b');repo={'id':REPO_ID,'full_name':REPO}
        workflow=b'fixed';run={'id':4,'workflow_id':3,'head_sha':src,'event':'push','head_branch':'master',
                          'path':WORKFLOW,'repository':repo,'head_repository':repo,'status':'completed','conclusion':'success','run_attempt':1}
        a={'id':5,'name':'contabo-jvm-schema-successor-'+src,'expired':False,'digest':'sha256:'+sha(self.raw),'size_in_bytes':len(self.raw)}
        detail={**a,'workflow_run':{'id':4,'repository_id':REPO_ID,'head_repository_id':REPO_ID,'head_branch':'master','head_sha':src}}
        responses={BASE:repo,BASE+'/git/ref/heads/master':{'ref':'refs/heads/master','object':{'type':'commit','sha':src}},
          BASE+'/git/commits/'+src:{'sha':src,'tree':{'sha':R('0')}},
          BASE+'/contents/'+WORKFLOW+'?ref='+src:{'path':WORKFLOW,'type':'file','encoding':'base64','content':base64.b64encode(workflow).decode()},
          BASE+'/actions/workflows/contabo-jvm-schema-successor-v2.yml':{'id':3,'path':WORKFLOW,'state':'active'},
          BASE+'/actions/workflows/3/runs?branch=master&event=push&head_sha='+src+'&per_page=100':{'total_count':1,'workflow_runs':[run]},
          BASE+'/actions/runs/4/artifacts?per_page=100':{'total_count':1,'artifacts':[a]},
          BASE+'/actions/artifacts/5':detail}
        for i,part in enumerate(BUILDER_PATH):
            responses[BASE+'/git/trees/'+R(str(i))]={'sha':R(str(i)),'truncated':False,'tree':[{'path':part,'mode':'040000','type':'tree','sha':R(str(i+1))}]}
        def check(**overrides):return verify_provenance(self.ticket,self.raw,self.baseline,
            **{**dict(api=lambda path:responses[path],workflow_sha=sha(workflow),builder_tree=R('4')),**overrides})
        self.assertRegex(check(),r'^[a-f0-9]{64}$')
        with self.assertRaises(Refused):check(builder_tree=R('8'))
        run['conclusion']='failure'
        with self.assertRaises(Refused):check()
        run['conclusion']='success';detail['workflow_run']['head_repository_id']=0
        with self.assertRaises(Refused):check()

if __name__=='__main__':unittest.main()

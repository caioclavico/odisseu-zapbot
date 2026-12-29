import base64
import copy
import io
import json
import os
import pathlib
import tempfile
import unittest
import zipfile
from node_successor_v2 import *
from plan_contract import Refused
from test_lifecycle_v2 import live,R,H,I
from candidate_builder import same_runtime_config

FIXTURE=b'// trusted synthetic fixture\n'
PACKAGE=lambda v:json.dumps({'name':'synthetic-app','version':v,'dependencies':{}}).encode()
LOCK=lambda v:json.dumps({'name':'synthetic-app','version':v,'packages':{'':{'name':'synthetic-app','version':v}}}).encode()
def files(version):
    return {'bundle':('console.log("'+version+'")').encode(),'package':PACKAGE(version),
            'lock':LOCK(version),'changelog':('notes '+version).encode()}

def pack(policy,old,new,before='a',after='d',previous_version='v0.24.4',version='v0.24.5'):
    return {'protocol':PROTOCOL,'profileSha256':policy.profile_sha,'sourceSha':R(after),'version':version,
            'previousSourceSha':R(before),'previousVersion':previous_version,
            'files':{k:{'oldSha256':sha(v),'newSha256':sha(new[k]),
                        'data':base64.b64encode(new[k]).decode('ascii')} for k,v in old.items()}}
def zipped(p,name=MANIFEST):
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_DEFLATED) as z:z.writestr(name,canonical(p))
    return out.getvalue()
def ticket(p,artifact):
    return {'sourceSha':p['sourceSha'],'version':p['version'],'artifactSha256':sha(artifact),'artifactSize':len(artifact)}

class FakeDocker:
    def __init__(self,files,img):
        self.files=files;self.img=img;self.tags={};self.proofs=[];self.builds=[]
        self.conf={'User':'1000:1000','Entrypoint':['node'],'Cmd':['/app/target/main.js'],'WorkingDir':'/app'}
        self.layers=['sha256:'+H('9')]
    def read_slot(self,node,slot,policy):return self.files[slot]
    def inspect(self,kind,ref):
        if ref in self.tags:ref=self.tags[ref]
        if ref==self.img:return {'Id':ref,'Architecture':'amd64','Os':'linux','Config':self.conf,'RootFS':{'Layers':self.layers}}
        if ref==I('d'):return {'Id':ref,'Architecture':'amd64','Os':'linux','Config':self.conf,'RootFS':{'Layers':self.layers+[I('8')]}}
        raise KeyError(ref)
    def tag(self,img,tag):
        if tag in self.tags:assert self.tags[tag]==img
        self.tags[tag]=img
    def build(self,base,tag,folder):
        df=(folder/'Dockerfile').read_text()
        assert 'RUN' not in df and 'ADD' not in df and 'COPY --chown=1000:1000' in df
        self.builds.append(df);self.tags[tag]=I('d')
    def offline_build(self,tag,folder,marker):
        df=(folder/'Dockerfile').read_text()
        assert 'RUN --network=none --mount=type=tmpfs,target=/tmp' in df
        assert 'node --check' in df and 'node --test /opt/odisseu-proof-fixture.cjs' in df
        assert marker.decode() in df
        self.proofs.append(df);return H('f')

class NodeSuccessorTest(unittest.TestCase):
    def setUp(self):
        self.old=files('0.24.4');self.next=files('0.24.5')
        self.state=live();self.state['node']=H('c')
        self.policy=NodePolicy(H('7'),REQUIRED.copy(),sha(FIXTURE))
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.path=pathlib.Path(t.name).resolve()
        self.pack=pack(self.policy,self.old,self.next);self.zip=zipped(self.pack);self.ticket=ticket(self.pack,self.zip)
        self.docker=FakeDocker(self.old,I('a'))

    def make(self,artifact=None,tr=None):
        return build(self.path,tr or self.ticket,artifact or self.zip,self.policy,lambda:copy.deepcopy(self.state),
                     lambda *args:H('2'),docker=self.docker,owner_uid=os.getuid(),budget=lambda _:None)

    def test_copy_only_actual_image_pin_and_two_offline_proofs(self):
        result=self.make()
        self.assertEqual(result['candidate']['version'],'v0.24.5')
        self.assertEqual(result['candidate']['images'],{'node':I('d'),'writer':I('b')})
        self.assertEqual(result['candidate']['schemaSha256'],self.state['identity']['schemaSha256'])
        stage=self.path/self.ticket['sourceSha'];built=decode((stage/'built-v2.json').read_bytes())
        self.assertEqual(result['buildReceiptSha256'],sha(canonical(built)))
        p=self.path/'proof';p.mkdir(mode=0o700)
        proof=verify_images(p,built,self.policy,FIXTURE,lambda:copy.deepcopy(self.state),
                             docker=self.docker,owner_uid=os.getuid(),budget=lambda _:None)
        self.assertEqual(set(proof['images']),{'previous','candidate'})
        self.assertFalse(proof['rollbackExecutionVerified'])
        self.assertEqual(len(self.docker.builds),1);self.assertEqual(len(self.docker.proofs),2)

    def test_old_bundle_drift_or_wrong_parent_revision_refuses_before_build(self):
        p=copy.deepcopy(self.pack);p['previousSourceSha']=R('0')
        a=zipped(p)
        with self.assertRaises(Refused):self.make(a,ticket(p,a))
        self.docker.files['bundle']=b'not exact old artifact'
        with self.assertRaises(Refused):self.make()
        self.assertEqual(self.docker.builds,[])

    def test_dependency_change_path_traversal_supervisor_and_extra_zip_refused(self):
        bad=copy.deepcopy(self.pack)
        data=json.dumps({'name':'synthetic-app','version':'0.24.5','dependencies':{'bad':'1'}}).encode()
        bad['files']['package'].update(newSha256=sha(data),data=base64.b64encode(data).decode())
        blob=zipped(bad)
        with self.assertRaises(Refused):self.make(blob,ticket(bad,blob))
        with self.assertRaises(Refused):NodePolicy(H('7'),{**REQUIRED,'bad':'/app/src/js/../evil.js'},sha(FIXTURE))
        with self.assertRaises(Refused):NodePolicy(H('7'),{**REQUIRED,'bad':'/app/src/js/runtime/contabo-supervised-node.cjs'},sha(FIXTURE))
        blob=zipped(self.pack,'../bad')
        with self.assertRaises(Refused):self.make(blob,ticket(self.pack,blob))
        bad=copy.deepcopy(self.pack);bad['files']['not-local-slot']=bad['files']['bundle'];blob=zipped(bad)
        with self.assertRaises(Refused):self.make(blob,ticket(bad,blob))
        self.assertEqual(self.docker.builds,[])

    def test_provenance_and_runtime_guard_drift_refuse(self):
        with self.assertRaises(Refused):
            build(self.path,self.ticket,self.zip,self.policy,lambda:self.state,lambda *a:False,
                  docker=self.docker,owner_uid=os.getuid(),budget=lambda _:None)
        self.state['sourceRetired']=False
        with self.assertRaises(Refused):self.make()
        self.assertEqual(self.docker.builds,[])

if __name__=='__main__':unittest.main()

import base64,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from prior_restore_activation_v2 import verify_reviewed_manifest,CHANGED_CODE,ADDED_CODE
from prior_restore_relay_v2 import relay
from github_node_provenance_v2 import BASE,BUILDER_PATH,WORKFLOW,REPO,REPO_ID
from machine_v2 import envelope
from plan_contract import canonical,sha,Refused
from test_lifecycle_v2 import H,R,NOW
class ReviewRelayTest(unittest.TestCase):
 def test_review_exact_commit_tree_manifest_and_unchanged_dependencies(self):
    source=R('a');ids=[R(c) for c in 'bcdef'];oldprofile={'builderTreeSha':R('1')};newprofile={'builderTreeSha':ids[-1],'evidenceSha256':sha(b'evidence'),'workflowSha256':sha(b'workflow')}
    old={k:sha(b'old') for k in CHANGED_CODE|{'unchanged.py'}};new={**old,**{k:sha(k.encode()) for k in CHANGED_CODE|ADDED_CODE}}
    oldm=canonical({'protocol':'odisseu-root-code-v2','files':old});newm=canonical({'protocol':'odisseu-root-code-v2','files':new})
    p={'reviewedSourceSha':source,'newCodeManifestSha256':sha(newm),'oldBuilderTreeSha':oldprofile['builderTreeSha'],'newBuilderTreeSha':newprofile['builderTreeSha']}
    contents={'/'.join(BUILDER_PATH)+'/'+k:k.encode() for k in CHANGED_CODE|ADDED_CODE};contents['/'.join(BUILDER_PATH)+'/admitted_host_v2.py']=b'evidence';contents[WORKFLOW]=b'workflow'
    def api(path):
     if path==BASE:return {'id':REPO_ID,'full_name':REPO}
     if path==BASE+'/git/commits/'+source:return {'sha':source,'tree':{'sha':ids[0]}}
     for i,x in enumerate(ids[:-1]):
      if path==BASE+'/git/trees/'+x:return {'sha':x,'truncated':False,'tree':[{'path':BUILDER_PATH[i],'type':'tree','mode':'040000','sha':ids[i+1]}]}
     for n,b in contents.items():
      if path==BASE+'/contents/'+n+'?ref='+source:return {'path':n,'type':'file','encoding':'base64','size':len(b),'content':base64.b64encode(b).decode()}
     raise AssertionError(path)
    self.assertTrue(verify_reviewed_manifest(p,oldprofile,newprofile,oldm,newm,b'evidence',api))
    bad=canonical({'protocol':'odisseu-root-code-v2','files':{**new,'unchanged.py':H('0')}})
    with self.assertRaises(Refused):verify_reviewed_manifest({**p,'newCodeManifestSha256':sha(bad)},oldprofile,newprofile,oldm,bad,b'evidence',api)
    contents[WORKFLOW]=b'tampered'
    with self.assertRaises(Refused):verify_reviewed_manifest(p,oldprofile,newprofile,oldm,newm,b'evidence',api)
 def test_relay_routes_expiry_and_wrong_kind(self):
    k=Ed25519PrivateKey.generate();token='t'*43
    raw=envelope('release/prior-recovery-stage',{'kind':'root-prior-recovery-stage-v2','receiptEnvelope':'a','newBaselineEnvelope':'b'},k,NOW)
    calls=[]
    def http(route,b,t):calls.append((route,b,t));return 200,{'state':'root-staged'}
    self.assertEqual(relay('stage',raw,token,lambda:NOW,http),{'http':200,'response':{'state':'root-staged'}})
    with self.assertRaises(Refused):relay('complete',raw,token,lambda:NOW,http)
    with self.assertRaises(Refused):relay('stage',raw,token,lambda:NOW+26,http)
    self.assertEqual(len(calls),1)

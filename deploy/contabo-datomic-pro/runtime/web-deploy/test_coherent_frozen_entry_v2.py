"""Fixed entry package closure and physical archive admission negatives.
No service, Docker, Site or real user data.
"""
import pathlib,sys,tempfile,os,unittest,copy,types
from unittest.mock import patch,Mock
from plan_contract import canonical,decode,sha,Refused
from candidate_builder import exclusive
from test_lifecycle_v2 import live
from test_prior_restore_reconciliation_v2 import H
import coherent_frozen_entry_v2 as entry
import coherent_frozen_runtime_v2 as runtime
class EntrySource(unittest.TestCase):
 def test_reviewed_normal_and_independent_exact_closure(self):
    oldn={n:sha(n.encode()) for n in entry.CHANGE|{'untouched.py'}}
    oldi={**oldn,'independent_recovery_entry_v1.py':sha(b'independent_recovery_entry_v1.py'),'other_independent.py':sha(b'other_independent.py')}
    om=canonical({'protocol':'odisseu-root-code-v2','files':oldn});im=canonical({'protocol':'odisseu-independent-recovery-code-v1','files':oldi});h=Mock()
    def fetch(api,source,path):
     n=path.rsplit('/',1)[-1]
     return ('new-'+n).encode() if n in entry.CHANGE|entry.ADD|{'independent_recovery_entry_v1.py'} else n.encode()
    with patch.object(entry,'get_source',side_effect=fetch),patch.object(entry,'tree_at',return_value='a'*40):
     tree,n,nm,i,ni,ev,wf=entry.source_bundle(h,'b'*40,om,im)
    self.assertEqual(set(n),set(oldn)|entry.ADD);self.assertEqual(set(i),set(oldi)|entry.ADD)
    self.assertEqual(decode(nm)['files']['untouched.py'],oldn['untouched.py']);self.assertEqual(decode(ni)['files']['other_independent.py'],oldi['other_independent.py'])
    def drift(api,source,path):return b'unknown drift' if path.endswith('untouched.py') else fetch(api,source,path)
    with patch.object(entry,'get_source',side_effect=drift),patch.object(entry,'tree_at',return_value='a'*40),self.assertRaises(Refused):entry.source_bundle(h,'b'*40,om,im)
 def test_review_and_start_scope_is_distinct(self):
    # The old profile must never be instantiated after swapping host code;
    # only the new staged host is allowed in start/activation entry.
    import ast
    src=ast.parse(pathlib.Path(entry.__file__).read_text())
    funcs={n.name:n for n in src.body if isinstance(n,ast.FunctionDef)}
    self.assertFalse(any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='current' for n in ast.walk(funcs['staged_context'])))
    self.assertTrue(any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='start' for n in ast.walk(funcs['start_prior'])))
class ArchiveAdmission(unittest.TestCase):
 def setUp(self):
    self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.b=pathlib.Path(self.temp.name).resolve()
    self.old=live()['identity'];self.profile=H('a');self.new={**self.old,'claimSha256':H('b'),'enrollmentSha256':H('c')}
    self.plan={'current':self.old,'candidate':{'images':{**self.old['images'],'node':'sha256:'+H('d')}},'profileSha256':self.profile,'operation':'publish','changedRoles':['node'],'schemaChange':False,'announcement':{'mode':'none'}}
    raw=canonical(self.plan);self.ps=sha(raw);tx=self.b/'transactions'/self.ps;tx.mkdir(parents=True,mode=0o700);(tx/self.ps).mkdir(mode=0o700);(tx/'staged').mkdir(mode=0o700);(self.b/'plans').mkdir(mode=0o700);exclusive(self.b/'plans'/(self.ps+'.json'),raw)
    cp=live()['checkpoint'];receipts=[]
    for phase in ('preflight','backup_verified','writer_drained','checkpoint_verified'):
     b=canonical({'phase':phase,'checkpoint':cp});exclusive(tx/self.ps/(phase+'.json'),b);receipts.append({'phase':phase,'sha256':sha(b)})
    self.f={'ticket':'1'*48,'state':'failed-preserved','phase':'candidate_readmitted','planSha256':self.ps,'receipts':receipts}
    self.a=self.b/('prior-restore-readmission-'+self.ps);self.a.mkdir(mode=0o700);self.stage='release-'+H('e');self.candidate=H('f');self.oldnode=H('1')
    stable={'node':{'id':self.oldnode,'image_id':self.old['images']['node']},'writer':{'id':H('2'),'image_id':self.old['images']['writer']},'writer-tunnel':{'id':H('3')}}
    self.top={'roles':stable}
    staged={'stagedNode':self.candidate,'stagedStatus':'created-never-started'};sraw=canonical(staged)
    self.readmitted={'status':'PRIOR_0245_SAME_HOLDERS_READMITTED_NO_RELEASE','failedReleaseSha256':sha(canonical(self.f)),'oldClaimSha256':self.old['claimSha256'],'newClaimSha256':self.new['claimSha256'],'enrollmentSha256':self.new['enrollmentSha256'],'topologySha256':self.old['topologySha256'],'stage':self.stage,'releaseProofSha256':H('4'),'checkpoint':cp,'releaseAuthority':False}
    for k,v in (('failed-active.json',canonical(self.f)),('failed-plan.json',raw),('intent.json',canonical({'oldIdentity':self.old})),('readmitted.json',canonical(self.readmitted)),('remove-staged-node.complete',canonical({'id':self.candidate,'oldTopologySha256':self.old['topologySha256'],'candidateImagePreserved':True,'releaseAuthority':False})),('remove-staged-node.intent',canonical({'id':self.candidate,'image':self.plan['candidate']['images']['node'],'planSha256':self.ps,'evidenceSha256':sha(sraw),'releaseAuthority':False})),('staged-node-preserved.json',sraw)):
     exclusive(self.a/k,v)
    exclusive(tx/'staged'/'node-staged.json',canonical({'newNode':self.candidate,'oldTopologySha256':self.old['topologySha256'],'releaseAuthority':False}))
    self.h=Mock();self.h.base=self.b;self.h.journal.return_value=self.f
    self.h.docker.call.return_value=(self.oldnode+'\n').encode();self.h.docker.inspect.return_value={'Id':self.plan['candidate']['images']['node']}
    self.parent={'current':self.old,'profileSha256':self.profile}
 def test_candidate_presence_refused_before_current_claim(self):
    self.h.docker.call.return_value=(self.candidate+'\n').encode()
    with patch.object(runtime,'exact',side_effect=lambda p,uid,mode,*args:p.read_bytes()),self.assertRaisesRegex(Refused,'coherent-late-candidate-absent'):
     runtime.archived_late_context(self.h,self.parent)
    self.h.c.read_root_claim.assert_not_called()
 def test_promoted_stage_refused_before_candidate_disposition(self):
    (self.b/'transactions'/self.ps/'promotion').mkdir()
    with patch.object(runtime,'exact',side_effect=lambda p,uid,mode,*args:p.read_bytes()),self.assertRaisesRegex(Refused,'coherent-late-no-promotion'):
     runtime.archived_late_context(self.h,self.parent)
    self.h.docker.call.assert_not_called()

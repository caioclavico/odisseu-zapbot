"""Exact installed manifest scope and CLI dispatch checks, no host mutation."""
import unittest,pathlib,types,sys
from unittest.mock import patch,Mock
from plan_contract import canonical,decode,sha,Refused
import emergency_frozen_entry_v1 as e
import emergency_frozen_phase_v1 as cli
HERE=pathlib.Path(__file__).resolve().parent
def root_flags():
 # Preserve the real interpreter flags consumed by argparse and other stdlib code.
 return types.SimpleNamespace(**{n:getattr(sys.flags,n) for n in dir(sys.flags) if not n.startswith("_") and not callable(getattr(sys.flags,n))}|{"isolated":1,"dont_write_bytecode":True})
class TestEntry(unittest.TestCase):
 def test_exact_actual_previous_manifests_and_source_scope(self):
  normal=(HERE/'test_fixtures/coherent-repair-installed-normal-manifest.json').read_bytes();ind=(HERE/'test_fixtures/coherent-repair-installed-independent-manifest.json').read_bytes();self.assertEqual(sha(normal),'13d1afcff93e03bd262ab22dc5883f506671de9782e0eb350e70f6cbc0722d3f');self.assertEqual(sha(ind),'8e3354e2b421f7cd19cbba135bf8512cb29b609ce8dba28cd435300104972ee5');root=HERE.parents[3]
  def fetch(api,source,path):return (root/path).read_bytes()
  with patch.object(e,'tree_at',return_value='a'*40),patch.object(e,'get_source',side_effect=fetch):
   t,nn,nm,ni,im,wf=e.source_bundle(Mock(),'b'*40,normal,ind)
  self.assertEqual(len(nn),104);self.assertEqual(len(ni),123);self.assertNotIn('independent_recovery_restore_v1.py',nn);self.assertEqual(set(nn)-set(decode(normal)['files']),e.NORMAL_ADD)
  def drift(api,source,path):return b'foreign' if path.endswith('admitted_host_v2.py') else fetch(api,source,path)
  with patch.object(e,'tree_at',return_value='a'*40),patch.object(e,'get_source',side_effect=drift),self.assertRaises(Refused):e.source_bundle(Mock(),'b'*40,normal,ind)
 def dispatch(self,args,method,ret,phase):
  ticket='a'*48;key={'prepared':'preparedReceiptEnvelope','ready':'readyReceiptEnvelope','complete':'completionEnvelope'}[phase];payload=canonical({'ticket':ticket}).decode();receipt=canonical({'payload':payload,'signature':'fixture'}).decode();packet=canonical({'data':canonical({key:receipt}).decode()});response={'state':{'prepared':'prepared-frozen','ready':'root-ready','complete':'github-verified'}[phase],{'prepared':'preparedReceiptSha256','ready':'readyReceiptSha256','complete':'activationCompleteSha256'}[phase]:sha(receipt.encode()),'releaseAuthority':False,'resumeEnvelope':'fixture'}
  flags=root_flags();callback=Mock(return_value=ret if ret is not None else {key:receipt})
  with patch.object(cli.os,'geteuid',return_value=0),patch.object(cli.sys,'flags',flags),patch.object(cli.sys,'argv',['phase',*args]),patch.object(cli,method,callback),patch.object(cli,'emit',return_value=packet) as emit,patch.object(cli,'relay',return_value=response),patch.object(cli,'resume_timers',return_value=True) as resume:
   cli.main();emit.assert_called_once_with(ticket,phase);callback.assert_called_once();self.assertEqual(resume.call_count,1 if phase=='complete' else 0)
 def test_finish_and_relay_exact_positional_dispatch(self):
  self.dispatch(['finish-prepared','b'*64],'finish_prepared',None,'prepared');self.dispatch(['finish-ready','a'*48],'finish_ready',None,'ready')
 def test_no_implicit_physical_replay_in_relay(self):
  t='a'*48;packet=canonical({'data':canonical({'completionEnvelope':'fixture'}).decode()});response={'state':'github-verified','activationCompleteSha256':sha(b'fixture'),'releaseAuthority':False,'resumeEnvelope':'fixture-resume'}
  with patch.object(cli.os,'geteuid',return_value=0),patch.object(cli.sys,'flags',root_flags()),patch.object(cli.sys,'argv',['phase','relay-complete',t]),patch.object(cli,'emit',return_value=packet) as emit,patch.object(cli,'relay',return_value=response),patch.object(cli,'resume_timers',return_value=True) as resume,patch.object(cli,'activate_epoch') as activate:
   cli.main();emit.assert_called_once_with(t,'complete');activate.assert_not_called();resume.assert_called_once_with(t,b'fixture-resume')

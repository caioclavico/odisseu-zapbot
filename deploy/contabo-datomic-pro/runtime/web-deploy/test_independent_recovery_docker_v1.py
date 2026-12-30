"""Opt-in disposable CI Docker topology rehearsal: eight real containers,
persistent synthetic own data and actual stop/start of the same six holders.
Exercises typed owner recovery protocol with real Docker evidence callback.
Does not emulate Datomic, real host source witness, WhatsApp or FixedRestore.
"""
import os,subprocess,tempfile,pathlib,json,uuid,unittest
from test_independent_restore_v1 import RestoreFixture
from test_prior_restore_reconciliation_v2 import verify
from plan_contract import canonical,sha,Refused
import independent_recovery_v1 as r
@unittest.skipUnless(os.getenv('ODISSEU_INDEPENDENT_DOCKER_FIXTURE')=='1','disposable CI Docker fixture only')
class DisposableTopology(unittest.TestCase):
    def test_actual_same_holder_restore_and_wrong_holder_refusal(self):
        self.assertEqual(os.getenv('CI'),'true')
        ids={};prefix='odisseu-fixture-'+uuid.uuid4().hex
        def run(*args):return subprocess.check_output(['docker',*args],stderr=subprocess.STDOUT,timeout=60)
        app=('node','writer','writer-tunnel','peer','peer-tunnel','native-reader');data=('postgres','transactor')
        def inspect(role):return json.loads(run('inspect',ids[role]))[0]
        def snapshot():
            return {n:{'id':inspect(n)['Id'],'image':inspect(n)['Image'],'running':inspect(n)['State']['Running'],'pid':inspect(n)['State']['Pid']} for n in app+data}
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td).resolve();marker=root/'marker';marker.write_bytes(b'synthetic-original\n')
            try:
                image=json.loads(run('image','inspect','busybox:1.36.1'))[0]['Id']
                for n in app+data:
                    ids[n]=run('run','-d','--name',prefix+'-'+n,'--label','odisseu.fixture='+prefix,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--user',str(os.getuid())+':'+str(os.getgid()),'--mount','type=bind,src='+str(root)+',dst=/fixture'+('' if n=='writer' else ',readonly'),image,'sleep','300').decode().strip()
                initial=snapshot();self.assertEqual(len({v['id'] for v in initial.values()}),8)
                for n in app:run('stop','-t','0',ids[n])
                frozen=snapshot();self.assertTrue(all(not frozen[n]['running'] for n in app));self.assertTrue(all(frozen[n]['running'] for n in data))
                f=RestoreFixture();f.setUp();self.addCleanup(f.doCleanups)
                # Wrong holder proof cannot be interpreted as the same physical
                # state. This callback deliberately refuses before any adapter.
                run('start',ids['node']);drift=snapshot();self.assertTrue(drift['node']['running'])
                with self.assertRaises(Refused):f.run_restore(observe=lambda *a:{**f.x.obs,'physicalEvidenceSha256':sha(canonical(snapshot()))})
                self.assertEqual(snapshot(),drift);self.assertFalse(list(f.x.j.path.glob('restore-*-intent.json')))
                run('stop','-t','0',ids['node']);self.assertEqual(snapshot(),frozen);self.assertEqual(marker.read_bytes(),b'synthetic-original\n')
                def same(s):
                    self.assertEqual({n:(v['id'],v['image']) for n,v in s.items()},{n:(v['id'],v['image']) for n,v in frozen.items()})
                    self.assertTrue(all(s[n]['pid']==frozen[n]['pid'] and s[n]['running'] for n in data))
                def observe(*a):
                    now=snapshot();same(now);self.assertEqual(now,frozen);self.assertEqual(marker.read_bytes(),b'synthetic-original\n');return f.x.obs
                def adapter(phase,*args):
                    now=snapshot();same(now)
                    if phase=='readmitted':
                        self.assertEqual(now,frozen)
                    elif phase=='frozen-verified':
                        for n in app:run('start',ids[n])
                        s=snapshot();same(s);self.assertTrue(all(s[n]['running'] for n in app));self.assertEqual(marker.read_bytes(),b'synthetic-original\n')
                    elif phase=='prior-ready':
                        self.assertTrue(all(now[n]['running'] for n in app));run('exec',ids['writer'],'sh','-c','printf synthetic-prior-ready >> /fixture/marker')
                    elif phase=='telemetry-restored':
                        self.assertEqual(marker.read_bytes(),b'synthetic-original\nsynthetic-prior-ready')
                    elif phase=='final':
                        self.assertTrue(all(now[n]['running'] for n in app+data));return f.current,sha(canonical({'holders':now,'releaseAuthority':False}))
                    return f.adapter(phase,*args)
                env=f.run_restore(adapter=adapter,observe=observe);rct=r.signed(env,r.ROOT_PROTOCOL,verify(f.x.x.root));self.assertEqual(rct['state'],'prior-restored-no-release');self.assertFalse(rct['releaseAuthority']);self.assertEqual(len(rct['phaseReceipts']),4)
                before=marker.read_bytes();self.assertEqual(f.run_restore(adapter=lambda *a:self.fail('must not repeat physical action')),env);self.assertEqual(marker.read_bytes(),before)
                print('ACTUAL_DOCKER_SAME_EIGHT_HOLDERS_SYNTHETIC_RECOVERY_PASS',flush=True)
            finally:
                for cid in ids.values():subprocess.run(['docker','rm','-f',cid],check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)

"""Actual ephemeral Linux systemd transient-unit lifecycle (opt-in CI only).
No real controller, Docker, production files, credentials, candidate or release.
"""
import os,pathlib,subprocess,tempfile,time,uuid,unittest
from unittest.mock import patch
import root_node_controls_v2 as r
from plan_contract import Refused,sha

@unittest.skipUnless(os.environ.get('ODISSEU_RUN_SYSTEMD_FIXTURE')=='1','real systemd runner opt-in')
class TransientSystemdIntegration(unittest.TestCase):
    def test_clean_unloaded_service_with_real_invocation_and_journal(self):
        self.exercise(0,True)
    def test_failed_unloaded_service_without_fenced_marker_refuses(self):
        self.exercise(3,False)
    def exercise(self,exit_code,accepted):
        self.assertEqual(os.geteuid(),0)
        self.assertEqual(pathlib.Path('/proc/1/comm').read_text().strip(),'systemd')
        unit='odisseu-ci-transient-'+uuid.uuid4().hex+'.service'
        with tempfile.TemporaryDirectory(prefix='odisseu-systemd-fixture-') as tmp:
            root=pathlib.Path(tmp);gate=root/'finish'
            script=root/'fixture.py'
            script.write_text('import os,time,pathlib,sys\n'
                'p=pathlib.Path(sys.argv[1])\n'
                'end=time.monotonic()+45\n'
                'while not p.exists() and time.monotonic()<end: time.sleep(.05)\n'
                'assert p.exists()\n'
                +"print('STEADY_CONTROLLER_FENCED_NO_RELEASE',flush=True)\n"
                +f'raise SystemExit({exit_code})\n')
            body=script.read_bytes()
            def cmd(args,timeout=15):
                return subprocess.check_output(args,stderr=subprocess.DEVNULL,timeout=timeout)
            def fields():
                return r.parse_systemd(cmd(['/usr/bin/systemctl','show',unit,'--all','-p','LoadState','-p','ActiveState',
                   '-p','SubState','-p','MainPID','-p','Result','-p','ExecStart','-p','InvocationID','-p','ExecMainStatus','-p','ExecMainCode']))
            def wait(predicate,seconds=20):
                deadline=time.monotonic()+seconds
                while time.monotonic()<deadline:
                    x=fields()
                    if predicate(x):return x
                    time.sleep(.1)
                self.fail('transient-fixture-state-timeout')
            try:
                cmd(['/usr/bin/systemd-run','--quiet','--collect','--unit='+unit,
                    '--property=Type=exec','--property=User=root','--property=StandardOutput=journal',
                    '/usr/bin/python3','-I','-B',str(script),str(gate)])
                f=wait(lambda x:x.get('ActiveState')=='active' and x.get('MainPID','0') not in ('','0'))
                pid=int(f['MainPID']);ticks=r.proc_start_ticks(pid)
                self.assertGreater(ticks,0)
                self.assertIn('/usr/bin/python3 -I -B '+str(script)+' '+str(gate),f['ExecStart'])
                self.assertRegex(f['InvocationID'],r'^[a-f0-9]{32}$')
                pins=r.HostPins('1'*64,'2'*64,'3'*64,'4'*64,'release-'+'5'*64,sha(body),'6'*64,'7'*64,'8'*64)
                binding={'controllerPid':pid,'invocationId':f['InvocationID'],'startTicks':ticks,'observedAtUs':time.time_ns()//1000,'controllerSha256':pins.controller_sha,
                    'execStartSha256':sha(('/usr/bin/python3 -I -B /opt/odisseu-contabo-production/cutover/'+pins.stage+'/controller.py').encode())}
                gate.touch()
                post=wait(lambda x:x.get('LoadState')=='not-found' and x.get('ActiveState')=='inactive')
                self.assertFalse(post.get('ExecStart'));self.assertIsNone(r.proc_start_ticks(pid))
                # No data, signer, or real holder is available in this fixture.
                # Real systemd/journal/proc are exercised; only pinned code
                # bytes and writer Docker inspection are replaced by fixtures.
                op=object.__new__(r.LinuxOps);op.pins=pins;op.writer_id='9'*64;op.run=cmd
                op.writer_service_state=lambda:{'writerPid':0,'writerId':op.writer_id,'writerRunning':False}
                # Ensure journal delivery has settled before checking it.
                cmd(['/usr/bin/journalctl','--sync'])
                with patch.object(r,'UNIT',unit),patch.object(r,'read_exact',return_value=body):
                    if accepted:
                        result=op.revocation_service(binding)
                        self.assertEqual(result['state'],'inactive')
                        self.assertRegex(result['stopEvidenceSha256'],r'^[a-f0-9]{64}$')
                        # The new incident-maintenance adapter must consume
                        # the genuine collected invocation proof, not the
                        # vanished systemd properties. Physical holders are
                        # synthetic; real service/journal/proc are unchanged.
                        from types import SimpleNamespace
                        import guarded_runtime_adapter_v1 as maintenance
                        from candidate_builder import exclusive
                        from plan_contract import canonical
                        f=object.__new__(maintenance.FixedRuntime)
                        f.a=root/'incident';f.a.mkdir(mode=0o700);(f.a/'drain').mkdir(mode=0o700)
                        exclusive(f.a/'drain'/'intent.json',canonical({'controllerBinding':binding}));f.original_stage=root/'archived-stage';f.original_stage.mkdir(mode=0o700);exclusive(f.original_stage/'REVOKED',b'authorized root lifecycle maintenance\n')
                        f.original_claim={'fixture':'exact claim'};f.prior={'fixture':'identity'};f.app={'writer':op.writer_id};f.x={'fixture':'frozen'};f.quiet=lambda:True;f.g=SimpleNamespace(pins=pins);f.ops=op;f.drain_data={'controllerStopEvidenceSha256':result['stopEvidenceSha256']}
                        f.h=SimpleNamespace(c=SimpleNamespace(read_root_claim=lambda:f.original_claim),verify_frozen=lambda x:f.app,marker_frozen=lambda:True,node_quiescent=lambda:True,source=lambda x:{'status':'fixture-source-retired'})
                        with patch.object(maintenance,'ROOT',root):
                            v=f.frozen_view();self.assertTrue(v['controllerInactive']);self.assertTrue(v['writerFrozen']);self.assertFalse(v['releaseAuthority'])
                            f.drain_data={'controllerStopEvidenceSha256':'0'*64}
                            with self.assertRaisesRegex(Refused,'guarded-runtime-frozen-state'):f.frozen_view()
                        print('ACTUAL_SYSTEMD_RUNTIME_INCIDENT_STOP_EVIDENCE_PASS',flush=True)
                    else:
                        with self.assertRaisesRegex(Refused,'host-stop-manager-failed|host-stop-unit-not-clean'):op.revocation_service(binding)
                print('ACTUAL_SYSTEMD_TRANSIENT_UNIT_UNLOADED',accepted,flush=True)
            finally:
                # Strictly this unique ephemeral fixture, never production.
                subprocess.run(['/usr/bin/systemctl','stop',unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
                subprocess.run(['/usr/bin/systemctl','reset-failed',unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)

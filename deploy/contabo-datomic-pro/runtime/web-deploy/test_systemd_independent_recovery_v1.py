"""Linux CI opt-in: actual independent transient recovery service remains
usable with normal fixture timer stopped. No production services/volumes.
"""
import os,pathlib,subprocess,tempfile,uuid,unittest

@unittest.skipUnless(os.environ.get('ODISSEU_RUN_SYSTEMD_FIXTURE')=='1','real systemd runner opt-in')
class IndependentSystemdRecovery(unittest.TestCase):
    def test_diagnose_and_resend_while_normal_timer_stopped(self):
        self.assertEqual(os.geteuid(),0)
        self.assertEqual(pathlib.Path('/proc/1/comm').read_text().strip(),'systemd')
        prefix='odisseu-ci-independent-'+uuid.uuid4().hex
        normal=prefix+'-normal'
        def run(args,timeout=30):
            result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
            if result.returncode: self.fail(result.stdout.decode('utf-8','replace')[-12000:])
            return result.stdout
        def state(unit):
            return run(['/usr/bin/systemctl','show',unit,'--property=ActiveState','--value']).decode().strip()
        # The normal timer must never execute its fixture: delay ten minutes,
        # stop before recovery fixture; independent root transient runs with
        # actual systemd process ownership and isolated Python.
        try:
            run(['/usr/bin/systemd-run','--quiet','--unit='+normal,'--on-active=10m','/usr/bin/false'])
            self.assertEqual(state(normal+'.timer'),'active')
            run(['/usr/bin/systemctl','stop',normal+'.timer'])
            self.assertEqual(state(normal+'.timer'),'inactive')
            source=pathlib.Path(__file__).resolve().parent
            name=prefix+'-recovery.service'
            script="import sys,unittest;sys.path.insert(0,sys.argv[1]);sys.argv=['fixture','test_independent_recovery_machine_v1.TransportFixture','test_independent_restore_v1.RestoreFixture','test_independent_recovery_web_v1.WebCycle','test_normal_prior_restore_v4.NormalPriorRecovery','test_normal_prior_restore_v4.NormalPriorArchive','test_recovery_bootstrap_v4.HealthyBootstrap','test_recovery_bootstrap_installer_v4.InertIdentity','test_healthy_checkpoint_v5.HealthyCheckpoint','test_independent_healthy_checkpoint_v5.CheckpointWeb','test_independent_recovery_unclaimed_v1.OrdinaryExpiry','test_independent_epoch_journal_v1.IndependentEpoch','test_independent_recovery_reconcile_v1.ReconcileFixture','test_independent_transition_heartbeat_v1.TransitionHeartbeat','test_recovery_bootstrap_phase_v4.BootstrapRelay'];unittest.main(module=None)"
            out=run(['/usr/bin/systemd-run','--pipe','--wait','--collect','--unit='+name,
                '--property=Type=exec','--property=User=root','--property=NoNewPrivileges=yes','--property=ProtectSystem=strict','--property=PrivateTmp=yes',
                '/usr/bin/python3','-I','-B','-c',script,str(source)],timeout=120)
            self.assertIn(b'Ran 33 tests',out);self.assertIn(b'OK',out)
            self.assertEqual(state(normal+'.timer'),'inactive')
            print('ACTUAL_INDEPENDENT_RECOVERY_WITH_NORMAL_TIMER_STOPPED_PASS',flush=True)
        finally:
            for unit in (normal+'.timer',normal+'.service',prefix+'-recovery.service'):
                subprocess.run(['/usr/bin/systemctl','stop',unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)

    def test_static_executor_timer_target_and_empty_override_fields(self):
        # The real installer uses static units, unlike the transient old
        # controller. Verify actual systemd property shape before relying
        # on explicit no-override/target guards.
        self.assertEqual(os.geteuid(),0)
        prefix='odisseu-ci-static-'+uuid.uuid4().hex;root=pathlib.Path('/run/systemd/system')
        service=root/(prefix+'.service');timer=root/(prefix+'.timer');drop=root/(service.name+'.d');override=drop/'override.conf'
        def run(*args):return subprocess.check_output(['/usr/bin/systemctl',*args],stderr=subprocess.STDOUT,timeout=30)
        try:
            service.write_text('[Unit]\nDescription=Synthetic never-started service\n[Service]\nType=oneshot\nUser=root\nExecStart=/usr/bin/python3 -I -B /tmp/nonexistent-fixture.py root\n')
            timer.write_text('[Unit]\nDescription=Synthetic never-started timer\n[Timer]\nOnActiveSec=10m\nUnit='+service.name+'\n')
            service.chmod(0o644);timer.chmod(0o644);run('daemon-reload')
            from systemd_executor_guard_v1 import static_unit
            s=static_unit(service.name,service)
            self.assertEqual(s['ExecStartPre'],s['ExecStartPost']);self.assertEqual(s['ExecStartPre'],'');self.assertEqual(s['DropInPaths'],'');self.assertEqual(s['User'],'root');self.assertEqual(s['ActiveState'],'inactive');self.assertEqual(s['MainPID'],'0')
            self.assertIn('argv[]=/usr/bin/python3 -I -B /tmp/nonexistent-fixture.py root ;',s['ExecStart'])
            t=static_unit(timer.name,timer);self.assertEqual(t['Unit'],service.name);self.assertEqual(t['DropInPaths'],'');self.assertEqual(t['ActiveState'],'inactive')
            from plan_contract import Refused
            # Exact single loaded fragment must reject an extra command and a
            # loaded drop-in, not treat absent show properties as safe.
            with service.open('a') as f:f.write('ExecStartPre=/usr/bin/false\n')
            run('daemon-reload')
            with self.assertRaisesRegex(Refused,'executor-service-extra-command'):static_unit(service.name,service)
            drop.mkdir();override.write_text('[Service]\nNice=10\n');run('daemon-reload')
            with self.assertRaisesRegex(Refused,'executor-unit-drop-ins'):static_unit(service.name,service)
            print('ACTUAL_STATIC_EXECUTOR_TARGET_AND_OVERRIDE_FIELDS_PASS',flush=True)
        finally:
            if override.exists():override.unlink()
            if drop.exists():drop.rmdir()
            for f in (timer,service):
                if f.exists():f.unlink()
            run('daemon-reload')

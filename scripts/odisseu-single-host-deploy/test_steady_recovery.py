import os, pathlib, signal, subprocess, sys, tempfile, time, unittest
from contract import digest
from journal import read
from steady_recovery import Recovery, enrollment, SCOPE

class LabProcess:
    """Real disposable process death, no network, no WhatsApp."""
    def __init__(self):
        self.proc=None; self.count=0; self.writer='open'; self.node='open'
        self.image=digest('prior');self.storage=digest('same-db');self.exclusive=True;self.oom=False
        self.interrupt=False;self.bad_health=False;self.start()
    def start(self):
        self.proc=subprocess.Popen([sys.executable,'-c','import time; time.sleep(180)'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.count+=1; self.start_stamp=digest([self.proc.pid,time.monotonic_ns()]); self.node='open'
    def crash(self):
        self.proc.kill();self.proc.wait(timeout=5)
    def observe(self):
        rc=self.proc.poll()
        return dict(scope=SCOPE,nodeId=digest('holder'),imageSha=self.image,storageSha=self.storage,bootSha=digest('boot'),startSha=self.start_stamp,finishedSha=digest([self.start_stamp,rc]),running=rc is None,exitCode=0 if rc is None else 128-rc if rc<0 else rc,oom=self.oom,writerPhase=self.writer,nodePhase=self.node if rc is None else 'absent',exclusive=self.exclusive,whatsappReady=False)
    def freeze(self):
        assert self.proc.poll() is not None
        self.writer='frozen'
    def restart(self):
        assert self.writer=='frozen' and self.proc.poll() is not None
        self.start()
        if self.interrupt:raise SystemExit('synthetic coordinator interruption')
    def verify_frozen(self):
        if self.bad_health:raise ValueError('fixture-never-ready')
        self.node='quiescent'
    def resume(self):
        assert self.writer=='frozen' and self.node=='quiescent'
        self.writer=self.node='open'
    def verify_open(self):assert self.proc.poll() is None and self.writer==self.node=='open'
    def preserve_safe(self):
        if self.proc.poll() is None:self.crash()
        self.writer='frozen'
        return self.proc.poll() is not None
    def close(self):
        if self.proc.poll() is None:self.crash()

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=pathlib.Path(self.tmp.name).resolve();self.j=self.root/'incident';self.deploy=self.root/'deploy'
        self.j.mkdir(mode=0o700);self.deploy.mkdir(mode=0o700)
        self.b=LabProcess();self.pin=enrollment(self.b.observe());self.b.crash()
    def tearDown(self): self.b.close(); self.tmp.cleanup()
    def engine(self,**kw):return Recovery(self.j,self.deploy,self.b,self.pin,**kw)
    def test_recovery_and_no_replay(self):
        self.assertEqual(self.engine().run(),'recovered')
        self.assertEqual(self.b.count,2)
        self.assertEqual(self.engine().run(),'recovered')
        self.assertEqual(self.b.count,2)
        self.assertEqual(read(self.j/'detected.json')['exitCode'],137)
        self.assertFalse(read(self.j/'complete.json')['whatsappReady'])
    def test_crash_after_effect_reconciles_same_pid(self):
        self.b.interrupt=True
        with self.assertRaises(SystemExit):self.engine().run()
        actual=self.b.proc.pid
        self.assertEqual(self.engine().run(),'recovered')
        self.assertEqual(self.b.proc.pid,actual)
        self.assertEqual(self.b.count,2)
    def test_second_death_refuses_no_replay(self):
        self.assertEqual(self.engine().run(),'recovered');self.b.crash()
        with self.assertRaises(ValueError):self.engine().run()
        self.assertEqual(self.b.count,2)
    def test_bad_health_leaves_frozen(self):
        self.b.bad_health=True
        self.assertEqual(self.engine().run(),'refused')
        self.assertEqual(self.b.count,2);self.assertIsNotNone(self.b.proc.poll())
        self.assertEqual(self.b.writer,'frozen')
        d=read(self.j/'refused.json');self.assertEqual(d['reason'],'fixture-never-ready')
        self.assertEqual(self.engine().run(),'refused');self.assertEqual(self.b.count,2)
    def test_changed_image_never_restarts(self):
        self.b.image=digest('wrong')
        self.assertEqual(self.engine().run(),'refused')
        self.assertEqual(self.b.count,1)
    def test_oom_never_restarts(self):
        self.b.oom=True
        self.assertEqual(self.engine().run(),'refused');self.assertEqual(self.b.count,1)
    def test_duplicate_holder_refuses(self):
        self.b.exclusive=False
        self.assertEqual(self.engine().run(),'refused');self.assertEqual(self.b.count,1)
    def test_lost_pre_effect_intent_no_replay(self):
        original=self.b.restart
        self.b.restart=lambda: (_ for _ in ()).throw(SystemExit('before effect'))
        with self.assertRaises(SystemExit):self.engine().run()
        self.b.restart=original
        self.assertEqual(self.engine().run(),'refused')
        self.assertEqual(self.b.count,1);self.assertEqual(self.b.writer,'frozen')
    def test_deadline_not_extended(self):
        times=iter((1,120000000001))
        self.assertEqual(self.engine(clock=lambda:next(times)).run(),'refused')
        self.assertEqual(self.b.count,1)

if __name__=='__main__':unittest.main()

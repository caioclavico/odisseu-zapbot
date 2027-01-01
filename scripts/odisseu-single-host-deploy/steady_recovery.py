"""Disposable lab-only steady-state recovery, not deployment or live authority.

One supervised restart of the *same* enrolled container/image and current DB.
No backup overwrite, candidate, second transport, or unbounded restart loop.
The adapter must independently observe the exact holder and writer state.
"""
import fcntl, os, pathlib, stat, time
from contract import require, match, HEX, digest
from journal import private_dir, put, read
from orchestrator import safe_reason

SCOPE='synthetic-isolated-steady-recovery-v1'
PIN_KEYS=('nodeId','imageSha','storageSha','bootSha')
SNAP_KEYS=set(PIN_KEYS)|{'scope','startSha','finishedSha','running','exitCode','oom','writerPhase','nodePhase','exclusive','whatsappReady'}
PHASES=('detected','frozen','restart-intent','restarted','verified','resume-intent','complete')

def snapshot(s):
    require(type(s) is dict and set(s)==SNAP_KEYS and s['scope']==SCOPE,'steady-lab-snapshot')
    require(all(match(s[k],HEX) for k in (*PIN_KEYS,'startSha','finishedSha')),'steady-lab-identity')
    require(type(s['running']) is bool and type(s['oom']) is bool and type(s['exitCode']) is int and 0<=s['exitCode']<=255,'steady-lab-exit')
    require(s['whatsappReady'] is False and s['exclusive'] is True,'steady-lab-no-duplicate-transport')
    require(s['writerPhase'] in ('open','quiescent','frozen') and s['nodePhase'] in ('open','quiescent','starting','absent'),'steady-lab-phase')
    require((s['nodePhase']=='absent') != s['running'],'steady-lab-process-phase')
    return s

def enrollment(s):
    s=snapshot(s)
    require(s['running'] and s['writerPhase']==s['nodePhase']=='open' and not s['oom'],'steady-lab-enroll-ready')
    return {**{k:s[k] for k in PIN_KEYS},'scope':SCOPE,'startSha':s['startSha']}

class Recovery:
    def __init__(self, directory, deploy_directory, adapter, enrolled, *, timeout=120, clock=time.monotonic_ns):
        self.path=pathlib.Path(directory); self.deploy=pathlib.Path(deploy_directory)
        self.adapter=adapter;self.enrolled=enrolled;self.clock=clock
        require(type(timeout) is int and 1<=timeout<=120,'steady-lab-budget')
        self.timeout=timeout
        require(set(enrolled)==set(PIN_KEYS)|{'scope','startSha'} and enrolled['scope']==SCOPE and all(match(enrolled[k],HEX) for k in (*PIN_KEYS,'startSha')),'steady-lab-enrollment')
    def observe(self):
        s=snapshot(self.adapter.observe())
        require(all(s[k]==self.enrolled[k] for k in PIN_KEYS) and not s['oom'],'steady-lab-pins-or-oom')
        return s
    def record(self,name,**v):
        put(self.path/(name+'.json'),{'scope':SCOPE,'enrollmentSha256':digest(self.enrolled),'phase':name,**v})
    def previous(self,name):
        x=self.path/(name+'.json')
        if not x.exists():return None
        r=read(x);require(r.get('scope')==SCOPE and r.get('phase')==name and r.get('enrollmentSha256')==digest(self.enrolled),'steady-lab-journal')
        return r
    def budget(self,start):
        require(self.clock()<start['deadlineNs'],'steady-lab-deadline')
    def run(self):
        private_dir(self.path);private_dir(self.deploy)
        lock=os.open(self.deploy/'deploy.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            st=os.fstat(lock)
            require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1,'steady-lab-lock')
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return self._run()
        finally:os.close(lock)
    def _run(self):
        # Explicit terminal readback; never treats a historical ready receipt as
        # current health and never retries a new incident under an old decision.
        if self.previous('refused'):return 'refused'
        completed=self.previous('complete')
        if completed:
            s=self.observe()
            require(s['running'] and s['startSha']==completed['startSha'] and s['writerPhase']==s['nodePhase']=='open','steady-lab-terminal-no-repeat')
            self.adapter.verify_open()
            return 'recovered'
        stage='detected'
        try:
            old=self.previous('detected')
            if old is None:
                s=self.observe()
                require(not s['running'] and s['startSha']==self.enrolled['startSha'] and s['exitCode'] in (2,137),'steady-lab-exact-exit')
                # Cause is observed, never inferred from code 2. No raw logs.
                self.record('detected',role='node',reason='process-exited',exitCode=s['exitCode'],oom=False,finishedSha=s['finishedSha'],deadlineNs=self.clock()+self.timeout*10**9)
                old=self.previous('detected')
            require(old['role']=='node' and old['exitCode'] in (2,137) and old['oom'] is False and match(old['finishedSha'],HEX),'steady-lab-detected-evidence')
            self.budget(old)
            stage='frozen'
            if self.previous('frozen') is None:
                s=self.observe()
                require(not s['running'] and s['startSha']==self.enrolled['startSha'] and s['finishedSha']==old['finishedSha'],'steady-lab-prior-not-stopped')
                self.adapter.freeze()
                s=self.observe();require(s['writerPhase']=='frozen' and not s['running'],'steady-lab-freeze-readback')
                self.record('frozen',writerPhase='frozen')
            self.budget(old);stage='restart-intent'
            intent=self.previous('restart-intent')
            if intent is None:
                s=self.observe();require(not s['running'] and s['writerPhase']=='frozen' and s['startSha']==self.enrolled['startSha'] and s['finishedSha']==old['finishedSha'],'steady-lab-restart-precondition')
                self.record('restart-intent',nodeId=s['nodeId'],imageSha=s['imageSha'])
                # One effect only. A lost receipt is reconciled from a new
                # incarnation of the same container, never another start.
                self.adapter.restart()
            stage='restarted';self.budget(old)
            s=self.observe()
            require(s['running'] and s['startSha']!=self.enrolled['startSha'],'steady-lab-restart-ambiguous-no-replay')
            r=self.previous('restarted')
            if r is None:
                require(s['writerPhase']=='frozen','steady-lab-restart-writer-open')
                self.record('restarted',startSha=s['startSha'])
            else:require(r['startSha']==s['startSha'],'steady-lab-restart-incarnation')
            stage='verified';self.budget(old)
            if self.previous('verified') is None:
                require(s['writerPhase']=='frozen','steady-lab-verify-frozen')
                self.adapter.verify_frozen()
                s=self.observe();require(s['running'] and s['writerPhase']=='frozen' and s['nodePhase']=='quiescent','steady-lab-ready-frozen')
                self.record('verified',httpOnlyReady=True,whatsappReady=False)
            stage='resume-intent';self.budget(old)
            if self.previous('resume-intent') is None:
                s=self.observe();require(s['running'] and s['writerPhase']=='frozen' and s['nodePhase']=='quiescent','steady-lab-resume-precondition')
                self.record('resume-intent',startSha=s['startSha'])
                self.adapter.resume()
            stage='complete';self.budget(old);s=self.observe()
            require(s['running'] and s['writerPhase']==s['nodePhase']=='open' and s['startSha']==self.previous('restarted')['startSha'],'steady-lab-resume-ambiguous-no-replay')
            self.adapter.verify_open()
            self.budget(old);self.record('complete',startSha=s['startSha'],httpOnlyReady=True,whatsappReady=False)
            return 'recovered'
        except Exception as e:
            # Do not reapply an uncertain effect or make up a successful fence.
            # Lab adapter attempts safe isolation; outcome records if verified.
            safe=False
            try:safe=self.adapter.preserve_safe() is True
            except Exception:pass
            self.record('refused',failedPhase=stage,reason=safe_reason(e),safeStateVerified=safe)
            return 'refused'

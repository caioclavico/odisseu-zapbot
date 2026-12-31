"""One local prior-only operation, distinct from historical Site START.

The owner must approve the exact new plan SHA. Operations with an existing
journal never execute effects again. A terminal local READY is not a Site or
candidate release receipt. No production adapter is invoked on import.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import time

PHASES=('checkpoint','archive-consumed-attempt','start-frozen','release-prior','verify-ready','telemetry')
EVENTS={'approved','intent','complete','refused','ready'}


def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()


def digest(v):
    return hashlib.sha256(canonical(v)).hexdigest()


def must(ok,reason):
    if not ok:raise ValueError(reason)


def sync(directory):
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def exclusive(path,data,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f:
        os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
    sync(Path(path).parent)


class TransactionLog:
    """Exclusive single-operation log; partial history is preserved, not replayed."""
    def __init__(self,parent,plan_hash):
        self.parent=Path(parent)
        s=self.parent.lstat()
        must(self.parent.resolve()==self.parent and stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,'transaction-parent')
        self.lock=os.open(self.parent/'prior-recovery.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            s=os.fstat(self.lock);must(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'transaction-lock')
            fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.directory=self.parent/('prior-only-'+plan_hash)
            # A previous intent is never recycled even if the phase failed.
            must(not os.path.lexists(self.directory),'transaction-already-attempted-preserved')
            self.directory.mkdir(mode=0o700);sync(self.parent)
            self.fd=os.open(self.directory/'events.jsonl',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_APPEND|os.O_NOFOLLOW,0o600);sync(self.directory)
            self.seq=0
        except BaseException:
            os.close(self.lock);raise
    def append(self,event,phase,evidence=None):
        must(event in EVENTS and phase in ('operation',*PHASES),'transaction-event')
        self.seq+=1;row={'seq':self.seq,'event':event,'phase':phase,'at':int(time.time())}
        if evidence is not None:
            must(type(evidence)is str and len(evidence)==64 and all(c in '0123456789abcdef' for c in evidence),'transaction-evidence')
            row['evidenceSha256']=evidence
        raw=canonical(row)+b'\n';must(os.write(self.fd,raw)==len(raw),'transaction-log-write');os.fsync(self.fd)
    def close(self):
        os.close(self.fd);os.close(self.lock)
    def __enter__(self):return self
    def __exit__(self,*_):self.close()


def execute(parent,plan,approved_sha,backend):
    """The adapter supplies actual postconditions, not optimistic callbacks.

    Approval is local owner intent for this exact plan only. The production
    adapter additionally authenticates stage receipts and holds both existing
    release locks throughout. This cannot make an old Site ticket successful.
    """
    plan_hash=digest(plan)
    must(approved_sha==plan_hash,'transaction-exact-owner-plan')
    with backend.exclusive_authority():
        must(backend.observe_plan()==plan,'transaction-fresh-plan')
        with TransactionLog(parent,plan_hash) as log:
            exclusive(log.directory/'approved-plan.json',canonical(plan))
            log.append('approved','operation',plan_hash)
            for phase in PHASES:
                log.append('intent',phase)
                try:
                    # A phase supplies a canonical evidence object only after
                    # verifying the actual postcondition, not a mere exit code.
                    evidence=backend.perform(phase,log.directory)
                    must(type(evidence)is dict and evidence.get('phase')==phase and evidence.get('verified') is True and evidence.get('candidateReleaseAuthority') is False,'transaction-postcondition')
                    raw=canonical(evidence);exclusive(log.directory/(phase+'.json'),raw)
                    log.append('complete',phase,hashlib.sha256(raw).hexdigest())
                except BaseException:
                    # No implicit retry or speculative compensation. The
                    # adapter is allowed to fail-stop only exact known holders.
                    log.append('refused',phase)
                    backend.fail_closed(phase,log.directory)
                    raise
            # READY is a new local physical observation, not a historical ACK.
            log.append('ready','operation',plan_hash)
            return log.directory

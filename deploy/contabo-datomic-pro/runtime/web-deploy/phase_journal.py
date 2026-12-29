"""Durable single-flight Contabo publication state; no operation is executed here.

The local coordinator must hold this lock during all phases, record each intent
BEFORE performing a side effect, and record the exact independently validated
receipt afterward. A crash or failure leaves the active journal in place;
only explicit, separately proved reconciliation may clear it. No remote retry.
"""
import fcntl
import hashlib
import os
import pathlib
import re
import stat
import tempfile
from contextlib import contextmanager
from plan_contract import Admission,Refused,canonical,decode,require,matches,HEX64,TICKET

PHASES=('preflight','backup_verified','writer_drained','checkpoint_verified','candidate_readmitted','frozen_verified','release_attempted','whatsapp_ready','telemetry_restored','completed')

class Journal:
 def __init__(self,path,owner_uid=0):
  self.path=pathlib.Path(path);self.owner_uid=owner_uid;d=self.path.lstat()
  require(self.path.resolve()==self.path and stat.S_ISDIR(d.st_mode) and d.st_uid==owner_uid and stat.S_IMODE(d.st_mode)==0o700,'journal-directory')
  self.locked=False

 @contextmanager
 def lock(self):
  require(not self.locked,'already-locked');p=self.path/'lock';fd=os.open(p,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
  try:
   s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==self.owner_uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'journal-lock-metadata')
   try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
   except BlockingIOError:raise Refused('deployment-busy') from None
   self.locked=True;yield self
  finally:self.locked=False;os.close(fd)

 def _checked(self,name):
  require('/' not in name and name not in ('.','..'),'journal-name');p=self.path/name;s=p.lstat()
  require(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==self.owner_uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'journal-file-metadata');return decode(p.read_bytes(),65536)

 def _syncdir(self):
  fd=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY)
  try:os.fsync(fd)
  finally:os.close(fd)

 def _write(self,name,data,exclusive=False):
  require(self.locked,'lock-required');raw=canonical(data);p=self.path/name
  if exclusive:
   fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
   with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
  else:
   self._checked(name)
   fd,tmp=tempfile.mkstemp(prefix='.journal-',dir=self.path)
   try:
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.replace(tmp,p)
   finally:
    if os.path.exists(tmp):os.unlink(tmp)
  self._syncdir()

 def claim(self,admission,now):
  require(self.locked and isinstance(admission,Admission) and matches(TICKET,admission.ticket) and matches(HEX64,admission.plan_sha) and type(now) is int and now<admission.expires_at,'claim-invalid');require(not os.path.lexists(self.path/'active.json') and not os.path.lexists(self.path/(admission.ticket+'.json')),'already-claimed-or-busy')
  state={'ticket':admission.ticket,'planSha256':admission.plan_sha,'sourceSha':admission.revision,'version':admission.version,'announcement':admission.announcement_mode,'claimedAt':now,'phase':'claimed','state':'complete','receipts':[]}
  # A crash after the exclusive marker but before active.json leaves an orphan
  # ticket, which is intentionally NOT reusable.
  self._write(admission.ticket+'.json',state,exclusive=True);self._write('active.json',state,exclusive=True);return state

 def begin(self,phase):
  require(self.locked and phase in PHASES,'phase-invalid');s=self._checked('active.json');require(s['state']=='complete' and s['phase']!='completed','unresolved-intent-or-failure')
  previous='claimed' if phase==PHASES[0] else PHASES[PHASES.index(phase)-1]
  require(s['phase']==previous,'phase-out-of-order');s.update(phase=phase,state='in-progress');self._write('active.json',s);return s

 def finish(self,phase,receipt_sha):
  require(self.locked and matches(HEX64,receipt_sha),'receipt-invalid');s=self._checked('active.json');require(s['state']=='in-progress' and s['phase']==phase,'intent-mismatch');s['receipts'].append({'phase':phase,'sha256':receipt_sha});s['state']='complete';self._write('active.json',s);return s

 def fail_preserved(self,reason):
  require(self.locked and type(reason) is str and re.fullmatch('[a-z0-9-]{1,80}',reason) is not None,'failure-invalid');s=self._checked('active.json');require(not (s['phase']=='completed' and s['state']=='complete') and s['state'] in ('in-progress','complete'),'already-terminal');s.update(state='failed-preserved',reason=reason);self._write('active.json',s);return s

 def close_success(self):
  require(self.locked,'lock-required');s=self._checked('active.json');require(s['phase']=='completed' and s['state']=='complete' and len(s['receipts'])==len(PHASES),'not-complete');self._write(s['ticket']+'-complete.json',s,exclusive=True);os.unlink(self.path/'active.json');self._syncdir();return hashlib.sha256(canonical(s)).hexdigest()

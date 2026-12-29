"""Root-owned sealed phase adapter. No network or remote command selection.

A future local admission installer must provision and independently verify the
exact phase implementations, backups, rollback and executable runtime state.
This module does not install itself or grant any new authority.
"""
import hashlib, os, pathlib, stat, subprocess, sys, time
from dataclasses import dataclass
from plan_contract import Admission, HEX64, Refused, canonical, decode, fields, matches, require, sha
from coordinator import Coordinator, LocalAdapters
from phase_journal import PHASES, Journal

GUARD='fresh_release_guard'
SCRIPTS=PHASES+(GUARD,)
MANIFEST_FIELDS=frozenset(('planSha256','scripts'))
RECEIPT_FIELDS=frozenset(('ticket','planSha256','phase','status','proofSha256'))
MAX_SCRIPT=1024*1024
MAX_RECEIPT=8192

@dataclass(frozen=True)
class SealedLocal:
    root:pathlib.Path
    owner_uid:int=0
    def __post_init__(self):
        p=self.root
        require(p.is_absolute() and p.resolve()==p,'sealed-root-path')
        s=p.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==self.owner_uid and stat.S_IMODE(s.st_mode)==0o700,'sealed-root-metadata')
    def read(self,p,max_bytes=MAX_RECEIPT):
        require(p.parent in (self.root,self.root/'phases',self.root/'receipts',self.root/'proofs'),'sealed-path')
        d=p.parent.lstat()
        require(p.parent.resolve()==p.parent and stat.S_ISDIR(d.st_mode) and d.st_uid==self.owner_uid and stat.S_IMODE(d.st_mode)==0o700,'sealed-parent')
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            s=os.fstat(fd)
            require(stat.S_ISREG(s.st_mode) and s.st_uid==self.owner_uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode) in (0o400,0o600) and 0<s.st_size<=max_bytes,'sealed-file-metadata')
            with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(max_bytes+1)
            require(len(raw)==s.st_size and len(raw)<=max_bytes,'sealed-read-size')
            return raw
        finally:os.close(fd)
    def manifest(self,expected_manifest_sha,admission):
        raw=self.read(self.root/'phase-manifest.json')
        require(matches(HEX64,expected_manifest_sha) and sha(raw)==expected_manifest_sha,'sealed-manifest-pin')
        m=decode(raw)
        require(fields(m,MANIFEST_FIELDS) and m['planSha256']==admission.plan_sha and type(m['scripts']) is dict and set(m['scripts'])==set(SCRIPTS),'sealed-manifest-shape')
        require(all(matches(HEX64,v) for v in m['scripts'].values()),'sealed-script-pin')
        return m
    def run_phase(self,admission,manifest_sha,phase,runner=subprocess.run):
        require(type(admission) is Admission and phase in SCRIPTS,'sealed-phase')
        m=self.manifest(manifest_sha,admission)
        raw=self.read(self.root/'phases'/(phase+'.py'),MAX_SCRIPT)
        require(sha(raw)==m['scripts'][phase],'sealed-script-changed')
        # Run the exact checked bytes through stdin, never a remote-selected path
        # or shell. Root-owned script chooses its fixed local operation.
        receipt=self.root/'receipts'/(admission.ticket+'-'+phase+'.json')
        artifact=self.root/'proofs'/(admission.ticket+'-'+phase+'.json')
        require(not os.path.lexists(receipt) and not os.path.lexists(artifact),'sealed-receipt-exists')
        reply=runner(['/usr/bin/python3','-I','-B','-',admission.ticket,admission.plan_sha],input=raw,
                     env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'},cwd=str(self.root),
                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=900,check=False)
        require(reply.returncode==0,'sealed-phase-failed')
        proof=self.read(receipt)
        record=decode(proof)
        require(fields(record,RECEIPT_FIELDS) and (record['ticket'],record['planSha256'],record['phase'],record['status'])==(admission.ticket,admission.plan_sha,phase,'verified') and matches(HEX64,record['proofSha256']),'sealed-receipt-mismatch')
        artifact_raw=self.read(artifact,MAX_SCRIPT)
        require(sha(artifact_raw)==record['proofSha256'],'sealed-proof-digest')
        return sha(proof)
    def adapters(self,manifest_sha,runner=subprocess.run):
        def callback(phase):
            return lambda a:self.run_phase(a,manifest_sha,phase,runner)
        # Guard receipt is also produced once, before release; ambiguity refuses.
        return LocalAdapters(**{phase:callback(phase) for phase in PHASES},
            fresh_release_guard=lambda a:bool(self.run_phase(a,manifest_sha,GUARD,runner)))

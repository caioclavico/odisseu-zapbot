"""Reusable Node-only phase checks. No remote commands or paths.

The installed local controls are the privileged boundary. Their implementation
must independently verify exact physical topology, current native database
observations and the incumbent source fence. No adapter is installed here.
"""
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from candidate_builder import exclusive,sync
from plan_contract import canonical,fields,require,matches,HEX64,IMAGE,sha,decode
from preparation_bridge import directory,read_exact
from phase_journal import PHASES
from lifecycle_v2 import PhaseResult,CANDIDATE_FIELDS,_identity,checkpoint,covers,native_live
from local_release_phases import verify_archive
from proof_operations import snapshot_dump,seal_dump,resource_guard

@dataclass(frozen=True)
class Controls:
    observe: Callable
    drain: Callable
    exact_pg: Callable
    readmit: Callable
    start_frozen: Callable
    release: Callable
    repin: Callable

class NodePhases:
    """Typed semantic requirements for the fixed root phase map.

    Each control returns a receipt commitment independently validated from the
    observed state. It cannot be derived from a remotely supplied boolean.
    The journal engine owns phase order and refusal preservation.
    """
    def __init__(self, root, proof_root, controls, owner_uid=0, *,
                 snapshot=snapshot_dump, seal=seal_dump, archive=verify_archive,
                 budget=resource_guard):
        self.root=Path(root);directory(self.root,owner_uid,0o700)
        self.proof=Path(proof_root);directory(self.proof,owner_uid,0o700)
        self.c=controls;require(type(controls) is Controls and all(callable(x) for x in vars(controls).values()),'node-phase-controls')
        self.uid=owner_uid;self.snapshot=snapshot;self.seal=seal;self.archive=archive;self.budget=budget

    def check_plan(self,p):
        require(p['changedRoles']==['node'] and p['schemaChange'] is False and
                p['candidate']['schemaSha256']==p['current']['schemaSha256'] and
                p['candidate']['images']['writer']==p['current']['images']['writer'] and
                p['announcement']['mode']=='none','node-phase-scope')
        require(p['operation'] in ('publish','rollback'),'node-phase-operation')

    def state(self,p,target=False,phase=None,baseline=None,new_admission=False):
        self.check_plan(p);s=self.c.observe()
        require(fields(s,{'identity','checkpoint','nativeLive','sourceRetired','writerPhase','ready','childAbsent',
                         'activeReads','activeWrites','admittedWrites','completedWrites','failedWrites',
                         'releaseMarker','telemetryFresh','witnessFresh','receiptSha256'}) and
                s['sourceRetired'] is True and matches(HEX64,s['receiptSha256']),
                'node-phase-observation')
        _identity(s['identity'],True);checkpoint(s['checkpoint']);native_live(s['nativeLive'],s['checkpoint'],exact=s['writerPhase']=='frozen')
        if target:
            require(all(s['identity'][k]==p['candidate'][k] for k in CANDIDATE_FIELDS) and
                    all(s['identity'][k]!=p['current'][k] for k in
                        ('enrollmentSha256','topologySha256','claimSha256')),'node-phase-candidate')
            if not new_admission:
                d=self.root/sha(canonical(p))
                admission=decode(read_exact(d/'candidate_readmitted.json',self.uid,0o400,32768),32768)
                require(admission['phase']=='candidate_readmitted' and admission['planSha256']==sha(canonical(p)) and
                        admission['identity']==s['identity'],'node-phase-admission-drift')
        else:require(s['identity']==p['current'],'node-phase-incumbent')
        require(covers(s['checkpoint'],baseline or p['checkpoint']) and (s['writerPhase']!='open' or s['nativeLive']['kind']=='signed-witness'),'node-phase-native-basis')
        if phase is not None:require(s['writerPhase']==phase,'node-phase-writer')
        if phase=='frozen':
            if baseline is not None:require(s['checkpoint']==baseline,'node-phase-frozen-drift')
            require(all(type(s[k]) is int and s[k]>=0 for k in ('activeReads','activeWrites','admittedWrites','completedWrites','failedWrites')) and
                    s['activeReads']==s['activeWrites']==s['failedWrites']==0 and
                    s['admittedWrites']==s['completedWrites'] and s['childAbsent'] is True,
                    'node-phase-drain')
        return s

    def persist(self,p,phase,s,extra=None):
        record={'phase':phase,'planSha256':sha(canonical(p)),'stateReceiptSha256':s['receiptSha256'],
                'checkpoint':s['checkpoint'],'nativeLive':s['nativeLive'],'identity':s['identity'],'extra':extra}
        d=self.root/sha(canonical(p))
        if phase=='preflight':d.mkdir(mode=0o700);sync(self.root)
        directory(d,self.uid,0o700)
        receipt=exclusive(d/(phase+'.json'),canonical(record))
        return PhaseResult(receipt,s['checkpoint'],s['identity'],True,native_live=s['nativeLive'])

    def preflight(self,p,frozen):
        s=self.state(p,phase='open');require(s['ready'] is True,'node-phase-ready')
        return self.persist(p,'preflight',s)

    def backup_verified(self,p,frozen):
        s=self.state(p,phase='open');require(s['ready'] is True,'node-phase-ready')
        r=decode(read_exact(self.proof/'encrypted-v2.json',self.uid,0o400,32768),32768)
        rp=read_exact(self.proof/'restore-v2.json',self.uid,0o400,32768)
        require(sha(rp)==p['proofs']['restore'] and decode(rp)['sealedBackupSha256']==r['backupSha256'],'node-phase-backup-pin')
        return self.persist(p,'backup_verified',s,self.archive(self.proof,r))

    def writer_drained(self,p,frozen):
        s=self.state(p,phase='open');require(s['ready'] is True,'node-phase-ready')
        receipt=self.c.drain(p);require(matches(HEX64,receipt),'node-phase-drain-receipt')
        s=self.state(p,phase='frozen')
        return self.persist(p,'writer_drained',s,{'drainSha256':receipt})

    def checkpoint_verified(self,p,frozen):
        s=self.state(p,phase='frozen')
        d=self.root/sha(canonical(p))/'frozen-backup';d.mkdir(mode=0o700);sync(d.parent)
        pg,img=self.c.exact_pg(s);require(matches(HEX64,pg) and matches(IMAGE,img),'node-phase-pg')
        self.budget(d);raw,snap=self.snapshot(pg,d)
        after=self.state(p,phase='frozen',baseline=s['checkpoint'])
        require(after['checkpoint']==s['checkpoint'],'node-phase-frozen-drift')
        exclusive(d/'snapshot.json',canonical(snap))
        encrypted=self.seal(d,raw,snap)
        require(encrypted['rowSha256']==snap['rowSha256'] and encrypted['releaseAuthority'] is False,'node-phase-seal')
        exclusive(d/'encrypted.json',canonical(encrypted))
        verified=self.archive(d,encrypted);sync(d)
        return self.persist(p,'checkpoint_verified',after,{'freshFrozenBackup':verified})

    def candidate_readmitted(self,p,frozen):
        self.state(p,phase='frozen',baseline=frozen)
        receipt=self.c.readmit(p,frozen);require(matches(HEX64,receipt),'node-phase-readmit-receipt')
        s=self.state(p,True,'frozen',frozen,new_admission=True);require(s['releaseMarker'] is False,'node-phase-premature-release')
        return self.persist(p,'candidate_readmitted',s,{'admissionSha256':receipt})

    def frozen_verified(self,p,frozen):
        self.state(p,True,'frozen',frozen)
        receipt=self.c.start_frozen(p,frozen);require(matches(HEX64,receipt),'node-phase-proof-receipt')
        s=self.state(p,True,'frozen',frozen)
        require(s['witnessFresh'] is True and s['releaseMarker'] is False,'node-phase-witness')
        return self.persist(p,'frozen_verified',s,{'frozenProofSha256':receipt})

    def fresh_release_guard(self,p,frozen):
        s=self.state(p,True,'frozen',frozen)
        require(s['witnessFresh'] is True and s['releaseMarker'] is False,'node-phase-fresh-witness')
        return {'verified':True,'identity':s['identity'],'checkpoint':s['checkpoint']}

    def release_attempted(self,p,frozen):
        self.fresh_release_guard(p,frozen)
        receipt=self.c.release(p,frozen);require(matches(HEX64,receipt),'node-phase-release-receipt')
        s=self.state(p,True,'open',frozen);require(s['releaseMarker'] is True,'node-phase-release-marker')
        return self.persist(p,'release_attempted',s,{'releaseSha256':receipt})

    def whatsapp_ready(self,p,frozen):
        s=self.state(p,True,'open',frozen);require(s['ready'] is True and s['releaseMarker'] is True,'node-phase-not-ready')
        return self.persist(p,'whatsapp_ready',s)

    def telemetry_restored(self,p,frozen):
        s=self.state(p,True,'open',frozen);require(s['ready'] is True and s['releaseMarker'] is True,'node-phase-not-ready')
        receipt=self.c.repin(p,frozen);require(matches(HEX64,receipt),'node-phase-repin-receipt')
        s=self.state(p,True,'open',frozen)
        require(s['telemetryFresh'] is True and s['ready'] is True,'node-phase-telemetry')
        return self.persist(p,'telemetry_restored',s,{'repinSha256':receipt})

    def completed(self,p,frozen):
        s=self.state(p,True,'open',frozen)
        require(s['telemetryFresh'] is True and s['ready'] is True and s['releaseMarker'] is True and
                s['witnessFresh'] is True,'node-phase-completion')
        return self.persist(p,'completed',s)

    def phases(self):return {name:getattr(self,name) for name in PHASES}

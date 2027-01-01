"""Bounded local single-host transaction. Production adapter deliberately absent.

Backend methods inspect *real independent* postconditions. An ambiguous intent
is reconciled only from exact observed results; effects never replay on unknown.
The local root authority makes progress without external heartbeat after claim.
"""
import time
from contract import *
from journal import Journal,validate_history

SAFE_RETRY=frozenset({'preflight','checkpoint-backup','stage-candidate'})
EVIDENCE_KEYS={
'preflight':{'artifactVerified','sourceRetired','storageIdentitySha256','schemaPolicyVerified','priorReady','runtimeIdentitySha256','provenanceSha256','buildReceiptSha256','offlineProofSha256','artifactSha256','schemaPolicySha256','hostEnrollmentSha256','candidateImageDigest'},
'drain':{'priorDrained','activeWrites','failedWrites'},
'checkpoint-backup':{'checkpointSha256','backupSha256','verifiedRestore','storageIdentitySha256','schemaRollbackSafe'},
'fence-prior':{'priorStopped','priorNetworkDetached','priorCredentialRevoked','priorVolumeUnavailable','noActiveWriter'},
'stage-candidate':{'candidateSourceSha','candidateImageDigest','candidateStopped','candidateNetworkDenied','candidateCredentialAbsent','candidateVolumeUnavailable'},
'activate-candidate':{'candidateSourceSha','candidateImageDigest','priorStopped','priorNetworkDetached','priorCredentialRevoked','priorVolumeUnavailable','candidateExclusiveCredential','candidateNetworkExact','storageIdentitySha256'},
'verify-ready':{'activeSourceSha','activeImageDigest','writerExclusive','whatsappReady','databaseReady','nodeReady','storageIdentitySha256'},
'rollback':{'activeSourceSha','activeImageDigest','writerExclusive','whatsappReady','databaseReady','nodeReady','storageIdentitySha256','candidateStopped','candidateNetworkDetached','candidateCredentialRevoked','candidateVolumeUnavailable','schemaRollbackSafe'}
}
def validate_evidence(phase,e,p,history,lab_only=False):
    keys=EVIDENCE_KEYS[phase]|({'readinessMode','httpOnlyReady'} if lab_only and phase in ('verify-ready','rollback') else set())
    require(type(e)is dict and set(e)==keys,'postcondition-fields')
    hashes={'storageIdentitySha256','checkpointSha256','backupSha256','runtimeIdentitySha256','provenanceSha256','buildReceiptSha256','offlineProofSha256'}
    exact={k:p[k] for k in ('candidateSourceSha','candidateImageDigest','artifactSha256','schemaPolicySha256','hostEnrollmentSha256')}
    if phase in ('verify-ready','rollback'):
        exact.update(activeSourceSha=p['candidateSourceSha' if phase=='verify-ready' else 'priorSourceSha'],activeImageDigest=p['candidateImageDigest' if phase=='verify-ready' else 'priorImageDigest'])
    for k,v in e.items():
        if k in hashes:require(match(v,HEX),'postcondition-proof')
        elif k in exact:require(v==exact[k],'postcondition-identity')
        elif lab_only and k=='readinessMode':require(v=='http-only','lab-readiness-mode')
        elif lab_only and k=='whatsappReady':require(v is False,'lab-no-real-whatsapp')
        elif k in ('failedWrites','activeWrites'):require(type(v)is int and v==0,'postcondition-drain')
        else:require(v is True,'postcondition-actual-proof')
    old=history.get('preflight',{}).get('storageIdentitySha256')
    if old and 'storageIdentitySha256' in e:require(e['storageIdentitySha256']==old,'postcondition-storage-continuity')
    if phase=='rollback':require(history.get('checkpoint-backup',{}).get('schemaRollbackSafe') is True,'rollback-no-verified-backup')
    return e
class PendingHealth(Exception):pass
def poll_health(probe,deadline,clock=time.monotonic,sleep=time.sleep):
    """503 is bounded startup-pending, not permission to ignore real refusal."""
    while clock()<deadline:
        code,health=probe()
        if code==200:
            require(type(health)is dict,'health-shape')
            return health
        require(code==503,'health-permanent-refusal')
        sleep(min(.25,max(0,deadline-clock())))
    raise ValueError('health-startup-timeout')

class Coordinator:
    def __init__(self,parent,backend,owner_key,root_key,clock=lambda:int(time.time()),lab_only=False):
        self.lab_only=lab_only;self.parent=parent;self.backend=backend;self.owner_key=owner_key;self.root_key=root_key;self.clock=clock
    def run(self,p,owner):
        with Journal(self.parent,p,owner,self.owner_key,self.root_key,self.clock,self.lab_only) as j:
            index,pending,failed,rollback,terminal=validate_history(j.rows,p,self.lab_only)
            if terminal:return j.rows[-1]['evidence']
            history={}
            for r in j.rows:
                event=r['envelope']['payload']
                if event['event']=='complete':
                    phase=event['phase'];history[phase]=validate_evidence(phase,r['evidence'],p,history,self.lab_only)
            # All previous completed steps must still be independently consistent
            # with the *current* phase, e.g. prior fencing remains true during activation.
            self.backend.revalidate(p,history)
            if not failed:
                for phase in PHASES[index:]:
                    resumed=pending==phase
                    if not resumed:j.append(phase,'intent',{'phase':phase,'planSha256':digest(p)})
                    try:
                        state,e=self.backend.observe(phase,p,history)
                        require(state in ('absent','complete','unknown'),'observation-state')
                        if state=='complete':e=validate_evidence(phase,e,p,history,self.lab_only)
                        else:
                            require(state=='absent','ambiguous-phase-no-replay')
                            require(not resumed or phase in SAFE_RETRY,'consumed-phase-no-replay')
                            self.backend.apply(phase,p,history)
                            state,e=self.backend.observe(phase,p,history)
                            require(state=='complete','effect-postcondition')
                            e=validate_evidence(phase,e,p,history,self.lab_only)
                        j.append(phase,'complete',e);history[phase]=e;pending=None
                    except Exception as exc:
                        j.append(phase,'refused',{'phase':phase,'reason':safe_reason(exc)})
                        failed=True;break
            if failed:
                # Never restore a volume from backup automatically: the prior
                # can resume only on the same current storage, if backward
                # compatibility and actual fence of candidate are demonstrable.
                if rollback is None:
                    if not self.backend.rollback_possible(p,history):return self.terminal(j,'refused',history)
                    j.append('rollback','intent',{'phase':'rollback','planSha256':digest(p)});rollback='intent';resumed=False
                else:resumed=True
                if rollback=='intent':
                    try:
                        state,e=self.backend.observe('rollback',p,history)
                        if state!='complete':
                            require(state=='absent' and not resumed and self.backend.rollback_possible(p,history),'rollback-ambiguous-no-replay')
                            self.backend.apply('rollback',p,history)
                            state,e=self.backend.observe('rollback',p,history)
                        require(state=='complete','rollback-postcondition')
                        history['rollback']=validate_evidence('rollback',e,p,history,self.lab_only);j.append('rollback','complete',history['rollback']);rollback='complete'
                    except Exception as exc:
                        j.append('rollback','refused',{'phase':'rollback','reason':safe_reason(exc)});rollback='refused'
                return self.terminal(j,'rolled-back' if rollback=='complete' else 'refused',history)
            return self.terminal(j,'ready',history)
    def terminal(self,j,outcome,history):
        p=j.p
        if outcome=='refused':
            self.backend.preserve_safe_state(p,history)
            a={k:None for k in ('activeSourceSha','activeImageDigest','storageIdentitySha256','checkpointSha256','backupSha256')};a.update(writerExclusive=False,whatsappReady=False)
        else:
            phase='verify-ready' if outcome=='ready' else 'rollback'
            state,e=self.backend.observe(phase,p,history)
            require(state=='complete','terminal-readback-not-ready')
            e=validate_evidence(phase,e,p,history,self.lab_only);cp=history['checkpoint-backup']
            a={k:e[k] for k in ('activeSourceSha','activeImageDigest','storageIdentitySha256','writerExclusive','whatsappReady')};a.update(checkpointSha256=cp['checkpointSha256'],backupSha256=cp['backupSha256'])
        if self.lab_only:a.update(readinessMode='http-only',httpOnlyReady=outcome!='refused')
        r={'protocol':domain(self.lab_only)+'-receipt','operationId':p['operationId'],'planSha256':digest(p),'outcome':outcome,**a}
        return j.append('operation',outcome,r)['evidence']
def safe_reason(exc):
    s=str(exc)
    return s if isinstance(exc,ValueError) and re.fullmatch('[a-z][a-z0-9-]{1,80}',s) else type(exc).__name__

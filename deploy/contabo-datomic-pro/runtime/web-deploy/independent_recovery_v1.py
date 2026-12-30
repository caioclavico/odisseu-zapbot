"""Independent recovery plane: initial diagnosis-only authority.
No shell, Docker, DB or networking. No release or physical mutation adapter.
The privileged entry must bind fixed enrolled paths, keys and read-only observer.
"""
import base64,os
from dataclasses import dataclass
from plan_contract import canonical,decode,fields,require,matches,sha,HEX40,HEX64,TICKET,Refused
from lifecycle_v2 import _identity
from prior_restore_reconciliation_v2 import signed
from phase_journal import Journal

PROTOCOL='odisseu-contabo-independent-recovery-v1'
ROOT_PROTOCOL=PROTOCOL+'-root'
ACTIONS=frozenset({'diagnose','restore-prior','reconcile','activate','resume'})
MAX_TTL=300
TICKET_FIELDS={'protocol','action','ticket','profileSha256','parentRootReceiptSha256','failedReleaseTicket','failedReleaseSha256','planSha256','candidateProofSha256','failedSourceSha','priorIdentity','codeManifestSha256','approvedAt','expiresAt','releaseAuthority'}
OBS_FIELDS={'classification','controller','sourceRetired','exactHolders','writerPhase','nodePhase','drain','checkpointSha256','physicalEvidenceSha256','diagnosticCode','releaseAuthority'}
CLASSES={'same-holder-frozen','prior-ready','unknown'}
DIAGNOSTICS={None,'controller-journal','controller-identity','drain-counters','source-fenced','topology-drift','unknown'}
CONTROLLER={'active','inactive','unloaded','unknown'}
WRITER={'frozen','open','unknown'}
NODE={'quiescent','ready','unknown'}

@dataclass(frozen=True)
class Enrollment:
    profile_sha:str
    parent_root_sha:str
    manifest_sha:str
    def __post_init__(self):
        require(all(matches(HEX64,x) for x in (self.profile_sha,self.parent_root_sha,self.manifest_sha)),'recovery-enrollment')

def verify_ticket(raw,verify_site,enrollment,at=None):
    require(type(enrollment) is Enrollment,'recovery-enrollment')
    p=signed(raw,PROTOCOL,verify_site)
    require(fields(p,TICKET_FIELDS) and p['protocol']==PROTOCOL and p['action'] in ACTIONS and p['releaseAuthority'] is False and matches(TICKET,p['ticket']) and matches(TICKET,p['failedReleaseTicket']) and p['ticket']!=p['failedReleaseTicket'] and matches(HEX40,p['failedSourceSha']) and all(matches(HEX64,p[k]) for k in p if k.endswith('Sha256')) and p['profileSha256']==enrollment.profile_sha and p['parentRootReceiptSha256']==enrollment.parent_root_sha and p['codeManifestSha256']==enrollment.manifest_sha and type(p['approvedAt']) is int and type(p['expiresAt']) is int and 0<p['expiresAt']-p['approvedAt']<=MAX_TTL,'recovery-ticket')
    _identity(p['priorIdentity'],current=True)
    if at is not None:require(type(at) is int and p['approvedAt']<=at<p['expiresAt'],'recovery-ticket-expired')
    return p

def verify_failed(p,normal):
    f=normal._checked('active.json');c=normal._checked('candidate-pipeline-active.json')
    require(f['state']=='failed-preserved' and f['ticket']==p['failedReleaseTicket'] and f['planSha256']==p['planSha256'] and f['sourceSha']==p['failedSourceSha'] and sha(canonical(f))==p['failedReleaseSha256'] and c['stage']=='proved' and c['releaseAuthority'] is False and c['profileSha256']==p['profileSha256'] and c['sourceSha']==p['failedSourceSha'] and c['current']==p['priorIdentity'] and sha(canonical(c))==p['candidateProofSha256'] and not os.path.lexists(normal.path/(p['failedReleaseTicket']+'-complete.json')),'recovery-failure-pins')
    require(matches(TICKET,c['proofTicket']) and matches(TICKET,c['prepareTicket']) and normal._checked('candidate-proved-'+c['proofTicket']+'.json')==c and not any(os.path.lexists(normal.path/('candidate-consumed-'+t+'.json')) for t in (c['proofTicket'],c['prepareTicket'])),'recovery-proof-pins')
    return f,c

def observation(value):
    require(fields(value,OBS_FIELDS) and value['classification'] in CLASSES and value['controller'] in CONTROLLER and type(value['sourceRetired']) is bool and type(value['exactHolders']) is bool and value['writerPhase'] in WRITER and value['nodePhase'] in NODE and value['diagnosticCode'] in DIAGNOSTICS and value['releaseAuthority'] is False and matches(HEX64,value['physicalEvidenceSha256']),'recovery-observation')
    d=value['drain']
    if d is not None:
        require(fields(d,{'activeReads','activeWrites','admittedWrites','completedWrites','failedWrites'}) and all(type(x) is int and x>=0 for x in d.values()),'recovery-drain-shape')
    if value['checkpointSha256'] is not None:require(matches(HEX64,value['checkpointSha256']),'recovery-checkpoint')
    if value['classification']=='same-holder-frozen':
        require(value['sourceRetired'] and value['exactHolders'] and value['controller'] in ('inactive','unloaded') and value['writerPhase']=='frozen' and value['nodePhase']=='quiescent' and d is not None and d['activeReads']==d['activeWrites']==d['failedWrites']==0 and d['admittedWrites']==d['completedWrites'],'recovery-frozen-evidence')
    if value['classification']=='prior-ready':
        require(value['sourceRetired'] and value['exactHolders'] and value['controller']=='active' and value['writerPhase']=='open' and value['nodePhase']=='ready' and value['checkpointSha256'] is not None,'recovery-ready-evidence')
    return value

def signed_root(value,sign_root,verify_root):
    raw=canonical(value);sig=sign_root(ROOT_PROTOCOL.encode()+b'\n'+raw)
    env=canonical({'payload':raw.decode('ascii'),'signature':base64.b64encode(sig).decode('ascii')})
    require(signed(env,ROOT_PROTOCOL,verify_root)==value,'recovery-root-signature')
    return env

def diagnose(recovery,normal,raw,verify_site,enrollment,observe,clock,sign_root,verify_root):
    """Called only by fixed root entry. Recovery journal lock precedes normal.
    Exact completed result can be re-emitted, never re-run; orphan claim refuses.
    The observer is a fixed, read-only host adapter, not selected by the ticket.
    No physical mutation is supported by this first increment.
    """
    require(type(recovery) is Journal and type(normal) is Journal and recovery.path!=normal.path and recovery.owner_uid==normal.owner_uid,'recovery-journals')
    p=verify_ticket(raw,verify_site,enrollment)
    require(p['action']=='diagnose','recovery-action-not-installed')
    t=p['ticket'];name='diagnosis-'+t;approval_sha=sha(raw)
    with recovery.lock() as j:
        if os.path.lexists(j.path/(name+'-terminal.json')):
            row=j._checked(name+'-terminal.json')
            claim=j._checked(name+'-intent.json')
            env=row['envelope'].encode('ascii');receipt=signed(env,ROOT_PROTOCOL,verify_root)
            require(row['envelopeSha256']==sha(env) and receipt['approvalSha256']==claim['approvalSha256']==approval_sha and claim['approval']==p and receipt['ticket']==t and receipt['releaseAuthority'] is False,'recovery-resend-pin')
            return env
        require(not os.path.lexists(j.path/(name+'-intent.json')),'recovery-orphan-intent')
        with normal.lock():
            f,c=verify_failed(p,normal);at=clock();verify_ticket(raw,verify_site,enrollment,at)
            j._write(name+'-intent.json',{'approval':p,'approvalSha256':approval_sha,'claimedAt':at,'releaseAuthority':False},exclusive=True)
            obs=None;result='refused-preserved'
            try:
                obs=observation(observe(p,f,c))
                require(verify_failed(p,normal)==(f,c),'recovery-journal-drift')
                result='diagnosed-no-release'
            except Exception:
                # No untrusted exception, host path, output or credential in receipt.
                obs=None
            result_at=clock();require(type(result_at) is int and result_at>=at,'recovery-clock-drift')
            receipt={'protocol':ROOT_PROTOCOL,'kind':'root-independent-recovery-diagnosis-v1','ticket':t,'action':'diagnose','approvalSha256':approval_sha,'profileSha256':p['profileSha256'],'parentRootReceiptSha256':p['parentRootReceiptSha256'],'failedReleaseTicket':p['failedReleaseTicket'],'failedReleaseSha256':p['failedReleaseSha256'],'planSha256':p['planSha256'],'candidateProofSha256':p['candidateProofSha256'],'codeManifestSha256':p['codeManifestSha256'],'claimedAt':at,'finishedAt':result_at,'state':result,'observation':obs,'releaseAuthority':False}
            env=signed_root(receipt,sign_root,verify_root)
            j._write(name+'-terminal.json',{'envelope':env.decode('ascii'),'envelopeSha256':sha(env)},exclusive=True)
            return env

"""Durable single-flight typed maintenance; no network/path/argv input from
an owner envelope. This source-only phase driver is not registered as an
installed service. A local fixed adapter must verify every physical phase.
No retry of an intent, no automatic release, no synthetic candidate journal.
"""
import os
from dataclasses import dataclass
from plan_contract import canonical,fields,require,matches,sha,HEX64
from runtime_incident_transition_v1 import approval,result,sign,ROOT,REQUEST
from lifecycle_v2 import covers,checkpoint
PHASES=('drained','guard-installed','readmitted','frozen','prior-ready','telemetry')
@dataclass(frozen=True)
class LocalGuardMaintenance:
    # The adapter is supplied by the locally reviewed root program, never
    # constructed from remote strings. No generic handler or command method.
    quiet: object
    observe: object
    verify_review: object
    drain: object
    install_guard: object
    readmit: object
    prove_frozen: object
    prior_ready: object
    repin_telemetry: object
    final_evidence: object

RECEIPT_FIELDS={'phase','priorIdentity','current','checkpoint','evidenceSha256','releaseAuthority'}

def phase_receipt(phase,r,prior,previous,e):
    from runtime_incident_evidence_v1 import continuity
    require(fields(r,RECEIPT_FIELDS) and r['phase']==phase and r['priorIdentity']==prior and r['releaseAuthority'] is False and matches(HEX64,r['evidenceSha256']),'incident-phase-receipt')
    if phase in ('drained','guard-installed'):
        require(r['current']==prior and r['checkpoint'] is None,'incident-pre-readmission')
    elif phase=='readmitted':
        continuity(prior,r['current'],False);require(covers(r['checkpoint'],e['checkpoint']),'incident-readmission-floor')
    else:
        require(r['current']==previous['current'] and r['checkpoint']==previous['checkpoint'],'incident-phase-drift')
    return r

def execute(j,adapter,raw,verify_site,e,evidence_sha,clock,sign_root,verify_root):
    require(type(adapter) is LocalGuardMaintenance and all(callable(v) for v in vars(adapter).values()),'incident-fixed-adapter')
    with j.lock():
        p=approval(raw,verify_site,clock(),e,evidence_sha);name='runtime-incident-'+p['ticket'];prior=p['repairedPriorIdentity']
        require(adapter.quiet() is True and not any(os.path.lexists(j.path/n) for n in ('active.json','candidate-pipeline-active.json')) and not any(x.name.startswith('runtime-incident-') for x in j.path.iterdir()),'incident-unresolved-or-busy')
        before=adapter.observe();require(before['identity']==prior and all(before[k] is True for k in ('ready','writerOpen','sourceRetired')) and adapter.verify_review(p) is True,'incident-before-maintenance')
        at=clock();require(p['approvedAt']<=at<p['expiresAt'],'incident-claim-expired')
        j._write(name+'-intent.json',{'approvalEnvelope':raw.decode('ascii'),'approvalSha256':sha(raw),'claimedAt':at,'priorIdentity':prior,'before':before,'releaseAuthority':False},True)
        previous=None;receipts=[]
        callbacks=(adapter.drain,adapter.install_guard,adapter.readmit,adapter.prove_frozen,adapter.prior_ready,adapter.repin_telemetry)
        for phase,action in zip(PHASES,callbacks):
            require(adapter.quiet() is True,'incident-executors-not-paused')
            j._write(name+'-'+phase+'-intent.json',{'claimedAt':at,'phase':phase,'previousReceiptSha256':sha(canonical(previous)) if previous is not None else None,'releaseAuthority':False},True)
            r=phase_receipt(phase,action(p,previous,at),prior,previous,e)
            j._write(name+'-'+phase+'-complete.json',r,True);receipts.append(r);previous=r
        last=adapter.final_evidence(p,receipts)
        require(fields(last,{'current','checkpoint','newProfileSha256','newBaselineSha256','newEvidenceSha256','physicalEvidenceSha256','ready','writerOpen','sourceRetired','releaseAuthority'}) and last['current']==previous['current'] and last['checkpoint']==previous['checkpoint'] and all(last[k] is True for k in ('ready','writerOpen','sourceRetired')) and last['releaseAuthority'] is False and adapter.quiet() is True,'incident-final-ready')
        r={**{k:p[k] for k in REQUEST},'protocol':ROOT,'kind':'root-runtime-incident-maintained-no-release','ticket':p['ticket'],'approvalSha256':sha(raw),'claimedAt':at,'maintenanceEvidenceSha256':sha(canonical(receipts)),**{k:v for k,v in last.items() if k not in ('ready','writerOpen','sourceRetired','releaseAuthority')}}
        result(r,p,e);env=sign(r,ROOT,sign_root,verify_root);j._write(name+'-terminal.json',{'envelope':env.decode('ascii'),'envelopeSha256':sha(env),'releaseAuthority':False},True);return env

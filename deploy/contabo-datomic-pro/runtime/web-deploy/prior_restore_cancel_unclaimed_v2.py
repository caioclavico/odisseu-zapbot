"""Read-only, root-signed evidence that an expired owner approval never claimed.

This is not a release, rollback, cancellation by timestamp alone, nor an
attempt to execute the failed approval. The Site archives the exact old row
only on this distinct signed report. No journal write or timer/service change.
"""
import argparse,os,pathlib,sys,time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from plan_contract import canonical,decode,require,sha,matches,HEX64,TICKET,pinned_ed25519_verifier
from phase_journal import Journal
from prior_restore_reconciliation_v2 import approval,signed,PROTOCOL
from machine_v2 import envelope,PROTOCOL as MACHINE,PREFIX,MAX

def mint(journal,approval_raw,verify_site,profile_sha,observe,markers,root_key,clock):
    require(type(journal) is Journal and matches(HEX64,profile_sha),'prior-unclaimed-journal')
    # Authenticate original owner signature at original approval instant,
    # then require independently observed time at/after expiry.
    p=signed(approval_raw,PROTOCOL,verify_site);p=approval(approval_raw,verify_site,p['approvedAt'])
    require(p['profileSha256']==profile_sha and clock()>=p['expiresAt'],'prior-unclaimed-not-expired')
    with journal.lock() as j:
        failed=j._checked('active.json');candidate=j._checked('candidate-pipeline-active.json')
        require(sha(canonical(failed))==p['failedReleaseSha256'] and failed['ticket']==p['failedReleaseTicket']
            and failed['state']=='failed-preserved' and failed['phase']=='writer_drained'
            and failed['planSha256']==p['planSha256'] and candidate['stage']=='proved' and
            sha(canonical(candidate))==p['candidateProofSha256'],'prior-unclaimed-failure-drift')
        expected={'reconciliation-intent':False,'reconciliation-terminal':False,'stage-directory':False,
                  'root-receipt':False,'activation-intent':False,'activation-complete':False}
        require(markers(p['ticket'])==expected and not os.path.lexists(j.path/('prior-reconcile-'+p['ticket']+'-intent.json'))
            and not os.path.lexists(j.path/('prior-reconcile-'+p['ticket']+'-terminal.json')),'prior-unclaimed-durable-claim-exists')
        pl,raw,live,stable=observe()
        require(sha(canonical(pl))==p['planSha256'] and sha(canonical({k:sha(v) for k,v in raw.items()}))==p['recoveryEvidenceSha256']
            and live['ready'] is True and live['writerOpen'] is True and live['sourceRetired'] is True and matches(HEX64,stable),'prior-unclaimed-physical')
        observed=clock();require(observed>=p['expiresAt'] and markers(p['ticket'])==expected and j._checked('active.json')==failed
            and j._checked('candidate-pipeline-active.json')==candidate,'prior-unclaimed-drift')
        digest=sha(canonical({'ticket':p['ticket'],'approvalSha256':sha(approval_raw),'markers':expected,
          'failedReleaseSha256':p['failedReleaseSha256'],'candidateProofSha256':p['candidateProofSha256'],
          'physicalEvidenceSha256':stable,'recoveryEvidenceSha256':p['recoveryEvidenceSha256'],
          'observedAt':observed,'releaseAuthority':False}))
        data={'kind':'root-prior-recovery-unclaimed-v2','ticket':p['ticket'],'approvalSha256':sha(approval_raw),
              'profileSha256':profile_sha,'failedReleaseSha256':p['failedReleaseSha256'],'planSha256':p['planSha256'],
              'recoveryEvidenceSha256':p['recoveryEvidenceSha256'],'noClaimEvidenceSha256':digest,'observedAt':observed,'releaseAuthority':False}
        return envelope('release/prior-recovery-cancel-unclaimed',data,root_key,clock())

def resend(stored,fresh,root_key,clock):
    """Preserve exact observed no-claim data across transport ambiguity.
    Recheck fresh evidence, verify old root signature even after nonce expiry,
    then sign same data with a fresh machine timestamp/nonce. No mutation.
    """
    import base64,re
    route='release/prior-recovery-cancel-unclaimed'
    e=decode(stored,MAX);f=decode(fresh,MAX)
    require(set(e)=={'protocol','at','nonce','data','signature'} and e['protocol']==MACHINE
        and type(e['at']) is int and matches(TICKET,e['nonce'])
        and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']),'prior-unclaimed-stored-envelope')
    sig=base64.urlsafe_b64decode(e['signature']+'==')
    root_key.public_key().verify(sig,'\n'.join((MACHINE,'POST '+PREFIX+route,str(e['at']),e['nonce'],e['data'],'')).encode('ascii'))
    old,new=decode(e['data'].encode('ascii'),MAX),decode(f['data'].encode('ascii'),MAX)
    require(set(old)==set(new) and all(old[k]==new[k] for k in old if k not in ('observedAt','noClaimEvidenceSha256'))
        and type(old['observedAt']) is int and old['observedAt']<=e['at'] and old['observedAt']<=new['observedAt'] and old['releaseAuthority'] is False and matches(HEX64,old['noClaimEvidenceSha256']),
        'prior-unclaimed-resend-drift')
    return envelope(route,old,root_key,clock())

def cancellation_current_evidence(p,journal,observe):
    plan,all_raw,live,stable=observe()
    # The expired signed owner review bound only the first recovery ledger,
    # which is still immutable. Fresh stable evidence now binds both
    # ledgers and the actual second authority, not the old READY claim.
    from prior_restore_reconciliation_v2 import RECOVERY_FILES,evidence as verify_recovery_contract
    # This pin is internal validation of the current chained bytes, NOT
    # an amended owner authorization. mint() still authenticates and
    # binds the original immutable owner approval and old evidence hash.
    current_pin={**p,'recoveryEvidenceSha256':sha(canonical({k:sha(v) for k,v in all_raw.items()}))}
    require(verify_recovery_contract(current_pin,journal._checked('active.json'),plan,
            journal._checked('candidate-pipeline-active.json'),all_raw,live)==live['identity'],
            'prior-unclaimed-current-chain')
    historical={k:all_raw[k] for k in RECOVERY_FILES}
    return plan,historical,live,stable

def main():
    require(os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode,'prior-unclaimed-root')
    a=argparse.ArgumentParser();a.add_argument('old_reviewed_source');a.add_argument('ticket');a.add_argument('approval_sha');q=a.parse_args()
    from prior_restore_entry_v2 import current,read,review_path,stage_path,key,BASE
    from prior_restore_host_v2 import evidence
    require(matches(TICKET,q.ticket) and matches(HEX64,q.approval_sha),'prior-unclaimed-explicit-ticket')
    raw=read(review_path(q.old_reviewed_source)/'owner-approval.json');require(sha(raw)==q.approval_sha,'prior-unclaimed-approval-hash')
    oldraw,old,oldm,h,oldhost=current()
    verify_site=pinned_ed25519_verifier(old['siteSPKI'],old['siteKeySha256'])
    p=signed(raw,PROTOCOL,verify_site);require(p['ticket']==q.ticket and p['reviewedSourceSha']==q.old_reviewed_source,'prior-unclaimed-old-ticket')
    def markers(t):
        j=BASE/'journal';s=stage_path(t)
        paths={'reconciliation-intent':j/('prior-reconcile-'+t+'-intent.json'),'reconciliation-terminal':j/('prior-reconcile-'+t+'-terminal.json'),
         'stage-directory':s,'root-receipt':s/'root-receipt.json','activation-intent':s/'activation.intent','activation-complete':s/'activation.complete'}
        return {n:os.path.lexists(f) for n,f in paths.items()}
    root=key('root-signing.der');clock=lambda:int(time.time())
    journal=Journal(BASE/'journal')
    def observe_current():return cancellation_current_evidence(p,journal,lambda:evidence(h))
    fresh=mint(journal,raw,verify_site,sha(oldraw),observe_current,markers,root,clock)
    # Separate immutable no-claim evidence, not a stage or release journal.
    # Allows exact-data re-emission after ambiguous network response without
    # fabricating a new claim or repeating failed approval.
    path=review_path(q.old_reviewed_source)/('expired-unclaimed-'+q.ticket+'.json')
    if path.exists():fresh=resend(read(path),fresh,root,clock)
    else:
        from candidate_builder import exclusive,sync
        exclusive(path,fresh);sync(path.parent)
    print(fresh.decode('ascii'),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as exc:print('PRIOR_RECOVERY_UNCLAIMED_REFUSED',type(exc).__name__,str(exc) if str(exc).replace('-','').isalnum() else '',flush=True);raise SystemExit(2)

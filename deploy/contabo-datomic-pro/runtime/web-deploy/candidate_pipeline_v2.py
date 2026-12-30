"""Version-neutral preparation/proof ledger; no publication authority.

The same host journal lock guards all candidate preparation, proofs and release.
There are no remote-selected paths, shell commands, Dockerfiles or callbacks.
An installed trusted adapter verifies provenance and stages pinned images/
fixtures. A new pipeline cannot discard an unresolved or failed predecessor.
"""
import base64
import os
import re
from dataclasses import dataclass
from typing import Callable

from plan_contract import (canonical,decode,require,fields,matches,sha,HEX40,HEX64,
                           TICKET,VERSION,Refused)
from lifecycle_v2 import (_identity, checkpoint, covers, LocalProfile, ROLES, native_live,live_covers)
from phase_journal import Journal, PHASES

PROTOCOL='odisseu-contabo-candidate-pipeline-v2'
ACTIVE='candidate-pipeline-active.json'
MAX_ARTIFACT=64*1024*1024
COMMON={'protocol','ticket','action','sourceSha','version','issuedAt','expiresAt'}
PREP=COMMON|{'artifactSha256','artifactSize'}
PROVE=COMMON|{'prepareTicket','prepareReceiptSha256','observationWindowAuthorized'}

def signed_request(raw,now,verify,action):
    e=decode(raw,8192)
    require(fields(e,{'payload','signature'}) and type(e['payload']) is str and
            type(e['signature']) is str and re.fullmatch(r'[A-Za-z0-9_-]{86}',e['signature']),
            'pipeline-envelope')
    try:payload=e['payload'].encode('ascii');sig=base64.urlsafe_b64decode(e['signature']+'==')
    except (ValueError,UnicodeError):raise Refused('pipeline-signature-shape') from None
    require(len(sig)==64 and verify(PROTOCOL.encode()+b'\n'+payload,sig) is True,'pipeline-signature')
    q=decode(payload,4096)
    require(action in ('prepare','prove') and fields(q,PREP if action=='prepare' else PROVE) and
            q['protocol']==PROTOCOL and q['action']==action and matches(TICKET,q['ticket']) and
            matches(HEX40,q['sourceSha']) and matches(VERSION,q['version']),'pipeline-ticket')
    require(type(q['issuedAt']) is int and type(q['expiresAt']) is int and
            q['issuedAt']<=now<q['expiresAt']<=q['issuedAt']+90,'pipeline-expiry')
    if action=='prepare':
        require(matches(HEX64,q['artifactSha256']) and type(q['artifactSize']) is int and
                0<q['artifactSize']<=MAX_ARTIFACT,'pipeline-artifact')
    else:
        require(matches(TICKET,q['prepareTicket']) and matches(HEX64,q['prepareReceiptSha256']) and q['observationWindowAuthorized'] is True,
                'pipeline-prepare-receipt')
    return q

@dataclass(frozen=True)
class TrustedPipeline:
    """Installed callbacks, never defined by the ticket or contents of artifact."""
    verify_candidate_provenance: Callable
    observe: Callable
    prepare_images: Callable
    prove_images_and_restore: Callable
    # Verify a concrete root plan and terminal receipts, including the local
    # prepared candidate identity. No cleanup if the live runtime drifted.
    verify_consumed: Callable
    # Required only after an explicit abandoned generation; fixed independent
    # GitHub exact artifact/run reader, never ticket-selected.
    verify_abandoned_successor: Callable = None

class CandidatePipeline:
    def __init__(self,journal:Journal,profile:LocalProfile,adapter:TrustedPipeline,verify_site):
        require(type(profile) is LocalProfile and type(adapter) is TrustedPipeline,'pipeline-adapter')
        self.journal,self.profile,self.adapter,self.verify=journal,profile,adapter,verify_site
        self.on_progress=None

    def progress(self,q,claimed_at,phase,state,digest=None):
        if self.on_progress is not None:
            try:self.on_progress(q,claimed_at,phase,state,digest)
            except Exception:pass

    def _live(self):
        s=self.adapter.observe()
        require(fields(s,{'identity','checkpoint','nativeLive','ready','sourceRetired','writerOpen'}) and
                s['ready'] is True and s['writerOpen'] is True and s['sourceRetired'] is True,
                'pipeline-live-fence')
        _identity(s['identity'],True);require(live_covers(s,s['checkpoint']),'pipeline-current-native');return s

    def _same_runtime(self,a,b):
        return a['identity']==b['identity'] and live_covers(b,a['checkpoint']) and all(b['nativeLive']['basis'][k]>=a['nativeLive']['basis'][k] for k in a['nativeLive']['basis'])

    def _no_release_in_flight(self,j):
        require(not os.path.lexists(j.path/'active.json'),'pipeline-release-busy')
        # Orphan claimed release blocks preparations, too.
        for p in j.path.iterdir():
            if re.fullmatch(r'[a-f0-9]{48}\.json',p.name):
                require((j.path/(p.stem+'-complete.json')).exists(),'pipeline-prior-release-unresolved')

    def _claim(self,j,q,clock):
        name='candidate-ticket-'+q['ticket']+'.json'
        require(not os.path.lexists(j.path/name),'pipeline-ticket-consumed')
        self._no_release_in_flight(j)
        claimed_at=clock()
        require(type(claimed_at) is int and q['issuedAt']<=claimed_at<q['expiresAt'],
                'pipeline-expired-before-claim')
        j._write(name,{**q,'claimedAt':claimed_at},exclusive=True)
        return claimed_at

    def prepare(self,raw,artifact,clock):
        with self.journal.lock() as j:
            q=signed_request(raw,clock(),self.verify,'prepare')
            require(type(artifact) is bytes and len(artifact)==q['artifactSize'] and
                    sha(artifact)==q['artifactSha256'],'pipeline-artifact-pin')
            require(not os.path.lexists(j.path/ACTIVE),'pipeline-unresolved')
            from candidate_abandon_v2 import abandoned_claims
            abandoned=abandoned_claims(j,q,self.adapter.verify_abandoned_successor)
            # Check all former claims have an auditable corresponding history.
            for p in j.path.iterdir():
                if re.fullmatch(r'candidate-ticket-[a-f0-9]{48}\.json',p.name):
                    old=j._checked(p.name)
                    require(old['ticket'] in abandoned or (j.path/('candidate-consumed-'+old['ticket']+'.json')).exists(),
                            'pipeline-orphan-claim')
            before=self._live()
            require(tuple(map(int,q['version'][1:].split('.'))) >
                    tuple(map(int,before['identity']['version'][1:].split('.'))),'pipeline-version-order')
            require(self.adapter.verify_candidate_provenance(q,artifact,before,self.profile) is True,
                    'pipeline-provenance')
            claimed_at=self._claim(j,q,clock)
            state={'prepareClaimedAt':claimed_at,'prepareTicket':q['ticket'],'sourceSha':q['sourceSha'],'version':q['version'],
                   'profileSha256':self.profile.sha256,'artifactSha256':q['artifactSha256'],
                   'current':before['identity'],'checkpoint':before['checkpoint'],'stage':'prepare-intent',
                   'releaseAuthority':False}
            j._write(ACTIVE,state,exclusive=True)
            self.progress(q,claimed_at,'claimed','complete',sha(canonical(q)))
            self.progress(q,claimed_at,'artifact-verified','complete',q['artifactSha256'])
            self.progress(q,claimed_at,'image-built','in-progress')
            try:
                result=self.adapter.prepare_images(q,artifact,before,self.profile)
                # A concrete local adapter independently verifies immutable image
                # IDs and no runtime change. Artifact does not get to assert this.
                require(fields(result,{'candidate','buildReceiptSha256'}) and
                        matches(HEX64,result['buildReceiptSha256']),'pipeline-build-receipt')
                _identity(result['candidate'])
                require(result['candidate']['revision']==q['sourceSha'] and
                        result['candidate']['version']==q['version'] and
                        result['candidate']['images']!=before['identity']['images'] and
                        self._same_runtime(before,self._live()),'pipeline-build-drift')
                changes={r for r in ROLES if result['candidate']['images'][r]!=before['identity']['images'][r]}
                require(bool(changes) and changes<=self.profile.capabilities,'pipeline-role-capability')
                if result['candidate']['schemaSha256']!=before['identity']['schemaSha256']:
                    require('schema' in self.profile.capabilities and 'writer' in changes,'pipeline-schema-capability')
                state.update(result);state['stage']='prepared'
                j._write(ACTIVE,state)
                digest=sha(canonical(state))
                j._write('candidate-prepared-'+q['ticket']+'.json',state,exclusive=True)
                self.progress(q,claimed_at,'image-built','complete',result['buildReceiptSha256'])
                self.progress(q,claimed_at,'receipt-pending','complete',digest)
                return {'kind':'root-prep-receipt-v2','ticket':q['ticket'],'sourceSha':q['sourceSha'],
                        'receiptSha256':digest,'state':'completed','releaseAuthority':False}
            except BaseException:
                state['stage']='failed-preserved';j._write(ACTIVE,state)
                self.progress(q,claimed_at,'image-built','failed-preserved',sha(canonical(state)));raise

    def prove(self,raw,clock):
        with self.journal.lock() as j:
            q=signed_request(raw,clock(),self.verify,'prove')
            s=j._checked(ACTIVE)
            require(s['stage']=='prepared' and
                    (q['sourceSha'],q['version'],q['prepareTicket'],q['prepareReceiptSha256'])==
                    (s['sourceSha'],s['version'],s['prepareTicket'],sha(canonical(s))),
                    'pipeline-proof-binding')
            require(j._checked('candidate-prepared-'+s['prepareTicket']+'.json')==s,'pipeline-prep-drift')
            before=self._live()
            require(before['identity']==s['current'] and live_covers(before,s['checkpoint']),
                    'pipeline-proof-live-drift')
            claimed_at=self._claim(j,q,clock)
            state={**s,'proofClaimedAt':claimed_at,'proofTicket':q['ticket'],'prepareReceiptSha256':q['prepareReceiptSha256'],'observationWindowAuthorized':q['observationWindowAuthorized'],
                   'stage':'proof-intent'}
            j._write(ACTIVE,state)
            self.progress(q,claimed_at,'image','in-progress')
            try:
                result=self.adapter.prove_images_and_restore(state.copy(),before,self.profile)
                after=self._live()
                require(fields(result,{'checkpoint','proofsSha256'}) and
                        matches(HEX64,result['proofsSha256']) and
                        covers(result['checkpoint'],s['checkpoint']) and
                        self._same_runtime(before,after) and live_covers(after,result['checkpoint']),
                        'pipeline-proof-drift')
                state.update(result);state['stage']='proved'
                j._write(ACTIVE,state)
                j._write('candidate-proved-'+q['ticket']+'.json',state,exclusive=True)
                return {'kind':'root-proof-receipt-v2','ticket':q['ticket'],'sourceSha':q['sourceSha'],
                        'receiptSha256':sha(canonical(state)),'state':'completed-no-release',
                        'releaseAuthority':False}
            except BaseException:
                state['stage']='failed-preserved';j._write(ACTIVE,state);raise

    def verified_plan(self,plan):
        # The Lifecycle calls this under the SAME Journal lock. A release may
        # bind only the independently prepared and proved active generation.
        j=self.journal
        require(j.locked,'pipeline-plan-lock')
        s=j._checked(ACTIVE)
        require(s['stage']=='proved' and s['sourceSha']==plan['sourceSha'] and
                s['version']==plan['version'] and s['current']==plan['current'] and
                s['candidate']==plan['candidate'] and s['profileSha256']==plan['profileSha256'] and
                s['proofsSha256']==sha(canonical(plan['proofs'])) and
                s['checkpoint']==plan['checkpoint'] and
                j._checked('candidate-proved-'+s['proofTicket']+'.json')==s,
                'pipeline-plan-not-proved')
        return True

    def consume(self,plan,terminal):
        """Called after a successful root publication receipt only. Retain all
        prep/proof intents and receipts. No failure/uncertain cleanup path."""
        with self.journal.lock() as j:
            self._no_release_in_flight(j)
            self.verified_plan(plan)
            s=j._checked(ACTIVE)
            require(matches(TICKET,terminal.get('ticket')) and
                    terminal==j._checked(terminal['ticket']+'-complete.json') and
                    terminal['planSha256']==sha(canonical(plan)) and terminal['phase']=='completed' and
                    terminal['state']=='complete' and [x['phase'] for x in terminal['receipts']]==list(PHASES),
                    'pipeline-consume-terminal')
            require(self.adapter.verify_consumed(plan,terminal,self._live()) is True,
                    'pipeline-consume-live')
            receipt={'prepared':s,'terminalSha256':sha(canonical(terminal)),
                     'planSha256':terminal['planSha256'],'state':'consumed'}
            # Preserve both exact claim identities. Crash at any point cannot
            # make a new candidate eligible before every marker exists.
            for t in (s['prepareTicket'],s['proofTicket']):
                j._write('candidate-consumed-'+t+'.json',receipt,exclusive=True)
            os.unlink(j.path/ACTIVE);j._syncdir()
            return sha(canonical(receipt))

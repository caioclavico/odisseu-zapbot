"""Version-neutral release protocol, tested without host or WhatsApp authority.

The installed root adapter must independently verify local image attestations,
backups and current runtime. No ticket selects an executable, path or shell.
V1 remains isolated: do not reinterpret an old ticket as V2.
"""
from __future__ import annotations
from dataclasses import dataclass
import base64
import os
import re
from typing import Callable

from plan_contract import (canonical, decode, require, fields, matches, sha,
                           HEX40, HEX64, IMAGE, TICKET, VERSION, announcement,
                           Admission, Refused)
from phase_journal import Journal, PHASES

PROTOCOL = 'odisseu-contabo-release-v2'
PLAN_TTL = 900
TICKET_TTL = 90
MAX_PLAN = 32768
MAX_TICKET = 4096
ROLES = ('node', 'writer')
ACTIONS = ('publish', 'rollback')
CAPABILITIES = ('node', 'writer', 'schema', 'rollback', 'announcement')
PLAN_FIELDS = {'protocol','operation','sourceSha','version','current','candidate',
               'changedRoles','schemaChange','checkpoint','proofs','profileSha256',
               'priorReleaseReceiptSha256','createdAt','expiresAt','announcement'}
LIVE_FIELDS = {'revision','version','images','enrollmentSha256','topologySha256',
               'claimSha256','schemaSha256'}
CANDIDATE_FIELDS = {'revision','version','images','schemaSha256'}
CHECKPOINT_FIELDS = {'databases','basis','snapshotSha256'}
DBS = ('pokemon','platform')
PROOF_FIELDS = {'candidate','restore','rollback','schema','announcement'}
TICKET_FIELDS = {'protocol','ticket','action','sourceSha','version','planSha256',
                 'enrollmentSha256','announcement','issuedAt','expiresAt'}


def _hex(value, pattern=HEX64):
    require(matches(pattern, value), 'invalid-digest')


def _images(value):
    require(fields(value, set(ROLES)), 'image-roles')
    for item in value.values():
        _hex(item, IMAGE)


def _identity(value, current=False):
    require(fields(value, LIVE_FIELDS if current else CANDIDATE_FIELDS), 'runtime-identity')
    _hex(value['revision'], HEX40)
    require(matches(VERSION, value['version']), 'runtime-version')
    _images(value['images'])
    _hex(value['schemaSha256'])
    if current:
        for key in ('enrollmentSha256','topologySha256','claimSha256'):
            _hex(value[key])


def checkpoint(value):
    require(fields(value, CHECKPOINT_FIELDS), 'checkpoint-shape')
    require(fields(value['databases'], set(DBS)) and fields(value['basis'], set(DBS)), 'checkpoint-databases')
    for name in DBS:
        # Local native ID is pseudonymized before crossing a trust boundary.
        _hex(value['databases'][name])
        require(type(value['basis'][name]) is int and value['basis'][name] >= 0,
                'checkpoint-basis')
    require(len(set(value['databases'].values())) == len(DBS), 'checkpoint-database-alias')
    _hex(value['snapshotSha256'])
    return value


def covers(later, earlier):
    checkpoint(later); checkpoint(earlier)
    return (later['databases'] == earlier['databases'] and
            all(later['basis'][k] >= earlier['basis'][k] for k in DBS) and
            (later['basis']!=earlier['basis'] or later['snapshotSha256']==earlier['snapshotSha256']))


def native_live(value,proof,*,exact=False):
    # This is evidence of CURRENT native bases, separate from the complete
    # immutable historical checkpoint digest. Never relabel a digest at a
    # different basis. Stopped/frozen phases require equality, live phases
    # require independent current witness covering the last real proof.
    checkpoint(proof)
    require(fields(value,{'kind','databases','basis','evidenceSha256'}) and
        value['kind'] in ('signed-witness','native-observation') and matches(HEX64,value['evidenceSha256']) and
        value['databases']==proof['databases'] and fields(value['basis'],set(DBS)) and
        all(type(value['basis'][k]) is int and value['basis'][k]>=proof['basis'][k] for k in DBS),
        'live-native-authority')
    if exact:require(value['basis']==proof['basis'],'live-native-exact-basis')
    return value

def live_covers(live,proof):
    return covers(live['checkpoint'],proof) and native_live(live['nativeLive'],live['checkpoint'])['kind']=='signed-witness' and all(
        live['nativeLive']['basis'][k]>=proof['basis'][k] for k in DBS)

@dataclass(frozen=True)
class LocalProfile:
    """Root-enrolled adapter/profile identity, never created from Site data."""
    sha256: str
    capabilities: frozenset
    def __post_init__(self):
        _hex(self.sha256)
        require(type(self.capabilities) is frozenset and self.capabilities <= set(CAPABILITIES),
                'profile-capabilities')


def validate_plan(raw, *, now, profile, observe, verify_proofs, verify_master,
                  verify_prior=lambda _plan: False, allow_expired=False):
    p = decode(raw, MAX_PLAN)
    require(fields(p, PLAN_FIELDS) and p['protocol'] == PROTOCOL and
            p['operation'] in ACTIONS, 'plan-shape-v2')
    require(type(profile) is LocalProfile and p['profileSha256'] == profile.sha256, 'profile-pin')
    _identity(p['current'], True); _identity(p['candidate'])
    require(p['sourceSha'] == p['candidate']['revision'] and
            p['version'] == p['candidate']['version'], 'candidate-binding')
    changes = sorted(k for k in ROLES if p['candidate']['images'][k] != p['current']['images'][k])
    require(bool(changes) and p['changedRoles'] == changes and set(changes) <= profile.capabilities,
            'role-capability')
    actual_schema_change = p['current']['schemaSha256'] != p['candidate']['schemaSha256']
    require(type(p['schemaChange']) is bool and p['schemaChange'] == actual_schema_change, 'schema-change')
    if actual_schema_change:
        require('schema' in profile.capabilities and 'writer' in changes and p['operation']=='publish',
                'schema-capability')
    if p['operation'] == 'rollback':
        require('rollback' in profile.capabilities and not actual_schema_change and
                matches(HEX64, p['priorReleaseReceiptSha256']) and verify_prior(p) is True,
                'rollback-prior-compatibility')
        # Rollback is code/image rollback only; no downgrade or database restore.
        require(p['announcement'] == {'mode':'none','audience':None,'previewSha256':None},
                'rollback-no-announcement')
    else:
        require(p['priorReleaseReceiptSha256'] is None, 'publish-prior')
        # CI verifies exact current master revision and artifact provenance,
        # not simply that a package version exists or a string appears in a job.
        require(verify_master(p['sourceSha'],p['version'],p['candidate']['images']) is True,
                'candidate-ci-provenance')
        require(tuple(map(int,p['candidate']['version'][1:].split('.'))) >
                tuple(map(int,p['current']['version'][1:].split('.'))), 'release-version-order')
    ann = announcement(p['announcement'])
    if ann['mode'] != 'none':
        require('announcement' in profile.capabilities, 'announcement-capability')
    require(type(p['createdAt']) is int and type(p['expiresAt']) is int and
            p['createdAt'] <= now and p['createdAt'] < p['expiresAt'] <= p['createdAt'] + PLAN_TTL and
            (allow_expired or now < p['expiresAt']), 'plan-expired')
    checkpoint(p['checkpoint'])
    require(fields(p['proofs'], PROOF_FIELDS), 'proof-fields')
    for k in ('candidate','restore','rollback'):
        _hex(p['proofs'][k])
    for k, required in (('schema',actual_schema_change),('announcement',ann['mode']!='none')):
        if required:_hex(p['proofs'][k])
        else:require(p['proofs'][k] is None,'unused-proof')
    # Callback is an independently installed, root-local verifier. It must
    # verify concrete native restore parity, compatibility and inverse config;
    # the Site cannot assert those results, even with a valid signature.
    require(verify_proofs(p) is True, 'local-proof-refused')
    live = observe()
    require(fields(live, {'identity','checkpoint','nativeLive','ready','sourceRetired','writerOpen'}) and
            live['identity'] == p['current'] and live['ready'] is True and
            live['sourceRetired'] is True and live['writerOpen'] is True and
            live_covers(live, p['checkpoint']), 'live-drift')
    return p


def verify_ticket(raw, plan, plan_sha, *, now, verify_site):
    e = decode(raw, MAX_TICKET)
    require(fields(e, {'payload','signature'}) and type(e['payload']) is str and
            type(e['signature']) is str and re.fullmatch(r'[A-Za-z0-9_-]{86}',e['signature']),
            'ticket-envelope-v2')
    try:
        payload=e['payload'].encode('ascii')
        signature=base64.urlsafe_b64decode(e['signature']+'==')
    except (ValueError,UnicodeError):
        raise Refused('ticket-signature-shape') from None
    require(len(signature)==64 and verify_site(PROTOCOL.encode()+b'\n'+payload,signature) is True,
            'ticket-signature-v2')
    q=decode(payload,MAX_TICKET)
    require(fields(q,TICKET_FIELDS) and q['protocol']==PROTOCOL and matches(TICKET,q['ticket']),
            'ticket-v2')
    require(q['action']==plan['operation'] and
            (q['sourceSha'],q['version'],q['planSha256'],q['enrollmentSha256'],q['announcement'])==
            (plan['sourceSha'],plan['version'],plan_sha,plan['current']['enrollmentSha256'],plan['announcement']),
            'ticket-plan-binding-v2')
    require(type(q['issuedAt']) is int and type(q['expiresAt']) is int and
            plan['createdAt'] <= q['issuedAt'] <= now < q['expiresAt'] <= q['issuedAt']+TICKET_TTL and
            q['expiresAt'] <= plan['expiresAt'], 'ticket-expiry-v2')
    return Admission(q['ticket'],plan_sha,q['sourceSha'],q['version'],q['announcement']['mode'],q['expiresAt'])


@dataclass(frozen=True)
class PhaseResult:
    """Result of a fixed, trusted installed phase adapter."""
    receipt_sha: str
    checkpoint: dict | None = None
    identity: dict | None = None
    guard: bool = False
    native_live: dict | None = None


@dataclass(frozen=True)
class FixedAdapters:
    """Explicit operation map; not constructible from an artifact or ticket."""
    phases: dict
    fresh_release_guard: Callable
    observe: Callable
    verify_proofs: Callable
    verify_master: Callable
    verify_prior: Callable
    # This installed verifier rechecks a completed historical admission against
    # local artifacts before its successor takes the same exclusive lock.
    reconcile_terminal: Callable

    def __post_init__(self):
        require(type(self.phases) is dict and set(self.phases)==set(PHASES) and
                all(callable(x) for x in self.phases.values()),'fixed-adapter-set')


class Lifecycle:
    """Sequential release/rollback transactions; durable journal, no auto retry.

    All mutable actions use a single root-owned lock. The same journal directory
    retains all consumed tickets and terminal receipts across generations.
    An explicit new signed rollback ticket is a distinct operation, never a
    recovery branch selected by an exception from a release.
    """
    def __init__(self, journal: Journal, profile: LocalProfile, adapters: FixedAdapters,
                 verify_site, on_progress=None):
        require(type(adapters) is FixedAdapters and type(profile) is LocalProfile,
                'local-adapters-profile')
        self.journal,self.profile,self.adapters=journal,profile,adapters
        self.verify_site,self.on_progress=verify_site,on_progress

    def _progress(self,state):
        if self.on_progress is not None:
            try:self.on_progress(state)
            except Exception:pass

    def _validate(self,raw,now,allow_expired=False):
        return validate_plan(raw,now=now,profile=self.profile,observe=self.adapters.observe,
            verify_proofs=self.adapters.verify_proofs,verify_master=self.adapters.verify_master,
            verify_prior=self.adapters.verify_prior,allow_expired=allow_expired)

    def _verify_unresolved(self,j,plan):
        require(not os.path.lexists(j.path/'active.json'),'unresolved-release')
        # Every claim must have an exact complete receipt. A crash between
        # claim and active creation leaves an orphan that blocks successors.
        claims = sorted(p for p in j.path.iterdir() if re.fullmatch(r'[a-f0-9]{48}\.json',p.name))
        records=[]
        for path in claims:
            claim=j._checked(path.name)
            ticket=claim['ticket'];require(path.name==ticket+'.json','claim-identity')
            complete=j.path/(ticket+'-complete.json')
            require(complete.exists(),'unresolved-prior-claim')
            terminal=j._checked(complete.name)
            require(terminal['ticket']==ticket and terminal['state']=='complete' and
                    terminal['phase']=='completed' and
                    [r['phase'] for r in terminal['receipts']]==list(PHASES) and
                    all(matches(HEX64,r['sha256']) for r in terminal['receipts']) and
                    terminal['planSha256']==claim['planSha256'],'terminal-integrity')
            records.append(terminal)
        require(self.adapters.reconcile_terminal(plan,records) is True,
                'successor-terminal-not-reconciled')
        return records

    def readiness(self,plan_bytes,now):
        with self.journal.lock() as j:
            p=self._validate(plan_bytes,now)
            records=self._verify_unresolved(j,p)
            require(not any(r['planSha256']==sha(plan_bytes) for r in records),'plan-consumed')
            return {'kind':'root-readiness','plan':plan_bytes.decode('ascii'),
                    'planSha256':sha(plan_bytes)}

    def renew(self,expired_plan_bytes,new_plan_bytes,now):
        """No mutation of the old plan; only an unconsumed immutable successor
        with identical non-time bindings is renewable. Reprove live state and
        obtain a fresh Site ticket for the new hash."""
        with self.journal.lock() as j:
            old=self._validate(expired_plan_bytes,now,allow_expired=True)
            new=self._validate(new_plan_bytes,now)
            require(now>=old['expiresAt'] and new['createdAt']==now,'renew-time')
            for k in PLAN_FIELDS-{'createdAt','expiresAt'}:
                require(old[k]==new[k],'renew-binding-changed')
            records=self._verify_unresolved(j,new)
            require(not any(r['planSha256'] in (sha(expired_plan_bytes),sha(new_plan_bytes))
                            for r in records),'renew-consumed')
            return {'kind':'root-readiness','plan':new_plan_bytes.decode('ascii'),
                    'planSha256':sha(new_plan_bytes)}

    def execute(self,plan_bytes,ticket_bytes,clock):
        with self.journal.lock() as j:
            p=self._validate(plan_bytes,clock())
            records=self._verify_unresolved(j,p)
            plan_sha=sha(plan_bytes)
            require(not any(r['planSha256']==plan_sha for r in records),'plan-consumed')
            a=verify_ticket(ticket_bytes,p,plan_sha,now=clock(),verify_site=self.verify_site)
            self._progress(j.claim(a,clock()))
            # A fresh frozen checkpoint is captured AFTER the writer drains.
            # Every subsequent state must maintain database identity and basis.
            frozen=None;admitted_identity=None;prior_live=None
            for phase in PHASES:
                try:
                    if phase=='release_attempted':
                        require(frozen is not None and admitted_identity is not None,'fresh-release-guard-precondition')
                        guard=self.adapters.fresh_release_guard(p,frozen)
                        require(fields(guard,{'verified','identity','checkpoint'}) and guard['verified'] is True and
                                guard['identity']==admitted_identity and guard['checkpoint']==frozen,
                                'fresh-release-guard-refused')
                    self._progress(j.begin(phase))
                    result=self.adapters.phases[phase](p,frozen)
                    require(type(result) is PhaseResult and matches(HEX64,result.receipt_sha),
                            'phase-result')
                    if phase=='checkpoint_verified':
                        require(result.guard is True and result.checkpoint is not None and
                                covers(result.checkpoint,p['checkpoint']),'fresh-checkpoint')
                        native_live(result.native_live,result.checkpoint,exact=True)
                        frozen=result.checkpoint
                    if phase in ('candidate_readmitted','frozen_verified','release_attempted',
                                 'whatsapp_ready','telemetry_restored','completed'):
                        require(result.checkpoint is not None and frozen is not None and
                                covers(result.checkpoint,frozen),'native-basis-regression')
                        require(result.identity is not None,'phase-identity')
                        _identity(result.identity,True)
                        require(all(result.identity[k]==p['candidate'][k] for k in CANDIDATE_FIELDS),
                                'candidate-identity-mismatch')
                        require(result.guard is True,'phase-guard')
                        if phase=='candidate_readmitted':
                            require(all(result.identity[k]!=p['current'][k] for k in ('claimSha256','topologySha256','enrollmentSha256')),'candidate-not-new-admission')
                            admitted_identity=decode(canonical(result.identity))
                        else:require(result.identity==admitted_identity,'candidate-admission-drift')
                        if phase in ('candidate_readmitted','frozen_verified'):
                            require(result.checkpoint==frozen,'frozen-native-basis-changed')
                        observed=native_live(result.native_live,result.checkpoint,exact=phase in ('candidate_readmitted','frozen_verified'))
                        if phase in ('release_attempted','whatsapp_ready','telemetry_restored','completed'):
                            require(observed['kind']=='signed-witness','post-open-native-witness')
                            if prior_live is not None:
                                require(observed['databases']==prior_live['databases'] and all(observed['basis'][k]>=prior_live['basis'][k] for k in DBS),'post-open-native-basis-regression')
                            prior_live=observed
                        # Schema ID may change on forward publication only;
                        # native database IDs and basis never move backwards.
                        frozen=result.checkpoint
                    self._progress(j.finish(phase,result.receipt_sha))
                except BaseException:
                    self._progress(j.fail_preserved('manual-reconciliation-required'))
                    raise
            digest=j.close_success()
            return {'kind':'root-receipt','ticket':a.ticket,'planSha256':plan_sha,
                    'state':'completed','receiptSha256':digest}

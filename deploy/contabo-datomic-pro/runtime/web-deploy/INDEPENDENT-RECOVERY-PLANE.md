# Independent recovery executor (design only)

## Goal and boundary

Normal publication is already web-controlled; recovery must not require Mac shell
commands after a single explicit bootstrap enrollment. A failed release must
never be reported as successful. The active single-writer source fence remains
authoritative, and no public endpoint receives shell commands, paths, arbitrary
images, code, secrets, Docker permissions or root SSH.

Install a separate permanently available recovery-only transport + root executor
pair, with separate root-owned journal, inbox/outbox, service and timers. Neither
uses the normal deploy timer's liveness as an assertion. The transport has
no sudo, Docker socket, DB/session volume, root signing key, or access to
production runtime filesystem; it forwards opaque bounded signed tickets and
public receipts to the existing private Site over a pinned HTTPS origin.
Use a separate scoped credential and Ed25519 machine identities enrolled by
explicit owner approval, distinct from normal deploy. Root executor alone verifies
local admitted host, source retirement and exact enrolled root code manifest.
Never grant a generic shell, arbitrary command dispatch, writable root module,
or arbitrary root software update via Site.

## State and commands

Root implementation should expose a finite protocol with independently signed
owner approvals: diagnose (read-only), recover-exact-prior, reconcile, activate,
and resume-executor. Each ticket binds protocol version, action, failure receipt
and ticket, exact failed plan/proof/source, effective profile and parent root/
activation digest, reviewed executor code manifest, target runtime identity,
intent scope no candidate/no data restore/no schema/announcement, time window
and random nonce. Ticket claim and progress are persisted before commands; root
rechecks signature and expiry at actual durable claim. Root signed result
contains exact phase and evidence hashes, no raw data. Idempotent resend of
identical persisted result is allowed; repeating an ambiguous operation is not.
All operations hold an independent recovery lock plus appropriate normal journal
lock, in a fixed lock order. A normal release must refuse while recovery lease/
intent is present; recovery cannot begin while a normal release remains active
without exact failed terminal or explicit reconciliation. Reject conflicting
ownership, stale ticket, unrecognized state or missing evidence.

Recovery route owner UI: one visible diagnosis action, one explicit contextual
"Restaurar versão anterior" following verified failed-preserved state; progress
timeline indicates actual running phase, no generic button spam. If root reports
unknown or contradictory state, stop and expose sanitized reason, do not propose
repeating. Distinguish recovery of prior runtime from force rollback to a new
candidate. Then existing V3 separate owner signed activation ACK remains
necessary. Site stores both original failure and recovery receipts append-only.
State after completion stays prepare-disabled until exact Site/GitHub CAS and
independent new root+transport signed fresh heartbeats.

## Exact safe execution for supported writer_drained failure

1. Read-only independently verify immutable failed plan/control journal, actual
   failed preflight/backup and drain receipts, old environment/source retirement,
   exact all eight holders/image identities, source fences, marker revocation,
   native database identifiers and checkpoints. Classify first refusal using
   safe enumerated codes (including actual systemd unload diagnostic).
2. If and only if same-holder prior recovery authorized: pause normal deploy
   units and wait for exact quiescence; preserve old failed release, candidate
   and proof. No candidate install, no DB restore, no old claim reuse. Verify
   original old authority frozen and exact controller stopped.
3. Fresh independent native checkpoint while frozen, covering previous basis
   and matching exact DB IDs. Rotate only claim/enrollment using reviewed
   fixed templates and new unique lease/instance. Preserve immutable old
   authority, revoke prior stage, retain exact source fence. Prove topology
   and writer single authority. No changes to holder IDs, images or session.
4. Start exact recovered prior holders frozen, validate signed witness through
   fixed warmup/stability duration and prior writer/Node child absent checks.
   Record proof. If refused, keep state preserved and no release.
5. Only explicit owner authorization scoped to the prior recovery allows
   reopening prior writer/Node, not the failed candidate. Verify actual
   WhatsApp READY, fresh signed source/native evidence, unchanged holder
   identity. Repin only telemetry enrollment/claim to new identity, prove
   outbound accepted and timer active. Record immutable recovery ledger.
6. Review exact V3 re-enrollment (or future successor protocol) through
   independent root signed intent. Manifest source reviewed and independently
   checked against signed fixed repository/tree/file allowlist; no arbitrary
   module downloads or dynamic code execution from tickets. Owner confirms
   root receipt separately. Atomically archive old epoch, verify exact
   baseline/profile/code readback, send signed completion and wait Site
   independent GitHub CAS readback. Resume only exact normal executor
   timers after owner ACK and matching Site-signed final permission; new
   genesis and both fresh heartbeat readback enable prepare.
7. Mechanically preserve partial steps and require explicit continuation
   based on durable receipts. No automatic rerun after timeout/nonzero.
   Explicit bounded cancellation only expired, unclaimed approval with
   independently verified absence of stage/activation and full intact
   current evidence. No replacing historical rows.

## Implementation separation

- Move reviewed ad hoc same-holder recovery templates (current third restoration)
  into root fixed implementation using strict source/plan/proof/profile pins.
  Remove hard-coded candidate version/hash by deriving only from verified
  current failed plan and root-admitted prior runtime. Expose no request paths.
- Preserve V2/V3 release engine and journals; add recovery-only protocol,
  independent transport/runner, lease guard on normal entry, Site state routes,
  and explicit one-time installer enrollment. No overwrite of existing
  production or recovery keys. User only authorizes root bootstrap once.
- Current V3 accepts consecutive recovered epochs of same prior runtime, capped
  at eight completed epochs. Future normal successful release chains require
  independently verified completed release + baseline rotation evidence
  between recovered parent and later failure, same strong source and claim
  lineage. Do not claim generic support for that until implemented and tested.
- Emergency diagnosis remains available even if deploy service exited or code
  manifest invalid, with a separate read-only allowlisted observation unit;
  any conflicting state refuses physical mutations.

## Required proving before activation

Unit tests for exact ticket domain and signer, expiry at claim, anti-replay,
source/failure/profile/manifest drift, cross-tenant, duplicate/ambiguous claim,
bounded evidence/path validation, archive tamper, stale readback, unknown
systemd state, no unsafe shortcuts. Cross-language Site/root signature tests.
Actual Linux systemd transient controller clean/failed unload; isolated
Docker topology old→frozen→stopped→same-holder new claim→frozen→READY with
synthetic DB native checkpoint and controlled witness, no real WhatsApp.
Crash injection before/after each journal write, interrupted delivery, ticket
expiry, deployment transport paused, independent recovery transport still
reachable, root refusal preserved. Verify no candidate or secondary writer ever
starts, no DB data or session touched, root source fence exact. Test success and
failed prior READY/telemetry. Backup restoration proof remains distinct.
Verify normal deployment recovery exclusion and independent Site readback
before enabling another candidate. Code review and all CI mandatory before
separate owner bootstrap authorization. No production changes from this design.

## Routine continuation and bootstrap V4

The independent plane is scoped to exact failed publication evidence. A
healthy bootstrap is separately approved once and requires an empty
active normal epoch, exact prior signed V3 genesis, code manifest, public
baseline, owner-signed approval, independent root/transport/Site
identities and encrypted token, exact reviewed builder tree and unit
bytes. The old normal profile and entire journal are archived
immutably. No normal/V4 candidate is released by bootstrap. Site CAS
readback is required before a distinct, short-lived signed permission to
resume exactly the two normal and two independent timers.

After an ordinary successful Node publication, a signed normal advance
binds each completed root terminal, exact completed phase identity,
paired consumption and signed baseline rotation, with monotonic
checkpoint and unique claim/enrollment/topology. The previous recovered
genesis remains anchor. V4 prior-restoration explicitly binds the
resulting normal lineage and effective baseline, rather than treating a
successful release as the old V3 recovered identity. V4 archives the
original failed terminal and all successful predecessors; no fake
publication or rollback receipt is produced. All old owner protocols
remain distinct; a legacy approval cannot authorize a V4 transition.

The new root helper and service installer are source-only; no host
installation has been performed. Synthetic tests exercise real
cryptographic signatures, filesystem archives and recovery state
machine, including two ordinary successes then one refusal. CI performs
the expanded fixtures inside an actual Linux systemd transient service
while a separate normal fixture timer is stopped. Synthetic tests are
not a substitute for a disposable physical Docker topology exercise;
that, exact package/provenance review and owner-approved one-time
installation are required before declaring operational web recovery.

## Healthy checkpoint V5, no recurring Mac

Exactly eight completed normal releases or an ancestor-segment depth
of seven triggers a distinct healthy checkpoint review. The Site blocks
another Prepare until the root signs a complete checkpoint with the
same prior identity, normal and independent code manifests, builder and
public baseline bytes (except authenticated profile field), same keys,
and independently verified successful normal lineage. A distinct
owner approval and activation acknowledgment bind the exact public
review. The old epoch, including every successful release and baseline
rotation, is archived with its original bytes. No failed-release or
candidate receipt is invented. Existing physical holders remain READY.
The signed checkpoint commits the digest of the verified oldest-to-newest
ancestor segment; future verification begins at this authenticated
checkpoint while original archived records remain immutable.

The normal-advance transport alone allows a bounded 131072-byte packet
(8 synthetic signed edges measure over 65536); all other independent
routes keep 65536 bytes. The new authenticated profile starts a fresh
normal lineage. CI must exercise V5 signed archive, actual web mailbox
including exact normal-root signatures, new-profile resumption, and
actual Linux systemd fixture. A separately opt-in disposable CI Docker
fixture creates eight real synthetic containers, refuses observed
physical drift, restores the same six application holders with two
data holders unchanged, and preserves synthetic data and receipt
idempotency. It does not simulate Datomic, real WhatsApp, source witness
or the full production FixedRestore adapter; those remain explicit
operational rehearsal boundaries. Unknown or partially mutated physical
authority fails preserved and requires emergency reconciliation, not
blind automatic retry. Routine exact frozen writer-drained recovery
uses only typed owner-approved web phases.

### Expired unclaimed phases and independent history

All ordinary diagnosis/restore/review/ACK/resume authorizations and V5
stage/ACK/resume authorizations may expire while unclaimed. The typed
transport can deliver the exact expired signed envelope for **read-only**
absence proof only. The independently signed root event binds the old
owner envelope digest, failure/review/root/activation pins, observed
expiry and exact absence of durable independent and normal claims.
Only a later explicit owner approval may renew the phase. No claimed
or partially mutated phase is reissued. A durable original normal root
receipt lost at the independent bridge can be recovered by re-reading
that exact signed result, never repeating the root mutation; an interrupted
resume can complete its receipt only after exact current configuration
and active timers are independently reverified. Mixed state refuses.

Independent journal directories are scoped to the authenticated normal
profile. Every historical directory remains on disk with its immutable
signed anchor and receipts; a subsequent profile never scans all
historical jobs. Only an exact signed immediate-predecessor resume with
an existing durable intent may read its prior journal to re-emit the
original result. A new journal is created before authorized config
repin, only after verified root completion and owner resume. The normal
root independently enforces the eight-release and seven-ancestor prepare
gates, even if a valid Site prepare ticket is queued.

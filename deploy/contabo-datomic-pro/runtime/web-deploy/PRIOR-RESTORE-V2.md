# Signed prior-runtime recovery epoch (V2)

This is a narrowly scoped reconciliation for the preserved failed
`writer_drained` release after the previous, exact same-holder runtime was
independently recovered. It does **not** publish the failed candidate, roll
back its database, fabricate a successful release receipt, start/stop the
bot, alter the production claim, or restore a session. Both V2 timers must
already be paused. Old legacy control must remain retired.

## Review and acceptance

The separate, reviewed root helper package (exact runtime CODE list plus
`prior_restore_entry_v2.py`, `prior_restore_host_v2.py` and
`prior_restore_relay_v2.py`) is public code only. Its manifest and bytes
must be independently verified before executing it as root. Do not execute
code selected by a Site ticket. The reviewed source must have green CI
and an independently verified GitHub commit/tree/workflow and root manifest.

1. Root `review <reviewed-source-sha>`: verifies exact old installed
   profile/manifest/legacy lineage, preserved failed release and candidate
   proof, drained writer evidence, actual new same-holder prior runtime,
   fresh witness/native checkpoint, current writer open and WhatsApp READY,
   source retired, same signed public baseline slots, repinned telemetry,
   and idle V2 timers/services. Stages only reviewed inert code and public
   re-enrollment metadata, including new signed baseline; emits canonical
   public request/hash. No runtime/config change.
2. Site owner approves exact reviewed request (domain
   `odisseu-contabo-failed-release-prior-recovery-v2`). Root
   `stage <reviewed-source-sha> <approval-envelope-sha>` checks exact
   approved receipt placed in fixed review dir, rechecks physical authority
   and new profile/baseline provenance, appends an immutable reconciliation
   intent and distinct signed root receipt to the old journal. It never
   edits or consumes either failed active journal. A fresh public machine
   envelope for `release/prior-recovery-stage` is delivered by the separate
   unprivileged relay. Site verifies baseline envelope and root/owner
   signatures. Stage resend is emission-only, not mutation replay.
3. Owner approves distinct ACK (domain `...-activate`). Root
   `activate <ticket> <ack-envelope-sha>` requires exact staged evidence,
   matching root receipt and ACK, unchanged paused executors, old original
   profile/code/claim and current restored authority. It durably claims the
   ACK before replacing any files; archives the entire exact old epoch
   (journal, candidate and proof artifacts, transactions, plans, terminal,
   code, prior baselines and recovery-code history), verifies the old
   archive and preserves original failed active and proved candidate,
   quarantines old transport inbox/outbox, then installs reviewed code,
   profile, host profile/evidence, and same-source signed public baseline.
   Production directories, database/session, native observations, templates
   and private identity keys are not moved. New journal is empty.
4. Independently verify new host evidence against same runtime and archive;
   persist distinct cryptographically signed activation completion. The
   root entry requires this completion, the original root+Site signatures,
   current profile and manifest, archived old failure and candidate pins
   before reporting recovered genesis. A crash/refusal leaves an intent
   and incomplete epoch that refuses replay and new authority. V2 timers
   stay stopped throughout; no automatic reactivation.
5. Deliver the root signed activation envelope using fixed unprivileged route
   `release/prior-recovery-complete`; Site verifies and CAS/readbacks GitHub
   baseline and new builder tree. New prior reference is SHA256 of the
   distinct root recovery envelope, **not** the failed release or old
   successful legacy receipt. Site keeps old failed and abandoned rows
   unchanged, and must not allow any new preparation until the new profile
   reports exact `release/recovered-genesis`, fresh root and transport
   heartbeats and the expected prior receipt. Only after independent checks
   may the owner separately authorize restarting the two V2 timers.
   A new source and fresh CI/proofs remain necessary to publish a candidate.

## Security and testing

The installed code manifest change is limited to entry, machine/transport,
root service, root drain controls, and new reconciliation+activation modules.
Other bytes remain exactly unchanged. The root helper/relay has a separate
reviewed bundle. Signed approval/ACK and root completion use canonical ASCII
JSON, standard-base64 Ed25519 with domain separation; outer fixed route
machine envelope uses the existing base64url protocol. No credentials,
private telemetry, session or database data are output.

Synthetic integration tests cover signed preparation/ACK, actual local
filesystem archive and profile switch, independent reviewed manifest
verification, stale/wrong signatures, wrong baseline/runtime identity,
interrupted activation and replay refusal, and recovered-genesis readback.
The separately scoped drain patch handles intentional controller/writer
shutdown after revocation and retains all previous strict pre-revocation
checks. Actual privileged host review is a separate gate: tests do not
authorize installation, activation, publication, storage deletion or a
restart. No live operation was performed by these tests.

For the first recovery transition, review this combined PR against `dev`
with dependencies #410 (preserved candidate abandonment) and #411 (drain
race fix). Do not merge any subset into production or install the drain
fix by itself while the old failed journal remains authoritative. The
new root entry also checks that the actual loaded code-manifest hash
matches the signed activation completion, not just the new profile hash.

If an owner approval expires **without** a durable reconciliation claim, do
not infer absence from time alone: a timely root claim could have a delayed
receipt. Use the separately reviewed root helper
`prior_restore_cancel_unclaimed_v2.py` only after expiry. It authenticates the
original owner signature, proves exact old failed active and candidate proof,
physically re-verifies the restored runtime, and proves absence of every
reconciliation/activation marker under the journal lock. It records distinct
immutable no-claim evidence outside the release journal and emits the
root-signed `release/prior-recovery-cancel-unclaimed` packet; transport retries
re-emit exact observed data under a fresh machine signature. Site archives the
unchanged old approved row, never fabricates a release or consumes it as
success. Fresh reviewed source/manifest/profile and separate owner approval
are required for a corrected attempt.

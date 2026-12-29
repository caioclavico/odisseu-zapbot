# Node claim promotion V2 (no authority)

Refs #374; stacked on #383 and #384.

The real first-holder claim primitive is reused in a transaction scoped to
one existing root lifecycle intent. It requires the exact previous enrolled
claim, full topology/holder identities, release marker and prior release
attempt, existing source/retirement closure, exact prior staged controller
and release-proof bytes, and the verified independent frozen native
checkpoint and raw Datomic identities. Source GCP remains synchronously
TERMINATED/no disks at every mutation boundary. No new source authority is
created by claim rotation.

The exact stopped successor is staged separately before the transaction.
The physical inventory verifier uses the installed topology validator for
both incumbent and candidate while excluding **only** the other stopped
Node. After removing the original exact stopped holder (no force or volumes),
it validates the entire physical inventory with no exclusions.

Each mutating substep records a durable exclusive intent and completion:
stage code and retirement record, retire only old Node, archive all exact
incumbent markers and receipts, rename the original claim directory
(preserving mode/owner/bytes), enroll a new claim through the real local
CAS primitive, publish new topology/pins/NO_RELEASE enrollment. The writer
and peer IDs, database IDs, source fence and import commitment are unchanged,
and the native checkpoint must be preserved. Only original image is retained
for later explicit code rollback. No old database restore, no runtime
start, release marker, session mutation, network call, or automatic retry.

A failure after any side effect leaves the durable intent and receipts,
including old claim and original markers. It cannot be retried silently,
even if a prior call failed partway through removal. Independent manual
reconciliation is required before another attempt. Multi-file operations are
not represented as atomic; the controller remains stopped and no witness
or release marker is emitted by this transaction.

## Verification and integration boundary

Synthetic tests use the **real physical_claim durable CAS** in a disposable
directory and simulated Docker. Tests cover successful archived claim rollover,
ambiguous crash after removal, refusal of duplicate attempts, foreign holder,
source reattachment and native database drift. No production controls are
executed by tests.

Before production adoption the root enrollment must install and pin the
actual independent source observer, frozen native checkpoint/restore adapter,
local journal guard and retirement closure, prepared topology validation,
and generic controller service logic. Stage rendering/readmission alone
does not authorize starting or releasing. The actual root executor and
Site transport, independent master provenance, signed approval and rollout
still need integrated validation. No old GCP check is bypassed.

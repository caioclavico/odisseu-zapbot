# Node V2: live authority is not a newly observed native checkpoint

The last complete native checkpoint is immutable: databases, exact basis,
and digest of schema/current/history. An independently signed current
witness is represented separately as nativeLive (kind, database ID
commitments, actual bases, evidence SHA). A live basis may advance, but
we never attach the earlier full-history digest to it. Missing evidence,
foreign database IDs, regression or phase-inappropriate evidence refuse.
The actual cached checkpoint is reverified against its root-local receipt
and the enrolled schema/DB identities; it is not recomputed on ordinary
live checks. The writer image, stage, enrollment and schema profile remain
pinned; full current schema/basis parity is re-observed in proof and
frozen release windows.

## Signed request — Site integration required

The V2 prove ticket MUST include the signed boolean
observationWindowAuthorized: true. Old tickets, omitted/false/string
values refuse **before** a claim or write pause. The owner-facing Site
must clearly say generating proofs may temporarily pause game commands
while the protected snapshot and native observation are acquired. Keep
the release/publication confirmation separate. Do not enable the profile
or offer a proof ticket until the Site worker and UI carry this exact
consent. No changes to preparation or release ticket authority.

## Phase behavior

- Preparation, polling, readiness, provenance, and ordinary preflight:
  independently validate physical current authority and fresh signed
  witness; keep the last actual native checkpoint unchanged. No full
  scanner and no maintenance operation.
- Proof: run offline candidate and retained image tests; then exactly
  one owner-authorized writer observation window. While frozen with
  stable, independently signed native bases, acquire actual native
  schema/current/history checkpoint and PostgreSQL consistent exported
  snapshot; verify native checkpoint unchanged around the dump. Bind the
  snapshot metadata hash into the durable window observation receipt.
  Resume exact same authority before the costly isolated clone, restore,
  encryption and offline verification. Proof receipt pins window SHA,
  native receipt SHA, snapshot/KVS digest and exact restored checkpoint.
- Release: revalidate the exact root-local window receipt and snapshot
  metadata, then use existing full protected drain/release engine.
  Capture fresh native checkpoint after writer/holders are frozen; every
  frozen phase and fresh release guard require exact equality, as before.
  After opening, preserve last verified checkpoint and separately
  verify signed current bases are nondecreasing in all phases.
- Rollback/JVM/schema/announcements remain disabled in the concrete Node
  profile. Generic adapter contracts require native witnesses rather
  than inferring them from checkpoint data.

Synthetic tests cover denied consent, immutable old digest and advancing
witness, regression/foreign ID/forged evidence rejection, same-authority
window/resume and failed/ambiguous transitions, exact snapshot receipt
pin/refusal, and full phase lifecycle. Actual host proof and Site signed
ticket interoperability are still required. No production actions are
executed by this PR or tests.

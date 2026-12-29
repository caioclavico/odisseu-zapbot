# Node V2 explicit retained-image rollback, no authority

The root-local rollback reader selects only the immediately preceding completed
**forward** Node-only publication. It pins the prior release plan, completed
phase receipt, consumed prepare/proof receipts and build receipt, current live
enrollment/topology/claim, schema, retained immutable image and exact slot
hashes. Foreign/drifting generations, unresolved claims and candidate
preparations are refused. After a rollback another rollback is intentionally
not eligible without a reviewed successor.

Preparation runs the already existing disconnected fixture on both the current
and retained Node image, validates same runtime image configuration, and takes
a **new** native checkpoint and encrypted backup with independent native
restore parity on an isolated clone. The previous backup is never restored
into production. A failed proof attempt is preserved and cannot be silently
retried. The plan contains no announcement and cannot select another image.

Installation must independently enroll the explicit `node,rollback`
capabilities and bind RetainedNodeRollback.verify_prior and verify_proofs to
the existing Lifecycle under the same journal lock. A new Site owner-signed
rollback ticket over the exact plan is mandatory; preparation is not authority.
Execution reuses the existing NodePhases (fresh frozen backup, exact holder
replacement, claim promotion, fresh release guard and telemetry) with the
rollback-specific proof directory and the inverse configuration verifier. Do
not enable profile or install a service until those bindings and the
post-rollback public baseline transition are independently validated. The
current forward-only runtime/installer is unchanged and this module sends no
real commands to WhatsApp or production. There is no automatic rollback or
database downgrade.

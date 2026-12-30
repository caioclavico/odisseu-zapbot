# Reconcile a second same-holder recovery without losing the first

A mechanical fail-closed runtime fence after the first protected prior restore can require a *fresh* physical authority over the same containers and session. The original failed candidate, old release, proof and first recovery ledger must not be rewritten. This review recognizes the exact second no-candidate recovery ledger only; no live installation or release is authorized.

## Two distinct purposes

- Cancel an expired owner approval that never claimed: the owner signed the first recovery ledger hash. Keep its ten immutable records unchanged. Root independently verifies that no intent/terminal/stage/activation ever existed, the old failed release/proof remains exact, that the second ledger archives/verifies the first release's revocation and markers, and that the *actual* second authority is READY with fresh signed native witness, exact holders and source retirement. The root-signed no-claim digest binds that fresh chain while the cancellation event retains the original signed first recovery hash. No old approval reuse.
- Review a new executor enrollment: bind both complete ledgers under a new canonical evidence digest. Validate both claim digests with physical canonical LF, same non-lease claim fields (including holder IDs and DB IDs), exact topology and old→new parent claim, monotonic native checkpoint, fresh second READY/telemetry, no candidate release. New host profile names only the latest exact claim/enrollment/stage/exporter. New owner approval and later ACK remain separately signed and pinned.

No fallback if the second ledger exists but is incomplete, invalid, changed, or missing a safety proof. Current failure remains archived as failed, not fabricated success.

## Operational next step

After review/CI and explicit approval of the new reviewed source, one owner-run host wrapper may verify the installed old manifest and both exact recovery ledgers, stage only inert reviewed public helper bytes, mint the expired unclaimed proof, obtain an exact signed Site cancellation receipt using the existing root relay, and generate the canonical new owner review request. No bot restart, candidate release, executor timer changes or installed profile change. Site changes review pins only after the original approval has been archived. Separate root staging and activation ACK still required before the profile switch and fresh heartbeat/genesis check. A network refusal preserves the exact root no-claim evidence; do not mint/retry an owner approval.

## Future chain extension

This narrow review intentionally supports only the two actual named ledgers. For another same-holder mechanical fence before reconciliation, refuse without falling back. A general successor should use a bounded indexed append-only chain with exact root-owned directory inventory, each link containing the previous claim and enrollment digest, revocation/archive markers, exact previous READY/telemetry and fresh current checkpoint/authority evidence; each new ledger must independently cover its predecessor and original failure, with no gaps, forks or reused claims. A new review binds the ordered chain digest; an expired approval cancellation retains its historical prefix digest and verifies current physical evidence over the *entire* suffix. No fake terminal or relaxed source check. Do not run the old two-ledger wrapper against a third authority.

# Protected Docker membership observation: offline review

The deployed collector source (SHA-256 `dd6905acae7f07a00e735129f45e2f05e4b8bf971c8856441ec19553b3380fbf`) was reconciled byte-for-byte in the first commit of this review. The follow-up only changes observation policy for a proven incomplete network membership view; no lease extension, mutation, source-fence bypass, or startup authority is introduced.

## Observed failure and policy

A protected network's Docker network-inspect member set differed from the expected running roles' container-inspect network members. These independent local GETs are not atomic. A missing expected entry is not evidence that another writer may be authorized; the verifier still rejects the original snapshot. An extra entry, invalid endpoint, wrong image/process/claim/network/mount/kernel state, malformed response, or changed continuity is a hard refusal and is never retried.

One *whole-pair* resample is possible only for a missing expected network entry where:
- Every other role, network, foreign-container and kernel predicate passed.
- Container-side endpoint IDs all remain valid and match prior accepted holder continuity, including process identity, start/finish, restart count, running state, and every network/endpoint ID.
- The original durable claim is unchanged.
- The existing absolute 15.5s deployed controller cycle budget has not elapsed; API deadlines are bounded by it.
- The controller grants its single in-cycle resample token.
- Both completely fresh observations are fully valid, with identical whole-inventory continuity and prior exact holder continuity.

No retry on first/bootstrap cycle, extra member, partial/contradictory topology, repeated omission or elapsed deadline. The existing independent source closure, native monotonic basis and pre/post topology equality still execute; a successful retry alone is never authority.

## Controller integration (review only)

The deployed 19s witness emitter has an independent 17s renewal-gap guard; neither is changed here. The historical repository emitter and receiver fixtures retain their existing contract. To use this reviewer-approved module with that specific deployed controller, separately admit the exact new collector and `topology_cycle_guard.py` hashes into the controller's immutable code manifest. Instantiate `TopologyCycleGuard(lambda **kw: topology.verify_local_preflight(plan,"active",**kw))`; call `begin()` immediately before the existing witness cycle; use `observe` as the timed topology callback; call `finish(ok)` after the existing emitter returns, before proceeding or fencing. The emitter still independently checks source, topology, native basis and publication. It is not valid to invoke this guard instead of the emitter, change the timer, extend the deadline, or reuse an authority after a refusal. No production-specific identifiers, secrets or controller configuration are included.

## Safe activation

Read-only shadow validation of reviewed code against exact current live topology without signing or changing authority can precede activation. No in-place edit of sealed live code. An owner-approved protected maintenance transition must independently verify the existing runtime and original failure history, drain/freeze the writer, capture fresh native checkpoint, fence old authority, archive its markers, verify the new immutable manifest, rotate to a fresh claim over the same containers/session, perform frozen witness and release proofs, then repin telemetry. The V2 release executor remains paused until separately verified signed recovery/enrollment is complete. This review is not authorization to deploy or a promise of zero downtime.

## Exact three-template integration and admission

The source-only `topology_guard_wiring.wire_templates` accepts three exact
pre-authorized source hashes and returns the revised controller, proof and
frozen-start templates without I/O. It refuses unknown callback shapes,
old collector mismatches, non-19s witness emission, duplicate/changed input
pins, or malformed loop wiring. A second observation with a distinct holder
continuity fails inside the callback before the original witness emitter can
publish. The emitter itself remains byte-identical; its historical deployed
copy is a test fixture (not installed or selected by a production path).

The host evidence module and enrollment parser accept the new dependency
only as the exact reviewed collector+guard+unchanged 19s witness SHA tuple.
The old seven-file manifest remains supported; the new collector without
its exact guard is rejected, as is an arbitrary added module. This is not an
authorization for an unsigned host profile or code install.

Operational activation requires an independent signed transition from the
actual recovered, healthy prior runtime. It must preserve the old ordinary
and independent epoch journals, previous bootstrap and release receipts,
all volumes and holders, source retirement, native identity and bases; stage
the exact new collector/guard and three templates as reviewed immutable bytes;
then pause both executors, freeze/drain without a candidate, and use a fresh
native checkpoint and claim over the same holders. The new controller seal,
template hashes, host-code pins, host profile and normal/independent manifests
must be explicitly approved and bound to the new signed baseline/profile.
Verify the independent web keys remain the same, and never relabel a runtime
fence as a candidate publication failure. Resume web executors only after
verified same-holder READY, telemetry and independent signed reconciliation.
Do not repeat an ambiguous operation or treat the old profile as current
after a physical readmission. No automatic deployment is authorized by this
source change.

## Enrolled runtime disagreement (second, independently corroborated class)

A protected network member outside the running inspect set is not a generic
retryable error. Classify unknown ID and enrolled wrong-network membership as
immediate hard fences; diagnostics expose only network, category, role and
SHA256 of the holder ID. An enrolled member on its exact expected network
whose other Docker view says stopped is a distinct contradiction, not proof
that the process is healthy.

Only the production eight-role guarded controller with a previously accepted
complete pair may discard such an observation. The previous pair records
root-local private evidence in memory: exact role/ID/PID mapping, process
birth tick, seven Linux namespace inode identities, exact full-ID Docker
cgroup membership, mountinfo/root identity, static container digest and
complete network/volume inventory digest. The contradictory sample must match
the previous complete static inventory, preserve every original endpoint,
and differ only in a stopped/PID0 runtime report with unchanged lifecycle
timestamps and no OOM/restart/pause flag. Independent procfs continuity must
still prove all eight original processes. No raw Docker config, procfs data,
credentials or network identifiers leave this path.

One bounded retry may discard that sample. Both fresh complete observations
must independently pass all original topology, mTLS, kernel socket, native
and source checks and match the prior exact physical continuity; no
fabricated snapshot, cached witness or timer extension. The existing 15.5s
budget and 19s witness contract remain unchanged. Genuine container stop or
restart, unknown member, wrong endpoint/network, missing prior kernel proof,
unreadable procfs, changed host boot, and persistent contradiction all fence.
The mandatory isolated CI fixture uses eight real Linux Docker processes and
proves actual procfs incarnation, then stops/restarts an exact test holder to
prove refusal. It does not touch production. Deployment of this source
requires a separately reviewed signed host manifest/template transition with
both new Python helper files pinned; it is not a live patch.

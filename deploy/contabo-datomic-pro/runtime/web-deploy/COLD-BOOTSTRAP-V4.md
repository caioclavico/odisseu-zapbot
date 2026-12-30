# Cold bootstrap (no release)

The one-time web recovery enrollment must not reinterpret an earlier V3
completion after a host reboot. This is a distinct signed
`odisseu-contabo-recovery-bootstrap-v4-cold` transition. The root authenticates
the previous V3 parent, its archived authority, the original storage holders
and cold recovery receipts, new boot/claim/enrollment/topology, fresh native
checkpoint, sealed frozen startup and successful previous-version release,
and exact telemetry repin. The old profile is historical.

Only the host boot ID changes topology; node/writer images, all eight holder
specifications, source revision, schema, and previously signed baseline slot
bytes remain identical. The derived host profile changes only initial
identity, stage/status and exporter digest. The historical cold evidence
signature and both topology records survive the archive transition. Root
requires fresh READY, source retirement and writer-open proofs again at
review, claim and switch; owner approval, activation ACK and conditional
Site CAS resume are separate signatures. No candidate or database restore
is created by this path. Normal deploy timers that were paused during cold
restoration must remain paused until the signed conditional resume.

This one-time adapter does **not** yet provide general web recovery after an
arbitrary later host reboot with no failed candidate. An independently
enrolled root plane can recover its existing exact failed-release contract.
A future distinct cold-host diagnosis/restoration operation is required for
all-eight-holders stopped and boot-ID change without a failed candidate:
it must bind the last signed normal/recovered predecessor, verify all static
holders/mounts/networks with roles explicitly cold, fence expired authority,
start only the exact existing storage holders, make a fresh native proof,
create a new boot-pinned claim, prove the frozen previous runtime, require
typed owner resume, and rotate profile/telemetry with the same independent
keys. Unknown/mixed authority remains manual diagnosis; no implicit
startup, fabricated drain, replay or automatic application release.

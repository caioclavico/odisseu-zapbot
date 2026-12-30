# Signed executor-code transition (no runtime release)

The environment can have a healthy guarded prior runtime but a broken control
plane. The December 30 incident identified two independently reproducible
admission bugs: a root coordinator checked a stale duplicate genesis allowlist,
and the independent root entry failed to recognize the signed incident owner
protocol. A shared sealed phase logger also depended on the invoking umask.
This code-only repair corrects all three without stopping a bot, writer, DB,
controller, or physical holder and without rotating keys or authority claims.

The first implementation deliberately admits only a healthy, authenticated,
empty incident/code epoch. It requires the complete prior signed archive and
locally durable signed CAS-resume even if the Site never accepted its genesis.
It does not mark the preceding incident as published, and does not discard the
old receipts or pretend missing heartbeats occurred.

1. The fixed local entry computes an inert public request from an exact reviewed
   commit, protected builder subtree, old normal and independent manifests and
   explicit allowed code paths. It verifies unchanged files, exact installed
   parent, actual stable READY same-holder runtime, unchanged DB authority,
   baseline file slots and keys. The baseline changes profile only.
2. An explicit owner approval in the new domain installs no runtime. The
   durable claim is written **before** pausing only the four deploy/recovery
   timers; then the assistant-independent root stage rechecks exact pins and
   signs the new profile and baseline. An expired/unproven approval is refused.
3. A separate owner ACK permits an exact atomic code/profile/config archive
   and swap while the physical runtime stays stable. Both old executor trees,
   both mailbox inventories, the previous independent journal and normal
   epoch remain preserved. No data restore, no new claim, no candidate.
4. The Site independently validates the root completion and conditionally
   updates/readbacks the GitHub baseline and builder tree. An independent
   Site key signs a short resume permission. Root validates the new installed
   manifests, exact static service/timer configuration and unchanged runtime
   before restarting **only** the four executors. The durable resume receipt
   precedes a positive normal/independent root heartbeat.
5. The normal genesis, fresh normal and independent root/transport heartbeats
   are required by Site. Future ordinary normal releases start from the exact
   same prior identity and a fresh epoch. V3/V4 and V5 recognize the new
   profile/archive and share the typed genesis registry for outbox archiving.

The review scope is intentionally fixed for this repair. It does not accept
arbitrary future executable file changes from the network. A general future
code-upgrade capability should use an independently reviewed exact old/new
manifest migration and the same signed, no-runtime transaction. It must not
modify the authorization rules silently or reuse an expired claim. If any
phase is ambiguous or interrupted, preserve the journal and diagnose before
an explicit reconciliation; never rerun a mutating phase automatically.

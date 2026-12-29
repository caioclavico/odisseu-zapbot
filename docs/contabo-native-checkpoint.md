# Native Datomic checkpoint and isolated clone (no publication authority)

The web preparation path already checks PostgreSQL KVS row parity. That
alone cannot establish that the actual Datomic native IDs, basis, schema,
current index, and history can be opened and read. This adapter independently
inspects them from the restored bytes. No release token is produced.

## Contract

* The one-shot source scanner is a **separate** locally reviewed operation,
  never a 30-second witness cycle. Root supplies an unpredictable nonce
  and exact admitted native bank IDs and minimum basis; the Clojure scanner
  uses the already named read-only observer SQL role with TLS verify-full.
  No arbitrary URLs/queries or Site input. Root must pin the scanner
  sources and the exact observer image/holder, validate its admission,
  and capture only sanitized stdout. It checks both DB values before and
  after a full scan, refuses any basis drift and releases the connections.
  The coordinator must still bracket the actual SQL backup with independently
  observed source checkpoints; freezing writes is recommended/required
  by the relevant promotion operation.
* `persist_source_observation` verifies the exact four-line nonce protocol
  and independently trusted IDs and basis, and writes a root-owned receipt.
  The caller must source native IDs from the existing local enrollment,
  never from the restored sample. Raw IDs stay local; the receipt contains
  domain-separated identity hashes. No raw datom values are published.
* The common scanner streams typed, length-framed datoms in ordered EAVT
  indexes for current and history, and an explicit schema-attribute
  projection. Domain separation and exact count bind each digest. Native
  datom identity, transaction and add/retract fields are included.
  Unsupported types, empty/over-limit indexes and unexpected fields refuse.
  This is an exact storage identity proof, not logical equivalence across
  a remapped database.
* `verify_native_restore` consumes the staged dump, the exact prior KVS
  proof, expected source checkpoint, and local root-reviewed `NativePolicy`.
  The policy pins PostgreSQL and Datomic Pro image IDs and scanner files.
  It verifies the original dump hash/mode/size, encrypts a transport-only
  copy for the build context, and sends the ephemeral key as a BuildKit
  secret. The native clone uses a single network-none RUN, isolated loopback
  PostgreSQL, tmpfs, fixed names and read-only SQL role. The role can only
  select KVS; the clone verifies row parity before and after native reads.
  The actual Datomic scanner recomputes both checkpoints, not copying
  expected source commitments. The independently verified digest must
  equal the expected checkpoint before a durable no-release receipt.
  No production container start/stop, no mounts of real source DB or session.
  Failure preserves intent, logs and encrypted transport (key removed);
  automatic retry is refused.
* Image IDs, fixed runtime code paths, owner-only proof directory and
  resource locks/guards still need to be enforced by the root coordinator.
  Building a clone is not proof of rollback, publication, source retirement,
  successful continuous operation or independent disaster recovery.

## Tests and acceptance

The Python tests verify typed records, strict source nonce, identity and
basis, tampered native schema/current/history checks, exact restored
checkpoint, replay refusal and fixed isolation flags. The offline Clojure
test verifies the commitment encoding without Datomic. These tests **do
not constitute native restore evidence**.

The separate hosted synthetic CI invokes the actual pinned Datomic Pro
distribution and PostgreSQL image in a disposable network-none fixture.
It creates two synthetic databases and add/retract history, opens them
read-only, exports a synthetic KVS dump, and runs the real clone adapter
to independently compare exact native observations. Only a successful
fixture run establishes that the implementation works for the pinned
image ABI; a live proof still requires a separately authorized deployment
and actual source/backup observation. There is no production connection,
private configuration or real data in the workflow.

Do not arm publication if this workflow fails, is skipped, or if source
checkpoint, clone native receipt, image pins or admissible runtime guard
are absent. No Google Cloud resource is changed by this adapter.

# JVM/schema immutable public artifact — no release authority

This is independent of the Node V2 workflow, profile and adapter. It creates
a candidate **public source** ZIP (not an executable JVM Docker image to use in
production). Github-hosted jobs build previous and candidate Local JVM images
only for disposable tests. The Contabo Datomic Pro writer uses a different
enrolled image and proof boundary. No host-side JVM phase, schema capability,
credential, database migration, rollback, announcement or publication is
enabled by this change.

## Admission contract

Master push only on JVM/schema build-input changes; artifact job remains
explicitly disabled unless independently enrolled owner sets
CONTABO_JVM_V2_ARTIFACT_ENABLED=true. Absence of artifact is a hard refusal
at root. Ordinary Node releases do not trigger the workflow. Exact repo ID 1317446134/name caioclavico/odisseu-zapbot,
first successful run, pinned .github/workflows/contabo-jvm-schema-successor-v2.yml
and exact Git builder tree. The root must independently enroll these pins and
a root-owned authenticated **read-only** GitHub metadata credential. The
independent verify_provenance function takes a ticket, exact GitHub ZIP,
independently enrolled baseline, api callback, workflow_sha and builder_tree.
It verifies exact current master, immutable run/source, actual artifact ID,
digest/size and rechecks the artifact's workflow run and repository identity.
It never grants release authority or trusts a Site's metadata.

The master artifact requires separately enrolled public repo variables:

- CONTABO_JVM_V2_PUBLIC_BASELINE: canonical ASCII JSON envelope with exact
  payload string and standard base64 Ed25519 signature over
  ASCII `odisseu-contabo-jvm-public-baseline-v2\n` + payload bytes.
- CONTABO_JVM_V2_BASELINE_SIGNING_PUBLIC: public DER SPKI base64.
- CONTABO_JVM_V2_BASELINE_SIGNING_PIN: independently pinned DER SHA256.
- CONTABO_JVM_V2_BUILDER_TREE: approved Git tree ID of web-deploy directory.

The signed payload contains protocol, repository, repositoryId, previousSourceSha,
previousVersion, profileSha256, publicTreeSha256, migrationInventorySha256 and fixtureSha256.
Public tree digest is SHA256 of canonical path→SHA256 inventory of all src/clj
CLJ/EDN/JSON, both migration families, deps.edn, Dockerfile.jvm and JVM storage
entrypoint. Schema digest is SHA256 of canonical ordered role→list of
{path,sha256}. Fixture pin is exact SHA256 of jvm_schema_fixture_v2.clj.
The initial previous source/bytes must first be independently reconciled to
the actual authoritative JVM runtime and native migration receipts, not
guessed from Node version/master. The current Contabo writer has local
patches and no authenticated public JVM baseline; this PR intentionally
does not enroll one.

Workflow obtains exact baseline ancestor and master source via Git archive,
rebuilds both disposable JVM images, runs existing XP reconciliation tests
with each without external network, and validates real additive schema changes
in isolated Datomic Local. No schema rename/retract/alter, unique, backfill,
custom tx function/data changes, dependency changes, deleted sources,
Dockerfile or entrypoint changes are admitted. Decoded EDN new migrations
must be maps describing new attributes only; existing migrations must stay
byte-identical and ordered; new migrations require contiguous IDs per DB.
The synthetic fixture applies historic migration list and new schema in
separate disposable Pokémon/platform databases, confirms preexisting data
survives and exercises old read/write behavior against the upgraded schema
without downgrading schema or restoring older data. Destructive fixture is
tested to refuse. This is **not production Datomic Pro compatibility proof**,
nor real app/image rollback. Explicit false flags preserve that distinction.

One artifact contabo-jvm-schema-successor-${SHA}, GitHub outer ZIP contains
one canonical contabo-jvm-schema-successor.json (not nested ZIP), bounds
64MiB whole compressed and expanded, 4MiB per source. Manifest binds previous
and candidate public source/schema digests, all source bytes and old/new
hashes, retained/additive classification and synthetic fixture/log pin.
Any Node change additionally needs Node artifact and adapter; a JVM source
artifact is never an authorization to ignore other roles or runtime files.

## Remaining blockers

Root install must independently reconcile JVM source to live exact image,
enroll the JVM/source/profile/fixture and native schema digests separately
from Node. A concrete adapter must perform safe fixed COPY or separately
authorized image derivation on the actual Pro writer, preserve runtime
configuration, test both retained and candidate writer against native
restore of a pinned checkpoint, classify schema compatibility with actual
installed receipt history, prove old code works on migrated native schema,
and prove actual rollback of code/image without data rollback. Root must
determine new schema digest from native DBs, not this public inventory, and
prove exclusive writer admission. Establish credential/pin enrollment and
signed baseline rotation for this role. Only then may the root local profile
grant writer/schema capability as defined in lifecycle_v2.py; this component
does not modify that authorization.

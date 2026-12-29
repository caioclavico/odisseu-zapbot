# Contabo Node successor V2 (development only)

Refs #374. Stacked on the generic lifecycle change (#381), which must merge first.
These files do not confer deployment authority and no production service is
installed or changed by this branch.

## What is executable

- CI packer: deterministically packages only root-reviewed public slots, binds
  both source revisions, package versions and exact ancestor bytes. The root
  builder rejects an old compiled bundle that does not match the actual holder.
  Neither dependencies nor supervision scripts can be replaced by this format.
- Root Node build: verifies exact provenance via an independently installed
  verifier; verifies the admitted running holder and the image parent; executes
  COPY-only builds with no network or production volume; refuses changed
  runtime configuration and non-Node changes.
- Offline candidate/previous images: same pinned fixture, exact file hashes,
  syntax checks and mandatory nonzero passing test count. Evidence is for
  code rollback readiness, not execution of production rollback.
- Prep proofs: KVS read-only snapshot, isolated KVS restore and authenticated
  local encryption use existing real primitives; separate independent native
  restore evidence is mandatory and no proof is minted if it is missing.
- Release phase semantics: explicitly ordered incumbent checks, verified
  encrypted backup, frozen/drained writer, fresh checkpoint and encryption,
  new candidate admission, fresh witness, release marker, READY and fresh
  telemetry. Both publication and explicit rollback preserve the latest
  checkpoint: never restore an older backup onto the running database.

## What still must be enrolled before panel deployment

A root-owned independently reviewed generic host adapter must supply real
phase controls, including physical single-writer verification, safe drain,
Node replacement/readmission, exact new admission and controller pins, fresh
local witness, release and telemetry repin. The native restore observer must
actually inspect isolated Datomic Pro with both database identities/current
bases, not only PostgreSQL rows. Master/CI provenance and Site V2 transport
must be wired to the same pinned local profile. Until then the executor has
no installed release authority and must not accept V2 jobs.

The current GCP source fence stays mandatory. Only an authenticated,
owner-approved irreversible source retirement proof may replace it once
all old bootable artifacts are controlled; no source-retired boolean from the
remote panel is accepted as a replacement.

JVM/schema and announced releases are deliberately refused by this concrete
Node profile; each requires its own reviewed adapter, evidence and Site
authorization. This is a reusable layer, not a claim that the deployed 0.24.4
adapter has been migrated or that any actual rollback was proved.

## Verification

Run local focused tests:

    python3 -B -m unittest discover -s deploy/contabo-datomic-pro/runtime/web-deploy -p 'test_*.py'

GitHub CI includes a separate disposable real Docker Node successor rehearsal
on a public Node base, network-none for all derivative builds, without
WhatsApp, credentials, real database or production authority. It is opt-in
only on CI; local test runs do not pull images or contact production.

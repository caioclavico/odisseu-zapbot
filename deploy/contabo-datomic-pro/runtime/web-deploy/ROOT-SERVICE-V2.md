# Contabo V2 common root service and transport (staged only)

Refs #374 and Site #375. Depends on #383, #384, #385, the native Datomic
checkpoint/restore adapter (#387), and reviewed immutable artifact workflow
and independent GitHub provenance verifier. The installation remains disabled.

## Executable orchestration

- Fixed root service uses a code manifest, root-owned enrollment profile,
  root Ed25519 key and independent Site public signing identity. An absent
  or changed profile, trusted host adapter, package, fixture, key or code
  refuses. The unprivileged transport has its own key, token and spool;
  no Docker, sudo, root journal or production mounts.
- Actual Site V2 fixed route protocol includes prep/proof/release poll and
  artifact, signed progress, proof and release receipt, readiness and root
  heartbeat. Root never trusts downloaded envelope or artifact without
  checking exact signed pin; root has no Site bearer. Transport's proof
  acknowledgement only schedules readiness and cannot authorize publication.
- Root coordinator consumes the same journal used by CandidatePipeline
  and Lifecycle; runs prepare, proof, durable immutable readiness/renewal,
  owner-authorized release, and terminal receipt replay/consumption before
  next candidacy. A failed/uncertain/orphan phase cannot be repeated.
  Heartbeat advertises prepareAllowed only when exact prior release receipt,
  consumed markers and independent live checks match. During work the
  heartbeat explicitly disallows another candidate.
- NodeRuntime composes the actual Node COPY-only build, offline fixture,
  real KVS proof/backup and independent native restore, exact drain,
  inert successor Docker creation, stage rendering, claim promotion,
  startup/release proof and Site telemetry repin modules. Retains exact
  public artifact and rechecks independent GitHub provenance during
  readiness and before release. No JVM/schema/announcement or rollback
  via this concrete Site Node profile.
- Progress refresh reports only signed, actual durable claims and completed
  stages. The terminal receipt remains independently authoritative.

## Enrollment and installation boundary

The complete code and systemd unit inventory may be staged into a disposable
root-owned directory using `stage_service_v2.py --source <reviewed source>
--target <new inert directory> --reviewed-pins <approved exact SHA map>`.
It copies only reviewed source/modules and fixed unit definitions; it does
not install or run services, transfer credentials, modify the bot, or
create production authority. The native checkpoint and GitHub provenance
modules are deliberately mandatory in the inventory; the branch cannot be
staged for deployment before both reviewed dependencies are present.

The concrete `admitted_host_v2.py` is now part of the separately reviewed
host bundle. It independently locates the exact current root claim,
enrollment, physical topology, stage seal/controller/release-proof bytes,
source GCP termination and exact READY/signed witness. Its native scanner
executes only the three independently hash-pinned read-only Clojure source
files in the existing credential-limited native-reader namespace. Full
history commitments are reused only when a fresh verified signed witness or
native read proves the same database identities and exact immutable bases.
The idle heartbeat uses lightweight READY/frame checks, not repeated full
history scans. Native restore uses the real isolated Datomic clone verified
in #387. A missing/wrong source, topology, code, credential ACL, scanner
headroom, native schema or current basis refuses.

## One-time host enrollment and activation

No actual host connection, credentials or production mutations were used to
author these files. After the reviewed code/tree and Site migration are
ready, the following commands are provided for an explicit owner-approved
one-time setup; **do not run until the exact local inputs are reviewed**.

1. Prepare the independently reproduced public build of the current
   0.24.4 revision and reviewed Node slots/fixture. Review exact source
   code/host template hashes, current root enrollment/claim/topology and
   V1 terminal receipt SHA, GitHub workflow SHA and builder Git tree.
   Obtain an independent read-only GitHub credential (repo Contents/Actions/
   Metadata read), directly on Contabo, never via chat/Site.
   Before staging anything, run the same command with `--precheck-only`
   and no `--target`. This reads only exact previously approved metadata,
   current READY/source/fence, reader capacity and public slot hashes.
   It reports revision/version, slot count, baseline match, memory and no
   release authority; no credential, native scanner, runtime mutation or
   installation occurs.

   If the previous public compiled build is not byte-for-byte reproducible,
   run `--capture-baseline-only --target <new root-private diagnostic
   directory>` with the same reviewed arguments. It captures only the
   locally approved public source slots, exact hashes and mismatch list.
   Raw compiled bytes stay private on Contabo: no upload or signed baseline
   is issued. Reproduce the exact pinned previous build (toolchain,
   dependencies and reviewed public hotfix source) and rerun precheck.
   If no reproducible public source matches the incumbent, explicitly
   approve one protected canonical baseline release through the existing
   sealed maintenance path, preserve current Datomic/session/checkpoint,
   confirm READY, then enroll that canonical published revision. Never
   treat a copied live bundle as independently built source or weaken the
   byte-exact check.
2. Run the root-local `enroll_host_v2.py --prepare-only --source <reviewed
   bundle> --target <new inert root-stage directory> --reviewed-enrollment
   <root-owned reviewed canonical JSON> --baseline <independently reproduced
   public tree> --fixture <reviewed fixture>`. The script verifies exact
   legacy terminal, active topology, native IDs/bases/schema/history and
   GCP source; refuses a non-reproducible prior compiled bundle. It creates
   the inactive root profile, code manifest, templates, native evidence,
   separate generated root-only baseline signer and public GitHub baseline
   variables. It neither installs nor starts services or changes the bot.
3. Enroll the exact public profile/keys and initial baseline variables at
   Site/GitHub and the separately approved Site-only Variables:write relay.
   After reviewing the captured enrollment receipt, invoke
   `install_prepared_v2.py --activate-executor-only --prepared <stage>
   --approved-receipt-sha256 <exact SHA> --github-token-file <root-local
   secret>`. Only old executor timers are disabled after exact terminal
   reconciliation. Only new root/transport timers are started, with the
   production controller explicitly unchanged. Any partial install retains
   activation intent and refuses repeating. V2 owner publish authority still
   requires signed exact Site ticket and root local proof.

The setup is one protected enrollment, not a terminal command per release.
After each successful durable V2 consumption, the root independently checks
actual public slot hashes against the retained candidate artifact/build,
mints a separate-key signed monotonic baseline rotation with exact terminal
and consumed receipt, and relays only public signed envelope to Site.
Site must confirm current GitHub variable read-back before the next
preparation. No per-release Mac, SSH or secret transfer is intended.
GitHub write credential is separate from the root read-only provenance key.
The concrete Node profile still refuses announcement, JVM/schema change and
live rollback until its corresponding reviewed adapter has been homologated.

The host-specific capture must succeed in reality before enabling V2. In
particular, the full native scan has a conservative reader memory threshold
(1.5 GiB); if current exact reader resources do not suffice, refuse and
separately review capacity/proof changes rather than risking the watchdog.
Existing GCP source fencing remains mandatory until authenticated permanent
retirement is approved and installed.

## Tests

Synthetic end-to-end coordinator exercises real candidate/lifecycle journal,
prepare, proof, receipt acknowledgement, immutable readiness, explicitly
signed release, terminal consumption and next-generation heartbeat.
Failure after release is preserved, repeat refused; renewal preserves all
non-time fields. Transport fixture checks exact path-bound signature and
artifact bytes; inert installer tests reviewed SHA pin failures. No VPS,
WhatsApp, real credentials, systemd or Docker mutation was executed.

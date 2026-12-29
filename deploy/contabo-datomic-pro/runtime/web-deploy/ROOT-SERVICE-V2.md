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

The actual one-time host enrollment still needs a reviewed, root-owned
`admitted_host_v2.py` providing `Evidence` and `Generation` from real
installed host data (no stub). In particular: exact installed physical
topology/controller/retirement/claim and source GCP observation; independent
native source and restored-clone scanner, pinned native IDs and current
bases; independent GitHub REST token, workflow SHA and builder Git tree
pin; known legacy terminal receipt and initial source revision; prior
terminal and consume reconciliation; actual stage/holder/PG/telemetry
observations. These must be homologated in an isolated equivalent host or
under separately approved protected production installation. They cannot
be derived solely from a Site ticket or static repository code. The root
profile requires the SHA of this specific verified adapter, fixture and
exact capabilities; no default host adapter or permissive fallback exists.

The fixed service entrypoint accepts only `root`/ `transport`, expects
public /etc configuration pinning the complete code manifest and exact
private profile SHA, and verifies all code before loading. The root
private profile binds the local fixture, reviewed slots and evidence module,
prior legacy receipt, Site public identity, workflow hash/tree, and Node-only
capability. Systemd service definitions are staged only. After independent
host proof and explicit owner approval, install root-owned files/credentials
and copy these fixed units; disable old executor timers only after exact
terminal reconciliation, and start **only** new executor/transport timers,
not the WhatsApp bot. Verify signed Site heartbeat, proof receipt and
publication end-to-end before enabling V2. Existing GCP fencing remains
mandatory until its separately approved retirement proof is installed.

## Tests

Synthetic end-to-end coordinator exercises real candidate/lifecycle journal,
prepare, proof, receipt acknowledgement, immutable readiness, explicitly
signed release, terminal consumption and next-generation heartbeat.
Failure after release is preserved, repeat refused; renewal preserves all
non-time fields. Transport fixture checks exact path-bound signature and
artifact bytes; inert installer tests reviewed SHA pin failures. No VPS,
WhatsApp, real credentials, systemd or Docker mutation was executed.

# Generic root Node controls, staged only

Refs #374. Depends on #381 then #383.

The sealed 0.24.4 operational source was examined locally. Its control
algorithms have permanent exact bindings (controller, enrollment, claim,
topology, holder PID, source VM, stage). These new modules extract reusable
operations without relaxing these bindings.

* `root_node_controls_v2.py`: actual fixed Linux namespace HTTP status,
  enter and freeze calls, fixed systemd service controls, once-only durable
  drain intent and exact local controller revocation. The retired GCP source
  must be independently rechecked before any enter and before revocation.
  Exact telemetry exporter SHA, schema and new READY/head binding are
  required for repin. The only exporter code changes are five unique
  AST string constants; preserve destination, credentials, schema and all
  other code. Old pair and intent preserved; no automatic retry.
* `node_readmit_staged_v2.py`: actual fixed Docker create and network connect
  with independent exact topology/holder/profile verification, same
  read-only root filesystem, resource limits, network IDs, mounts, env,
  command and reviewed seccomp policy as the incumbent. No arbitrary
  candidate Dockerfile or mount; no real token reads. Environment is
  passed only in a temporary root-only file, removed after use. The
  original holder is retained; the new holder stays stopped.
* `stage_code_v2.py`: actual controller/start/release candidate source
  generation from three exact independently pinned root-local source
  templates. Bounded AST changes to stage, predecessor claim, minimum native
  bases, status markers and generated code pins only. GCP source query,
  identity, all source and import proof checks and witness code remain.
  New files are inert, root-local and receipt-pinned, not installed.
  Tested compile-only with the exact known local 0.24.4 templates (3/3),
  without executing their code or committing host-specific values.

## Production installation boundary

No generic activation is provided by this module or authorized in this
change. The generic transaction must still implement the root-local,
independently observed native Datomic checkpoint and restore, then
journal-controlled claim rotation and *sole-holder* promotion: remove only
the exact retired old Node after the new candidate is validated, archive
old claim/topology/enrollment/release markers, bind fresh claim and witness
pins to the preserved writer, validate all prepared topology, and install
the generated controller/proof/start files and service definition. The
currently installed production guard recognizes the legacy version-specific
stage format; its explicit adoption of release-SHA stages must be separately
reviewed and tested with the new journal. Until these actions and the
installed source/master/provenance/Site bindings are proven, do not invoke
phase controls on production. No adapter grants root authority from a
remote request.

The concrete control tests use synthetic state only. No containers, service
timers, GCP calls, WhatsApp sends or production writes run during these tests.

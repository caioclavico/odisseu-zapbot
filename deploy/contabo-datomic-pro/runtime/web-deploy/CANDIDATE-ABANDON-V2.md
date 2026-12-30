# Protected abandonment of a failed image-only V2 generation

Scope is intentionally the first V2 candidate over the already proven canonical
legacy receipt. The existing active record and both claims remain immutable.
No prior release claim, successful image receipt, backup, protected observation
window, proof, or other stage may exist. The new owner-signed approval uses
`odisseu-contabo-candidate-abandon-v2\n` + canonical ASCII payload; standard
base64 Ed25519 signature; max 30 min to durable claim. The precise successor
artifact ID/run/digest/size must be independently verified against GitHub.
The same journal lock is held across validation, claim, terminal and rename.
The terminal is NOT a consumed or successful proof. The active file is renamed
byte-for-byte into the immutable abandonment archive only after the terminal
is durable. If interrupted, the original intent blocks all automatic retries.
The next candidate must exactly match the approved successor SHA/version and
artifact digest/size; its normal independent provenance and proof checks remain.

Deployment integration is not authorized by these files. Install a root-local
reader with a separately reviewed read-only snapshot of controller PID/code/start,
all eight holder IDs/images/PIDs/start times, existing exact physical topology,
current witness, source retirement, writer-open/WhatsApp READY, and signed
baseline slot hashes. Check original legacy receipt. No new scan/window is
authorized. Wire the authenticated pull and signed completion transport only
after owner approval. Completion is a read-only resend of the persisted terminal.

Code-only transition: pause only V2 executor timers, independently verify old
and new code manifest hashes and exact changed module inventory against the
reviewed source, get signed Site owner approval binding old/new manifests,
profile **unchanged**, exact failed receipt, previous legacy receipt, reviewed
source and expiry. Preserve original code directory and all journal/ledger
bytes; stage new immutable files separately, verify all hashes before switching
service code, append durable intent/receipt, never alter workflow/builder/
profile/fixture/pin variables silently. Fresh independent incumbent and
image-only proof checks are required before and after; ambiguous install refuses
continuation. Existing profile transition bootstrap is not reused (it requires
an unused journal). This PR/local patch does not implement or activate the
privileged installation/transport. No production mutation is performed here.

## Reviewed local executor upgrade (manual one-shot)

`recovery_code_entry_v2.py plan <exact reviewed commit>` (run as root using
`/usr/bin/python3 -I -B` from a separately hash-verified helper package) stages
only exact reviewed code files from the fixed GitHub repository. It emits the
public review request for the separate owner approval, including exact
old/new manifests, failed receipt and live authority snapshot digest.
The Site approval domain is `odisseu-contabo-recovery-code-v2` with a 30-minute
claim window and independent owner decision. Save the acquired signed
approval as a root-owned 0400 file. Stop only the two V2 executor timers,
wait until both V2 services are inactive or failed with MainPID=0, then run
`recovery_code_entry_v2.py install <same commit> --approval-file <root-owned file>`.
No automatic service start/stop occurs in this command. It archives old code
and transport config, preserves every profile/enrollment/journal byte and
rechecks incumbent snapshot and baseline before terminal. Restart only the
two V2 timers after verified success and separate operator authorization.
Do not repeat if refused after a durable intent. No production runtime
container is started or stopped by this workflow. The new transport then
polls for the separately owner-approved abandonment and re-emits the persisted
signed completion; ordinary prepare/proofs/release controls remain.

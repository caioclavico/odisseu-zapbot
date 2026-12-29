# Public baseline rotation after a durable Node publication

The initial independently enrolled reproducible public baseline and signer
remain prerequisites. This component cannot bootstrap a guessed baseline,
sign deployment authority, update credentials, or publish a release. It
only advances the public baseline to the exact already-published Node
successor, after a durable successful root consume.

## Root side

Use a **dedicated root-local Ed25519 baseline enrollment signer** (not the
Site key, machine heartbeat key or read-only GitHub credential). Root
retains the private key; configure the public SPKI and its SHA-256 pin
independently in GitHub and the relay. The initial public baseline is
the canonical signed envelope described in GITHUB-NODE-SUCCESSOR-V2.md.
Root calls:

```python
raw = mint_rotation(journal,
    prepare_ticket=prepared_ticket,
    plan=exact_local_plan, terminal=exact_local_terminal,
    consume_sha=durable_consume_receipt_sha256,
    previous_envelope=exact_previous_root_baseline_envelope,
    artifact=retained_immutable_github_zip,
    built_raw=retained_root_built_v2_receipt_bytes,
    policy=enrolled_node_policy, observe=trusted_holder_observer,
    read_slot=trusted_node_slot_reader,
    public_key=baseline_signer_public_spki_b64,
    public_pin=baseline_signer_public_spki_sha256,
    sign=local_baseline_signer)
```

The function acquires the existing exclusive host journal lock. It verifies
the exact terminal receipt, both durable prep/proof consumed markers,
plan, authenticated CI artifact and build receipt pins, previous public signed
baseline, enrolled profile and all actual running Node slot hashes. It
requires the authoritative runtime to be READY, source retired, writer open,
native checkpoint nonregressed and the holder unchanged. It refuses rollback,
JVM/schema change, skipped/failed/uncertain publication and baseline policy
changes. The output is signed twice: the new canonical baseline and a
rotation transaction binding previous and next envelopes to durable root
receipts. The caller must persist the exact pending rotation bytes before
transport and never reconstruct an uncertain write with new claims.

The root posts via the existing authenticated root machine transport:
`{kind:"root-baseline-rotation-v2",rotation:<canonical ASCII string>}`.
The outer canonical rotation envelope has exactly three string keys:
`payload`, `signature` (standard base64 Ed25519), `nextEnvelope`
(the exact canonical nested public-baseline envelope string). Signature
covers ASCII `odisseu-contabo-baseline-rotation-v2\n` + payload bytes.
Payload keys:

- protocol = odisseu-contabo-baseline-rotation-v2
- repository = caioclavico/odisseu-zapbot
- repositoryId = 1317446134 (integer)
- previousEnvelopeSha256, nextEnvelopeSha256 (exact canonical bytes)
- sourceSha, version, profileSha256 (new baseline source/version)
- releaseTicket, releaseReceiptSha256, consumeReceiptSha256 (durable root
  terminal and consumed lineage, private relay only)

The nested envelope is signed separately under the existing baseline domain
and key. The relay independently verifies both signatures and requires
the exact current completed and consumed generation, exact previous GitHub
variable bytes and strict forward version order with unchanged Node policy.
Root increments no guessed sequence, and rollback cannot decrease the variable.

## GitHub relay

The relay must be the **exclusive** writer of
`CONTABO_NODE_V2_PUBLIC_BASELINE` (GitHub's variable API does not provide
a compare-and-set precondition). The owner must separately enroll a
GitHub App installation credential restricted to repository ID 1317446134,
Variables:write and required Metadata:read. Do not reuse the independent
root Contents:read/Actions:read token, grant repository-wide unrelated
privileges, set the signer key from an incoming message or let the Site sign
a baseline. No real credential, variable write or GitHub permission change
is made by this PR.

The reference `github_variable_writer(token)` exposes only fixed HTTPS
repo-id validation, GET and PATCH of the specific baseline variable;
redirects disabled, bounded response, no arbitrary URL or secret logging.
`rotate_variable` is a tested local journal reference for the private Site
relay's durable CAS-equivalent transaction. The Site implementation uses
its own serial D1 intent for this same rotation. Read the exact existing
envelope, independently verify latest terminal/consume lineage and signatures,
record durable intent, re-read before the write, PATCH the next envelope
only, and read back byte-for-byte. If ambiguous, preserve intent and do not
retry; reconcile only when the exact already-installed next envelope
matches the durable intent. Refuse stale, rollback, fork, concurrent writer,
unknown prior or missing receipt. After verification mark the rotation
applied; an identical replay can return the same receipt without another
PATCH. No current generation can advance without exact consumed root
evidence. An owner separately modifying repo vars invalidates the rotation
and requires controlled reconciliation.

Only the nested public source/policy/file hashes envelope is written to
GitHub. Private terminal/consume bindings are never written to GitHub vars.
The subsequent master push then compiles against the newly enrolled public
baseline, independently proving reproducibility before a successor artifact
exists. This workflow still fails closed if a previous build cannot
reproduce actual deployed bytes. Until the root signer, relay and first
baseline are independently enrolled, automatic rotation remains unavailable.

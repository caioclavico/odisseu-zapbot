# Root-authenticated V2 announcement intent (development only)

Refs #376 and #374. This change **does not enroll or enable** announcement
authority in production or install a signer or V2 ingress.

The Node runtime defaults to no announcement authority. Only trusted local
runtime configuration may select:

* `RELEASE_ANNOUNCEMENT_AUTHORITY=root-v2`: requires an independently enrolled
  Ed25519 public SPKI (standard canonical Base64) in
  `RELEASE_ANNOUNCEMENT_ROOT_SPKI`; the exact 48-hex release ticket in
  `RELEASE_ANNOUNCEMENT_WINDOW_ID` and exact 40-hex revision in
  `RELEASE_ANNOUNCEMENT_IMAGE_SHA`; and the existing group-batch/announcer
  gates. A file cannot select the authority or key. No plaintext batch,
  pilot or legacy scope can substitute for the signed scope.
* `legacy-v1`: explicitly enrolled historical path, separate from root-v2.
  If a release window/revision is configured, it requires the legacy window
  scope; unbound local pilots/batches are a separate explicit legacy use.
* Missing/unknown authority or invalid V2 public key: no announcement.

The local root producer `queue_after_ready` requires a trusted `sign_root`
callback and calls `enqueue` with one object:

```json
{
  "protocol": "odisseu-contabo-announcement-scope-v2",
  "payload": "<base64url of root-generated canonical private scope bytes; no padding>",
  "signature": "<base64url of 64-byte Ed25519 signature; no padding>"
}
```

The Ed25519 signature binds `UTF8(protocol + "\\n") || payload_bytes`.
Root-side validated release terminal, latest release, exact approved text
preview, positive current membership/168-hour activity and opt-out gates
remain unchanged. Orphan/unresolved claims now block announcement enqueue.
The local V2 ingress must independently verify authority/identity and
store this envelope unchanged before opening the local delivery gate.
Node re-verifies the root signature over exact bytes and validates signed
recipient IDs, the approved content hash, fingerprint and expected window/
revision. Its local frozen batch is bound to the authenticated payload hash.
Neither a recomputed preview digest nor changing a Node-owned local file is
sufficient to forge root authorization.

The durable Datomic per-release/group idempotency and per-recipient current
membership/activity/opt-out checks are still required. There are no real
messages or production credential reads in the tests. Any future installer
must explicitly provision the private root signer, independent trusted
public key config, exact release V2 ingress and unsupported-capability
refusal, and prove no announcement settings are inherited into unrelated
release/rollback windows. Do not enable V2 announcement production on the
basis of synthetic verification alone.

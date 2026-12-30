# Signed bootstrap executor profile transition (no release authority)

This is a **one-time bootstrap repair**, not a generic capability or policy
change. It supports exactly the first V2 executor migration before any V2
generation has been issued, claimed or recorded. It never starts/stops the
production controller, Node, writer, PostgreSQL or Datomic; never restores a
database or repeats the native scan. A historical V2 generation requires a
separate reviewed protocol.

The incident was confirmed by an isolated real AMD64 build: the root-signed
0.24.5 compiled JS hash did not reproduce; the six static public slots did.
The corrected CI materializes the original immutable signed public artifact.
The new workflow and full builder tree must be explicitly enrolled; changing
one GitHub variable, accepting a new image or rewriting the old genesis is
not an acceptable repair.

## Preconditions and exact wire

Keep the original canonical runtime revision 7529fe2a, version v0.24.5,
terminal receipt, current claim/topology/enrollment, all seven slot hashes,
fixture, evidence code, host profile, Site public key, root/transport and
baseline keys. Only the workflow SHA256, builder tree SHA40 and the one
installed CI-facing packer adapter byte digest change. Site owner must approve
the exact reviewed Git commit whose builder tree/workflow/packer byte
commitments the root independently queries using its existing read-only
GitHub credential.

1. Produce the read-only public pin proposal from the exact reviewed commit
   with `profile_transition_host_v2.py --phase plan-public --reviewed-source-sha
   <40hex> --builder-tree-sha <40hex> --workflow-sha256 <64hex>`. This is
   not an approval, install, release, or timer operation. It rechecks the
   root terminal and public slots and does not sign.
2. Site stages a durable owner-authorized transition intent, freezes all V2
   prepare/proof/release issuance (old and new profiles), and checks there
   are **no V2 generations/tickets**. It leaves the existing genesis and V1
   receipts intact. Site signs a canonical wrapper
   `{payload:<ASCII canonical JSON>,signature:<standard-base64 Ed25519>}`
   over `odisseu-contabo-profile-transition-site-v2\n` + payload. Payload:
   `protocol`, `action:'prepare'`, `transitionId` (48hex), old/new profile,
   genesis, builder tree, workflow and code manifest hashes,
   `terminalReceiptSha256`, `oldBaselineSha256`, `reviewedSourceSha`,
   `approvedAt`, `expiresAt` (maximum 30 minutes), `releaseAuthority:false`.
   The exact fields are the module's APPROVAL_FIELDS.
3. After separate owner authorization, stop **only** the two V2 executor
   timers; don't stop, reset or kill services. Wait for both oneshot services
   to return exact successful inactive/dead PID0; any in-progress or
   unexpectedly failed state refuses. The root adapter refuses any pending
   inbox file, active/orphan or historical V2 job data. It independently
   binds the controller PID, exact all eight holder IDs/images/PIDs,
   release marker and current identity/witness. The existing signed
   terminal and all seven exact local public slot hashes must match. The
   Stage is root-owned, exclusive, no private key copying or data snapshots.
4. Root `--phase prepare --site-receipt <root-owned 0400 signed receipt>
   --approved-receipt-sha256 <64hex>` derives exact new profile, re-signs the
   **same** baseline public slot hashes with the same baseline key under the
   new profile, downloads only exact reviewed packer source and stages the
   new immutable code closure. It records old/new profile/manifest/baseline/
   genesis and transition in root-owned write-once ledger files. It emits a
   root-machine signed `release/profile-transition` event with
   `{kind:'root-profile-transition-v2',transition:<canonical payload string>,
   newBaseline:<canonical signed baseline envelope>}`. The exact fields
   are TRANSITION_FIELDS. Site independently verifies both signatures,
   owner approval, unchanged baseline public slot/source/version/fixture
   identity, prior terminal, exact old GitHub vars, and durable no-job fence.
5. Site returns a NEW signed approval with `action:'activate'`, identical
   old/new pins and the additional `transitionSha256` and
   `newBaselineSha256`, bounded validity and same transition ID. This
   authorizes only the executor metadata/file switch, not a deploy. Root
   `--phase activate --site-receipt <root-owned 0400 signed ACK>
   --approved-receipt-sha256 <64hex>` revalidates all prior guards, code,
   signatures, exact approved Git source, fresh authority. It records an
   activation intent BEFORE any file switch, archives the unchanged old
   executable code directory and all public pinned metadata, swaps only
   executor code/profile/baseline/public transport config and re-proves the
   same controller/holders/marker and exact signed public slots. It does not
   restart anything. Durable `activation.complete` binds receipt hash and
   transition to new profile. Emits `release/profile-transition-complete`
   with `{kind:'root-profile-transition-complete-v2',transitionId,
   transitionSha256,activationReceiptSha256,profileSha256,claimedAt,releaseAuthority:false}`.
6. Site verifies exact root completion, archives old genesis and appends a
   separate migration ledger (never changes old genesis), relays only the
   signed baseline and exact new builder tree pin with strict old-value
   reads, single writer and exact readback. Any uncertainty refuses; no
   repeat PATCH after ambiguous outcome. Permit only new-profile heartbeat/
   genesis/readback during migration; ordinary jobs remain blocked. Site
   must select effective genesis from the admitted transition and exact new
   profile only, with original terminal SHA as lineage.
7. After independently verified Site relay completion, owner authorizes
   restarting the two V2 executor timers, not the bot. Site clears the
   maintenance fence only after fresh root heartbeat for the new profile,
   prior terminal digest, exact completed transition and exact GitHub
   readback. A corrected candidate master commit must already be independently
   reviewed and approved, with exact enrolled builder/workflow and green
   artifact CI; no candidate source/version is implicitly promoted here.

## Failure and replay

Exclusive intent prevents repeated effects after any interruption. A failed
activation leaves timers inactive and preserves old code/profile, signed
approval, old/current metadata and intent. It is not automatically reconciled
or rolled back without an independently verified owner-approved recovery. The root claims activation only immediately before
the durable intent, while the signed Site ACK is still current; completion
may arrive after expiry only with that exact timely root-signed claimedAt.
The root may re-sign a **saved** pre-activation packet via
`--phase emit-prepare --transition-id <48hex>` (only before activation intent)
or the exact durable completed receipt via `--phase emit-complete
--transition-id <48hex>`; this never reruns the switch. The machine envelope
has a fresh nonce and 25-second transport window; exact Site readback is
idempotent, conflicting payloads/replays must refuse. Never permit a mere
HTTP 200 to authorize activation; verify the Site Ed25519 ACK.

All commands here are future approved operations. The tools are standalone
reviewed setup code, not loaded into the production root executor code
manifest. A one-time local bundle must independently verify exact source
hashes and installed public code manifest before importing the helpers. Root
uses existing signer keys locally, never copies or outputs credentials. Use
a separately restricted unprivileged one-shot systemd transport with the
existing scoped Site credential and `profile_transition_relay_v2.py`, not a
root network POST. Preserve Site ACK in a root-owned 0400 receipt before the
next owner approval. This setup and the Site backing ledger must be staged,
reviewed and separately activated. No installation/deploy is performed by
repository tests.

## Tests

Synthetic Ed25519, exact isolated directory switches, signed baseline
unchanged, GitHub exact repo/commit/tree/bytes, old profile archive,
active/orphan refusal, replay/expiry/hash mismatch, drift before and during
intent, unprivileged fixed relay routes and no-authority acknowledgments.
No real token, host, production container, network, or user data used.

## Isolated bundle entry point

Stage only the four reviewed files in the separate root-owned
`/opt/odisseu-contabo-profile-transition-v2` (directory 0755, each file and
canonical manifest 0444). Manifest protocol
`odisseu-contabo-profile-transition-bundle-v2` lists exactly the four file SHA256
hashes: profile_transition_entry_v2.py, profile_transition_v2.py,
profile_transition_host_v2.py and profile_transition_relay_v2.py. Verify the
entry file's SHA against independent reviewed source *before* invoking
`/usr/bin/python3 -I -B <entry.py> --bundle-sha256 <approved manifest hash>
--role host ...`. The entry independently verifies the whole manifest and
installed code/config before importing any adapter. The relay invokes the
same pinned entry with `--role relay --phase prepare|complete` under the
existing dedicated transport user, with stdin containing the root-signed
public packet and only the existing Site token mounted as a systemd
credential. A reviewed transient unit must retain the existing V2 transport
sandbox (NoNewPrivileges, empty capabilities, ProtectSystem, ProtectHome,
PrivateTmp, PrivateDevices, no Docker socket, inaccessible production and
root identity directories). Not a new always-running process or a token copy.

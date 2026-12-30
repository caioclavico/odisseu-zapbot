# Repeated prior-restoration V3 (no release)

Separate owner-authorized executor epoch transition. Does not publish,
restore a database, restart a bot, consume a failed candidate or relabel
a failure as a completed publication.

- The current failed plan retains its original legacy priorReleaseReceiptSha256
  value (null). Parent authority is verified independently through signed
  V2 anchor or consecutive V3 receipts and completion acknowledgments,
  capped at eight completed epochs including the anchor.
- One to eight ordered physical recovery ledgers per failed epoch preserve
  failed journal/plan bytes, previous claim, revoked controller stage,
  fresh native checkpoint, prior READY proof and telemetry repin. The first
  migration recognizes the reviewed fixed 0.24.5 restoration directory;
  subsequent root-created directories use failed plan digest and sequence.
  Unexpected partial/extra matching ledgers reject.
- Review stages only immutable public code, signed baseline, manifest and
  host metadata. The path is the canonical request digest. The distinct
  signed stage and activation ACK are mandatory. Old failed journal,
  ciphertext, proofs, code, and previous genesis record are archived.
  Site baseline CAS and genesis handshakes precede new prepare authority.
  No timer start is part of the transition.
- Full archive inventory is verified during review/activation, not each
  heartbeat; runtime verifies signed chain and exact historical journal.
  Expired approvals require authenticated root no-claim proof after checking
  the immutable original prefix and fresh full current recovery chain.
- Initial migration requires exact tested #416 systemd transient unload
  fix SHA256 2d05ac49700cf194fc846c1b7b6bcc9f6f96765829d2052050767a3c4df6d087.
  Subsequent controller code changes require explicit review.
- Supported consecutive recovered epochs have the same prior runtime,
  Node-only, no schema or announcement. Ordinary successful publication,
  differing topology or unsupported recovery sequences require separate
  lineage review. No fallback/reset.

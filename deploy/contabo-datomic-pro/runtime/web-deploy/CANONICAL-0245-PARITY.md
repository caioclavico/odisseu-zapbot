# 0.24.5 canonical Node bootstrap parity (no release authority)

The first 0.24.5 public CI artifact was compared by exact SHA-256 with the
authoritative 0.24.4 holder. There were 71 identical paths, five expected
release slots, and seven differences. The five runtime modules below are
restored from the original, already reviewed production image candidates;
their bytes match the read-only comparison exactly. They must **not** be
copied over the incumbent during a canonical bootstrap: matching hashes are
required instead.

- `src/js/dashboard/odisseu-dashboard.cjs`: 861eaf21d5ba1616ff5fbb78ec460bc148343a0c749a434f9c6c1d191980e309
- `src/js/dashboard/web/admin.html`: 561033102bdb19d9208b68d2352f63dff34a9f3c2f6b6918924acc08c141bff4
- `src/js/dashboard/web/dashboard.js`: c7970e1b9acd1c59dfb085ced62a0daf99ca50b5effca8e137d3f9da4c5af489
- `src/js/observability/odisseu-resource-monitor.cjs`: 98dbd8d1383d0bd09d70fbc4dcd9c400c592b74d5d5d950edb9987868a8f7a96
- `src/js/runtime/contabo-supervised-node.cjs`: 3efb499c20f94504d851aa604fff49ea617a0eb001b20a128e22030e0450d216

The two intentional public differences need specific review:

- `src/js/observability/odisseu-telemetry.cjs`: live 3f730c6b38222be631504880f730c72562882a587c0e01eb6d87089095644c60;
  candidate combines its durable recordActive24h aggregates with existing dev
  confirmed-active 168-hour local group intersection
  (e0d4f592b9049d6023d8024dd7653071867083537ec54f7028f2494fd152060a).
- `scripts/lib/release-bootstrap.cjs`: live 3ff4dac6aac6066f7f4447a9378b7cb690ec1b95a23aac48d31c250f5066dc07;
  candidate 45acd6d5b472c2a52e09a8fbd35df198343fcd9e764cda0e6fc9fa9e37e19efa
  remains the reviewed strict V2 signed scope implementation. A legacy or
  unauthenticated envelope must not authorize a V2 announcement.

The only proposed initial COPY allowlist is these two paths plus
`target/main.js`, `package.json`, `package-lock.json`, `CHANGELOG.md`,
`src/js/adapters/whatsapp/odisseu-group-admin.cjs`. The remaining public
inventory must match; the prior live seven file hashes and independently
built new artifact hashes must be pinned. This is not a relaxation of
the ordinary V2 Node profile, and does not authorize publication or sending.

The CI artifact contains public application files only. Its full Docker
image is for independent rehearsal and must never replace the protected
live parent. Before the eventual one-time owner-approved publication:
build an inert COPY derivative retaining the exact incumbent entrypoint,
mounts, image layers and security config, verify changed and unchanged
public hashes, test isolated fixture (including frozen writer/hydration
and authenticated telemetry), preserve exact native checkpoint and rollback
proof; then publish without announcement through the protected existing
release gate. Baseline minting requires independent exact public hashes
after that release. No credentials or private data belong in the artifact.

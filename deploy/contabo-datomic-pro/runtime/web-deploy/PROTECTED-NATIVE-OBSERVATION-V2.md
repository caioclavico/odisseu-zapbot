# Explicit same-authority native observation window

A real active-source scan refused at the strictly checked fresh-basis bracket.
The actual reason is limited to the fresh-basis phase; the most likely
explanation is an admitted write during historical observation. It is not
evidence of data loss. The equality check is not removed or weakened.

The bootstrap operator must explicitly authorize a short game-maintenance
window (`--prepare-only --protected-observation`). Normal read-only precheck
and normal prepare do not silently close writes. The existing controller,
claim, topology, all holders, release marker and WhatsApp session remain in
place. No bot restart, publication, claim promotion, or database restoration.

1. Revalidate exact current authority, retired old source, healthy Node,
   writer open and fresh native witness. Record immutable window intent.
2. Invoke **ENTER exactly once**, await quiescence and drained writes
   (up to 45s). Persist counters. Invoke **FREEZE exactly once**, await
   all reads drained (up to 90s). No new game reads/writes are admitted.
3. Require two distinct signed witness frames at stable post-drain bases
   (up to 20s), then verify exact controller/holder/claim/release marker
   again. Run the pinned native source scanner (180s timeout). Its exact
   immutable DB IDs and bases must agree with the frozen witness. The source
   scanner still independently reconnects and verifies both bases unchanged.
4. Revalidate authority, drained counters and exact frozen bases. Invoke
   existing authenticated **RESUME exactly once**, under the writer's
   existing physical lease, native basis, schema and migration seal checks.
   Verify the same writer opens and Node is READY. Persist resume receipt.
5. Enrollment remains inert. If a read-only scanner refuses but has a
   definite terminal process receipt, and no fresh-basis contradiction or
   authority/counter/basis drift occurred, the same authority may be safely
   resumed; enrollment still refuses. If ENTER/FREEZE/RESUME is ambiguous,
   a witness or holder changes, scanner times out or fresh-basis itself
   refuses, preserve the journal; do not repeat a POST. Diagnose actual
   writer phase and counters independently before an operator-approved
   reconciliation; an in-flight or unknown scanner cannot be ignored.

A user may see game commands temporarily unavailable during the window.
The actual full-history duration is not yet proven on production; hard
bounds apply per operation, not a promise of elapsed time. The writer's
existing guarded resume must succeed; no bypass is available.

## Web runtime follow-up

This PR wires only explicit bootstrap enrollment. Do not enable automatic
Node V2 preparation/proof publication on the basis of this bootstrap test.
Existing generic live checks repeatedly request full history; this is
unnecessary and can race with writes even after enrollment. The web
coordinator must distinguish independently signed *live authority* (exact
holder, claim, source retirement, witness IDs/bases, and current schema)
from a *native checkpoint* (complete immutable native digest). The latter
must be acquired in a separately authorized short observation/backup window,
bound to an exact dump, and recomputed at frozen release. Retain the actual
proven checkpoint and separately compare fresh native witness basis;
never relabel a previous digest as representing a later basis. Offline
restore/fixture builds happen after resumption. Until that contract and
its guard tests exist, preparation must remain fail-closed.

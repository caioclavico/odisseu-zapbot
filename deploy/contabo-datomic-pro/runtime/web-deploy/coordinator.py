"""Single-flight fixed-phase orchestration. No installed production adapters.

Adapters are local trusted code, NOT selected by a Site ticket. This module
has no access to the host, network, Docker, shell or WhatsApp. Synthetic tests
exercise intent-before-effect, fresh release guard and failure preservation.
"""
from dataclasses import dataclass
from typing import Callable
from plan_contract import Admission,HEX64,matches,require
from phase_journal import Journal,PHASES

Receipt=Callable[[Admission],str]
@dataclass(frozen=True)
class LocalAdapters:
 preflight:Receipt
 backup_verified:Receipt
 writer_drained:Receipt
 checkpoint_verified:Receipt
 candidate_readmitted:Receipt
 frozen_verified:Receipt
 release_attempted:Receipt
 whatsapp_ready:Receipt
 telemetry_restored:Receipt
 completed:Receipt
 # Revalidate live authority immediately before committing release intent.
 # Must independently prove fresh signed witness, exact admitted topology,
 # current checkpoint, old source fenced and Node child absent.
 fresh_release_guard:Callable[[Admission],bool]

class Coordinator:
 def __init__(self,journal:Journal,adapters:LocalAdapters,on_progress=None):
  require(type(adapters) is LocalAdapters,'local-adapters-required');self.journal=journal;self.adapters=adapters;self.on_progress=on_progress
 def progress(self,state):
  if self.on_progress is not None:
   try:self.on_progress(state)
   except Exception:pass
 def publish(self,admission_factory:Callable[[],Admission],now:Callable[[],int]):
  # Admission factory performs signature, master and local receipt checks
  # UNDER the same exclusive host lock that guards all ten local phases.
  with self.journal.lock() as journal:
   admission=admission_factory();self.progress(journal.claim(admission,now()))
   for phase in PHASES:
    try:
     # Guard runs before the release intent; after a crash, never re-run a
     # partially committed release, even if WhatsApp is not yet READY.
     if phase=='release_attempted':require(self.adapters.fresh_release_guard(admission) is True,'fresh-release-guard-refused')
     self.progress(journal.begin(phase));receipt=getattr(self.adapters,phase)(admission)
     require(matches(HEX64,receipt),'phase-receipt-invalid');self.progress(journal.finish(phase,receipt))
    except BaseException:
     # Preserve evidence, never try another phase or automatically restore
     # an old checkpoint (there may be new committed writes after release).
     self.progress(journal.fail_preserved('manual-reconciliation-required'))
     raise
   return journal.close_success()

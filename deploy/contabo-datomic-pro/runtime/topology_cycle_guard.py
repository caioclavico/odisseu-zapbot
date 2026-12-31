"""Root controller composition for the existing deployed 19s witness contract.

No Docker access, signing, source proof, claim or service action. Controller
must still perform its independent source/native/topology witness checks twice
and call finish only after the normal emitter result. This module does not
alter the deployed lease or authorize any runtime change.
"""
import time
from physical_topology import TopologyRefused,sha

class TopologyCycleGuard:
    def __init__(self, verify, mono=time.monotonic):
        self.verify=verify
        self.mono=mono
        self.previous=None
        self.coherent_previous=None
        self.deadline=None
        self.pending=[]
        self.coherent_pending=[]
        self.resampled=False
        self.fenced=False

    def begin(self):
        if self.fenced or self.deadline is not None:
            raise TopologyRefused("topology-cycle-state")
        # Existing *deployed* cycle budget, not a new lease or extension.
        self.deadline=self.mono()+15.5
        self.pending=[]
        self.coherent_pending=[]
        self.resampled=False

    def consume_resample(self):
        if self.resampled or self.deadline is None or self.mono()>=self.deadline:
            return False
        self.resampled=True
        return True

    def observe(self):
        if self.fenced or self.deadline is None or len(self.pending)>=2:
            raise TopologyRefused("topology-cycle-observation-state")
        private=[]
        def record(proof):
            if private:raise TopologyRefused("topology-cycle-duplicate-private-proof")
            private.append(proof)
        result=self.verify(prior_continuity=self.previous,absolute_deadline=self.deadline,
                           consume_resample=self.consume_resample,coherent_prior=self.coherent_previous,
                           coherent_record=record)
        if private:
            if self.coherent_pending and private[0]["kernel"]!=self.coherent_pending[0]["kernel"]:
                raise TopologyRefused("topology-cycle-kernel-continuity")
            self.coherent_pending.append(private[0])
        digest=result.get("holder_continuity_sha256")
        if not sha(digest):
            raise TopologyRefused("topology-cycle-continuity")
        if self.pending and digest!=self.pending[0]:
            raise TopologyRefused("topology-cycle-not-exact")
        self.pending.append(digest)
        return result

    def finish(self, accepted):
        if type(accepted) is not bool or self.deadline is None:
            self.fenced=True
            raise TopologyRefused("topology-cycle-finish")
        if not accepted:
            self.fenced=True
        elif len(self.pending)!=2 or self.pending[0]!=self.pending[1]:
            self.fenced=True
            raise TopologyRefused("topology-cycle-not-exact")
        else:
            self.previous=self.pending[0]
            if self.coherent_pending:
                if len(self.coherent_pending)!=2:
                    self.fenced=True
                    raise TopologyRefused("topology-cycle-kernel-pair")
                self.coherent_previous=self.coherent_pending[1]
        self.deadline=None
        self.pending=[]
        self.coherent_pending=[]

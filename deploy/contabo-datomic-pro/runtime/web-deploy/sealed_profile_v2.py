"""One-time root enrollment adapter for generic V2 lifecycle (not installed).

The immutable local profile pins reviewed phase code by role, not per release.
Every invocation executes checked local bytes, without shell or artifact code.
The production scripts implementing these adapters must be homologated separately.
"""
import base64
import pathlib
import subprocess
from dataclasses import dataclass
from plan_contract import canonical,decode,require,fields,matches,sha,HEX64
from sealed_executor import SealedLocal
from lifecycle_v2 import LocalProfile, FixedAdapters, PhaseResult
from lifecycle_proofs_v2 import RootProofs
from phase_journal import PHASES

READERS=('observe','verify_master','verify_prior','reconcile_terminal','fresh_release_guard')
PHASE_NAMES=PHASES+READERS

@dataclass(frozen=True)
class SealedProfile:
    root:pathlib.Path
    expected_sha:str
    owner_uid:int=0

    def __post_init__(self):
        local=SealedLocal(self.root,self.owner_uid)
        object.__setattr__(self,'local',local)
        raw=local.read(self.root/'profile-v2.json',32768)
        require(matches(HEX64,self.expected_sha) and sha(raw)==self.expected_sha,'profile-sha')
        value=decode(raw,32768)
        require(fields(value,{'protocol','capabilities','scripts'}) and
                value['protocol']=='odisseu-contabo-local-profile-v2' and
                type(value['capabilities']) is list and
                all(type(x) is str for x in value['capabilities']) and
                value['capabilities']==sorted(set(value['capabilities'])) and
                fields(value['scripts'],set(PHASE_NAMES)) and
                all(matches(HEX64,v) for v in value['scripts'].values()),'profile-shape')
        object.__setattr__(self,'profile',LocalProfile(self.expected_sha,frozenset(value['capabilities'])))
        object.__setattr__(self,'_raw',raw)
        object.__setattr__(self,'_pins',value['scripts'])

    def run(self,name,value,runner=subprocess.run):
        require(name in PHASE_NAMES,'profile-operation')
        # Detect enrollment drift before each execution; previous approved
        # plans cannot run against a different local profile generation.
        require(self.local.read(self.root/'profile-v2.json',32768)==self._raw,'profile-drift')
        script=self.local.read(self.root/'phases'/(name+'-v2.py'),1024*1024)
        require(sha(script)==self._pins[name],'profile-script-pin')
        raw=canonical(value);require(len(raw)<=65536,'profile-input-size')
        # Arg is bounded canonical metadata, never code, and never a path.
        arg=base64.urlsafe_b64encode(raw).decode('ascii')
        reply=runner(['/usr/bin/python3','-I','-B','-',arg],input=script,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'},
            cwd=str(self.root),timeout=900 if name in PHASES else 45,check=False)
        require(reply.returncode==0,'profile-operation-refused')
        return decode(reply.stdout,32768)

    def adapters(self,proof_root,journal,runner=subprocess.run,candidate_pipeline=None):
        def call(name,value):return self.run(name,value,runner)
        def phase(name):
            def run(p,frozen):
                state=journal._checked('active.json')
                require(journal.locked and state['phase']==name and state['state']=='in-progress' and
                        state['planSha256']==sha(canonical(p)),'profile-phase-intent')
                ticket=state['ticket'];v=call(name,{'ticket':ticket,'plan':p,'frozen':frozen})
                require(fields(v,{'receiptSha256','checkpoint','identity','guard','nativeLive'}) and
                        matches(HEX64,v['receiptSha256']),'profile-phase-receipt')
                # A root-owned durable receipt and its artifact must already
                # exist. A stdout success string alone is not an evidence pin.
                raw=self.local.read(self.root/'receipts'/(ticket+'-'+name+'-v2.json'),32768)
                receipt=decode(raw,32768)
                require(sha(raw)==v['receiptSha256'] and
                        fields(receipt,{'ticket','planSha256','phase','status','proofSha256','checkpoint','identity','guard','nativeLive'}) and
                        (receipt['ticket'],receipt['planSha256'],receipt['phase'],receipt['status'])==
                        (ticket,state['planSha256'],name,'verified') and
                        all(receipt[x]==v[x] for x in ('checkpoint','identity','guard','nativeLive')) and
                        matches(HEX64,receipt['proofSha256']),'profile-receipt-pin')
                artifact=self.local.read(self.root/'proofs'/(ticket+'-'+name+'-v2.json'),1024*1024)
                require(sha(artifact)==receipt['proofSha256'],'profile-phase-artifact')
                return PhaseResult(**{'receipt_sha':v['receiptSha256'],'checkpoint':v['checkpoint'],
                                      'identity':v['identity'],'guard':v['guard'],'native_live':v['nativeLive']})
            return run
        def truth(name,value):return call(name,value)=={'verified':True}
        def proofs(p):
            if p['operation']=='publish':
                require(candidate_pipeline is not None and candidate_pipeline.verified_plan(p),'profile-pipeline')
            return RootProofs(proof_root,self.owner_uid).verify(p)
        return FixedAdapters({name:phase(name) for name in PHASES},
            lambda p,f:call('fresh_release_guard',{'plan':p,'frozen':f}),
            lambda:call('observe',{}),proofs,
            lambda s,v,i:truth('verify_master',{'sourceSha':s,'version':v,'images':i}),
            lambda p:truth('verify_prior',{'plan':p}),
            lambda p,records:truth('reconcile_terminal',{'plan':p,'terminalReceipts':
                           [sha(canonical(x)) for x in records]}))

"""Prepare an inert one-time installer bundle, never install or start units.

No credentials, Site keys or host metadata are copied. Only an explicitly
reviewed code inventory and fixed systemd unit templates are accepted.
"""
from pathlib import Path
import argparse,os,re
from plan_contract import canonical,decode,require,sha,matches,HEX64
from candidate_builder import exclusive,sync
from preparation_bridge import directory
SETUP=('admitted_host_v2.py','enroll_host_v2.py','install_prepared_v2.py','stage_service_v2.py')
UNITS=('odisseu-release-v2-root.service','odisseu-release-v2-root.timer',
       'odisseu-release-v2-transport.service','odisseu-release-v2-transport.timer')
# Explicit public source inventory, not directory wildcard input.
CODE=('entry_v2.py','machine_v2.py','transport_v2.py','root_service_v2.py','node_runtime_v2.py',
      'candidate_pipeline_v2.py','candidate_abandon_v2.py','recovery_code_v2.py','recovery_host_v2.py','prior_restore_activation_v2.py','prior_restore_reconciliation_v2.py','candidate_builder.py','node_patch.py','node_successor_v2.py',
      'node_proofs_v2.py','node_phases_v2.py','node_readmit_staged_v2.py','root_node_controls_v2.py','observation_window_v2.py',
      'stage_code_v2.py','claim_promotion_v2.py','local_release_phases.py','production_guard.py',
      'proof_operations.py','preparation_bridge.py','phase_journal.py','plan_contract.py',
      'lifecycle_v2.py','lifecycle_proofs_v2.py','sealed_executor.py','coordinator.py','release_transport.py','proof_bridge.py',
      'native_checkpoint_v2.py','github_node_provenance_v2.py','github_node_pack_v2.py','pack_node_successor_v2.py','baseline_rotation_v2.py','canonical_lineage_v2.py')
def stage(source,target,pins,owner_uid=0):
    source,target=Path(source).resolve(strict=True),Path(target)
    directory(target.parent,owner_uid,0o700)
    require(set(pins)==set(CODE+UNITS+SETUP) and all(matches(HEX64,v) for v in pins.values()),'v2-stage-pins')
    raw={}
    for name in CODE+UNITS+SETUP:
        p=source/name;s=p.lstat();require(p.resolve()==p and p.is_file() and s.st_nlink==1 and 0<s.st_size<=1024*1024,'v2-stage-source')
        raw[name]=p.read_bytes();require(sha(raw[name])==pins[name],'v2-stage-hash')
    target.mkdir(mode=0o700);sync(target.parent)
    code=target/'code';code.mkdir(mode=0o700)
    units=target/'units';units.mkdir(mode=0o700)
    for name in CODE:exclusive(code/name,raw[name],0o444)
    manifest=canonical({'protocol':'odisseu-root-code-v2','files':{k:pins[k] for k in CODE}})
    manifest_sha=exclusive(code/'manifest.json',manifest,0o444)
    for name in UNITS:exclusive(units/name,raw[name],0o444)
    setup=target/'setup';setup.mkdir(mode=0o700)
    for name in SETUP:exclusive(setup/name,raw[name])
    sync(setup)
    r={'status':'ROOT_V2_SERVICE_BUNDLE_STAGED_INERT','codeManifestSha256':manifest_sha,
       'units':{k:pins[k] for k in UNITS},'installed':False,'releaseAuthority':False}
    exclusive(target/'receipt.json',canonical(r));sync(code);sync(units);sync(target);return r
def main():
    p=argparse.ArgumentParser();p.add_argument('--source',required=True);p.add_argument('--target',required=True);p.add_argument('--reviewed-pins',required=True)
    a=p.parse_args();pins=decode(Path(a.reviewed_pins).read_bytes(),32768)
    print(canonical(stage(a.source,a.target,pins,os.getuid())).decode())
if __name__=='__main__':main()

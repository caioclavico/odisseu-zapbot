"""Hosted disposable fixture only, never launch runtime."""
import os,sys
from pathlib import Path
from native_checkpoint_v2 import *
from proof_operations import file_sha

assert os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.environ.get('CI')=='true'
d=Path(sys.argv[1]);pg,pro=sys.argv[2:]
raw=d/'snapshot.dump';rows,digest=(d/'kvs.txt').read_text().split()
cp=observation_checkpoint(parse_rows((d/'source.txt').read_bytes().splitlines()))
snap={'rows':int(rows),'rowSha256':digest,'dumpBytes':raw.stat().st_size,'dumpSha256':file_sha(raw),'relationBytes':int((d/'relation.txt').read_text())}
code={k:(Path(__file__).parent/k).read_bytes() for k in CODE_SLOTS}
policy=NativePolicy(pg,pro,{k:sha(v) for k,v in code.items()})
restored={'status':'ISOLATED_KVS_RESTORE_PARITY_PASS','releaseAuthority':False,'image':pg}
try:
    r=verify_native_restore(d,raw,snap,restored,cp,policy=policy,code=code,budget=lambda _:None)
except Exception:
    # All inputs are synthetic, including the dump and code; no private logs.
    log=d/'native-clone-v2'/'build.log'
    if log.is_file():
        print(log.read_text(errors='replace')[-16000:])
    raise
assert r['checkpoint']==cp and r['isolated'] and r['noRuntimeMutation']
print('SYNTHETIC_REAL_DATOMIC_NATIVE_CLONE_PARITY_PASS')

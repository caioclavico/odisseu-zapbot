"""Optional real Docker rehearsal. Synthetic image and no production data."""
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from node_successor_v2 import NodeDocker,NodePolicy,REQUIRED,build,verify_images
from pack_node_successor_v2 import pack_from_trees
from plan_contract import sha,decode
from test_lifecycle_v2 import live,H,R
from test_node_successor_v2 import files

FIXTURE=b"""const test=require('node:test');
const assert=require('node:assert/strict');
test('synthetic package is versioned and no session path present',()=>{
  assert.match(require('/app/package.json').version,/^0\.24\.[45]$/);
  assert.equal(require('fs').existsSync('/app/.wwebjs_auth'),false);
});
"""
@unittest.skipUnless(os.getenv('ODISSEU_NODE_SUCCESSOR_DOCKER_TEST')=='1','opt-in disposable CI Docker only')
class RealDockerTest(unittest.TestCase):
    def test_actual_copy_only_container_and_candidate_retained_offline_fixture(self):
        # Never run this against any production Docker daemon. Explicit CI gate.
        self.assertEqual(os.getenv('CI'),'true')
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();old=root/'old';new=root/'new'
            def stage(folder,version):
                for slot,data in files(version).items():
                    p=folder/REQUIRED[slot].removeprefix('/app/');p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
            stage(old,'0.24.4');stage(new,'0.24.5')
            # Known, public Node image, no data/credentials. Test runner may pull
            # this official base beforehand; all derived builds use --pull=false.
            (old/'Dockerfile').write_text('FROM node:22-bookworm-slim\nCOPY --chown=1000:1000 target /app/target\nCOPY --chown=1000:1000 package.json package-lock.json CHANGELOG.md /app/\nUSER 1000:1000\nCMD ["sleep","300"]\n')
            docker=NodeDocker();base='odisseu-node-successor-ci:baseline'
            subprocess.run(['docker','build','--pull=false','--network=none','--platform=linux/amd64','-t',base,str(old)],check=True,timeout=180)
            previous=docker.inspect('image',base)['Id']
            cid=subprocess.check_output(['docker','run','--detach','--network=none','--read-only','--cap-drop=ALL','--security-opt','no-new-privileges',base],timeout=30).decode().strip()
            try:
                state=live();state['node']=cid;state['identity']['images']['node']=previous
                policy=NodePolicy(H('7'),REQUIRED.copy(),sha(FIXTURE))
                artifact=pack_from_trees(old,new,policy,R('a'),R('d'),'v0.24.4','v0.24.5')
                ticket={'sourceSha':R('d'),'version':'v0.24.5','artifactSha256':sha(artifact),'artifactSize':len(artifact)}
                builds=root/'builds';builds.mkdir(mode=0o700)
                r=build(builds,ticket,artifact,policy,lambda:state,lambda *x:H('8'),owner_uid=os.getuid(),
                        budget=lambda _:None)
                self.assertNotEqual(r['candidate']['images']['node'],previous)
                self.assertEqual(r['candidate']['images']['writer'],state['identity']['images']['writer'])
                built=decode((builds/R('d')/'built-v2.json').read_bytes())
                proof_dir=root/'proof';proof_dir.mkdir(mode=0o700)
                proof=verify_images(proof_dir,built,policy,FIXTURE,lambda:state,owner_uid=os.getuid(),budget=lambda _:None)
                self.assertFalse(proof['rollbackExecutionVerified'])
                self.assertEqual(set(proof['images']),{'candidate','previous'})
            finally:
                subprocess.run(['docker','rm','-f',cid],check=True,timeout=30)

if __name__=='__main__':unittest.main()

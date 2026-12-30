"""GitHub-hosted build gate. Root-signed public baseline or refuse.

The signed enrollment may contain public source hashes only, never runtime
metadata, session, DB content, keys, production artifacts or credentials.
"""
import argparse,base64,os,pathlib,subprocess,zipfile
from github_node_provenance_v2 import REPO,REPO_ID
from node_successor_v2 import NodePolicy,MANIFEST,MAX_ENTRY
from plan_contract import decode,canonical,require,fields,matches,sha,HEX40,HEX64,VERSION,pinned_ed25519_verifier
from pack_node_successor_v2 import pack_from_trees,read_tree

ENROLLMENT='odisseu-contabo-public-baseline-v2'

def verify_enrollment(raw,key,keypin):
    require(bool(raw),'public-baseline-enrollment-unavailable')
    env=decode(raw,32768)
    require(fields(env,{'payload','signature'}),'public-baseline-envelope')
    payload=env['payload'].encode('ascii')
    sig=base64.b64decode(env['signature'],validate=True)
    require(len(sig)==64 and pinned_ed25519_verifier(key,keypin)(
        ENROLLMENT.encode()+b'\n'+payload,sig),'public-baseline-signature')
    d=decode(payload,16384)
    require(fields(d,{'protocol','repository','repositoryId','previousSourceSha','previousVersion',
        'profileSha256','fixtureSha256','slots','baselineFileHashes'}) and
        d['protocol']==ENROLLMENT and d['repository']==REPO and type(d['repositoryId']) is int and
        d['repositoryId']==REPO_ID and matches(HEX40,d['previousSourceSha']) and
        matches(VERSION,d['previousVersion']),'public-baseline-shape')
    p=NodePolicy(d['profileSha256'],d['slots'],d['fixtureSha256'])
    require(fields(d['baselineFileHashes'],set(p.slots)) and
            all(matches(HEX64,v) for v in d['baselineFileHashes'].values()),'public-baseline-hashes')
    return d,p

def validate_changes(paths,policy):
    exact={p.removeprefix('/app/') for p in policy.slots.values()}
    for path in paths:
        require(path in exact or path.startswith(('src/cljs/','test/','docs/','.github/workflows/',
                    'deploy/contabo-datomic-pro/runtime/web-deploy/')) or
                path in ('README.md',),'node-unsupported-source-change')

def verify_and_pack(enrollment,policy,previous,candidate,source,version,output):
    require({k:sha(v) for k,v in read_tree(previous,policy).items()}==
        enrollment['baselineFileHashes'],'public-baseline-not-reproducible')
    blob=pack_from_trees(previous,candidate,policy,enrollment['previousSourceSha'],source,
        enrollment['previousVersion'],version)
    # upload-artifact wraps this single manifest into its own immutable ZIP.
    import io
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        manifest=z.read(MANIFEST)
    require(len(manifest)<=MAX_ENTRY,'manifest-size')
    path=pathlib.Path(output)
    path.mkdir()
    with (path/MANIFEST).open('xb') as f:f.write(manifest)

def main():
    p=argparse.ArgumentParser();m=p.add_mutually_exclusive_group();m.add_argument('--validate-only',action='store_true');m.add_argument('--materialize-previous',action='store_true')
    p.add_argument('--previous-tree');p.add_argument('--candidate-tree');p.add_argument('--output')
    a=p.parse_args()
    require(os.environ.get('GITHUB_REPOSITORY')==REPO and
        os.environ.get('GITHUB_REPOSITORY_ID')==str(REPO_ID) and
        os.environ.get('GITHUB_REF')=='refs/heads/master' and
        os.environ.get('GITHUB_EVENT_NAME')=='push' and
        os.environ.get('GITHUB_RUN_ATTEMPT')=='1','github-build-context')
    source=os.environ['GITHUB_SHA'];version=os.environ['CANDIDATE_VERSION']
    require(matches(HEX40,source) and source==os.environ['CANDIDATE_SHA'] and
        matches(VERSION,version),'github-build-source')
    e,policy=verify_enrollment(os.environ.get('PUBLIC_BASELINE','').encode('ascii'),
        os.environ.get('BASELINE_SIGNING_PUBLIC',''),os.environ.get('BASELINE_SIGNING_PIN',''))
    previous=e['previousSourceSha']
    require(source!=previous and version!=e['previousVersion'] and
        tuple(map(int,version[1:].split('.')))>tuple(map(int,e['previousVersion'][1:].split('.'))),
        'github-version-order')
    require(subprocess.check_output(['git','rev-parse','HEAD']).strip().decode()==source,'github-checkout')
    subprocess.run(['git','merge-base','--is-ancestor',previous,source],check=True)
    changed=subprocess.check_output(['git','diff','--no-renames','--name-only','-z',previous,source]).decode().split('\0')
    validate_changes([p for p in changed if p],policy)
    if a.validate_only:
        print(previous)
    elif a.materialize_previous:
        require(a.previous_tree and not a.candidate_tree and not a.output,'previous-materialize-args')
        from github_node_provenance_v2 import github_api
        from baseline_ci_artifact_v2 import restore_previous
        r=restore_previous(e,policy,a.previous_tree,api=github_api(os.environ.get('GH_TOKEN','')))
        print(canonical(r).decode('ascii'))
    else:
        require(a.previous_tree and a.candidate_tree and a.output,'successor-pack-args')
        verify_and_pack(e,policy,a.previous_tree,a.candidate_tree,source,version,a.output)
        print('NODE_SUCCESSOR_MANIFEST_ADMITTED_NO_RELEASE')

if __name__=='__main__':main()

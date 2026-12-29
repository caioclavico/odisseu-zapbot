"""Public immutable JVM/schema source successor. No installed image or release authority."""
import argparse,base64,io,json,os,pathlib,re,stat,subprocess,zipfile
from plan_contract import canonical,decode,require,fields,matches,sha,HEX40,HEX64,VERSION,pinned_ed25519_verifier
from github_node_provenance_v2 import BASE,REPO,REPO_ID,repository,identifier,BUILDER_PATH

PROTOCOL='odisseu-contabo-jvm-schema-successor-v2'
ENROLLMENT='odisseu-contabo-jvm-public-baseline-v2'
MANIFEST='contabo-jvm-schema-successor.json'
WORKFLOW='.github/workflows/contabo-jvm-schema-successor-v2.yml'
MAX=64*1024*1024
FILE_MAX=4*1024*1024
SOURCE=re.compile(r'src/clj/(?:[a-zA-Z0-9_.-]+/)*[a-zA-Z0-9_.-]+\.(?:clj|edn|json)')
MIGRATION=re.compile(r'migrations/(pokemon|platform)/([0-9]{3})-[a-z0-9-]+\.edn')
FIXED={'deps.edn','Dockerfile.jvm','docker/jvm-storage-entrypoint.sh'}
MARKER='JVM_SCHEMA_LOCAL_APPEND_ONLY_SYNTHETIC_PASS'
BASE_FIELDS={'protocol','repository','repositoryId','previousSourceSha','previousVersion',
    'profileSha256','publicTreeSha256','migrationInventorySha256','fixtureSha256'}

def allowed(p):return (p in FIXED or SOURCE.fullmatch(p) or MIGRATION.fullmatch(p)) and all(x not in ('','.','..') for x in p.split('/'))

def inventory(tree):
    root=pathlib.Path(tree).resolve(strict=True);out={};total=0
    for folder in ('src/clj','migrations'):
        for p in sorted((root/folder).rglob('*')):
            st=p.lstat()
            require(p.resolve(strict=True)==p and not stat.S_ISLNK(st.st_mode),'jvm-source-symlink')
            if stat.S_ISDIR(st.st_mode):continue
            name=p.relative_to(root).as_posix()
            require(allowed(name) and stat.S_ISREG(st.st_mode) and 0<st.st_size<=FILE_MAX,'jvm-source-path')
            out[name]=p.read_bytes();total+=len(out[name]);require(total<=MAX//2,'jvm-source-size')
    for name in FIXED:
        p=root/name;st=p.lstat()
        require(p.resolve(strict=True)==p and stat.S_ISREG(st.st_mode) and 0<st.st_size<=FILE_MAX,'jvm-build-file')
        out[name]=p.read_bytes()
    require(len(out)<=4096 and any(SOURCE.fullmatch(p) for p in out),'jvm-inventory')
    return out

def hashes(data):return {k:sha(v) for k,v in data.items()}
def migration_inventory(data):
    result={}
    for role in ('pokemon','platform'):
        names=sorted(p for p in data if MIGRATION.fullmatch(p) and MIGRATION.fullmatch(p)[1]==role)
        require(bool(names) and [int(MIGRATION.fullmatch(p)[2]) for p in names]==list(range(1,len(names)+1)),'jvm-migration-contiguous')
        result[role]=[{'path':p,'sha256':sha(data[p])} for p in names]
    return result

def delta(old,new):
    before=migration_inventory(old);after=migration_inventory(new);result={}
    for role,prior in before.items():
        nxt=after[role]
        require(nxt[:len(prior)]==prior,'jvm-migration-edit-delete-reorder')
        result[role]={'retained':prior,'appended':[{**row,'classification':'additive-schema-only-synthetic-reviewed'} for row in nxt[len(prior):]]}
    return result

def verify_baseline(raw,key,pin):
    env=decode(raw,8192);require(fields(env,{'payload','signature'}),'jvm-baseline-envelope')
    payload=env['payload'].encode('ascii');sig=base64.b64decode(env['signature'],validate=True)
    require(len(sig)==64 and pinned_ed25519_verifier(key,pin)(ENROLLMENT.encode()+b'\n'+payload,sig),'jvm-baseline-signature')
    p=decode(payload,4096)
    require(fields(p,BASE_FIELDS) and p['protocol']==ENROLLMENT and p['repository']==REPO and
            type(p['repositoryId']) is int and p['repositoryId']==REPO_ID and
            matches(HEX40,p['previousSourceSha']) and matches(VERSION,p['previousVersion']) and
            all(matches(HEX64,p[k]) for k in ('profileSha256','publicTreeSha256','migrationInventorySha256','fixtureSha256')),'jvm-baseline-shape')
    return p

def public_binding(old,baseline):
    require(sha(canonical(hashes(old)))==baseline['publicTreeSha256'] and
           sha(canonical(migration_inventory(old)))==baseline['migrationInventorySha256'],'jvm-baseline-public-mismatch')

def verify_delta_paths(changed):
    for p in changed:
        # Not a general deployment allowlist. Node-only and release metadata are
        # separately managed by existing Node artifact/host admission.
        require(allowed(p) or p.startswith(('test/','docs/','.github/workflows/',
            'deploy/contabo-datomic-pro/runtime/web-deploy/','src/cljs/','src/js/','scripts/lib/')) or
            p in ('package.json','package-lock.json','CHANGELOG.md','README.md'),
            'jvm-unsupported-change')

def manifest(old,new,b,source,version,fixture,proof_log):
    public_binding(old,b)
    require(matches(HEX40,source) and source!=b['previousSourceSha'] and matches(VERSION,version) and
        tuple(map(int,version[1:].split('.')))>tuple(map(int,b['previousVersion'][1:].split('.'))),'jvm-source-version')
    require(all(old[p]==new[p] for p in FIXED),'jvm-base-dependency-runtime-drift')
    # A source deletion requires review of exact image ABI; no silent stale COPY.
    require(set(old)<=set(new),'jvm-source-deletion')
    require(old!=new,'jvm-no-change')
    require(sha(fixture)==b['fixtureSha256'] and 0<len(proof_log)<=2*1024*1024 and
            proof_log.decode('utf-8').splitlines().count(MARKER)==1,'jvm-synthetic-fixture')
    classes=delta(old,new)
    if set(new)==set(old):require(any(old[k]!=new[k] for k in new),'jvm-no-change')
    value={'protocol':PROTOCOL,'sourceSha':source,'version':version,'previousSourceSha':b['previousSourceSha'],
      'previousVersion':b['previousVersion'],'profileSha256':b['profileSha256'],
      'previousPublicTreeSha256':b['publicTreeSha256'],'publicTreeSha256':sha(canonical(hashes(new))),
      'previousMigrationInventorySha256':b['migrationInventorySha256'],'migrationInventorySha256':sha(canonical(migration_inventory(new))),
      'migrationClassification':classes,'fixtureSha256':b['fixtureSha256'],
      'syntheticProofLogSha256':sha(proof_log),'productionCompatibilityVerified':False,
      'rollbackExecutionVerified':False,'releaseAuthority':False,
      'files':{p:{'oldSha256':sha(old[p]) if p in old else None,'newSha256':sha(v),
                  'data':base64.b64encode(v).decode('ascii')} for p,v in sorted(new.items())}}
    raw=canonical(value);require(0<len(raw)<=MAX,'jvm-manifest-size');return raw

def decode_artifact(raw,ticket,baseline):
    require(type(raw) is bytes and 0<len(raw)<=MAX and len(raw)==ticket['artifactSize'] and
            sha(raw)==ticket['artifactSha256'],'jvm-artifact-pin')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist()
        require(len(rows)==1 and rows[0].filename==MANIFEST and not rows[0].is_dir() and
                not stat.S_ISLNK(rows[0].external_attr>>16) and not rows[0].flag_bits&1 and
                0<rows[0].file_size<=MAX,'jvm-zip-entry')
        with z.open(rows[0]) as f:data=f.read(MAX+1)
        require(len(data)==rows[0].file_size,'jvm-zip-size')
    p=decode(data,MAX)
    require(fields(p,{'protocol','sourceSha','version','previousSourceSha','previousVersion','profileSha256',
      'previousPublicTreeSha256','publicTreeSha256','previousMigrationInventorySha256','migrationInventorySha256','migrationClassification',
      'fixtureSha256','syntheticProofLogSha256','productionCompatibilityVerified','rollbackExecutionVerified','releaseAuthority','files'}) and
      matches(HEX40,p['sourceSha']) and p['sourceSha']!=baseline['previousSourceSha'] and matches(VERSION,p['version']) and
      tuple(map(int,p['version'][1:].split('.')))>tuple(map(int,baseline['previousVersion'][1:].split('.'))) and
      p['protocol']==PROTOCOL and p['sourceSha']==ticket['sourceSha'] and p['version']==ticket['version'] and
            (p['previousSourceSha'],p['previousVersion'],p['profileSha256'],p['previousPublicTreeSha256'],p['previousMigrationInventorySha256'],p['fixtureSha256'])==
            tuple(baseline[k] for k in ('previousSourceSha','previousVersion','profileSha256','publicTreeSha256','migrationInventorySha256','fixtureSha256')) and
            p['productionCompatibilityVerified'] is False and p['rollbackExecutionVerified'] is False and p['releaseAuthority'] is False and
            matches(HEX64,p['syntheticProofLogSha256']),'jvm-artifact-binding')
    old={};new={};prior_hashes={}
    require(fields(p['migrationClassification'],{'pokemon','platform'}),'jvm-migration-roles')
    require(type(p['files']) is dict and len(p['files'])<=4096,'jvm-artifact-files')
    for name,row in p['files'].items():
        require(allowed(name) and fields(row,{'oldSha256','newSha256','data'}) and
            (row['oldSha256'] is None or matches(HEX64,row['oldSha256'])) and matches(HEX64,row['newSha256']),'jvm-file-row')
        value=base64.b64decode(row['data'],validate=True)
        require(0<len(value)<=FILE_MAX and sha(value)==row['newSha256'],'jvm-file-hash')
        new[name]=value
        if row['oldSha256'] is not None:prior_hashes[name]=row['oldSha256']
    require(sha(canonical(prior_hashes))==baseline['publicTreeSha256'] and
        sha(canonical(hashes(new)))==p['publicTreeSha256'] and
        sha(canonical(migration_inventory(new)))==p['migrationInventorySha256'],'jvm-inventory-pin')
    for role,rows in migration_inventory(new).items():
        cl=p['migrationClassification'][role]
        require(fields(cl,{'retained','appended'}),'jvm-migration-fields')
        retained=[r for r in rows if r['path'] in prior_hashes]
        require(retained==cl['retained'] and all(prior_hashes[r['path']]==r['sha256'] for r in retained) and
                [{**r,'classification':'additive-schema-only-synthetic-reviewed'} for r in rows[len(retained):]]==cl['appended'],
                'jvm-migration-classification')
        old[role]=retained
    require(sha(canonical(old))==baseline['migrationInventorySha256'],'jvm-previous-schema-pin')
    require(all(k in prior_hashes and prior_hashes[k]==sha(new[k]) for k in FIXED),'jvm-fixed-input-drift')
    return p

def build_context():
    require(os.environ.get('GITHUB_REPOSITORY')==REPO and os.environ.get('GITHUB_REPOSITORY_ID')==str(REPO_ID) and
        os.environ.get('GITHUB_REF')=='refs/heads/master' and os.environ.get('GITHUB_EVENT_NAME')=='push' and
        os.environ.get('GITHUB_RUN_ATTEMPT')=='1','jvm-github-context')
    source=os.environ['GITHUB_SHA'];require(matches(HEX40,source) and subprocess.check_output(['git','rev-parse','HEAD']).decode().strip()==source,'jvm-github-source')
    b=verify_baseline(os.environ.get('JVM_BASELINE','').encode(),os.environ.get('JVM_SIGNING_PUBLIC',''),os.environ.get('JVM_SIGNING_PIN',''))
    previous=b['previousSourceSha'];subprocess.run(['git','merge-base','--is-ancestor',previous,source],check=True)
    paths=subprocess.check_output(['git','diff','--no-renames','--name-only','-z',previous,source]).decode().split('\0')
    verify_delta_paths([p for p in paths if p]);return source,b

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--validate-only',action='store_true')
    parser.add_argument('--previous-tree');parser.add_argument('--candidate-tree');parser.add_argument('--fixture');parser.add_argument('--proof-log');parser.add_argument('--output')
    a=parser.parse_args();source,b=build_context()
    if a.validate_only:print(b['previousSourceSha']);return
    old=inventory(a.previous_tree);new=inventory(a.candidate_tree)
    version='v'+json.loads((pathlib.Path(a.candidate_tree)/'package.json').read_text())['version']
    data=manifest(old,new,b,source,version,pathlib.Path(a.fixture).read_bytes(),pathlib.Path(a.proof_log).read_bytes())
    out=pathlib.Path(a.output);out.mkdir()
    with (out/MANIFEST).open('xb') as f:f.write(data)

if __name__=='__main__':main()

def verify_provenance(ticket,raw,baseline,*,api,workflow_sha,builder_tree):
    """Independent root-local read-only GitHub metadata; no Site authority."""
    p=decode_artifact(raw,ticket,baseline);source=p['sourceSha']
    require(matches(HEX40,source) and matches(HEX64,workflow_sha) and matches(HEX40,builder_tree),'jvm-github-pins')
    require(repository(api(BASE)),'jvm-github-repo')
    master=api(BASE+'/git/ref/heads/master')
    require(master.get('ref')=='refs/heads/master' and master.get('object',{}).get('type')=='commit' and
        master['object']['sha']==source,'jvm-github-master')
    commit=api(BASE+'/git/commits/'+source);require(commit.get('sha')==source,'jvm-tree-commit')
    tree_sha=commit['tree']['sha']
    for part in BUILDER_PATH:
        require(matches(HEX40,tree_sha),'jvm-tree-sha')
        tree=api(BASE+'/git/trees/'+tree_sha)
        require(tree.get('sha')==tree_sha and tree.get('truncated') is False,'jvm-tree-complete')
        rows=[r for r in tree['tree'] if r.get('path')==part]
        require(len(rows)==1 and rows[0].get('type')=='tree' and rows[0].get('mode')=='040000','jvm-tree-path')
        tree_sha=rows[0]['sha']
    require(tree_sha==builder_tree,'jvm-builder-tree')
    wf_file=api(BASE+'/contents/'+WORKFLOW+'?ref='+source)
    require(wf_file.get('path')==WORKFLOW and wf_file.get('type')=='file' and wf_file.get('encoding')=='base64' and
        sha(base64.b64decode(wf_file['content'].replace('\n',''),validate=True))==workflow_sha,'jvm-workflow-file')
    wf=api(BASE+'/actions/workflows/contabo-jvm-schema-successor-v2.yml')
    require(identifier(wf.get('id')) and wf.get('path')==WORKFLOW and wf.get('state')=='active','jvm-workflow')
    runs=api(BASE+'/actions/workflows/'+str(wf['id'])+'/runs?branch=master&event=push&head_sha='+source+'&per_page=100')
    require(type(runs['total_count']) is int and runs['total_count']==len(runs['workflow_runs'])<=100,'jvm-runs-complete')
    matched=[]
    for run in runs['workflow_runs']:
        require(identifier(run.get('id')) and run.get('workflow_id')==wf['id'] and run.get('head_sha')==source and
            run.get('event')=='push' and run.get('head_branch')=='master' and run.get('path')==WORKFLOW and
            repository(run.get('repository')) and repository(run.get('head_repository')),'jvm-run-binding')
        if run.get('status')!='completed' or run.get('conclusion')!='success':continue
        require(run.get('run_attempt')==1,'jvm-run-rerun')
        rows=api(BASE+'/actions/runs/'+str(run['id'])+'/artifacts?per_page=100')
        require(type(rows['total_count']) is int and rows['total_count']==len(rows['artifacts'])<=100,'jvm-artifacts-complete')
        for row in rows['artifacts']:
            if row.get('name')!='contabo-jvm-schema-successor-'+source or row.get('expired') is not False:continue
            require(identifier(row.get('id')) and row.get('digest')=='sha256:'+sha(raw) and row.get('size_in_bytes')==len(raw),'jvm-artifact-digest')
            matched.append((run['id'],row['id']))
    require(len(matched)==1,'jvm-artifact-unique')
    run_id,artifact_id=matched[0]
    a=api(BASE+'/actions/artifacts/'+str(artifact_id))
    require(a.get('id')==artifact_id and a.get('name')=='contabo-jvm-schema-successor-'+source and a.get('expired') is False and
        a.get('digest')=='sha256:'+sha(raw) and a.get('size_in_bytes')==len(raw),'jvm-artifact-recheck')
    rr=a['workflow_run']
    require(rr.get('id')==run_id and rr.get('repository_id')==REPO_ID and rr.get('head_repository_id')==REPO_ID and
        rr.get('head_branch')=='master' and rr.get('head_sha')==source and api(BASE+'/git/ref/heads/master')==master,'jvm-artifact-run')
    return sha(canonical({'repository':REPO,'repositoryId':REPO_ID,'workflowId':wf['id'],
      'workflowSha256':workflow_sha,'builderTree':builder_tree,'runId':run_id,'artifactId':artifact_id,
      'sourceSha':source,'artifactSha256':sha(raw),'profileSha256':p['profileSha256'],
      'migrationInventorySha256':p['migrationInventorySha256'],'releaseAuthority':False}))

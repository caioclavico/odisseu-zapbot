"""Rehydrate only exact signed PUBLIC predecessor bytes from immutable CI.

The old deployed compiled JS is not assumed reproducible. No live runtime,
database, session, credentials or mutable branch artifact is read. GitHub
Actions metadata is independently checked before the exact artifact ZIP
digest and all root-signed file hashes. Expired/missing artifacts fail closed.
"""
import base64,io,os,pathlib,re,stat,subprocess,zipfile
from plan_contract import require,fields,matches,sha,HEX40,HEX64,VERSION
from node_successor_v2 import MAX_FILE,MAX_ENTRY,MAX_ZIP,decode_artifact
from candidate_builder import exclusive
from github_node_provenance_v2 import BASE,REPO_ID,WORKFLOW,repository,identifier
from canonical_lineage_v2 import ARTIFACT,ARTIFACT_SOURCE,TREE,MANIFEST as CANONICAL_MANIFEST,CORRECTION_BLOBS

CANONICAL_BASELINE='7529fe2aa9ca20906ae59d421015230072454eb0'
EMERGENCY_BASELINE='56405f9ac4cc6f978f114e74b7c83ef4785b8859'
CANONICAL_CORRECTED_TREE='5ed3b92e04c114aac27f56f17df59c3971d57641'
CANONICAL_ARTIFACT_ID=18164235185
CANONICAL_RUN_ID=52564886437
CANONICAL_SIZE=2605854
CANONICAL_BRANCH='fix/contabo-canonical-runtime-parity-20261229'
CANONICAL_WORKFLOW='.github/workflows/contabo-canonical-baseline-rehearsal.yml'
CANONICAL_NAME='contabo-canonical-baseline-public-'+ARTIFACT_SOURCE

def git(*args):return subprocess.check_output(['git',*args],stderr=subprocess.DEVNULL)

def verify_canonical_git(*,git_read=git):
    """Pin exact original public source and reviewed non-runtime correction."""
    require(git_read('rev-parse',ARTIFACT_SOURCE+'^{tree}').strip().decode()==TREE and
        git_read('rev-parse',CANONICAL_BASELINE+'^{tree}').strip().decode()==CANONICAL_CORRECTED_TREE,
        'previous-canonical-tree')
    changed=git_read('diff','--no-renames','--name-only','-z',ARTIFACT_SOURCE,CANONICAL_BASELINE).decode().split('\0')
    require(set(x for x in changed if x)==set(CORRECTION_BLOBS),'previous-canonical-diff')
    for path,(old,new) in CORRECTION_BLOBS.items():
        require(git_read('rev-parse',ARTIFACT_SOURCE+':'+path).strip().decode()==old and
                git_read('rev-parse',CANONICAL_BASELINE+':'+path).strip().decode()==new,
                'previous-canonical-blob')

def descriptor(a,run_id,source,name,branch):
    require(type(a) is dict and identifier(a.get('id')) and a.get('name')==name and a.get('expired') is False and
        type(a.get('size_in_bytes')) is int and 0<a['size_in_bytes']<=MAX_ZIP and
        type(a.get('digest')) is str and re.fullmatch('sha256:[a-f0-9]{64}',a['digest']),
        'previous-artifact-metadata')
    run=a.get('workflow_run')
    require(type(run) is dict and run.get('id')==run_id and run.get('repository_id')==REPO_ID and
            run.get('head_repository_id')==REPO_ID and run.get('head_sha')==source and run.get('head_branch')==branch,
            'previous-artifact-run-binding')
    return a['id'],a['size_in_bytes'],a['digest'][7:]

def canonical_descriptor(api):
    run=api(BASE+'/actions/runs/'+str(CANONICAL_RUN_ID))
    require(run.get('id')==CANONICAL_RUN_ID and run.get('head_sha')==ARTIFACT_SOURCE and
        run.get('head_branch')==CANONICAL_BRANCH and run.get('event')=='pull_request' and
        run.get('path')==CANONICAL_WORKFLOW and run.get('status')=='completed' and run.get('conclusion')=='success' and
        run.get('run_attempt')==1 and repository(run.get('repository')) and repository(run.get('head_repository')),
        'previous-canonical-run')
    found=descriptor(api(BASE+'/actions/artifacts/'+str(CANONICAL_ARTIFACT_ID)),CANONICAL_RUN_ID,
        ARTIFACT_SOURCE,CANONICAL_NAME,CANONICAL_BRANCH)
    require(found==(CANONICAL_ARTIFACT_ID,CANONICAL_SIZE,ARTIFACT),'previous-canonical-artifact-pin')
    return found

def successor_descriptor(api,source):
    require(matches(HEX40,source),'previous-successor-sha')
    workflow=api(BASE+'/actions/workflows/contabo-node-successor-v2.yml')
    require(identifier(workflow.get('id')) and workflow.get('path')==WORKFLOW,'previous-successor-workflow')
    rows=api(BASE+'/actions/workflows/'+str(workflow['id'])+'/runs?branch=master&event=push&head_sha='+source+'&per_page=100')
    runs=rows.get('workflow_runs')
    require(type(runs) is list and type(rows.get('total_count')) is int and rows['total_count']==len(runs)<=100,'previous-successor-runs')
    found=[]
    name='contabo-node-successor-'+source
    for run in runs:
        require(identifier(run.get('id')) and run.get('workflow_id')==workflow['id'] and
            run.get('head_sha')==source and run.get('head_branch')=='master' and run.get('event')=='push' and
            run.get('path')==WORKFLOW and repository(run.get('repository')) and repository(run.get('head_repository')),
            'previous-successor-run-binding')
        if run.get('status')!='completed' or run.get('conclusion')!='success':continue
        require(run.get('run_attempt')==1,'previous-successor-rerun')
        result=api(BASE+'/actions/runs/'+str(run['id'])+'/artifacts?per_page=100')
        arts=result.get('artifacts')
        require(type(arts) is list and type(result.get('total_count')) is int and
            result['total_count']==len(arts)<=100,'previous-successor-artifacts')
        for a in arts:
            if a.get('name')!=name or a.get('expired') is not False:continue
            require(identifier(a.get('id')),'previous-successor-artifact-id')
            detail=api(BASE+'/actions/artifacts/'+str(a['id']))
            f=descriptor(detail,run['id'],source,name,'master')
            require(f[0]==a['id'] and f[1]==a.get('size_in_bytes') and 'sha256:'+f[2]==a.get('digest'),
                    'previous-successor-artifact-recheck')
            found.append(f)
    require(len(found)==1,'previous-successor-artifact-unique')
    return found[0]

def download_by_id(artifact_id,size,digest):
    # gh handles the signed blob redirect with its normal credential policy.
    # The credential is the short-lived GitHub Actions token in GH_TOKEN;
    # no credential is a command argument or printed, and no custom URL.
    require(identifier(artifact_id) and type(size) is int and 0<size<=MAX_ZIP and matches(HEX64,digest),'previous-download-pin')
    p=subprocess.run(['gh','api','--method','GET',BASE.lstrip('/')+'/actions/artifacts/'+str(artifact_id)+'/zip'],
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=120)
    require(p.returncode==0 and len(p.stdout)==size and sha(p.stdout)==digest,'previous-download-digest')
    return p.stdout

def canonical_files(raw,policy):
    require(len(raw)==CANONICAL_SIZE and sha(raw)==ARTIFACT,'previous-canonical-zip')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        info=z.infolist();names=[x.filename for x in info]
        require(len(names)==len(set(names)) and 0<len(names)<=100 and sum(x.file_size for x in info)<=MAX_ENTRY,'previous-canonical-inventory')
        for x in info:
            require(not x.is_dir() and not stat.S_ISLNK(x.external_attr>>16) and not x.flag_bits&1 and 0<x.file_size<=MAX_FILE and
                all(k not in ('','.','..') for k in x.filename.split('/')) and '\\' not in x.filename,'previous-canonical-entry')
        manifest=z.read('SHA256SUMS')
        require(sha(manifest)==CANONICAL_MANIFEST and z.read('source-sha.txt')==ARTIFACT_SOURCE.encode()+b'\n','previous-canonical-manifest')
        rows={}
        for line in manifest.decode('ascii').splitlines():
            m=re.fullmatch(r'([a-f0-9]{64})  \./([A-Za-z0-9_./-]+)',line)
            require(m is not None and m[2] not in rows,'previous-canonical-manifest-row')
            rows[m[2]]=m[1]
        require(len(rows)==83 and set(names)=={'SHA256SUMS','source-sha.txt','image-id.txt'}|{'public-tree/'+n for n in rows},
            'previous-canonical-manifest-inventory')
        for n,h in rows.items():require(sha(z.read('public-tree/'+n))==h,'previous-canonical-file-pin')
        result={k:z.read('public-tree/'+v.removeprefix('/app/')) for k,v in policy.slots.items()}
    return result

def successor_files(raw,policy,enrollment):
    ticket={'sourceSha':enrollment['previousSourceSha'],'version':enrollment['previousVersion'],'artifactSha256':sha(raw),'artifactSize':len(raw)}
    pack=decode_artifact(raw,ticket,policy)
    require(set(pack['files'])==set(policy.slots),'previous-successor-slot-inventory')
    result={};total=0
    for k,row in pack['files'].items():
        require(fields(row,{'oldSha256','newSha256','data'}) and matches(HEX64,row['oldSha256']) and
            matches(HEX64,row['newSha256']) and type(row['data']) is str and len(row['data'])<=2*MAX_FILE,'previous-successor-file-row')
        b=base64.b64decode(row['data'],validate=True);total+=len(b)
        require(0<len(b)<=MAX_FILE and total<=MAX_ENTRY and sha(b)==row['newSha256'],'previous-successor-file-digest')
        result[k]=b
    return result

def verify_emergency_baseline(api,download,git_read):
    """The emergency image changed only its fixed supervisor outside the
    ordinary five slots. Verify the exact separately authorized public patch,
    its immediate Git parent and byte scope, then use the original immutable
    canonical slot artifact. No general ancestor or missing-artifact fallback.
    """
    from emergency_supervisor_provenance_v1 import verify,ARTIFACT as ID,SIZE,ZIP_SHA,TREE,TEST_SHA
    from emergency_witness_image_v1 import FIXED_SOURCE,BASE_SOURCE,OLD,NEW
    require(BASE_SOURCE==CANONICAL_BASELINE and FIXED_SOURCE==EMERGENCY_BASELINE and git_read('rev-parse',FIXED_SOURCE+'^1').strip().decode()==BASE_SOURCE and git_read('rev-parse',FIXED_SOURCE+'^{tree}').strip().decode()==TREE,'previous-emergency-source-lineage')
    path='src/js/runtime/contabo-supervised-node.cjs';test='test/js/runtime/contabo-supervised-node.test.cjs'
    changed=git_read('diff','--no-renames','--name-only','-z',BASE_SOURCE,FIXED_SOURCE).decode().strip('\0').split('\0')
    require(set(changed)=={path,test} and sha(git_read('show',BASE_SOURCE+':'+path))==OLD and sha(git_read('show',FIXED_SOURCE+':'+path))==NEW and sha(git_read('show',FIXED_SOURCE+':'+test))==TEST_SHA,'previous-emergency-only-supervisor')
    supervisor,manifest=verify(download(ID,SIZE,ZIP_SHA),api)
    require(sha(supervisor)==NEW,'previous-emergency-supervisor')
    return {'emergencySupervisorArtifactId':ID,'emergencySupervisorArtifactSha256':ZIP_SHA,'emergencySupervisorManifestSha256':manifest,'canonicalSlotSourceSha':BASE_SOURCE}

def restore_previous(enrollment,policy,target,*,api,download=download_by_id,git_read=git):
    need_source=enrollment['previousSourceSha']
    require(repository(api(BASE)),'previous-repository')
    emergency=None
    if need_source==EMERGENCY_BASELINE:
        require(enrollment['previousVersion']=='v0.24.5','previous-emergency-version')
        emergency=verify_emergency_baseline(api,download,git_read);verify_canonical_git(git_read=git_read);d=canonical_descriptor(api)
    elif need_source==CANONICAL_BASELINE:
        require(enrollment['previousVersion']=='v0.24.5','previous-canonical-version')
        verify_canonical_git(git_read=git_read);d=canonical_descriptor(api)
    else:d=successor_descriptor(api,need_source)
    a,size,digest=d;raw=download(a,size,digest)
    require(type(raw) is bytes and len(raw)==size and sha(raw)==digest,'previous-artifact-download-pin')
    # No extraction to arbitrary archive-specified paths. Only reviewed
    # immutable NodePolicy slots are allocated after every signed hash passes.
    files=canonical_files(raw,policy) if need_source in (CANONICAL_BASELINE,EMERGENCY_BASELINE) else successor_files(raw,policy,enrollment)
    require({k:sha(v) for k,v in files.items()}==enrollment['baselineFileHashes'],'previous-signed-baseline-file-pin')
    path=pathlib.Path(target);require(not os.path.lexists(path),'previous-tree-exists')
    path.mkdir(mode=0o700)
    for k,v in policy.slots.items():
        p=path/v.removeprefix('/app/');p.parent.mkdir(parents=True,exist_ok=True);exclusive(p,files[k])
    return {'sourceSha':need_source,'artifactId':a,'artifactSha256':digest,'slotsVerified':len(files),'releaseAuthority':False,**(emergency or {})}

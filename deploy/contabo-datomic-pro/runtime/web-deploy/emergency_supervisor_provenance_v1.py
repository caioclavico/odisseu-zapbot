"""Exact owner-authorized official public emergency supervisor artifact.
The archive is supplied by the owner; metadata is independently fetched using
existing trusted root GitHub API transport. No artifact URL/token forwarding.
"""
import base64,io,zipfile,stat
from plan_contract import canonical,decode,fields,require,sha
from github_node_provenance_v2 import BASE,REPO,REPO_ID,repository
from emergency_witness_image_v1 import FIXED_SOURCE,BASE_SOURCE,OLD,NEW
BRANCH='fix/contabo-emergency-witness-source-v1'
WORKFLOW='.github/workflows/contabo-emergency-witness-source-v1.yml'
WORKFLOW_SOURCE='174701045474b76d4e297e12741ae995671c5552'
WORKFLOW_SHA='d0b62529cfc98c33a8e030bf1ed4c7a26df016560e495eba693865c0490d78a4'
WORKFLOW_ID=475662603
TREE='4afd9eb3bb0ced8e72851efcc4f73d2c3ad1675b'
RUN=52970491416;JOB=164005000142;ARTIFACT=18332880418;SIZE=8011
ZIP_SHA='f3c999d2c15be3c79c27faf2f3fb17e9ccd5e19750d82ac75fbfc75400bb3856'
MANIFEST_SHA='f0c214f7578b5423e53dfe1058a3721355f53ef336fcd82d39e1eb4f10bcc94b'
TEST_SHA='c6d65ea864ca54cfd47f5067e71b6a19867ef252c8afe61a11dfffd0f3a73fcc'
NAME='contabo-emergency-supervisor-v1-'+FIXED_SOURCE
FILES={'supervisor.cjs':NEW,'supervisor.test.cjs':TEST_SHA}
STEPS={'Verify exact emergency source and prior application unchanged','Real Linux root-owned atomic replacement and refusal regression','Pack exact public supervisor bytes, no release authority','Upload immutable public source artifact (no deployment)'}

def content(api,path,ref,digest):
    r=api(BASE+'/contents/'+path+'?ref='+ref);require(r.get('path')==path and r.get('type')=='file' and r.get('encoding')=='base64','emergency-github-file')
    raw=base64.b64decode(r['content'].replace('\n',''),validate=True);require(0<len(raw)<=32768 and sha(raw)==digest,'emergency-github-file-digest');return raw

def verify(raw,api):
    require(type(raw) is bytes and len(raw)==SIZE and sha(raw)==ZIP_SHA,'emergency-github-artifact-pin')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist();require(len(infos)==3 and {i.filename for i in infos}==set(FILES)|{'manifest.json'} and all(not i.is_dir() and i.file_size<=32768 and not i.flag_bits&1 and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) for i in infos),'emergency-github-zip-inventory')
        mraw=z.read('manifest.json');require(sha(mraw)==MANIFEST_SHA,'emergency-github-manifest-hash');m=decode(mraw,32768)
        expected={'protocol':'odisseu-contabo-emergency-supervisor-public-source-v1','repository':REPO,'repositoryId':REPO_ID,'sourceSha':FIXED_SOURCE,'sourceTreeSha':TREE,'priorSourceSha':BASE_SOURCE,'version':'v0.24.5','priorSupervisorSha256':OLD,'workflowSourceSha':WORKFLOW_SOURCE,'workflowSha256':WORKFLOW_SHA,'runId':RUN,'runAttempt':1,'files':FILES,'releaseAuthority':False}
        require(m==expected and all(sha(z.read(k))==v for k,v in FILES.items()),'emergency-github-manifest');supervisor=z.read('supervisor.cjs')
    require(repository(api(BASE)),'emergency-github-repository')
    source=api(BASE+'/git/commits/'+FIXED_SOURCE);workflow=api(BASE+'/git/commits/'+WORKFLOW_SOURCE)
    require(source.get('sha')==FIXED_SOURCE and source.get('tree',{}).get('sha')==TREE and [p.get('sha') for p in source.get('parents',[])]==[BASE_SOURCE] and workflow.get('sha')==WORKFLOW_SOURCE and [p.get('sha') for p in workflow.get('parents',[])]==[FIXED_SOURCE],'emergency-github-source-lineage')
    require(content(api,WORKFLOW,WORKFLOW_SOURCE,WORKFLOW_SHA) and content(api,'src/js/runtime/contabo-supervised-node.cjs',BASE_SOURCE,OLD) and content(api,'src/js/runtime/contabo-supervised-node.cjs',FIXED_SOURCE,NEW)==supervisor and content(api,'test/js/runtime/contabo-supervised-node.test.cjs',FIXED_SOURCE,TEST_SHA),'emergency-github-source-bytes')
    run=api(BASE+'/actions/runs/'+str(RUN))
    require(run.get('id')==RUN and run.get('workflow_id')==WORKFLOW_ID and run.get('head_branch')==BRANCH and run.get('head_sha')==WORKFLOW_SOURCE and run.get('event')=='push' and run.get('status')=='completed' and run.get('conclusion')=='success' and run.get('run_attempt')==1 and run.get('path')==WORKFLOW and repository(run.get('repository')) and repository(run.get('head_repository')),'emergency-github-run')
    rows=api(BASE+'/actions/runs/'+str(RUN)+'/jobs?per_page=100');jobs=rows.get('jobs');require(rows.get('total_count')==1 and type(jobs) is list and len(jobs)==1,'emergency-github-job-inventory');job=jobs[0]
    require(job.get('id')==JOB and job.get('name')=='emergency-supervisor-source' and job.get('status')=='completed' and job.get('conclusion')=='success','emergency-github-job')
    steps=job.get('steps');require(type(steps) is list and all(sum(s.get('name')==k and s.get('status')=='completed' and s.get('conclusion')=='success' for s in steps)==1 for k in STEPS),'emergency-github-steps')
    rows=api(BASE+'/actions/runs/'+str(RUN)+'/artifacts?per_page=100');a=api(BASE+'/actions/artifacts/'+str(ARTIFACT));require(rows.get('total_count')==1 and type(rows.get('artifacts')) is list and len(rows['artifacts'])==1,'emergency-github-artifact-inventory')
    def valid(q):
        r=q.get('workflow_run',{})
        return q.get('id')==ARTIFACT and q.get('name')==NAME and q.get('size_in_bytes')==SIZE and q.get('digest')=='sha256:'+ZIP_SHA and q.get('expired') is False and r.get('id')==RUN and r.get('repository_id')==r.get('head_repository_id')==REPO_ID and r.get('head_branch')==BRANCH and r.get('head_sha')==WORKFLOW_SOURCE
    require(valid(a) and valid(rows['artifacts'][0]),'emergency-github-artifact-metadata')
    return supervisor,sha(canonical(expected))

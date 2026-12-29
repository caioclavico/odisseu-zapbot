"""Independent GitHub Actions provenance for the Node successor ZIP.

The caller must enroll this code, a workflow-content SHA256 and an independent
read-only GitHub credential locally. No authority is derived from Site claims.
All API paths are fixed to the enrolled repository; no artifact URL is followed.
"""
import base64
import json
import urllib.request
from plan_contract import require, matches, sha, canonical, HEX40, HEX64
from node_successor_v2 import decode_artifact

REPO='caioclavico/odisseu-zapbot'
REPO_ID=1317446134
WORKFLOW='.github/workflows/contabo-node-successor-v2.yml'
BASE='/repos/'+REPO
BUILDER_PATH=('deploy','contabo-datomic-pro','runtime','web-deploy')

def repository(value):
    return (type(value) is dict and type(value.get('id')) is int and
            value['id']==REPO_ID and value.get('full_name')==REPO)

def identifier(value):
    return type(value) is int and 0<value<2**63

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        require(False,'github-api-redirect')

def github_api(token):
    """Factory for a trusted host caller with a locally enrolled token.
    The token is never persisted, forwarded to storage redirects or logged.
    """
    require(type(token) is str and 20<=len(token)<=512 and token.isascii() and
            token.isprintable() and not any(c.isspace() for c in token),'github-token')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def fetch(path):
        require(type(path) is str and (path==BASE or path.startswith(BASE+'/')) and
            not any(c in path for c in ('\\','..','#','\r','\n')),'github-api-path')
        request=urllib.request.Request('https://api.github.com'+path,headers={
            'Accept':'application/vnd.github+json','Authorization':'Bearer '+token,
            'X-GitHub-Api-Version':'2022-11-28','User-Agent':'odisseu-contabo-node-provenance-v2'})
        with opener.open(request,timeout=15) as response:
            require(response.status==200,'github-api-status')
            data=response.read(2*1024*1024+1)
        require(len(data)<=2*1024*1024,'github-api-size')
        def unique(pairs):
            result=dict(pairs);require(len(result)==len(pairs),'github-api-duplicate');return result
        return json.loads(data,object_pairs_hook=unique)
    return fetch

def verify_candidate_provenance(ticket,artifact,state,policy,*,api,expected_workflow_sha,expected_builder_tree):
    pack=decode_artifact(artifact,ticket,policy)
    source=ticket['sourceSha']
    require(matches(HEX40,source) and matches(HEX64,expected_workflow_sha) and
            matches(HEX40,expected_builder_tree),'github-source-pin')
    require((pack['previousSourceSha'],pack['previousVersion'])==
            (state['identity']['revision'],state['identity']['version']),'github-enrolled-baseline')
    repo=api(BASE)
    require(repository(repo),'github-repository')
    master=api(BASE+'/git/ref/heads/master')
    require(master.get('ref')=='refs/heads/master' and master.get('object',{}).get('type')=='commit'
            and master['object']['sha']==source,'github-master-source')
    commit=api(BASE+'/git/commits/'+source)
    require(commit.get('sha')==source,'github-commit-tree-binding')
    tree_sha=commit.get('tree',{}).get('sha')
    for component in BUILDER_PATH:
        require(matches(HEX40,tree_sha),'github-tree-sha')
        tree=api(BASE+'/git/trees/'+tree_sha)
        require(tree.get('sha')==tree_sha and tree.get('truncated') is False and
                type(tree.get('tree')) is list,'github-tree-complete')
        entries=[entry for entry in tree['tree'] if entry.get('path')==component]
        require(len(entries)==1 and entries[0].get('type')=='tree' and
                entries[0].get('mode')=='040000','github-builder-tree')
        tree_sha=entries[0].get('sha')
    require(tree_sha==expected_builder_tree,'github-builder-tree-pin')
    file=api(BASE+'/contents/'+WORKFLOW+'?ref='+source)
    require(file.get('path')==WORKFLOW and file.get('type')=='file' and file.get('encoding')=='base64',
            'github-workflow-file')
    contents=base64.b64decode(file['content'].replace('\n',''),validate=True)
    require(0<len(contents)<=32768 and sha(contents)==expected_workflow_sha,'github-workflow-pin')
    wf=api(BASE+'/actions/workflows/contabo-node-successor-v2.yml')
    require(identifier(wf.get('id')) and wf.get('path')==WORKFLOW and wf.get('state')=='active',
            'github-workflow')
    rows=api(BASE+'/actions/workflows/'+str(wf['id'])+'/runs?branch=master&event=push&head_sha='+source+'&per_page=100')
    runs=rows.get('workflow_runs')
    require(type(runs) is list and type(rows.get('total_count')) is int and
            rows['total_count']==len(runs)<=100,'github-runs-complete')
    matches_found=[]
    for run in runs:
        require(identifier(run.get('id')) and run.get('workflow_id')==wf['id'] and
                run.get('head_sha')==source and run.get('head_branch')=='master' and
                run.get('event')=='push' and repository(run.get('repository')) and
                repository(run.get('head_repository')) and run.get('path')==WORKFLOW,'github-run-binding')
        if run.get('status')!='completed' or run.get('conclusion')!='success':continue
        require(run.get('run_attempt')==1,'github-run-rerun')
        run_id=run['id']
        result=api(BASE+'/actions/runs/'+str(run_id)+'/artifacts?per_page=100')
        artifacts=result.get('artifacts')
        require(type(artifacts) is list and type(result.get('total_count')) is int and
                result['total_count']==len(artifacts)<=100,'github-artifacts-complete')
        for a in artifacts:
            if a.get('name')!='contabo-node-successor-'+source or a.get('expired') is not False:continue
            require(identifier(a.get('id')) and type(a.get('size_in_bytes')) is int and
                a['size_in_bytes']==len(artifact) and a.get('digest')=='sha256:'+sha(artifact),
                'github-artifact-digest')
            matches_found.append((run_id,a['id']))
    require(len(matches_found)==1,'github-artifact-unique')
    run_id,artifact_id=matches_found[0]
    a=api(BASE+'/actions/artifacts/'+str(artifact_id))
    require(a.get('id')==artifact_id and a.get('name')=='contabo-node-successor-'+source and
            a.get('expired') is False and type(a.get('size_in_bytes')) is int and
            a['size_in_bytes']==len(artifact) and a.get('digest')=='sha256:'+sha(artifact),
            'github-artifact-recheck')
    r=a.get('workflow_run')
    require(type(r) is dict and r.get('id')==run_id and r.get('repository_id')==REPO_ID and
            r.get('head_repository_id')==REPO_ID and r.get('head_branch')=='master' and
            r.get('head_sha')==source,'github-artifact-run')
    require(api(BASE+'/git/ref/heads/master')==master,'github-master-drift')
    return sha(canonical({'repository':REPO,'repositoryId':REPO_ID,'workflowId':wf['id'],
        'workflowSha256':expected_workflow_sha,'builderTree':expected_builder_tree,'runId':run_id,'artifactId':artifact_id,
        'artifactSha256':sha(artifact),'artifactSize':len(artifact),'sourceSha':source,
        'previousSourceSha':pack['previousSourceSha'],'profileSha256':policy.profile_sha,
        'releaseAuthority':False}))

"""Strict read-only provenance for the separate emergency executor artifact.
No ordinary candidate slots, no arbitrary workflow or provider URL.
"""
import io,zipfile,stat
from plan_contract import canonical,decode,fields,require,sha,matches,HEX40,HEX64
from github_node_provenance_v2 import BASE,REPO,REPO_ID,repository,identifier
from emergency_supervisor_provenance_v1 import content
BRANCH='fix/contabo-emergency-executor-source-v1'
WORKFLOW='.github/workflows/contabo-emergency-executor-source-v1.yml'
WORKFLOW_SHA='26548f9ec7b20b46c6122f7f2db68294bb66c9f75cd5c9622432c3509bf4b6a0'
PROTOCOL='odisseu-contabo-emergency-executor-public-source-v1'
STEPS={'Verify exact reviewed executor source without app release','Full root and emergency signed transition regression','Actual Linux Docker emergency single COPY layer fixture','Exact normal-only emergency receipt closure and real Linux root witness','Pack immutable public executor source inventory, no release authority','Upload immutable public executor artifact (no deployment)'}
FIELDS={'protocol','repository','repositoryId','sourceSha','builderTreeSha','workflowSourceSha','workflowSha256','runId','runAttempt','files','releaseAuthority'}

def verify(raw,api,source,tree,nn,ni):
    require(type(raw) is bytes and 0<len(raw)<=16*1024*1024 and matches(HEX40,source) and matches(HEX40,tree),'emergency-executor-artifact-size')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist();require(1<len(infos)<=512 and len({i.filename for i in infos})==len(infos) and all(not i.flag_bits&1 and i.file_size<=1024*1024 and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) for i in infos),'emergency-executor-archive-inventory')
        m=decode(z.read('manifest.json'),131072);require(fields(m,FIELDS) and m['protocol']==PROTOCOL and m['repository']==REPO and m['repositoryId']==REPO_ID and m['sourceSha']==source and m['builderTreeSha']==tree and matches(HEX40,m['workflowSourceSha']) and m['workflowSha256']==WORKFLOW_SHA and identifier(m['runId']) and m['runAttempt']==1 and m['releaseAuthority'] is False,'emergency-executor-manifest')
        names=m['files'];require(type(names) is dict and set(nn)<=set(ni)<=set(names) and all(nn[n]==ni[n] for n in nn) and all(n.removesuffix('.py').replace('_','').isalnum() and n.endswith('.py') and matches(HEX64,h) for n,h in names.items()) and {i.filename for i in infos}=={'manifest.json',*('source/'+n for n in names)},'emergency-executor-file-paths')
        require(all(sha(z.read('source/'+n))==h for n,h in names.items()) and all(z.read('source/'+n)==b for n,b in ni.items()),'emergency-executor-file-bytes')
    require(repository(api(BASE)),'emergency-executor-repository');head=m['workflowSourceSha'];commit=api(BASE+'/git/commits/'+head);require(commit.get('sha')==head and [p.get('sha') for p in commit.get('parents',[])]==[source],'emergency-executor-workflow-source')
    require(content(api,WORKFLOW,head,WORKFLOW_SHA),'emergency-executor-workflow-bytes')
    run=api(BASE+'/actions/runs/'+str(m['runId']));require(run.get('id')==m['runId'] and run.get('head_sha')==head and run.get('head_branch')==BRANCH and run.get('event')=='push' and run.get('status')=='completed' and run.get('conclusion')=='success' and run.get('run_attempt')==1 and run.get('path')==WORKFLOW and repository(run.get('repository')) and repository(run.get('head_repository')),'emergency-executor-run')
    rows=api(BASE+'/actions/runs/'+str(m['runId'])+'/jobs?per_page=100');jobs=rows.get('jobs');require(rows.get('total_count')==1 and type(jobs) is list and len(jobs)==1,'emergency-executor-job-inventory');j=jobs[0]
    require(j.get('name')=='emergency-executor-source' and j.get('status')=='completed' and j.get('conclusion')=='success' and all(sum(s.get('name')==k and s.get('status')=='completed' and s.get('conclusion')=='success' for s in j.get('steps',[]))==1 for k in STEPS),'emergency-executor-job')
    rows=api(BASE+'/actions/runs/'+str(m['runId'])+'/artifacts?per_page=100');artifacts=rows.get('artifacts');require(rows.get('total_count')==1 and type(artifacts) is list and len(artifacts)==1 and identifier(artifacts[0].get('id')),'emergency-executor-artifact-count')
    a=api(BASE+'/actions/artifacts/'+str(artifacts[0]['id']))
    def valid(q):
        r=q.get('workflow_run',{});return q.get('id')==a['id'] and q.get('name')=='contabo-emergency-executor-v1-'+source and q.get('size_in_bytes')==len(raw) and q.get('digest')=='sha256:'+sha(raw) and q.get('expired') is False and r.get('id')==m['runId'] and r.get('repository_id')==r.get('head_repository_id')==REPO_ID and r.get('head_branch')==BRANCH and r.get('head_sha')==head
    require(valid(a) and valid(artifacts[0]),'emergency-executor-artifact-digest');return True

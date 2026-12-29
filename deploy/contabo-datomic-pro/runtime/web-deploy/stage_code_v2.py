"""Render inert controller/proof/start candidates from independently pinned
local sealed templates. No external source, code injection or runtime action.

Only a bounded set of AST literal substitutions is possible. The old GCP
identity, source query, receipt validation, witness verification and all code
pin checks remain unchanged. Local profile installation must review the exact
template hashes; this module does not enroll or run the rendered files.
"""
import ast
from pathlib import Path
from plan_contract import require,sha,canonical,matches,HEX64
from preparation_bridge import directory,read_exact
from candidate_builder import exclusive,sync
from root_node_controls_v2 import STAGE

FILES=('controller.py','prove-release.py','start-frozen.py')

def literals(tree,old,new,count):
    nodes=[n for n in ast.walk(tree) if isinstance(n,ast.Constant) and type(n.value) is str and n.value==old]
    require(len(nodes)==count,'stage-template-literal-count')
    require(type(new) is str,'stage-template-value')
    for n in nodes:n.value=new

def assignment(tree,name,before,after):
    rows=[n for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id==name]
    require(len(rows)==1 and ast.literal_eval(rows[0].value)==before,'stage-template-assignment')
    rows[0].value=ast.parse(repr(after),mode='eval').body

def emit(tree):
    raw=(ast.unparse(ast.fix_missing_locations(tree))+'\n').encode()
    require(ast.dump(ast.parse(raw))==ast.dump(tree),'stage-template-roundtrip')
    compile(raw,'root-stage.py','exec');return raw

def render(root,templates,pins,p,old_stage,old_status,old_claim,old_bases,new_bases,old_frozen_marker,*,owner_uid=0):
    """Only local immutable stage profile provides template paths and digests.
    New stage derived from exact plan hash, not a remotely supplied name.
    Old source identity, source fence, import, and code hashes are untouched.
    """
    root,templates=Path(root),Path(templates);directory(root,owner_uid,0o700);directory(templates,owner_uid,0o700)
    require(set(pins)==set(FILES) and all(matches(HEX64,v) for v in pins.values()) and
      matches(STAGE,old_stage) and matches(HEX64,old_claim) and
      matches(HEX64,p['current']['claimSha256']),'stage-template-pins')
    require(p['changedRoles']==['node'] and p['schemaChange'] is False and p['announcement']['mode']=='none' and
       p['candidate']['images']['writer']==p['current']['images']['writer'],'stage-template-scope')
    require(set(old_bases)==set(new_bases)=={'pokemon-db-basis','platform-db-basis'} and
       all(type(new_bases[k]) is int and old_bases[k]<=new_bases[k]<2**63 for k in new_bases),'stage-template-bases')
    trees={}
    require(old_status.endswith('_READMITTED_NO_RELEASE') and old_frozen_marker.endswith('_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE'),'stage-template-marker')
    for n in FILES:
        raw=read_exact(templates/n,owner_uid,0o400,1024*1024);require(sha(raw)==pins[n],'stage-template-hash')
        trees[n]=ast.parse(raw)
    stage='release-'+sha(canonical(p));status='NODE_SUCCESSOR_READMITTED_NO_RELEASE'
    c=trees['controller.py'];literals(c,old_stage,stage,1)
    assignment(c,'OLD_CLAIM',old_claim,p['current']['claimSha256']);assignment(c,'BASES',old_bases,new_bases)
    controller=emit(c);cs=sha(controller)
    proof=trees['prove-release.py'];literals(proof,old_stage,stage,2);literals(proof,old_status,status,1)
    proofraw=emit(proof);ps=sha(proofraw)
    start=trees['start-frozen.py'];literals(start,old_stage,stage,1);literals(start,old_status,status,1)
    literals(start,pins['controller.py'],cs,1);literals(start,pins['prove-release.py'],ps,1)
    literals(start,old_frozen_marker,'NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE',1)
    startraw=emit(start)
    d=root/stage;d.mkdir(mode=0o700);sync(root)
    outputs={'controller.py':controller,'prove-release.py':proofraw,'start-frozen.py':startraw}
    hashes={k:exclusive(d/k,v) for k,v in outputs.items()}
    receipt={'status':'NODE_SUCCESSOR_STAGE_CODE_PREPARED_NO_RELEASE','stage':stage,'planSha256':sha(canonical(p)),
       'templateHashes':pins,'stageHashes':hashes,'sourceFenceUnchanged':True,'releaseAuthority':False}
    digest=exclusive(d/'stage-code.json',canonical(receipt));sync(d)
    return {'stage':stage,'receiptSha256':digest,'stageHashes':hashes}

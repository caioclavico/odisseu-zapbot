"""Exact, offline AST integration for the reviewed deployed 19s controller.
No live filesystem, Docker, signing, service, release, or installation actions.
Caller must independently authorize and pin source/target manifests.
"""
import ast,hashlib,re

OLD_TOPOLOGY_SHA='dd6905acae7f07a00e735129f45e2f05e4b8bf971c8856441ec19553b3380fbf'
DEPLOYED_WITNESS_SHA='5b77f26705dc4b30e13e3abc2a4a44f43069051dfda13d3722a83459fd086b30'
HEX=re.compile(r'[a-f0-9]{64}')
class WiringRefused(ValueError):pass

def require(e,reason):
    if not e:raise WiringRefused(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def expr(s):return ast.parse(s,mode='eval').body
def stmt(s):return ast.parse(s).body[0]
def same(a,b):return ast.dump(a,include_attributes=False)==ast.dump(b,include_attributes=False)
def assign(n,name):return isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id==name
def one(items,reason):
    items=list(items);require(len(items)==1,reason);return items[0]

def wire_controller(raw,expected_source_sha,new_topology_sha,guard_sha):
    require(type(raw) is bytes and 0<len(raw)<=128*1024 and all(type(k) is str and HEX.fullmatch(k) for k in (expected_source_sha,new_topology_sha,guard_sha)) and sha(raw)==expected_source_sha and len({OLD_TOPOLOGY_SHA,DEPLOYED_WITNESS_SHA,new_topology_sha,guard_sha})==4,'topology-wiring-source-pin')
    t=ast.parse(raw)
    hn=one((n for n in t.body if assign(n,'HASHES')),'topology-wiring-manifest')
    hashes=ast.literal_eval(hn.value)
    require(type(hashes) is dict and hashes.get('physical_topology.py')==OLD_TOPOLOGY_SHA and hashes.get('witness_emission.py')==DEPLOYED_WITNESS_SHA and 'topology_cycle_guard.py' not in hashes and len(hn.value.keys)==len(hashes),'topology-wiring-existing-pins')
    hashes['physical_topology.py']=new_topology_sha;hashes['topology_cycle_guard.py']=guard_sha
    hn.value=expr(repr(hashes))
    run=one((n for n in t.body if isinstance(n,ast.FunctionDef) and n.name=='run'),'topology-wiring-run')
    # Exact deployed nine-line call/loop shapes; never arbitrary string replacement.
    i=one((i for i,n in enumerate(run.body) if isinstance(n,ast.Import) and any(a.name=='physical_topology' and a.asname=='t' for a in n.names) and any(a.name=='witness_emission' and a.asname=='w' for a in n.names)),'topology-wiring-import')
    require(any(isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=='require_code' for n in run.body[:i]),'topology-wiring-manifest-before-import')
    run.body.insert(i+1,stmt('from topology_cycle_guard import TopologyCycleGuard'))
    i=one((i for i,n in enumerate(run.body) if assign(n,'cycle')),'topology-wiring-emitter')
    c=run.body[i].value
    require(isinstance(c,ast.Call) and same(c.func,expr('w.build_emitter')) and len(c.args)==7 and not c.keywords and same(c.args[3],expr("timed('topology',lambda:t.verify_local_preflight(plan,'active'))")),'topology-wiring-emitter-callback')
    c.args[3]=expr("timed('topology',topology_guard.observe)")
    run.body.insert(i,stmt("topology_guard=TopologyCycleGuard(lambda **kw:t.verify_local_preflight(plan,'active',**kw))"))
    loop=one((n for n in ast.walk(run) if isinstance(n,ast.While) and any(assign(s,'ok') for s in n.body)),'topology-wiring-loop')
    i=one((i for i,n in enumerate(loop.body) if assign(n,'ok')),'topology-wiring-cycle-call')
    require(same(loop.body[i].value,expr('cycle()')) and sum(isinstance(n,ast.Call) and same(n.func,expr('cycle')) for n in ast.walk(run))==1,'topology-wiring-cycle-call-shape')
    loop.body.insert(i,stmt('topology_guard.begin()'))
    loop.body.insert(i+2,stmt('topology_guard.finish(ok)'))
    out=(ast.unparse(ast.fix_missing_locations(t))+'\n').encode()
    compile(out,'controller.py','exec')
    return out

def checked_tree(raw,digest):
    require(type(raw) is bytes and 0<len(raw)<=128*1024 and type(digest) is str and HEX.fullmatch(digest) and sha(raw)==digest,'topology-wiring-template-pin')
    return ast.parse(raw)
def replace_exact_literal(tree,old,new,label):
    n=one((n for n in ast.walk(tree) if isinstance(n,ast.Constant) and n.value==old),label)
    n.value=new
def encode_tree(tree):
    raw=(ast.unparse(ast.fix_missing_locations(tree))+'\n').encode()
    compile(raw,'template.py','exec')
    return raw

def wire_templates(controller,proof,start,expected,new_topology_sha,guard_sha):
    """Generate a distinct immutable three-template set for later separately
    authorized same-holder re-enrollment. No file writes, no runtime action.
    """
    require(type(expected) is dict and set(expected)=={'controller.py','prove-release.py','start-frozen.py'},'topology-wiring-template-scope')
    c=wire_controller(controller,expected['controller.py'],new_topology_sha,guard_sha)
    p=checked_tree(proof,expected['prove-release.py'])
    # The release proof checks the controller's entire manifest independently,
    # and explicitly pins collector + unchanged 19s emitter. Only collector pin changes.
    one((n for n in ast.walk(p) if isinstance(n,ast.Constant) and n.value==DEPLOYED_WITNESS_SHA),'topology-wiring-proof-witness')
    replace_exact_literal(p,OLD_TOPOLOGY_SHA,new_topology_sha,'topology-wiring-proof-collector')
    pr=encode_tree(p)
    s=checked_tree(start,expected['start-frozen.py'])
    hn=one((n for n in ast.walk(s) if assign(n,'expected_hashes')),'topology-wiring-start-manifest')
    h=ast.literal_eval(hn.value)
    require(type(h) is dict and h.get('physical_topology.py')==OLD_TOPOLOGY_SHA and h.get('witness_emission.py')==DEPLOYED_WITNESS_SHA and 'topology_cycle_guard.py' not in h and len(hn.value.keys)==len(h),'topology-wiring-start-pins')
    h['physical_topology.py']=new_topology_sha;h['topology_cycle_guard.py']=guard_sha
    hn.value=expr(repr(h))
    replace_exact_literal(s,expected['controller.py'],sha(c),'topology-wiring-start-controller')
    replace_exact_literal(s,expected['prove-release.py'],sha(pr),'topology-wiring-start-proof')
    st=encode_tree(s)
    return {'controller.py':c,'prove-release.py':pr,'start-frozen.py':st}

def upgrade_guarded_templates(controller,proof,start,expected,old_code,new_code):
    """Replace only manifest pins in the already wired first-guard templates.
    The fixed controller and existing witness callback/lease remain unchanged.
    Both helper imports are covered by the entire independently signed host
    manifest before any controller invocation. No filesystem/runtime actions.
    """
    require(set(expected)=={'controller.py','prove-release.py','start-frozen.py'} and
        all(type(v) is str and HEX.fullmatch(v) for v in tuple(old_code.values())+tuple(new_code.values())) and
        set(new_code)==set(old_code)|{'holder_kernel_continuity.py','coherent_topology_observation.py'} and
        all(old_code[n]==new_code[n] for n in old_code if n not in ('physical_topology.py','topology_cycle_guard.py')) and
        old_code['witness_emission.py']==new_code['witness_emission.py']==DEPLOYED_WITNESS_SHA and
        all(old_code[n]!=new_code[n] for n in ('physical_topology.py','topology_cycle_guard.py')),'coherent-template-code-scope')
    c=checked_tree(controller,expected['controller.py'])
    h=one((n for n in c.body if assign(n,'HASHES')),'coherent-controller-manifest')
    require(ast.literal_eval(h.value)==old_code and len(h.value.keys)==len(old_code),'coherent-controller-old-pins')
    run=one((n for n in c.body if isinstance(n,ast.FunctionDef) and n.name=='run'),'coherent-controller-run')
    require(sum(isinstance(n,ast.Call) and same(n.func,expr('topology_guard.begin')) for n in ast.walk(run))==1 and
        sum(isinstance(n,ast.Call) and same(n.func,expr('topology_guard.finish')) for n in ast.walk(run))==1 and
        sum(isinstance(n,ast.Attribute) and same(n,expr('topology_guard.observe')) for n in ast.walk(run))==1 and
        sum(isinstance(n,ast.Call) and same(n.func,expr('w.build_emitter')) for n in ast.walk(run))==1,'coherent-controller-existing-guard')
    h.value=expr(repr(new_code));craw=encode_tree(c)
    p=checked_tree(proof,expected['prove-release.py'])
    one((n for n in ast.walk(p) if isinstance(n,ast.Constant) and n.value==DEPLOYED_WITNESS_SHA),'coherent-proof-witness-pin')
    replace_exact_literal(p,old_code['physical_topology.py'],new_code['physical_topology.py'],'coherent-proof-collector')
    praw=encode_tree(p)
    s=checked_tree(start,expected['start-frozen.py'])
    hn=one((n for n in ast.walk(s) if assign(n,'expected_hashes')),'coherent-start-manifest')
    # The historical protected start preflight pinned exactly these four
    # host modules, independently of the full manifest enforced by the
    # controller and enrolled host. Accept that exact inherited map (or
    # the already-full map), never an arbitrary subset or a changed pin.
    historical={'host_controller.py','physical_topology.py','topology_cycle_guard.py','witness_emission.py'}
    inherited=ast.literal_eval(hn.value)
    require(isinstance(hn.value,ast.Dict) and type(inherited) is dict and len(hn.value.keys)==len(inherited) and
        (inherited==old_code or historical<=set(old_code) and inherited=={n:old_code[n] for n in historical}),'coherent-start-old-pins')
    hn.value=expr(repr(new_code))
    replace_exact_literal(s,expected['controller.py'],sha(craw),'coherent-start-controller')
    replace_exact_literal(s,expected['prove-release.py'],sha(praw),'coherent-start-proof')
    return {'controller.py':craw,'prove-release.py':praw,'start-frozen.py':encode_tree(s)}

def repair_coherent_templates(controller,proof,start,expected,old_code,new_code):
    """Already-coherent immutable templates: two exact source pins only.
    The initial post-first-guard transition expanded start to the full map.
    """
    require(set(expected)=={'controller.py','prove-release.py','start-frozen.py'} and set(old_code)==set(new_code) and
        all(type(v) is str and HEX.fullmatch(v) for v in tuple(old_code.values())+tuple(new_code.values())) and
        {n for n in old_code if old_code[n]!=new_code[n]}=={'physical_topology.py','coherent_topology_observation.py'} and
        old_code['witness_emission.py']==new_code['witness_emission.py']==DEPLOYED_WITNESS_SHA,'coherent-repair-template-scope')
    c=checked_tree(controller,expected['controller.py']);h=one((n for n in c.body if assign(n,'HASHES')),'coherent-repair-controller-manifest')
    require(ast.literal_eval(h.value)==old_code and len(h.value.keys)==len(old_code),'coherent-repair-controller-pins')
    run=one((n for n in c.body if isinstance(n,ast.FunctionDef) and n.name=='run'),'coherent-repair-controller-run')
    require(sum(isinstance(n,ast.Call) and same(n.func,expr('topology_guard.begin')) for n in ast.walk(run))==1 and sum(isinstance(n,ast.Call) and same(n.func,expr('topology_guard.finish')) for n in ast.walk(run))==1 and sum(isinstance(n,ast.Attribute) and same(n,expr('topology_guard.observe')) for n in ast.walk(run))==1 and sum(isinstance(n,ast.Call) and same(n.func,expr('w.build_emitter')) for n in ast.walk(run))==1,'coherent-repair-controller-guard')
    h.value=expr(repr(new_code));craw=encode_tree(c)
    p=checked_tree(proof,expected['prove-release.py']);one((n for n in ast.walk(p) if isinstance(n,ast.Constant) and n.value==DEPLOYED_WITNESS_SHA),'coherent-repair-proof-witness')
    replace_exact_literal(p,old_code['physical_topology.py'],new_code['physical_topology.py'],'coherent-repair-proof-collector');praw=encode_tree(p)
    st=checked_tree(start,expected['start-frozen.py']);hn=one((n for n in ast.walk(st) if assign(n,'expected_hashes')),'coherent-repair-start-manifest')
    require(ast.literal_eval(hn.value)==old_code and len(hn.value.keys)==len(old_code),'coherent-repair-start-pins');hn.value=expr(repr(new_code))
    replace_exact_literal(st,expected['controller.py'],sha(craw),'coherent-repair-start-controller');replace_exact_literal(st,expected['prove-release.py'],sha(praw),'coherent-repair-start-proof')
    return {'controller.py':craw,'prove-release.py':praw,'start-frozen.py':encode_tree(st)}

"""Concrete Node-only successor artifact, COPY-only build and offline proofs.

No production process is started or stopped, no arbitrary Dockerfile is loaded,
no network or runtime volume is used by builds. This module is not installed.
It grants no authority and intentionally refuses different JVM/schema, dependency
or supervision configuration. Root-local provenance/phase adapters must be
enrolled before any real publication.
"""
from __future__ import annotations
import base64
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import zipfile
from dataclasses import dataclass
from types import MappingProxyType
from plan_contract import canonical,decode,require,fields,matches,sha,HEX40,HEX64,VERSION
from candidate_builder import LocalDocker,exclusive,sync,same_runtime_config,DOCKER
from lifecycle_v2 import live_covers,covers,_identity
from preparation_bridge import directory
from proof_operations import resource_guard

PROTOCOL='odisseu-contabo-node-successor-v2'
MANIFEST='contabo-node-successor.json'
MAX_ZIP=64*1024*1024
MAX_ENTRY=64*1024*1024
MAX_FILE=16*1024*1024
SLOT=re.compile(r'[a-z][a-z0-9-]{0,47}')
PATH=re.compile(r'/app/(?:target/[A-Za-z0-9_.-]+\.js|package(?:-lock)?\.json|CHANGELOG\.md|(?:src/js|scripts/lib)/[A-Za-z0-9_.\-/]+\.(?:js|cjs))')
REQUIRED={'bundle':'/app/target/main.js','package':'/app/package.json',
          'lock':'/app/package-lock.json','changelog':'/app/CHANGELOG.md'}
# Safety-control adapters must not be replaced as ordinary gameplay patches.
FORBIDDEN=('contabo-supervised','source-witness','physical-claim','release-runtime',
           'release-intent-ingress','release-announcement-receipt','release-announcer-control')

@dataclass(frozen=True)
class NodePolicy:
    """Immutable local allowlist of reviewed public-source slots and fixture."""
    profile_sha:str
    slots:dict
    fixture_sha:str
    def __post_init__(self):
        require(matches(HEX64,self.profile_sha) and matches(HEX64,self.fixture_sha),'node-profile')
        require(type(self.slots) is dict and len(self.slots)<=64 and
                all(self.slots.get(k)==v for k,v in REQUIRED.items()) and
                len(set(self.slots.values()))==len(self.slots),'node-required-slots')
        for slot,path in self.slots.items():
            require(matches(SLOT,slot) and matches(PATH,path) and
                    all(c not in ('','.','..') for c in path.split('/')[1:]) and
                    '/runtime/' not in path and not any(x in path for x in FORBIDDEN),'node-allowlist-path')
        object.__setattr__(self,'slots',MappingProxyType(self.slots.copy()))

def _json_object(raw):
    # package.json is not necessarily canonical; reject duplicate keys.
    def unique(pairs):
        d=dict(pairs);require(len(d)==len(pairs),'node-package-duplicate');return d
    result=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(require(False,'node-package-constant')))
    require(type(result) is dict,'node-package-object');return result

def _version_only(old,new,previous,version,lock=False):
    a,b=_json_object(old),_json_object(new)
    require(a.get('version')==previous and b.get('version')==version,'node-package-version')
    a['version']=version
    if lock:
        require(type(a.get('packages')) is dict and type(b.get('packages')) is dict and
                type(a['packages'].get('')) is dict and type(b['packages'].get('')) is dict and
                a['packages'][''].get('version')==previous and b['packages'][''].get('version')==version,
                'node-lock-version')
        a['packages']['']['version']=version
    require(a==b,'node-dependencies-changed')

def decode_artifact(raw,ticket,policy):
    require(type(policy) is NodePolicy and type(raw) is bytes and
            0<len(raw)<=MAX_ZIP and len(raw)==ticket['artifactSize'] and
            sha(raw)==ticket['artifactSha256'],'node-artifact-pin')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=z.infolist()
        require(len(entries)==1 and entries[0].filename==MANIFEST,'node-artifact-entry')
        e=entries[0]
        require(not e.is_dir() and not stat.S_ISLNK(e.external_attr>>16) and not e.flag_bits&1 and
                0<e.file_size<=MAX_ENTRY and e.compress_size<=MAX_ZIP,'node-artifact-metadata')
        with z.open(e) as f:data=f.read(MAX_ENTRY+1)
        require(len(data)==e.file_size,'node-artifact-read')
    p=decode(data,MAX_ENTRY)
    require(fields(p,{'protocol','profileSha256','sourceSha','version','previousSourceSha',
                      'previousVersion','files'}) and p['protocol']==PROTOCOL and
            p['profileSha256']==policy.profile_sha and p['sourceSha']==ticket['sourceSha'] and
            p['version']==ticket['version'] and matches(HEX40,p['sourceSha']) and
            matches(HEX40,p['previousSourceSha']) and matches(VERSION,p['previousVersion']) and
            matches(VERSION,p['version']),'node-artifact-shape')
    require(type(p['files']) is dict and set(REQUIRED)<=set(p['files'])<=set(policy.slots),'node-file-slots')
    return p

def materialize(pack,previous,policy):
    """Pure inverse-checked patch: exact prior bytes or refuse. No inferred
    baseline, no silent replacement of differing deployed artifacts."""
    require(set(previous)==set(policy.slots),'node-previous-slots')
    outputs={}
    for slot,row in pack['files'].items():
        require(fields(row,{'oldSha256','newSha256','data'}) and
                matches(HEX64,row['oldSha256']) and matches(HEX64,row['newSha256']) and
                type(row['data']) is str and len(row['data'])<=2*MAX_FILE,'node-file-row')
        old=previous[slot];data=base64.b64decode(row['data'],validate=True)
        require(type(old) is bytes and 0<len(old)<=MAX_FILE and sha(old)==row['oldSha256'] and
                0<len(data)<=MAX_FILE and sha(data)==row['newSha256'],'node-file-hash')
        outputs[slot]=data
    for slot in ('package','lock'):
        _version_only(previous[slot],outputs[slot],pack['previousVersion'][1:],pack['version'][1:],slot=='lock')
    require(outputs['bundle']!=previous['bundle'] or any(
        outputs[k]!=previous[k] for k in outputs if k not in REQUIRED),'node-no-runtime-change')
    return {**previous,**outputs}

class NodeDocker(LocalDocker):
    """Read only the exact enrolled slots from current holder. Docker path is
    local and fixed; no artifact data becomes a shell argument."""
    def read_slot(self,node,slot,policy):
        require(slot in policy.slots and matches(HEX64,node),'node-live-slot')
        path=policy.slots[slot]
        size=self.call('exec',node,'/usr/bin/stat','-c','%s',path).strip()
        require(re.fullmatch(rb'[0-9]+',size) and 0<int(size)<=MAX_FILE,'node-live-size')
        raw=self.call('exec',node,'/bin/cat',path)
        require(len(raw)==int(size),'node-live-file-drift')
        return raw
    def offline_build(self,base,folder,marker):
        require(marker in (b'NODE_SUCCESSOR_FIXTURE_PASS',b'NODE_RETAINED_FIXTURE_PASS'),'node-proof-marker')
        log=folder/'offline.log'
        fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:
            proc=subprocess.run(['/usr/bin/nice','-n','15']+DOCKER+
               ['build','--pull=false','--no-cache','--progress=plain','--network=none',
                '--platform=linux/amd64',str(folder)],env={**os.environ,'DOCKER_BUILDKIT':'1'},
                stdout=f,stderr=subprocess.STDOUT,timeout=180)
        require(proc.returncode==0 and re.search(rb'(?m)^#[0-9]+ [0-9.]+ '+re.escape(marker)+rb'\r?$',log.read_bytes()),
                'node-offline-fixture-refused')
        return sha(log.read_bytes())

def same_live(a,b):
    return (a['identity']==b['identity'] and a['node']==b['node'] and b['ready'] is True and
        b['sourceRetired'] is True and b['writerOpen'] is True and live_covers(b,a['checkpoint']) and
        all(b['nativeLive']['basis'][k]>=a['nativeLive']['basis'][k] for k in a['nativeLive']['basis']))
def exact_holder(observe,policy):
    state=observe()
    require(fields(state,{'identity','node','checkpoint','nativeLive','ready','sourceRetired','writerOpen'}) and
            matches(HEX64,state['node']) and state['ready'] is True and
            state['sourceRetired'] is True and state['writerOpen'] is True,'node-holder')
    _identity(state['identity'],True);require(live_covers(state,state['checkpoint']),'node-live-native')
    return state

def build(directory_path,ticket,artifact,policy,observe,verify_provenance,*,docker=None,owner_uid=0,budget=resource_guard):
    """Build an inert derived image for a *locally* admitted Node policy.

    verify_provenance is a separately installed root verifier of exact source
    SHA, CI artifact bytes/ID and reviewed master status. A Site ticket alone
    is insufficient. Observe must prove the current authoritative holder.
    """
    docker=NodeDocker() if docker is None else docker
    d=pathlib.Path(directory_path);directory(d,owner_uid,0o700)
    budget(d)
    state=exact_holder(observe,policy);pack=decode_artifact(artifact,ticket,policy)
    identity=state['identity']
    require((pack['previousSourceSha'],pack['previousVersion'])==(identity['revision'],identity['version']),
            'node-baseline-revision')
    require(tuple(map(int,pack['version'][1:].split('.'))) > tuple(map(int,identity['version'][1:].split('.'))),
            'node-version-order')
    provenance=verify_provenance(ticket,artifact,state,policy)
    require(matches(HEX64,provenance),'node-provenance-refused')
    live={slot:docker.read_slot(state['node'],slot,policy) for slot in policy.slots}
    out=materialize(pack,live,policy)
    parent=docker.inspect('image',identity['images']['node'])
    require(parent['Id']==identity['images']['node'] and parent['Architecture']=='amd64' and
            parent['Os']=='linux' and parent['Config']['User']=='1000:1000','node-parent-image')
    require(same_live(state,exact_holder(observe,policy)),'node-prebuild-drift')
    stage=d/ticket['sourceSha'];require(not os.path.lexists(stage),'node-already-attempted')
    stage.mkdir(mode=0o700)
    intent={'sourceSha':ticket['sourceSha'],'artifactSha256':ticket['artifactSha256'],'profileSha256':policy.profile_sha,
            'current':identity,'provenanceSha256':provenance,'releaseAuthority':False}
    exclusive(stage/'intent.json',canonical(intent));sync(stage);sync(d)
    ctx=stage/'context';ctx.mkdir(mode=0o700)
    tag='odisseu-node-runtime:successor-'+ticket['sourceSha'];base='odisseu-node-runtime:base-'+identity['images']['node'][7:]
    # Full immutable image digest, not prefix-only binding.
    docker.tag(identity['images']['node'],base)
    df='FROM '+base+'\n'
    for slot in sorted(pack['files']):
        filename=slot+'.source';exclusive(ctx/filename,out[slot],0o444)
        df+='COPY --chown=1000:1000 '+filename+' '+policy.slots[slot]+'\n'
    exclusive(ctx/'Dockerfile',df.encode('ascii'),0o444)
    try:docker.inspect('image',tag)
    except (subprocess.CalledProcessError,KeyError):pass
    else:require(False,'node-tag-already-exists')
    require(same_live(state,exact_holder(observe,policy)),'node-build-drift')
    docker.build(base,tag,ctx);img=docker.inspect('image',tag)
    require(same_runtime_config(parent,img) and same_live(state,exact_holder(observe,policy)),
            'node-config-or-runtime-drift')
    candidate={'revision':ticket['sourceSha'],'version':ticket['version'],
               'images':{**identity['images'],'node':img['Id']},'schemaSha256':identity['schemaSha256']}
    receipt={**intent,'candidate':candidate,'parentFileHashes':{k:sha(v) for k,v in live.items()},
             'candidateFileHashes':{k:sha(v) for k,v in out.items()},
             'fixtureSha256':policy.fixture_sha,'status':'NODE_COPY_ONLY_BUILT_NO_RELEASE'}
    digest=exclusive(stage/'built-v2.json',canonical(receipt));sync(stage);sync(d)
    return {'candidate':candidate,'buildReceiptSha256':digest}


def _offline_recipe(tag,hashes,policy,version,marker):
    require(re.fullmatch('odisseu-node-runtime:proof-[a-f0-9]{64}',tag) is not None and
            set(hashes)==set(policy.slots) and all(matches(HEX64,v) for v in hashes.values()) and
            matches(VERSION,version),'node-test-recipe')
    checks='\\n'.join(digest+'  '+policy.slots[slot] for slot,digest in sorted(hashes.items()))+'\\n'
    js=' && '.join('node --check '+policy.slots[k] for k in sorted(hashes) if policy.slots[k].endswith(('.js','.cjs')))
    return ('FROM '+tag+'\nCOPY --chown=1000:1000 fixture.cjs /opt/odisseu-proof-fixture.cjs\n'+
        'RUN --network=none --mount=type=tmpfs,target=/tmp printf "'+checks+'" | sha256sum -c --status && '+js+
        ' && node -e \'if(require("/app/package.json").version!=="'+version[1:]+'")process.exit(2)\''+
        ' && output=$(node --test /opt/odisseu-proof-fixture.cjs 2>&1) && printf "%s\\n" "$output" | grep -q "# fail 0"'+
        ' && printf "%s\\n" "$output" | grep -Eq "# pass [1-9][0-9]*" && printf "'+marker.decode()+'\\n"\n').encode('ascii')

def verify_images(folder,built,policy,fixture,observe,*,docker=None,owner_uid=0,budget=resource_guard):
    """Execute fixed local trusted fixture on both retained and candidate images.
    No mounted volume/session, no network; previous image proof is offline
    compatibility evidence, NOT a real deployment rollback."""
    docker=NodeDocker() if docker is None else docker
    d=pathlib.Path(folder);directory(d,owner_uid,0o700)
    require(sha(fixture)==policy.fixture_sha and built['fixtureSha256']==policy.fixture_sha and
            type(fixture) is bytes and 0<len(fixture)<=128000 and
            built['status'] in ('NODE_COPY_ONLY_BUILT_NO_RELEASE','NODE_RETAINED_INVERSE_NO_RELEASE') and built['releaseAuthority'] is False and
            built['profileSha256']==policy.profile_sha,'node-fixture-pin')
    budget(d);state=exact_holder(observe,policy)
    require(state['identity']==built['current'],'node-test-current-drift')
    previous=docker.inspect('image',built['current']['images']['node'])
    candidate=docker.inspect('image',built['candidate']['images']['node'])
    require(previous['Id']==built['current']['images']['node'] and
            candidate['Id']==built['candidate']['images']['node'] and
            same_runtime_config(previous,candidate),'node-test-image-metadata')
    require({k:sha(docker.read_slot(state['node'],k,policy)) for k in policy.slots}==built['parentFileHashes'],
            'node-test-live-file-drift')
    receipts={}
    for name,idn,hashes,version,marker in (
        ('previous',previous['Id'],built['parentFileHashes'],built['current']['version'],b'NODE_RETAINED_FIXTURE_PASS'),
        ('candidate',candidate['Id'],built['candidateFileHashes'],built['candidate']['version'],b'NODE_SUCCESSOR_FIXTURE_PASS')):
        ctx=d/(name+'-image-proof');ctx.mkdir(mode=0o700)
        tag='odisseu-node-runtime:proof-'+idn[7:]
        docker.tag(idn,tag);exclusive(ctx/'fixture.cjs',fixture,0o444)
        exclusive(ctx/'Dockerfile',_offline_recipe(tag,hashes,policy,version,marker),0o444)
        log_sha=docker.offline_build(tag,ctx,marker);require(matches(HEX64,log_sha),'node-offline-log-hash')
        receipts[name]={'image':idn,'version':version,'hashes':hashes,'offlineLogSha256':log_sha}
        require(same_live(state,exact_holder(observe,policy)),'node-test-runtime-drift')
    return {'kind':'node-successor-offline-v2','images':receipts,'fixtureSha256':policy.fixture_sha,
            'runtimeConfigPreserved':True,'rollbackExecutionVerified':False,'releaseAuthority':False}

"""Automatic public baseline handoff after exact durable Node publication.

Root minting is local, signing no release authority. A distinct single-writer
relay may update one public GitHub variable after independent verification.
No credential is loaded, network accessed or runtime changed by importing this.
"""
import base64
import json
import os
import urllib.request

from candidate_pipeline_v2 import ACTIVE
from github_node_pack_v2 import ENROLLMENT,verify_enrollment
from github_node_provenance_v2 import BASE,REPO,REPO_ID,NoRedirect,repository
from lifecycle_v2 import CANDIDATE_FIELDS,covers,live_covers
from node_successor_v2 import decode_artifact,exact_holder,same_live
from phase_journal import PHASES,Journal
from plan_contract import canonical,decode,fields,require,matches,sha,HEX40,HEX64,TICKET,VERSION,pinned_ed25519_verifier

PROTOCOL='odisseu-contabo-baseline-rotation-v2'
VARIABLE='CONTABO_NODE_V2_PUBLIC_BASELINE'
VARIABLE_PATH=BASE+'/actions/variables/'+VARIABLE
MAX_ROTATION=65536
PAYLOAD_FIELDS={'protocol','repository','repositoryId','previousEnvelopeSha256','nextEnvelopeSha256',
    'sourceSha','version','profileSha256','releaseTicket','releaseReceiptSha256','consumeReceiptSha256'}

def _signed(domain,d,sign,public_key,public_pin):
    payload=canonical(d)
    sig=sign(domain.encode()+b'\n'+payload)
    require(type(sig) is bytes and len(sig)==64 and pinned_ed25519_verifier(public_key,public_pin)(
        domain.encode()+b'\n'+payload,sig),'baseline-rotation-signature')
    return {'payload':payload.decode('ascii'),'signature':base64.b64encode(sig).decode('ascii')}

def decode_rotation(raw,public_key,public_pin):
    """Verify signed wrapper and nested new baseline before any external read."""
    env=decode(raw,MAX_ROTATION)
    require(fields(env,{'payload','signature','nextEnvelope'}) and
        all(type(v) is str for v in env.values()),'baseline-rotation-envelope')
    payload=env['payload'].encode('ascii')
    sig=base64.b64decode(env['signature'],validate=True)
    require(len(sig)==64 and pinned_ed25519_verifier(public_key,public_pin)(
        PROTOCOL.encode()+b'\n'+payload,sig),'baseline-rotation-signature')
    p=decode(payload,8192)
    require(fields(p,PAYLOAD_FIELDS) and p['protocol']==PROTOCOL and
            p['repository']==REPO and type(p['repositoryId']) is int and p['repositoryId']==REPO_ID and
            matches(HEX40,p['sourceSha']) and matches(VERSION,p['version']) and matches(TICKET,p['releaseTicket']) and
            all(matches(HEX64,p[k]) for k in ('previousEnvelopeSha256','nextEnvelopeSha256','profileSha256',
                   'releaseReceiptSha256','consumeReceiptSha256')) and
            p['previousEnvelopeSha256']!=p['nextEnvelopeSha256'],'baseline-rotation-payload')
    next_raw=env['nextEnvelope'].encode('ascii')
    require(sha(next_raw)==p['nextEnvelopeSha256'],'baseline-rotation-next-digest')
    nxt,policy=verify_enrollment(next_raw,public_key,public_pin)
    require((nxt['previousSourceSha'],nxt['previousVersion'],nxt['profileSha256'])==
        (p['sourceSha'],p['version'],p['profileSha256']),'baseline-rotation-next-binding')
    return p,next_raw,nxt,policy

def version_order(v):
    require(matches(VERSION,v),'baseline-rotation-version')
    return tuple(map(int,v[1:].split('.')))

def verify_rotation(raw,previous_envelope,public_key,public_pin):
    p,next_raw,nxt,policy=decode_rotation(raw,public_key,public_pin)
    require(type(previous_envelope) is bytes and sha(previous_envelope)==p['previousEnvelopeSha256'],
        'baseline-rotation-prior-digest')
    old,old_policy=verify_enrollment(previous_envelope,public_key,public_pin)
    require(policy==old_policy and old['previousSourceSha']!=nxt['previousSourceSha'] and
        version_order(old['previousVersion'])<version_order(nxt['previousVersion']),
        'baseline-rotation-nonmonotonic-or-policy-change')
    return p,next_raw

def mint_rotation(journal,*,prepare_ticket,plan,terminal,consume_sha,previous_envelope,artifact,
                  built_raw,policy,observe,read_slot,public_key,public_pin,sign):
    """Mint only on exact root-owned consumed/terminal receipts, live public slot bytes,
    and retained immutable candidate artifact+build receipt. The caller holds
    no lock before invoking this function. The returned bytes shall be persisted
    exactly, before delivery; they are public only except wrapper receipt hashes.
    """
    require(type(journal) is Journal and matches(TICKET,prepare_ticket) and matches(HEX64,consume_sha),
        'baseline-rotation-journal')
    old,old_policy=verify_enrollment(previous_envelope,public_key,public_pin)
    require(policy==old_policy and plan.get('operation')=='publish' and plan.get('changedRoles')==['node'] and
        plan.get('schemaChange') is False and plan['profileSha256']==policy.profile_sha,
        'baseline-rotation-profile')
    require((old['previousSourceSha'],old['previousVersion'])==
        (plan['current']['revision'],plan['current']['version']) and
        version_order(plan['version'])>version_order(old['previousVersion']),
        'baseline-rotation-prior')
    with journal.lock() as j:
        require(not os.path.lexists(j.path/'active.json') and not os.path.lexists(j.path/ACTIVE),
            'baseline-rotation-busy')
        require(matches(TICKET,terminal.get('ticket')) and
            terminal==j._checked(terminal['ticket']+'-complete.json') and
            terminal['phase']=='completed' and terminal['state']=='complete' and
            terminal['planSha256']==sha(canonical(plan)) and
            (terminal['sourceSha'],terminal['version'])==(plan['sourceSha'],plan['version']) and
            [r['phase'] for r in terminal['receipts']]==list(PHASES),'baseline-rotation-terminal')
        rec=j._checked('candidate-consumed-'+prepare_ticket+'.json');prepared=rec['prepared']
        require(fields(rec,{'prepared','terminalSha256','planSha256','state'}) and rec['state']=='consumed' and
            sha(canonical(rec))==consume_sha and rec['terminalSha256']==sha(canonical(terminal)) and
            rec['planSha256']==terminal['planSha256'] and prepared['stage']=='proved' and
            prepared['prepareTicket']==prepare_ticket and matches(TICKET,prepared['proofTicket']) and
            rec==j._checked('candidate-consumed-'+prepared['proofTicket']+'.json') and
            prepared['current']==plan['current'] and prepared['candidate']==plan['candidate'] and
            prepared['profileSha256']==plan['profileSha256'] and prepared['sourceSha']==plan['sourceSha'] and
            prepared['version']==plan['version'] and prepared['checkpoint']==plan['checkpoint'] and
            prepared['proofsSha256']==sha(canonical(plan['proofs'])),'baseline-rotation-consumed')
        require(sha(built_raw)==prepared['buildReceiptSha256'],'baseline-rotation-build-pin')
        built=decode(built_raw,65536)
        require(built['current']==plan['current'] and built['candidate']==plan['candidate'] and
            built['sourceSha']==plan['sourceSha'] and built['profileSha256']==policy.profile_sha and
            built['artifactSha256']==prepared['artifactSha256'] and
            built['fixtureSha256']==policy.fixture_sha and matches(HEX64,built['provenanceSha256']) and
            built['status']=='NODE_COPY_ONLY_BUILT_NO_RELEASE' and built['releaseAuthority'] is False,
            'baseline-rotation-build')
        t={'sourceSha':plan['sourceSha'],'version':plan['version'],
           'artifactSha256':prepared['artifactSha256'],'artifactSize':len(artifact)}
        pack=decode_artifact(artifact,t,policy)
        require((pack['previousSourceSha'],pack['previousVersion'])==
                (old['previousSourceSha'],old['previousVersion']) and set(pack['files'])==set(policy.slots),
                'baseline-rotation-artifact-prior')
        old_hash={k:r['oldSha256'] for k,r in pack['files'].items()}
        new_hash={k:r['newSha256'] for k,r in pack['files'].items()}
        require(old_hash==old['baselineFileHashes']==built['parentFileHashes'] and
            new_hash==built['candidateFileHashes'] and all(matches(HEX64,h) for h in new_hash.values()),
            'baseline-rotation-artifact-hashes')
        before=exact_holder(observe,policy)
        require({k:before['identity'][k] for k in CANDIDATE_FIELDS}==plan['candidate'] and
            live_covers(before,plan['checkpoint']),'baseline-rotation-live')
        require({k:sha(read_slot(before['node'],k,policy)) for k in policy.slots}==new_hash and
            same_live(before,exact_holder(observe,policy)),'baseline-rotation-live-slot')
        nxt={**old,'previousSourceSha':plan['sourceSha'],'previousVersion':plan['version'],
             'baselineFileHashes':new_hash}
        next_raw=canonical(_signed(ENROLLMENT,nxt,sign,public_key,public_pin))
        p={'protocol':PROTOCOL,'repository':REPO,'repositoryId':REPO_ID,
            'previousEnvelopeSha256':sha(previous_envelope),'nextEnvelopeSha256':sha(next_raw),
            'sourceSha':plan['sourceSha'],'version':plan['version'],'profileSha256':policy.profile_sha,
            'releaseTicket':terminal['ticket'],'releaseReceiptSha256':sha(canonical(terminal)),
            'consumeReceiptSha256':consume_sha}
        raw=canonical({**_signed(PROTOCOL,p,sign,public_key,public_pin),'nextEnvelope':next_raw.decode('ascii')})
        verify_rotation(raw,previous_envelope,public_key,public_pin)
        # Double-check after cryptographic work, without reading any private runtime data.
        require(same_live(before,exact_holder(observe,policy)),'baseline-rotation-live-drift')
        return raw

def github_variable_writer(token):
    """Construct FIXED read/PATCH transport for separately enrolled GitHub App
    Variables:write credential. Never supply independent root read-only token.
    Enrollment must guarantee this relay is the only writer (GitHub variable
    API provides no conditional update); no arbitrary path/method/token output.
    """
    require(type(token) is str and 20<=len(token)<=512 and token.isascii() and
        token.isprintable() and not any(c.isspace() for c in token),'baseline-writer-token')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def request(method,path,data=None):
        h={'Accept':'application/vnd.github+json','Authorization':'Bearer '+token,
           'X-GitHub-Api-Version':'2022-11-28','User-Agent':'odisseu-baseline-rotation-v2'}
        if data is not None:h['Content-Type']='application/json'
        req=urllib.request.Request('https://api.github.com'+path,data=data,method=method,headers=h)
        with opener.open(req,timeout=15) as r:
            require(r.status==(204 if method=='PATCH' else 200),'baseline-writer-http')
            raw=r.read(131073)
        require(len(raw)<=131072,'baseline-writer-response')
        if method=='PATCH':
            require(not raw,'baseline-writer-unexpected-body');return None
        def unique(pairs):
            d=dict(pairs);require(len(d)==len(pairs),'baseline-writer-json');return d
        return json.loads(raw,object_pairs_hook=unique)
    def read():
        require(repository(request('GET',BASE)),'baseline-writer-repository')
        d=request('GET',VARIABLE_PATH)
        require(d.get('name')==VARIABLE and type(d.get('value')) is str,'baseline-writer-variable')
        return d['value'].encode('ascii')
    def write(next_raw):
        require(repository(request('GET',BASE)),'baseline-writer-repository')
        require(type(next_raw) is bytes and 0<len(next_raw)<=32768,'baseline-writer-size')
        request('PATCH',VARIABLE_PATH,canonical({'name':VARIABLE,'value':next_raw.decode('ascii')}))
    return read,write

def rotate_variable(journal,raw,public_key,public_pin,verify_generation,read,write):
    """Reference relay: verify current completed generation independently
    (Site D1 adapter), lock, durable intent, exact precondition and read-back.
    Ambiguous PATCH never retried; only exact existing next + matching prior
    intent can reconcile. Root-derived public baseline never replaces key pins.
    """
    p,next_raw,_,_=decode_rotation(raw,public_key,public_pin)
    digest=sha(raw);name='baseline-rotation-'+digest+'.json'
    with journal.lock() as j:
        require(verify_generation(p) is True,'baseline-rotation-generation')
        current=read()
        if os.path.lexists(j.path/name):
            record=j._checked(name)
            require(record=={'rotationSha256':digest,'previousEnvelopeSha256':p['previousEnvelopeSha256'],
                'nextEnvelopeSha256':p['nextEnvelopeSha256'],'state':record['state']} and
                record['state'] in ('intent','applied'),'baseline-rotation-record')
            require(current==next_raw,'baseline-rotation-uncertain-preserved')
            if record['state']=='intent':
                j._write(name,{**record,'state':'applied'})
            return {'rotationSha256':digest,'state':'applied','releaseAuthority':False}
        verify_rotation(raw,current,public_key,public_pin)
        record={'rotationSha256':digest,'previousEnvelopeSha256':p['previousEnvelopeSha256'],
            'nextEnvelopeSha256':p['nextEnvelopeSha256'],'state':'intent'}
        j._write(name,record,exclusive=True)
        require(verify_generation(p) is True and read()==current,'baseline-rotation-prewrite-drift')
        write(next_raw)
        require(read()==next_raw,'baseline-rotation-readback')
        j._write(name,{**record,'state':'applied'})
        return {'rotationSha256':digest,'state':'applied','releaseAuthority':False}

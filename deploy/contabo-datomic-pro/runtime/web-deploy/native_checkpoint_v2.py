"""Independent native Datomic backup observer; network-none clone only.

The caller must pin exact PostgreSQL/Pro images and root-reviewed scanner
files, supply an independently observed source checkpoint, a sealed local
proof directory and dump, and run under existing root lock/resource guards.
Does not mint release, start or stop any production container, or connect to
original storage. BuildKit retains only public code, ciphertext and digests.
"""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess

from plan_contract import canonical, decode, sha, require, fields, matches, HEX64, IMAGE
from lifecycle_v2 import checkpoint
from candidate_builder import LocalDocker, exclusive, sync, DOCKER
from preparation_bridge import directory, read_exact
from proof_operations import file_sha, DIGEST_SQL, MAX_DUMP, MAX_RELATION, resource_guard

PROTOCOL='odisseu-native-checkpoint-v1'
SCOPES=('schema','current','history')
DBS=('pokemon','platform')
CODE_SLOTS=('native_checkpoint_kernel.clj','native_checkpoint_observer.clj')
MARKER=b'EXACT_NATIVE_DATOMIC_CLONE_PROBE_NO_RELEASE'
ROW=re.compile(rb'NATIVE_CHECKPOINT_DB (pokemon|platform) ([0-9a-f]{64}) ([1-9][0-9]{0,18}) '+b' '.join([rb'([1-9][0-9]{0,7}) ([0-9a-f]{64})']*3))
PREFIX=re.compile(rb'^#[0-9]+ [0-9]+(?:\.[0-9]+)? (.*)$')
ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,255}')
MAX_LOG=4*1024*1024


def native_id_sha(value):
    require(matches(ID,value),'native-id')
    return sha(('odisseu-native-db-id-v1\n'+value).encode('utf-8'))


def parse_rows(lines):
    observations={}
    for line in lines:
        match=ROW.fullmatch(line)
        require(match is not None,'native-checkpoint-row')
        role=match[1].decode(); require(role not in observations,'native-checkpoint-duplicate')
        basis=int(match[3]); require(basis<=2**63-1,'native-checkpoint-basis')
        row={'idSha256':match[2].decode(),'basis':basis}
        for i,scope in enumerate(SCOPES):
            count=int(match[4+i*2]); require(0<count<=10000000,'native-checkpoint-count')
            row[scope]={'count':count,'sha256':match[5+i*2].decode()}
        require(row['schema']['count']<=row['current']['count']<=row['history']['count'],'native-checkpoint-counts')
        observations[role]=row
    require(set(observations)==set(DBS) and observations['pokemon']['idSha256']!=observations['platform']['idSha256'],'native-checkpoint-banks')
    return observations


def observation_checkpoint(observations):
    require(fields(observations,set(DBS)),'native-checkpoint-banks')
    # Validate even if observations came from a separate read-only source runner.
    lines=[]
    for role in DBS:
        r=observations[role];require(fields(r,{'idSha256','basis',*SCOPES}),'native-checkpoint-shape')
        require(matches(HEX64,r['idSha256']) and type(r['basis']) is int and 0<r['basis']<=2**63-1,'native-checkpoint-shape')
        words=['NATIVE_CHECKPOINT_DB',role,r['idSha256'],str(r['basis'])]
        for scope in SCOPES:
            item=r[scope];require(fields(item,{'count','sha256'}) and type(item['count']) is int and matches(HEX64,item['sha256']),'native-checkpoint-shape')
            words.extend([str(item['count']),item['sha256']])
        lines.append(' '.join(words).encode('ascii'))
    parsed=parse_rows(lines)
    return checkpoint({'databases':{k:parsed[k]['idSha256'] for k in DBS},
        'basis':{k:parsed[k]['basis'] for k in DBS},
        'snapshotSha256':sha(canonical({'protocol':PROTOCOL,'databases':parsed}))})


def parse_build_observation(log):
    require(type(log) is bytes and 0<len(log)<=MAX_LOG,'native-build-log-size')
    rows=[];markers=[];seen_step=set()
    for line in log.splitlines():
        m=PREFIX.fullmatch(line)
        if not m:continue
        payload=m[1]
        if payload.startswith(b'NATIVE_CHECKPOINT_DB') or payload==MARKER:
            seen_step.add(line.split(b' ',1)[0]); (markers if payload==MARKER else rows).append(payload)
    require(len(seen_step)==1 and markers==[MARKER] and len(rows)==2,'native-build-exact-marker')
    return parse_rows(rows)


@dataclass(frozen=True)
class NativePolicy:
    pg_image:str
    pro_image:str
    code_hashes:dict
    def __post_init__(self):
        require(matches(IMAGE,self.pg_image) and matches(IMAGE,self.pro_image) and self.pg_image!=self.pro_image,'native-image-pin')
        require(fields(self.code_hashes,set(CODE_SLOTS)) and all(matches(HEX64,h) for h in self.code_hashes.values()),'native-code-pin')


def clone_dockerfile(pg_tag,pro_tag,snapshot,cipher_sha,code_hashes):
    require(re.fullmatch(r'odisseu-proof-pg:base-[0-9a-f]{16}',pg_tag) and re.fullmatch(r'odisseu-proof-native:base-[0-9a-f]{16}',pro_tag),'native-build-tag')
    require(type(snapshot['rows']) is int and 0<snapshot['rows']<=10_000_000 and all(matches(HEX64,x) for x in (snapshot['rowSha256'],snapshot['dumpSha256'],cipher_sha)) and fields(code_hashes,set(CODE_SLOTS)) and all(matches(HEX64,x) for x in code_hashes.values()),'native-build-pins')
    # Copy only public Pro binaries/JDK. PostgreSQL + observer share an
    # isolated BuildKit RUN namespace; loopback is the only listener and no
    # containers appear in the live engine inventory. Native code runs as UID
    # 10001 using read-only Datomic API + read-only SQL role.
    expected=f"{snapshot['rows']} {snapshot['rowSha256']}"
    query=DIGEST_SQL.replace('"','\\"')
    code_checks='\\n'.join(code_hashes[n]+'  /proof-code/'+n for n in CODE_SLOTS)+'\\n'
    return f'''FROM {pro_tag} AS native
FROM {pg_tag}
COPY --from=native /opt/datomic /opt/datomic
COPY --from=native /opt/java/openjdk /opt/java/openjdk
ENV JAVA_HOME=/opt/java/openjdk PATH=/opt/java/openjdk/bin:/usr/lib/postgresql/17/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
USER root
RUN --network=none --mount=type=tmpfs,target=/proof --mount=type=tmpfs,target=/tmp --mount=type=secret,id=backup-key,required=true,mode=0400 --mount=type=bind,source=backup.enc,target=/backup.enc,readonly --mount=type=bind,source=code,target=/proof-code,readonly \\
  set -eu; umask 077; mkdir -p /proof/data /proof/socket /proof/native; chmod 711 /proof; chown postgres:postgres /proof/data /proof/socket; chmod 700 /proof/data /proof/socket; chown 10001:10001 /proof/native; chmod 700 /proof/native; \\
  echo NATIVE_CLONE_PHASE_INIT; gosu postgres initdb -D /proof/data -A trust --no-locale --encoding=UTF8 >/proof/init.log 2>&1; \\
  printf 'local all postgres trust\\nlocal all all reject\\nhost proofdb datomic_proof_observer 127.0.0.1/32 trust\\nhost all all 127.0.0.1/32 reject\\n' >/proof/data/pg_hba.conf; chown postgres:postgres /proof/data/pg_hba.conf; chmod 600 /proof/data/pg_hba.conf; \
  gosu postgres pg_ctl -D /proof/data -l /proof/data/postgres.log -o "-c listen_addresses=127.0.0.1 -k /proof/socket -c shared_buffers=64MB -c max_connections=8" -w start >/proof/start.log 2>&1; \\
  trap 'gosu postgres pg_ctl -D /proof/data -m immediate -w stop >/dev/null 2>&1 || true' EXIT; \\
  echo NATIVE_CLONE_PHASE_DECRYPT; printf '%s  /backup.enc\\n' '{cipher_sha}' | sha256sum -c --status; \\
  openssl enc -d -aes-256-ctr -nosalt -md sha256 -pbkdf2 -iter 100000 -pass file:/run/secrets/backup-key -in /backup.enc -out /proof/backup.dump; \\
  printf '%s  /proof/backup.dump\\n' '{snapshot['dumpSha256']}' | sha256sum -c --status; \\
  echo NATIVE_CLONE_PHASE_RESTORE; createdb -h /proof/socket -U postgres proofdb; \\
  pg_restore --exit-on-error --no-owner --no-acl -h /proof/socket -U postgres -d proofdb /proof/backup.dump >/proof/restore.log 2>&1; \\
  actual=$(psql -X -qAt -v ON_ERROR_STOP=1 -h /proof/socket -U postgres -d proofdb -c "{query}"); test "$actual" = "{expected}"; \\
  echo NATIVE_CLONE_PHASE_READONLY_ROLE; psql -X -qAt -v ON_ERROR_STOP=1 -h /proof/socket -U postgres -d proofdb -c 'REVOKE ALL ON DATABASE proofdb FROM PUBLIC; REVOKE ALL ON SCHEMA public FROM PUBLIC; REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC; CREATE ROLE datomic_proof_observer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; GRANT CONNECT ON DATABASE proofdb TO datomic_proof_observer; GRANT USAGE ON SCHEMA public TO datomic_proof_observer; GRANT SELECT ON public.datomic_kvs TO datomic_proof_observer; ALTER ROLE datomic_proof_observer SET default_transaction_read_only=on' >/proof/role.log 2>&1; \\
  privilege=$(psql -X -qAt -v ON_ERROR_STOP=1 -h /proof/socket -U postgres -d proofdb -c "SELECT has_table_privilege('datomic_proof_observer','public.datomic_kvs','SELECT') AND NOT has_table_privilege('datomic_proof_observer','public.datomic_kvs','INSERT,UPDATE,DELETE,TRUNCATE') AND NOT has_schema_privilege('datomic_proof_observer','public','CREATE')"); test "$privilege" = t; \\
  test "$(gosu 10001:10001 psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U datomic_proof_observer -d proofdb -c 'SELECT current_user')" = datomic_proof_observer; if gosu 10001:10001 psql -X -qAt -w -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d proofdb -c 'SELECT current_user' >/proof/denied.log 2>&1; then exit 2; fi; \
  printf '{code_checks}' | sha256sum -c --status; cd /opt/datomic; cp=$(bin/classpath); \\
  echo NATIVE_CLONE_PHASE_DATOMIC; gosu 10001:10001 test -r /proof-code/native_checkpoint_kernel.clj; gosu 10001:10001 test -r /proof-code/native_checkpoint_observer.clj; gosu 10001:10001 env HOME=/proof/native ODISSEU_NATIVE_CLONE_ONLY=true java -Xms128m -Xmx1024m --enable-native-access=ALL-UNNAMED -cp "$cp" clojure.main -i /proof-code/native_checkpoint_kernel.clj /proof-code/native_checkpoint_observer.clj isolated-clone-only-v1 >/proof/native/out.log 2>&1 || {{ echo NATIVE_DATOMIC_JVM_REFUSED; grep -q "Syntax error" /proof/native/out.log && echo NATIVE_DATOMIC_COMPILE_REFUSED; grep -q "Permission denied" /proof/native/out.log && echo NATIVE_DATOMIC_READ_REFUSED; grep -q "NATIVE_CLONE_REFUSED_NO_RELEASE" /proof/native/out.log && echo NATIVE_DATOMIC_PROBE_REFUSED; exit 2; }}; \\
  grep -E '^NATIVE_CHECKPOINT_DB (pokemon|platform) [0-9a-f]{{64}} [1-9][0-9]* ([1-9][0-9]* [0-9a-f]{{64}} ){{2}}[1-9][0-9]* [0-9a-f]{{64}}$' /proof/native/out.log; grep -Fx 'EXACT_NATIVE_DATOMIC_CLONE_PROBE_NO_RELEASE' /proof/native/out.log; \\
  echo NATIVE_CLONE_PHASE_FINAL_KVS; after=$(psql -X -qAt -v ON_ERROR_STOP=1 -h /proof/socket -U postgres -d proofdb -c "{query}"); test "$after" = "$actual"; \\
  gosu postgres pg_ctl -D /proof/data -m fast -w stop >/proof/stop.log 2>&1; trap - EXIT
'''.encode()


class NativeBuild:
    def __init__(self,docker=None):self.docker=docker or LocalDocker()
    def run(self,context,key,log,timeout):
        # Explicit local engine, no pulls, no build output image tag, no
        # inherited Docker contexts or commands from ticket.
        args=['/usr/bin/nice','-n','15']+DOCKER+['build','--pull=false','--no-cache','--progress=plain','--network=none','--platform=linux/amd64','--secret','id=backup-key,src='+str(key),str(context)]
        fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','DOCKER_BUILDKIT':'1'}
        with os.fdopen(fd,'wb') as f:
            p=subprocess.run(args,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
            require(p.returncode==0,'native-clone-build-refused'); f.flush(); os.fsync(f.fileno())
        require(log.stat().st_size<=MAX_LOG,'native-clone-build-log-limit')
        return log.read_bytes()


def verify_native_restore(proof_dir,raw,snapshot,restored,before_checkpoint,*,policy,code,owner_uid=0,runner=None,budget=resource_guard,timeout=600):
    """Concrete #383 callback; independently checks actual Datomic clone.

    policy/code must come from root-owned reviewed enrollment, not Site input.
    Native source observation must be from same typed scanner at the bracket
    (see observation_checkpoint). No release authority or live reads here.
    """
    before=checkpoint(before_checkpoint);root=Path(proof_dir); require(root.is_absolute() and root.resolve(strict=True)==root,'native-root-path');directory(root,owner_uid,0o700)
    require(type(policy) is NativePolicy and fields(code,set(CODE_SLOTS)) and all(type(v) is bytes and sha(v)==policy.code_hashes[k] for k,v in code.items()),'native-proof-code')
    require(restored['status']=='ISOLATED_KVS_RESTORE_PARITY_PASS' and restored['releaseAuthority'] is False and restored['image']==policy.pg_image,'native-kvs-prerequisite')
    require(fields(snapshot,{'rows','rowSha256','dumpBytes','dumpSha256','relationBytes'}) and type(snapshot['dumpBytes']) is int and 128<snapshot['dumpBytes']<=MAX_DUMP and type(snapshot['relationBytes']) is int and 0<snapshot['relationBytes']<=MAX_RELATION and matches(HEX64,snapshot['dumpSha256']) and matches(HEX64,snapshot['rowSha256']),'native-dump-pins')
    raw=Path(raw);require(raw.parent==root and raw.name=='snapshot.dump' and raw.resolve()==raw,'native-dump-path');s=raw.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==owner_uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and s.st_size==snapshot['dumpBytes'] and file_sha(raw)==snapshot['dumpSha256'],'native-dump-integrity')
    require(type(timeout) is int and 0<timeout<=600,'native-build-timeout');budget(root)
    stage=root/'native-clone-v2';require(not os.path.lexists(stage),'native-clone-already-attempted');stage.mkdir(mode=0o700);sync(root)
    ctx=stage/'context';ctx.mkdir(mode=0o700);codes=ctx/'code';codes.mkdir(mode=0o755);codes.chmod(0o755)
    for k,v in code.items():exclusive(codes/k,v,0o444)
    exclusive(stage/'intent.json',canonical({'status':'NATIVE_CLONE_INTENT_NO_RELEASE','checkpoint':before,'images':{'pg':policy.pg_image,'pro':policy.pro_image},'dumpSha256':snapshot['dumpSha256'],'code':policy.code_hashes,'releaseAuthority':False}));sync(stage)
    runner=runner or NativeBuild();docker=runner.docker
    pg_tag='odisseu-proof-pg:base-'+policy.pg_image[7:23];pro_tag='odisseu-proof-native:base-'+policy.pro_image[7:23]
    for image,tag in [(policy.pg_image,pg_tag),(policy.pro_image,pro_tag)]:
        meta=docker.inspect('image',image);require(meta['Id']==image and meta['Os']=='linux' and meta['Architecture']=='amd64','native-image-metadata');docker.tag(image,tag)
    key=stage/'transport.key';exclusive(key,os.urandom(32).hex().encode(),0o400);cipher=ctx/'backup.enc'
    try:
        fd=os.open(cipher,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:
            proc=subprocess.run(['/usr/bin/openssl','enc','-aes-256-ctr','-nosalt','-md','sha256','-pbkdf2','-iter','100000','-pass','file:'+str(key),'-in',str(raw)],stdout=f,stderr=subprocess.DEVNULL,timeout=120)
            require(proc.returncode==0,'native-clone-encrypt');f.flush();os.fsync(f.fileno())
        require(cipher.stat().st_size==snapshot['dumpBytes'],'native-clone-cipher-size');cipher_hash=file_sha(cipher)
        exclusive(ctx/'Dockerfile',clone_dockerfile(pg_tag,pro_tag,snapshot,cipher_hash,policy.code_hashes),0o444)
        log=runner.run(ctx,key,stage/'build.log',timeout)
        observed=parse_build_observation(log);cp=observation_checkpoint(observed)
        require(cp==before,'native-clone-checkpoint-parity')
        detail={'status':'NATIVE_DATOMIC_CLONE_VERIFIED_NO_RELEASE','checkpoint':cp,'observations':observed,'kvsSha256':snapshot['rowSha256'],'dumpSha256':snapshot['dumpSha256'],'cipherSha256':cipher_hash,'pgImage':policy.pg_image,'proImage':policy.pro_image,'scannerHashes':policy.code_hashes,'releaseAuthority':False}
        digest=exclusive(stage/'native-receipt.json',canonical(detail));sync(stage)
        return {'checkpoint':cp,'nativeReceiptSha256':digest,'restoredKvsSha256':snapshot['rowSha256'],'isolated':True,'noRuntimeMutation':True}
    finally:
        # Only generated transient transport key. Preserve intent, ciphertext,
        # source dump and sanitized log on refusal; never automatically retry.
        key.unlink();sync(stage)


def source_observation(raw,nonce,native_ids,*,minimum_basis):
    """Validate exact nonce-bound local scanner output and trusted claim IDs.

    The coordinator generates nonce itself and invokes the pinned source
    scanner within the already admitted read-only observer, never accepts it
    from a Site request. No raw IDs enter the receipt or remote response.
    """
    require(type(raw) is bytes and len(raw)<=8192 and matches(HEX64,nonce),'native-source-input')
    require(fields(native_ids,set(DBS)) and fields(minimum_basis,set(DBS)) and all(type(x) is int and 0<x<=2**63-1 for x in minimum_basis.values()),'native-source-claim')
    lines=raw.splitlines()
    require(len(lines)==4 and lines[0]==b'NATIVE_CHECKPOINT_NONCE '+nonce.encode('ascii') and lines[3]==b'EXACT_NATIVE_SOURCE_CHECKPOINT_NO_RELEASE','native-source-exact-marker')
    obs=parse_rows(lines[1:3]);cp=observation_checkpoint(obs)
    require(all(cp['databases'][k]==native_id_sha(native_ids[k]) and cp['basis'][k]>=minimum_basis[k] for k in DBS),'native-source-claim-parity')
    detail={'status':'NATIVE_SOURCE_CHECKPOINT_VERIFIED_NO_RELEASE','nonce':nonce,'checkpoint':cp,'observations':obs,'releaseAuthority':False}
    return cp,detail


def persist_source_observation(proof_dir,raw,nonce,native_ids,*,minimum_basis,owner_uid=0):
    d=Path(proof_dir);require(d.is_absolute() and d.resolve(strict=True)==d,'native-source-directory');directory(d,owner_uid,0o700)
    cp,detail=source_observation(raw,nonce,native_ids,minimum_basis=minimum_basis)
    digest=exclusive(d/('native-source-'+nonce+'.json'),canonical(detail));sync(d)
    return {'checkpoint':cp,'nativeIds':dict(native_ids),'receiptSha256':digest}

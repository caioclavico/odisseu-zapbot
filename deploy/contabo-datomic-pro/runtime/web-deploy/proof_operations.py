"""Local proof operations: no release, no production mutations.

The dump is of the Datomic KVS table in a single exported read-only PG
snapshot. Restore runs in a network-none BuildKit tmpfs. Only ciphertext
enters the local build context; the random password is a small secret.
No plaintext enters a layer, Site, or rollback.
"""
import hashlib, json, os, pathlib, re, select, stat, subprocess, time, shutil
from plan_contract import require, canonical, sha, matches, HEX64, IMAGE
from candidate_builder import LocalDocker, exclusive, sync, same_runtime_config, DOCKER
from preparation_bridge import read_exact

MAX_DUMP=512*1024*1024
MAX_RELATION=1024*1024*1024
DB='odisseu_final'
# Stable digest of every durable KVS row, including nulls and byte values.
DIGEST_SQL="SELECT count(*)::text||' '||encode(sha256(convert_to(coalesce(string_agg(encode(sha256(convert_to(jsonb_build_array(id,rev,map,encode(sha256(val),'hex'))::text,'UTF8')),'hex'),'' ORDER BY id COLLATE \"C\"),''),'UTF8')),'hex') FROM public.datomic_kvs;"
SNAP=re.compile(rb'[0-9A-F]+-[0-9A-F]+-[0-9]+')
ROW=re.compile(rb'([1-9][0-9]*) ([a-f0-9]{64})')

def line(proc,deadline,limit=256):
 out=bytearray()
 while time.monotonic()<deadline:
  require(bool(select.select([proc.stdout],[],[],max(0,deadline-time.monotonic()))[0]),'snapshot-timeout')
  b=os.read(proc.stdout.fileno(),1);require(bool(b),'snapshot-eof')
  if b==b'\n':return bytes(out)
  out+=b;require(len(out)<=limit,'snapshot-line-size')
 require(False,'snapshot-timeout')

def bounded_dump(args,dest,deadline):
 fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 h=hashlib.sha256();n=0
 with os.fdopen(fd,'wb') as f,subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p:
  try:
   while True:
    require(time.monotonic()<deadline and bool(select.select([p.stdout],[],[],max(0,deadline-time.monotonic()))[0]),'dump-timeout')
    b=os.read(p.stdout.fileno(),65536)
    if not b:break
    n+=len(b);require(n<=MAX_DUMP,'dump-bound');h.update(b);f.write(b)
   require(p.wait(timeout=max(1,deadline-time.monotonic()))==0 and n>128,'dump-exit');f.flush();os.fsync(f.fileno())
  finally:
   if p.poll() is None:p.kill();p.wait(timeout=3)
 return n,h.hexdigest()

def snapshot_dump(pg,folder):
 require(matches(HEX64,pg),'pg-id');dest=folder/'snapshot.dump';options='-c default_transaction_read_only=on -c statement_timeout=90000 -c lock_timeout=5000 -c idle_in_transaction_session_timeout=150000'
 args=DOCKER+['exec','-i','-u','postgres','-e','PGOPTIONS='+options,pg,'psql','-X','-qAt','-v','ON_ERROR_STOP=1','-d',DB]
 deadline=time.monotonic()+135
 with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0) as p:
  try:
   p.stdin.write(('BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSELECT pg_export_snapshot();\nSELECT pg_total_relation_size(\'public.datomic_kvs\');\n'+DIGEST_SQL+'\n').encode());p.stdin.flush()
   snap=line(p,deadline);size=line(p,deadline);row=line(p,deadline);m=ROW.fullmatch(row)
   require(SNAP.fullmatch(snap) is not None and m is not None and re.fullmatch(rb'[0-9]+',size) is not None and 0<int(size)<=MAX_RELATION,'snapshot-proof-and-size')
   n,digest=bounded_dump(DOCKER+['exec','-u','postgres','-e','PGOPTIONS='+options,pg,'pg_dump','-Fc','--no-owner','--no-acl','--lock-wait-timeout=5000','--snapshot='+snap.decode(),'--table=public.datomic_kvs','-d',DB],dest,deadline)
   p.stdin.write(b'ROLLBACK;\n\\q\n');p.stdin.flush();require(p.wait(timeout=5)==0,'snapshot-close')
  finally:
   if p.poll() is None:p.kill();p.wait(timeout=3)
 require(dest.open('rb').read(5)==b'PGDMP','dump-format')
 return dest,{'rows':int(m[1]),'rowSha256':m[2].decode(),'dumpBytes':n,'dumpSha256':digest,'relationBytes':int(size)}

def resource_guard(folder):
 fields=dict((l.split(':',1)[0],l.split(':',1)[1].strip()) for l in pathlib.Path('/proc/meminfo').read_text().splitlines() if ':' in l)
 require(int(fields['MemAvailable'].split()[0])>=4500*1024 and shutil.disk_usage(folder).free>=8*1024**3,'proof-resource-budget')

def restore_dockerfile(tag,proof,cipher_sha):
 require(re.fullmatch(r'odisseu-proof-pg:base-[a-f0-9]{16}',tag) is not None and type(proof['rows']) is int and proof['rows']>0 and matches(HEX64,proof['rowSha256']) and matches(HEX64,proof['dumpSha256']) and matches(HEX64,cipher_sha),'restore-plan')
 # The password is the only BuildKit secret. Ciphertext is bound read-only
 # from the local context and verified before decryption. All plaintext, DB
 # and logs are tmpfs; neither plaintext nor key can enter a layer.
 query=DIGEST_SQL.replace('"','\\"')
 expected=str(proof['rows'])+' '+proof['rowSha256']
 return f'''FROM {tag}
USER root
RUN --network=none --mount=type=tmpfs,target=/proof --mount=type=secret,id=backup-key,required=true,mode=0400 --mount=type=bind,source=backup.enc,target=/backup.enc,readonly \\
    set -eu; mkdir -p /proof/data /proof/socket; chown -R postgres:postgres /proof; chmod 700 /proof/data /proof/socket; \\
    gosu postgres initdb -D /proof/data -A trust --no-locale --encoding=UTF8 >/proof/init.log 2>&1; \\
    gosu postgres pg_ctl -D /proof/data -l /proof/postgres.log -o "-c listen_addresses='' -k /proof/socket -c shared_buffers=64MB -c max_connections=8" -w start >/proof/start.log 2>&1; \\
    trap 'gosu postgres pg_ctl -D /proof/data -m immediate -w stop >/dev/null 2>&1 || true' EXIT; \\
    printf '%s  /backup.enc\\n' '{cipher_sha}' | sha256sum -c --status; \\
    openssl enc -d -aes-256-ctr -nosalt -md sha256 -pbkdf2 -iter 100000 -pass file:/run/secrets/backup-key -in /backup.enc -out /proof/backup.dump; \\
    printf '%s  /proof/backup.dump\\n' '{proof['dumpSha256']}' | sha256sum -c --status; \\
    createdb -h /proof/socket -U postgres proofdb; \\
    pg_restore --exit-on-error --no-owner --no-acl -h /proof/socket -U postgres -d proofdb /proof/backup.dump >/proof/restore.log 2>&1; \\
    actual=$(psql -X -qAt -v ON_ERROR_STOP=1 -h /proof/socket -U postgres -d proofdb -c "{query}"); \\
    test "$actual" = "{expected}"; gosu postgres pg_ctl -D /proof/data -m fast -w stop >/proof/stop.log 2>&1; trap - EXIT; \\
    printf 'EXACT_KVS_RESTORE_PARITY_PASS\\n'
'''.encode()

def file_sha(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  while b:=f.read(1024*1024):h.update(b)
 return h.hexdigest()

def build_proof(folder,tag,image,proof,marker,secret,timeout=240):
 # OpenSSL's random password is 64 bytes, well below BuildKit's 500 KiB
 # secret cap. AES-CTR ciphertext is authenticated here by exact SHA-256
 # pins of both ciphertext and original dump. No plaintext in context.
 require(secret.is_file() and secret.stat().st_size==proof['dumpBytes'] and secret.stat().st_size<=MAX_DUMP,'restore-input-size')
 require(file_sha(secret)==proof['dumpSha256'],'restore-input-hash')
 docker=LocalDocker();docker.tag(image,tag);ctx=folder/'restore-context';ctx.mkdir(mode=0o700)
 password=folder/'restore-transport.key';exclusive(password,os.urandom(32).hex().encode(),0o400)
 cipher=ctx/'backup.enc'
 try:
  fd=os.open(cipher,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
  with os.fdopen(fd,'wb') as f:
   p=subprocess.run(['/usr/bin/openssl','enc','-aes-256-ctr','-nosalt','-md','sha256','-pbkdf2','-iter','100000','-pass','file:'+str(password),'-in',str(secret)],stdout=f,stderr=subprocess.DEVNULL,timeout=120);require(p.returncode==0,'restore-encrypt');f.flush();os.fsync(f.fileno())
  require(cipher.stat().st_size==proof['dumpBytes'],'restore-encrypted-size');cipher_sha=file_sha(cipher)
  exclusive(ctx/'Dockerfile',restore_dockerfile(tag,proof,cipher_sha),0o444)
  env={**os.environ,'DOCKER_BUILDKIT':'1'};args=['/usr/bin/nice','-n','15']+DOCKER+['build','--pull=false','--no-cache','--progress=plain','--network=none','--platform=linux/amd64','--secret','id=backup-key,src='+str(password),str(ctx)]
  log=folder/'restore-build.log';fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
  with os.fdopen(fd,'wb') as f:p=subprocess.run(args,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
  require(p.returncode==0 and re.search(rb'(?m)^#[0-9]+ [0-9.]+ '+re.escape(marker)+rb'\r?$',log.read_bytes()) is not None,'restore-build-refused')
  return {'status':'ISOLATED_KVS_RESTORE_PARITY_PASS','releaseAuthority':False,'image':image,'transportCipherSha256':cipher_sha}
 finally:
  # Only transient transport password, never original backup or archive.
  password.unlink();sync(folder)

def seal_dump(folder,raw,expected):
 from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
 key=os.urandom(32);nonce=os.urandom(12);header=b'ODISSEU-KVS-GCM-V1\n'+nonce
 k=folder/'backup.key';exclusive(k,key,0o400);enc=folder/'snapshot.dump.gcm';fd=os.open(enc,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 h=hashlib.sha256();e=Cipher(algorithms.AES(key),modes.GCM(nonce)).encryptor();e.authenticate_additional_data(header)
 with os.fdopen(fd,'wb') as out,raw.open('rb') as src:
  out.write(header)
  while b:=src.read(65536):h.update(b);out.write(e.update(b))
  out.write(e.finalize());out.write(e.tag);out.flush();os.fchmod(out.fileno(),0o400);os.fsync(out.fileno())
 require(h.hexdigest()==expected['dumpSha256'],'encrypt-input')
 verified=hashlib.sha256()
 with enc.open('rb') as f:
  require(f.read(len(header))==header,'encrypt-header');f.seek(-16,2);tag=f.read(16);remaining=enc.stat().st_size-len(header)-16;f.seek(len(header));d=Cipher(algorithms.AES(key),modes.GCM(nonce,tag)).decryptor();d.authenticate_additional_data(header)
  while remaining:
   b=f.read(min(remaining,65536));require(bool(b),'encrypted-eof');remaining-=len(b);verified.update(d.update(b))
  verified.update(d.finalize())
 require(verified.hexdigest()==expected['dumpSha256'],'encrypted-verify');sync(folder)
 # Only delete the newly generated redundant plaintext after verified encryption.
 raw.unlink();sync(folder)
 return {'status':'KVS_BACKUP_ENCRYPTED_VERIFIED_LOCAL_ONLY','backupSha256':file_sha(enc),'releaseAuthority':False,**expected}

def candidate_and_rollback_image(folder,state,built,fixture):
 """Test exact candidate and independently check the retained prior image.

 No bot/sessions, no network and no container visible to the active engine
 inventory. This is image/reversibility evidence, NOT an executed deployment
 rollback or a claim that the sealed production phase adapter exists.
 """
 docker=LocalDocker();parent=docker.inspect('image',state['nodeImage']);candidate=docker.inspect('image',built['imageId'])
 require(parent['Id']==built['parentImage']==state['nodeImage'] and candidate['Id']==built['imageId'] and same_runtime_config(parent,candidate),'candidate-metadata')
 require(set(built['files'])==set(__import__('node_patch').FIXED_PATHS) and all(matches(HEX64,x) for x in built['files'].values()) and sha(fixture)==built['fixtureSha256'],'candidate-files')
 # Bind the actual current runtime files to the old image; rollback must
 # re-use this image with current volumes, never restore a prior database.
 current={path:sha(docker.read_live(state['node'],path)) for path in built['files']}
 outputs={}
 for kind,image,hashes in [('candidate',candidate['Id'],built['files']),('previous',parent['Id'],current)]:
  tag='odisseu-node-runtime:proof-'+image[7:23];docker.tag(image,tag);ctx=folder/(kind+'-ctx');ctx.mkdir(mode=0o700)
  checks='\\n'.join(h+'  '+path for path,h in sorted(hashes.items()))+'\\n'
  df='FROM '+tag+'\nRUN --network=none printf "'+checks+'" | sha256sum -c --status\n'
  if kind=='candidate':
   exclusive(ctx/'fixture.cjs',fixture,0o444);df+='COPY --chown=1000:1000 fixture.cjs /app/test/js/odisseu-group-admin.test.cjs\nRUN --network=none --mount=type=tmpfs,target=/tmp node /app/scripts/lib/odisseu-release-info.cjs >/dev/null && node --test /app/test/js/odisseu-group-admin.test.cjs >/tmp/proof.log 2>&1 && grep -q "# fail 0" /tmp/proof.log && grep -Eq "# pass [1-9][0-9]*" /tmp/proof.log && printf "CANDIDATE_OFFLINE_FIXTURE_PASS\\n"\n'
   marker=b'CANDIDATE_OFFLINE_FIXTURE_PASS'
  else:
   df+='RUN --network=none node -e \'if(require("/app/package.json").version!=="0.24.3")process.exit(2)\' && printf "RETAINED_IMAGE_INTEGRITY_PASS\\n"\n';marker=b'RETAINED_IMAGE_INTEGRITY_PASS'
  exclusive(ctx/'Dockerfile',df.encode(),0o444);log=folder/(kind+'-build.log');fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
  with os.fdopen(fd,'wb') as f:p=subprocess.run(['/usr/bin/nice','-n','15']+DOCKER+['build','--pull=false','--no-cache','--progress=plain','--network=none','--platform=linux/amd64',str(ctx)],env={**os.environ,'DOCKER_BUILDKIT':'1'},stdout=f,stderr=subprocess.STDOUT,timeout=180)
  require(p.returncode==0 and re.search(rb'(?m)^#[0-9]+ [0-9.]+ '+marker+rb'\r?$',log.read_bytes()) is not None,kind+'-proof-refused');outputs[kind]={'image':image,'fileHashes':hashes,'status':marker.decode()}
 return {'status':'CANDIDATE_AND_RETAINED_IMAGE_VERIFIED_NO_RELEASE','releaseAuthority':False,'writerImage':state['writerImage'],'images':outputs,'rollbackExecutionVerified':False}

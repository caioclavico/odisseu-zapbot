"""Pure preflight for an exact prior-version supervisor-only image successor.

Not an operational release route. A signed owner review and verified artifact
provenance must precede the COPY-only build, and a separate frozen claim
transaction must consume its result. Never add the supervisor to normal slots.
"""
import io,tarfile
from candidate_builder import same_runtime_config
from plan_contract import require,sha,matches,IMAGE,HEX40,HEX64,canonical

PROTOCOL='odisseu-contabo-frozen-witness-image-v1'
PATH='app/src/js/runtime/contabo-supervised-node.cjs'
BASE_SOURCE='7529fe2aa9ca20906ae59d421015230072454eb0'
FIXED_SOURCE='56405f9ac4cc6f978f114e74b7c83ef4785b8859'
BASE_IMAGE='sha256:460a450f91108385c264def5b8552799abcc47d517b588a4c76a9a456c1ccc8e'
OLD='3efb499c20f94504d851aa604fff49ea617a0eb001b20a128e22030e0450d216'
NEW='d2c1c4d4819758fa5e9d6aa16df0ca78806b826cadf3d6e001b3b063888151e5'
BASE_TAG='odisseu-node-runtime:sealed-emergency-base-'+BASE_IMAGE[7:23]
FIELDS={'protocol','priorSourceSha','reviewedSourceSha','version','oldNodeImage','oldSupervisorSha256','newSupervisorSha256','profileSha256','claimSha256','enrollmentSha256','topologySha256','parentRootReceiptSha256','parentActivationCompleteSha256','frozenEvidenceSha256','artifactSha256','releaseAuthority'}

def verify_review(request,old,new):
    require(type(request) is dict and set(request)==FIELDS and request['protocol']==PROTOCOL and request['releaseAuthority'] is False,'emergency-image-review-shape')
    require(request['priorSourceSha']==BASE_SOURCE and request['reviewedSourceSha']==FIXED_SOURCE and request['version']=='v0.24.5' and request['oldNodeImage']==BASE_IMAGE,'emergency-image-exact-prior')
    require(sha(old)==request['oldSupervisorSha256']==OLD and sha(new)==request['newSupervisorSha256']==NEW,'emergency-image-source-pins')
    require(all(matches(HEX64,request[k]) for k in FIELDS if k.endswith('Sha256')),'emergency-image-pins')
    return ('FROM '+BASE_TAG+'\nCOPY --chown=1000:1000 supervisor.cjs /'+PATH+'\n').encode('ascii')

def validate_result(parent,child,layer_bytes,new,old_directory_metadata,build_time_window=(0,0)):
    """Verify a single COPY layer, not just inherited runtime configuration.

    `layer_bytes` must be the actual uncompressed diff tar from the immutable
    image. Ancestor directory entries must exactly match the authenticated
    parent's observed metadata. No file except the launcher may change.
    """
    require(parent['Id']==BASE_IMAGE and same_runtime_config(parent,child),'emergency-image-runtime-config')
    old_layers=parent['RootFS']['Layers'];new_layers=child['RootFS']['Layers']
    require(len(new_layers)==len(old_layers)+1 and new_layers[-1]=='sha256:'+sha(layer_bytes),'emergency-image-layer-closure')
    require(sha(new)==NEW and len(layer_bytes)<=2*1024*1024,'emergency-image-layer-size')
    ancestors={'/'.join(PATH.split('/')[:i]) for i in range(1,len(PATH.split('/')))}
    require(set(old_directory_metadata)==ancestors,'emergency-image-parent-directories')
    require(type(build_time_window) in (tuple,list) and len(build_time_window)==2 and all(type(x) is int for x in build_time_window) and 0<=build_time_window[0]<=build_time_window[1]<=build_time_window[0]+180,'emergency-image-build-window')
    seen=set();directory_mtimes={}
    with tarfile.open(fileobj=io.BytesIO(layer_bytes),mode='r:') as tar:
        for item in tar:
            name=item.name.rstrip('/')
            require(name not in seen and not item.pax_headers and not item.linkname,'emergency-image-layer-entry')
            seen.add(name)
            if name==PATH:
                require(item.isfile() and (item.uid,item.gid,item.mode)==(1000,1000,0o444) and item.size==len(new),'emergency-image-launcher-metadata')
                require(tar.extractfile(item).read()==new,'emergency-image-launcher-bytes')
            else:
                require(name in ancestors and item.isdir() and item.size==0 and (item.uid,item.gid,item.mode)==tuple(old_directory_metadata[name])[:3],'emergency-image-directory-drift')
                directory_mtimes[name]=item.mtime
    require(PATH in seen,'emergency-image-launcher-missing')
    # Real Docker COPY updates only the containing directory's mtime to a
    # timestamp during the sealed build. Every other ancestor's timestamp and all ownership,
    # permission and path metadata must remain exactly as authenticated.
    for name,mtime in directory_mtimes.items():
        require(mtime==old_directory_metadata[name][3] or (name==PATH.rsplit('/',1)[0] and build_time_window[0]<=mtime<=build_time_window[1]),'emergency-image-directory-time-drift')
    return {'status':'EMERGENCY_SUPERVISOR_ONLY_IMAGE_VERIFIED_NO_RELEASE','sourceSha':FIXED_SOURCE,'version':'v0.24.5','oldImage':BASE_IMAGE,'newImage':child['Id'],'oldSupervisorSha256':OLD,'newSupervisorSha256':NEW,'copyLayerSha256':sha(layer_bytes),'releaseAuthority':False}

def inspect_saved_image(path,parent,child,new,*,owner_uid=0):
    """Read bounded local Docker save archive. No extraction to filesystem.
    Hash every actual uncompressed layer against its immutable diff ID and
    derive exact parent path metadata from the ordered parent layers.
    """
    import pathlib,json,gzip,hashlib,os,stat
    p=pathlib.Path(path);s=p.lstat();require(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==owner_uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=5*1024**3,'emergency-image-save-metadata')
    anc={'/'.join(PATH.split('/')[:i]) for i in range(1,len(PATH.split('/')))};meta={};old_file=None
    with tarfile.open(p,mode='r:') as outer:
        raw=outer.extractfile('manifest.json').read(65537);require(len(raw)<=65536,'emergency-image-save-manifest');rows=json.loads(raw);require(type(rows) is list and len(rows)==1,'emergency-image-save-manifest')
        names=rows[0]['Layers'];diff=child['RootFS']['Layers'];require(type(names) is list and len(names)==len(diff)==len(set(names)) and len(names)<=128,'emergency-image-save-layer-inventory')
        for idx,(name,expected) in enumerate(zip(names,diff)):
            require(type(name) is str and name in outer.getnames() and not any(x in name.split('/') for x in ('','.','..')),'emergency-image-save-layer-name')
            entry=outer.getmember(name);require(entry.isfile() and 0<entry.size<=5*1024**3,'emergency-image-save-layer-size');stream=outer.extractfile(entry)
            prefix=stream.read(2);stream.seek(0);stream=gzip.GzipFile(fileobj=stream) if prefix==b'\x1f\x8b' else stream
            if idx==len(names)-1:
                last=stream.read(2*1024*1024+1);require(len(last)<=2*1024*1024,'emergency-image-last-layer-size');break
            class DigestStream:
                def __init__(self,src):self.src=src;self.h=hashlib.sha256();self.n=0
                def read(self,n=-1):
                    require(0<=n<=1024*1024,'emergency-image-layer-read');b=self.src.read(n);self.h.update(b);self.n+=len(b);require(self.n<=8*1024**3,'emergency-image-layer-uncompressed-bound');return b
            reader=DigestStream(stream)
            with tarfile.open(fileobj=reader,mode='r|') as layer:
                for item in layer:
                    n=item.name.removeprefix('./').rstrip('/')
                    # Any whiteout affecting the target chain makes this
                    # narrow parent proof ambiguous; refuse rather than infer.
                    if '.wh.' in n:
                        parent_path,_,leaf=n.rpartition('/')
                        target=(parent_path+'/' if parent_path else '')+leaf.removeprefix('.wh.')
                        if leaf=='.wh..wh..opq':target=parent_path
                        require(target and not any(a==target or a.startswith(target+'/') for a in anc|{PATH}),'emergency-image-parent-whiteout')
                    if n in anc:
                        require(item.isdir() and not item.linkname,'emergency-image-parent-directory');meta[n]=(item.uid,item.gid,item.mode,item.mtime)
                    if n==PATH:
                        require(item.isfile() and not item.linkname and 0<item.size<=32768,'emergency-image-parent-launcher');old_file=layer.extractfile(item).read()
            while reader.read(1024*1024):pass
            require('sha256:'+reader.h.hexdigest()==expected,'emergency-image-parent-diffid')
    require(old_file is not None and sha(old_file)==OLD and set(meta)==anc,'emergency-image-parent-launcher-pin')
    return old_file,last,meta

def build_exact(folder,request,old,new,docker,guard):
    """No network, pull, RUN or runtime/container start. The caller's
    independently revalidated frozen guard brackets the sealed build.
    """
    import pathlib,subprocess,time,shutil,os
    from candidate_builder import exclusive,sync
    from preparation_bridge import directory
    folder=pathlib.Path(folder);directory(folder,0,0o700);state=guard();require(state is True,'emergency-image-frozen-guard')
    dockerfile=verify_review(request,old,new);parent=docker.inspect('image',BASE_IMAGE)
    require(parent['Id']==BASE_IMAGE and parent['Os']=='linux' and parent['Architecture']=='amd64' and parent['Config']['User']=='1000:1000','emergency-image-base')
    require(shutil.disk_usage(folder).free>10*1024**3,'emergency-image-disk-capacity')
    stage=folder/'image-build';stage.mkdir(mode=0o700);sync(folder);ctx=stage/'context';ctx.mkdir(mode=0o700)
    exclusive(stage/'intent.json',canonical({'oldImage':BASE_IMAGE,'sourceSha':FIXED_SOURCE,'artifactSha256':request['artifactSha256'],'releaseAuthority':False}));exclusive(ctx/'Dockerfile',dockerfile,0o444);exclusive(ctx/'supervisor.cjs',new,0o444);sync(ctx);sync(stage)
    docker.tag(BASE_IMAGE,BASE_TAG);tag='odisseu-node-runtime:sealed-emergency-'+FIXED_SOURCE
    try:docker.inspect('image',tag)
    except (subprocess.CalledProcessError,KeyError):pass
    else:require(False,'emergency-image-tag-exists')
    require(guard() is True,'emergency-image-prebuild-frozen');started=int(time.time())
    with (stage/'build.log').open('xb') as log:
        proc=subprocess.run(['/usr/bin/nice','-n','15','/usr/bin/docker','--host','unix:///var/run/docker.sock','build','--pull=false','--no-cache','--network=none','--platform=linux/amd64','-t',tag,str(ctx)],stdout=log,stderr=subprocess.STDOUT,timeout=180)
        log.flush();os.fsync(log.fileno())
    finished=int(time.time());require(proc.returncode==0 and guard() is True,'emergency-image-build-refused');child=docker.inspect('image',tag)
    save=stage/'image.tar'
    fd=os.open(save,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        proc=subprocess.run(['/usr/bin/docker','--host','unix:///var/run/docker.sock','image','save',child['Id']],stdout=f,stderr=subprocess.DEVNULL,timeout=240);f.flush();os.fsync(f.fileno())
    require(proc.returncode==0,'emergency-image-save-refused');actual_old,last,meta=inspect_saved_image(save,parent,child,new);require(actual_old==old,'emergency-image-parent-byte-drift')
    result=validate_result(parent,child,last,new,meta,(started,finished));require(guard() is True,'emergency-image-postbuild-frozen');exclusive(stage/'verified.json',canonical(result));sync(stage)
    # Retain exact signed metadata and built image; the save is just public
    # proof material and remains root-private for independent review.
    return result

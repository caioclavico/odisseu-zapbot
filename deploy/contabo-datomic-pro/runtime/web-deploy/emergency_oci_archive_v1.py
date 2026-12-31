"""Supplemental exact containerd OCI archive proof; no runtime operations."""
import gzip,hashlib,io,json,os,pathlib,stat,tarfile
from plan_contract import require,sha,matches,IMAGE
from emergency_witness_image_v1 import PATH,OLD,NEW
INDEX={'application/vnd.oci.image.index.v1+json','application/vnd.docker.distribution.manifest.list.v2+json'}
MANIFEST={'application/vnd.oci.image.manifest.v1+json','application/vnd.docker.distribution.manifest.v2+json'}
CONFIG={'application/vnd.oci.image.config.v1+json','application/vnd.docker.container.image.v1+json'}
LAYER={'application/vnd.oci.image.layer.v1.tar','application/vnd.oci.image.layer.v1.tar+gzip','application/vnd.docker.image.rootfs.diff.tar.gzip'}

def unique_json(raw):
    def pairs(xs):
        d={}
        for k,v in xs:require(k not in d,'emergency-oci-json-duplicate');d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs)

def descriptor(v,kinds,limit):
    require(type(v) is dict and v.get('mediaType') in kinds and matches(IMAGE,v.get('digest')) and type(v.get('size')) is int and 0<v['size']<=limit,'emergency-oci-descriptor')
    return 'blobs/sha256/'+v['digest'][7:]

def inspect_oci_saved_image(path,parent,child,new,*,owner_uid=0):
    """Resolve exact live image ID (index or manifest) to selected platform;
    authenticate raw descriptors, config and compressed and uncompressed layers.
    Repeat references are legal only to the same physical digest and DiffID.
    Never extract a filesystem or infer absent metadata.
    """
    p=pathlib.Path(path);s=p.lstat();require(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==owner_uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=5*1024**3,'emergency-oci-save-metadata')
    require(child['Os']==parent['Os']=='linux' and child['Architecture']==parent['Architecture']=='amd64' and sha(new)==NEW,'emergency-oci-platform')
    df=child['RootFS']['Layers'];prior=parent['RootFS']['Layers'];require(type(df)is list and type(prior)is list and len(df)==len(prior)+1<=128 and df[:-1]==prior and all(matches(IMAGE,x) for x in df),'emergency-oci-live-layer-closure')
    anc={'/'.join(PATH.split('/')[:i]) for i in range(1,len(PATH.split('/')))};meta={};old_file=None
    with tarfile.open(p,mode='r:') as ar:
        members=ar.getmembers();require(len(members)<=2048 and len({x.name for x in members})==len(members) and all(x.isfile() or x.isdir() for x in members),'emergency-oci-archive-inventory');by={x.name:x for x in members}
        def small(name,limit):
            require(name in by and by[name].isfile() and 0<by[name].size<=limit,'emergency-oci-metadata-file');raw=ar.extractfile(by[name]).read(limit+1);require(len(raw)==by[name].size,'emergency-oci-metadata-size');return raw
        def node(d,kinds):
            name=descriptor(d,kinds,1024*1024);raw=small(name,1024*1024);require(len(raw)==d['size'] and 'sha256:'+sha(raw)==d['digest'],'emergency-oci-descriptor-digest');return unique_json(raw)
        layout=unique_json(small('oci-layout',4096));require(layout=={'imageLayoutVersion':'1.0.0'},'emergency-oci-layout')
        outer=unique_json(small('index.json',1024*1024));require(outer.get('schemaVersion')==2 and outer.get('mediaType') in INDEX and type(outer.get('manifests')) is list and len(outer['manifests'])==1,'emergency-oci-export-index')
        live=child.get('Descriptor');require(type(live)is dict and live.get('digest')==child['Id'],'emergency-oci-live-descriptor')
        d=outer['manifests'][0];require(all(d.get(k)==live.get(k) for k in ('digest','size','mediaType')),'emergency-oci-live-image-id');root=node(d,INDEX|MANIFEST)
        if d['mediaType'] in INDEX:
            require(root.get('schemaVersion')==2 and root.get('mediaType')==d['mediaType'] and type(root.get('manifests')) is list and 0<len(root['manifests'])<=32,'emergency-oci-live-index')
            descs=root['manifests'];require(all(type(x)is dict for x in descs) and len({x.get('digest') for x in descs})==len(descs),'emergency-oci-index-descriptors')
            selected=[x for x in descs if x.get('platform',{}).get('os')=='linux' and x.get('platform',{}).get('architecture')=='amd64' and not x.get('platform',{}).get('variant')]
            require(len(selected)==1,'emergency-oci-platform-unique');d=selected[0];root=node(d,MANIFEST)
            # Non-selected descriptors are authenticated by the exact index
            # digest; do not use them as runnable image authority.
        require(root.get('schemaVersion')==2 and root.get('mediaType')==d['mediaType'] and type(root.get('layers'))is list and len(root['layers'])==len(df),'emergency-oci-manifest')
        cd=root.get('config');cfg=node(cd,CONFIG);require(cfg.get('architecture')=='amd64' and cfg.get('os')=='linux' and cfg.get('rootfs',{}).get('type')=='layers' and cfg['rootfs'].get('diff_ids')==df,'emergency-oci-config-rootfs')
        rows=unique_json(small('manifest.json',65536));require(type(rows)is list and len(rows)==1 and type(rows[0])is dict,'emergency-oci-compat-manifest')
        names=[descriptor(x,LAYER,5*1024**3) for x in root['layers']];require(rows[0].get('Config')==descriptor(cd,CONFIG,1024*1024) and rows[0].get('Layers')==names and len(names)==len(df),'emergency-oci-compat-binding')
        seen={};require(names[-1] not in names[:-1] and df[-1] not in df[:-1],'emergency-oci-final-layer-distinct')
        for idx,(name,expected,desc) in enumerate(zip(names,df,root['layers'])):
            if name in seen:require(seen[name]==(expected,desc['size'],desc['mediaType']),'emergency-oci-repeat-diffid')
            else:seen[name]=(expected,desc['size'],desc['mediaType'])
            m=by.get(name);require(m is not None and m.isfile() and m.size==desc['size'],'emergency-oci-layer-member')
            # Verify raw OCI compressed blob bytes for every occurrence; then
            # independently stream each uncompressed occurrence to exact DiffID.
            h=hashlib.sha256();n=0
            with ar.extractfile(m) as f:
                while True:
                    b=f.read(1024*1024)
                    if not b:break
                    h.update(b);n+=len(b)
            require(n==m.size and 'sha256:'+h.hexdigest()==desc['digest'],'emergency-oci-layer-blob-digest')
            stream=ar.extractfile(m);magic=stream.read(2);stream.seek(0);compressed=desc['mediaType'].endswith(('gzip','+gzip'));require((magic==b'\x1f\x8b')==compressed,'emergency-oci-layer-compression');stream=gzip.GzipFile(fileobj=stream) if compressed else stream
            if idx==len(names)-1:
                last=stream.read(2*1024*1024+1);require(len(last)<=2*1024*1024 and 'sha256:'+sha(last)==expected,'emergency-oci-copy-layer-diffid');break
            class Reader:
                def __init__(self,src):self.src=src;self.h=hashlib.sha256();self.n=0
                def read(self,n=-1):
                    require(0<=n<=1024*1024,'emergency-oci-layer-read');b=self.src.read(n);self.h.update(b);self.n+=len(b);require(self.n<=8*1024**3,'emergency-oci-layer-uncompressed-bound');return b
            reader=Reader(stream)
            with tarfile.open(fileobj=reader,mode='r|') as layer:
                for item in layer:
                    n=item.name.removeprefix('./').rstrip('/')
                    if '.wh.' in n:
                        parent_path,_,leaf=n.rpartition('/');target=(parent_path+'/' if parent_path else '')+leaf.removeprefix('.wh.');target=parent_path if leaf=='.wh..wh..opq' else target
                        require(target and not any(a==target or a.startswith(target+'/') for a in anc|{PATH}),'emergency-oci-parent-whiteout')
                    if n in anc:
                        require(item.isdir() and not item.linkname,'emergency-oci-parent-directory');meta[n]=(item.uid,item.gid,item.mode,item.mtime)
                    if n==PATH:
                        require(item.isfile() and not item.linkname and 0<item.size<=32768,'emergency-oci-parent-launcher');old_file=layer.extractfile(item).read()
            while reader.read(1024*1024):pass
            require('sha256:'+reader.h.hexdigest()==expected,'emergency-oci-parent-diffid')
    s1=p.lstat();require((s1.st_dev,s1.st_ino,s1.st_size,s1.st_mtime_ns)==(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns),'emergency-oci-save-race')
    require(old_file is not None and sha(old_file)==OLD and set(meta)==anc,'emergency-oci-parent-launcher-pin')
    return old_file,last,meta

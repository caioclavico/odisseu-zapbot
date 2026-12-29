"""Public-source CI packer. No credentials, Docker, runtime access or authority.

Both trees must be public build artifacts from independently identified
revisions. The parent tree MUST match the deployed files for the reviewed
slots; if not, the root builder refuses rather than dropping live corrections.
"""
import argparse
import base64
import io
import pathlib
import stat
import zipfile
from node_successor_v2 import NodePolicy,PROTOCOL,MANIFEST,MAX_FILE,MAX_ZIP,MAX_ENTRY,materialize
from plan_contract import canonical,decode,require,matches,HEX40,VERSION,sha
from candidate_builder import exclusive

def read_tree(folder,policy):
    root=pathlib.Path(folder).resolve(strict=True)
    require(root.is_dir(),'pack-root')
    files={};total=0
    for slot,location in policy.slots.items():
        p=root/location.removeprefix('/app/')
        s=p.lstat()
        require(p.resolve(strict=True)==p and stat.S_ISREG(s.st_mode) and
                0<s.st_size<=MAX_FILE,'pack-source-file')
        total+=s.st_size
        require(total<=MAX_ENTRY,'pack-cumulative-source-size')
        files[slot]=p.read_bytes()
        require(len(files[slot])==s.st_size,'pack-source-drift')
    return files

def pack_from_trees(old,new,policy,previous,source,previous_version,version):
    require(matches(HEX40,previous) and matches(HEX40,source) and previous!=source and
            matches(VERSION,previous_version) and matches(VERSION,version),'pack-source')
    before=read_tree(old,policy);after=read_tree(new,policy)
    # Bound base64 before allocating it, then canonical overhead before ZIP.
    require(sum(4*((len(v)+2)//3) for v in after.values())<=MAX_ENTRY,'pack-base64-size')
    pack={'protocol':PROTOCOL,'profileSha256':policy.profile_sha,'previousSourceSha':previous,
          'sourceSha':source,'previousVersion':previous_version,'version':version,'files':{
          k:{'oldSha256':sha(v),'newSha256':sha(after[k]),'data':base64.b64encode(after[k]).decode('ascii')}
          for k,v in before.items()}}
    require(materialize(pack,before,policy)==after,'pack-materialization')
    raw=canonical(pack);require(len(raw)<=MAX_ENTRY,'pack-uncompressed-size')
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',compression=zipfile.ZIP_DEFLATED) as z:
        entry=zipfile.ZipInfo(MANIFEST,date_time=(1980,1,1,0,0,0))
        entry.compress_type=zipfile.ZIP_DEFLATED;entry.external_attr=0o100644<<16
        z.writestr(entry,raw)
    data=b.getvalue();require(len(data)<=MAX_ZIP,'pack-size')
    return data

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--previous-tree',required=True);p.add_argument('--candidate-tree',required=True)
    p.add_argument('--policy',required=True);p.add_argument('--previous-sha',required=True);p.add_argument('--source-sha',required=True)
    p.add_argument('--previous-version',required=True);p.add_argument('--version',required=True)
    p.add_argument('--output',required=True)
    v=p.parse_args();policy=decode(pathlib.Path(v.policy).read_bytes(),8192)
    require(set(policy)=={'profileSha256','slots','fixtureSha256'},'pack-policy')
    raw=pack_from_trees(v.previous_tree,v.candidate_tree,NodePolicy(policy['profileSha256'],policy['slots'],policy['fixtureSha256']),
        v.previous_sha,v.source_sha,v.previous_version,v.version)
    exclusive(pathlib.Path(v.output),raw,0o600)
    print(canonical({'artifactSha256':sha(raw),'artifactSize':len(raw),'releaseAuthority':False}).decode())

if __name__=='__main__':main()

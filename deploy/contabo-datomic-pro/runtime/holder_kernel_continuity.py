"""Independent Linux holder-incarnation evidence, not release authority.

No Docker requests, process signals, namespace entry, command line, secrets,
or raw diagnostic output. A complete healthy Docker observation supplies the
initial role/ID/PID mapping; only the root-local kernel can corroborate it.
"""
import hashlib
import os
import re
from pathlib import Path

MAX=1024*1024
HEX=re.compile(r"[a-f0-9]{64}")
NS=("net","mnt","pid","ipc","uts","user","cgroup")

class KernelContinuityRefused(RuntimeError):pass

def need(ok):
    if not ok:raise KernelContinuityRefused("kernel-holder-continuity-refused")

def bounded(p):
    with p.open("rb",buffering=0) as f:
        b=f.read(MAX+1)
    need(0<len(b)<=MAX)
    return b

def incarnation(pid,container,proc=Path("/proc")):
    need(type(pid) is int and pid>0 and isinstance(container,str) and HEX.fullmatch(container))
    p=proc/str(pid)
    def birth():
        raw=bounded(p/"stat")
        # comm can contain spaces and parentheses. The final right parenthesis
        # bounds the only untrusted textual field. Field 22 = starttime.
        head,rest=raw.rsplit(b")",1)
        need(head.startswith(str(pid).encode()+b" ("))
        fields=rest.split()
        need(len(fields)>=20 and fields[0] not in (b"Z",b"X",b"x",b"T",b"t"))
        need(fields[19].isdigit() and int(fields[19])>0)
        return int(fields[19])
    def namespaces():
        return tuple((n,(s.st_dev,s.st_ino)) for n in NS for s in [(p/"ns"/n).stat()])
    try:
        born=birth();ns=namespaces()
        cg=bounded(p/"cgroup")
        # Host cgroup v2 systemd docker-ID.scope or cgroupfs .../docker/ID;
        # no substring, short-ID, other container or host cgroup fallback.
        targets={container.encode(),b"docker-"+container.encode()+b".scope"}
        paths=[line.split(b":",2) for line in cg.splitlines()]
        need(paths and all(len(x)==3 for x in paths))
        need(any(any(part in targets for part in row[2].split(b"/")) for row in paths))
        mt=bounded(p/"mountinfo");root=(p/"root").stat()
        root_after=(p/"root").stat()
        need(birth()==born and namespaces()==ns and bounded(p/"cgroup")==cg
             and bounded(p/"mountinfo")==mt and (root_after.st_dev,root_after.st_ino)==(root.st_dev,root.st_ino))
        return (pid,born,ns,hashlib.sha256(cg).hexdigest(),hashlib.sha256(mt).hexdigest(),(root.st_dev,root.st_ino))
    except (OSError,ValueError,IndexError,UnicodeError):
        raise KernelContinuityRefused("kernel-holder-continuity-refused") from None

def prove(mapping,proc=Path("/proc")):
    need(isinstance(mapping,dict) and len(mapping) in (7,8))
    need(all(isinstance(v,tuple) and len(v)==2 for v in mapping.values()))
    need(len({v[0] for v in mapping.values()})==len(mapping) and len({v[1] for v in mapping.values()})==len(mapping))
    return {role:incarnation(pid,cid,proc) for role,(cid,pid) in sorted(mapping.items())}

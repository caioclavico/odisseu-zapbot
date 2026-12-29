"""Fixed mTLS transport proof, only root read-only verification; no launcher.
The inner Peer Server TLS is reachable only from its own loopback namespace.
The outer stunnel TLS authenticates both exact certificate identities.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

def need(ok):
    if not ok:
        raise ValueError("mtls_material_refused")

CONFIGS = {
    "peer": (
        "foreground = yes\npid =\ndebug = 4\n[authenticated-peer]\n"
        "client = no\naccept = 0.0.0.0:8443\nconnect = 127.0.0.1:8998\n"
        "cert = /run/secrets/mtls_server_cert\nkey = /run/secrets/mtls_server_key\n"
        "CAfile = /run/secrets/mtls_server_ca\nverifyChain = yes\n"
        "checkHost = odisseu-writer\nsslVersionMin = TLSv1.3\n"
    ),
    "writer": (
        "foreground = yes\npid =\ndebug = 4\n[authenticated-peer]\n"
        "client = yes\naccept = 127.0.0.1:8998\nconnect = odisseu-peer-tunnel:8443\n"
        "cert = /run/secrets/mtls_writer_cert\nkey = /run/secrets/mtls_writer_key\n"
        "CAfile = /run/secrets/mtls_writer_ca\nverifyChain = yes\n"
        "checkHost = odisseu-peer-tunnel\nsslVersionMin = TLSv1.3\n"
    ),
}
def _file(path):
    need(path.resolve(strict=True) == path)
    for parent in path.parents:
        s = parent.stat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
             and stat.S_IMODE(s.st_mode) in {0o400, 0o440, 0o444}
             and 0 < s.st_size <= 65536)
        data = f.read(65537)
        need(len(data) == s.st_size)
        return data

def _openssl(*args):
    try:
        p = subprocess.run(["/usr/bin/openssl", *map(str, args)], timeout=10, check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           env={"PATH": "/usr/bin:/bin", "LANG": "C"})
        need(len(p.stdout) <= 65536)
        return p.stdout
    except (OSError, subprocess.SubprocessError):
        raise ValueError("mtls_material_refused") from None

def _private_dir(directory):
    st = directory.lstat()
    need(directory.resolve(strict=True) == directory and stat.S_ISDIR(st.st_mode)
         and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o700)

def verify_material(root):
    root = Path(root)
    need(os.geteuid() == 0)
    # Private keys are individually bind-mounted read-only into their one
    # non-root sidecar. Their host directories must never be traversable by
    # unrelated unprivileged accounts.
    for directory in (root, root / "secrets", root / "tls"):
        _private_dir(directory)
    hashes = {}
    public = {}
    for role, kind, name, purpose in (
        ("peer", "server", "odisseu-peer-tunnel", "sslserver"),
        ("writer", "writer", "odisseu-writer", "sslclient"),
    ):
        config = root / "tls" / (role + ".conf")
        actual = _file(config)
        need(actual == CONFIGS[role].encode("ascii"))
        hashes["tls/" + role + ".conf"] = hashlib.sha256(actual).hexdigest()
        paths = {k: root / "secrets" / ("mtls_" + kind + "_" + k)
                 for k in ("cert", "key", "ca")}
        for k, path in paths.items():
            hashes[path.relative_to(root).as_posix()] = hashlib.sha256(_file(path)).hexdigest()
        # Certificate must be valid for its own role and have its expected SAN.
        # The two leaf certificates are verified against the opposite holder's CA
        # below, not merely against a self-declared trust bundle.
        san = _openssl("x509", "-in", paths["cert"], "-noout", "-ext", "subjectAltName")
        need(san.decode("ascii").splitlines()[-1].strip() == "DNS:" + name)
        leaf = _openssl("x509", "-in", paths["cert"], "-pubkey", "-noout")
        need(leaf == _openssl("pkey", "-in", paths["key"], "-pubout"))
        public[role] = (paths, name, purpose, leaf)
    need(public["peer"][3] != public["writer"][3])
    for role, other in (("peer", "writer"), ("writer", "peer")):
        paths, name, purpose, _ = public[role]
        _openssl("verify", "-CAfile", public[other][0]["ca"], "-purpose", purpose,
                 "-verify_hostname", name, paths["cert"])
        # Re-read after subprocess observations, refusing substitutions.
        for path in paths.values():
            need(hashlib.sha256(_file(path)).hexdigest() == hashes[path.relative_to(root).as_posix()])
    need(all(hashlib.sha256(_file(root / name)).hexdigest() == value for name, value in hashes.items()))
    return hashlib.sha256(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()

def _listeners(pid):
    """Return relevant TCP listeners only, from the observed process namespace."""
    rows = []
    for family in ("tcp", "tcp6"):
        path = Path("/proc") / str(pid) / "net" / family
        for line in path.read_text().splitlines()[1:]:
            cells = line.split()
            if len(cells) < 10 or cells[3] != "0A":
                continue
            addr, port = cells[1].split(":")
            if int(port, 16) in (8998, 8443, 18090):
                rows.append((family, addr, int(port, 16), cells[9]))
    return rows

def _owns(pid, inode):
    target = "socket:[" + inode + "]"
    for f in (Path("/proc") / str(pid) / "fd").iterdir():
        try:
            if os.readlink(f) == target: return True
        except FileNotFoundError:
            pass
    return False

def _namespace(pid):
    st = (Path("/proc") / str(pid) / "ns/net").stat()
    return st.st_dev, st.st_ino

def verify_kernel(snapshot, plan):
    need(os.geteuid() == 0)
    by_id = {r["Id"]: r for r in snapshot["containers"]}
    pids = {k: by_id[plan["roles"][k]["id"]]["State"]["Pid"]
            for k in ("peer", "writer", "peer-tunnel", "writer-tunnel")}
    need(all(type(pid) is int and pid > 0 for pid in pids.values()))
    need(_namespace(pids["peer"]) == _namespace(pids["peer-tunnel"]))
    need(_namespace(pids["writer"]) == _namespace(pids["writer-tunnel"]))
    need(_namespace(pids["peer"]) != _namespace(pids["writer"]))
    for role, expected in (
        ("peer", {("tcp", "0100007F", 8998): "peer", ("tcp", "00000000", 8443): "peer-tunnel"}),
        ("writer", {("tcp", "0100007F", 8998): "writer-tunnel"}),
    ):
        rows = _listeners(pids[role])
        # Linux /proc/net/tcp6 uses native-endian 32-bit words. Java can
        # bind IPv4 127.0.0.1 as ::ffff:127.0.0.1. Accept only that exact
        # mapped loopback for the peer, never IPv6 wildcard or other address.
        mapped_loopback = ("tcp6", "0000000000000000FFFF00000100007F", 8998)
        if role == "peer" and any(row[:3] == mapped_loopback for row in rows):
            expected = dict(expected)
            del expected[("tcp", "0100007F", 8998)]
            expected[mapped_loopback] = "peer"
        if role == "writer" and "node" in plan["roles"]:
            # The first signed frame admits the writer, so HTTP may not yet
            # exist. Once open, only that writer may own its private listener.
            app_rows=[row for row in rows if row[2]==18090]
            need(len(app_rows)<=1)
            if app_rows:
                row=app_rows[0];need(row[:2] in {("tcp","00000000"),("tcp6","00000000000000000000000000000000")})
                expected=dict(expected);expected[row[:3]]="writer"
        need(len(rows) == len(expected))
        need({x[:3] for x in rows} == set(expected))
        for row in rows:
            need(re.fullmatch(r"[1-9][0-9]*", row[3]) and _owns(pids[expected[row[:3]]], row[3]))

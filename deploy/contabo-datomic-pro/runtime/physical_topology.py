"""Non-signing physical topology preflight for a future Contabo controller.

Pure verifier plus bounded read-only local Docker inventory adapter. No CLI,
signing key, claim creation, Docker writes, startup, release or authority.
The plan must be independently reviewed and bound to the existing durable
claim. A successful inventory is not a source fence or import proof.
"""
import hashlib
import http.client
import json
import os
import re
import socket
import select
import time
import stat
import subprocess
from pathlib import Path, PurePosixPath
from concurrent.futures import ThreadPoolExecutor

from physical_claim import ClaimRefused, witness_pins, read_root_claim

PRODUCTION_ROOT = PurePosixPath("/opt/odisseu-contabo-production")
DOCKER = "/usr/bin/docker"
SOCKET = "/var/run/docker.sock"
ROLES = ("postgres", "transactor", "peer", "writer", "native-reader")
MTLS_ROLES = ROLES + ("peer-tunnel", "writer-tunnel")
APPLICATION_ROLES = MTLS_ROLES + ("node",)
APPLICATION_NETWORKS = {"storage", "client", "app", "egress"}
MTLS_NAMESPACE = {"peer-tunnel": "peer", "writer-tunnel": "writer"}
ROLE_NETS = {"postgres": {"storage"}, "transactor": {"storage"}, "peer": {"storage", "client"},
             "writer": {"client"}, "native-reader": {"storage"}, "peer-tunnel": set(), "writer-tunnel": set(), "node": {"app", "egress"}}
AI_PROVIDER_FILES = {"GEMINI_API_KEY_FILE": "gemini_api_key", "GROQ_API_KEY_FILE": "groq_api_key", "TMDB_API_KEY_FILE": "tmdb_api_key", "SPOTIFY_CLIENT_ID_FILE": "spotify_client_id", "SPOTIFY_CLIENT_SECRET_FILE": "spotify_client_secret", "ODISSEU_TELEMETRY_HMAC_KEY_FILE": "telemetry_hmac_key", "ODISSEU_DASHBOARD_ADMIN_TOKEN_FILE": "dashboard_admin_token"}
ROLE_SECRETS = {
    "postgres": {"pg_admin", "pg_cert", "pg_key", "datomic_password"},
    "transactor": {"datomic_password", "pg_ca"},
    "peer": {"datomic_password", "pg_ca", "peer_access", "peer_secret"},
    "writer": {"peer_access", "peer_secret", "bridge_http_token", "bridge_maintenance_token"},
    "native-reader": {"datomic_password", "pg_ca"},
    "peer-tunnel": {"mtls_server_cert", "mtls_server_key", "mtls_server_ca"},
    "writer-tunnel": {"mtls_writer_cert", "mtls_writer_key", "mtls_writer_ca"},
    "node": {"bridge_http_token"},
}
# Fixed deployment-specific paths; no parent directory secret mount, Docker socket
# or caller-selected host path. All keys are mount destinations.
ROLE_EXTRA_BINDS = {
    "postgres": {},
    "transactor": {},
    "peer": {},
    "writer": {"/state": ("state", True), "/witness": ("witness-public", False)},
    "native-reader": {"/proof-output": ("native-proof", True)},
    "peer-tunnel": {"/run/config/stunnel.conf": ("tls/peer.conf", False)},
    "writer-tunnel": {"/run/config/stunnel.conf": ("tls/writer.conf", False)},
    "node": {"/witness": ("witness-public", False), "/node-release": ("node-release", False),
             "/app/data": ("node-data", True), "/app/.wwebjs_auth_a6_cutover": ("node-session", True)},
}
ROLE_TMPFS = {
    "postgres": {"/tmp", "/var/run/postgresql"},
    "transactor": {"/tmp"},
    "peer": {"/tmp"},
    "writer": {"/tmp"},
    "native-reader": {"/tmp"},
    "peer-tunnel": {"/tmp"},
    "writer-tunnel": {"/tmp"},
    "node": {"/tmp"},
}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_READ_SEARCH", "DAC_OVERRIDE"}
PLAN_KEYS = {"version", "host_id", "host_boot_id", "storage_id", "docker_root", "networks", "roles"}
MTLS_PLAN_KEYS = PLAN_KEYS | {"transport_material_sha256"}
ROLE_KEYS = {"id", "image_id", "user", "command_sha256", "env_keys", "env_sha256", "mounts_sha256"}
INSPECT_MAX = 16 * 1024 * 1024
VOLUME_ROOT = PurePosixPath("/var/lib/docker/volumes")


class TopologyRefused(RuntimeError):
    pass

class NetworkRuntimeDisagreement(TopologyRefused):
    """Known enrolled network member with contradictory stopped inspect."""
    pass

class RolePidDisagreement(TopologyRefused):
    """Enrolled role reports running but PID 0; not a valid observation."""
    def __init__(self, role):
        super().__init__("enrolled-running-role-zero-pid")
        self.role=role

class NetworkMembershipOmission(TopologyRefused):
    # Raised only after every other topology predicate passed. No ID or
    # endpoint data in the exception; continuity digest remains root-local.
    def __init__(self, kinds):
        super().__init__("expected-network-membership-omission")
        self.kinds=tuple(kinds)
        self.continuity=None



def need(ok):
    if not ok:
        raise TopologyRefused("physical_topology_refused")


def sha(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def image(value):
    return isinstance(value, str) and value.startswith("sha256:") and sha(value[7:])


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def canonical_path(value):
    need(isinstance(value, str) and value.startswith("/") and "//" not in value)
    p = PurePosixPath(value)
    need(".." not in p.parts and str(p) == value)
    return p


def overlaps(a, b):
    a, b = canonical_path(a), canonical_path(b)
    return a == b or a in b.parents or b in a.parents


def volume_name(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value))


def volume_path(name):
    need(volume_name(name))
    return str(VOLUME_ROOT / name / "_data")


def _safe_caps(caps):
    need(isinstance(caps, list) and all(isinstance(x, str) for x in caps))
    return not ({x.upper().removeprefix("CAP_") for x in caps} & DANGEROUS_CAPS)


def _app(plan):
    return plan.get("version") == 2 and set(plan.get("roles", {})) == set(APPLICATION_ROLES)

def _role_nets(role, plan):
    if role == "node":
        need(_app(plan)); return {"app", "egress"}
    if role == "writer" and _app(plan):
        return {"client", "app"}
    return ROLE_NETS[role]

def _role_secrets(role, version):
    if role == "native-reader" and version == 2:
        return {"datomic_observer_password", "pg_ca"}
    return ROLE_SECRETS[role]

def _extra_binds(role, version):
    if role == "native-reader" and version == 2:
        return {"/proof-input": ("native-requests", False), "/proof-output": ("native-proof", True)}
    return ROLE_EXTRA_BINDS[role]

def _ai_secrets(env, role):
    entries=dict(x.split("=",1) for x in env)
    need(not {k.removesuffix("_FILE") for k in AI_PROVIDER_FILES}.intersection(entries))
    configured=set(entries).intersection(AI_PROVIDER_FILES)
    if configured:
        need(role=="node" and (("SPOTIFY_CLIENT_ID_FILE" in configured)==("SPOTIFY_CLIENT_SECRET_FILE" in configured)))
        need(all(entries[k]=="/run/secrets/"+AI_PROVIDER_FILES[k] for k in configured))
    dashboard = "ODISSEU_TELEMETRY_HMAC_KEY_FILE" in configured
    need(dashboard == ("ODISSEU_DASHBOARD_ADMIN_TOKEN_FILE" in configured))
    if role == "node":
        if dashboard:
            need(entries.get("ODISSEU_TELEMETRY_ENABLED")=="true" and entries.get("ODISSEU_DASHBOARD_ENABLED")=="true"
                 and entries.get("ODISSEU_DASHBOARD_ADMIN_ONLY")=="true" and entries.get("ODISSEU_TELEMETRY_FILE")=="/app/data/dashboard-telemetry/aggregates.json"
                 and entries.get("ODISSEU_DASHBOARD_BIND","127.0.0.1")=="127.0.0.1" and not entries.get("ODISSEU_POKEMOMETRO_URL"))
        else:
            need(entries.get("ODISSEU_TELEMETRY_ENABLED")!="true" and entries.get("ODISSEU_DASHBOARD_ENABLED")!="true")
    return {AI_PROVIDER_FILES[k] for k in configured}


def _env_keys(env, role, version=1):
    need(isinstance(env, list) and all(isinstance(e, str) and "=" in e for e in env))
    keys = [e.split("=", 1)[0] for e in env]
    need(len(keys) == len(set(keys)))
    need(all(re.fullmatch(r"[A-Z_][A-Z0-9_]*", k) for k in keys))
    # Secrets are files, never env values. Source values never leave this function.
    forbidden = {k for k in keys if (re.search(r"(TOKEN|PASSWORD|SECRET|ACCESS_KEY)", k)
                                      and not k.endswith("_FILE")) or k.startswith("DOCKER_")}
    need(not forbidden)
    ai_secrets = _ai_secrets(env, role)
    if role == "node":
        entries=dict(e.split("=",1) for e in env)
        need(entries.get("POKEMON_JVM_URL")=="http://odisseu-a6-jvm:18090" and entries.get("PLATFORM_JVM_URL")==entries["POKEMON_JVM_URL"]
             and entries.get("POKEMON_ADAPTER")=="jvm" and entries.get("PLATFORM_ADAPTER")=="datomic"
             and entries.get("APP_ENV")=="production" and entries.get("POKEMON_JVM_ALLOW_DOCKER_HOST")=="true"
             and entries.get("PLATFORM_JVM_ALLOW_PRIVATE_HOST")=="true" and entries.get("WHATSAPP_TRANSPORT")=="disabled"
             and entries.get("WWEBJS_DATA_PATH")=="/app/.wwebjs_auth_a6_cutover"
             and entries.get("WWEBJS_CLIENT_ID")=="core"
             and entries.get("ALLOW_ALL_GROUPS")=="true"
             and entries.get("STAGING_ALLOW_QR")=="0"
             and entries.get("STAGING_BOOTSTRAP_GROUP")=="0"
             and entries.get("RELEASE_ANNOUNCER_ENABLED")=="false"
             and entries.get("HOME")=="/tmp" and entries.get("XDG_CACHE_HOME")=="/tmp/odisseu-cache"
             and entries.get("XDG_CONFIG_HOME")=="/tmp/odisseu-config")
    for e in env:
        k, val = e.split("=", 1)
        if k.endswith("_FILE"):
            # The durable maintenance marker is data, not a credential.
            # Admit only the exact Node path already inside its pinned mount.
            if role == "node" and k == "ODISSEU_TELEMETRY_FILE":
                need(val == "/app/data/dashboard-telemetry/aggregates.json")
            elif role == "node" and k == "ODISSEU_NODE_MAINTENANCE_FILE":
                need(val == "/app/data/a6-maintenance.json")
            else:
                need(val in {"/run/secrets/" + name for name in _role_secrets(role, version) | ai_secrets})
        if k in {"ODISSEU_WHATSAPP_ENABLED", "WHATSAPP_ENABLED", "WA_ENABLED"}:
            need(val in {"0", "false", "off"})
    return sorted(keys)


def _normalized_mounts(container, role, storage_id, version=1):
    mounts = container["Mounts"]
    need(isinstance(mounts, list))
    result = []
    expected_secrets = _role_secrets(role, version) | _ai_secrets(container.get("Config",{}).get("Env",[]), role)
    seen_secrets = set()
    seen_dest = set()
    pg_volume = False
    for m in mounts:
        typ, target = m["Type"], m["Destination"]
        canonical_path(target)
        need(target not in seen_dest)
        seen_dest.add(target)
        need(type(m["RW"]) is bool)
        if typ == "bind":
            source = canonical_path(m["Source"])
            need(m["Propagation"] in {"rprivate", "private"})
            if target.startswith("/run/secrets/"):
                key = PurePosixPath(target).name
                need(key in expected_secrets and target == "/run/secrets/" + key
                     and source == PRODUCTION_ROOT / "secrets" / key and not m["RW"])
                seen_secrets.add(key)
            else:
                extra = _extra_binds(role, version).get(target)
                need(extra is not None and source == PRODUCTION_ROOT / extra[0] and m["RW"] == extra[1])
            result.append({"type": typ, "source": str(source), "target": target, "rw": m["RW"]})
        elif typ == "volume":
            need(role == "postgres" and target == "/var/lib/postgresql/data"
                 and m["Name"] == storage_id and m["Source"] == volume_path(storage_id) and m["RW"] and not pg_volume)
            pg_volume = True
            result.append({"type": typ, "name": m["Name"], "source": m["Source"], "target": target, "rw": True})
        elif typ == "tmpfs":
            need(target in ROLE_TMPFS[role])
            result.append({"type": typ, "target": target, "rw": m["RW"]})
        else:
            need(False)
    need(seen_secrets == expected_secrets)
    need(set(_extra_binds(role, version)).issubset(seen_dest))
    need(pg_volume == (role == "postgres"))
    # Some Engine versions express tmpfs only in HostConfig.Tmpfs, so validate
    # that field independently in the role policy.
    return sorted(result, key=lambda v: v["target"])


def _role(container, role, plan, networks, phase, network_names):
    expected = plan["roles"][role]
    need(container["Id"] == expected["id"] and container["Image"] == expected["image_id"])
    cfg, host, state = container["Config"], container["HostConfig"], container["State"]
    need(cfg["User"] == expected["user"] and re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", cfg["User"]))
    if role == "node":
        # Docker create --entrypoint accepts a single executable, so the
        # exact same argv may be serialized in these two equivalent forms.
        need(cfg["User"] == "1000:1000" and (
            (cfg["Entrypoint"] == ["/usr/bin/tini", "--"] and
             cfg["Cmd"] == ["node", "/app/src/js/runtime/contabo-supervised-node.cjs"]) or
            (cfg["Entrypoint"] == ["/usr/bin/tini"] and
             cfg["Cmd"] == ["--", "node", "/app/src/js/runtime/contabo-supervised-node.cjs"])))
    need(digest({"entrypoint": cfg["Entrypoint"], "cmd": cfg["Cmd"]}) == expected["command_sha256"])
    need(_env_keys(cfg["Env"], role, plan["version"]) == expected["env_keys"] and digest(sorted(cfg["Env"])) == expected["env_sha256"])
    need(host["Privileged"] is False and host["ReadonlyRootfs"] is True)
    need(host["CapDrop"] == ["ALL"] and not host["CapAdd"])
    security = host["SecurityOpt"]
    nnp = {"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"}
    need(isinstance(security, list) and len(set(security) & nnp) == 1
         and not any("unconfined" in x or (x.startswith("no-new-privileges") and x not in nnp) for x in security))
    need(not host["PortBindings"] and not host["PublishAllPorts"])
    if role in MTLS_NAMESPACE:
        # Only these two pinned containers may share a network namespace.
        # No service-name alias, arbitrary container ID, or host networking.
        need(plan["version"] == 2 and host["NetworkMode"] ==
             "container:" + plan["roles"][MTLS_NAMESPACE[role]]["id"])
        need(cfg["Entrypoint"] == ["/usr/bin/stunnel"] and cfg["Cmd"] == ["/run/config/stunnel.conf"])
    else:
        need(host["NetworkMode"] not in {"host", "none", "bridge", "default"} and
             not str(host["NetworkMode"]).startswith("container:"))
    need(all(host[k] != "host" and not str(host[k]).startswith("container:") for k in ("PidMode", "IpcMode", "UTSMode")))
    need(not host["VolumesFrom"])
    need(not host["Devices"] and not host["DeviceRequests"] and not host["Links"]
         and not host["DeviceCgroupRules"] and not host.get("Sysctls") and host["Runtime"] in {"", "runc"})
    need(host["RestartPolicy"]["Name"] in {"", "no"})
    need(type(host["Memory"]) is int and host["Memory"] > 0
         and type(host["NanoCpus"]) is int and host["NanoCpus"] > 0
         and type(host["PidsLimit"]) is int and 1 <= host["PidsLimit"] <= 512)
    need(set((host["Tmpfs"] or {}).keys()).issubset(ROLE_TMPFS[role]))
    # Docker reports configured network names but empty NetworkID/EndpointID
    # for never-started containers. Resolve those names only against the
    # independently inspected, ID-pinned networks, never a caller alias.
    expected_ids = {networks[n] for n in _role_nets(role,plan)}
    expected_names = {network_names[n]: n for n in expected_ids}
    attachments = container["NetworkSettings"]["Networks"]
    need(set(attachments) == set(expected_names))
    if expected_ids:
        need(host["NetworkMode"] in expected_ids or host["NetworkMode"] in expected_names)
    for name, attachment in attachments.items():
        if attachment["NetworkID"] == "":
            need(phase == "prepared" and state["Status"] == "created" and
                 state["Running"] is False and state["Pid"] == 0 and
                 attachment["EndpointID"] == "" and
                 all(attachment.get(field, "") == "" for field in
                     ("IPAddress", "GlobalIPv6Address", "Gateway", "IPv6Gateway")))
        else:
            need(attachment["NetworkID"] == expected_names[name])
    ports = container["NetworkSettings"]["Ports"] or {}
    need(all(v is None or v == [] for v in ports.values()))
    running = (role in {"postgres", "transactor"} or
               (phase == "active" and (role in {"peer", "writer", "peer-tunnel", "writer-tunnel"}
                or (plan["version"] == 2 and role == "native-reader") or (role == "node" and _app(plan)))))
    # v1 native reader stays stopped. v2 permits only the credential-limited
    # persistent native observer, pinned to its exact own role and mounts.
    need(type(container["RestartCount"]) is int and container["RestartCount"] == 0)
    pid=state["Pid"]
    if not (type(pid) is int and (pid > 0 if running else pid == 0)):
        # Diagnostic only: no PIDs, container identifiers or raw inspect.
        pid_class=("zero" if type(pid) is int and pid==0 else
                   "positive" if type(pid) is int and pid>0 else "invalid")
        report_running=state.get("Running")
        state_status=state.get("Status")
        print("TOPOLOGY_ROLE_PID_REFUSAL",role,"expected-running" if running else "expected-stopped",
              pid_class,report_running if type(report_running) is bool else "invalid",
              state_status if state_status in ("running","exited","created","paused","restarting","dead") else "unknown",flush=True)
        if (phase=="active" and _app(plan) and running and type(pid) is int and pid==0 and
                report_running is True and state_status=="running" and state.get("OOMKilled") is False and
                state.get("Restarting") is False and state.get("Paused") is False):
            raise RolePidDisagreement(role)
        raise TopologyRefused("physical_topology_refused")
    for field in ("StartedAt", "FinishedAt"):
        need(isinstance(state[field], str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", state[field]))
    need(state["Running"] is running and state["OOMKilled"] is False
         and state["Restarting"] is False and state["Paused"] is False)
    need(state["Status"] == "running" if running else state["Status"] in {"created", "exited"})
    if role == "postgres":
        need(state["Health"]["Status"] == "healthy")
    need(digest(_normalized_mounts(container, role, plan["storage_id"], plan["version"])) == expected["mounts_sha256"])


def _foreign(container, protected_networks, storage_id, volumes, protected_names):
    """Even stopped foreign holders cannot retain protected mounts/networks."""
    host = container["HostConfig"]
    networks = container["NetworkSettings"]["Networks"]
    need(not ({x["NetworkID"] for x in networks.values()} & protected_networks))
    need(not (set(networks) & protected_names))
    need(host["NetworkMode"] not in protected_networks and host["NetworkMode"] not in protected_names)
    need(host["Privileged"] is False and _safe_caps(host["CapAdd"] or []))
    need(host["NetworkMode"] != "host" and not str(host["NetworkMode"]).startswith("container:"))
    need(all(host[k] != "host" and not str(host[k]).startswith("container:") for k in ("PidMode", "IpcMode", "UTSMode")))
    need(not host["VolumesFrom"])
    need(not host["Devices"] and not host["DeviceRequests"] and not host["DeviceCgroupRules"]
         and not host.get("Sysctls") and host["Runtime"] in {"", "runc"})
    need(not any("unconfined" in x for x in host["SecurityOpt"] or []))
    for m in container["Mounts"]:
        typ = m["Type"]
        if typ == "volume":
            need(m["Name"] != storage_id and m["Name"] in volumes and m["Source"] == volume_path(m["Name"]))
        elif typ == "bind":
            src = str(canonical_path(m["Source"]))
            need(m["Propagation"] in {"rprivate", "private"})
            need(not any(overlaps(src, str(p)) for p in (PRODUCTION_ROOT, PurePosixPath("/run"),
                       PurePosixPath("/var/run"), PurePosixPath("/var/lib/docker"), PurePosixPath("/proc"),
                       PurePosixPath("/sys"), PurePosixPath("/dev"))))
        else:
            need(typ == "tmpfs")


def verify_topology(plan, receipt, snapshot, phase):
    """Return only non-authoritative, static topology digest; never raw metadata.

    snapshot must come from the trusted root collector or disposable tests.
    A caller-supplied snapshot is NOT proof and cannot produce a lease/signature.
    """
    try:
        pins = witness_pins(receipt)
        need(phase in {"prepared", "active"})
        need(isinstance(plan, dict) and type(plan["version"]) is int and plan["version"] in (1, 2))
        need(set(plan) == (MTLS_PLAN_KEYS if plan["version"] == 2 else PLAN_KEYS))
        if plan["version"] == 2:
            need(sha(plan["transport_material_sha256"]))
        need(plan["version"] == receipt["claim"]["version"])
        need(pins["scope"] == ("contabo-mtls" if plan["version"] == 2 else "contabo"))
        roles = APPLICATION_ROLES if _app(plan) else MTLS_ROLES if plan["version"] == 2 else ROLES
        need(plan["host_id"] == pins["host-id"] and plan["host_boot_id"] == pins["host-boot-id"]
             and plan["storage_id"] == pins["storage-id"] and
             plan["storage_id"] == ("odisseu-final-postgres-v1" if plan["version"] == 2 else "odisseu-contabo-production_pg") and digest(plan) == pins["topology-sha256"])
        need(snapshot["host_id"] == plan["host_id"] and snapshot["host_boot_id"] == plan["host_boot_id"]
             and plan["docker_root"] == "/var/lib/docker" and snapshot["docker_root"] == plan["docker_root"])
        network_names = APPLICATION_NETWORKS if _app(plan) else {"storage", "client"}
        need(set(plan["networks"]) == network_names and
             all(sha(x) for x in plan["networks"].values()) and len(set(plan["networks"].values())) == len(network_names))
        need(set(plan["roles"]) == set(roles))
        role_ids = {}
        for role, expected in plan["roles"].items():
            need(set(expected) == ROLE_KEYS and sha(expected["id"]) and image(expected["image_id"])
                 and sha(expected["command_sha256"]) and sha(expected["mounts_sha256"]) and sha(expected["env_sha256"]))
            need(isinstance(expected["env_keys"], list) and expected["env_keys"] == sorted(set(expected["env_keys"])))
            role_ids[role] = expected["id"]
        need(len(set(role_ids.values())) == len(roles))
        need(role_ids["writer"] == pins["writer-container-id"] and role_ids["peer"] == pins["peer-container-id"])
        containers = snapshot["containers"]
        need(isinstance(containers, list) and len(containers) <= 128)
        by_id = {x["Id"]: x for x in containers}
        need(len(by_id) == len(containers) and all(sha(x) for x in by_id))
        need(set(role_ids.values()).issubset(by_id))
        volumes = {v["Name"]: v for v in snapshot["volumes"]}
        need(len(volumes) == len(snapshot["volumes"]) <= 128 and plan["storage_id"] in volumes)
        for name, v in volumes.items():
            # No aliases/custom bind drivers: the named-volume identity is not
            # proof unless its actual local Driver/Options/Mountpoint agree.
            need(volume_name(name) and v["Driver"] == "local" and v["Scope"] == "local"
                 and not v["Options"] and v["Mountpoint"] == volume_path(name))
        protected_networks = set(plan["networks"].values())
        actual_nets = {n["Id"]: n for n in snapshot["networks"]}
        need(set(actual_nets) == protected_networks and len(snapshot["networks"]) == len(network_names))
        network_names = {net_id: n["Name"] for net_id, n in actual_nets.items()}
        need(all(isinstance(name, str) and name for name in network_names.values()) and
             len(set(network_names.values())) == len(network_names))
        omissions=[]
        for kind, net_id in plan["networks"].items():
            n = actual_nets[net_id]
            need(n["Internal"] is (kind != "egress") and n["Driver"] == "bridge" and n["Scope"] == "local"
                 and n["Ingress"] is False and n["Attachable"] is False and n["EnableIPv6"] is False)
            # Docker shows active endpoints separately from stopped container
            # configurations. Both must agree, with no hidden holder.
            required = {role_ids[r] for r in roles if kind in _role_nets(r,plan)
                        and by_id[role_ids[r]]["State"]["Running"]}
            entries = n["Containers"] or {}
            # Never resample an unexpected member. For missing entries, keep
            # validating all role/foreign/network/kernel-side predicates.
            extra=set(entries)-required
            if extra:
                # Distinguish an unknown holder or wrong-network attachment
                # from disagreement between the two enrolled Docker views.
                # The diagnostic is intentionally public-safe; none of these
                # classes authorizes retry or acceptance by itself.
                role_by_id={v:k for k,v in role_ids.items()}
                categories=[]
                for cid in sorted(extra):
                    role=role_by_id.get(cid)
                    category=("unknown-holder" if role is None else
                              "wrong-network" if kind not in _role_nets(role,plan) else
                              "enrolled-runtime-disagreement")
                    categories.append(category)
                    identifier=hashlib.sha256(cid.encode("ascii")).hexdigest() if isinstance(cid,str) and sha(cid) else "invalid"
                    print("TOPOLOGY_EXTRA_MEMBER_REFUSAL",kind,category,role or "unknown",identifier,flush=True)
                if phase=="active" and _app(plan) and all(x=="enrolled-runtime-disagreement" for x in categories):
                    raise NetworkRuntimeDisagreement("unexpected-protected-network-member")
                raise TopologyRefused("unexpected-protected-network-member")
            missing=required-set(entries)
            if missing:
                need(phase=="active")
                omissions.append((kind,len(missing)))
            endpoint_ids = []
            for cid in required:
                matches = [x for x in by_id[cid]["NetworkSettings"]["Networks"].values() if x["NetworkID"] == net_id]
                need(len(matches) == 1 and sha(matches[0]["EndpointID"]))
                if cid in entries:
                    need(entries[cid]["EndpointID"] == matches[0]["EndpointID"])
                endpoint_ids.append(matches[0]["EndpointID"])
            need(len(set(endpoint_ids)) == len(endpoint_ids))
        for role, cid in role_ids.items():
            _role(by_id[cid], role, plan, plan["networks"], phase, network_names)
        for cid, c in by_id.items():
            if cid not in role_ids.values():
                _foreign(c, protected_networks, plan["storage_id"], volumes, set(network_names.values()))
        if omissions:raise NetworkMembershipOmission(omissions)
        return {"status": "TOPOLOGY_VERIFIED_NO_AUTHORITY", "phase": phase,
                "topology_sha256": digest(plan), "claim_sha256": pins["claim-sha256"]}
    except (KeyError, TypeError, ValueError, AttributeError, ClaimRefused):
        raise TopologyRefused("physical_topology_refused") from None


def _allowed_docker_read(args):
    return (args == ["container", "ls", "-a", "-q", "--no-trunc"] or args == ["volume", "ls", "-q"] or args == ["info", "--format", "{{.DockerRootDir}}"] or
            (isinstance(args, list) and args[:2] == ["volume", "inspect"] and
             1 <= len(args[2:]) <= 128 and all(volume_name(x) for x in args[2:]) and len(set(args[2:])) == len(args[2:])) or
            (isinstance(args, list) and args[:2] in (["container", "inspect"], ["network", "inspect"])
             and 1 <= len(args[2:]) <= 128 and all(sha(x) for x in args[2:])
             and len(set(args[2:])) == len(args[2:])))


def _bounded_output(argv):
    """Limit bytes while reading, not only after collecting subprocess output."""
    deadline = time.monotonic() + 10
    with subprocess.Popen(argv, env={"PATH": "/usr/bin:/bin", "LANG": "C"},
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
        out = bytearray()
        try:
            while True:
                remaining = deadline - time.monotonic()
                need(remaining > 0 and bool(select.select([p.stdout], [], [], remaining)[0]))
                chunk = os.read(p.stdout.fileno(), min(65536, INSPECT_MAX-len(out)+1))
                if not chunk:
                    break
                out.extend(chunk)
                need(len(out) <= INSPECT_MAX)
            need(p.wait(timeout=max(0.01, deadline-time.monotonic())) == 0)
            return bytes(out)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=2)


def _docker_read(args):
    need(_allowed_docker_read(args))
    # Root-only local Unix endpoint, with no ambient client config/TLS selector.
    need(os.geteuid() == 0)
    st = os.stat(SOCKET)
    need(stat.S_ISSOCK(st.st_mode) and st.st_uid == 0 and not (st.st_mode & 0o007))
    bin_stat = os.stat(DOCKER)
    need(stat.S_ISREG(bin_stat.st_mode) and bin_stat.st_uid == 0 and not (bin_stat.st_mode & 0o022))
    need(not any(k.startswith("DOCKER_") or k.startswith("COMPOSE_") for k in os.environ))
    try:
        return _bounded_output([DOCKER, "--host", "unix:///var/run/docker.sock", *args])
    except (OSError, subprocess.SubprocessError):
        raise TopologyRefused("physical_topology_refused") from None


def _json_unique(pairs):
    result = {}
    for k, v in pairs:
        need(k not in result)
        result[k] = v
    return result


class _LocalDockerInspect(http.client.HTTPConnection):
    """Only a root-validated Unix socket; no TCP, proxy or caller endpoint."""
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


def _inspect_one_container(cid, deadline):
    need(sha(cid) and time.monotonic() < deadline)
    conn = _LocalDockerInspect("localhost", timeout=min(3, deadline-time.monotonic()))
    try:
        # Fixed read-only endpoint, exact full ID from the validated inventory.
        conn.request("GET", "/containers/" + cid + "/json", headers={"Connection":"close"})
        response = conn.getresponse()
        need(response.status == 200)
        raw = response.read(1024*1024+1)
        need(0 < len(raw) <= 1024*1024 and time.monotonic() < deadline)
        row = json.loads(raw, object_pairs_hook=_json_unique)
        need(isinstance(row, dict) and row["Id"] == cid)
        return row, len(raw)
    finally:
        conn.close()


def _inspect_containers_local(ids, absolute_deadline=None):
    # Preserve the exact full inventory and aggregate bound; do not cache
    # configuration, skip stopped containers, or trust name/label filters.
    need(os.geteuid() == 0 and 1 <= len(ids) <= 128 and len(set(ids)) == len(ids)
         and all(sha(x) for x in ids))
    st=os.stat(SOCKET)
    need(stat.S_ISSOCK(st.st_mode) and st.st_uid == 0 and not (st.st_mode & 0o007))
    need(not any(k.startswith(("DOCKER_", "COMPOSE_")) for k in os.environ))
    deadline = min(time.monotonic()+10, absolute_deadline) if absolute_deadline is not None else time.monotonic()+10
    rows=[]; total=0
    with ThreadPoolExecutor(max_workers=6) as pool:
        for row,size in pool.map(lambda cid: _inspect_one_container(cid,deadline),ids):
            total+=size
            need(total<=INSPECT_MAX and time.monotonic()<deadline)
            rows.append(row)
    need(len(rows)==len(ids) and {x["Id"] for x in rows}==set(ids))
    return rows


def _allowed_unix_get(path):
    # All routes fixed, read-only, unversioned local Engine API; no redirects,
    # arbitrary query strings, host addresses, or user-controlled path segments.
    if path in ("/info", "/containers/json?all=1", "/volumes"):
        return True
    for prefix, validate in (("/networks/", sha), ("/volumes/", volume_name)):
        if path.startswith(prefix):
            return validate(path.removeprefix(prefix))
    return False

def _unix_get_json(path, deadline):
    need(_allowed_unix_get(path) and time.monotonic() < deadline)
    need(os.geteuid() == 0)
    st=os.stat(SOCKET)
    need(stat.S_ISSOCK(st.st_mode) and st.st_uid == 0 and not (st.st_mode & 0o007))
    need(not any(k.startswith(("DOCKER_", "COMPOSE_")) for k in os.environ))
    conn=_LocalDockerInspect("localhost",timeout=min(3,deadline-time.monotonic()))
    try:
        conn.request("GET",path,headers={"Connection":"close"})
        response=conn.getresponse()
        need(response.status==200)
        raw=response.read(INSPECT_MAX+1)
        need(0<len(raw)<=INSPECT_MAX and time.monotonic()<deadline)
        return json.loads(raw,object_pairs_hook=_json_unique),len(raw)
    finally:
        conn.close()

def _unix_exact_inspects(prefix,ids,key,deadline,predicate):
    need(1<=len(ids)<=128 and len(set(ids))==len(ids) and all(predicate(x) for x in ids))
    total=0;out=[]
    with ThreadPoolExecutor(max_workers=4) as pool:
        for wanted,(row,size) in zip(ids,pool.map(lambda cid:_unix_get_json(prefix+cid,deadline),ids)):
            need(isinstance(row,dict) and row.get(key)==wanted)
            total+=size;need(total<=INSPECT_MAX and time.monotonic()<deadline)
            out.append(row)
    need(len(out)==len(ids))
    return out

def collect_local_inventory(plan, absolute_deadline=None):
    """Future root-only collector, exactly list/inspect; not invoked by tests or CLI.

    Inspect data may contain private config; it stays in memory, never emitted,
    persisted or logged. The calling controller must have separate authorization.
    """
    need(isinstance(plan, dict))
    expected=APPLICATION_NETWORKS if _app(plan) else {"storage", "client"}
    need(set(plan.get("networks", {})) == expected)
    def deadline():return min(time.monotonic()+10,absolute_deadline) if absolute_deadline is not None else time.monotonic()+10
    network_ids = list(plan["networks"].values())
    need(len(set(network_ids)) == len(expected) and all(sha(x) for x in network_ids))
    try:
        # These read-only channels are independent; bound each subprocess
        # unchanged, and still require both complete snapshots to match.
        def read_containers():
            rows,_=_unix_get_json("/containers/json?all=1",deadline())
            need(isinstance(rows,list))
            ids=[row["Id"] for row in rows]
            need(1<=len(ids)<=128 and len(set(ids))==len(ids) and all(sha(x) for x in ids))
            result=_inspect_containers_local(ids,absolute_deadline)
            need(isinstance(result,list) and {x["Id"] for x in result}==set(ids))
            return result
        def read_volumes():
            end=deadline()
            payload,_=_unix_get_json("/volumes",end)
            need(isinstance(payload,dict) and isinstance(payload.get("Volumes"),list) and not payload.get("Warnings"))
            names=[v["Name"] for v in payload["Volumes"]]
            need(1<=len(names)<=128 and len(set(names))==len(names) and all(volume_name(x) for x in names))
            return names,_unix_exact_inspects("/volumes/",names,"Name",end,volume_name)
        def read_networks():
            return _unix_exact_inspects("/networks/",network_ids,"Id",deadline(),sha)
        def read_root():
            d,_=_unix_get_json("/info",deadline())
            need(isinstance(d,dict))
            return d["DockerRootDir"]
        with ThreadPoolExecutor(max_workers=4) as pool:
            root_future=pool.submit(read_root)
            containers_future=pool.submit(read_containers)
            networks_future=pool.submit(read_networks)
            volumes_future=pool.submit(read_volumes)
            docker_root=root_future.result()
            need(docker_root=="/var/lib/docker")
            containers=containers_future.result()
            networks=networks_future.result()
            names,volumes=volumes_future.result()
        need(isinstance(networks, list) and {x["Id"] for x in networks} == set(network_ids))
        need(isinstance(volumes, list) and {v["Name"] for v in volumes} == set(names))
        for v in volumes:
            v["Mountpoint"] = str(Path(v["Mountpoint"]).resolve(strict=True))
        # Resolve real host bind paths (metadata only) so a foreign mount of an
        # alternate symlink path cannot hide protected storage/socket overlap.
        for c in containers:
            for mount in c["Mounts"]:
                if mount["Type"] in {"bind", "volume"}:
                    source = mount["Source"]
                    resolved = str(Path(source).resolve(strict=True))
                    mount["Source"] = resolved
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        return {"host_id": socket.gethostname(), "host_boot_id": boot, "docker_root": docker_root,
                "containers": containers, "networks": networks, "volumes": volumes}
    except (OSError, KeyError, TypeError, ValueError, UnicodeError):
        raise TopologyRefused("physical_topology_refused") from None


def verify_local_preflight(plan, phase, *, prior_continuity=None, absolute_deadline=None, consume_resample=None, coherent_prior=None, coherent_record=None):
    """Root-only actual read-only inventory composition, intentionally no grant.

    Trusted root may invoke this only with the independently reviewed exact
    plan matching its durable claim. Verify both observations; a successful
    preflight still cannot be converted into a signed runtime witness here.
    """
    try:
        receipt = read_root_claim()
        pins = witness_pins(receipt)
        need(digest(plan) == pins["topology-sha256"])
        def continuity(snapshot, holders_only=False):
            # Bind actual process incarnation and endpoint IDs, not merely a
            # static plan digest; conservative refusal on any inventory drift.
            return digest(sorted(({"id": c["Id"], "running": c["State"]["Running"],
                                   "pid": c["State"]["Pid"], "started": c["State"]["StartedAt"],
                                   "finished": c["State"]["FinishedAt"], "restarts": c["RestartCount"],
                                   "networks": sorted((n["NetworkID"], n["EndpointID"])
                                                      for n in c["NetworkSettings"]["Networks"].values())}
                                  for c in snapshot["containers"] if not holders_only or c["Id"] in {x["id"] for x in plan["roles"].values()}), key=lambda x: x["id"]))
        from mtls_material import verify_material, verify_kernel
        from coherent_topology_observation import capture,eligible,mismatch_categories
        coherent=phase=="active" and _app(plan) and callable(coherent_record)
        def observation():
            # Verify transport material independently of Docker inventory,
            # then bind the exact live kernel sockets to that same snapshot.
            if plan["version"] == 2:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    material_future = pool.submit(verify_material, PRODUCTION_ROOT)
                    snapshot = collect_local_inventory(plan,absolute_deadline)
                    material = material_future.result()
                need(material == plan["transport_material_sha256"])
                app_marker = Path(PRODUCTION_ROOT)/"witness-public/application-bridge.txt"
                if _app(plan):
                    m=app_marker.lstat();need(app_marker.resolve(strict=True)==app_marker and stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o444 and app_marker.read_bytes()==b"ODISSEU_APP_BRIDGE_V1\n")
                else:need(not app_marker.exists() and not app_marker.is_symlink())

            else:
                snapshot = collect_local_inventory(plan,absolute_deadline)
            try:
                result=verify_topology(plan, receipt, snapshot, phase)
            except NetworkMembershipOmission as exc:
                if phase=="active" and plan["version"]==2:verify_kernel(snapshot,plan)
                exc.continuity=continuity(snapshot,True)
                raise
            except (NetworkRuntimeDisagreement,RolePidDisagreement) as exc:
                exc.roles=eligible(snapshot,plan,coherent_prior) if coherent and coherent_prior is not None else ()
                if isinstance(exc,RolePidDisagreement) and exc.role not in exc.roles:exc.roles=()
                raise
            if phase=="active" and plan["version"]==2:verify_kernel(snapshot,plan)
            proof=capture(snapshot,plan) if coherent else None
            if coherent_prior is not None and coherent:
                need(proof["kernel"]==coherent_prior["kernel"] and proof["mapping"]==coherent_prior["mapping"])
            return snapshot,result,proof
        def budget():
            need(absolute_deadline is None or time.monotonic()<absolute_deadline)
        def fresh_pair(known=None,exact_coherent=False):
            budget();first_snapshot,first,proof_first=observation()
            first_digest=continuity(first_snapshot)
            if known is not None:need(continuity(first_snapshot,True)==known)
            budget();second_snapshot,second,proof_second=observation()
            witness=continuity(second_snapshot)
            budget();need(first==second and first_digest==witness and read_root_claim()==receipt)
            if coherent:
                if proof_first!=proof_second:
                    print("TOPOLOGY_COHERENCE_PAIR_MISMATCH",mismatch_categories(proof_first,proof_second),flush=True)
                    raise TopologyRefused("topology-coherence-pair-mismatch")
                if exact_coherent and proof_second!=coherent_prior:
                    print("TOPOLOGY_COHERENCE_PRIOR_MISMATCH",mismatch_categories(proof_second,coherent_prior),flush=True)
                    raise TopologyRefused("topology-coherence-prior-mismatch")
                coherent_record(proof_second)
            return dict(first,observed_twice=True,continuity_sha256=witness,holder_continuity_sha256=continuity(second_snapshot,True))
        # A single controlled reread only when the incomplete Docker network
        # view contradicts no other predicate, the complete container-side
        # continuity is byte-identical to the previous signed witness, and no
        # prior partial observation was allowed to drift. An extra member,
        # changed PID/endpoint/config, hard mismatch or expired budget refuses.
        try:
            # Once previous continuity is available, do not carry any changed
            # incarnation into a retry path. Existing strict observations still
            # run twice on the first attempt.
            return fresh_pair(prior_continuity)
        except NetworkMembershipOmission as exc:
            if not (phase=="active" and sha(prior_continuity) and exc.continuity==prior_continuity
                    and absolute_deadline is not None and time.monotonic()<absolute_deadline
                    and read_root_claim()==receipt and callable(consume_resample) and consume_resample() is True):
                raise
            print("TOPOLOGY_EXPECTED_MEMBERSHIP_OMISSION",tuple(exc.kinds),flush=True)
            # Discard all previous observations; no cache/partial authority.
            result=fresh_pair(prior_continuity)
            print("TOPOLOGY_EXPECTED_MEMBERSHIP_RESAMPLED_EXACT",flush=True)
            return result
        except (NetworkRuntimeDisagreement,RolePidDisagreement) as exc:
            if not (coherent and exc.roles and sha(prior_continuity) and
                    absolute_deadline is not None and time.monotonic()<absolute_deadline
                    and read_root_claim()==receipt and callable(consume_resample) and consume_resample() is True):
                raise
            print("TOPOLOGY_ENROLLED_CONTRADICTION_KERNEL_CORROBORATED",exc.roles,flush=True)
            result=fresh_pair(prior_continuity,exact_coherent=True)
            print("TOPOLOGY_ENROLLED_CONTRADICTION_RESAMPLED_EXACT",flush=True)
            return result
    except (ClaimRefused, OSError, TypeError, ValueError, KeyError, AttributeError):
        raise TopologyRefused("physical_topology_refused") from None

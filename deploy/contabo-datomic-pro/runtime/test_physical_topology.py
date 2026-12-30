import copy
import hashlib
import json
import unittest
import sys
from unittest.mock import patch
from pathlib import Path

import physical_claim as claim
import physical_topology as t
from test_physical_claim import fixture as claim_fixture


def hx(c):
    return c * 64


def container(role, cid, netids, storage_id, running=False, version=1):
    env = ["LANG=C", "ODISSEU_WHATSAPP_ENABLED=false"]
    mounts = [{"Type": "bind", "Source": str(t.PRODUCTION_ROOT / "secrets" / k),
               "Destination": "/run/secrets/" + k, "RW": False, "Propagation": "rprivate"}
              for k in t._role_secrets(role,version)]
    mounts += [{"Type": "bind", "Source": str(t.PRODUCTION_ROOT / x[0]),
                "Destination": target, "RW": x[1], "Propagation": "rprivate"} for target, x in t._extra_binds(role,version).items()]
    if role == "postgres":
        mounts += [{"Type": "volume", "Name": storage_id, "Source": t.volume_path(storage_id),
                    "Destination": "/var/lib/postgresql/data", "RW": True}]
    return {"Id": cid, "Image": "sha256:" + hx("a"), "RestartCount": 0,
            "Config": {"User": "10001:10001", "Env": env, "Entrypoint": ["/fixture"], "Cmd": [role]},
            "HostConfig": {"Privileged": False, "ReadonlyRootfs": True, "CapDrop": ["ALL"], "CapAdd": [],
                           "SecurityOpt": ["no-new-privileges:true"], "PortBindings": {}, "PublishAllPorts": False,
                           "NetworkMode": next(iter(sorted(t.ROLE_NETS[role])), "none"), "PidMode": "", "IpcMode": "private", "UTSMode": "",
                           "VolumesFrom": [], "Devices": [], "DeviceRequests": [], "Links": [],
                           "DeviceCgroupRules": [], "Sysctls": {}, "Runtime": "runc",
                           "RestartPolicy": {"Name": "no"}, "Memory": 1024**3,
                           "NanoCpus": 1000000000, "PidsLimit": 128, "Tmpfs": {"/tmp": "size=256m"}},
            "Mounts": mounts,
            "NetworkSettings": {"Networks": {name: {"NetworkID": netids[name], "EndpointID": t.digest([cid,name]) if running else ""} for name in t.ROLE_NETS[role]},
                                "Ports": {}},
            "State": {"Running": running, "Status": "running" if running else "created",
                      "Pid": int(cid[0])+1000 if running else 0, "StartedAt": "2026-01-01T00:00:00Z" if running else "0001-01-01T00:00:00Z",
                      "FinishedAt": "0001-01-01T00:00:00Z", "OOMKilled": False, "Restarting": False, "Paused": False,
                      "Health": {"Status": "healthy"}}}


def setup(phase="prepared", version=1):
    roles = t.MTLS_ROLES if version == 2 else t.ROLES
    netids = {"storage": hx("b"), "client": hx("c")}
    storage_id = "odisseu-final-postgres-v1" if version == 2 else "odisseu-contabo-production_pg"
    cs = [container(role, hx(ch), netids, storage_id,
                    role in {"postgres", "transactor"} or (phase == "active" and (role in {"peer", "writer", "peer-tunnel", "writer-tunnel"} or (version==2 and role=="native-reader"))),version)
          for role, ch in zip(roles, "1234567")]
    if version == 2:
        for role, c in zip(roles, cs):
            if role in t.MTLS_NAMESPACE:
                c["HostConfig"]["NetworkMode"] = "container:" + cs[roles.index(t.MTLS_NAMESPACE[role])]["Id"]
                c["Config"]["Entrypoint"] = ["/usr/bin/stunnel"]
                c["Config"]["Cmd"] = ["/run/config/stunnel.conf"]
    plan = {"version": version, "host_id": "synthetic-fixture", "host_boot_id": "10000000-0000-0000-0000-000000000001",
            "storage_id": storage_id, "docker_root": "/var/lib/docker", "networks": netids,
            "roles": {role: {"id": c["Id"], "image_id": c["Image"], "user": c["Config"]["User"],
                             "command_sha256": t.digest({"entrypoint": c["Config"]["Entrypoint"], "cmd": c["Config"]["Cmd"]}),
                             "env_keys": sorted(x.split("=")[0] for x in c["Config"]["Env"]),
                             "env_sha256": t.digest(sorted(c["Config"]["Env"])),
                             "mounts_sha256": t.digest(t._normalized_mounts(c, role, storage_id, version))}
                      for role, c in zip(roles, cs)}}
    if version == 2: plan["transport_material_sha256"] = hx("d")
    n = [{"Id": netids[k], "Name": k, "Internal": True, "Driver": "bridge", "Scope": "local",
          "Ingress": False, "Attachable": False, "EnableIPv6": False,
          "Containers": {c["Id"]: {"EndpointID": c["NetworkSettings"]["Networks"][k]["EndpointID"]} for c, role in zip(cs, roles) if c["State"]["Running"] and k in t.ROLE_NETS[role]}}
         for k in netids]
    cl = claim_fixture(version=version, host_id=plan["host_id"], storage_id=storage_id,
                       topology_sha256=t.digest(plan), writer_container_id=plan["roles"]["writer"]["id"],
                       peer_container_id=plan["roles"]["peer"]["id"])
    receipt = {"status": "CLAIMED_NO_AUTHORITY", "claim": cl,
               "sha256": hashlib.sha256(claim._canonical(cl)).hexdigest()}
    return plan, receipt, {"host_id": plan["host_id"], "host_boot_id": plan["host_boot_id"], "docker_root": plan["docker_root"], "containers": cs, "networks": n,
                           "volumes": [{"Name": storage_id, "Driver": "local", "Scope": "local",
                                        "Options": None, "Mountpoint": t.volume_path(storage_id)}]}


def setup_application(phase="prepared"):
    plan, receipt, snap=setup(phase,2)
    nets={**plan["networks"],"app":hx("e"),"egress":hx("f")};plan["networks"]=nets
    active=phase=="active"
    writer=snap["containers"][3];writer["NetworkSettings"]["Networks"]["app"]={"NetworkID":nets["app"],"EndpointID":t.digest([writer["Id"],"app"]) if active else ""}
    n=container("node",hx("8"),nets,plan["storage_id"],active,2);n["Config"].update(User="1000:1000",Entrypoint=["/usr/bin/tini","--"],Cmd=["node","/app/src/js/runtime/contabo-supervised-node.cjs"],Env=["APP_ENV=production","POKEMON_JVM_URL=http://odisseu-a6-jvm:18090","PLATFORM_JVM_URL=http://odisseu-a6-jvm:18090","POKEMON_ADAPTER=jvm","PLATFORM_ADAPTER=datomic","POKEMON_JVM_ALLOW_DOCKER_HOST=true","PLATFORM_JVM_ALLOW_PRIVATE_HOST=true","WHATSAPP_TRANSPORT=disabled","WWEBJS_DATA_PATH=/app/.wwebjs_auth_a6_cutover","WWEBJS_CLIENT_ID=core","ALLOW_ALL_GROUPS=true","STAGING_ALLOW_QR=0","STAGING_BOOTSTRAP_GROUP=0","RELEASE_ANNOUNCER_ENABLED=false","HOME=/tmp","XDG_CACHE_HOME=/tmp/odisseu-cache","XDG_CONFIG_HOME=/tmp/odisseu-config"])
    snap["containers"].append(n)
    cfg=n["Config"];plan["roles"]["node"]={"id":n["Id"],"image_id":n["Image"],"user":cfg["User"],"command_sha256":t.digest({"entrypoint":cfg["Entrypoint"],"cmd":cfg["Cmd"]}),"env_keys":sorted(x.split("=")[0] for x in cfg["Env"]),"env_sha256":t.digest(sorted(cfg["Env"])),"mounts_sha256":t.digest(t._normalized_mounts(n,"node",plan["storage_id"],2))}
    for name in ("app","egress"):
        snap["networks"].append({"Id":nets[name],"Name":name,"Internal":name!="egress","Driver":"bridge","Scope":"local","Ingress":False,"Attachable":False,"EnableIPv6":False,"Containers":{c["Id"]:{"EndpointID":c["NetworkSettings"]["Networks"][name]["EndpointID"]} for c in (writer,n) if c["State"]["Running"] and name in c["NetworkSettings"]["Networks"]}})
    receipt["claim"]["topology_sha256"]=t.digest(plan);receipt["sha256"]=hashlib.sha256(claim._canonical(receipt["claim"])).hexdigest()
    return plan,receipt,snap


class TopologyTests(unittest.TestCase):
    def check(self, phase="prepared"):
        plan, receipt, snapshot = setup(phase)
        proof = t.verify_topology(plan, receipt, snapshot, phase)
        self.assertEqual(proof["status"], "TOPOLOGY_VERIFIED_NO_AUTHORITY")
        self.assertEqual(proof["topology_sha256"], receipt["claim"]["topology_sha256"])
        self.assertNotIn("lease", proof)
        return plan, receipt, snapshot

    def test_docker_omits_empty_optional_sysctls(self):
        for phase in ("prepared","active"):
            plan,receipt,snap=setup_application(phase)
            for x in snap["containers"]:
                x["HostConfig"].pop("Sysctls")
            self.assertEqual(t.verify_topology(plan,receipt,snap,phase)["status"],"TOPOLOGY_VERIFIED_NO_AUTHORITY")
            # Any sysctl, even seemingly benign, is still outside the contract.
            snap["containers"][0]["HostConfig"]["Sysctls"]={"net.ipv4.ip_forward":"1"}
            with self.assertRaises(t.TopologyRefused):t.verify_topology(plan,receipt,snap,phase)

    def test_exact_node_maintenance_path_and_equivalent_tini_argv(self):
        plan,receipt,snap=setup_application()
        node=snap["containers"][-1];cfg=node["Config"]
        cfg["Env"].append("ODISSEU_NODE_MAINTENANCE_FILE=/app/data/a6-maintenance.json")
        cfg["Entrypoint"]=["/usr/bin/tini"];cfg["Cmd"]=["--","node","/app/src/js/runtime/contabo-supervised-node.cjs"]
        spec=plan["roles"]["node"]
        spec.update(env_keys=sorted(e.split("=",1)[0] for e in cfg["Env"]),env_sha256=t.digest(sorted(cfg["Env"])),command_sha256=t.digest({"entrypoint":cfg["Entrypoint"],"cmd":cfg["Cmd"]}))
        receipt["claim"]["topology_sha256"]=t.digest(plan);receipt["sha256"]=hashlib.sha256(claim._canonical(receipt["claim"])).hexdigest()
        self.assertEqual(t.verify_topology(plan,receipt,snap,"prepared")["status"],"TOPOLOGY_VERIFIED_NO_AUTHORITY")
        for bad in ("/etc/passwd","/run/secrets/bridge_http_token","/app/data/other.json"):
            with self.assertRaises(t.TopologyRefused):t._env_keys([e for e in cfg["Env"] if not e.startswith("ODISSEU_NODE_MAINTENANCE_FILE=")]+["ODISSEU_NODE_MAINTENANCE_FILE="+bad],"node",2)
        cfg["Cmd"].insert(1,"sh")
        with self.assertRaises(t.TopologyRefused):t._role(node,"node",plan,plan["networks"],"prepared",{v:k for k,v in plan["networks"].items()})

    def test_foreign_optional_sysctls_and_hard_denial(self):
        plan,_,snap=setup_application()
        x=container("node",hx("9"),{"app":hx("d"),"egress":hx("0")},plan["storage_id"])
        # Foreign fixture has no protected mounts, network or access.
        x["Mounts"]=[];x["HostConfig"].pop("Sysctls");x["HostConfig"]["NetworkMode"]="other";x["NetworkSettings"]["Networks"]={"other":{"NetworkID":hx("9"),"EndpointID":""}}
        t._foreign(x,set(plan["networks"].values()),plan["storage_id"],{v["Name"]:v for v in snap["volumes"]},set(plan["networks"]))
        x["HostConfig"]["Sysctls"]={"net.ipv4.ip_forward":"1"}
        with self.assertRaises(t.TopologyRefused):t._foreign(x,set(plan["networks"].values()),plan["storage_id"],{v["Name"]:v for v in snap["volumes"]},set(plan["networks"]))

    def test_never_started_network_ids_resolve_only_against_inspected_names(self):
        def blank(snap):
            for c in snap["containers"]:
                if c["State"]["Status"] == "created":
                    for n in c["NetworkSettings"]["Networks"].values():
                        n.update(NetworkID="",EndpointID="",IPAddress="",GlobalIPv6Address="")
        plan,receipt,snap=setup_application()
        blank(snap)
        self.assertEqual(t.verify_topology(plan,receipt,snap,"prepared")["status"],"TOPOLOGY_VERIFIED_NO_AUTHORITY")
        for mutate in (
            lambda s:s["containers"][-1]["NetworkSettings"]["Networks"].update(extra={"NetworkID":"","EndpointID":""}),
            lambda s:s["containers"][-1]["NetworkSettings"]["Networks"].pop("app"),
            lambda s:s["containers"][-1]["NetworkSettings"]["Networks"]["app"].update(IPAddress="10.0.0.2"),
            lambda s:s["containers"][-1]["NetworkSettings"]["Networks"]["app"].update(EndpointID=hx("9")),
            lambda s:s["containers"][-1]["NetworkSettings"]["Networks"]["app"].update(NetworkID=hx("9")),
            lambda s:s["containers"][-1]["HostConfig"].update(NetworkMode="other"),
            lambda s:s["networks"][-1].update(Name="other"),
            lambda s:s["networks"][-1].update(Name="app"),
            lambda s:s["containers"][-1]["State"].update(Status="exited"),
        ):
            plan,receipt,snap=setup_application();blank(snap);mutate(snap)
            with self.assertRaises(t.TopologyRefused):t.verify_topology(plan,receipt,snap,"prepared")
        plan,receipt,snap=setup_application("active")
        snap["containers"][-1]["NetworkSettings"]["Networks"]["app"]["NetworkID"]=""
        with self.assertRaises(t.TopologyRefused):t.verify_topology(plan,receipt,snap,"active")

    def test_foreign_blank_network_id_cannot_hide_protected_membership(self):
        for primary_only in (False,True):
            plan,receipt,snap=setup_application()
            foreign=copy.deepcopy(snap["containers"][-1]);foreign["Id"]=hx("9");foreign["Mounts"]=[]
            foreign["HostConfig"]["NetworkMode"]="app" if primary_only else "other"
            foreign["NetworkSettings"]["Networks"]={} if primary_only else {"app":{"NetworkID":"","EndpointID":""}}
            snap["containers"].append(foreign)
            with self.assertRaises(t.TopologyRefused):t.verify_topology(plan,receipt,snap,"prepared")

    def test_application_isolated_internal_and_egress(self):
        for phase in ("prepared","active"):
            plan,receipt,snap=setup_application(phase);self.assertEqual(t.verify_topology(plan,receipt,snap,phase)["status"],"TOPOLOGY_VERIFIED_NO_AUTHORITY")
        for mutate in (lambda p,s:s["containers"][-1]["NetworkSettings"]["Networks"].update(storage={"NetworkID":p["networks"]["storage"],"EndpointID":""}),lambda p,s:s["containers"][-1]["Config"]["Env"].append("WHATSAPP_TRANSPORT=enabled"),lambda p,s:s["containers"][-1]["Mounts"].append({"Type":"bind","Source":"/opt/odisseu-contabo-production/secrets/datomic_password","Destination":"/run/secrets/datomic_password","Propagation":"rprivate","RW":False}),lambda p,s:s["containers"][-1]["HostConfig"].update(PortBindings={"3001/tcp":[{"HostPort":"3001"}]}),lambda p,s:s["networks"][-2].update(Internal=False)):
            plan,receipt,snap=setup_application();mutate(plan,snap)
            with self.assertRaises(t.TopologyRefused):t.verify_topology(plan,receipt,snap,"prepared")

    def test_mtls_topology_prepared_and_active(self):
        for phase in ("prepared", "active"):
            plan, receipt, snap = setup(phase, 2)
            self.assertEqual(t.verify_topology(plan, receipt, snap, phase)["status"],
                             "TOPOLOGY_VERIFIED_NO_AUTHORITY")
            self.assertEqual(claim.witness_pins(receipt)["endpoint"], "127.0.0.1:8998")
        for mutation in (
            lambda c: c["HostConfig"].update(NetworkMode="container:" + hx("4")),
            lambda c: c["HostConfig"].update(NetworkMode="host"),
            lambda c: c["HostConfig"].update(PortBindings={"8443/tcp": [{"HostPort": "8443"}]}),
            lambda c: c["Mounts"][0].update(Source="/opt/odisseu-contabo-production/secrets/peer_secret"),
            lambda c: c["Config"].update(Cmd=["/wrong.conf"]),
            lambda c: c["NetworkSettings"].update(Networks={"client": {"NetworkID": hx("c")}}),
        ):
            plan, receipt, snap = setup("active", 2)
            mutation(snap["containers"][5])
            with self.assertRaises(t.TopologyRefused):
                t.verify_topology(plan, receipt, snap, "active")
        plan, receipt, snap = setup("active", 2)
        snap["containers"].pop()
        with self.assertRaises(t.TopologyRefused): t.verify_topology(plan, receipt, snap, "active")

    def test_prepared_active_and_unrelated_isolated(self):
        self.check("active")
        plan, receipt, snapshot = self.check()
        foreign = copy.deepcopy(snapshot["containers"][4])
        foreign["Id"] = hx("6")
        foreign["NetworkSettings"]["Networks"] = {"other": {"NetworkID": hx("7"), "EndpointID": ""}}
        foreign["HostConfig"]["NetworkMode"] = "other"
        foreign["Mounts"] = [{"Type": "bind", "Source": "/opt/isolated-synthetic-fixture/a",
                              "Destination": "/data", "RW": True, "Propagation": "rprivate"}]
        snapshot["containers"].append(foreign)
        self.assertEqual(t.verify_topology(plan, receipt, snapshot, "prepared")["status"], "TOPOLOGY_VERIFIED_NO_AUTHORITY")

    def test_role_scope_negatives(self):
        def update(c, section, key, val):
            c[section][key] = val
        attacks = [
            lambda c: update(c, "HostConfig", "Privileged", True),
            lambda c: update(c, "HostConfig", "CapAdd", ["SYS_ADMIN"]),
            lambda c: update(c, "HostConfig", "Runtime", "untrusted"),
            lambda c: update(c, "HostConfig", "DeviceCgroupRules", ["a *:* rwm"]),
            lambda c: c["Mounts"][0].update(Propagation="rshared"),
            lambda c: update(c, "HostConfig", "PortBindings", {"8998/tcp": [{"HostPort": "8998"}]}),
            lambda c: update(c, "HostConfig", "RestartPolicy", {"Name": "always"}),
            lambda c: update(c, "HostConfig", "VolumesFrom", ["other"]),
            lambda c: update(c, "Config", "Env", ["LANG=C", "ODISSEU_WHATSAPP_ENABLED=true"]),
            lambda c: update(c, "Config", "Env", ["LANG=C", "TOKEN=private-value-never-output"]),
            lambda c: update(c, "Config", "Cmd", ["different-command"]),
            lambda c: c["Mounts"].append({"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/socket", "RW": True}),
            lambda c: update(c, "State", "Running", True),
        ]
        for attack in attacks:
            plan, receipt, snapshot = setup()
            attack(snapshot["containers"][3])
            with self.assertRaises(t.TopologyRefused):
                t.verify_topology(plan, receipt, snapshot, "prepared")

    def test_foreign_stopped_holder_and_hidden_endpoint_refused(self):
        plan, receipt, snapshot = setup()
        foreign = copy.deepcopy(snapshot["containers"][4])
        foreign["Id"] = hx("6")
        snapshot["containers"].append(foreign)
        with self.assertRaises(t.TopologyRefused):
            t.verify_topology(plan, receipt, snapshot, "prepared")
        foreign["NetworkSettings"]["Networks"] = {"other": {"NetworkID": hx("7"), "EndpointID": ""}}
        foreign["HostConfig"]["NetworkMode"] = "other"
        # Same protected root parent mount is still refused even when stopped.
        foreign["Mounts"] = [{"Type": "bind", "Source": "/opt", "Destination": "/outside", "RW": False, "Propagation": "rprivate"}]
        with self.assertRaises(t.TopologyRefused):
            t.verify_topology(plan, receipt, snapshot, "prepared")
        foreign["Mounts"] = []
        foreign["HostConfig"]["NetworkMode"] = "host"
        with self.assertRaises(t.TopologyRefused):
            t.verify_topology(plan, receipt, snapshot, "prepared")
        snapshot["containers"].pop()
        snapshot["networks"][0]["Containers"][hx("6")] = {}
        with self.assertRaises(t.TopologyRefused):
            t.verify_topology(plan, receipt, snapshot, "prepared")

    def test_claim_host_and_topology_digest_exact(self):
        plan, receipt, snapshot = setup()
        snapshot["host_boot_id"] = "wrong"
        with self.assertRaises(t.TopologyRefused):
            t.verify_topology(plan, receipt, snapshot, "prepared")
        snapshot["host_boot_id"] = plan["host_boot_id"]
        plan["roles"]["peer"]["image_id"] = "sha256:" + hx("e")
        with self.assertRaises(t.TopologyRefused):
            t.verify_topology(plan, receipt, snapshot, "prepared")
        plan, receipt, snapshot = setup()
        receipt["sha256"] = hx("0")
        with self.assertRaises(t.TopologyRefused):
            t.verify_topology(plan, receipt, snapshot, "prepared")

    def test_no_mutating_docker_command_in_collector(self):
        plan, receipt, snapshot = setup()
        cmds = []
        ids = [x["Id"] for x in snapshot["containers"]]
        def docker(args):
            cmds.append(args)
            if args == ["info", "--format", "{{.DockerRootDir}}"]:
                return b"/var/lib/docker\n"
            if args[:2] == ["container", "ls"]:
                return ("\n".join(ids)+"\n").encode()
            if args[:2] == ["network", "inspect"]:
                return json.dumps(snapshot["networks"]).encode()
            if args == ["volume", "ls", "-q"]:
                return (plan["storage_id"]+"\n").encode()
            if args[:2] == ["volume", "inspect"]:
                return json.dumps(snapshot["volumes"]).encode()
            raise AssertionError("unexpected docker command")
        def inspect(expected):
            self.assertEqual(expected,ids)
            self.assertIn(["container","ls","-a","-q","--no-trunc"],cmds)
            return snapshot["containers"]
        with patch.object(t, "_docker_read", side_effect=docker), \
             patch.object(t, "_inspect_containers_local", side_effect=inspect) as direct, \
             patch.object(Path, "resolve", autospec=True, side_effect=lambda p, **_: p), \
             patch.object(Path, "read_text", return_value=plan["host_boot_id"]+"\n"), \
             patch.object(t.socket, "gethostname", return_value=plan["host_id"]):
            collected = t.collect_local_inventory(plan)
        self.assertEqual(t.verify_topology(plan, receipt, collected, "prepared")["status"], "TOPOLOGY_VERIFIED_NO_AUTHORITY")
        self.assertCountEqual(cmds, [["info", "--format", "{{.DockerRootDir}}"], ["container", "ls", "-a", "-q", "--no-trunc"],
                                ["network", "inspect", *plan["networks"].values()],
                                ["volume", "ls", "-q"], ["volume", "inspect", plan["storage_id"]]])
        direct.assert_called_once_with(ids)
        self.assertLess(cmds.index(["volume", "ls", "-q"]), cmds.index(["volume", "inspect", plan["storage_id"]]))


    def test_controller_requires_exact_durable_claim_and_two_inventories(self):
        plan, receipt, snapshot = setup()
        with patch.object(t, "read_root_claim", return_value=receipt),              patch.object(t, "collect_local_inventory", side_effect=[snapshot, copy.deepcopy(snapshot)]) as collect:
            result = t.verify_local_preflight(plan, "prepared")
        self.assertEqual(collect.call_count, 2)
        self.assertTrue(result["observed_twice"])
        self.assertEqual(result["status"], "TOPOLOGY_VERIFIED_NO_AUTHORITY")
        changed = copy.deepcopy(snapshot)
        changed["host_boot_id"] = "changed"
        with patch.object(t, "read_root_claim", return_value=receipt),              patch.object(t, "collect_local_inventory", side_effect=[snapshot, changed]):
            with self.assertRaises(t.TopologyRefused):
                t.verify_local_preflight(plan, "prepared")
        with patch.object(t, "read_root_claim", return_value=receipt),              patch.object(t, "collect_local_inventory") as collect:
            plan["host_id"] = "foreign"
            with self.assertRaises(t.TopologyRefused):
                t.verify_local_preflight(plan, "prepared")
            collect.assert_not_called()

    def test_docker_command_allowlist_denies_mutations_before_host_read(self):
        for args in (["container", "start", hx("1")], ["network", "create", "x"],
                     ["container", "inspect", "name-not-id"], ["system", "prune"]):
            with patch.object(t.os, "geteuid") as uid:
                with self.assertRaises(t.TopologyRefused):
                    t._docker_read(args)
                uid.assert_not_called()


    def test_volume_alias_custom_driver_or_mountpoint_refused(self):
        for field, value in [("Driver", "custom"), ("Options", {"type": "none", "device": "/foreign", "o": "bind"}),
                             ("Mountpoint", "/foreign")]:
            plan, receipt, snapshot = setup()
            snapshot["volumes"][0][field] = value
            with self.assertRaises(t.TopologyRefused):
                t.verify_topology(plan, receipt, snapshot, "prepared")
        plan, receipt, snapshot = setup()
        snapshot["volumes"].append({"Name": "foreign-volume", "Driver": "local", "Scope": "local",
                                    "Options": {"device": t.volume_path(plan["storage_id"]), "o": "bind"},
                                    "Mountpoint": t.volume_path("foreign-volume")})
        with self.assertRaises(t.TopologyRefused):
            t.verify_topology(plan, receipt, snapshot, "prepared")


    def test_exact_nnp_endpoint_and_process_incarnation(self):
        for token in ("no-new-privileges:false", "fake-no-new-privileges:true"):
            plan, receipt, snapshot = setup()
            snapshot["containers"][3]["HostConfig"]["SecurityOpt"] = [token]
            with self.assertRaises(t.TopologyRefused):
                t.verify_topology(plan, receipt, snapshot, "prepared")
        plan, receipt, snapshot = setup("active")
        snapshot["networks"][1]["Containers"][snapshot["containers"][3]["Id"]]["EndpointID"] = hx("a")
        with self.assertRaises(t.TopologyRefused):
            t.verify_topology(plan, receipt, snapshot, "active")
        plan, receipt, snapshot = setup("active")
        changed = copy.deepcopy(snapshot)
        changed["containers"][3]["State"]["Pid"] += 1
        changed["containers"][3]["State"]["StartedAt"] = "2026-01-01T00:00:01Z"
        with patch.object(t, "read_root_claim", return_value=receipt),              patch.object(t, "collect_local_inventory", side_effect=[snapshot, changed]):
            with self.assertRaises(t.TopologyRefused):
                t.verify_local_preflight(plan, "active")

    def test_output_bytes_capped_before_full_collection(self):
        with patch.object(t, "INSPECT_MAX", 32):
            self.assertEqual(t._bounded_output([sys.executable, "-c", "print('ok')"]), b"ok\n")
            with self.assertRaises(t.TopologyRefused):
                t._bounded_output([sys.executable, "-c", "print('a'*100000)"])

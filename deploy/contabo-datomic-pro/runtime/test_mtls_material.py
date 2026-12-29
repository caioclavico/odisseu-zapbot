import copy
import unittest
from pathlib import Path
from unittest.mock import patch
import mtls_material as m
from test_physical_topology import setup, setup_application

class MtlsMaterialTests(unittest.TestCase):
    def test_fixed_config_no_fallback(self):
        self.assertIn("accept = 127.0.0.1:8998", m.CONFIGS["writer"])
        self.assertIn("connect = 127.0.0.1:8998", m.CONFIGS["peer"])
        self.assertIn("checkHost = odisseu-writer", m.CONFIGS["peer"])
        self.assertIn("checkHost = odisseu-peer-tunnel", m.CONFIGS["writer"])
        for s in m.CONFIGS.values():
            self.assertIn("verifyChain = yes", s)
            self.assertIn("sslVersionMin = TLSv1.3", s)

    def test_kernel_exact_listeners_and_owners(self):
        plan, _, snap = setup("active", 2)
        pids = {r: snap["containers"][i]["State"]["Pid"]
                for i, r in enumerate(("postgres","transactor","peer","writer","native-reader","peer-tunnel","writer-tunnel"))}
        groups = {pids["peer"]: "peer", pids["peer-tunnel"]: "peer",
                  pids["writer"]: "writer", pids["writer-tunnel"]: "writer"}
        listeners = {pids["peer"]: [("tcp","0100007F",8998,"111"),("tcp","00000000",8443,"222")],
                     pids["writer"]: [("tcp","0100007F",8998,"333")]}
        owner = {("111",pids["peer"]),("222",pids["peer-tunnel"]),("333",pids["writer-tunnel"])}
        with patch.object(m.os,"geteuid",return_value=0), \
             patch.object(m,"_namespace",side_effect=lambda p:groups[p]), \
             patch.object(m,"_listeners",side_effect=lambda p:listeners[p]), \
             patch.object(m,"_owns",side_effect=lambda p,i:(i,p) in owner):
            m.verify_kernel(snap,plan)
            mapped = ("tcp6", "0000000000000000FFFF00000100007F", 8998, "111")
            listeners[pids["peer"]][0] = mapped
            m.verify_kernel(snap,plan)
            # Same port, but wildcard, IPv6 loopback, or different mapped IP are not equivalent.
            for addr in ("0"*32, "00000000000000000000000001000000",
                         "0000000000000000FFFF00000200007F",
                         "0000000000000000FFFF000000000000"):
                listeners[pids["peer"]][0] = ("tcp6",addr,8998,"111")
                with self.assertRaises(ValueError): m.verify_kernel(snap,plan)
            listeners[pids["peer"]][0] = mapped
            owner.remove(("111",pids["peer"]))
            owner.add(("111",pids["peer-tunnel"]))
            with self.assertRaises(ValueError): m.verify_kernel(snap,plan)
            owner.remove(("111",pids["peer-tunnel"]))
            owner.add(("111",pids["peer"]))
            listeners[pids["peer"]].append(("tcp","0100007F",8998,"444"))
            with self.assertRaises(ValueError): m.verify_kernel(snap,plan)
            listeners[pids["peer"]].pop()
            listeners[pids["writer"]][0] = ("tcp6",mapped[1],8998,"333")
            with self.assertRaises(ValueError): m.verify_kernel(snap,plan)
            listeners[pids["writer"]][0] = ("tcp","0100007F",8998,"333")
            listeners[pids["peer"]][0] = ("tcp","00000000",8998,"111")
            with self.assertRaises(ValueError): m.verify_kernel(snap,plan)
            listeners[pids["peer"]][0] = ("tcp","0100007F",8998,"111")
            owner.remove(("222",pids["peer-tunnel"]))
            with self.assertRaises(ValueError): m.verify_kernel(snap,plan)
            owner.add(("222",pids["peer-tunnel"]))
            groups[pids["writer-tunnel"]] = "peer"
            with self.assertRaises(ValueError): m.verify_kernel(snap,plan)

    def test_application_bridge_listener_requires_writer_owner(self):
        plan, _, snap = setup_application("active")
        pids = {r: next(c["State"]["Pid"] for c in snap["containers"]
                        if c["Id"] == plan["roles"][r]["id"])
                for r in ("peer","writer","peer-tunnel","writer-tunnel")}
        groups = {pids["peer"]: "peer", pids["peer-tunnel"]: "peer",
                  pids["writer"]: "writer", pids["writer-tunnel"]: "writer"}
        listeners = {pids["peer"]: [("tcp","0100007F",8998,"111"),("tcp","00000000",8443,"222")],
                     pids["writer"]: [("tcp","0100007F",8998,"333")]}
        owner = {("111",pids["peer"]),("222",pids["peer-tunnel"]),("333",pids["writer-tunnel"])}
        with patch.object(m.os,"geteuid",return_value=0), \
             patch.object(m,"_namespace",side_effect=lambda p:groups[p]), \
             patch.object(m,"_listeners",side_effect=lambda p:listeners[p]), \
             patch.object(m,"_owns",side_effect=lambda p,i:(i,p) in owner):
            # Writer starts frozen; the private HTTP socket may not yet exist.
            m.verify_kernel(snap,plan)
            listeners[pids["writer"]].append(("tcp","00000000",18090,"444"))
            owner.add(("444",pids["writer"]))
            m.verify_kernel(snap,plan)
            owner.remove(("444",pids["writer"]))
            owner.add(("444",pids["writer-tunnel"]))
            with self.assertRaises(ValueError): m.verify_kernel(snap,plan)
            owner.add(("444",pids["writer"]))
            listeners[pids["writer"]].append(("tcp6","0"*32,18090,"555"))
            with self.assertRaises(ValueError): m.verify_kernel(snap,plan)
            listeners[pids["writer"]].pop()
            listeners[pids["peer"]].append(("tcp","00000000",18090,"666"))
            with self.assertRaises(ValueError): m.verify_kernel(snap,plan)

    def test_material_rejects_changed_config(self):
        root=Path("/opt/odisseu-contabo-production")
        with patch.object(m.os,"geteuid",return_value=0), \
             patch.object(m,"_private_dir"), \
             patch.object(m,"_file",return_value=b"verifyChain = no\n"):
            with self.assertRaises(ValueError): m.verify_material(root)

if __name__ == "__main__": unittest.main()

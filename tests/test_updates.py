"""Transactions on a private temporary filesystem. No root, live SSH or real VPS required."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import ezvps as cli
import remote as r
from test_core import args, keypair


class ManagedHost(unittest.TestCase):
    def setUp(self):
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        tmp=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.tmp=tmp
        base=tmp/"ezvps"
        for k,v in dict(BASE=base,STATE=base/"state.json",BIN=base/"sing-box",CONF=base/"config.json",
                        UNIT=tmp/"ezvps.service",TUNE=tmp/"tune.conf").items():
            stack.enter_context(patch.object(r,k,v))
        self.fail=None
        self.starts=0
        self.events=[]
        self.signed=[]
        self.started=False
        original=r.cmd

        def acquire(path):
            download=path!=r.BIN
            self.signed.append(download)
            version="1.14.6" if download else "1.14.4"
            path.write_text(version)
            path.chmod(0o755)
            return "sing-box version "+version

        def cmd(*a,**kw):
            if a[0]=="openssl":
                return original(*a,**kw)
            if a[0]=="systemctl":
                if a[1] in ("enable","restart"):
                    self.events.append(a[1])
                    self.starts+=1
                    if a[1]=="restart" and self.fail in ("restart","persistent"):
                        self.started=False
                        if self.fail=="restart":
                            self.fail=None
                        raise r.Stop("failed_service")
                    self.started=True
                if a[1]=="stop":
                    self.started=False
                return "enabled"
            if a[1]=="version":
                return "sing-box version "+a[0].read_text()
            if a[1]=="check":
                self.events.append("check")
                json.loads(Path(a[3]).read_text())
                if self.fail=="check":
                    raise r.Stop("config_failed")
                return ""
            if a[1]=="generate":
                sk,pk=keypair()
                return f"PrivateKey: {sk}\nPublicKey: {pk}"
            raise AssertionError("unsupported simulation")
        self.owns=lambda u,p:self.started
        for key,fn in dict(preflight=lambda req:{},protect=lambda st:None,acquire=acquire,ss=lambda p:"",
                           unit_value=lambda u,k:str(r.UNIT) if k=="FragmentPath" else "",
                           owns_ports=self.owns,cmd=cmd).items():
            stack.enter_context(patch.object(r,key,fn))
        stack.enter_context(patch("remote.time.sleep"))
        self.req=cli.request(args("--confirm","--secondary","24443"),"apply")
        self.owner=r.apply(self.req)["nodes"]
        self.events.clear()

    def change(self,op="add-user",name="sam"):
        return r.config_change(dict(self.req,op=op,member=name))

    def test_independent_credentials_and_revoke(self):
        # v0.1 state had no users array.
        st=r.state_read()
        del st["users"]
        r.save_state(st)
        new=self.change()
        self.assertEqual(self.events,["check","restart"])
        self.assertEqual(r.state_read()["users"],["owner","sam"])
        self.assertEqual(len({n["uuid"] for n in self.owner+new["nodes"]}),4)
        self.assertEqual(r.exports(dict(self.req,account="sam"))["nodes"],new["nodes"])
        self.assertEqual(r.exports(self.req)["nodes"],self.owner)
        self.assertNotIn("private_key",str(new))
        self.assertNotIn("uuid",r.STATE.read_text())
        self.assertEqual(self.change("revoke-user")["users"],["owner"])
        for n in new["nodes"]:
            self.assertNotIn(n["uuid"],r.CONF.read_text())
        with self.assertRaises(r.Stop):
            r.exports(dict(self.req,account="sam"))
        self.assertEqual(self.owner,r.exports(self.req)["nodes"])
        self.assertNotEqual(new["nodes"],self.change()["nodes"])

    def test_refuse_dup_owner_bad_names(self):
        self.change()
        for op,name in (("revoke-user","owner"),("add-user","owner"),("add-user","sam"),
                        ("add-user","../bad"),("revoke-user","missing"),("add-user","a\nb")):
            with self.assertRaises(r.Stop):
                self.change(op,name)
        self.assertEqual(self.events,["check","restart"])

    def test_change_check_cannot_restart(self):
        self.fail="check"
        before=(r.CONF.read_bytes(),r.STATE.read_bytes())
        with self.assertRaises(r.Stop):
            self.change()
        self.assertEqual(self.events,["check"])
        self.assertEqual(before,(r.CONF.read_bytes(),r.STATE.read_bytes()))

    def test_revoke_restart_failure_restores_existing_user(self):
        n=self.change()
        self.fail="restart"
        with self.assertRaisesRegex(r.Stop,"previous_restored"):
            self.change("revoke-user")
        self.assertEqual(r.exports(dict(self.req,account="sam"))["nodes"],n["nodes"])
        self.assertTrue(self.started)

    def test_recover_interrupted_upgrade(self):
        self.fail="persistent"
        with self.assertRaisesRegex(r.Stop,"incomplete_use_recover"):
            r.upgrade()
        with self.assertRaisesRegex(r.Stop,"recover_pending"):
            r.managed()
        self.fail=None
        self.assertEqual(r.recover_change()["status"],"previous_service_restored")
        self.assertEqual(r.BIN.read_text(),"1.14.4")
        self.assertTrue(self.started)
        self.assertFalse((r.BASE/".change").exists())

    def test_pinned_upgrade_and_rollback_all(self):
        self.change()
        current=r.CONF.read_bytes()
        self.assertEqual(r.upgrade()["status"],"upgraded")
        self.assertEqual(self.signed,[False,True])
        self.assertEqual(r.BIN.read_text(),"1.14.6")
        self.assertEqual((r.BASE/"sing-box.previous").read_text(),"1.14.4")
        self.assertEqual(current,r.CONF.read_bytes())
        self.assertEqual(r.upgrade()["status"],"already_current")
        self.assertEqual(r.managed()[2],["owner","sam"])
        backup=r.undo(r.state_read())
        self.assertFalse(r.BASE.exists() or r.UNIT.exists() or self.started)
        self.assertTrue((Path(backup["private_backup"])/"sing-box.previous").is_file())

    def test_upgrade_bad_binary_cannot_replace(self):
        self.fail="check"
        with self.assertRaises(r.Stop):
            r.upgrade()
        self.assertEqual(self.events,["check"])
        self.assertEqual(r.BIN.read_text(),"1.14.4")
        self.assertEqual(self.owner,r.exports(self.req)["nodes"])

    def test_upgrade_restart_failure_recovers(self):
        self.fail="restart"
        with self.assertRaisesRegex(r.Stop,"previous_restored"):
            r.upgrade()
        self.assertEqual(self.events,["check","restart","restart"])
        self.assertEqual(r.BIN.read_text(),"1.14.4")
        self.assertEqual(r.state_read()["version"],"sing-box version 1.14.4")
        self.assertTrue(self.started)

    def test_modified_files_stop_writes(self):
        r.CONF.write_text("{}")
        with self.assertRaisesRegex(r.Stop,"changed"):
            self.change()
        with self.assertRaisesRegex(r.Stop,"changed"):
            r.upgrade()
        self.assertFalse(self.events)

    def test_stats_follow_users(self):
        self.req["stats_port"]=14001
        with patch.object(r,"can_enable_stats"), patch.object(r,"check_stats_socket"):
            self.change("enable-stats")
            self.change()
            cfg=json.loads(r.CONF.read_text())
            api=cfg["experimental"]["v2ray_api"]
            self.assertEqual(api["listen"],"127.0.0.1:14001")
            self.assertEqual(api["stats"]["users"],["owner","sam"])
            with patch.object(r,"fetch_stats",return_value=frame(stat("sam","up",314159))):
                self.assertEqual(r.usage()["users"][1]["up_bytes"],314159)
            self.change("revoke-user")
            self.assertNotIn("sam",r.CONF.read_text())
            self.change("disable-stats")
            with self.assertRaisesRegex(r.Stop,"stats_not_enabled"):
                r.usage()

    def test_cli_add_user_exports_without_printing_identity(self):
        a=cli.parser().parse_args(["add-user","chris","--host","93.184.216.34","--confirm",
                                   "--out",str(self.tmp/"export")])
        with patch.object(cli,"transfer",side_effect=lambda a,op:r.config_change(cli.request(a,op))):
            doc=cli.safe(a,"add-user")
        self.assertTrue(doc["ok"],doc.get("message"))
        self.assertNotIn("uuid",json.dumps(doc))
        self.assertNotIn("vless://",json.dumps(doc))
        n=cli.pf.validate_export(self.tmp/"export/EzVps.yaml")
        self.assertEqual(n["uuid"],r.exports(dict(self.req,account="chris"))["nodes"][0]["uuid"])
        self.assertNotEqual(n["uuid"],self.owner[0]["uuid"])


def vint(n):
    return bytes([n]) if n<128 else bytes([128+(n&127)])+vint(n>>7)


def field(data):
    return b"\x0a"+vint(len(data))+data


def stat(user,direction,n):
    name=f"user>>>{user}>>>traffic>>>{direction}link".encode()
    return field(field(name)+b"\x10"+vint(n))


def frame(msg):
    return b"\0"+len(msg).to_bytes(4,"big")+msg


class Counters(unittest.TestCase):
    def test_exact_counters_and_empty(self):
        dl=2**38+150
        data=stat("owner","down",dl)+stat("sam","up",65536)+stat("other","down",100)
        table=r.decode_stats(frame(data),["owner","sam","lee"])
        self.assertEqual(table,[{"name":"owner","up_bytes":0,"down_bytes":dl},
                     {"name":"sam","up_bytes":65536,"down_bytes":0},
                     {"name":"lee","up_bytes":0,"down_bytes":0}])
        self.assertIn("65,536",cli.table(dict(users=table,since="now"),"usage"))
        self.assertEqual(r.decode_stats(frame(b""),["sam"])[0]["up_bytes"],0)

    def test_malformed_response(self):
        for data in (b"",b"bad",frame(b"\x00"),frame(b"\x0a\xff"),
                     frame(b"\x0a\x07xxx"),frame(b"\x80"*12)):
            with self.assertRaises(r.Stop):
                r.decode_stats(data,["sam"])

    def test_stats_require_private_owner(self):
        with patch.object(r,"unit_value",return_value="211"):
            for addr,pid in (("0.0.0.0",211),("127.0.0.1",999)):
                with patch.object(r,"ss",return_value=f"LISTEN 0 42 {addr}:12345 *:* users:(pid={pid},fd=2)"):
                    with self.assertRaises(r.Stop):
                        r.check_stats_socket(12345)

    def test_pinned_key_mismatch_before_apt(self):
        def mock_cmd(*a,**kw):
            self.assertEqual(a[0],"curl")
            a[-1].write_bytes(b"wrong-key")
        with tempfile.TemporaryDirectory() as d,patch.object(r,"cmd",side_effect=mock_cmd):
            with self.assertRaisesRegex(r.Stop,"fingerprint_mismatch"):
                r.acquire(Path(d)/"test")

    def test_confirm_before_ssh(self):
        for op in cli.WRITE:
            with patch.object(cli,"transfer") as tx:
                self.assertFalse(cli.safe(args(),op)["ok"])
                tx.assert_not_called()

    def test_dual_validation(self):
        v6="2606:4700:4700::1111"
        data=json.dumps([{"addr_info":[{"family":"inet6","local":v6}]}])
        with patch.object(r,"cmd",return_value=data),patch.object(r,"sys_value",return_value="0"):
            r.check_dual(v6)
            for ip in ("::1","::ffff:127.0.0.1","2606:4700:4700::1001"):
                with self.assertRaises(r.Stop):
                    r.check_dual(ip)
        self.assertIsNone(cli.request(args(),"apply")["listen_v6"])
        self.assertEqual(cli.request(args("--listen-v6",v6),"apply")["listen_v6"],v6)

import base64
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs
import uuid

import yaml
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import ezvps
import profiles as pf
import remote as r

# All network calls are mocked. Public IPv4 needed for the parser only.
IP="93.184.216.34"


def args(*extra):
    return ezvps.parser().parse_args(["apply","--host",IP,*extra])


def client():
    return dict(pf.EXAMPLE,server=IP,uuid=str(uuid.uuid4()),short_id="0011223344556677")


def keypair():
    der=subprocess.check_output(["openssl","genpkey","-algorithm","X25519","-outform","DER"])
    spki=subprocess.check_output(["openssl","pkey","-inform","DER","-pubout","-outform","DER"],input=der)
    return tuple(base64.urlsafe_b64encode(x[-32:]).decode().rstrip("=") for x in (der,spki))


def decision(rows,d):
    for row in rows:
        k,v,*rest=row.split(",")
        if k=="MATCH":
            return v
        if (k=="DOMAIN" and d==v or k=="DOMAIN-SUFFIX" and (d==v or d.endswith("."+v))
            or k=="DOMAIN-KEYWORD" and v in d):
            return rest[0]


class Files(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d=Path(self.tmp.name)/"export"

    def test_two_formats_complete_equivalence(self):
        status=pf.generate([pf.EXAMPLE],self.d,demo=True)
        self.assertEqual(status["rules_per_client"],654)
        y=yaml.safe_load((self.d/"EzVps-Example.yaml").read_text())
        c=(self.d/"EzVps-Example.conf").read_text().split("[Rule]\n")[1].split("\n\n")[0]
        self.assertEqual(c.splitlines()[:-5],[i.replace("IP-CIDR6,","IP-CIDR,") for i in y["rules"][:-5]])
        self.assertFalse(y["allow-lan"] or y["tun"]["enable"] or y["ipv6"])
        self.assertEqual(y["mixed-port"],7897)
        self.assertNotIn("external-controller",y)
        self.assertFalse((self.d/"EzVps-Node.txt").exists())

    def test_domain_precedence(self):
        rows=pf.rules_for(IP)
        cases={"googleads.g.doubleclick.net":"REJECT","www.alipay.com":"DIRECT","github.com":"PROXY",
               "a.bilibili.com":"DIRECT","test.cn":"DIRECT","itunes.apple.com":"DIRECT",
               "apple-relay.apple.com":"PROXY","copilot.microsoft.com":"PROXY","www.microsoft.com":"DIRECT",
               "localhost":"DIRECT","m.wechat.com":"DIRECT","claude.ai":"PROXY","openai.com":"PROXY",
               "dns.alidns.com":"DIRECT","www.youtube.com":"PROXY","www.google.com":"PROXY",
               "api.ipify.org":"PROXY","unknown.example":"PROXY","fakeqq.com":"PROXY"}
        for domain,expected in cases.items():
            with self.subTest(domain=domain):
                self.assertEqual(decision(rows,domain),expected)
        self.assertEqual(len(set(rows)),len(rows))
        self.assertEqual(rows[-2:],["GEOIP,CN,DIRECT","MATCH,PROXY"])
        self.assertIn(f"IP-CIDR,{IP}/32,DIRECT,no-resolve",rows)
        for row in rows:
            if row.startswith("IP-CIDR"):
                ipaddress.ip_network(row.split(",")[1])

    def test_private_outputs_and_local_roundtrip(self):
        n=client()
        out=pf.generate([n],self.d)
        self.assertNotIn(n["uuid"],json.dumps(out))
        self.assertEqual(pf.validate_export(self.d/"EzVps.yaml"),n)
        uri=urlsplit((self.d/"EzVps-Node.txt").read_text().strip())
        self.assertEqual(uri.username,n["uuid"])
        self.assertEqual(parse_qs(uri.query)["sid"],[n["short_id"]])
        self.assertEqual(parse_qs(uri.query)["pbk"],[n["public_key"]])
        self.assertNotIn(n["uuid"],(self.d/"EzVps.conf").read_text())
        if os.name=="posix":
            self.assertEqual(self.d.stat().st_mode & 0o777,0o700)
            self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.d.iterdir()))
        with self.assertRaises(ValueError):
            pf.generate([n],self.d)

    def test_two_nodes_separated(self):
        n,m=client(),dict(client(),port=24443)
        pf.generate([n,m],self.d)
        self.assertEqual(pf.validate_export(self.d/"secondary/EzVps.yaml"),m)
        self.assertNotIn(m["uuid"],(self.d/"EzVps.yaml").read_text())

    def test_invalid_second_node_never_publishes_partial_bundle(self):
        with self.assertRaises(ValueError):
            pf.generate([client(),dict(client(),short_id="bad")],self.d)
        self.assertFalse(self.d.exists())

    def test_examples_cannot_be_used_as_production(self):
        with self.assertRaises(ValueError):
            pf.identity(pf.EXAMPLE)
        with self.assertRaises(ValueError):
            pf.identity(dict(client(),sni="example.org\nx: 10"))
        with self.assertRaises(ValueError):
            pf.identity(dict(client(),server="127.0.0.1"))

    def test_demo_offline_plan_read_only(self):
        a=args("--out",str(self.d))
        with patch.object(ezvps,"transfer",side_effect=AssertionError):
            self.assertTrue(ezvps.safe(a,"demo")["ok"])
        info={"ID":"ubuntu","VERSION_ID":"24.04","os_supported":True,"ufw_layout":"supported"}
        with patch.object(ezvps,"transfer",return_value=info) as tx:
            self.assertTrue(ezvps.safe(a,"plan")["ok"])
            tx.assert_called_once_with(a,"inspect")

    def test_fail_closed(self):
        with patch.object(ezvps,"transfer") as tx:
            self.assertFalse(ezvps.safe(args(),"apply")["ok"])
            self.assertFalse(ezvps.safe(args(),"rollback")["ok"])
            tx.assert_not_called()
        for extra in (["--secondary","443"],["--ssh-port","443"],["--user","a;id"],["--secondary","0"]):
            self.assertFalse(ezvps.safe(args(*extra),"plan")["ok"])
        ssh=ezvps.ssh_args(args("--user","debian"))
        self.assertIn("StrictHostKeyChecking=yes",ssh)
        self.assertIn("BatchMode=yes",ssh)
        self.assertEqual(ssh[-1],"sudo -n python3 -I -")

    def test_ssh_payload_framing_and_no_secrets_in_summary(self):
        n=client()
        def fake(command,**kw):
            self.assertNotIn(n["uuid"],str(command))
            compile(kw["input"],"remote","exec")
            return subprocess.CompletedProcess(command,0,json.dumps(
                {"ok":True,"result":{"nodes":[n],"status":"installed"}}).encode(),b"")
        with patch("ezvps.subprocess.run",side_effect=fake):
            doc=ezvps.safe(args("--confirm","--out",str(self.d)),"apply")
        self.assertTrue(doc["ok"])
        self.assertNotIn(n["uuid"],json.dumps(doc))
        self.assertTrue((self.d/"EzVps.yaml").exists())

    def test_ssh_failure_does_not_echo_stderr(self):
        p=subprocess.CompletedProcess([],255,b"",b"Permission denied secret42")
        with patch("ezvps.subprocess.run",return_value=p):
            self.assertNotIn("secret42",str(ezvps.safe(args(),"inspect")))


class Server(unittest.TestCase):
    def test_openssl_roundtrip(self):
        sk,pk=keypair()
        self.assertEqual(r.pubkey(sk),pk)

    def test_generator_and_managed_user_selection(self):
        sk,pk=keypair()
        cmd=r.cmd
        def fake(*a,**k):
            return f"PrivateKey: {sk}\nPublicKey: {pk}" if a[0]==r.BIN else cmd(*a,**k)
        with patch.object(r,"cmd",side_effect=fake):
            ins=r.inbound(443,"example.org")
        cfg={"inbounds":[ins]}
        n=r.node_from(cfg,443)
        self.assertEqual(n["public_key"],pk)
        self.assertNotIn(sk,str(n))
        ins["users"].append(dict(ins["users"][0],name="user2"))
        with self.assertRaises(r.Stop):
            r.node_from(cfg,443)
        self.assertEqual(r.node_from(cfg,443,"owner"),n)
        with self.assertRaises(r.Stop):
            r.node_from(cfg,24443)
        ins["tls"]["server_name"]="another.example"
        with self.assertRaises(r.Stop):
            r.node_from(cfg,443,"owner")

    def test_defaults_no_socks_no_wide_udp_reject(self):
        cfg=r.server_config([])
        self.assertEqual(cfg["outbounds"],[{"type":"direct","tag":"direct"}])
        self.assertNotIn("rule_set",cfg["route"])
        self.assertFalse(any(i.get("network")=="udp" for i in cfg["route"]["rules"]))

    def test_busy_port_stops_before_tls(self):
        info={"ID":"ubuntu","VERSION_ID":"24.04","ports_busy":{"443":True}}
        with patch.object(r,"inspect",return_value=info),patch.object(r,"tls_test") as tls:
            with self.assertRaisesRegex(r.Stop,"port_in_use"):
                r.preflight(ezvps.request(args(),"apply"))
            tls.assert_not_called()

    def test_ufw_rollback_only_owned_lines(self):
        rows="[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] 443/tcp ALLOW IN Anywhere # ezvps-a-443\n[ 3] 443/tcp (v6) ALLOW IN Anywhere # ezvps-a-443"
        with patch.object(r,"ufw_status",return_value="active"),patch.object(r,"cmd",return_value=rows) as cmd:
            r.close_rules({"id":"ezvps-a","ufw":[443]})
        self.assertEqual([c.args[-1] for c in cmd.call_args_list if "delete" in c.args],["3","2"])


class Transaction(unittest.TestCase):
    """No root or real daemon. Exercise actual staging, hashes and recovery with fake OS calls."""
    def setUp(self):
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        base=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root=base
        home=base/"core"
        for k,v in dict(BASE=home,STATE=home/"state.json",BIN=home/"sing-box",CONF=home/"config.json",
                        UNIT=base/"ezvps.service",TUNE=base/"tune.conf").items():
            stack.enter_context(patch.object(r,k,v))
        self.fail=False
        self.started=False
        self.sys={k:v for k,v in zip(r.SYS,("fq_codel","cubic"))}
        self.count=0
        def acquire(path):
            self.count+=1
            path.write_bytes(b"mock")
            return "1.14.4"
        def cmd(*a,**kw):
            if a[0]=="systemctl" and a[1]=="enable":
                if self.fail:
                    raise r.Stop("start_failed")
                self.started=True
            if a[0]=="systemctl" and a[1]=="stop":
                self.started=False
            if a[0]=="sysctl":
                key,val=a[-1].split("=")
                self.sys[key]=val
            return "enabled"
        fakes=dict(preflight=lambda req:{"tcp":dict(self.sys)},acquire=acquire,
                   unit_value=lambda u,p:str(r.UNIT) if p=="FragmentPath" else "",
                   owns_ports=lambda u,p:self.started, ss=lambda p:"",cmd=cmd,
                   sys_value=lambda k:self.sys[k],
                   inbound=lambda p,s:dict(port=p,sni=s,uuid=str(uuid.uuid4())),
                   node_from=lambda c,p,u: c["inbounds"][0])
        for k,v in fakes.items():
            stack.enter_context(patch.object(r,k,v))
        stack.enter_context(patch("remote.time.sleep"))
        # Exercise real sysctl persistence with simulated runtime writes.
        stack.enter_context(patch.object(r,"protect",side_effect=lambda st:r.configure_tcp(st)))
        self.req=ezvps.request(args("--confirm"),"apply")

    def test_success_reuse_and_restore(self):
        one=r.apply(self.req)
        two=r.apply(self.req)
        self.assertEqual(one["nodes"],two["nodes"])
        self.assertEqual(self.count,1)
        self.assertEqual(self.sys,r.SYS)
        with self.assertRaisesRegex(r.Stop,"plan_changed"):
            r.apply(dict(self.req,ports=[1443]))
        out=r.undo(r.state_read())
        self.assertFalse(self.started)
        self.assertTrue((Path(out["private_backup"])/"config.json").is_file())
        self.assertFalse(r.UNIT.exists() or r.TUNE.exists() or r.BASE.exists())
        self.assertEqual(list(self.sys.values()),["fq_codel","cubic"])

    def test_automatic_recovery(self):
        self.fail=True
        with self.assertRaisesRegex(r.Stop,"start_failed__rolled_back"):
            r.apply(self.req)
        self.assertFalse(r.UNIT.exists() or r.TUNE.exists() or r.BASE.exists())
        self.assertEqual(list(self.sys.values()),["fq_codel","cubic"])

    def test_drift_blocks_rollback(self):
        r.apply(self.req)
        r.CONF.write_text("{}")
        with self.assertRaisesRegex(r.Stop,"managed_files_changed"):
            r.undo(r.state_read())
        self.assertTrue(self.started)


if __name__=="__main__":
    unittest.main()

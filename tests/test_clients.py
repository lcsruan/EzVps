"""End-to-end private artifacts and localhost import tests, no public requests."""
import http.client
import json
import os
import re
import sys
import stat
from pathlib import Path
import tempfile
import threading
import time
import unittest
from urllib.parse import urlsplit,parse_qs

import yaml
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from test_core import client
import handoff as h
import profiles as pf
import ezvps as cli


def rows(conf):
    return conf.split("[Rule]\n")[1].split("\n\n")[0].strip().splitlines()


class Profiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.dest=Path(cls.temp.name)/"private"
        cls.n=client()
        cls.report=pf.generate([cls.n],cls.dest,ipv6_address="2606:4700:4700::1111")
        cls.doc=yaml.safe_load((cls.dest/"EzVps.yaml").read_text())
        cls.split=(cls.dest/"EzVps.conf").read_text()
        cls.sb=json.loads((cls.dest/"EzVps-sing-box.json").read_text())

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_z6_order_and_sources(self):
        tail=rows(self.split)[-5:]
        self.assertEqual(tail,[
            "RULE-SET,https://cdn.jsdelivr.net/gh/Loyalsoldier/surge-rules@release/reject.txt,REJECT",
            "RULE-SET,https://cdn.jsdelivr.net/gh/Loyalsoldier/surge-rules@release/proxy.txt,PROXY",
            "RULE-SET,https://cdn.jsdelivr.net/gh/Loyalsoldier/surge-rules@release/direct.txt,DIRECT",
            "GEOIP,CN,DIRECT","FINAL,PROXY"])
        self.assertEqual(self.doc["rules"][-5:],["RULE-SET,ez-reject,REJECT","RULE-SET,ez-proxy,PROXY",
                         "RULE-SET,ez-direct,DIRECT","RULE-SET,ez-cncidr,DIRECT","MATCH,PROXY"])
        self.assertFalse(any(x.startswith("GEOIP,") for x in self.doc["rules"]))
        self.assertEqual(self.doc["rule-providers"]["ez-cncidr"]["behavior"],"ipcidr")
        for ref,spec in self.doc["rule-providers"].items():
            self.assertEqual(spec["interval"],86400)
            self.assertTrue(spec["url"].startswith(pf.CDN+"clash-rules@release/"))
            self.assertIn("RULE-SET,"+ref+",","\n".join(self.doc["rules"]))

    def test_all_local_rules_equal_across_formats(self):
        expected=self.doc["rules"][:-5]
        self.assertEqual(len(expected),649)
        projected=[r.replace("IP-CIDR6,","IP-CIDR,") for r in expected]
        self.assertEqual(rows(self.split)[:-5],projected)
        for name,ref in (("Surge",expected),("Shadowrocket",projected)):
            data=(self.dest/f"EzVps-{name}.conf").read_text()
            self.assertIn("[Proxy]",data)
            self.assertIn(self.n["uuid"],data)
            self.assertIn(self.n["public_key"],data)
            self.assertIn(self.n["short_id"],data)
            self.assertEqual([r.replace(",EzVps-443",",PROXY") for r in rows(data)[:-5]],ref)
            self.assertEqual(rows(data)[-1],"FINAL,EzVps-443")
        keys={"ip_cidr":"IP-CIDR","domain_suffix":"DOMAIN-SUFFIX","domain_keyword":"DOMAIN-KEYWORD",
              "domain":"DOMAIN"}
        rebuilt=[]
        for item in self.sb["route"]["rules"]:
            if "rule_set" in item:
                continue
            policy=item.get("outbound","reject").upper()
            for field,typ in keys.items():
                for v in item.get(field,[]):
                    k="IP-CIDR6" if ":" in v else typ
                    rebuilt.append(f"{k},{v},{policy}"+(",no-resolve" if field=="ip_cidr" else ""))
        self.assertEqual(rebuilt,expected)
        self.assertEqual(self.sb["route"]["final"],"proxy")

    def test_identity_and_qr(self):
        outbound=self.sb["outbounds"][0]
        self.assertEqual(outbound["uuid"],self.n["uuid"])
        self.assertEqual(outbound["tls"]["reality"]["public_key"],self.n["public_key"])
        self.assertNotIn(self.n["uuid"],self.split)
        txt=(self.dest/"EzVps-v2rayN.txt").read_text()
        self.assertEqual(txt,(self.dest/"EzVps-Node.txt").read_text())
        self.assertEqual(urlsplit(txt).username,self.n["uuid"])
        img=(self.dest/"EzVps-QR.png").read_bytes()
        self.assertTrue(img.startswith(b"\x89PNG"))
        self.assertEqual(img,pf.qr_png(txt))
        self.assertNotIn(self.n["uuid"],str(self.report))
        self.assertNotIn("vless://",str(self.report))

    def test_v6_sync(self):
        dest=self.dest/"ipv6"
        addr="2606:4700:4700::1111"
        uri=urlsplit((dest/"EzVps-v2rayN.txt").read_text().strip())
        self.assertEqual(uri.hostname,addr)
        self.assertEqual(uri.port,443)
        doc=yaml.safe_load((dest/"EzVps.yaml").read_text())
        self.assertTrue(doc["ipv6"])
        self.assertEqual(doc["rules"][0],f"IP-CIDR6,{addr}/128,DIRECT,no-resolve")
        self.assertEqual(doc["proxies"][0]["server"],addr)
        self.assertIn(f"[{addr}], 443",(dest/"EzVps-Surge.conf").read_text())
        self.assertNotIn(addr,(self.dest/"EzVps.yaml").read_text())

    def test_no_remote_dependencies_on_offline_path(self):
        doc=yaml.safe_load((self.dest/"EzVps-Offline.yaml").read_text())
        self.assertNotIn("rule-providers",doc)
        self.assertFalse(any(r.startswith(("RULE-SET","GEOIP")) for r in doc["rules"]))
        self.assertEqual(doc["rules"][-1],"MATCH,PROXY")

    def test_handoff_rejects_other_yaml(self):
        p=self.dest/"other"
        p.mkdir(mode=0o700)
        f=p/"EzVps.yaml"
        pf.write_file(f,yaml.safe_dump(self.doc))
        a=cli.parser().parse_args(["install","--profile",str(f),"--confirm"])
        result=cli.safe(a,"install")
        self.assertFalse(result["ok"])
        self.assertNotIn(self.n["uuid"],str(result))
        self.assertNotIn(self.n["public_key"],str(result))


class TemporaryLink(unittest.TestCase):
    def test_single_download_host_and_head(self):
        data=b"private: fixture\n"
        with h.LocalDelivery(data,ttl=5) as s:
            self.assertEqual(s.server_address[0],"127.0.0.1")
            target=urlsplit(parse_qs(urlsplit(s.link()).query)["url"][0])
            self.assertEqual(target.path,s.key)
            worker=threading.Thread(target=s.wait,daemon=True)
            worker.start()
            def request(method,path,headers=None):
                conn=http.client.HTTPConnection(target.hostname,target.port,timeout=2)
                conn.request(method,path,headers=headers or {})
                response=conn.getresponse()
                body=response.read()
                conn.close()
                return response.status,body
            self.assertEqual(request("GET",target.path,{"Host":"wrong.invalid"})[0],404)
            self.assertEqual(request("GET","/bad")[0],404)
            self.assertEqual(request("GET",target.path,{"Origin":"https://example.org"})[0],404)
            self.assertEqual(request("HEAD",target.path),(200,b""))
            self.assertEqual(request("GET",target.path),(200,data))
            worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertTrue(s.used)
        with self.assertRaises(OSError):
            request("GET",target.path)

    def test_expired(self):
        with h.LocalDelivery(b"data",ttl=0) as s:
            s.wait()
            self.assertFalse(s.used)

    def test_file_mode_and_page_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"EzVps.yaml"
            f=Path(tmp)/"EzVps-Import-test.html"
            pf.write_file(p,"test: offline\n")
            th=threading.Thread(target=h.worker,args=(p,f),daemon=True)
            th.start()
            for _ in range(80):
                if f.exists() and f.stat().st_size:
                    break
                time.sleep(.02)
            body=f.read_text()
            self.assertNotIn("test: offline",body)
            self.assertNotIn("vless://",body)
            if os.name=="posix":
                self.assertEqual(stat.S_IMODE(f.stat().st_mode),0o600)
            href=re.search(r'href="([^"]+)"',body)[1]
            target=urlsplit(parse_qs(urlsplit(href).query)["url"][0])
            c=http.client.HTTPConnection(target.hostname,target.port,timeout=3)
            c.request("GET",target.path)
            self.assertEqual(c.getresponse().read(),p.read_bytes())
            c.close()
            th.join(2)
            self.assertFalse(f.exists())
            if os.name=="posix":
                p.chmod(0o644)
                with self.assertRaises(ValueError):
                    h.validate(p)

    def test_cannot_launch_without_confirmation(self):
        a=cli.parser().parse_args(["install","--profile","EzVps.yaml"])
        self.assertEqual(cli.safe(a,"install")["error"],"explicit_confirmation_required")

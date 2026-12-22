"""Byte-for-byte comparison with the accepted 0.3.0 archive, independent of its successor."""
from collections import Counter
from hashlib import sha256
from ipaddress import ip_network
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import ezvps as cli
import profiles as pf

# Baseline from the original 0.3.0 ZIP. Do not regenerate from current code.
POLICY_SHA256="5ae8aa406bf331470850cc7e213db7edbc9d78189e126866fdc1aa98968cd9ab"
EXPORTS={'EzVps-Example-Offline.yaml': '99661074cbb0e0b4fd86457c689f9331d6c03049ecdb159b1fc7ffb5c4e010a8',
 'EzVps-Example-QR.png': 'f8a6a842fc888efe95bcd6fd2284187fcc2d5714ab866778efd897177f36197d',
 'EzVps-Example-Shadowrocket.conf': '1afd51cb41359b78257000ac390c053d2955b8377d89dba27b109041f65de5de',
 'EzVps-Example-Surge.conf': '03998760003b739c7b7a18a80c0bb406de52dc3829fa6143c89998bba7e03403',
 'EzVps-Example-sing-box.json': 'd22a9fb3ce6a9c8250f46f064b93ede4ec096b404127459db1fb884d8d56cf55',
 'EzVps-Example-v2rayN.txt': '00a12496a1b04331e622c37127382e11542d928bbdc68a5210bc734d527e5d51',
 'EzVps-Example.conf': '625c5c32e53c3ba32f238c5104fbb86f1b5b0ea40f0e3318a1cda5dcdab1b96e',
 'EzVps-Example.yaml': '45713340fb1b45cba0429918ab2ac816005257e2b54decb68d03f3314e3f71d4'}

PUBLIC_KEYWORDS={"blogspot","google","facebook","youtube","twitter","instagram","gmail","pixiv","openaicom-api"}
PRIVATE=[ip_network(s) for s in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10",
                                  "127.0.0.0/8","169.254.0.0/16","fc00::/7","fe80::/10","::1/128")]
LABEL=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",re.I|re.ASCII)


def safe_row(row):
    parts=row.split(",")
    if len(parts) not in (3,4):
        return False
    kind,value,policy=parts[:3]
    if policy not in ("PROXY","DIRECT","REJECT"):
        return False
    if kind in ("IP-CIDR","IP-CIDR6"):
        if parts[3:]!=["no-resolve"] or "/" not in value:
            return False
        try:
            net=ip_network(value,strict=True)
        except ValueError:
            return False
        return (net.version==(4 if kind=="IP-CIDR" else 6)
                and net.is_global and not net.is_multicast and not net.is_reserved
                and net.prefixlen<net.max_prefixlen
                and all(not net.overlaps(p) for p in PRIVATE if p.version==net.version))
    if len(parts)!=3:
        return False
    if kind=="DOMAIN-KEYWORD":
        return value in PUBLIC_KEYWORDS
    if kind not in ("DOMAIN","DOMAIN-SUFFIX") or len(value)>253:
        return False
    labels=value.split(".")
    if len(labels)==1:
        return kind=="DOMAIN-SUFFIX" and value in {"cn","goog"}
    return (all(LABEL.fullmatch(s) for s in labels) and not labels[-1].isdigit()
            and labels[-1].lower() not in {"local","lan","internal","localhost","invalid","test","example"})


class Policy(unittest.TestCase):
    def test_default_inventory_and_order(self):
        self.assertEqual([p.name for p in pf.POLICY.glob("*.rules")],["default.rules"])
        data=(pf.POLICY/"default.rules").read_bytes()
        self.assertEqual(sha256(data).hexdigest(),POLICY_SHA256)
        rows=data.decode("ascii").splitlines()
        self.assertEqual(len(rows),631)
        self.assertEqual(Counter(x.split(",")[2] for x in rows),{"REJECT":15,"PROXY":288,"DIRECT":328})

    def test_only_public_rule_values(self):
        for i,row in enumerate((pf.POLICY/"default.rules").read_text().splitlines(),1):
            self.assertTrue(safe_row(row),f"unexpected rule at line {i}")

    def test_guard_rejects_local_ranges_and_personal_metadata(self):
        for cidr in ("10.0.0.0/8","172.16.0.0/12","192.168.1.0/24","100.64.0.0/10","0.0.0.0/0",
                     "127.0.0.1/32","fc00::/7","fd00::/64","fe80::/10","::1/128","::/0"):
            typ="IP-CIDR6" if ":" in cidr else "IP-CIDR"
            self.assertFalse(safe_row(f"{typ},{cidr},DIRECT,no-resolve"))
        for row in ("# my name","ACCOUNT,sam,PROXY","DOMAIN,user@host.invalid,PROXY",
                    "DOMAIN,192.168.0.1,DIRECT","DOMAIN-SUFFIX,example.org,PROXY,owner",
                    "DOMAIN,host.lan,DIRECT","DOMAIN-KEYWORD,personal-id,PROXY",
                    "DOMAIN,1234567890,DIRECT","DOMAIN,www.example.org/path,DIRECT"):
            self.assertFalse(safe_row(row))

    def test_cli_demo_and_bundled_examples_match_030_exactly(self):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/"demo"
            args=cli.parser().parse_args(["demo","--out",str(dest)])
            result=cli.safe(args,"demo")
            self.assertTrue(result["ok"])
            for folder in (dest,ROOT/"examples"):
                got={p.name:sha256(p.read_bytes()).hexdigest() for p in folder.iterdir() if p.is_file()}
                self.assertEqual(got,EXPORTS)

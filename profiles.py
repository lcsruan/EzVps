"""Local policy and private renderers. No client credentials go to a conversion service."""
import base64
import json
import io
import ipaddress
import os
from pathlib import Path
import re
import shutil
import tempfile
from urllib.parse import urlencode, quote
from uuid import UUID

import yaml

ROOT = Path(__file__).resolve().parent
POLICY = ROOT / "policy"
LAN = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
       "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
       "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]
DOH = ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"]
HOSTS = {"dns.alidns.com": "223.5.5.5", "doh.pub": "1.12.12.12"}
EXAMPLE = dict(server="192.0.2.42", port=443, sni="example.org",
               uuid="00000000-0000-4000-8000-000000000000",
               public_key=base64.urlsafe_b64encode(bytes(range(1,33))).decode().rstrip("="),
               short_id="0123456789abcdef")


def required(ok, message):
    if not ok:
        raise ValueError(message)


def port(p):
    required(type(p) is int and 1 <= p <= 65535, "invalid_port")
    return p


def domain(d):
    required(isinstance(d, str) and len(d) <= 253 and "." in d and
             all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
                 for part in d.split(".")) and not d.split(".")[-1].isdigit(), "invalid_domain")
    return d.lower()


def identity(node, demo=False):
    address=ipaddress.ip_address(node["server"])
    required(isinstance(node["server"],str) and "%" not in node["server"] and
             not getattr(address,"ipv4_mapped",None),"invalid_address")
    host = str(address)
    required((demo and host in (EXAMPLE["server"],"2001:db8::42")) or ipaddress.ip_address(host).is_global
             and not ipaddress.ip_address(host).is_multicast, "public_ip_required")
    uid = str(UUID(node["uuid"]))
    required(demo or uid not in (str(UUID(int=0)), EXAMPLE["uuid"]), "example_uuid_not_allowed")
    key = node["public_key"]
    required(re.fullmatch(r"[A-Za-z0-9_-]{43}", key) and len(base64.urlsafe_b64decode(key+"=")) == 32,
             "invalid_public_key")
    sid = node["short_id"]
    required(re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,8}", sid), "invalid_short_id")
    return dict(server=host, port=port(node["port"]), uuid=uid, public_key=key, short_id=sid,
                sni=domain(node["sni"]))


def validate_export(path):
    return read_export(path)[0]


def launch_export(path):
    import hashlib
    import handoff
    _, raw = read_export(path)
    return handoff.launch(path,hashlib.sha256(raw).hexdigest())


def read_export(path):
    """Validate just the single, private artifact used for same-device handoff."""
    import handoff
    path=Path(path).expanduser().absolute()
    handoff.validate(path)
    raw=path.read_bytes()
    body=raw.decode("utf-8")
    required(body.startswith("# EZVPS PRIVATE | "), "unsupported_profile")
    doc=yaml.safe_load(body)
    required(isinstance(doc,dict) and doc.get("allow-lan") is False
             and doc.get("bind-address")=="127.0.0.1" and doc.get("mode")=="rule"
             and doc.get("tun",{}).get("enable") is False
             and not any(k.startswith(("external-controller","listeners","proxy-providers"))
                         for k in doc),"unsupported_profile")
    nodes=doc["proxies"]
    required(isinstance(nodes,list) and len(nodes)==1,"unsupported_profile")
    n=nodes[0]
    required(n["type"]=="vless" and n["tls"] is True and n["flow"]=="xtls-rprx-vision","unsupported_profile")
    r=n["reality-opts"]
    return identity(dict(server=n["server"],port=n["port"],uuid=n["uuid"],
                         public_key=r["public-key"],short_id=r["short-id"],sni=n["servername"])),raw


def cidr(host):
    return host+("/128" if ":" in host else "/32")


def endpoint(host):
    return "["+host+"]" if ":" in host else host


def rules_for(host):
    result = []
    for net in [cidr(host)] + LAN:
        kind = "IP-CIDR6" if ":" in net else "IP-CIDR"
        result.append(f"{kind},{net},DIRECT,no-resolve")
    result += ["DOMAIN,localhost,DIRECT", "DOMAIN-SUFFIX,local,DIRECT",
               "DOMAIN-SUFFIX,lan,DIRECT", "DOMAIN,captive.apple.com,DIRECT",
               "DOMAIN,api.ipify.org,PROXY"]
    for row in (POLICY/"default.rules").read_text().splitlines():
        if not row or row.startswith("#"):
            continue
        k,v,a,*flags = row.split(",")
        required(a in ("DIRECT","PROXY","REJECT"),"invalid_action")
        if k in ("IP-CIDR","IP-CIDR6"):
            family = ipaddress.ip_network(v).version
            required(family == (6 if k.endswith("6") else 4) and flags == ["no-resolve"],"invalid_cidr")
        else:
            required(k in ("DOMAIN","DOMAIN-SUFFIX","DOMAIN-KEYWORD") and
                     re.fullmatch("[A-Za-z0-9.-]+",v) and not flags,"invalid_rule")
        result.append(row)
    result.extend(["GEOIP,CN,DIRECT","MATCH,PROXY"])
    return list(dict.fromkeys(result))


def make_config(n, rules, mixed_port, ipv6):
    proxy = {"name":"EzVps-"+str(n["port"]), "type":"vless", "server":n["server"], "port":n["port"],
             "uuid":n["uuid"], "network":"tcp", "flow":"xtls-rprx-vision", "tls":True, "udp":True,
             "servername":n["sni"], "packet-encoding":"xudp","client-fingerprint":"chrome",
             "skip-cert-verify":False, "reality-opts":{"public-key":n["public_key"],"short-id":n["short_id"]}}
    return {"mixed-port":port(mixed_port), "allow-lan":False, "bind-address":"127.0.0.1",
            "mode":"rule", "log-level":"warning","ipv6":ipv6, "unified-delay":True,
            "profile":{"store-selected":True,"store-fake-ip":True},
            "tun":{"enable":False,"stack":"mixed","auto-route":True,"auto-detect-interface":True,
                   "dns-hijack":["any:53"],"route-exclude-address":[cidr(n["server"])]+LAN[:6]},
            "hosts":dict(HOSTS,localhost="127.0.0.1"),
            "dns":{"enable":True, "ipv6":ipv6, "enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16",
                   "use-hosts":True, "respect-rules":False, "default-nameserver":list(HOSTS.values()),
                   "nameserver":DOH, "fake-ip-filter":["localhost","*.local","*.lan","*.localdomain",
                   "+.in-addr.arpa","+.ip6.arpa","captive.apple.com","+.msftconnecttest.com","+.msftncsi.com"]},
            "proxies":[proxy], "proxy-groups":[{"name":"PROXY","type":"select","proxies":[proxy["name"]]}],
            "rules":rules}


def shadow_conf(n, rules, ipv6):
    lines = ["[General]", "bypass-system = true",
             "skip-proxy = localhost, *.local, *.lan, captive.apple.com, "+", ".join(LAN[1:4]),
             "tun-excluded-routes = "+", ".join(([cidr(n["server"])] if n else [])+LAN[:8]),
             "dns-server = "+DOH[0], "fallback-dns-server = "+DOH[1],
             "ipv6 = "+str(ipv6).lower(), "prefer-ipv6 = false", "dns-direct-system = false",
             "dns-direct-fallback-proxy = false", "private-ip-answer = true",
             "udp-policy-not-supported-behaviour = REJECT", "block-quic = always-allow",
             "", "[Rule]"]
    lines += [r.replace("IP-CIDR6,","IP-CIDR,",1).replace("MATCH,","FINAL,",1) for r in rules]
    lines += ["","[Host]"] + [f"{k} = {v}" for k,v in HOSTS.items()]
    return "\n".join(lines)+"\n"


def link(n):
    query = urlencode({"encryption":"none","security":"reality","type":"tcp","sni":n["sni"],
                       "fp":"chrome","pbk":n["public_key"],"sid":n["short_id"],"flow":"xtls-rprx-vision"})
    return 'vless://{}@{}:{}?{}#{}\n'.format(n["uuid"], endpoint(n["server"]),n["port"],query,quote("EzVps-"+str(n["port"])))


def write_file(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(data if isinstance(data,bytes) else data.encode("utf-8"))


CDN="https://cdn.jsdelivr.net/gh/Loyalsoldier/"
SETS=(("reject","REJECT"),("proxy","PROXY"),("direct","DIRECT"))


def policy_rows(rows,offline,client):
    local=[r for r in rows if not r.startswith(("GEOIP,","MATCH,"))]
    if not offline:
        for name,action in SETS:
            source=("ez-"+name if client=="clash" else CDN+"surge-rules@release/"+name+".txt")
            local.append(f"RULE-SET,{source},{action}")
        local.append("RULE-SET,ez-cncidr,DIRECT" if client=="clash" else "GEOIP,CN,DIRECT")
    return local+[rows[-1]]


def clash_document(n,rows,mixed_port,ipv6,offline):
    doc=make_config(n,policy_rows(rows,offline,"clash"),mixed_port,ipv6)
    if not offline:
        sources={}
        for name in [item[0] for item in SETS]+["cncidr"]:
            sources["ez-"+name]={
                "type":"http","behavior":"ipcidr" if name=="cncidr" else "domain",
                "url":CDN+"clash-rules@release/"+name+".txt",
                "path":"./ruleset/ez-"+name+".yaml","interval":86400}
        doc["rule-providers"]=sources
    return doc


def inline_ini(n,rows,ipv6,*,surge=False):
    tag="EzVps-"+str(n["port"])
    host=endpoint(n["server"])
    proxy=f'{tag} = vless, {host}, {n["port"]}, '
    if surge:
        proxy+=(f'username={n["uuid"]}, flow=xtls-rprx-vision, sni={n["sni"]}, '
                f'reality-public-key={n["public_key"]}, reality-short-id={n["short_id"]}')
        head="[General]\nipv6 = "+str(ipv6).lower()+"\n"
    else:
        proxy+=(f'password={n["uuid"]}, tls=true, peer={n["sni"]}, xtls=2, '
                f'pbk={n["public_key"]}, sid={n["short_id"]}, udp-relay=true')
        head=shadow_conf(n,[],ipv6).split("[Rule]")[0]
    result=[head.rstrip(),"","[Proxy]",proxy,"","[Rule]"]
    for line in rows:
        parts=line.split(",")
        if parts[0]=="MATCH":
            parts[0]="FINAL"
        if not surge and parts[0]=="IP-CIDR6":
            parts[0]="IP-CIDR"
        policy=1 if parts[0]=="FINAL" else 2
        if parts[policy]=="PROXY":
            parts[policy]=tag
        result.append(",".join(parts))
    if not surge:
        result+=["","[Host]"]+[k+" = "+v for k,v in HOSTS.items()]
    return "\n".join(result)+"\n"


def sing_client(n,rows,mixed_port,offline):
    """Portable local-policy projection. Source-specific remote text lists are not SRS."""
    relay={"type":"vless","tag":"proxy","server":n["server"],"server_port":n["port"],
           "uuid":n["uuid"],"flow":"xtls-rprx-vision","packet_encoding":"xudp",
           "tls":{"enabled":True,"server_name":n["sni"],
                  "utls":{"enabled":True,"fingerprint":"chrome"},
                  "reality":{"enabled":True,"public_key":n["public_key"],"short_id":n["short_id"]}}}
    fields={"IP-CIDR":"ip_cidr","IP-CIDR6":"ip_cidr","DOMAIN":"domain",
            "DOMAIN-SUFFIX":"domain_suffix","DOMAIN-KEYWORD":"domain_keyword"}
    rules=[]
    route={"rules":rules,"final":rows[-1].split(",")[1].lower()}
    for line in rows[:-1]:
        kind,v,action,*rest=line.split(",")
        if kind=="GEOIP":
            if not offline:
                route["rule_set"]=[{"tag":"cn","type":"remote","format":"binary",
                                    "url":CDN+"geoip@release/srs/cn.srs","update_interval":"1d"}]
                rules.append({"rule_set":["cn"],"action":"route","outbound":"direct"})
            continue
        target={"action":"reject"} if action=="REJECT" else {"action":"route","outbound":action.lower()}
        field=fields[kind]
        if rules and field in rules[-1] and all(rules[-1].get(k)==v for k,v in target.items()):
            rules[-1][field].append(v)
        else:
            rules.append({field:[v],**target})
    return {"log":{"level":"warn"},"inbounds":[{"type":"mixed","listen":"127.0.0.1",
            "listen_port":port(mixed_port)}],"outbounds":[relay,{"type":"direct","tag":"direct"}],
            "route":route}


def qr_png(uri):
    from reportlab.graphics.barcode import qrencoder
    from PIL import Image
    qr=qrencoder.QRCode(None,qrencoder.QRErrorCorrectLevel.M)
    qr.addData(qrencoder.QR8bitByte(uri.strip()))
    qr.make()
    size=qr.getModuleCount()
    # Four-module quiet zone. Use integral pixels, no interpolation.
    grid=Image.new("L",(size+8,size+8),255)
    for y in range(size):
        for x in range(size):
            if qr.isDark(y,x):
                grid.putpixel((x+4,y+4),0)
    buf=io.BytesIO()
    grid.resize(((size+8)*8,)*2,Image.Resampling.NEAREST).save(buf,"PNG")
    return buf.getvalue()


def render(n,*,demo,mixed_port,ipv6,offline):
    rows=rules_for(n["server"])
    ip6=ipv6 or ":" in n["server"]
    srrows=policy_rows(rows,offline,"surge")
    doc=clash_document(n,rows,mixed_port,ip6,offline)
    header=("# EZVPS DEMO | Reserved address. Cannot connect.\n" if demo
            else "# EZVPS PRIVATE | Store only on trusted devices.\n")
    prefix="EzVps-Example" if demo else "EzVps"
    uri=link(n)
    def dump(doc):
        result=header+yaml.safe_dump(doc,sort_keys=False,width=120)
        required(yaml.safe_load(result)==doc,"yaml_roundtrip_failed")
        return result
    data={prefix+".yaml":dump(doc),prefix+".conf":header+shadow_conf(n,srrows,ip6),
          prefix+"-Shadowrocket.conf":header+inline_ini(n,srrows,ip6),
          prefix+"-Surge.conf":header+inline_ini(n,srrows,ip6,surge=True),
          prefix+"-sing-box.json":json.dumps(sing_client(n,rows,mixed_port,offline),
                                             indent=2,ensure_ascii=False)+"\n",
          prefix+"-v2rayN.txt":uri,prefix+"-QR.png":qr_png(uri)}
    if not offline:
        data[prefix+"-Offline.yaml"]=dump(clash_document(n,rows,mixed_port,ip6,True))
    if not demo:
        data["EzVps-Node.txt"]=uri
    return data,{"clash":len(doc["rules"]),"shadowrocket":len(srrows),"base":len(rows)}


def generate(nodes, out, *, demo=False, mixed_port=7897, ipv6=False,
             offline=False,ipv6_address=None):
    out=Path(out).expanduser().absolute()
    required(not os.path.lexists(out),"output_exists_choose_a_new_directory")
    out.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    tmp=Path(tempfile.mkdtemp(dir=out.parent,prefix=".ezvps-"))
    files=[]
    try:
        required(1<=len(nodes)<=2,"unexpected_node_count")
        for index,raw in enumerate(nodes):
            dest=tmp if index==0 else tmp/"secondary"
            for addr in [None]+([ipv6_address] if ipv6_address else []):
                directory=dest if not addr else dest/"ipv6"
                directory.mkdir(exist_ok=True,mode=0o700)
                n=identity(raw if not addr else dict(raw,server=addr),demo)
                data,counts=render(n,demo=demo,mixed_port=mixed_port,
                                   ipv6=ipv6,offline=offline)
                for name,body in data.items():
                    write_file(directory/name,body)
                    files.append(str((directory/name).relative_to(tmp)))
        required(not os.path.lexists(out),"output_already_exists")
        tmp.rename(out)
    except BaseException:
        shutil.rmtree(tmp,ignore_errors=True)
        raise
    return {"output":str(out),"files":files,"rules_per_client":counts["clash"],
            "current_rules":counts,"default":"PROXY",
            "client_import":"pending","end_to_end":"untested"}

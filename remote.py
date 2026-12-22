"""Runs over OpenSSH on the owner's VPS. Standard library only. Never log raw errors."""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import uuid

BASE = Path("/opt/ezvps")
BIN = BASE/"sing-box"
CONF = BASE/"config.json"
STATE = BASE/"state.json"
UNIT = Path("/etc/systemd/system/ezvps.service")
TUNE = Path("/etc/sysctl.d/91-ezvps.conf")
SYS = {"net.core.default_qdisc":"fq","net.ipv4.tcp_congestion_control":"bbr"}
FLOW = "xtls-rprx-vision"
# SagerNet APT signing key, pinned 2026-12-19 (fingerprint 2C31 7FBD 5D88 6B4E 89BA E8DA 6D91 5217 2A2B 2F0C).
SAGERNET_KEY_SHA256 = "803d5a2f09fe9d360008161aa2684e7f49a211d48a4116d0651b08bdd90bdea1"
UNIT_TEXT = """[Unit]
Description=EzVps private relay
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=4

[Service]
DynamicUser=yes
LoadCredential=config.json:/opt/ezvps/config.json
ExecStart=/opt/ezvps/sing-box run -c %d/config.json
WorkingDirectory=/opt/ezvps
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
UMask=0077
LimitNOFILE=65536
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
"""


class Stop(Exception):
    backup = None
    pending_packages = None


def need(ok, code):
    if not ok:
        raise Stop(code)


def cmd(*args, data=None, cwd=None, timeout=30, allow=False, binary=False):
    try:
        p = subprocess.run(list(map(str,args)), input=data if data is not None else b"",
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise Stop("missing_or_timed_out_"+Path(args[0]).name) from None
    if not allow:
        need(p.returncode == 0, "failed_"+Path(args[0]).name)
    return p.stdout if binary else p.stdout.decode(errors="replace").strip()


def write_new(path, data, mode=0o600):
    if isinstance(data,str):
        data=data.encode()
    with os.fdopen(os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY,mode),"wb") as f:
        f.write(data)
        os.fchmod(f.fileno(),mode)
        f.flush()
        os.fsync(f.fileno())


def publish_system_file(state, path, text):
    """Journal the intended inode before publishing a complete, synced file."""
    raw = text.encode()
    expected = hashlib.sha256(raw).hexdigest()
    tmp = path.with_name(".ezvps-" + secrets.token_hex(12))
    try:
        write_new(tmp, raw, 0o644)
        st = tmp.lstat()
        state["publishing"] = {"path":str(path), "digest":expected,
                               "dev":st.st_dev, "ino":st.st_ino}
        save_state(state)
        os.link(tmp, path)  # no overwrite
        sync_dir(path.parent)
        finish_publish(state)
    finally:
        tmp.unlink(missing_ok=True)


def finish_publish(state):
    intent = state.get("publishing")
    if not intent:
        return
    path = Path(intent["path"])
    need(path in (UNIT, JAIL, TUNE), "unrecognized_managed_path")
    if os.path.lexists(path):
        st = path.lstat()
        need(stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino)==(intent["dev"], intent["ino"])
             and digest(path)==intent["digest"], "managed_files_changed_review")
        state["hashes"][str(path)] = intent["digest"]
        state.setdefault("created_files",[]).append(str(path))
    del state["publishing"]
    save_state(state)


def remove_system_file(state, path):
    key = str(path)
    if state.get("removing") != key:
        need(not state.get("removing"), "managed_files_changed_review")
        state["removing"] = key
        save_state(state)
    if os.path.lexists(path):
        need(not path.is_symlink() and digest(path)==state["hashes"][key],
             "managed_files_changed_review")
        path.unlink()
    sync_dir(path.parent)
    if path == UNIT:
        cmd("systemctl","daemon-reload")
    del state["hashes"][key]
    del state["removing"]
    save_state(state)


def save_state(state):
    tmp = BASE/(".txn-"+secrets.token_hex(6))
    write_new(tmp,json.dumps(state))
    tmp.replace(STATE)
    sync_dir(BASE)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_file(path, *, secret=False):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and
         not (st.st_mode & (0o077 if secret else 0o022)), "check_owner_permissions_"+path.name)


def pubkey(secret):
    # OpenSSL X25519 via PKCS#8. Private bytes never appear in arguments.
    raw=base64.urlsafe_b64decode(secret+"="*(-len(secret)%4))
    need(len(raw)==32,"invalid_private_key")
    der=bytes.fromhex("302e020100300506032b656e04220420")+raw
    spki=cmd("openssl","pkey","-inform","DER","-pubout","-outform","DER",data=der,binary=True)
    need(len(spki)==44 and spki.startswith(bytes.fromhex("302a300506032b656e032100")),"invalid_public_key")
    return base64.urlsafe_b64encode(spki[-32:]).decode().rstrip("=")


def node_from(config, port, user=None):
    choices=[n for n in config["inbounds"] if n.get("type")=="vless" and n.get("listen_port")==port]
    need(len(choices)==1,"expected_one_vless_inbound_on_port")
    n=choices[0]
    users=[u for u in n["users"] if user is None or u.get("name")==user]
    need(len(users)==1,"select_one_existing_user_by_name")
    tls=n["tls"]
    r=tls["reality"]
    need(tls["enabled"] and r["enabled"] and users[0]["flow"]==FLOW and
         not n.get("transport") and not n.get("multiplex",{}).get("enabled")
         and isinstance(r["short_id"],list) and r["short_id"] and tls.get("server_name")
         and tls["server_name"]==r["handshake"]["server"], "unsupported_reality_layout")
    return dict(port=port, sni=tls["server_name"], short_id=r["short_id"][0],
                uuid=users[0]["uuid"], public_key=pubkey(r["private_key"]))


def inbound(port,sni):
    pair=cmd(BIN,"generate","reality-keypair")
    match=re.search(r"(?im)^PrivateKey:\s*([a-zA-Z0-9_-]{43})\s*$",pair)
    need(match and pubkey(match[1]) in pair, "keypair_generation_failed")
    return {"type":"vless","tag":f"ezvps-{port}","listen":"0.0.0.0","listen_port":port,
            "users":[{"name":"owner","uuid":str(uuid.uuid4()),"flow":FLOW}],
            "tls":{"enabled":True,"server_name":sni,"reality":{
                "enabled":True,"handshake":{"server":sni,"server_port":443},
                "private_key":match[1],"short_id":[secrets.token_hex(8)]}}}


def server_config(ins):
    rules=[{"ip_is_private":True,"action":"reject"},{"action":"resolve","server":"local"},
           {"ip_is_private":True,"action":"reject"}]
    return {"log":{"level":"warn","timestamp":True}, "inbounds":ins,
            "outbounds":[{"type":"direct","tag":"direct"}],
            "dns":{"servers":[{"type":"local","tag":"local"}],"cache_capacity":4096},
            "route":{"rules":rules,"final":"direct","default_domain_resolver":"local"}}


def acquire(dest):
    """Use only the stable SagerNet index, with a scoped key. Do not install distro services."""
    with tempfile.TemporaryDirectory(prefix="ezvps-apt-") as name:
        td=Path(name)
        td.chmod(0o755)
        key=td/"sagernet.asc"
        cmd("curl","-q","--proto","=https","--proto-redir","=https","--max-time","45",
            "-fsSL","https://sing-box.app/gpg.key","-o",key,timeout=55)
        need(hashlib.sha256(key.read_bytes()).hexdigest()==SAGERNET_KEY_SHA256,
             "sagernet_key_fingerprint_mismatch")
        key.chmod(0o644)
        src=td/"ezvps.sources"
        write_new(src, f"Types: deb\nURIs: https://deb.sagernet.org/\nSuites: *\nComponents: *\nSigned-By: {key}\n",0o644)
        (td/"lists").mkdir(mode=0o755)
        (td/"lists").chmod(0o755)
        apt=["apt-get","-o",f"Dir::Etc::sourcelist={src}","-o","Dir::Etc::sourceparts=-",
             "-o",f"Dir::State::lists={td}/lists","-o","Dir::Cache::pkgcache=",
             "-o","Dir::Cache::srcpkgcache=","-o","Acquire::AllowInsecureRepositories=false",
             "-o","APT::Get::AllowUnauthenticated=false","-o","Acquire::Retries=2"]
        cmd(*apt,"update",cwd=td,timeout=150)
        cmd(*apt,"download","sing-box",cwd=td,timeout=200)
        debs=list(td.glob("sing-box_*.deb"))
        need(len(debs)==1,"package_missing")
        cmd("dpkg-deb","-x",debs[0],td/"pkg")
        srcbin=td/"pkg/usr/bin/sing-box"
        check_file(srcbin)
        shutil.copyfile(srcbin,dest)
    dest.chmod(0o755)
    v=cmd(dest,"version").splitlines()[0]
    need(re.search(r"\b1\.(?:1[2-9]|[2-9][0-9])\.\d+\b",v),"need_sing_box_1_12_or_newer_1_x")
    return v[:100]


def tls_test(host):
    ctx=ssl.create_default_context()
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2","http/1.1"])
    try:
        with socket.create_connection((host,443),timeout=9) as conn:
            need(ipaddress.ip_address(conn.getpeername()[0]).is_global,"check_sni_address")
            with ctx.wrap_socket(conn, server_hostname=host) as s:
                need(s.version()=="TLSv1.3","check_tls13")
    except OSError:
        raise Stop("sni_tls13_or_certificate_failed") from None


def ss(port):
    return cmd("ss","-H","-lntp",f"sport = :{port}")


def unit_value(name, prop):
    return cmd("systemctl","show",name,"--property="+prop,"--value",allow=True)


def owns_ports(unit, ports):
    pid=unit_value(unit,"MainPID")
    return pid.isdigit() and int(pid)>0 and unit_value(unit,"ActiveState")=="active" and all(
        f"pid={pid}," in ss(p) for p in ports)


def ufw_status():
    if not shutil.which("ufw"):
        return "absent"
    status=cmd("ufw","status")
    need(status.startswith(("Status: active","Status: inactive")),"firewall_layout_unsupported")
    return "active" if status.startswith("Status: active") else "inactive"


def sys_value(k):
    return cmd("sysctl","-n",k,allow=True)


# The firewall, jail and kernel defaults form one installation transaction.
JAIL = Path("/etc/fail2ban/jail.d/zz-ezvps.local")
FW_FILES = (Path("/etc/default/ufw"),Path("/etc/ufw/ufw.conf"),
            Path("/etc/ufw/user.rules"),Path("/etc/ufw/user6.rules"))
F2B = "fail2ban.service"
JAIL_VALUES = {"maxretry":3,"findtime":600,"bantime":86400}
PACKAGES = ("ufw","fail2ban","python3-systemd")
APT_FLAGS = ("-o","APT::Get::AllowUnauthenticated=false","-o","Acquire::AllowInsecureRepositories=false",
             "-o","APT::Get::AutomaticRemove=false","--no-install-recommends")


def ssh_verified(port):
    # sudo can strip SSH_CONNECTION. In that case require an established socket
    # belonging to an sshd ancestor, not merely a listening port.
    if type(port) is not int or not 1 <= port <= 65535:
        return False
    listeners=ss(port)
    if not re.search(r'"(?:sshd|sshd-session|systemd)"',listeners):
        return False
    conn=os.environ.get("SSH_CONNECTION","").split()
    if conn:
        return len(conn)==4 and conn[-1]==str(port)
    rows=cmd("ss","-Hntp","state","established",f"sport = :{port}")
    pid=os.getppid()
    for _ in range(16):
        if pid<=1:
            break
        if re.search(r'"sshd(?:-session)?",pid='+str(pid)+',',rows):
            return True
        try:
            pid=int(re.search(r"^PPid:\s+(\d+)",Path(f"/proc/{pid}/status").read_text(),re.M)[1])
        except (OSError,TypeError,ValueError):
            return False
    return False


def protection_preflight(req,info):
    need(req["ports"][0]==443 and len(req["ports"]) in (1,2) and
         all(type(p) is int and 1<=p<=65535 for p in req["ports"]) and
         len(set([req["ssh_port"],*req["ports"]]))==len(req["ports"])+1,"invalid_ports")
    need(not info.get("has_user_rules"),"existing_firewall_rules")
    need(not info.get("fail2ban_blocked"),"fail2ban_check_failed")
    need(info["ssh_verified"],"ssh_port_not_verified")
    need(not info["firewall_conflicts"],"firewall_conflict")
    need(not os.path.lexists(JAIL),"protection_file_conflict")
    if info["ufw"]!="absent" and "ufw_layout" not in info:
        firewall_layout()
    need(info["fail2ban"] in ("absent","inactive","active"),"fail2ban_check_failed")
    # The three-state display must not turn a failed or transitioning unit
    # into a deployable one. Preserve the prior preflight check.
    if info["fail2ban"]=="inactive":
        need(unit_value(F2B,"ActiveState")=="inactive","fail2ban_check_failed")


def package_status(name):
    return cmd("dpkg-query","-W","-f="+"${db:Status-Status}",name,allow=True)


def fail2ban_status():
    # systemd also returns "inactive" for a unit that was never installed.
    status=package_status("fail2ban")
    if status in ("","not-installed","config-files"):
        return "absent"
    need(status=="installed","package_conflict")
    return "active" if unit_value(F2B,"ActiveState")=="active" else "inactive"


def install_tools(state):
    missing=[]
    for pkg in PACKAGES:
        status=package_status(pkg)
        need(status in ("installed","","not-installed"),"package_conflict")
        if status!="installed":
            missing.append(pkg)
    if not missing:
        return
    for pkg in ("ufw","fail2ban"):
        if pkg in missing:
            need(not os.path.lexists("/etc/"+pkg),"package_conflict")
    cmd("apt-get",*APT_FLAGS,"update",timeout=180)
    args=(*APT_FLAGS,"--no-remove","--no-upgrade","install",*missing)
    plan=cmd("apt-get","--simulate",*args,timeout=90)
    new=re.findall(r"^Inst ([a-z0-9+.:_-]+) ",plan,re.M)
    need(set(missing)<=set(new) and not re.search(r"^(?:Remv |Purg |Inst \S+ \[)",plan,re.M)
         and all(package_status(p) in ("","not-installed") for p in new),"package_conflict")
    state["planned_packages"]=new
    save_state(state)
    output=cmd("apt-get","-y",*args,timeout=300)
    # A concurrent installation can make apt exit 0 without installing a package.
    selected=set(re.findall(r"^Selecting previously unselected package ([a-z0-9+.:_-]+)\.\r?$",
                            output,re.M))
    def installed_here(name):
        return name in selected or (":" not in name and
            sum(pkg.split(":")[0]==name for pkg in selected)==1)
    need(len(selected)==len(new) and all(installed_here(name) for name in new),
         "package_ownership_unknown")
    need(all(package_status(p)=="installed" for p in new),"package_conflict")
    state["new_packages"]=state.pop("planned_packages")
    save_state(state)


def remove_tools(state):
    # No autoremove. Do not remove a package that would pull out other software.
    if state.get("planned_packages"):
        # An interrupted apt invocation cannot establish ownership.
        need(all(package_status(p) in ("","not-installed") for p in state["planned_packages"]),
             "package_ownership_unknown")
    names=[p for p in state.get("new_packages",[]) if package_status(p) not in ("","not-installed")]
    if not names:
        return
    need(all(re.fullmatch(r"[a-z0-9][a-z0-9+.:-]*",p) for p in names),"package_conflict")
    args=(*APT_FLAGS,"purge",*names)
    plan=cmd("apt-get","--simulate",*args,timeout=90)
    affected=set(re.findall(r"^(?:Purg|Remv) (\S+)",plan,re.M))
    need(affected==set(names) and not re.search(r"^Inst ",plan,re.M),"package_conflict")
    cmd("apt-get","-y",*args,timeout=240)
    need(all(package_status(p) in ("","not-installed") for p in names),"package_conflict")


def empty_rules(data):
    """Normalize a working copy. The backup is always the untouched source bytes."""
    error="firewall_layout_unsupported"
    begin,end,commit=b"### RULES ###",b"### END RULES ###",b"COMMIT"
    lines=data.splitlines(keepends=True)
    tokens=[line.strip() for line in lines]
    need(tokens.count(begin)==tokens.count(commit)==tokens.count(b"*filter")==1 and
         tokens.count(end)<=1 and data.count(begin)==1 and data.count(end)==tokens.count(end),error)
    start,stop=tokens.index(begin),tokens.index(commit)
    need(tokens.index(b"*filter")<start<stop and
         all(not t or t.startswith(b"#") for t in tokens[stop+1:]),error)
    need(not any(t.startswith(b"-") for t in tokens[:start]),error)
    if end in tokens:
        last=tokens.index(end)
        need(start<last<stop,error)
        tail=last+1
    else:
        # UFW 0.36.2 ships virgin user files without END. IPv4 has built-in
        # limit chains here. Never discard unmarked input/forward/custom rules.
        tail=start+1
    for t in tokens[tail:stop]:
        if end in tokens:
            need(not re.match(rb"-A\s+ufw6?-user-(?:input|forward)\s",t),error)
        else:
            need(not t or t.startswith(b"#") or
                 re.fullmatch(rb"-A ufw6?-user-limit(?:-accept)?\s+.+",t),error)
    return b"".join(lines[:start+1])+b"\n"+end+b"\n"+b"".join(lines[tail:])


def firewall_boot():
    boot=unit_value("ufw.service","UnitFileState")
    need(boot in ("enabled","disabled"),"firewall_layout_unsupported")
    return boot


def has_user_rules():
    for f in FW_FILES[2:]:
        data = f.read_bytes()
        empty_rules(data)
        block = data.split(b"### RULES ###",1)[1]
        if b"### END RULES ###" in block:
            block = block.split(b"### END RULES ###",1)[0]
            if any(line.strip() and not line.strip().startswith(b"#") for line in block.splitlines()):
                return True
        if b"### tuple ###" in block:
            return True
    return False


def firewall_layout():
    firewall_boot()
    for f in FW_FILES:
        need(f.is_file() and not f.is_symlink() and not f.parent.is_symlink(),
             "firewall_layout_unsupported")
        check_file(f)
    need(re.search(r'(?m)^IPV6=["\x27]?yes["\x27]?\s*$',FW_FILES[0].read_text()),
         "firewall_layout_unsupported")
    for f in FW_FILES[2:]:
        empty_rules(f.read_bytes())
    # Refuse custom before/after chains or hooks. They can bypass user rules.
    changed=cmd("dpkg","--verify","ufw")
    need(not re.search(r"/etc/ufw/(?:before|after)",changed),"firewall_conflict")


def replace_file(path,data,mode,gid):
    tmp=path.with_name(".ezvps-"+secrets.token_hex(8))
    try:
        write_new(tmp,data,mode)
        os.chown(tmp,-1,gid)
        os.replace(tmp,path)
        sync_dir(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def firewall_backup(state):
    firewall_layout()
    folder=BASE/"ufw-original"
    folder.mkdir(mode=0o700)
    boot=firewall_boot()
    info={"before":ufw_status(),"boot":boot,"files":[]}
    need(info["before"] in ("active","inactive"),"firewall_layout_unsupported")
    for f in FW_FILES:
        st=f.stat()
        saved=folder/f.name
        write_new(saved,f.read_bytes())
        info["files"].append({"mode":stat.S_IMODE(st.st_mode),"gid":st.st_gid,"digest":digest(saved)})
    sync_dir(folder)
    need(not has_user_rules(),"existing_firewall_rules")
    info["working"]=[f["digest"] for f in info["files"]]
    state["firewall"]=info
    save_state(state)


def check_firewall_files(state):
    fw=state.get("firewall")
    if not fw:
        return
    folder=BASE/"ufw-original"
    need(folder.is_dir() and not folder.is_symlink() and len(fw["files"])==len(FW_FILES),
         "backup_changed_review")
    for i,f in enumerate(FW_FILES):
        saved=folder/f.name
        need(saved.is_file() and not saved.is_symlink() and digest(saved)==fw["files"][i]["digest"],
             "backup_changed_review")
        need(f.is_file() and not f.is_symlink() and not f.parent.is_symlink(),"firewall_changed_review")
        check_file(f)
        expected = fw.get("working", fw.get("applied"))
        need(expected and len(expected)==len(FW_FILES) and digest(f)==expected[i],
             "firewall_changed_review")
    if "applied" in fw and not fw.get("restoring"):
        need(ufw_status()=="active" and unit_value("ufw.service","UnitFileState")=="enabled",
             "firewall_changed_review")


def verify_firewall(ports):
    status=cmd("ufw","status","verbose")
    need(status.startswith("Status: active") and "deny (incoming)" in status,"firewall_check_failed")
    expected={(str(p),v6) for p in ports for v6 in (False,True)}
    found=[]
    for line in status.splitlines():
        if not re.search(r"\b(?:IN|FWD)\b",line):
            continue
        m=re.match(r"^(\d+)/tcp(\s+\(v6\))?\s+ALLOW IN\s+Anywhere(?: \(v6\))?\s*$",line)
        need(m,"firewall_check_failed")
        found.append((m[1],bool(m[2])))
    need(len(found)==len(expected) and set(found)==expected,"firewall_check_failed")


def firewall_step(state, indices, action, *args):
    """Never adopt other files' edits or the results of a failed command."""
    check_firewall_files(state)
    fw = state["firewall"]
    action(*args)
    for i in indices:
        current = digest(FW_FILES[i])
        if action is replace_file:
            need(current==hashlib.sha256(args[1]).hexdigest(),"firewall_changed_review")
        fw["working"][i] = current
    check_firewall_files(state)
    save_state(state)


def configure_firewall(state):
    ports=[state["spec"]["ssh_port"],*state["spec"]["ports"]]
    firewall_backup(state)
    fw=state["firewall"]
    for i in (2,3):
        f,meta = FW_FILES[i],fw["files"][i]
        firewall_step(state,(i,),replace_file,f,empty_rules(f.read_bytes()),meta["mode"],meta["gid"])
    for p in ports:
        firewall_step(state,(2,3),cmd,"ufw","allow",f"{p}/tcp")
    for direction in ("incoming","routed"):
        firewall_step(state,(0,),cmd,"ufw","default","deny",direction)
    if fw["boot"]=="disabled":
        cmd("systemctl","enable","ufw.service")
    firewall_step(state,(1,),cmd,"ufw","--force","enable")
    cmd("ufw","reload")
    need(unit_value("ufw.service","UnitFileState")=="enabled","firewall_check_failed")
    verify_firewall(ports)
    check_firewall_files(state)
    fw["applied"]=list(fw["working"])
    save_state(state)


def restore_firewall(state):
    fw=state.get("firewall")
    if not fw:
        return
    check_firewall_files(state)
    if "working" not in fw:  # completed 0.3.2 installation
        fw["working"]=list(fw["applied"])
    fw["restoring"]=True
    save_state(state)
    if fw["before"]=="inactive":
        firewall_step(state,(1,),cmd,"ufw","--force","disable")
    for i,(f,meta) in enumerate(zip(FW_FILES,fw["files"])):
        saved = (BASE/"ufw-original"/f.name).read_bytes()
        firewall_step(state,(i,),replace_file,f,saved,meta["mode"],meta["gid"])
    if fw["before"]=="active":
        if ufw_status()!="active":
            firewall_step(state,(1,),cmd,"ufw","--force","enable")
        cmd("ufw","reload")
    need(ufw_status()==fw["before"] and all(digest(f)==m["digest"] for f,m in zip(FW_FILES,fw["files"])),
         "firewall_restore_failed")
    if fw["boot"]=="disabled":
        cmd("systemctl","disable","ufw.service")
        need(unit_value("ufw.service","UnitFileState")=="disabled","firewall_restore_failed")
    del state["firewall"]
    save_state(state)


def jail_text(port):
    need(type(port) is int and 1<=port<=65535,"invalid_ports")
    return (f"[sshd]\nenabled = true\nbackend = systemd\nport = {port}\n"+
            "".join(f"{k} = {v}\n" for k,v in JAIL_VALUES.items()))


def configure_jail(state):
    need(JAIL.parent.is_dir() and not JAIL.parent.is_symlink() and not os.path.lexists(JAIL),
         "protection_file_conflict")
    active=unit_value(F2B,"ActiveState")
    enabled=unit_value(F2B,"UnitFileState")
    need(active in ("active","inactive","failed") and enabled in ("enabled","disabled"),
         "fail2ban_check_failed")
    state["jail"]={"active":active=="active","enabled":enabled=="enabled"}
    save_state(state)
    publish_system_file(state,JAIL,jail_text(state["spec"]["ssh_port"]))
    cmd("fail2ban-client","-t")
    cmd("systemctl","enable",F2B)
    cmd("systemctl","restart",F2B,timeout=60)
    for _ in range(30):
        if "pong" in cmd("fail2ban-client","ping",allow=True).lower():
            break
        time.sleep(.3)
    cmd("fail2ban-client","status","sshd")
    need(unit_value(F2B,"ActiveState")=="active" and unit_value(F2B,"UnitFileState")=="enabled" and
         all(cmd("fail2ban-client","get","sshd",k)==str(v) for k,v in JAIL_VALUES.items()),
         "fail2ban_check_failed")


def restore_jail(state):
    old=state.get("jail")
    if not old:
        return
    if str(JAIL) in state["hashes"]:
        cmd("systemctl","stop",F2B,timeout=60)
        remove_system_file(state,JAIL)
    if "fail2ban" not in state.get("new_packages",[]):
        cmd("systemctl","enable" if old["enabled"] else "disable",F2B)
        if old["active"]:
            cmd("systemctl","restart",F2B,timeout=60)
        need(unit_value(F2B,"ActiveState")==("active" if old["active"] else "inactive") and
             unit_value(F2B,"UnitFileState")==("enabled" if old["enabled"] else "disabled"),
             "jail_restore_failed")
    del state["jail"]
    save_state(state)


def restore_tcp(state):
    if "bbr" not in state:
        return
    for k,old in reversed(list(state["bbr"].items())):
        need(k in SYS and sys_value(k) in (old,SYS[k]),"kernel_settings_changed_review")
        if sys_value(k)!=old:
            cmd("sysctl","-q","-w",k+"="+old)
            need(sys_value(k)==old,"kernel_restore_failed")
    if str(TUNE) in state["hashes"]:
        remove_system_file(state,TUNE)
    del state["bbr"]
    save_state(state)


def configure_tcp(state):
    old={k:sys_value(k) for k in SYS}
    if os.path.lexists(TUNE):
        return "skipped_existing_file"
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]+",v) for v in old.values()):
        return "skipped_unsupported"
    state["bbr"]=old
    save_state(state)
    try:
        # tcp_set_default_congestion_control can request an already installed
        # module. The current list of registered algorithms is not a veto.
        # Write the algorithm first, read back both values, never run modprobe.
        for k,v in reversed(list(SYS.items())):
            if old[k]!=v:
                cmd("sysctl","-q","-w",k+"="+v)
            need(sys_value(k)==v,"kernel_setting_not_applied")
    except Stop:
        restore_tcp(state)
        return "skipped_unsupported"
    publish_system_file(state,TUNE,"".join(f"{k} = {v}\n" for k,v in SYS.items()))
    return "enabled"


def protect(state):
    os.environ.update(DEBIAN_FRONTEND="noninteractive",NEEDRESTART_MODE="l")
    install_tools(state)
    need(ssh_verified(state["spec"]["ssh_port"]),"ssh_port_not_verified")
    configure_firewall(state)
    configure_jail(state)
    state["protection"]={"ufw_tcp":[state["spec"]["ssh_port"],*state["spec"]["ports"]],
                         "sshd":dict(JAIL_VALUES),"bbr_fq":configure_tcp(state)}
    save_state(state)


SUPPORTED_OS={("ubuntu","24.04"),("debian","12"),("debian","13")}
OS_RELEASE=Path("/etc/os-release")


def system_info():
    try:
        pairs=dict(x.split("=",1) for x in OS_RELEASE.read_text(errors="replace").splitlines() if "=" in x)
    except OSError:
        pairs={}
    info={}
    for field,pattern in (("ID",r"[a-z0-9][a-z0-9_-]{0,31}"),("VERSION_ID",r"[0-9][0-9.]{0,15}")):
        value=pairs.get(field,"").strip().strip('"').strip("'")
        info[field]=value if re.fullmatch(pattern,value) else "unknown"
    info["os_supported"]=(info["ID"],info["VERSION_ID"]) in SUPPORTED_OS
    return info


def review_revision():
    """Pin a review to one installation and one pending change."""
    if not STATE.is_file():
        return "absent" if not os.path.lexists(BASE) else "unknown"
    state_read()
    journal = BASE/".change"
    parts = [digest(STATE)]
    if os.path.lexists(journal):
        need(journal.is_dir() and not journal.is_symlink(), "foreign_state")
        check_file(journal/"manifest", secret=True)
        parts.append(digest(journal/"manifest"))
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


def check_revision(req):
    if "review_revision" in req:
        expected = req["review_revision"]
        need(expected and expected!="unknown" and expected==review_revision(),
             "stale_review")
        need((req["op"]=="apply") == (expected=="absent"), "stale_review")


def inspect(req):
    info=system_info()
    if not info["os_supported"]:
        return dict(info,ufw_layout="not_checked",error="unsupported_os",ok=False)
    try:
        info["ufw"]=ufw_status()
        if info["ufw"]=="absent":
            info["ufw_layout"]="pending_install"
        else:
            firewall_layout()
            info["ufw_layout"]="supported"
            info["has_user_rules"]=has_user_rules()
    except (OSError,Stop) as exc:
        code="firewall_conflict" if str(exc)=="firewall_conflict" else "firewall_layout_unsupported"
        info.update(ufw_layout="unsupported",error=code,ok=False)
    mem=dict(re.findall(r"^(MemTotal|MemAvailable|SwapTotal):\s+(\d+)",Path("/proc/meminfo").read_text(),re.M))
    phase="none"
    if STATE.is_file():
        try:
            phase=state_read().get("phase")
            if phase not in ("installing","ready","retiring","retired"):
                phase="unknown"
        except (Stop,OSError,ValueError,AttributeError):
            phase="unreadable"
    try:
        info["revision"]=review_revision()
    except (OSError,Stop,ValueError,AttributeError):
        info["revision"]="unknown"
    info.update(phase=phase,pending_change=(BASE/".change").exists(),memory_mib={k:int(v)//1024 for k,v in mem.items()},
                disk_free_mib=shutil.disk_usage("/").free//1048576,
                time_synced=cmd("timedatectl","show","-p","NTPSynchronized","--value",allow=True) if shutil.which("timedatectl") else "unknown",
                tcp={k:sys_value(k) for k in SYS},
                ipv6_disabled=sys_value("net.ipv6.conf.all.disable_ipv6"),
                bbr_available="bbr" in sys_value("net.ipv4.tcp_available_congestion_control").split(),
                fail2ban=fail2ban_status(),
                sing_box=unit_value("sing-box.service","ActiveState"),
                managed=STATE.is_file(), ezvps=unit_value(UNIT.name,"ActiveState"),
                existing_layout=os.path.lexists("/etc/sing-box"), ports_busy={str(p):bool(ss(p)) if shutil.which("ss") else None for p in req["ports"]},
                ssh_verified=ssh_verified(req["ssh_port"]) if shutil.which("ss") else False,
                firewall_conflicts=[u for u in ("firewalld","nftables","netfilter-persistent","docker")
                                    if unit_value(u+".service","ActiveState") in ("active","activating")],
                missing=[s for s in ("ss","openssl","systemctl","sysctl","apt-get","dpkg-query","dpkg","dpkg-deb","curl")
                         if not shutil.which(s)])
    info["fail2ban_blocked"] = (package_status("fail2ban")=="config-files" or
                                (info["fail2ban"]=="inactive" and unit_value(F2B,"ActiveState")!="inactive"))
    return info


def require_clean(state):
    check_firewall_files(state)
    for key, expected in state["hashes"].items():
        path=Path(key)
        need(path in (TUNE,UNIT,CONF,BIN,JAIL),
             "unrecognized_managed_path")
        if (key == state.get("removing") and path in (UNIT,JAIL,TUNE)
                and state.get("phase")=="retiring" and not os.path.lexists(path)):
            continue
        need(path.is_file() and not path.is_symlink() and digest(path)==expected, "managed_files_changed_review")
    need(not unit_value(UNIT.name,"DropInPaths"),"unit_overrides_review")
    if str(UNIT) in state["hashes"]:
        need(unit_value(UNIT.name, "FragmentPath") in ("",str(UNIT)), "unit_source_changed")
    if "bbr" in state:
        for k,old in state["bbr"].items():
            need(k in SYS and sys_value(k) in {old,SYS[k]}, "kernel_settings_changed_review")


def state_read():
    need(BASE.is_dir() and not BASE.is_symlink() and BASE.stat().st_uid==os.geteuid() and
         not BASE.stat().st_mode & 0o022 and STATE.is_file(),"no_managed_install")
    check_file(STATE,secret=True)
    state=json.loads(STATE.read_text())
    need(state.get("owner")=="ezvps-v1","foreign_state")
    return state


def close_rules(state):
    if not state.get("ufw"):
        return
    need(ufw_status()=="active","ufw_changed_review")
    for p in state["ufw"]:
        marker=state["id"]+"-"+str(p)
        lines=cmd("ufw","status","numbered").splitlines()
        matching=[line for line in lines if line.strip().endswith("# "+marker)]
        for line in reversed(matching):
            m=re.match(r"\[\s*(\d+)\]\s+(\d+)/tcp\s",line)
            need(m and int(m[2])==p,"ufw_marker_changed_review")
            cmd("ufw","--force","delete",m[1])


def backup_size(root):
    """Linux disk usage including directories, counting each inode once."""
    pending=[root]
    seen=set()
    total=0
    while pending:
        path=pending.pop()
        info=path.lstat()
        inode=(info.st_dev,info.st_ino)
        if inode in seen:
            continue
        seen.add(inode)
        total+=info.st_blocks*512
        if stat.S_ISDIR(info.st_mode):
            pending.extend(path.iterdir())
    for scale,unit in ((10**12,"TB"),(10**9,"GB"),(10**6,"MB"),(1000,"KB")):
        if total>=scale:
            number=f"{total/scale:.1f}".removesuffix(".0")
            return f"{number} {unit}"
    return f"{total} B"


def undo(state):
    finish_publish(state)
    require_clean(state)
    state["phase"]="retiring"
    save_state(state)
    if str(UNIT) in state["hashes"]:
        if state.get("removing") != str(UNIT):
            cmd("systemctl","daemon-reload")
            need(unit_value(UNIT.name,"FragmentPath")==str(UNIT), "unit_source_changed")
            cmd("systemctl","stop",UNIT.name)
            cmd("systemctl","disable",UNIT.name)
        remove_system_file(state,UNIT)
    restore_jail(state)
    restore_firewall(state)
    close_rules(state)  # Only v0.2 installations have individually marked firewall entries.
    restore_tcp(state)
    remove_tools(state)
    need(not any(os.path.lexists(Path(k)) for k in state.get("created_files",[])),
         "managed_files_changed_review")
    state["phase"]="retired"
    save_state(state)
    dest=BASE.parent/("ezvps-retired-"+secrets.token_hex(8))
    BASE.chmod(0o700)
    BASE.rename(dest)
    result={"status":"rolled_back","private_backup":str(dest),
            "backup_note":"这是撤回前的私有备份，确认不再需要后可手动删除整个目录。",
            "cloud_firewall":"review_only_rules_added_in_console","ssh_access":"review_added_key_in_console"}
    # Rollback is complete. A reporting failure must not trigger a retry.
    try:
        result["backup_size"]=backup_size(dest)
    except Exception:
        pass
    return result


def preflight(req):
    info=inspect(req)
    need((info["ID"],info["VERSION_ID"]) in SUPPORTED_OS,"unsupported_os")
    if info.get("error"):
        raise Stop(info["error"])
    need(not any(info["ports_busy"].values()),"port_in_use_no_changes")
    need(not info["existing_layout"] and info["sing_box"] not in ("active","activating") and
         not os.path.lexists(BASE) and not os.path.lexists(UNIT)
         and unit_value(UNIT.name,"LoadState")=="not-found", "existing_service_detected")
    need(info["disk_free_mib"]>=300,"need_300MiB_free")
    need(not info["missing"],"check_missing_utilities")
    protection_preflight(req,info)
    need(info["time_synced"]!="no", "synchronize_server_clock_first")
    if req.get("listen_v6"):
        check_dual(req["listen_v6"])
    if req.get("stats_port"):
        can_enable_stats(req["stats_port"],req["ports"])
    tls_test(req["sni"])
    return info


def exports(req):
    need(not (BASE/".change").exists(),"recover_pending_change")
    st=state_read()
    need(st["phase"]=="ready","incomplete_install_review_or_rollback")
    require_clean(st)
    check_file(CONF,secret=True)
    ports=st["spec"]["ports"]
    need(owns_ports(UNIT.name,ports),"managed_service_unhealthy")
    config=json.loads(CONF.read_text())
    items=[node_from(config,p,req.get("account") or "owner") for p in ports]
    protection=dict(st.get("protection",{"status":"older_install_not_assessed"}))
    status="managed_healthy"
    if "sshd" in protection:
        jail_ok = (unit_value(F2B,"ActiveState")=="active" and
                   unit_value(F2B,"UnitFileState")=="enabled" and
                   all(cmd("fail2ban-client","get","sshd",k,allow=True)==str(v)
                       for k,v in JAIL_VALUES.items()))
        if not jail_ok:
            protection.pop("sshd")
            protection["sshd_status"]="not_verified"
            status="protection_changed"
        if protection["bbr_fq"]=="enabled" and any(sys_value(k)!=v for k,v in SYS.items()):
            protection["bbr_fq"]="changed"
            status="protection_changed"
        verify_firewall(protection["ufw_tcp"])
    return {"ipv6_address":st["spec"].get("listen_v6"),"status":status,
            "listeners":ports,"nodes":items,"egress":"vps",
            "protection":protection}


def apply(req):
    spec={k:req[k] for k in ("ports","sni","ssh_port")}
    if req.get("listen_v6"):
        spec["listen_v6"]=req["listen_v6"]
    if req.get("stats_port"):
        spec["stats_port"]=req["stats_port"]
    if STATE.exists():
        prior=state_read()
        need(prior["spec"]==spec and prior.get("stats_port")==req.get("stats_port"),"plan_changed_no_overwrite")
        return exports(req)
    preflight(req)
    state={"owner":"ezvps-v1","id":"ezvps-"+secrets.token_hex(5),"spec":spec,"phase":"installing",
           "hashes":{}}
    BASE.mkdir(mode=0o755)
    BASE.chmod(0o755)
    def record(path):
        state["hashes"][str(path)]=digest(path)
        save_state(state)
    try:
        save_state(state)
        state["version"]=acquire(BIN)
        record(BIN)
        ins=[inbound(p,req["sni"]) for p in req["ports"]]
        if req.get("listen_v6"):
            for entry in ins:
                entry["listen"]="::"
        config=server_config(ins)
        state["users"]=["owner"]
        if req.get("stats_port"):
            state["stats_port"]=req["stats_port"]
            configure_stats(config,state["stats_port"],state["users"])
        write_new(CONF,json.dumps(config,indent=2)+"\n")
        record(CONF)
        cmd(BIN,"check","-c",CONF, cwd=BASE)
        need(not any(ss(p) for p in req["ports"]), "late_port_collision")
        protect(state)
        publish_system_file(state,UNIT,UNIT_TEXT)
        cmd("systemctl","daemon-reload")
        need(unit_value(UNIT.name,"FragmentPath")==str(UNIT) and
             not unit_value(UNIT.name,"DropInPaths"), "effective_unit_mismatch")
        cmd("systemctl","enable","--now",UNIT.name,timeout=60)
        for _ in range(20):
            if owns_ports(UNIT.name,req["ports"]):
                break
            time.sleep(0.5)
        time.sleep(1)
        need(owns_ports(UNIT.name,req["ports"]), "startup_or_socket_owner_failed")
        check_listeners(state)
        need(cmd("systemctl","is-enabled",UNIT.name)=="enabled","enable_failed")
        state["phase"]="ready"
        save_state(state)
        result=exports(req)
        need(result["status"]=="managed_healthy","fail2ban_check_failed")
        return {**result, "version":state["version"],"status":"installed",
                "cloud_firewall":"check_in_provider_console"}
    except BaseException as exc:
        code=str(exc) if isinstance(exc,Stop) else "installation_interrupted"
        try:
            backup = undo(state)
        except BaseException:
            failure = Stop(code+"__rollback_incomplete_inspect_before_retry")
            if state.get("planned_packages"):
                failure.pending_packages=state["planned_packages"]
            raise failure from None
        failure = Stop(code+"__rolled_back")
        failure.backup = backup
        raise failure from None


def probe(req):
    """Check the server-side TLS endpoint using a short-lived, authenticated loopback HTTP client."""
    import http.client
    r=exports(req)
    binary=BIN
    verified=[]
    for n in r["nodes"]:
        token=secrets.token_hex(16)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        doc={"inbounds":[{"type":"http","listen":"127.0.0.1","listen_port":port,
                          "users":[{"username":"test","password":token}]}],
             "outbounds":[{"type":"vless","server":"127.0.0.1","server_port":n["port"],
                          "uuid":n["uuid"],"flow":FLOW,"tls":{"enabled":True,"server_name":n["sni"],
                          "utls":{"enabled":True,"fingerprint":"chrome"},
                          "reality":{"enabled":True,"public_key":n["public_key"],"short_id":n["short_id"]}}}]}
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"test.json"
            write_new(f,json.dumps(doc))
            cmd(binary,"check","-c",f,cwd=d)
            proc=subprocess.Popen([str(binary),"run","-c",str(f)],cwd=d,stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                for _ in range(35):
                    if proc.poll() is not None or f"pid={proc.pid}," in ss(port):
                        break
                    time.sleep(0.1)
                need(proc.poll() is None and f"pid={proc.pid}," in ss(port),"probe_start_failed")
                conn=http.client.HTTPSConnection("127.0.0.1",port,timeout=15,context=ssl.create_default_context())
                auth=base64.b64encode(("test:"+token).encode()).decode()
                conn.set_tunnel("example.org",443,headers={"Proxy-Authorization":"Basic "+auth})
                try:
                    conn.request("GET","/",headers={"Host":"example.org","Connection":"close"})
                    need(200<=conn.getresponse().status<400,"unexpected_probe_response")
                finally:
                    conn.close()
                verified.append(n["port"])
            except (OSError,http.client.HTTPException):
                raise Stop("loopback_handshake_or_https_failed") from None
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    return {"status":"server_loopback_https_passed","ports":verified,"external_path":"untested"}


def dispatch(req):
    import fcntl
    os.environ.update({"LC_ALL":"C","PATH":"/usr/sbin:/usr/bin:/sbin:/bin"})
    os.umask(0o077)
    need(os.geteuid()==0,"root_or_sudo_n_required")
    need(Path("/run/systemd/system").is_dir(), "need_systemd")
    op=req["op"]
    readonly=op in ("list-users","usage","inspect")
    need(readonly or (op in ("export","probe","verify","apply","rollback","add-user","revoke-user","upgrade","recover",
                             "enable-stats","disable-stats") and req.get("confirm") is True),
         "confirmation_required")
    # Directory lock also works for read-only queries. /opt exists on supported systems.
    import contextlib
    @contextlib.contextmanager
    def deployment_lock():
        fd=os.open("/opt",os.O_RDONLY|os.O_DIRECTORY)
        try:
            yield fd
        finally:
            os.close(fd)
    with deployment_lock() as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise Stop("another_install_running") from None
        if op=="inspect":
            return inspect(req)
        check_revision(req)
        if op=="verify":
            return reference_address()
        if op=="recover":
            state_read()
            return recover_change()
        need(not (BASE/".change").exists(),"recover_pending_change")
        if op=="apply":
            return apply(req)
        if op=="export":
            return exports(req)
        if op=="probe":
            return probe(req)
        if op=="list-users":
            st,cfg,names=managed()
            return {"users":names,"protected":["owner"],"stats":bool(st.get("stats_port"))}
        if op=="usage":
            return usage()
        if op=="upgrade":
            return upgrade()
        if op=="rollback":
            return undo(state_read())
        return config_change(req)


def main(req):
    try:
        result=dispatch(req)
        print(json.dumps({"ok":True,"result":result}))
    except Stop as exc:
        reply={"ok":False,"error":str(exc)}
        if exc.backup:
            reply["rollback"]=exc.backup
        if exc.pending_packages:
            reply["pending_packages"]=exc.pending_packages
        if str(exc)=="unsupported_os":
            reply["system"]=system_info()
        print(json.dumps(reply))
    except BaseException:
        print(json.dumps({"ok":False,"error":"remote_check_failed_review_layout"}))
def reference_address():
    raw=cmd("curl","-q","-4","--noproxy","*","--max-time","15","--fail","--silent",
            "https://api.ipify.org")
    return {"ipv4":str(ipaddress.IPv4Address(raw))}
# All functions in this file travel to the target in the same SSH stdin packet.
def valid_name(value):
    need(isinstance(value,str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,31}",value),
         "invalid_member_name")
    return value


def members(config):
    lists=[]
    for entry in config["inbounds"]:
        names=[valid_name(user["name"]) for user in entry["users"]]
        need("owner" in names and len(names)==len(set(names)), "invalid_user_inventory")
        lists.append(names)
    need(lists and all(names==lists[0] for names in lists),"inconsistent_user_inventory")
    return lists[0]


def managed():
    st=state_read()
    need(not (BASE/".change").exists(),"recover_pending_change")
    need(st["phase"]=="ready","incomplete_install_review_or_rollback")
    need(all(str(p) in st["hashes"] for p in (BIN,UNIT,CONF)), "incomplete_inventory")
    require_clean(st)
    check_file(CONF,secret=True)
    cfg=json.loads(CONF.read_text())
    names=members(cfg)
    need(st.get("users",names)==names,"inconsistent_user_inventory")
    need([i["listen_port"] for i in cfg["inbounds"]]==st["spec"]["ports"],"managed_port_mismatch")
    return st,cfg,names


def check_dual(address):
    ip=ipaddress.IPv6Address(address)
    need(ip.is_global and not ip.is_multicast and not ip.ipv4_mapped and not ip.scope_id,
         "invalid_public_ipv6")
    need(sys_value("net.ipv6.bindv6only")=="0" and sys_value("net.ipv6.conf.all.disable_ipv6")=="0",
         "dual_stack_unavailable")
    items=json.loads(cmd("ip","-j","-6","address","show","scope","global"))
    need(any(ip==ipaddress.ip_address(x["local"]) for row in items for x in row["addr_info"]
             if x.get("family")=="inet6" and not x.get("tentative")), "ipv6_not_assigned")


def check_listeners(st):
    ports=st["spec"]["ports"]
    need(owns_ports(UNIT.name,ports), "managed_service_unhealthy")
    if st["spec"].get("listen_v6"):
        for p in ports:
            for host in ("127.0.0.1","::1"):
                try:
                    with socket.create_connection((host,p),timeout=2):
                        pass
                except OSError:
                    raise Stop("dual_stack_listener_failed") from None
    if st.get("stats_port"):
        check_stats_socket(st["stats_port"])


def restart_checked(st):
    cmd("systemctl","restart",UNIT.name,timeout=60)
    for _ in range(24):
        try:
            check_listeners(st)
            break
        except Stop:
            time.sleep(.4)
    time.sleep(.6)
    check_listeners(st)


def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def recover_change():
    """Only revert a journal whose old and candidate hashes match this installation."""
    journal=BASE/".change"
    need(journal.is_dir() and not journal.is_symlink(),"no_pending_change")
    check_file(journal/"manifest",secret=True)
    manifest=json.loads((journal/"manifest").read_text())
    st=json.loads((journal/"old-state").read_text())
    need(st["id"]==state_read()["id"] and st["owner"]=="ezvps-v1", "foreign_state")
    old_state = manifest.get("old_state")
    need(old_state, "legacy_journal_review")
    need(digest(journal/"old-state")==old_state and
         digest(STATE) in (old_state,manifest["new_state"]), "managed_files_changed_review")
    target=BIN if manifest["binary"] else CONF
    old_hash=st["hashes"][str(target)]
    need(digest(journal/"old")==old_hash and digest(target) in (old_hash,manifest["candidate"]),
         "managed_files_changed_review")
    # Never restart with an unrecognized unit or a second externally edited file.
    current=dict(st,hashes=dict(st["hashes"]))
    current["hashes"][str(target)]=digest(target)
    require_clean(current)
    if digest(target)!=old_hash:
        restore=journal/("restore-"+secrets.token_hex(4))
        os.link(journal/"old",restore)
        os.replace(restore,target)
    if manifest["binary"]:
        previous = BASE/"sing-box.previous"
        if os.path.lexists(previous) and previous.samefile(journal/"old") and not previous.is_symlink():
            if st.get("previous_digest"):
                prior=journal/"prior"
                need(digest(prior)==st["previous_digest"], "managed_files_changed_review")
                os.replace(prior,previous)
            else:
                previous.unlink()
    save_state(st)
    sync_dir(BASE)
    cmd("systemctl","reset-failed",UNIT.name,allow=True)
    restart_checked(st)
    retire_journal(journal)
    return {"status":"previous_service_restored"}


def retire_journal(path):
    done=BASE/(".done-"+secrets.token_hex(8))
    os.rename(path,done)
    sync_dir(BASE)
    shutil.rmtree(done,ignore_errors=True)


def install_change(st,candidate,*,binary=False):
    """Validate first. Hard-link a private recovery copy on the same filesystem."""
    target=BIN if binary else CONF
    if binary:
        cmd(candidate,"check","-c",CONF,cwd=BASE)
    else:
        cmd(BIN,"check","-c",candidate,cwd=BASE)
    original=state_read()
    require_clean(original)
    previous=BASE/"sing-box.previous"
    def check_previous():
        if os.path.lexists(previous):
            need(previous.is_file() and not previous.is_symlink() and
                 digest(previous)==original.get("previous_digest"),"managed_files_changed_review")
        else:
            need(not original.get("previous_digest"),"managed_files_changed_review")
    if binary:
        check_previous()
        st["previous_digest"]=original["hashes"][str(BIN)]
    marker=BASE/".change"
    with tempfile.TemporaryDirectory(dir=BASE,prefix=".prepare-") as temp:
        stage=Path(temp)/"backup"
        stage.mkdir(mode=0o700)
        os.link(target,stage/"old")
        os.link(STATE,stage/"old-state")
        new_hash=digest(candidate)
        if binary and original.get("previous_digest"):
            os.link(previous,stage/"prior")
        st["hashes"][str(target)]=new_hash
        write_new(stage/"manifest",json.dumps({"binary":binary,"candidate":new_hash,
            "old_state":digest(STATE),"new_state":hashlib.sha256(json.dumps(st).encode()).hexdigest(),
            "change_id":secrets.token_hex(16)}))
        sync_dir(stage)
        stage.rename(marker)
        sync_dir(BASE)
    try:
        os.replace(candidate,target)
        save_state(st)
        sync_dir(BASE)
        restart_checked(st)
        if binary:
            # Keep one known-good binary after a successful upgrade, inside the owned tree.
            tmp=marker/"previous"
            os.link(marker/"old",tmp)
            check_previous()
            if original.get("previous_digest"):
                os.replace(tmp,previous)
            else:
                os.link(tmp,previous)
            sync_dir(BASE)
    except BaseException:
        try:
            recover_change()
        except BaseException:
            raise Stop("change_incomplete_use_recover") from None
        raise Stop("change_failed_previous_restored") from None
    retire_journal(marker)


def edit_member(cfg,op,name):
    names=members(cfg)
    need(op in ("add-user","revoke-user"), "unknown_change")
    name=valid_name(name)
    need(name!="owner","owner_is_protected")
    if op=="add-user":
        need(name not in names,"member_already_exists")
        for entry in cfg["inbounds"]:
            entry["users"].append({"name":name,"uuid":str(uuid.uuid4()),"flow":FLOW})
    else:
        need(name in names,"member_not_found")
        for entry in cfg["inbounds"]:
            entry["users"]=[u for u in entry["users"] if u["name"]!=name]
    return name


def config_change(req):
    st,cfg,names=managed()
    check_listeners(st)
    op=req["op"]
    if op in ("add-user","revoke-user"):
        name=edit_member(cfg,op,req.get("member"))
    elif op=="enable-stats":
        need(not st.get("stats_port"),"stats_already_enabled")
        st["stats_port"]=req["stats_port"]
        st["spec"]["stats_port"]=req["stats_port"]
        can_enable_stats(st["stats_port"],st["spec"]["ports"])
    elif op=="disable-stats":
        need(st.get("stats_port"),"stats_not_enabled")
        st.pop("stats_port")
        st["spec"].pop("stats_port",None)
        cfg.get("experimental",{}).pop("v2ray_api",None)
        if not cfg.get("experimental"):
            cfg.pop("experimental",None)
    else:
        raise Stop("unknown_change")
    st["users"]=members(cfg)
    if st.get("stats_port"):
        configure_stats(cfg,st["stats_port"],st["users"])
    if op=="add-user":
        # Refuse unsupported layouts before a new user becomes active.
        for p in st["spec"]["ports"]:
            node_from(cfg,p,name)
    with tempfile.TemporaryDirectory(dir=BASE,prefix=".edit-") as temp:
        candidate=Path(temp)/"config.json"
        write_new(candidate,json.dumps(cfg,indent=2)+"\n")
        install_change(st,candidate)
    if op=="add-user":
        try:
            result=exports(dict(req,account=name))
            if result["status"]=="managed_healthy":
                result["status"]="member_added"
            return {**result,"member":name}
        except Exception:
            raise Stop("server_changed_export_again") from None
    return {"status":{"revoke-user":"member_revoked","enable-stats":"stats_enabled",
                      "disable-stats":"stats_disabled"}[op],"users":st["users"]}


def version_tuple(text):
    v=re.search(r"\b(1)\.(\d+)\.(\d+)(?:\s|$)",text)
    need(v,"unknown_or_prerelease_version")
    return tuple(map(int,v.groups()))


def upgrade():
    st,cfg,names=managed()
    check_listeners(st)
    old=cmd(BIN,"version").splitlines()[0]
    need(shutil.disk_usage(BASE).free>300*1048576,"need_300MiB_free")
    with tempfile.TemporaryDirectory(dir=BASE,prefix=".upgrade-") as temp:
        new=Path(temp)/"sing-box"
        version=acquire(new)
        need(version_tuple(version)>=version_tuple(old),"downgrade_refused")
        if digest(new)==digest(BIN):
            return {"status":"already_current","version":old}
        st.update(version=version,users=names)
        install_change(st,new,binary=True)
    return {"status":"upgraded","before":old,"version":version,"backup":str(BASE/"sing-box.previous")}


def configure_stats(cfg,p,names):
    cfg.setdefault("experimental",{})["v2ray_api"]={
        "listen":f"127.0.0.1:{p}","stats":{"enabled":True,"users":list(names)}}


def can_enable_stats(p,ports):
    need(type(p) is int and 1024<=p<=65535 and p not in ports and not ss(p),
         "stats_port_unavailable")
    need("HTTP2" in cmd("curl","-q","--version"),"need_http2_curl")


def check_stats_socket(p):
    lines=ss(p).splitlines()
    pid=unit_value(UNIT.name,"MainPID")
    need(len(lines)==1 and len(lines[0].split())>=4 and lines[0].split()[3]==f"127.0.0.1:{p}"
         and pid.isdigit() and int(pid)>0 and f"pid={pid}," in lines[0],"stats_listener_not_private")


def pb_fields(payload):
    """Read protobuf varint and length-delimited fields for QueryStatsResponse only."""
    i=0
    def number():
        nonlocal i
        result=0
        for shift in range(0,70,7):
            need(i<len(payload),"stats_malformed")
            b=payload[i]
            i+=1
            result|=(b & 127)<<shift
            if b<128:
                return result
        raise Stop("stats_malformed")
    while i<len(payload):
        tag=number()
        wire=tag&7
        need(tag>=8 and wire in (0,2),"stats_malformed")
        if wire==0:
            v=number()
        else:
            size=number()
            need(i+size<=len(payload),"stats_malformed")
            v=payload[i:i+size]
            i+=size
        yield tag>>3,v


def decode_stats(data,names):
    need(len(data)>=5 and data[0]==0 and int.from_bytes(data[1:5],"big")==len(data)-5,
         "stats_malformed")
    table={name:{"name":name,"up_bytes":0,"down_bytes":0} for name in names}
    for tag,record in pb_fields(data[5:]):
        if tag!=1:
            continue
        need(isinstance(record,bytes),"stats_malformed")
        kv=dict(pb_fields(record))
        key=kv.get(1,b"").decode("utf-8")
        match=re.fullmatch(r"user>>>([a-z][a-z0-9_-]{0,31})>>>traffic>>>(up|down)link",key)
        if match and match[1] in table:
            n=kv.get(2,0)
            need(type(n) is int and 0<=n<2**63,"stats_malformed")
            table[match[1]][match[2]+"_bytes"]+=n
    return list(table.values())


def fetch_stats(p):
    # Empty request asks for all counters with reset=false. Never send data to a proxy.
    url=f"http://127.0.0.1:{p}/v2ray.core.app.stats.command.StatsService/QueryStats"
    with tempfile.TemporaryDirectory() as d:
        headers=Path(d)/"grpc.headers"
        out=cmd("curl","-q","-fsS","--noproxy","*","--http2-prior-knowledge",
                "--max-time","6","--max-filesize","2097152","-D",headers,
                "-H","Content-Type: application/grpc","-H","TE: trailers",
                "--data-binary","@-",url,data=b"\0"*5,binary=True)
        need(re.search(rb"(?im)^grpc-status:[ \t]*0[ \t]*\r?$",headers.read_bytes()),
             "stats_rpc_failed")
        return out


def usage():
    st,cfg,names=managed()
    p=st.get("stats_port")
    need(p,"stats_not_enabled")
    check_listeners(st)
    pid=unit_value(UNIT.name,"MainPID")
    rows=decode_stats(fetch_stats(p),names)
    since=unit_value(UNIT.name,"ActiveEnterTimestamp")
    need(unit_value(UNIT.name,"MainPID")==pid,"stats_restarted_retry")
    return {"status":"current_process","since":since,"users":rows}

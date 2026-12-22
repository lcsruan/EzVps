#!/usr/bin/env python3
"""EzVps v0.3.3 | Agent CLI and single-target MCP entry point."""
import argparse
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

import profiles as pf
import replies

ROOT=Path(__file__).resolve().parent
WRITE=("apply","rollback","add-user","revoke-user","upgrade","enable-stats","disable-stats","recover")
CONSENT=WRITE+("probe","verify","export")
OPS=("demo","plan","inspect","export","probe","verify","serve","list-users","usage","install")+WRITE
EXPORT=("demo","apply","export","add-user")


def account(args,op):
    value=args.name if args.command in ("add-user","revoke-user") else args.account
    if args.account is not None:
        check(re.fullmatch(r"[a-z][a-z0-9_-]{0,31}",args.account),"invalid_member_name")
    if op in ("add-user","revoke-user"):
        check(value and re.fullmatch(r"[a-z][a-z0-9_-]{0,31}",value),"invalid_member_name")
        check(value!="owner","owner_is_protected")
    return value


class PublicError(Exception):
    """Safe, fixed user-facing error codes."""


def check(ok, code):
    if not ok:
        raise PublicError(code)


def request(args, op):
    check(args.host, "provide_host_ipv4")
    try:
        ip=ipaddress.IPv4Address(args.host)
    except ValueError:
        raise PublicError("target_public_ipv4_required") from None
    check(ip.is_global and not ip.is_multicast,"target_public_ipv4_required")
    check(re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}",args.user),"invalid_ssh_user")
    pf.port(args.ssh_port)
    ports=[443]
    if args.secondary is not None:
        ports.append(pf.port(args.secondary))
    check(args.ssh_port not in ports and len(set(ports))==len(ports),"ports_must_be_different")
    v6=None
    if args.listen_v6:
        try:
            v6=ipaddress.IPv6Address(args.listen_v6)
        except ValueError:
            raise PublicError("invalid_public_ipv6") from None
        check(v6.is_global and not v6.is_multicast and not v6.scope_id and not v6.ipv4_mapped,"invalid_public_ipv6")
    stats=args.stats or op=="enable-stats"
    if stats:
        check(1024<=args.stats_port<=65535 and args.stats_port not in [args.ssh_port]+ports,
              "stats_port_unavailable")
    req=dict(op=op, ports=ports, ssh_port=args.ssh_port, member=account(args,op),
                listen_v6=str(v6) if v6 else None, stats_port=args.stats_port if stats else None,
                sni=pf.domain(args.sni), account=args.account, confirm=args.confirm)
    if getattr(args,"review_revision",None) is not None:
        req["review_revision"]=args.review_revision
    return req


def os_hint(info):
    raw_id=str(info.get("ID",""))
    raw_version=str(info.get("VERSION_ID",""))
    name={"ubuntu":"Ubuntu","debian":"Debian"}.get(raw_id)
    if not name:
        name=raw_id if re.fullmatch(r"[a-z][a-z0-9_-]{0,31}",raw_id) and raw_id!="unknown" else "未识别的系统"
    version=raw_version if re.fullmatch(r"[0-9][0-9.]{0,15}",raw_version) else "版本未知"
    return (f"当前系统为 {name} {version}。请在服务商的「创建实例 → 系统 / 镜像」选择 Ubuntu 24.04 LTS，"
            "也可选 Debian 12 或 13。已有数据或用途不明时，请保留原机，另开新机。"
            "重装会清空系统盘，只有确认是空白机并单独授权后才能继续。")


LOGIN_PROTECTION={
    "absent":"登录保护将在部署时安装。",
    "inactive":"登录保护已安装，当前未运行。",
    "active":"登录保护正在运行。",
}


def assessment(data):
    """Turn inspection failures into a blocking, actionable CLI/MCP result."""
    if data.get("fail2ban") in LOGIN_PROTECTION:
        data=dict(data,fail2ban_summary=LOGIN_PROTECTION[data["fail2ban"]])
    if data.get("fail2ban_blocked"):
        data=dict(data,fail2ban_summary="登录保护有残留配置或服务异常，请先核查，暂停安装。")
    if data.get("os_supported") is False:
        return dict(data,ok=False,error="unsupported_os",message=os_hint(data),next="check_image")
    if data.get("error") or data.get("ufw_layout")=="unsupported":
        code=data.get("error") or "firewall_layout_unsupported"
        return dict(data,ok=False,error=code,message=hint(code),next="review_before_apply")
    check(data.get("os_supported") is True and data.get("ufw_layout") in ("supported","pending_install"),
          "incomplete_inspection")
    return data


def plan(args,inspection):
    req=request(args,"plan")
    checked=assessment(inspection)
    if checked.get("ok") is False:
        return checked
    blockers=[
        (checked.get("managed") or checked.get("existing_layout") or
         checked.get("sing_box") in ("active","activating"), "existing_service_detected"),
        (checked.get("has_user_rules"), "existing_firewall_rules"),
        (checked.get("ssh_verified") is False, "ssh_port_not_verified"),
        (checked.get("firewall_conflicts"), "firewall_conflict"),
        (checked.get("missing"), "check_missing_utilities"),
        (checked.get("fail2ban_blocked"), "fail2ban_check_failed"),
        (any(checked.get("ports_busy",{}).values()), "port_in_use_no_changes"),
        (checked.get("time_synced")=="no", "synchronize_server_clock_first"),
        (checked.get("disk_free_mib",300)<300, "need_300MiB_free")]
    reasons=[code for blocked,code in blockers if blocked]
    if reasons:
        return dict(checked,ok=False,error=reasons[0],blockers=reasons,
                    message=hint(reasons[0]),next="review_before_apply")
    return {"target":args.host,"ssh_port":args.ssh_port,"user":args.user,
            "ID":checked["ID"],"VERSION_ID":checked["VERSION_ID"],"os_supported":checked["os_supported"],
            "ufw_layout":checked["ufw_layout"],
            "fail2ban_status":checked.get("fail2ban"),
            "fail2ban_summary":checked.get("fail2ban_summary","未取得登录保护状态。"),
            "new_service":"ezvps.service","ipv6_inbound":req["listen_v6"],
            "loopback_stats_port":req["stats_port"],"offer_import_page":args.install,
            "listen_tcp":req["ports"],"sni":req["sni"],
            "firewall":{"tcp":[args.ssh_port,*req["ports"]],"incoming":"deny",
                        "address_families":["IPv4","IPv6"],"source":"Anywhere","reject_existing_user_rules":True,"cloud":"agent_must_check_console"},
            "fail2ban":{"jail":"sshd","port":args.ssh_port,"maxretry":3,"findtime":600,"bantime":86400},
            "bbr_fq":"automatic_if_supported","client_ipv6":args.ipv6,"mixed_port":pf.port(args.mixed_port),
            "preserved":["sshd","kernel version","swap","system DNS"],
            "effects":["install missing firewall and jail packages","configure empty UFW user rules after backup",
                       "enable sshd jail","persist supported fq + bbr","install signed sing-box",
                       "start isolated service","write private profiles locally"]}


def ssh_args(args):
    ssh=["ssh","-F","none","-T","-o","StrictHostKeyChecking=yes","-o","ClearAllForwardings=yes",
         "-o","ForwardAgent=no","-o","ForwardX11=no","-o","PermitLocalCommand=no",
         "-o","ConnectTimeout=12","-o","ServerAliveInterval=20","-o","ServerAliveCountMax=3",
         "-o","NumberOfPasswordPrompts=1","-o","LogLevel=ERROR",
         "-o","BatchMode="+("no" if args.interactive else "yes"),"-p",str(args.ssh_port)]
    if args.identity_file:
        ssh += ["-i",str(Path(args.identity_file).expanduser()),"-o","IdentitiesOnly=yes"]
    if args.known_hosts:
        ssh += ["-o","UserKnownHostsFile="+str(Path(args.known_hosts).expanduser())]
    return ssh+[f"{args.user}@{args.host}",("sudo -n " if args.user!="root" else "")+"python3 -I -"]


def transfer(args, op):
    req=request(args,op)
    if args.interactive:
        check(sys.stdin.isatty() and args.command!="serve","tty_required_for_password")
    # Static command, with the request framed as data over stdin. No generated shell.
    src=(ROOT/"remote.py").read_text(encoding="utf-8")
    packet=(src+"\nmain(json.loads("+repr(json.dumps(req))+"))\n").encode()
    p=subprocess.run(ssh_args(args),input=packet,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                     timeout=1800 if op in ("apply","upgrade","rollback") else 210)
    if p.returncode:
        if b"Host key verification failed" in p.stderr or b"IDENTIFICATION HAS CHANGED" in p.stderr:
            raise PublicError("verify_host_key_in_trusted_terminal")
        if b"Permission denied" in p.stderr:
            raise PublicError("check_ssh_key_or_use_interactive_cli")
        if b"sudo:" in p.stderr:
            raise PublicError("sudo_n_unavailable")
        raise PublicError("ssh_failed_check_host_port_python_and_reinspect")
    check(len(p.stdout)<100_000, "unexpected_remote_reply")
    try:
        doc=json.loads(p.stdout)
        check(isinstance(doc,dict) and type(doc.get("ok")) is bool, "unexpected_remote_reply")
    except ValueError:
        raise PublicError("unexpected_remote_reply") from None
    if doc.get("ok") is not True:
        error=doc.get("error","")
        check(isinstance(error,str),"unexpected_remote_reply")
        if error=="unsupported_os" and isinstance(doc.get("system"),dict):
            system=doc["system"]
            return {"ok":False,"error":error,"os_supported":False,
                    "message":os_hint(system),"next":"check_image"}
        base,_,suffix=error.partition("__")
        code=base if base in PUBLIC_HINTS else "remote_failed"
        detail={"ok":False,"next":"inspect_before_retry"}
        if suffix=="rolled_back" and doc.get("rollback"):
            detail["rollback"]=replies.backup(doc["rollback"])
            code+="__rolled_back"
        elif suffix:
            code+="__rollback_incomplete_inspect_before_retry"
        if doc.get("pending_packages"):
            detail["package_review_required"]=True
        detail.update(error=code,message=hint(code))
        if detail.get("package_review_required"):
            detail["message"]+=" "+hint("package_ownership_unknown")
        raise RemoteError(detail)
    try:
        return replies.result(op,doc["result"],args.host)
    except (ValueError,TypeError,KeyError,AttributeError):
        raise PublicError("unexpected_remote_reply") from None


class RemoteError(Exception):
    """Only validated, public fields are returned."""


def client_verify(args):
    """Explicitly verify local Mixed -> proxy -> HTTPS, compare to the server's IPv4."""
    expected=transfer(args,"verify")["ipv4"]
    p=subprocess.run(["curl","-q","--silent","--fail","--max-time","20","--noproxy","never.invalid",
                      "--proxy",f"http://127.0.0.1:{pf.port(args.mixed_port)}","https://api.ipify.org"],
                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25)
    check(p.returncode==0, "mixed_proxy_https_test_failed")
    match=str(ipaddress.ip_address(p.stdout.decode().strip()))==expected
    return {"status":"observed","https_via_mixed":True,"ok":match,
            **({} if match else {"error":"egress_mismatch","message":hint("egress_mismatch"),
                                 "next":"verify_in_client"}),"same_as_vps_ipv4":match,
            "connection_chain_and_direct":"verify_in_client","system_proxy_or_tun":"not_checked"}


def core_check(exe, path):
    with tempfile.TemporaryDirectory() as d:
        dst=Path(d)/"test.yaml"
        shutil.copyfile(path,dst)
        p=subprocess.run([exe,"-t","-d",d,"-f",str(dst)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         timeout=75)
        return "passed" if p.returncode==0 else "failed_check_core_version_and_geoip_data"


def output_dir(args):
    if args.out:
        return Path(args.out).expanduser().absolute()
    label=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+secrets.token_hex(4)
    return Path.home()/".local/share/ezvps/exports"/label


def run(args, op):
    if args.name is not None and args.command not in ("add-user","revoke-user"):
        raise PublicError("unexpected_member")
    if op=="install":
        check(args.confirm,"explicit_confirmation_required")
        check(args.profile,"provide_local_profile")
        return {"status":"local_page_ready",**pf.launch_export(args.profile)}
    if op=="apply":
        check(args.account is None or args.account=="owner","new_server_owner_only")
    if op in CONSENT:
        check(args.confirm,"explicit_confirmation_required")
    if op in ("plan","inspect"):
        info=transfer(args,"inspect")
        if info.get("next")=="check_image":
            return info
        return plan(args,info) if op=="plan" else assessment(info)
    if op=="verify":
        return client_verify(args)
    if op in EXPORT:
        dest=output_dir(args)
        check(not os.path.lexists(dest),"choose_unused_output_directory")
        pf.port(args.mixed_port)
        try:
            from reportlab.graphics.barcode import qrencoder
            from PIL import Image
        except ImportError:
            raise PublicError("install_local_requirements") from None
        pf.rules_for(pf.EXAMPLE["server"])
        dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent):
            pass
    if op=="demo":
        nodes=[pf.EXAMPLE]
        result={"status":"offline_demo","ipv6_address":"2001:db8::42" if args.listen_v6 else None}
    else:
        result=transfer(args,op)
        if op not in EXPORT or result.get("ok") is False:
            return result
        nodes=result.pop("nodes")
        for n in nodes:
            n["server"]=args.host
    try:
        result.update(pf.generate(nodes,dest,demo=op=="demo",
                                  mixed_port=args.mixed_port,ipv6=args.ipv6,
                                  ipv6_address=result.pop("ipv6_address",None)))
    except Exception:
        if op in ("apply","add-user"):
            raise PublicError("server_changed_export_again") from None
        raise
    result["mihomo_test"]="not_run"
    if args.mihomo:
        result["mihomo_test"]={}
        for f in result["files"]:
            if not f.endswith(".yaml") or (op=="demo" and not f.endswith("-Offline.yaml")):
                continue
            try:
                result["mihomo_test"][f]=core_check(args.mihomo,dest/f)
            except (OSError,subprocess.TimeoutExpired):
                result["mihomo_test"][f]="failed_check_executable_or_network"
        if any(v!="passed" for v in result["mihomo_test"].values()):
            result.update(ok=False,error="mihomo_check_failed",message=hint("mihomo_check_failed"),
                          next="inspect_then_export" if op in WRITE else "review_local_files")
    if result.get("status")=="protection_changed":
        result.update(ok=False,error="protection_changed",message=hint("protection_changed"),
                      next="inspect_before_retry")
    if op!="demo" and args.install and result.get("ok",True):
        try:
            result["import"]=pf.launch_export(dest/"EzVps.yaml")
        except (OSError,ValueError):
            result["import"]={"fallback":"请在客户端中添加本地文件 EzVps.yaml。"}
    return result


def safe(args, op):
    try:
        return {"ok":True, **run(args,op)}
    except RemoteError as exc:
        return exc.args[0]
    except PublicError as exc:
        err=str(exc)
    except subprocess.TimeoutExpired:
        err="timeout_inspect_before_retry"
    except ValueError as exc:
        err=str(exc) if str(exc) in ("unsupported_profile","need_private_yaml","import_page_failed") else "check_input_layout_versions_and_permissions"
    except (OSError,TypeError,KeyError,IndexError,AttributeError,pf.yaml.YAMLError):
        err="check_input_layout_versions_and_permissions"
    except Exception:
        err="operation_failed_private_data_suppressed"
    return {"ok":False,"error":err,"message":hint(err),"next":"inspect_before_retry" if op in WRITE else "review_inputs"}


def serve(args):
    from mcp.server.fastmcp import FastMCP
    check(not args.interactive and not args.out and not args.confirm and not args.mihomo,"invalid_mcp_start_flags")
    if args.host:
        request(args,"plan")
        if args.grant:
            request(args,args.grant)
        check(not args.install or args.grant in ("apply","add-user"), "invalid_mcp_start_flags")
    m=FastMCP("EzVps",instructions="One locally pinned VPS. Local files are private. Never ask for secrets.")
    @m.tool()
    def ezvps_demo() -> dict:
        """Write offline example YAML and CONF with dummy values, without SSH."""
        return safe(args,"demo")

    if args.host:
        @m.tool()
        def ezvps_plan() -> dict:
            """Inspect the pinned VPS over read-only SSH and report OS, firewall layout and plan."""
            return safe(args,"plan")

        @m.tool()
        def ezvps_inspect() -> dict:
            """Inspect the pinned VPS without modifying services or settings."""
            return safe(args,"inspect")

        @m.tool()
        def ezvps_list_users() -> dict:
            """List managed account names without credentials."""
            return safe(args,"list-users")

        @m.tool()
        def ezvps_usage() -> dict:
            """Read per-user byte counters since service start without resetting them."""
            return safe(args,"usage")

        # Host grants at startup are single-use. Never expose a general shell or targets.
        if args.grant:
            import threading
            lock=threading.Lock()
            reviewed={"ok":False,"used":False}

            @m.tool()
            def ezvps_review() -> dict:
                """Read current host state. Present operation and plan to the owner before commit."""
                with lock:
                    if reviewed["used"]:
                        return {"ok":False,"error":"review_required_or_grant_consumed"}
                    reviewed["ok"]=False
                    info=safe(args,"inspect")
                    if not info["ok"]:
                        return info
                    revision=info.get("revision")
                    if not revision or revision=="unknown" or (revision=="absent")!=(args.grant=="apply"):
                        return {"ok":False,"error":"stale_review","message":hint("stale_review")}
                    if args.grant=="apply":
                        effect=plan(args,info)
                        if effect.get("ok") is False:
                            return effect
                    else:
                        effect=EFFECTS[args.grant]
                    summary={"operation":args.grant, "target":args.host, "ssh_port":args.ssh_port,
                             "member":account(args,args.grant), "install":args.install,
                             "stats_port":args.stats_port if args.grant=="enable-stats" else None,
                             "effect":effect}
                    reviewed.update(ok=True,id=secrets.token_hex(16),revision=revision)
                    return {"review":summary,"inspection":info,"plan_id":reviewed["id"]}

            @m.tool()
            def ezvps_commit(plan_id:str) -> dict:
                """Consume one startup grant for the reviewed plan after explicit owner approval."""
                import copy
                with lock:
                    if not reviewed["ok"] or reviewed["used"] or plan_id!=reviewed["id"]:
                        return {"ok":False,"error":"review_required_or_grant_consumed"}
                    reviewed["used"]=True
                    cloned=copy.copy(args)
                    cloned.review_revision=reviewed["revision"]
                    cloned.confirm=True
                    return safe(cloned,args.grant)
    m.run(transport="stdio")


def parser():
    p=FriendlyParser(allow_abbrev=False, description="EzVps 0.3.3 · 新 VPS 部署和管理")
    p.add_argument("command",choices=OPS)
    p.add_argument("name",nargs="?",help="add-user 或 revoke-user 的用户名")
    p.add_argument("--listen-v6",metavar="IPV6",help="同时启用双栈监听，填写服务器已分配的公网 IPv6")
    p.add_argument("--stats",action="store_true",help="新机启用本机流量统计")
    p.add_argument("--stats-port",type=int,default=10085,help="统计接口只在服务端回环地址监听")
    p.add_argument("--json",action="store_true",help="输出机器可读格式")
    p.add_argument("--install",action="store_true",help="创建 120 秒同设备 Clash 导入页，需授权")
    p.add_argument("--host",help="这台新机的公网 IPv4")
    p.add_argument("--user",default="root",help="登录账号，默认 root")
    p.add_argument("--ssh-port",type=int,default=22,help="控制台显示的登录端口，默认 22")
    p.add_argument("--identity-file",help="本机专用登录密钥的文件路径")
    p.add_argument("--known-hosts",help="已核验的服务器记录文件路径")
    p.add_argument("--interactive",action="store_true",help="只在本人的本机终端输入登录密码")
    p.add_argument("--secondary",type=int,help="在 443 以外增加一个独立的 TCP 入口")
    p.add_argument("--sni",default="www.cloudflare.com")
    p.add_argument("--account",help="EzVps 账号名")
    p.add_argument("--ipv6",action="store_true",help="客户端启用 IPv6")
    p.add_argument("--confirm",action="store_true",help="已核对目标和影响，同意本次操作")
    p.add_argument("--out",help="新建私有导出目录")
    p.add_argument("--profile",help="EzVps 导出的私有 YAML，仅用于 install")
    p.add_argument("--mixed-port",type=int,default=7897,help="客户端的本地混合端口，默认 7897")
    p.add_argument("--mihomo",help="使用本机可信 Mihomo 程序检查配置")
    p.add_argument("--grant",choices=CONSENT,help="启动 MCP 时授予一次指定操作的权限")
    return p


class FriendlyParser(argparse.ArgumentParser):
    def error(self,message):
        self.exit(2,"命令或参数不正确。运行 python ezvps.py --help 查看用法。请勿输入密码。\n")


EFFECTS={"probe":"在服务器临时启动测试进程，向 example.org 发送请求。",
         "verify":"从服务器和本地客户端向 api.ipify.org 发送出口检查请求。",
         "export":"在本机写入含长期身份凭据的私有配置文件。",
         "rollback":"停用全部托管入口，恢复防火墙、登录保护和内核参数，保留私有备份。",
         "add-user":"为指定用户创建独立凭证，重启后导出到本机。",
         "revoke-user":"从全部入口撤销指定用户，现有连接会中断。",
         "upgrade":"检查签名来源、备份并更新内核，重启失败时恢复旧版。",
         "enable-stats":"在服务器回环地址启用统计并重启服务。",
         "disable-stats":"关闭统计并重启服务。",
         "recover":"恢复上次未完成变更前的托管文件与服务。"}


PUBLIC_HINTS={
        "invalid_public_ipv6":"请填写服务器已分配的公网 IPv6，不带方括号或区域后缀。",
        "new_server_owner_only":"新装时只创建 owner。完成后用 add-user 添加其他用户。",
        "unsupported_profile":"请使用 EzVps 在私有目录中生成的 YAML。",
        "need_private_yaml":"选自己私有目录中的 EzVps.yaml 或 EzVps-Offline.yaml，勿使用软链接。",
        "check_input_layout_versions_and_permissions":"请检查输入文件、文件读写权限及端口范围。",
        "synchronize_server_clock_first":"服务器时间未同步。先在控制台检查系统时钟，再重新体检。",
        "check_missing_utilities":"用 inspect 查看缺失的系统程序，请先在服务商控制台核实。",
        "ssh_port_not_verified":"登录端口与服务器看到的不一致，未改防火墙。请核对控制台的端口转发与登录信息。",
        "firewall_conflict":"服务器已有其他防火墙、容器网络或自定义规则。为避免断联，保持原状。",
        "firewall_layout_unsupported":"无法安全识别现有 UFW 规则或 IPv6 设置。请在服务商的「实例 → 控制台」核对防火墙配置，保留原规则，勿重置。",
        "firewall_changed_review":"防火墙文件已被其他程序修改。请保留现场，从服务商控制台核对。",
        "firewall_check_failed":"防火墙生效结果与计划不符。请从控制台核对 SSH 和安全组。",
        "backup_changed_review":"原防火墙备份校验失败，已停止还原。请从控制台核对。",
        "fail2ban_check_failed":"登录保护未生效。请从控制台核对系统日志和 Fail2ban 服务。",
        "package_conflict":"系统依赖有冲突或需要更改其他软件。停止自动安装，请核对系统镜像。",
        "firewall_restore_failed":"防火墙原状态未能完全恢复。请从服务商控制台核对登录端口和现有规则。",
        "jail_restore_failed":"登录保护服务未恢复到原状态。请从控制台核对原配置。",
        "kernel_restore_failed":"网络参数未能恢复。请保留当前记录并核对系统设置。",
        "failed_fail2ban-client":"登录保护检查未通过。核对系统日志和 Fail2ban 是否正常启动。",
        "failed_ufw":"防火墙命令未完成。请在服务商控制台核对当前登录入口与规则。",
        "failed_apt-get":"系统软件源或软件包安装失败。请检查磁盘、网络及系统更新任务。",
        "protection_file_conflict":"检测到同名配置文件，未覆盖。请核对主机是否已配置过。",
        "owner_is_protected":"owner 是主用户，不能移除或重复创建。",
        "invalid_member_name":"用户名用小写字母开头，可含数字、短横线、下划线，最多 32 位。",
        "member_already_exists":"用户已经存在。用 export --confirm --account 用户名 重新取回配置。",
        "member_not_found":"没有这个用户。先用 list-users 查看名字。",
        "select_one_existing_user_by_name":"检查 list-users 中的用户名，并通过 --account 指定。",
        "explicit_confirmation_required":"尚未确认。核对目标、文件写入和外部请求后再加 --confirm。",
        "verify_host_key_in_trusted_terminal":"请在服务商控制台核对服务器识别码。不同或无法核验时停止。",
        "check_ssh_key_or_use_interactive_cli":"登录未通过。请检查密钥、账号，或在本机终端使用 --interactive。",
        "ssh_failed_check_host_port_python_and_reinspect":"请检查公网地址、SSH 端口和 Python。若刚执行写操作，先运行 inspect。",
        "tty_required_for_password":"请由本人在本机交互终端完成登录。不要把密码发给 Agent。",
        "provide_host_ipv4":"请通过 --host 填写自己的公网 IPv4。",
        "sudo_n_unavailable":"当前账号不能免交互管理系统。请核对控制台授权，不要在聊天中发送密码。",
        "protection_changed":"文件已导出，但当前主机保护与安装记录不符。暂停交付，先体检，不要重装。",
        "legacy_journal_review":"发现旧版维护记录，缺少状态校验依据。保留现场，人工核对，勿强制恢复。",
        "no_pending_change":"没有可恢复的维护记录。请用 inspect 核对安装或撤回阶段。",
        "incomplete_install_review_or_rollback":"安装或撤回尚未完成。请核对现场和救援入口，勿重装。",
        "managed_service_unhealthy":"服务未正常监听。先 inspect 并在控制台核对服务状态。",
        "stale_review":"目标状态与授权不符。请重新体检、预览并取得确认。",
        "existing_firewall_rules":"已有防火墙用户规则，停止新装。请保留现有规则并核实机器用途。",
        "remote_failed":"远端操作失败，未确认是否有变更。请先体检，保留现场。",
        "package_ownership_unknown":"软件包归属无法确认，已保留。请在控制台核对安装记录。",
        "need_300MiB_free":"可用空间不足 300 MiB，请核对磁盘容量。",
        "installation_interrupted":"安装中断，请核对主机状态。",
        "another_install_running":"主机正在执行其他操作，请稍后重新体检。",
        "check_owner_permissions_config.json":"配置文件权限异常，停止导出。请核对属主及私有权限。",
        "unexpected_remote_reply":"返回数据不符合预期，操作结果未知。请先体检，勿重复提交。",
        "egress_mismatch":"出口与服务器 IPv4 不同，请核对节点、连接记录和地址族。",
        "target_public_ipv4_required":"请使用自己的公网 IPv4，示例地址不能登录。",
        "port_in_use_no_changes":"入口已被占用，未停止原服务。请选择未使用的新机。",
        "ports_must_be_different":"SSH、主入口和副入口不能使用相同端口。",
        "unsupported_os":os_hint({}),
        "incomplete_inspection":"未读到完整的系统版本和防火墙检查结果。请先核对服务商控制台中的机器和系统镜像，再重新检查。",
        "need_systemd":"这台机器没有运行 systemd。请在服务商的「系统 / 镜像」中选择标准 Ubuntu 24.04 LTS 新机。",
        "root_or_sudo_n_required":"当前登录账号无法管理这台服务器。请在服务商的「实例 → 登录信息」核对管理员账号。",
        "no_managed_install":"未找到 EzVps 托管记录。请核对地址和部署状态。",
        "existing_service_detected":"检测到其他服务或文件。请用空白 VPS，原服务未改动。",
        "failed_sing-box":"sing-box 校验或运行未通过。请检查版本和功能支持，先用 inspect 查当前状态。",
        "sagernet_key_fingerprint_mismatch":"签名公钥与固定摘要不符。已停止，请核对上游公告，不要关闭校验。",
        "managed_files_changed_review":"托管文件被修改。请人工核对变更，已阻止覆盖。",
        "change_failed_previous_restored":"变更后未通过启动检查，已恢复旧文件并检查服务。",
        "change_incomplete_use_recover":"变更未能完整恢复。检查目标后使用 recover --confirm。",
        "recover_pending_change":"检测到未完成的变更，检查主机后使用 recover --confirm。",
        "stats_not_enabled":"未启用统计。可确认后运行 enable-stats，服务会重启。",
        "stats_port_unavailable":"统计端口不能使用。请用 --stats-port 指定空闲的非特权端口。",
        "need_http2_curl":"服务器 curl 缺少 HTTP/2，不能读取统计。请检查系统 curl 版本。",
        "stats_rpc_failed":"统计接口没有返回成功状态。请检查 sing-box 的 V2Ray API 支持。",
        "dual_stack_unavailable":"系统未提供双栈监听条件。可去掉 --listen-v6 后使用 IPv4。",
        "ipv6_not_assigned":"服务器没有分配这个 IPv6。请核对控制台与网卡地址。",
        "choose_unused_output_directory":"已有同名目录。换一个新目录或省略 --out。",
        "install_local_requirements":"缺少二维码依赖，请用当前解释器安装 requirements.txt。",
        "server_changed_export_again":"服务器变更已完成，本机导出失败。修复本地环境后用 export --confirm --account 用户名。",
        "mihomo_check_failed":"文件已保留。请核对内核及规则下载。若刚执行变更，先体检再补发，勿重装。",
        "provide_local_profile":"通过 --profile 指向本机的 YAML 文件。",
        "timeout_inspect_before_retry":"操作超时。请先 inspect 核对状态，避免重复安装。",
    }


def hint(code):
    base=code.split("__")[0]
    text=PUBLIC_HINTS.get(base,"操作未完成。检查主机状态、文件权限和参数，按错误代号查阅 docs/server.md。")
    if code.endswith("__rolled_back"):
        text+=" 本次安装已撤回。"
    elif "rollback_incomplete" in code:
        text+=" 自动撤回未完成，请先从控制台核查服务，勿直接重装。"
    return text


def table(result,op):
    if op=="list-users":
        return "用户名\n"+"\n".join(n+("  (主用户)" if n=="owner" else "") for n in result["users"])
    header=["统计起点  "+result["since"]+"  ·  服务重启后重新计数",
            f"{'USER':<32} {'UP (bytes)':>16} {'DOWN (bytes)':>16}"]
    return "\n".join(header+[f"{r['name']:<32} {r['up_bytes']:>16,} {r['down_bytes']:>16,}"
                              for r in result["users"]])


if __name__=="__main__":
    args=parser().parse_args()
    if args.command=="serve":
        try:
            serve(args)
        except Exception:
            sys.exit("MCP 启动失败。请检查 requirements-mcp.txt、固定主机、授权和用户名。")
    else:
        result=safe(args,args.command)
        if args.json or args.command not in ("list-users","usage") or not result["ok"]:
            print(json.dumps(result,ensure_ascii=False,indent=2))
        else:
            print(table(result,args.command))
        sys.exit(0 if result["ok"] else 1)

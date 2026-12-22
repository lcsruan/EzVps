"""Validate SSH response data before it can reach a human or an Agent."""
import ipaddress
import re

import profiles as pf


def require(ok):
    if not ok:
        raise ValueError("unexpected_remote_reply")


def token(value, pattern):
    require(isinstance(value, str) and re.fullmatch(pattern, value, re.ASCII))
    return value


def number(value):
    require(type(value) is int and 0 <= value < 2**63)
    return value


def boolean(value):
    require(type(value) is bool)
    return value


def ports(values):
    require(isinstance(values, list) and 1 <= len(values) <= 3)
    return [pf.port(p) for p in values]


def member(value):
    return token(value, r"[a-z][a-z0-9_-]{0,31}")


def backup(data):
    require(data["status"] == "rolled_back")
    out = dict(status="rolled_back",
               private_backup=token(data["private_backup"], r"/opt/ezvps-retired-[a-f0-9]{16}"),
               backup_note="私有备份含身份材料。确认不再需要后可手动删除该目录。",
               cloud_firewall="review_only_rules_added_in_console", ssh_access="review_added_key_in_console")
    if "backup_size" in data:
        out["backup_size"] = token(data["backup_size"], r"[0-9]{1,16}(?:\.[0-9])? [KMGT]?B")
    return out


def protection(data):
    if data.get("status") == "older_install_not_assessed":
        return {"status":"older_install_not_assessed"}
    result = {"ufw_tcp":ports(data["ufw_tcp"]),
              "bbr_fq":token(data["bbr_fq"], "enabled|changed|skipped_existing_file|skipped_unsupported")}
    if "sshd" in data:
        result["sshd"] = {k:number(data["sshd"][k]) for k in ("maxretry","findtime","bantime")}
    else:
        result["sshd_status"] = token(data["sshd_status"], "not_verified")
    return result


def inspection(data):
    result = {"ID":token(data["ID"], r"[a-z0-9][a-z0-9_-]{0,31}"),
              "VERSION_ID":token(data["VERSION_ID"], r"[0-9.]{1,16}|unknown"),
              "os_supported":boolean(data["os_supported"]),
              "ufw_layout":token(data["ufw_layout"], "pending_install|supported|unsupported|not_checked")}
    if data.get("error"):
        result.update(ok=False,error=token(data["error"],"unsupported_os|firewall_conflict|firewall_layout_unsupported"))
        return result
    for key in ("pending_change","bbr_available","managed","existing_layout","ssh_verified",
                "fail2ban_blocked","has_user_rules"):
        if key in data:
            result[key] = boolean(data[key])
    patterns = {"revision":"absent|unknown|[a-f0-9]{64}",
                "phase":"none|installing|ready|retiring|retired|unknown|unreadable",
                "ufw":"absent|inactive|active", "fail2ban":"absent|inactive|active",
                "time_synced":"yes|no|unknown|", "ipv6_disabled":"0|1|"}
    for key in ("sing_box","ezvps"):
        patterns[key]="active|inactive|activating|deactivating|failed|reloading|maintenance|refreshing|"
    for key,pattern in patterns.items():
        result[key] = token(data[key],pattern)
    result["disk_free_mib"] = number(data["disk_free_mib"])
    result["memory_mib"] = {k:number(v) for k,v in data["memory_mib"].items()
                            if k in ("MemTotal","MemAvailable","SwapTotal")}
    result["tcp"] = {k:token(data["tcp"][k],r"[a-zA-Z0-9_-]{0,32}")
                     for k in ("net.core.default_qdisc","net.ipv4.tcp_congestion_control")}
    result["ports_busy"] = {str(pf.port(int(k))):boolean(v) if v is not None else None
                            for k,v in data["ports_busy"].items()}
    result["firewall_conflicts"] = [token(v,"firewalld|nftables|netfilter-persistent|docker")
                                    for v in data["firewall_conflicts"]]
    result["missing"] = [token(v,"ss|openssl|systemctl|sysctl|apt-get|dpkg-query|dpkg|dpkg-deb|curl")
                         for v in data["missing"]]
    return result


def result(op, data, host):
    if op == "inspect":
        return inspection(data)
    if op == "rollback":
        return backup(data)
    if op == "verify":
        return {"ipv4":str(ipaddress.IPv4Address(data["ipv4"]))}
    if op == "list-users":
        return dict(users=[member(n) for n in data["users"]],protected=["owner"],stats=boolean(data["stats"]))
    statuses = {"apply":"installed|managed_healthy|protection_changed","add-user":"member_added|protection_changed",
                "export":"managed_healthy|protection_changed","probe":"server_loopback_https_passed",
                "usage":"current_process","revoke-user":"member_revoked","enable-stats":"stats_enabled",
                "disable-stats":"stats_disabled","upgrade":"upgraded|already_current",
                "recover":"previous_service_restored"}
    out = {"status":token(data["status"],statuses[op])}
    if op in ("apply","export","add-user"):
        require(isinstance(data["nodes"],list) and 1<=len(data["nodes"])<=2)
        out["nodes"] = [pf.identity(dict(n,server=host)) for n in data["nodes"]]
        out["listeners"] = [n["port"] for n in out["nodes"]]
        out["egress"] = "vps"
        if data.get("ipv6_address"):
            out["ipv6_address"] = str(ipaddress.IPv6Address(data["ipv6_address"]))
        if "protection" in data:
            out["protection"] = protection(data["protection"])
        if op == "add-user":
            out["member"] = member(data["member"])
        if op == "apply":
            out["cloud_firewall"] = "check_in_provider_console"
    elif op == "usage":
        out["users"] = [dict(name=member(row["name"]),up_bytes=number(row["up_bytes"]),
                             down_bytes=number(row["down_bytes"])) for row in data["users"]]
        out["since"] = token(data["since"],r"[A-Za-z]{3} [0-9-]{10} [0-9:]{8} [A-Za-z0-9+:-]{1,16}|")
    elif op == "probe":
        out.update(ports=ports(data["ports"]), external_path="untested")
    elif op in ("enable-stats","disable-stats","revoke-user"):
        out["users"] = [member(n) for n in data["users"]]
    elif op == "upgrade" and out["status"]=="upgraded":
        out["backup"] = "/opt/ezvps/sing-box.previous"
    if op in ("upgrade","apply"):
        for k in ("before","version"):
            if k in data:
                out[k] = token(data[k],r"(?:sing-box version )?1\.[0-9]{1,4}\.[0-9]{1,6}")
    return out

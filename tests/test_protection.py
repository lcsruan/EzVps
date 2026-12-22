"""Full application transaction against temporary UFW, systemd and APT fixtures."""
import contextlib
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import remote as r
import ezvps as cli
from test_core import args


class Machine(unittest.TestCase):
    def setUp(self):
        self.stack=contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(os.environ))
        root=Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        base=root/"ezvps"
        fw=tuple(root/f.name for f in r.FW_FILES)
        self.layout=[b'IPV6=yes\nDEFAULT_INPUT_POLICY="ACCEPT"\n',b'ENABLED=no\n']
        # The installer now refuses nonempty rules on an unmanaged host.
        self.layout.extend([b"*filter\n### RULES ###\n### END RULES ###\nCOMMIT\n"]*2)
        for f,b in zip(fw,self.layout):
            f.write_bytes(b)
            f.chmod(0o640)
        self.old={"net.core.default_qdisc":"fq_codel","net.ipv4.tcp_congestion_control":"cubic"}
        self.sys=self.old.copy()
        self.jail=["inactive","disabled"]
        self.fw_active=False
        self.fw_enabled="enabled"
        self.started=False
        self.calls=[]
        self.fail=""
        self.fired=False
        self.installed=set(r.PACKAGES)
        self.info={"ID":"ubuntu","VERSION_ID":"24.04","ports_busy":{},"existing_layout":False,
                   "sing_box":"inactive","disk_free_mib":800,"missing":[],"ssh_verified":True,
                   "time_synced":"yes","firewall_conflicts":[],"ufw":"inactive","fail2ban":"inactive"}
        def acquire(p):
            p.write_bytes(b"test core")
            return "sing-box version 1.14.6"
        self.real_inspect=r.inspect
        self.release=root/"os-release"
        self.release.write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
        for k,v in dict(OS_RELEASE=self.release,BASE=base,STATE=base/"state.json",BIN=base/"sing-box",CONF=base/"config.json",
                        UNIT=root/"ezvps.service",TUNE=root/"tune.conf",JAIL=root/"zz-ezvps.local",
                        FW_FILES=fw,inspect=lambda req:self.info,acquire=acquire,cmd=self.command,
                        unit_value=self.system,owns_ports=lambda *_:self.started,ss=lambda port:"",
                        tls_test=lambda host:None,inbound=lambda p,s:{"listen_port":p,"users":[{"name":"owner"}]},
                        node_from=lambda cfg,p,u:{"port":p}).items():
            self.stack.enter_context(patch.object(r,k,v))
        self.stack.enter_context(patch("remote.time.sleep"))
        self.stack.enter_context(patch("remote.shutil.which",return_value="/usr/sbin/ufw"))
        self.real_ssh_check=r.ssh_verified
        self.stack.enter_context(patch.object(r,"ssh_verified",return_value=True))
        self.req=cli.request(args("--confirm","--ssh-port","2222","--secondary","24443"),"apply")

    def system(self,name,prop):
        if name==r.F2B:
            return self.jail[0] if prop=="ActiveState" else self.jail[1]
        if name=="ufw.service":
            return self.fw_enabled if prop=="UnitFileState" else ("active" if self.fw_active else "inactive")
        return {"FragmentPath":str(r.UNIT),"LoadState":"not-found"}.get(prop,"")

    def command(self,*a,**kwargs):
        a=tuple(map(str,a))
        self.calls.append(a)
        if self.fail and not self.fired and self.fail in " ".join(a):
            self.fired=True
            raise r.Stop("fixture_failure")
        if a[0]=="timedatectl":
            return "yes"
        if a[0]=="dpkg-query":
            return "installed" if a[-1] in self.installed else ""
        if a[0]=="dpkg" or a[0]==str(r.BIN):
            return ""
        if a[0]=="apt-get":
            if a[-1]=="update":
                return ""
            add="install" in a
            names=a[a.index("install" if add else "purge")+1:]
            if "--simulate" in a:
                return "\n".join(("Inst " if add else "Purg ")+name+" (1.0)" for name in names)
            if add:
                self.installed.update(names)
                return "\n".join(f"Selecting previously unselected package {n}." for n in names)
            self.installed.difference_update(names)
            return ""
        if a[0]=="ufw":
            if a[1]=="status":
                if not self.fw_active:
                    return "Status: inactive"
                rows=["Status: active","Default: deny (incoming), allow (outgoing), deny (routed)"]
                for i,ip in enumerate((""," (v6)")):
                    for item in r.FW_FILES[i+2].read_text().splitlines():
                        if item.startswith("allow "):
                            rows.append(item[6:]+ip+"     ALLOW IN     Anywhere"+ip)
                return "\n".join(rows)
            if a[1]=="allow":
                for f in r.FW_FILES[2:]:
                    f.write_bytes(f.read_bytes().replace(b"### END",b"allow "+a[2].encode()+b"\n### END"))
            elif a[1]=="default":
                r.FW_FILES[0].write_text("IPV6=yes\nDEFAULT_INPUT_POLICY=DROP\n")
            elif a[1]=="--force":
                self.fw_active=a[-1]=="enable"
                r.FW_FILES[1].write_text("ENABLED="+("yes" if self.fw_active else "no")+"\n")
            else:
                self.assertEqual(a[1],"reload")
            return ""
        if a[0]=="fail2ban-client":
            if a[1]=="get":
                return str(r.JAIL_VALUES[a[-1]])
            return "Server replied: pong"
        if a[0]=="sysctl":
            if a[1]=="-n":
                if a[-1]=="net.ipv4.tcp_available_congestion_control":
                    return "reno cubic"
                return self.sys.get(a[-1],"0")
            k,v=a[-1].split("=")
            self.sys[k]=v
            return ""
        if a[0]=="systemctl":
            if a[-1]==r.F2B:
                if a[1] in ("enable","disable"):
                    self.jail[1]=a[1]+"d"
                else:
                    self.jail[0]="active" if a[1]=="restart" else "inactive"
            elif a[-1]=="ufw.service":
                self.fw_enabled=a[1]+"d"
            elif a[1] in ("enable","stop"):
                self.started=a[1]=="enable"
            return "enabled"
        raise AssertionError(a[0])

    def assert_restored(self,active=False):
        self.assertEqual(self.fw_active,active)
        self.assertEqual([f.read_bytes() for f in r.FW_FILES],self.layout)
        self.assertTrue(all(f.stat().st_mode & 0o777==0o640 for f in r.FW_FILES))
        self.assertEqual(self.sys,self.old)
        self.assertFalse(any(p.exists() for p in (r.TUNE,r.JAIL,r.BASE,r.UNIT)))
        self.assertFalse(self.started)

    def test_apply_and_restore_disabled_firewall(self):
        out=r.apply(self.req)
        self.assertEqual(out["protection"]["ufw_tcp"],[2222,443,24443])
        self.assertEqual(out["protection"]["bbr_fq"],"enabled")
        self.assertEqual(self.sys,r.SYS)
        self.assertEqual(r.TUNE.read_text(),"net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n")
        self.assertEqual(r.JAIL.read_text(),"[sshd]\nenabled = true\nbackend = systemd\nport = 2222\n"
                         "maxretry = 3\nfindtime = 600\nbantime = 86400\n")
        self.assertEqual(self.jail,["active","enabled"])
        self.assertEqual([a[-1] for a in self.calls if a[:2]==("ufw","allow")],
                         ["2222/tcp","443/tcp","24443/tcp"])
        self.assertLess(self.calls.index(("ufw","allow","2222/tcp")),self.calls.index(("ufw","default","deny","incoming")))
        self.assertTrue(all(b"allow 2222/tcp" in f.read_bytes() for f in r.FW_FILES[2:]))
        self.assertFalse(any("reset" in a for a in self.calls))
        self.assertEqual(r.apply(self.req)["status"],"managed_healthy")
        self.assertEqual(self.calls.count(("ufw","--force","enable")),1)
        r.undo(r.state_read())
        self.assert_restored()
        self.assertEqual(self.jail,["inactive","disabled"])

    def test_active_firewall_and_existing_jail(self):
        self.info.update(ufw="active",fail2ban="active")
        self.fw_active=True
        self.jail=["active","enabled"]
        self.layout[1]=b"ENABLED=yes\n"
        r.FW_FILES[1].write_bytes(self.layout[1])
        r.apply(dict(self.req,ports=[443]))
        r.undo(r.state_read())
        self.assert_restored(active=True)
        self.assertEqual(self.jail,["active","enabled"])
        self.assertNotIn(("ufw","--force","disable"),self.calls)

    def test_failure_during_firewall_reverts_all(self):
        self.fail="ufw allow 443/tcp"
        with self.assertRaisesRegex(r.Stop,"fixture_failure__rolled_back"):
            r.apply(self.req)
        self.assert_restored()

    def test_jail_verification_failure_reverts_all(self):
        self.fail="fail2ban-client get sshd bantime"
        with self.assertRaisesRegex(r.Stop,"fixture_failure__rolled_back"):
            r.apply(self.req)
        self.assert_restored()
        self.assertEqual(self.jail,["inactive","disabled"])

    def test_late_start_failure_reverts_all(self):
        self.fail="systemctl enable --now ezvps.service"
        with self.assertRaisesRegex(r.Stop,"fixture_failure__rolled_back"):
            r.apply(self.req)
        self.assert_restored()

    def test_missing_bbr_is_not_fatal(self):
        self.fail="tcp_congestion_control=bbr"
        result=r.apply(self.req)
        self.assertEqual(result["protection"]["bbr_fq"],"skipped_unsupported")
        self.assertFalse(r.TUNE.exists())
        self.assertTrue(self.started)
        r.undo(r.state_read())
        self.assert_restored()

    def test_partial_sysctl_is_reverted_immediately(self):
        self.fail="default_qdisc=fq"
        result=r.apply(self.req)
        self.assertEqual(result["protection"]["bbr_fq"],"skipped_unsupported")
        self.assertEqual(self.sys,self.old)
        self.assertNotIn("bbr",r.state_read())
        self.assertTrue(self.started)

    def test_externally_changed_rule_blocks_rollback(self):
        r.apply(self.req)
        r.FW_FILES[2].write_bytes(b"external edit")
        with self.assertRaisesRegex(r.Stop,"firewall_changed_review"):
            r.undo(r.state_read())
        self.assertTrue(self.started)
        self.assertEqual(r.FW_FILES[2].read_bytes(),b"external edit")

    def test_corrupt_backup_cannot_be_restored(self):
        r.apply(self.req)
        (r.BASE/"ufw-original"/"user6.rules").write_bytes(b"corrupt")
        with self.assertRaisesRegex(r.Stop,"backup_changed_review"):
            r.undo(r.state_read())
        self.assertTrue(self.started)

    def test_external_jail_file_stops_before_changes(self):
        r.JAIL.write_bytes(b"custom")
        with self.assertRaisesRegex(r.Stop,"protection_file_conflict"):
            r.apply(self.req)
        self.assertFalse(r.BASE.exists())
        self.assertEqual(r.JAIL.read_bytes(),b"custom")

    def test_unverified_ssh_port_refused(self):
        self.info["ssh_verified"]=False
        with self.assertRaisesRegex(r.Stop,"ssh_port_not_verified"):
            r.apply(self.req)
        self.assertFalse(self.calls or r.BASE.exists())

    def test_conflicting_firewall_refused(self):
        self.info["firewall_conflicts"]=["firewalld"]
        with self.assertRaisesRegex(r.Stop,"firewall_conflict"):
            r.apply(self.req)
        self.assertFalse(self.calls or r.BASE.exists())

    def test_missing_package_installed_then_removed(self):
        self.installed.remove("python3-systemd")
        r.apply(self.req)
        self.assertEqual(self.installed,set(r.PACKAGES))
        self.assertEqual(r.state_read()["new_packages"],["python3-systemd"])
        r.undo(r.state_read())
        self.assert_restored()
        self.assertEqual(self.installed,{"ufw","fail2ban"})

    def test_refuse_unrelated_package_removal(self):
        with patch.object(r,"cmd",return_value="Purg ufw (1)\nRemv unrelated (1)") as cmd:
            with self.assertRaisesRegex(r.Stop,"package_conflict"):
                r.remove_tools({"new_packages":["ufw"]})
            self.assertIn("--simulate",cmd.call_args.args)

    def test_refuse_extra_udp_port(self):
        r.apply(self.req)
        f=r.FW_FILES[2]
        f.write_text(f.read_text()+"allow 123/udp\n")
        with self.assertRaisesRegex(r.Stop,"firewall_check_failed"):
            r.verify_firewall([2222,443,24443])

    def test_verify_ssh_from_connection_and_listener(self):
        with patch.dict(os.environ,{"SSH_CONNECTION":"192.0.2.1 45312 192.0.2.2 2222"}):
            with patch.object(r,"ss",return_value='users:(("sshd",pid=100,fd=3))'):
                self.assertTrue(self.real_ssh_check(2222))
                self.assertFalse(self.real_ssh_check(22))
            with patch.object(r,"ss",return_value='users:(("custom",pid=100,fd=3))'):
                self.assertFalse(self.real_ssh_check(2222))

    def test_plan_standard_settings(self):
        result=cli.plan(args("--ssh-port","2222"),self.real_inspect(self.req))
        self.assertEqual(result["firewall"]["tcp"],[2222,443])
        self.assertEqual(result["fail2ban"],dict(r.JAIL_VALUES,port=2222,jail="sshd"))
        self.assertEqual(result["bbr_fq"],"automatic_if_supported")


    def test_disabled_ufw_boot_restored(self):
        self.fw_enabled="disabled"
        r.apply(self.req)
        self.assertEqual(self.fw_enabled,"enabled")
        r.undo(r.state_read())
        self.assertEqual(self.fw_enabled,"disabled")
        self.assert_restored()

    def test_login_rechecked_after_packages(self):
        r.ssh_verified.return_value=False
        with self.assertRaisesRegex(r.Stop,"ssh_port_not_verified__rolled_back"):
            r.apply(self.req)
        self.assertFalse(any(a[0]=="ufw" for a in self.calls))
        self.assert_restored()

    def factory(self):
        folder=Path(__file__).parent/"fixtures"/"ufw"
        for i,expected in enumerate(("320f53e1ee90a7fd92f17b67f50b06b51cb20998cd52f01dbcb52e24160618bf",
                                     "f6696cd7741aada36ab2055dd1a9d098e23e0290ca3a67dafbbad2920e5fdf60"),2):
            target=r.FW_FILES[i]
            data=(folder/target.name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(),expected)
            self.assertNotIn(b"### END RULES ###",data)
            self.layout[i]=data
            target.write_bytes(data)

    def test_factory_layout_inspect_apply_verify_restore(self):
        self.factory()
        before=self.real_inspect(self.req)
        self.assertEqual(before["ufw_layout"],"supported")
        self.assertFalse(before["bbr_available"])
        self.assertTrue(before["os_supported"])
        self.assertFalse(r.BASE.exists())
        self.assertEqual(self.layout,[f.read_bytes() for f in r.FW_FILES])
        with patch.object(r,"inspect",self.real_inspect):
            result=r.apply(self.req)
        self.assertEqual(result["protection"]["bbr_fq"],"enabled")
        self.assertFalse(any(a[0] in ("modprobe","insmod") for a in self.calls))
        r.verify_firewall([2222,443,24443])
        for f,b in zip(r.FW_FILES[2:],self.layout[2:]):
            self.assertEqual((r.BASE/"ufw-original"/f.name).read_bytes(),b)
            self.assertEqual(f.read_bytes().count(b"### END RULES ###"),1)
            self.assertTrue(f.read_bytes().endswith(b.split(b"### RULES ###\n")[1]))
        r.undo(r.state_read())
        self.assert_restored()

    def test_factory_automatic_reversal_after_partial_write(self):
        self.factory()
        self.fail="ufw allow 443/tcp"
        with self.assertRaisesRegex(r.Stop,"fixture_failure__rolled_back"):
            r.apply(self.req)
        self.assert_restored()

    def test_bbr_not_available_and_kernel_rejects(self):
        self.factory()
        self.fail="tcp_congestion_control=bbr"
        with patch.object(r,"inspect",self.real_inspect):
            result=r.apply(self.req)
        self.assertEqual(result["protection"]["bbr_fq"],"skipped_unsupported")
        self.assertNotIn("bbr",r.state_read())
        self.assertEqual(self.sys,self.old)
        self.assertFalse(any(a[0] in ("modprobe","insmod","apt-get") for a in self.calls))
        r.undo(r.state_read())
        self.assert_restored()

    def test_ambiguous_or_injected_factory_layout_is_rejected(self):
        self.factory()
        original=self.layout[-1]
        for data in (original.replace(b"COMMIT",b""),original+b"COMMIT\n",
                     original.replace(b"COMMIT",b"-A ufw6-user-input -j ACCEPT\nCOMMIT"),
                     original+b"### RULES ###\n",original.replace(b"COMMIT",b"### tuple ### allow tcp 80\n-A custom -j ACCEPT\nCOMMIT"),
                     original+b"### END RULES ###\n",original+b"*nat\n"):
            with self.subTest(length=len(data)),self.assertRaisesRegex(r.Stop,"firewall_layout_unsupported"):
                r.empty_rules(data)

    def test_bad_layout_reported_before_install(self):
        self.factory()
        r.FW_FILES[3].write_bytes(b"*filter\n### RULES ###\n")
        before=[f.read_bytes() for f in r.FW_FILES]
        info=self.real_inspect(self.req)
        self.assertEqual(info["ufw_layout"],"unsupported")
        with patch.object(cli,"transfer",return_value=info):
            for op in ("inspect","plan"):
                result=cli.safe(args(),op)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"],"firewall_layout_unsupported")
                self.assertIn("UFW",result["message"])
        with patch.object(r,"inspect",self.real_inspect),patch.object(r,"acquire") as download:
            with self.assertRaisesRegex(r.Stop,"firewall_layout_unsupported"):
                r.apply(self.req)
            download.assert_not_called()
        self.assertFalse(r.BASE.exists())
        self.assertEqual(before,[f.read_bytes() for f in r.FW_FILES])

    def test_unsupported_os_is_explained_without_writes(self):
        self.release.write_text('ID=ubuntu\nVERSION_ID="22.04"\n')
        info=self.real_inspect(self.req)
        self.assertFalse(info["os_supported"])
        self.assertEqual(info["ufw_layout"],"not_checked")
        with patch.object(cli,"transfer",return_value=info):
            for op in ("inspect","plan"):
                result=cli.safe(args(),op)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"],"unsupported_os")
                for word in ("Ubuntu 22.04","Ubuntu 24.04 LTS","系统 / 镜像","清空","空白机"):
                    self.assertIn(word,result["message"])
        with patch.object(r,"inspect",self.real_inspect):
            with self.assertRaisesRegex(r.Stop,"unsupported_os"):
                r.apply(self.req)
        self.assertFalse(self.calls or r.BASE.exists())

    def test_os_matrix_and_sanitized_metadata(self):
        for system,version,ok in (("ubuntu","24.04",True),("debian","12",True),
                                  ("debian","13",True),("debian","11",False),
                                  ("ubuntu","26.04",False),("untrusted string","x&y",False)):
            self.release.write_text(f"ID={system}\nVERSION_ID={version}\n")
            info=r.system_info()
            self.assertIs(info["os_supported"],ok)
            self.assertNotIn("untrusted string",str(info))
            self.assertNotIn("x&y",str(info))

    def test_missing_ufw_is_pending_not_a_false_success(self):
        with patch.object(r,"ufw_status",return_value="absent"),patch.object(r,"firewall_layout") as check:
            info=self.real_inspect(self.req)
            self.assertEqual(info["ufw_layout"],"pending_install")
            check.assert_not_called()

    def test_firewall_boot_state_checked_at_inspect(self):
        self.fw_enabled="masked"
        data=self.real_inspect(self.req)
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"],"firewall_layout_unsupported")
        self.assertFalse(r.BASE.exists())

    def check_login_summary(self,expected,text):
        info=self.real_inspect(self.req)
        self.assertEqual(info["fail2ban"],expected)
        self.assertTrue(any(a[0]=="dpkg-query" and a[-1]=="fail2ban" for a in self.calls))
        with patch.object(cli,"transfer",return_value=info):
            for op in ("inspect","plan"):
                result=cli.safe(args("--ssh-port","2222"),op)
                self.assertTrue(result["ok"])
                self.assertEqual(result["fail2ban_summary"],text)
                if op=="plan":
                    self.assertEqual(result["fail2ban_status"],expected)
                    self.assertEqual(result["fail2ban"]["maxretry"],3)
                if expected=="absent":
                    self.assertNotIn("未启动",str(result))
        return info

    def test_login_protection_absent_and_installable(self):
        self.installed.remove("fail2ban")
        self.check_login_summary("absent","登录保护将在部署时安装。")
        exists=os.path.lexists
        def simulated_path(path):
            return False if str(path)=="/etc/fail2ban" else exists(path)
        with patch.object(r,"inspect",self.real_inspect),patch("remote.os.path.lexists",side_effect=simulated_path):
            result=r.apply(self.req)
        self.assertEqual(result["status"],"installed")
        self.assertIn("fail2ban",self.installed)
        self.assertEqual(self.real_inspect(self.req)["fail2ban"],"active")
        r.undo(r.state_read())
        self.assertNotIn("fail2ban",self.installed)
        self.assert_restored()

    def test_login_protection_installed_inactive(self):
        self.check_login_summary("inactive","登录保护已安装，当前未运行。")

    def test_login_protection_active(self):
        self.jail=["active","enabled"]
        self.check_login_summary("active","登录保护正在运行。")

    def test_login_protection_failed_service_still_blocks(self):
        self.jail=["failed","enabled"]
        info=self.real_inspect(self.req)
        self.assertEqual(info["fail2ban"],"inactive")
        with self.assertRaisesRegex(r.Stop,"fail2ban_check_failed"):
            r.protection_preflight(self.req,info)
        self.assertFalse(r.BASE.exists())

    def test_rollback_reports_actual_private_backup(self):
        r.apply(self.req)
        result=r.undo(r.state_read())
        archive=Path(result["private_backup"])
        self.assertEqual(result["status"],"rolled_back")
        self.assertEqual(archive.stat().st_mode & 0o777,0o700)
        self.assertEqual(result["backup_size"],r.backup_size(archive))
        self.assertRegex(result["backup_size"],r"^\d+(\.\d)? (B|KB|MB|GB|TB)$")
        self.assertIn("确认不再需要后可手动删除整个目录",result["backup_note"])
        for file in ("sing-box","config.json","state.json"):
            self.assertTrue((archive/file).is_file())
        self.assert_restored()

    def test_backup_size_failure_still_rolls_back(self):
        r.apply(self.req)
        with patch.object(r,"backup_size",side_effect=OSError("sensitive fixture")):
            result=r.undo(r.state_read())
        self.assertEqual(result["status"],"rolled_back")
        self.assertNotIn("backup_size",result)
        self.assertNotIn("sensitive fixture",str(result))
        self.assertIn("可手动删除",result["backup_note"])
        self.assertTrue(Path(result["private_backup"]).is_dir())
        self.assert_restored()

    def test_backup_counts_allocated_blocks_not_symlink_targets_or_duplicate_inodes(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)/"archive"
            folder.mkdir()
            sparse=folder/"sparse"
            with sparse.open("wb") as f:
                f.seek(100_000_000)
                f.write(b"x")
            os.link(sparse,folder/"link")
            outside=Path(tmp)/"outside"
            outside.write_bytes(b"x"*2_000_000)
            symlink=folder/"pointer"
            symlink.symlink_to(outside)
            actual=sum(p.lstat().st_blocks*512 for p in (folder,sparse,symlink))
            self.assertEqual(r.backup_size(folder),f"{actual/1000:.1f}".removesuffix(".0")+" KB")

"""Release regressions. All host paths and commands are temporary or simulated."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_core
import test_protection
import test_updates
import test_mcp_v2
import ezvps as cli
import handoff
import profiles
import remote as r
import replies


@contextlib.contextmanager
def machine(cls=test_protection.Machine):
    case=cls()
    try:
        case.setUp()
        assert r.BASE.is_relative_to(Path(tempfile.gettempdir()))
        yield case
    finally:
        case.doCleanups()


class Reversal(unittest.TestCase):
    def test_rescue_rule_survives_failed_rollback_retry(self):
        with machine() as host:
            r.apply(host.req)
            host.fail="ufw --force disable"
            with self.assertRaisesRegex(r.Stop,"fixture_failure"):
                r.undo(r.state_read())
            rules=r.FW_FILES[2]
            rescue=rules.read_bytes()+b"allow 2022/tcp\n"
            rules.write_bytes(rescue)
            with self.assertRaisesRegex(r.Stop,"firewall_changed_review"):
                r.undo(r.state_read())
            self.assertEqual(rules.read_bytes(),rescue)
            self.assertTrue((r.BASE/"ufw-original"/rules.name).is_file())

    def test_partial_restore_can_resume_unless_edited(self):
        for edited in (False,True):
            with self.subTest(edited=edited),machine() as host:
                r.apply(host.req)
                replace=r.replace_file
                def fail_last(path,*args):
                    if path==r.FW_FILES[-1]:
                        raise OSError("simulated interruption")
                    replace(path,*args)
                with patch.object(r,"replace_file",fail_last),self.assertRaises(OSError):
                    r.undo(r.state_read())
                if edited:
                    r.FW_FILES[2].write_bytes(b"rescue")
                    with self.assertRaisesRegex(r.Stop,"firewall_changed_review"):
                        r.undo(r.state_read())
                    self.assertEqual(r.FW_FILES[2].read_bytes(),b"rescue")
                else:
                    r.undo(r.state_read())
                    host.assert_restored()

    def test_first_install_does_not_overwrite_rescue_edit(self):
        with machine() as host:
            def drift(*args,**kwargs):
                if args[:3]==("ufw","allow","443/tcp"):
                    r.FW_FILES[2].write_bytes(b"rescue")
                    raise r.Stop("fixture_failure")
                return host.command(*args,**kwargs)
            with patch.object(r,"cmd",drift),self.assertRaisesRegex(r.Stop,"rollback_incomplete"):
                r.apply(host.req)
            self.assertEqual(r.FW_FILES[2].read_bytes(),b"rescue")
            self.assertTrue(r.STATE.exists())

    def test_fsync_failure_before_publish(self):
        for target in ("JAIL","TUNE","UNIT"):
            with self.subTest(target=target),machine() as host:
                orig=r.publish_system_file
                def faulty(state,path,data):
                    if path!=getattr(r,target):
                        return orig(state,path,data)
                    with patch.object(os,"fsync",side_effect=OSError("sync")):
                        orig(state,path,data)
                with patch.object(r,"publish_system_file",faulty),self.assertRaisesRegex(r.Stop,"__rolled_back"):
                    r.apply(host.req)
                host.assert_restored()
                self.assertFalse(list(r.BASE.parent.glob(".ezvps-*")))

    def test_interrupted_after_link_before_registration(self):
        for target in ("JAIL","TUNE","UNIT"):
            with self.subTest(target=target),machine() as host:
                link=os.link
                def crash(src,dst):
                    link(src,dst)
                    if dst==getattr(r,target):
                        raise OSError("after link")
                with patch.object(os,"link",crash), self.assertRaisesRegex(r.Stop,"__rolled_back"):
                    r.apply(host.req)
                host.assert_restored()

    def test_unowned_file_never_claimed(self):
        with machine() as host:
            def collide(src,dst):
                dst.write_bytes(b"external")
                raise FileExistsError()
            with patch.object(os,"link",collide),self.assertRaisesRegex(r.Stop,"rollback_incomplete"):
                r.apply(host.req)
            self.assertEqual(r.JAIL.read_bytes(),b"external")
            self.assertTrue(r.STATE.exists())

    def test_reload_failure_after_unlink_can_resume(self):
        with machine() as host:
            r.apply(host.req)
            def reload(*args,**kwargs):
                if args[:2]==("systemctl","daemon-reload") and not r.UNIT.exists():
                    raise r.Stop("reload_failed")
                return host.command(*args,**kwargs)
            with patch.object(r,"cmd",reload),self.assertRaisesRegex(r.Stop,"reload_failed"):
                r.undo(r.state_read())
            self.assertEqual(r.state_read()["removing"],str(r.UNIT))
            r.undo(r.state_read())
            host.assert_restored()

    def test_failed_apt_cannot_claim_new_package(self):
        with machine() as host:
            host.installed.remove("python3-systemd")
            def fail(*args,**kwargs):
                if args[0]=="apt-get" and "-y" in args and "install" in args:
                    host.installed.add("python3-systemd")
                    raise r.Stop("failed_apt-get")
                return host.command(*args,**kwargs)
            with patch.object(r,"cmd",fail), self.assertRaisesRegex(r.Stop,"rollback_incomplete") as e:
                r.apply(host.req)
            self.assertEqual(e.exception.pending_packages,["python3-systemd"])
            self.assertNotIn("new_packages",r.state_read())
            self.assertIn("python3-systemd",host.installed)
            self.assertFalse(any("purge" in a for a in host.calls))

    def test_automatic_backup_in_error(self):
        with machine() as host:
            host.fail="systemctl enable --now ezvps.service"
            stream=io.StringIO()
            with patch.object(r,"dispatch",r.apply),contextlib.redirect_stdout(stream):
                r.main(host.req)
            result=json.loads(stream.getvalue())
            self.assertFalse(result["ok"])
            backup=result["rollback"]
            self.assertTrue((Path(backup["private_backup"])/"config.json").is_file())
            self.assertIn("backup_size",backup)
            backup["private_backup"]="/opt/"+Path(backup["private_backup"]).name
            response=subprocess.CompletedProcess([],0,json.dumps(result).encode(),b"")
            with patch("ezvps.subprocess.run",return_value=response):
                local=cli.safe(test_core.args("--confirm"),"apply")
            self.assertEqual(local["rollback"]["private_backup"],backup["private_backup"])
            self.assertFalse(local["ok"])


class HostChecks(unittest.TestCase):
    def test_existing_rules_stop_before_install(self):
        with machine() as host:
            f=r.FW_FILES[2]
            f.write_bytes(f.read_bytes().replace(b"### END",b"-A ufw-user-input -p tcp --dport 80 -j ACCEPT\n### END"))
            before=f.read_bytes()
            with patch.object(r,"inspect",host.real_inspect):
                info=replies.inspection(r.inspect(host.req))
                self.assertTrue(info["has_user_rules"])
                self.assertIn("existing_firewall_rules",cli.plan(test_core.args(),info)["blockers"])
                with self.assertRaisesRegex(r.Stop,"existing_firewall_rules"):
                    r.apply(host.req)
            self.assertEqual(f.read_bytes(),before)
            self.assertFalse(r.BASE.exists())

    def test_drift_not_healthy(self):
        with machine() as host:
            r.apply(host.req)
            host.jail=["inactive","disabled"]
            host.sys=host.old.copy()
            result=r.apply(host.req)
            self.assertEqual(result["status"],"protection_changed")
            self.assertNotIn("sshd",result["protection"])
            self.assertEqual(result["protection"]["bbr_fq"],"changed")

    def test_export_requires_private_config(self):
        with machine() as host:
            r.apply(host.req)
            r.CONF.chmod(0o644)
            with self.assertRaisesRegex(r.Stop,"check_owner_permissions"):
                r.exports(host.req)

    def test_residual_fail2ban_blocks_plan(self):
        with machine() as host,patch.object(r,"package_status",return_value="config-files"):
            info=host.real_inspect(host.req)
            self.assertTrue(info["fail2ban_blocked"])
            self.assertIn("fail2ban_check_failed",cli.plan(test_core.args(),info)["blockers"])

    def test_unrecognized_previous_file_preserved(self):
        with machine(test_updates.ManagedHost):
            previous=r.BASE/"sing-box.previous"
            previous.write_bytes(b"other")
            with self.assertRaisesRegex(r.Stop,"managed_files_changed_review"):
                r.upgrade()
            self.assertEqual(previous.read_bytes(),b"other")

    def test_modified_state_blocks_recovery(self):
        with machine(test_updates.ManagedHost) as host:
            host.fail="persistent"
            with self.assertRaisesRegex(r.Stop,"change_incomplete"):
                r.upgrade()
            state=r.state_read()
            state["external"]=True
            r.save_state(state)
            host.fail=None
            with self.assertRaisesRegex(r.Stop,"managed_files_changed_review"):
                r.recover_change()
            self.assertTrue(r.state_read()["external"])

    @unittest.skipUnless(importlib.util.find_spec("mcp"),"MCP SDK required")
    def test_stale_review_cannot_remove_replacement(self):
        tools=test_mcp_v2.LocalGrants().register("--ssh-port","2222","--grant","rollback")
        with machine() as host:
            def tx(args,op):
                req=cli.request(args,op)
                if op=="inspect":
                    return host.real_inspect(req)
                self.assertIn("review_revision",req)
                with self.assertRaisesRegex(r.Stop,"stale_review"):
                    r.check_revision(req)
                raise cli.PublicError("stale_review")
            r.apply(host.req)
            with patch.object(cli,"transfer",tx):
                plan=tools["ezvps_review"]()
                r.undo(r.state_read())
                r.apply(host.req)
                self.assertEqual(tools["ezvps_commit"](plan["plan_id"])["error"],"stale_review")
                self.assertTrue(host.started and r.STATE.exists())


class ClientChecks(unittest.TestCase):
    def test_private_and_external_actions_require_consent(self):
        with patch.object(cli,"transfer") as transfer:
            for op in ("probe","verify","export"):
                self.assertEqual(cli.safe(test_core.args(),op)["error"],"explicit_confirmation_required")
            transfer.assert_not_called()

    def test_demo_only_checks_offline_file(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(cli,"core_check",return_value="passed") as check:
            args=cli.parser().parse_args(["demo","--mihomo","mock","--out",str(Path(tmp)/"out")])
            self.assertTrue(cli.safe(args,"demo")["ok"])
            self.assertEqual([c.args[1].name for c in check.call_args_list],["EzVps-Example-Offline.yaml"])

    def test_import_rejects_changed_scope_and_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)/"private"
            profiles.generate([test_core.client()],dest)
            path=dest/"EzVps.yaml"
            path.write_text(path.read_text().replace("allow-lan: false","allow-lan: true"))
            with self.assertRaises(ValueError):
                profiles.validate_export(path)
            with patch.object(handoff,"LocalDelivery") as server:
                handoff.worker(path,dest/"EzVps-Import-test.html","a"*64)
                server.assert_not_called()

    def test_unexpected_fields_and_error_suppressed(self):
        doc={"users":["sam"],"stats":False,"unknown":"secret-marker"}
        self.assertNotIn("secret-marker",str(replies.result("list-users",doc,"")))
        doc={"ufw_tcp":[22,443],"bbr_fq":"enabled",
             "sshd":dict(r.JAIL_VALUES,extra="secret-marker")}
        self.assertNotIn("secret-marker",str(replies.protection(doc)))
        response=subprocess.CompletedProcess([],0,b'{"ok":false,"error":"secret-marker"}',b"")
        with patch("ezvps.subprocess.run",return_value=response):
            out=cli.safe(test_core.args(),"inspect")
        self.assertEqual(out["error"],"remote_failed")
        self.assertNotIn("secret-marker",str(out))

    def test_wrong_egress_is_not_success(self):
        with patch.object(cli,"transfer",return_value={"ipv4":"192.0.2.42"}),patch("ezvps.subprocess.run") as proc:
            proc.return_value=subprocess.CompletedProcess([],0,b"192.0.2.43",b"")
            result=cli.safe(test_core.args("--confirm"),"verify")
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"],"egress_mismatch")


class TransactionBoundaries(unittest.TestCase):
    def test_successful_apt_noop_cannot_claim_other_installation(self):
        with machine() as host:
            host.installed.remove("python3-systemd")
            def noop(*args,**kwargs):
                if args[0]=="apt-get" and "-y" in args and "install" in args:
                    host.installed.add("python3-systemd")
                    return "0 newly installed"
                return host.command(*args,**kwargs)
            with patch.object(r,"cmd",noop),self.assertRaisesRegex(r.Stop,"package_ownership_unknown"):
                r.apply(host.req)
            self.assertNotIn("new_packages",r.state_read())
            self.assertIn("python3-systemd",host.installed)
            self.assertFalse(any("purge" in a for a in host.calls))

    def test_previous_release_ready_firewall_record(self):
        with machine() as host:
            r.apply(host.req)
            state=r.state_read()
            del state["firewall"]["working"]
            state.pop("created_files")
            r.save_state(state)
            r.undo(r.state_read())
            host.assert_restored()

    def test_legacy_partial_firewall_record_is_not_trusted(self):
        with machine() as host:
            r.apply(host.req)
            state=r.state_read()
            del state["firewall"]["working"],state["firewall"]["applied"]
            before=[p.read_bytes() for p in r.FW_FILES]
            with self.assertRaisesRegex(r.Stop,"firewall_changed_review"):
                r.undo(state)
            self.assertEqual([p.read_bytes() for p in r.FW_FILES],before)

    def test_new_install_review_cannot_be_reused(self):
        with machine() as host:
            request=dict(host.req,review_revision=r.review_revision())
            r.check_revision(request)
            r.apply(host.req)
            with self.assertRaisesRegex(r.Stop,"stale_review"):
                r.check_revision(request)
            self.assertTrue(host.started)

    def test_recovery_review_is_bound_to_one_change(self):
        with machine(test_updates.ManagedHost) as host:
            host.fail="persistent"
            with self.assertRaisesRegex(r.Stop,"change_incomplete"):
                r.upgrade()
            req=dict(host.req,op="recover",review_revision=r.review_revision())
            r.check_revision(req)
            host.fail=None
            r.recover_change()
            host.fail="persistent"
            with self.assertRaisesRegex(r.Stop,"change_incomplete"):
                r.upgrade()
            with self.assertRaisesRegex(r.Stop,"stale_review"):
                r.check_revision(req)

    def test_original_state_journal_cannot_be_edited_in_place(self):
        with machine(test_updates.ManagedHost) as host:
            host.fail="persistent"
            with self.assertRaisesRegex(r.Stop,"change_incomplete"):
                r.upgrade()
            old=r.BASE/".change"/"old-state"
            old.write_text(old.read_text()+" ")
            with self.assertRaisesRegex(r.Stop,"managed_files_changed_review"):
                r.recover_change()

    def test_live_status_success_reply(self):
        with machine(test_updates.ManagedHost) as host:
            data=r.exports(host.req)
            data["unknown"]="private-marker"
            data["nodes"][0]["extra"]="private-marker"
            reply=replies.result("export",data,test_core.IP)
            self.assertEqual(reply["listeners"],[443,24443])
            self.assertNotIn("private-marker",str(reply))

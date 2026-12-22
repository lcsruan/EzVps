"""Exercise the actual MCP tool callbacks without an SSH connection."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ezvps as cli


class Registry:
    def __init__(self):
        self.tools = {}

    def tool(self):
        return lambda fn: self.tools.setdefault(fn.__name__, fn)

    def run(self, transport):
        if transport != "stdio":
            raise AssertionError(transport)


@unittest.skipUnless(importlib.util.find_spec("mcp"), "install requirements-mcp.txt")
class LocalGrants(unittest.TestCase):
    def register(self, *flags):
        args = cli.parser().parse_args(["serve", "--host", "93.184.216.34", *flags])
        registry = Registry()
        with patch("mcp.server.fastmcp.FastMCP", return_value=registry):
            cli.serve(args)
        return registry.tools

    def test_read_only_tools(self):
        extra = {"ezvps_list_users", "ezvps_usage"}
        writes = {"ezvps_commit", "ezvps_review"}
        normal = set(self.register())
        self.assertTrue(extra <= normal)
        self.assertFalse(writes & normal)

    def test_owner_protected_before_ssh(self):
        with patch.object(cli, "transfer") as transfer:
            with self.assertRaisesRegex(cli.PublicError, "owner_is_protected"):
                self.register("--grant", "revoke-user", "--account", "owner")
            transfer.assert_not_called()

    def test_fresh_review_pinned_member_single_use(self):
        tools = self.register("--grant", "add-user", "--account", "sam")
        review, commit = tools["ezvps_review"], tools["ezvps_commit"]
        with patch.object(cli, "safe", return_value={"ok": True, "revision":"a"*64}) as run:
            self.assertFalse(commit("anything")["ok"])
            old = review()["plan_id"]
            latest = review()
            self.assertEqual(latest["review"]["member"], "sam")
            self.assertNotEqual(latest["plan_id"], old)
            self.assertFalse(commit(old)["ok"])
            self.assertTrue(commit(latest["plan_id"])["ok"])
            args, op = run.call_args.args
            self.assertEqual(op, "add-user")
            self.assertTrue(args.confirm)
            self.assertEqual(cli.request(args, op)["member"], "sam")
            self.assertFalse(commit(latest["plan_id"])["ok"])
            self.assertFalse(review()["ok"])
            self.assertEqual(run.call_count, 3)

    def test_failed_review_revokes_previous_plan(self):
        tools = self.register("--grant", "upgrade")
        with patch.object(cli, "safe", side_effect=[{"ok": True, "revision":"a"*64}, {"ok": False}]) as run:
            old = tools["ezvps_review"]()["plan_id"]
            self.assertFalse(tools["ezvps_review"]()["ok"])
            self.assertFalse(tools["ezvps_commit"](old)["ok"])
            self.assertEqual(run.call_count, 2)

    def test_failed_commit_still_consumes_grant(self):
        tools = self.register("--grant", "enable-stats", "--stats-port", "13214")
        with patch.object(cli, "safe", side_effect=[{"ok": True, "revision":"a"*64}, {"ok": False}]) as run:
            latest = tools["ezvps_review"]()
            self.assertEqual(latest["review"]["stats_port"], 13214)
            self.assertFalse(tools["ezvps_commit"](latest["plan_id"])["ok"])
            self.assertFalse(tools["ezvps_commit"](latest["plan_id"])["ok"])
            self.assertEqual(run.call_count, 2)

    def test_unsupported_install_never_receives_grant(self):
        tools=self.register("--grant","apply")
        for info in ({"ID":"ubuntu","VERSION_ID":"22.04","os_supported":False},
                     {"ID":"ubuntu","VERSION_ID":"24.04","os_supported":True,"ufw_layout":"unsupported"}):
            with patch.object(cli,"transfer",return_value=info) as tx:
                review=tools["ezvps_review"]()
                self.assertFalse(review["ok"])
                self.assertNotIn("plan_id",review)
                self.assertFalse(tools["ezvps_commit"]("stale")["ok"])
                self.assertEqual(tx.call_count,1)
                self.assertEqual(tx.call_args.args[1],"inspect")

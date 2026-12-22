"""Real stdio MCP session tests, without connecting to a remote VPS."""
import asyncio
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]


@unittest.skipUnless(importlib.util.find_spec("mcp"),"install requirements-mcp.txt for stdio integration")
class Stdio(unittest.TestCase):
    async def session(self, *extra):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        with tempfile.TemporaryDirectory() as temp:
            # Real stdio, with the remote boundary replaced in the child too.
            entry=Path(temp)/"test_host.py"
            entry.write_text(
                "import sys\nsys.path.insert(0,"+repr(str(ROOT))+")\n"
                "import ezvps\n"
                "def fake(a,op):\n"
                "    assert op == 'inspect' and not a.confirm\n"
                "    return dict(ID='ubuntu', VERSION_ID='24.04', os_supported=True, ufw_layout='supported')\n"
                "ezvps.transfer=fake\nezvps.serve(ezvps.parser().parse_args())\n",encoding="utf-8")
            spec=StdioServerParameters(command=sys.executable,
                 args=[str(entry),"serve",*extra],env={"HOME":temp,"USERPROFILE":temp})
            async with stdio_client(spec) as (reader,writer):
                async with ClientSession(reader,writer) as c:
                    await c.initialize()
                    names={t.name for t in (await c.list_tools()).tools}
                    self.assertTrue({"ezvps_demo"} <= names)
                    self.assertNotIn("shell",names)
                    if "--grant" in extra:
                        self.assertIn("ezvps_review",names)
                        reply=await c.call_tool("ezvps_commit",{"plan_id":"unreviewed"})
                        data=reply.structuredContent or json.loads(reply.content[0].text)
                        self.assertFalse(data["ok"])
                    else:
                        self.assertNotIn("ezvps_commit",names)
                        self.assertNotIn("ezvps_review",names)
                    if "--host" in extra:
                        reply=await c.call_tool("ezvps_plan",{})
                        data=reply.structuredContent or json.loads(reply.content[0].text)
                        self.assertEqual(data["listen_tcp"],[443])
                        self.assertEqual(data["VERSION_ID"],"24.04")
                        self.assertTrue(data["os_supported"])
                        self.assertNotIn("ezvps_export",names)
                    else:
                        self.assertEqual(names,{"ezvps_demo"})
                        for fn,expected in [("ezvps_demo","EzVps-Example.yaml")]:
                            reply=await c.call_tool(fn,{})
                            data=reply.structuredContent or json.loads(reply.content[0].text)
                            self.assertTrue(data["ok"])
                            self.assertTrue((Path(data["output"])/expected).is_file())
                            self.assertNotIn("vless://",str(data))

    def test_offline(self):
        asyncio.run(self.session())

    def test_pinned_default(self):
        asyncio.run(self.session("--host","93.184.216.34"))

    def test_reject_unreviewed_commit(self):
        asyncio.run(self.session("--host","93.184.216.34","--grant","apply"))

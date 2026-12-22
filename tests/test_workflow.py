"""Check the single onboarding path, with no provider login or real SSH."""
import http.client
import json
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import ezvps as cli
import profiles as pf
from test_core import args,client


class Onboarding(unittest.TestCase):
    def test_first_screen_and_ordered_fallbacks(self):
        first=(ROOT/"README.md").read_text(encoding="utf-8")
        self.assertLess(len(first),850)
        self.assertIn("> 请先读 AGENTS.md",first)
        self.assertLess(first.index("**手机**"),first.index("**电脑**"))
        self.assertLess(first.index("**小火箭**"),first.index("**手机 Clash**"))
        self.assertEqual(first.count("\n> "),1)
        for item in ("仓库链接","压缩包","扫码","EzVps.conf","EzVps.yaml","隔空投送","同设备","公开服务"):
            self.assertIn(item,first)
        self.assertNotIn("python ",first)
        doc=(ROOT/"AGENTS.md").read_text(encoding="utf-8")
        core=doc[doc.index("## 3 ·"):doc.index("## 4 ·")]
        self.assertLess(core.index("① 安全凭证库"),core.index("② 粘贴公钥"))
        self.assertLess(core.index("② 粘贴公钥"),core.index("③ 本机密码提示"))
        for word in ("安全凭证表单","不索要聊天明文密码","服务器识别码","完全一致","不显示字符","入站规则","password:"):
            self.assertIn(word,core)
        self.assertNotIn("\u6307\u7eb9",doc)
        svg=ET.parse(ROOT/"docs"/"key-guide.svg").getroot()
        self.assertTrue(svg.tag.endswith("svg"))
        self.assertIn("公钥","".join(svg.itertext()))

    def test_commands_are_scoped(self):
        self.assertEqual(set(cli.OPS),{"demo","plan","inspect","apply","probe","verify","export",
            "list-users","add-user","revoke-user","usage","upgrade","rollback","install",
            "enable-stats","disable-stats","recover","serve"})
        self.assertNotIn("password",vars(args()))
        self.assertEqual(len(list((ROOT/"examples").glob("*"))),8)
        self.assertTrue(all(p.name.startswith("EzVps-Example") for p in (ROOT/"examples").iterdir()))

    def test_docs_reference_existing_files(self):
        for page in ROOT.rglob("*.md"):
            if any(x.startswith(".") for x in page.relative_to(ROOT).parts):
                continue
            for href in re.findall(r"\]\(([^)]+)\)",page.read_text(encoding="utf-8")):
                if not href.startswith(("https://","#")):
                    filename,_,anchor=href.partition("#")
                    target=page.parent/filename
                    self.assertTrue(target.is_file(),href)
                    if anchor:
                        headings=re.findall(r"^#{1,6} +(.+)$",target.read_text(encoding="utf-8"),re.M)
                        self.assertIn(anchor,[h.strip().lower().replace(" ","-") for h in headings],href)

    def test_submit_to_private_page_to_download(self):
        # The SSH boundary is simulated. The renderer, detached local process,
        # link encoding, HTTP download, private directory and cleanup are real.
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)/"private"
            a=args("--install","--confirm","--out",str(dest))
            n=client()
            with patch.object(cli,"transfer",return_value={"nodes":[n],"status":"installed"}):
                result=cli.safe(a,"apply")
            self.assertTrue(result["ok"],result.get("error"))
            link=result["import"]
            self.assertTrue(link["same_device_only"])
            self.assertEqual(link["expires_in_seconds"],120)
            page=Path(link["page"])
            uri=re.search(r'href="([^"]+)"',page.read_text(encoding="utf-8"))[1]
            target=urlsplit(parse_qs(urlsplit(uri).query)["url"][0])
            self.assertEqual(target.hostname,"127.0.0.1")
            self.assertEqual(urlsplit(uri).scheme,"clash")
            for secret in [n["uuid"],n["public_key"],n["short_id"],target.path,"vless://"]:
                self.assertNotIn(secret,json.dumps(result))
            conn=http.client.HTTPConnection(target.hostname,target.port,timeout=4)
            try:
                conn.request("GET",target.path)
                response=conn.getresponse()
                self.assertEqual(response.status,200)
                self.assertEqual(response.read(),(dest/"EzVps.yaml").read_bytes())
            finally:
                conn.close()
            for _ in range(100):
                if not page.exists():
                    break
                time.sleep(.02)
            self.assertFalse(page.exists())
            self.assertEqual(pf.validate_export(dest/"EzVps.yaml"),n)

    def test_terminal_only_and_checked_login(self):
        a=args("--interactive")
        with patch("ezvps.sys.stdin.isatty",return_value=False),patch("ezvps.subprocess.run") as run:
            self.assertEqual(cli.safe(a,"inspect")["error"],"tty_required_for_password")
            run.assert_not_called()
        self.assertIn("StrictHostKeyChecking=yes",cli.ssh_args(a))
        self.assertIn("NumberOfPasswordPrompts=1",cli.ssh_args(a))

    def test_failed_login_never_echoes_mock_input(self):
        a=args()
        with patch("ezvps.subprocess.run") as run:
            run.return_value.returncode=255
            run.return_value.stderr=b"Host key verification failed. private-value"
            result=cli.safe(a,"inspect")
        self.assertFalse(result["ok"])
        self.assertNotIn("private-value",json.dumps(result))
        self.assertIn("识别码",result["message"])

    def test_image_choice_and_explicit_wipe_consent(self):
        text=(ROOT/"AGENTS.md").read_text(encoding="utf-8")
        first=text[text.index("## 1 ·"):text.index("## 2 ·")]
        for token in ("系统 / 镜像","下拉框","Ubuntu 24.04 LTS","Debian 12","Debian 13","x86_64","arm64",
                      "空白机","亲口明确确认","清空系统盘","同意","用途不清","保留","重装系统","image-guide.svg"):
            self.assertIn(token,first)
        self.assertTrue(any(x.startswith("> ") and "Ubuntu 24.04 LTS" in x for x in first.splitlines()))
        svg=ET.parse(ROOT/"docs"/"image-guide.svg").getroot()
        self.assertIn("清空系统盘","".join(svg.itertext()))

    def test_host_identity_tiers(self):
        text=(ROOT/"AGENTS.md").read_text(encoding="utf-8")
        part=text[text.index("### ①"):text.index("## 4 ·")]
        for a,b in (("### ①","### ②"),("### ②","### ③")):
            tier=part[part.index(a):part.index(b)]
            for phrase in ("已认证的服务商控制台","服务器识别码","自行核验","写入可信主机记录","用户无需","读不到"):
                self.assertIn(phrase,tier)
            self.assertNotIn("再输 yes",tier)
        last=part[part.index("### ③"):]
        for phrase in ("完整","复制","完全一样再输 yes","没有可信对照来源时停止","不得自动同意",
                       "StrictHostKeyChecking=yes","known_hosts","密码仅交给本机"):
            self.assertIn(phrase,last)

    def test_direct_apply_reports_remote_image_safely(self):
        with tempfile.TemporaryDirectory() as tmp,patch("ezvps.subprocess.run") as proc:
            proc.return_value.returncode=0
            proc.return_value.stdout=json.dumps({"ok":False,"error":"unsupported_os",
                "system":{"ID":"ubuntu","VERSION_ID":"22.04","secret":"never-echo"}}).encode()
            output=Path(tmp)/"profiles"
            result=cli.safe(args("--confirm","--out",str(output)),"apply")
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"],"unsupported_os")
            self.assertIn("Ubuntu 22.04",result["message"])
            self.assertNotIn("never-echo",json.dumps(result))
            self.assertFalse(output.exists())

    def test_first_import_wait_and_rollback_guidance(self):
        readme=(ROOT/"README.md").read_text(encoding="utf-8")
        self.assertGreater(readme.index("首次打开等十几秒，规则下载完再测。"),readme.index("**同设备 Clash**"))
        delivery=(ROOT/"AGENTS.md").read_text(encoding="utf-8").split("## 5 ·")[1]
        for word in ("首次打开等十几秒","不要重复导入","不要改节点设置","超过一分钟",
                     "首次导入报错","EzVps-Offline.yaml","完整路径","大小","手动删除"):
            self.assertIn(word,delivery)
        clients=(ROOT/"docs"/"clients.md").read_text(encoding="utf-8").split("### 首次导入报错")[1]
        self.assertIn("十几秒",clients)
        self.assertIn("规则下载完成",clients)

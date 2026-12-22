"""Ephemeral loopback delivery for a single confirmed local import."""
import hashlib
import html
import http.server
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import quote

TTL=120


class OneFile(http.server.BaseHTTPRequestHandler):
    def log_message(self,*unused):
        pass

    def do_HEAD(self):
        self.send(False)

    def do_GET(self):
        self.send(True)

    def send(self,body):
        s=self.server
        valid=(self.client_address[0]=="127.0.0.1" and
               self.headers.get_all("Host")==[s.authority] and
               self.headers.get("Origin") is None and
               self.headers.get("Sec-Fetch-Site") not in ("cross-site","same-site")
               and time.monotonic()<s.expires and not s.used and
               secrets.compare_digest(self.path.encode(),s.key.encode()))
        if not valid:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type","application/yaml")
        self.send_header("Content-Disposition",'attachment; filename="EzVps.yaml"')
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Length",str(len(s.data)))
        self.end_headers()
        if body:
            s.used=True
            self.wfile.write(s.data)


class LocalDelivery(http.server.HTTPServer):
    allow_reuse_address=False
    def __init__(self,data,ttl=TTL):
        super().__init__(("127.0.0.1",0),OneFile)
        self.timeout=.25
        self.expires=time.monotonic()+ttl
        self.used=False
        self.data=data
        self.authority="127.0.0.1:"+str(self.server_port)
        self.key="/"+secrets.token_urlsafe(32)+"/EzVps.yaml"

    def get_request(self):
        conn,addr=super().get_request()
        conn.settimeout(1.5)
        return conn,addr

    def handle_error(self,*unused):
        pass

    def link(self):
        return "clash://install-config?url="+quote("http://"+self.authority+self.key,safe="")

    def wait(self):
        while not self.used and time.monotonic()<self.expires:
            self.handle_request()


def page(uri):
    return ("""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>EzVps · 导入</title><style>
body{background:#0e181c;color:#f0f7f8;font:17px/1.7 system-ui;margin:14vh auto;width:min(88%,32rem)}
small{color:#81dccc;letter-spacing:.15em}h1{font-size:1.7em}
a{background:#92ebda;display:block;text-align:center;text-decoration:none;color:#082519;
border-radius:10px;padding:14px;font-weight:700}p{color:#cbdbde}</style>
<small>EZVPS / LOCAL</small><h1>在这台设备上导入配置</h1>
<p>点击后，在客户端里允许导入，再选中 EzVps 并启用规则模式。</p>
<a href="__APP__">打开 Clash 导入</a>
<p>链接自生成起 2 分钟内有效，只能下载一次。请勿分享本页。没反应时，请在客户端打开同目录的 EzVps.yaml 文件。</p></html>""").replace("__APP__",html.escape(uri,quote=True)).encode()


def validate(path):
    if path.name not in ("EzVps.yaml","EzVps-Offline.yaml") or path.is_symlink():
        raise ValueError("need_private_yaml")
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or not (1<=st.st_size<=2_000_000):
        raise ValueError("need_private_yaml")
    if os.name=="posix" and (st.st_uid!=os.getuid() or st.st_mode & 0o077 or
                             path.parent.stat().st_uid!=os.getuid() or path.parent.stat().st_mode & 0o077):
        raise ValueError("need_private_yaml")


def worker(path,out,expected=None):
    validate(path)
    if out.parent!=path.parent or not out.name.startswith("EzVps-Import-") or out.suffix!=".html":
        return
    raw=path.read_bytes()
    if expected is not None and not secrets.compare_digest(hashlib.sha256(raw).hexdigest(),expected):
        return
    with LocalDelivery(raw) as server:
        body=page(server.link())
        with os.fdopen(os.open(out,os.O_CREAT|os.O_WRONLY|os.O_EXCL,0o600),"wb") as f:
            f.write(body)
        try:
            server.wait()
        finally:
            if out.is_file() and not out.is_symlink() and out.read_bytes()==body:
                out.unlink()


def launch(path,expected):
    path=Path(path).expanduser().absolute()
    validate(path)
    out=path.parent/("EzVps-Import-"+secrets.token_hex(6)+".html")
    opts={"start_new_session":True} if os.name=="posix" else {
        "creationflags":subprocess.CREATE_NO_WINDOW|subprocess.CREATE_NEW_PROCESS_GROUP}
    proc=subprocess.Popen([sys.executable,"-I",str(Path(__file__).resolve()),"--confirmed",str(path),str(out),expected],
        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True,**opts)
    for _ in range(100):
        if out.exists() and out.stat().st_size>0:
            # A long-lived MCP host must reap the child when the page expires.
            # A short CLI invocation may exit while the detached importer runs.
            threading.Thread(target=proc.wait,name="ezvps-import-reaper",daemon=True).start()
            return {"page":str(out),"expires_in_seconds":TTL,"same_device_only":True}
        if proc.poll() is not None:
            break
        time.sleep(.04)
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    out.unlink(missing_ok=True)
    raise ValueError("import_page_failed")


if __name__=="__main__":
    if len(sys.argv)==5 and sys.argv[1]=="--confirmed":
        worker(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4])

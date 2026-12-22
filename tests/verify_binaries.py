"""Opt-in integration using owner-supplied binaries. No SSH, package install or public listener."""
import argparse
import base64
import http.client
from http.server import BaseHTTPRequestHandler,HTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import profiles as pf
import remote as r


def unused():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]


def check_sb(doc,path):
    r.write_new(path,json.dumps(doc))
    r.cmd(r.BIN,"check","-c",path,cwd=path.parent)


def traffic_test(work):
    """Compare process counters against a known local upload and download."""
    upload=1024**2
    download=2*upload

    class Echo(BaseHTTPRequestHandler):
        def log_message(self,*a):
            pass

        def do_POST(self):
            if int(self.headers.get("Content-Length","0"))!=upload or len(self.rfile.read(upload))!=upload:
                self.send_error(400)
                return
            self.send_response(200)
            self.send_header("Content-Length",str(download))
            self.end_headers()
            self.wfile.write(b"x"*download)

    with HTTPServer(("127.0.0.1",0),Echo) as origin:
        thread=threading.Thread(target=origin.serve_forever,daemon=True)
        thread.start()
        proxy=unused()
        api=unused()
        while api==proxy:
            api=unused()
        token=secrets.token_urlsafe(24)
        doc={"inbounds":[{"type":"http","tag":"in","listen":"127.0.0.1","listen_port":proxy,
                           "users":[{"username":"tester","password":token}]}],
             "outbounds":[{"tag":"direct","type":"direct"}]}
        r.configure_stats(doc,api,["tester"])
        config=work/"traffic.json"
        check_sb(doc,config)
        with subprocess.Popen([str(r.BIN),"run","-c",str(config)],cwd=work,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as service:
            try:
                for _ in range(100):
                    if service.poll() is not None:
                        raise r.Stop("local_core_failed")
                    try:
                        with socket.create_connection(("127.0.0.1",proxy),timeout=.3):
                            break
                    except OSError:
                        time.sleep(.05)
                conn=http.client.HTTPConnection("127.0.0.1",proxy,timeout=15)
                try:
                    auth="Basic "+base64.b64encode(("tester:"+token).encode()).decode()
                    conn.request("POST",f"http://127.0.0.1:{origin.server_port}/check",
                                 b"x"*upload,headers={"Proxy-Authorization":auth,"Connection":"close"})
                    resp=conn.getresponse()
                    r.need(resp.status==200 and len(resp.read())==download,"local_transfer_failed")
                finally:
                    conn.close()
                time.sleep(.4)
                data=r.decode_stats(r.fetch_stats(api),["tester"])[0]
                for k,n in (("up_bytes",upload),("down_bytes",download)):
                    r.need(.9*n<=data[k]<=1.1*n,"counter_out_of_tolerance")
                print("Local test, bytes:",data["up_bytes"],data["down_bytes"])
            finally:
                origin.shutdown()
                service.terminate()
                try:
                    service.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    service.kill()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--sing-box",type=Path,required=True)
    parser.add_argument("--mihomo",type=Path,required=True)
    parser.add_argument("--stats",action="store_true",help="check local HTTP transfer with V2Ray stats")
    parser.add_argument("--online",action="store_true",help="allow live downloads of community rules")
    parser.add_argument("--mmdb",type=Path,help="optional Country.mmdb for older cores")
    args=parser.parse_args()
    r.BIN=args.sing_box.resolve(strict=True)
    mihomo=args.mihomo.resolve(strict=True)
    with tempfile.TemporaryDirectory() as d:
        work=Path(d)
        ins=r.inbound(443,"example.org")
        ins["listen"]="127.0.0.1"
        cfg=r.server_config([ins])
        check_sb(cfg,work/"base.json")
        r.edit_member(cfg,"add-user","tester")
        check_sb(cfg,work/"added.json")
        node=r.node_from(cfg,443,"tester")
        # Only parse, never dial the address. The generated user exists on no public service.
        node["server"]="93.184.216.34"
        export=work/"export"
        pf.generate([node],export,offline=not args.online)
        r.need(pf.validate_export(export/"EzVps.yaml")==node,"identity_mismatch")
        r.cmd(r.BIN,"check","-c",export/"EzVps-sing-box.json",cwd=work)
        if args.mmdb:
            shutil.copyfile(args.mmdb,work/"Country.mmdb")
        r.cmd(mihomo,"-t","-d",work,"-f",export/"EzVps.yaml",cwd=work,timeout=120)
        r.edit_member(cfg,"revoke-user","tester")
        r.need(node["uuid"] not in json.dumps(cfg),"revoke_failed")
        check_sb(cfg,work/"revoked.json")
        print("sing-box server and client, added user's Mihomo profile and revocation passed.")
        if args.stats:
            traffic_test(work)


if __name__=="__main__":
    try:
        main()
    except r.Stop as exc:
        sys.exit(str(exc))
    except Exception:
        sys.exit("Check executable paths, dependencies and local permissions. Private details suppressed.")

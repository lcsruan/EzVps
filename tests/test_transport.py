"""A real h2c loopback server with fixed counters exercises curl, trailers and message framing."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import remote
from test_updates import stat,frame

FIXTURE=r"""
const http2=require('http2'),server=http2.createServer();
server.on('stream',(stream,head)=>{
  let n=0,ok=true;
  stream.on('data',v=>{ for(const byte of v) if(byte!==0) ok=false; n+=v.length; });
  stream.on('end',()=>{
    const good=ok && n===5 && head[':path']==='/v2ray.core.app.stats.command.StatsService/QueryStats'
        && head['te']==='trailers' && head['content-type']==='application/grpc';
    stream.respond({':status':200,'content-type':'application/grpc'},{waitForTrailers:true});
    stream.on('wantTrailers',()=>stream.sendTrailers({'grpc-status':good?'0':'2'}));
    stream.end(Buffer.from(process.argv[1],'hex'));
  });
});
server.listen(0,'127.0.0.1',()=>console.log(server.address().port));
"""


class StatsTransport(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node") and shutil.which("curl"),"requires Node and curl")
    def test_curl_http2_query(self):
        if b"HTTP2" not in subprocess.check_output(["curl","-q","--version"]):
            self.skipTest("curl lacks HTTP/2")
        msg=frame(stat("owner","up",1_048_576)+stat("sam","down",11_100_010))
        with subprocess.Popen(["node","-e",FIXTURE,msg.hex()],stdout=subprocess.PIPE) as srv:
            try:
                data=remote.fetch_stats(int(srv.stdout.readline()))
                self.assertEqual(data,msg)
                self.assertEqual(remote.decode_stats(data,["owner","sam"])[1]["down_bytes"],11_100_010)
            finally:
                srv.terminate()
                srv.wait(timeout=4)

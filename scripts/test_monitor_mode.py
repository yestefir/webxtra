"""Monitor mode must observe, never break a page.

Usage: python scripts/test_monitor_mode.py <waf binary> <rules dir>

Starts the engine against a stub upstream and checks that an inspectable
response over the inspection limit is forwarded in monitor mode and refused
with 502 in block mode, and that a forged RSC chunk is denied only in block mode.
"""
import sys, subprocess, time, http.server, threading, urllib.request, urllib.error, pathlib, tempfile
exe, rules = sys.argv[1], sys.argv[2]
class U(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        body=(b"var a=1;"*100000) if self.path=="/big.js" else b"ok"
        self.send_response(200); self.send_header("Content-Type","text/javascript" if self.path=="/big.js" else "text/html")
        self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
    do_POST=do_GET
up=http.server.ThreadingHTTPServer(("127.0.0.1",0),U); threading.Thread(target=up.serve_forever,daemon=True).start()
def run(mode,port):
    d=pathlib.Path(tempfile.mkdtemp())
    cfg=f"""mode: {mode}
sites:
  - name: t
    listen: "127.0.0.1:{port}"
    upstream: "http://127.0.0.1:{up.server_address[1]}"
rules_dir: {rules}
frameworks_dir: {rules}/frameworks
managed_dir: {d}/m
"""
    (d/"w.yml").write_text(cfg)
    p=subprocess.Popen([exe,str(d/"w.yml")],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    time.sleep(3)
    def req(path,method="GET",h={}):
        r=urllib.request.Request(f"http://127.0.0.1:{port}{path}",method=method,headers=h,data=(b'{"status":"resolved_model"}' if method=="POST" else None))
        try:
            with urllib.request.urlopen(r,timeout=10) as x: return x.status,len(x.read())
        except urllib.error.HTTPError as e: return e.code,0
    out={"big":req("/big.js")}
    out["forged"]=req("/","POST",{"Content-Type":"text/x-component","Next-Action":"made-up-id"}); out["after"]=req("/")
    p.kill(); return out
monitor = run("monitor", 18101)
block = run("block", 18102)
print("monitor", monitor)
print("block  ", block)
expected = (
    monitor["big"] == (200, 800000) and monitor["forged"][0] == 200 and monitor["after"][0] == 200
    and block["big"][0] == 502 and block["forged"][0] == 403 and block["after"][0] == 403
)
print("OK" if expected else "FAIL")
sys.exit(0 if expected else 1)

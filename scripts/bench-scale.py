#!/usr/bin/env python3
"""Start, memory, speed and reload with thousands of routes, on local Docker.

  scripts/bench-scale.py IMAGE [--ready]

--ready: wait for `--healthcheck --ready` (0.1.0-beta.2 and later). Needs the
image ployrix-gateway-bench:dev (scripts/build-image.sh). Its containers and
network are named pgws-* and pgwscale, and are removed at the end.
"""
import json,subprocess as sp,sys,tempfile,time,re,os
if len(sys.argv)<2: sys.exit(__doc__)
S=tempfile.mkdtemp(prefix="pgwscale-"); NET="pgwscale"
def sh(*a,**k): return sp.run(a,capture_output=True,text=True,**k)
sh("docker","network","create",NET)
sh("docker","run","-d","--rm","--name","pgws-be","--network",NET,"ployrix-gateway-bench:dev","/bench-backend","0.0.0.0:8080")
ip=sh("docker","inspect","-f","{{(index .NetworkSettings.Networks \""+NET+"\").IPAddress}}","pgws-be").stdout.strip()
def doc(n,kind,rev="a"):
    ups=[{"id":f"u{i}","tenant":"t","targets":[{"address":f"{ip}:8080"}]} for i in range(max(1,n//(1 if kind=='hosts' else n)))]
    rs=[]
    for i in range(n):
        r={"id":f"r{i}","tenant":"t","listeners":["web"],"action":{"type":"forward","upstream":ups[i%len(ups)]["id"]}}
        if kind in('hosts','one'): r["hosts"]=[f"h{i}.bench.test"]
        else: r.update(hosts=["h0.bench.test"],path_prefix=f"/p{i}")
        rs.append(r)
    if kind=='paths': rs.append({"id":"root","tenant":"t","listeners":["web"],"hosts":["h0.bench.test"],"action":{"type":"forward","upstream":"u0"}})
    return {"version":1,"revision":rev,"limits":{"max_connections_per_client":0},"listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],"upstreams":ups,"routes":rs}
for kind,n in [("hosts",1),("hosts",1000),("hosts",10000),("one",10000),("paths",1000),("paths",5000)]:
    d=doc(n,kind); p=f"{S}/{kind}{n}.json"; json.dump(d,open(p,"w")); size=os.path.getsize(p)
    sh("docker","rm","-f","pgws-gw")
    r=sh("docker","run","-d","--name","pgws-gw","--network",NET,"--cpus","2","-e","RUST_LOG=info,access=off","-v",f"{p}:/g.json:ro",sys.argv[1],"--config","/g.json","--admin","127.0.0.1:9901")
    if r.returncode: print(r.stderr); continue
    t=time.time(); ok=False
    while time.time()-t<60:
        if sh("docker","exec","pgws-gw","/ployrix-gateway","--healthcheck",*sys.argv[2:]).returncode==0: ok=True;break
        time.sleep(.1)
    ready=time.time()-t
    if not ok: print(kind,n,"not ready",sh("docker","logs","--tail","5","pgws-gw").stdout[-600:]); continue
    mem=lambda: sh("docker","stats","--no-stream","--format","{{.MemUsage}}","pgws-gw").stdout.split("/")[0].strip()
    m0=mem(); gip=sh("docker","inspect","-f","{{(index .NetworkSettings.Networks \""+NET+"\").IPAddress}}","pgws-gw").stdout.strip()
    res=[]
    for host in {f"h{n-1}.bench.test" if kind in('hosts','one') else "h0.bench.test"}:
        for _ in range(2):
            o=sh("docker","run","--rm","--network",NET,"--cpus","4","-e","LOADGEN_EXPECT_BYTES=13","ployrix-gateway-bench:dev","/loadgen",f"{gip}:8000",host,"/","64","4","1").stdout
            j=json.loads(o); res.append((round(j["rps"]),j["p99_us"],j["errors"]))
    # reload
    json.dump(doc(n,kind,"b"),open(p,"w")); t=time.time(); sh("docker","kill","-s","HUP","pgws-gw"); 
    l=""
    while time.time()-t<60:
        l=sh("docker","logs","pgws-gw"); l=l.stdout+l.stderr
        if "generation=2" in re.sub(r"\x1b\[[0-9;]*m","",l): break
        time.sleep(.05)
    print(f"{kind:5} {n:6} doc={size/1e6:.1f}MB ready={ready:.2f}s mem={m0}->{mem()} rps/p99/err={res} reload={time.time()-t:.2f}s",flush=True)
sh("docker","rm","-f","pgws-gw","pgws-be"); sh("docker","network","rm",NET)

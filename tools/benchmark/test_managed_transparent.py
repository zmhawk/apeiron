#!/usr/bin/env python3
"""Isolated Linux control-plane and transparent TCP data-plane integration.
Run as root with the tunnel and Go controller binaries. No external network."""
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from test_transparent_l4 import BACKEND, CLIENT, UDP_CLIENT

def main():
    tunnel, controller = map(lambda p: str(Path(p).resolve()), sys.argv[1:3])
    tag = f"mc{os.getpid()}"
    bridge=tag+"br"
    nsnames=[tag+x for x in ("m","a","b")]
    m,a,b=nsnames
    children=[]
    created=[]
    def run(*args, **kw):
        return subprocess.check_output(list(map(str,args)), text=True, stderr=subprocess.STDOUT, **kw).strip()
    def ns(name,*args,**kw):
        return run("ip","netns","exec",name,*args,**kw)
    with tempfile.TemporaryDirectory(prefix="qtcp-managed-") as path:
        d=Path(path)
        def start(name,log,*args):
            f=open(d/log,"a")
            p=subprocess.Popen(["ip","netns","exec",name,*map(str,args)],stdout=f,stderr=subprocess.STDOUT)
            f.close();children.append(p)
            return p
        def stop(p):
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:p.wait(timeout=12)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        def wait_until(fn, timeout=45):
            end=time.monotonic()+timeout
            while time.monotonic()<end:
                try:
                    v=fn()
                    if v:return v
                except (subprocess.CalledProcessError, OSError, ValueError):pass
                time.sleep(.3)
            raise RuntimeError("timed out waiting for condition")
        try:
            run("ip","link","add",bridge,"type","bridge");run("ip","link","set",bridge,"up")
            for i,n in enumerate(nsnames):
                run("ip","netns","add",n);created.append(n)
                v=tag+str(i);run("ip","link","add",v,"type","veth","peer","name","eth0","netns",n)
                run("ip","link","set",v,"master",bridge);run("ip","link","set",v,"up")
                run("ip","-n",n,"link","set","lo","up");run("ip","-n",n,"link","set","eth0","up")
                run("ip","-n",n,"addr","add",f"100.64.90.{10+i}/24","dev","eth0")
                run("ip","-n",n,"-6","addr","add",f"fdab:90::{10+i}/64","dev","eth0","nodad")
            ca=d/"ca.pem";cert=d/"server.pem";key=d/"server.key"
            run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=QTCP lab CA","-days","1","-keyout",d/"ca.key","-out",ca)
            run("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN=100.64.90.10","-keyout",key,"-out",d/"server.csr")
            (d/"ext").write_text("subjectAltName=IP:100.64.90.10\nextendedKeyUsage=serverAuth\n")
            run("openssl","x509","-req","-in",d/"server.csr","-CA",ca,"-CAkey",d/"ca.key","-CAcreateserial","-out",cert,"-days","1","-extfile",d/"ext")
            base="https://100.64.90.10:19093"
            def admin(method,path,data=None):
                args=["curl","--noproxy","*","--cacert",ca,"-fsS","--max-time","3","-X",method,base+path]
                if data is not None:args+=["-H","Content-Type: application/json","-d",json.dumps(data)]
                return json.loads(ns(m,*args) or "null")
            def launch_controller():
                return start(m,"controller.log",controller,"--listen","100.64.90.10:19093","--db",d/"db","--tls-cert",cert,"--tls-key",key)
            cp=launch_controller()
            health=wait_until(lambda:admin("GET","/api/health"))
            url=base+"#"+health["controller_fingerprint"]
            def launch_node(n,name,address):
                return start(n,name+".log",tunnel,"--controller",url,"--ca",ca,"--key",d/(name+".key"),"--name",name,"--address",address)
            ap=launch_node(a,"A","100.64.90.11");bp=launch_node(b,"B","100.64.90.12")
            rows=wait_until(lambda:(res if len(res:=admin("GET","/api/nodes"))==2 else None))
            ids={r["name"]:r["id"] for r in rows}
            fingerprints={r["name"]:r["fingerprint"] for r in rows}
            for name,id in ids.items():admin("PUT",f"/api/nodes/{id}/approval",{"status":"approved","fingerprint":fingerprints[name]})
            rows=admin("GET","/api/nodes");target=next(r["virtual_ip"] for r in rows if r["name"]=="B")
            acl=admin("POST","/api/transparent-access",{"client_node_ids":[ids["A"]],"target_node_ids":[ids["B"]],"ports":[18080,18082],"udp_ports":[18090]})
            start(b,"backend.log","python3","-u","-c",BACKEND,"B")
            wait_until(lambda:"qtcp_l4_" in ns(a,"nft","list","tables"))
            def transfer(port,behavior="allow"):
                return ns(a,"python3","-c",CLIENT,target,str(port),"B",behavior,timeout=30)
            print("managed ACL",wait_until(lambda:transfer(18080)),flush=True)
            print(transfer(18082),flush=True);print(transfer(18081,"deny"),flush=True)
            print(ns(a,"python3","-c",UDP_CLIENT,target,"18090","B","allow",timeout=35),flush=True)
            cache=d/"A.key.controller-cache";previous=hashlib.sha256(cache.read_bytes()).hexdigest()
            # A successful unchanged poll still updates heartbeat without
            # replacing the full signed cache or restarting the data plane.
            reloads=(d/"A.log").read_text().count("controller configuration verified (approved)")
            last_seen=next(r["last_seen"] for r in admin("GET","/api/nodes") if r["name"]=="A")
            wait_until(lambda:next(r["last_seen"] for r in admin("GET","/api/nodes") if r["name"]=="A")!=last_seen)
            time.sleep(.5)
            assert hashlib.sha256(cache.read_bytes()).hexdigest()==previous
            assert (d/"A.log").read_text().count("controller configuration verified (approved)")==reloads
            print("unchanged poll updated heartbeat, preserved signed cache and tunnel",flush=True)
            # Wrong signing pin and ambiguous local/controller mode both fail.
            bad=base+"#SHA512:"+"A"*86
            for args in ([tunnel,"--controller",bad,"--ca",ca,"--key",d/"A.key","--once"],[tunnel,"-c",d/"absent.toml","--controller",url]):
                p=subprocess.run(["ip","netns","exec",a,*map(str,args)],capture_output=True,text=True)
                assert p.returncode!=0,p.stdout
            assert hashlib.sha256(cache.read_bytes()).hexdigest()==previous
            # Stop the control center and restart the source tunnel. Its own
            # signed cache provides configuration without a live controller.
            stop(cp);stop(ap)
            ap=launch_node(a,"A","100.64.90.11")
            print("offline restart",wait_until(lambda:transfer(18080)),flush=True)
            cp=launch_controller();wait_until(lambda:admin("GET","/api/health"))
            # A is dial-only. B has no way to dial A; reverse CONNECTs
            # run on A's authenticated outbound session to B.
            node_a=next(n for n in admin("GET","/api/nodes") if n["name"]=="A")
            node_a["addresses"]=[];node_a["listen_port"]=0
            admin("PUT",f"/api/nodes/{ids['A']}",node_a)
            rev=admin("POST","/api/transparent-access",{"client_node_ids":[ids["B"]],"target_node_ids":[ids["A"]],"ports":[18080,18082],"udp_ports":[18090]})
            start(a,"reverse-backend.log","python3","-u","-c",BACKEND,"A")
            reverse_ip=node_a["virtual_ip"]
            def reverse_transfer(port,behavior="allow"):
                return ns(b,"python3","-c",CLIENT,reverse_ip,str(port),"A",behavior,timeout=30)
            wait_until(lambda:"qtcp_l4_" in ns(b,"nft","list","tables"))
            print("reverse TCP",wait_until(lambda:reverse_transfer(18080)),flush=True)
            print("reverse IPv6 backend",reverse_transfer(18082),flush=True)
            print(reverse_transfer(18081,"deny"),flush=True)
            print(transfer(18080),flush=True)
            # Removing the direct ACL must not remove a reverse-only dial.
            admin("DELETE",f"/api/transparent-access/{acl['id']}")
            wait_until(lambda:"qtcp_l4_" not in ns(a,"nft","list","tables"))
            print("reverse-only",wait_until(lambda:reverse_transfer(18080)),flush=True)
            admin("DELETE",f"/api/transparent-access/{rev['id']}")
            wait_until(lambda:"qtcp_l4_" not in ns(b,"nft","list","tables"))
            print("reverse revocation cleaned virtual route",flush=True)

            wait_until(lambda:"qtcp_l4_" not in ns(a,"nft","list","tables"))
            print("ACL removal cleaned virtual route",flush=True)
            admin("PUT",f"/api/nodes/{ids['A']}/approval",{"status":"rejected","fingerprint":fingerprints["A"]})
            wait_until(lambda:'"status":"rejected"' in __import__("base64").b64decode(json.loads(cache.read_text())["payload"]+"===").decode())
            print("revocation cached; no old route",flush=True)
            print("PASS: registration, TLS signed configuration, ACL, cache restart, wrong pin, mode conflict, revocation.",flush=True)
        except Exception:
            for p in sorted(d.glob("*.log")):
                print(f"--- {p.name} ---",file=sys.stderr)
                print(p.read_text()[-6000:],file=sys.stderr)
            raise
        finally:
            for p in reversed(children):stop(p)
            for n in reversed(created):subprocess.run(["ip","netns","del",n],capture_output=True)
            subprocess.run(["ip","link","del",bridge],capture_output=True)
if __name__=="__main__":main()

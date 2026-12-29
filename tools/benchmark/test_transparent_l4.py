#!/usr/bin/env python3
"""Isolated dual-peer end-to-end test. Run as root on Linux with ip/nft.
No production addresses, routes, services or credentials are used.
"""
import hashlib
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time


BACKEND = r"""
import socket, socketserver, threading, sys
tag = sys.argv[1].encode()
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        print(self.server.server_address[1], flush=True)
        payload = bytearray()
        while chunk := self.request.recv(65536):
            payload.extend(chunk)
        self.request.sendall(tag + payload)
class IPv6Server(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
servers = []
for port in (18080, 18081, 18082):
    s = IPv6Server(("::1", port), Handler) if port == 18082 else socketserver.ThreadingTCPServer(("127.0.0.1", port), Handler)
    servers.append(s)
    threading.Thread(target=s.serve_forever, daemon=True).start()
def udp_echo(family, address):
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        if family == socket.AF_INET6:
            udp.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
        udp.bind(address)
        while True:
            data, sender=udp.recvfrom(65535)
            udp.sendto(tag+data,sender)
for port in (18090,18091):
    for family,host in ((socket.AF_INET,"127.0.0.1"),(socket.AF_INET6,"::1")):
        threading.Thread(target=udp_echo,args=(family,(host,port)),daemon=True).start()
threading.Event().wait()
"""

CLIENT = r"""
import hashlib, socket, sys
host, port, tag, behavior = sys.argv[1:]
payload = hashlib.shake_256(b"transparent-l4").digest(4*1024*1024) if behavior == "allow" else b"denied"
with socket.create_connection((host, int(port)), timeout=20) as s:
    s.sendall(payload)
    s.shutdown(socket.SHUT_WR)
    output = bytearray()
    try:
        while chunk := s.recv(65536):
            output.extend(chunk)
    except ConnectionResetError:
        if behavior != "deny": raise
    if behavior == "allow":
        assert output == tag.encode() + payload, (len(output), len(payload), output[:10])
        print(host, port, len(payload), hashlib.sha256(payload).hexdigest(), flush=True)
    else:
        assert not output, (host, port, output)
        print(host, port, "denied", flush=True)
"""

UDP_CLIENT = r"""
import socket, sys, hashlib
host,port,tag,behavior=sys.argv[1:]
family=socket.AF_INET6 if ":" in host else socket.AF_INET
with socket.socket(family,socket.SOCK_DGRAM) as s:
    s.settimeout(8 if behavior=="allow" else 1)
    payloads=[b"one", b"", hashlib.shake_256(b"udp-over-h2").digest(30000), b"two"] if behavior=="allow" else [b"denied"]
    for payload in payloads:
        s.sendto(payload,(host,int(port)))
        try:data,source=s.recvfrom(65535)
        except (TimeoutError,ConnectionRefusedError):
            assert behavior=="deny", (host,port,"UDP timeout")
            print(host,port,"UDP denied")
            continue
        assert behavior=="allow" and data==tag.encode()+payload, (host,port,len(data),len(payload))
        assert source[:2]==(host,int(port)), source
    if behavior=="allow": print(host,port,"UDP boundaries and source verified")
"""


def main():
    binary = Path(sys.argv[1]).resolve()
    assert binary.is_file(), binary
    tag = f"l4{os.getpid()}"
    bridge = "--bridge" in sys.argv[2:]
    names = [tag + x for x in ("c", "a", "b")]
    client, a, b = names
    allowed, denied = tag + "yes", tag + "no"
    if bridge: names.extend([allowed, denied])
    children = []
    created = []

    def run(*args, **kw):
        return subprocess.check_output(list(map(str, args)), text=True, stderr=subprocess.STDOUT, **kw).strip()

    def ns(name, *args):
        return run("ip", "netns", "exec", name, *args)

    def start(name, log, *args):
        fd = open(log, "w")
        p = subprocess.Popen(["ip", "netns", "exec", name, *map(str, args)],
                             stdout=fd, stderr=subprocess.STDOUT)
        fd.close()
        children.append(p)
        return p

    with tempfile.TemporaryDirectory(prefix="qtcp-transparent-") as path:
        work = Path(path)
        try:
            for name in names:
                run("ip", "netns", "add", name)
                created.append(name)
                run("ip", "-n", name, "link", "set", "lo", "up")
            for index, server in enumerate((a, b), 1):
                left, right = f"v{index}", "eth0"
                run("ip", "-n", client, "link", "add", left, "type", "veth", "peer", "name", right, "netns", server)
                for n, iface, address in ((client, left, f"192.0.2.{index*4+1}/30"),
                                           (server, right, f"192.0.2.{index*4+2}/30")):
                    run("ip", "-n", n, "addr", "add", address, "dev", iface)
                    run("ip", "-n", n, "link", "set", iface, "up")
            if bridge:
                # Docker-style namespaces and independently routed bridges:
                # only the explicitly whitelisted bridge may borrow the node ACL.
                for index, (container, br) in enumerate(((allowed, "br-apeiron-ok"), (denied, "br-apeiron-no")), 1):
                    run("ip", "-n", client, "link", "add", br, "type", "bridge")
                    run("ip", "-n", client, "link", "set", br, "up")
                    run("ip", "-n", client, "addr", "add", f"172.20.{index}.1/24", "dev", br)
                    run("ip", "-n", client, "-6", "addr", "add", f"fdab:ca:{index}::1/64", "dev", br, "nodad")
                    host_veth = f"ct{index}"
                    run("ip", "-n", client, "link", "add", host_veth, "type", "veth", "peer", "name", "eth0", "netns", container)
                    run("ip", "-n", client, "link", "set", host_veth, "master", br)
                    run("ip", "-n", client, "link", "set", host_veth, "up")
                    run("ip", "-n", container, "link", "set", "eth0", "up")
                    run("ip", "-n", container, "addr", "add", f"172.20.{index}.2/24", "dev", "eth0")
                    run("ip", "-n", container, "-6", "addr", "add", f"fdab:ca:{index}::2/64", "dev", "eth0", "nodad")
                    run("ip", "-n", container, "route", "add", "default", "via", f"172.20.{index}.1")
                    run("ip", "-n", container, "-6", "route", "add", "default", "via", f"fdab:ca:{index}::1")
            fp = {}
            for role in ("client", "a", "b"):
                d = work / role
                d.mkdir()
                fp[role] = run(binary, "keygen", d / "qtcp.key")
            key = secrets.token_hex(32)
            defaults = f'[defaults]\nfec_key="{key}"\n'
            for index, (role, server) in enumerate((("a", a), ("b", b)), 1):
                local = f"192.0.2.{index*4+2}"
                (work / role / "qtcp.toml").write_text(defaults + f"""
[listen]
protocol = "h2"
port = 41000
local_ip = "{local}"
interface = "eth0"
transparent = true
[clients.test]
fingerprint = "{fp['client']}"
ports = [18080, 18082]
udp_ports = [18090]
""")
                start(server, work/f"{role}-backend.log", "python3", "-u", "-c", BACKEND, role)
                start(server, work/f"{role}.log", binary, "-c", work/role/"qtcp.toml")
            (work/"client"/"qtcp.toml").write_text(defaults + f"""
[peers.a]
protocol = "h2"
peer = "192.0.2.6"
port = 41000
virtual_ip = "10.250.0.2"
udp_ports = [18090,18091]
[peers.a.tls]
server_fingerprint = "{fp['a']}"
[peers.b]
protocol = "h2"
peer = "192.0.2.10"
port = 41000
virtual_ip = "fdab:250::3"
udp_ports = [18090,18091]
[peers.b.tls]
server_fingerprint = "{fp['b']}"
""")
            env = ["env", "APEIRON_INGRESS_INTERFACES=br-apeiron-ok"] if bridge else ["env", "-u", "APEIRON_INGRESS_INTERFACES"]
            cp = start(client, work/"client.log", *env, binary, "-c", work/"client"/"qtcp.toml")
            for _ in range(100):
                if any(p.poll() is not None for p in children):
                    raise RuntimeError("test process exited")
                tables = ns(client, "nft", "list", "tables")
                if "table ip qtcp_l4_" in tables and "table ip6 qtcp_l4_" in tables:
                    break
                time.sleep(.1)
            else:
                raise RuntimeError("transparent ingress not ready")
            for host, role in (("10.250.0.2", "a"), ("fdab:250::3", "b")):
                for port in (18080, 18082):
                    print(ns(client, "python3", "-c", CLIENT, host, port, role, "allow"), flush=True)
                for port in (18081, 18083):
                    print(ns(client, "python3", "-c", CLIENT, host, port, role, "deny"), flush=True)
                print(ns(client,"python3","-c",UDP_CLIENT,host,18090,role,"allow"),flush=True)
                print(ns(client,"python3","-c",UDP_CLIENT,host,18091,role,"deny"),flush=True)
                print(ns(client,"python3","-c",UDP_CLIENT,host,18080,role,"deny"),flush=True)
            if bridge:
                reject = """import socket,sys
try:
    s=socket.create_connection((sys.argv[1],18080),timeout=3)
except OSError:
    print("unselected bridge denied")
else:
    s.close()
    raise RuntimeError("unselected bridge unexpectedly connected")
"""
                for host, role in (("10.250.0.2", "a"), ("fdab:250::3", "b")):
                    for port in (18080, 18082):
                        print(ns(allowed, "python3", "-c", CLIENT, host, port, role, "allow"), flush=True)
                    for port in (18081, 18083):
                        print(ns(allowed, "python3", "-c", CLIENT, host, port, role, "deny"), flush=True)
                    print(ns(denied, "python3", "-c", reject, host), flush=True)
                    print(ns(allowed,"python3","-c",UDP_CLIENT,host,18090,role,"allow"),flush=True)
                    print(ns(denied,"python3","-c",UDP_CLIENT,host,18090,role,"deny"),flush=True)
            for role in ("a", "b"):
                ports = (work/f"{role}-backend.log").read_text().splitlines()
                assert sorted(ports) == sorted(["18080", "18082"] * (2 if bridge else 1)), ports
            cp.send_signal(signal.SIGTERM)
            assert cp.wait(10) == 0
            assert "qtcp_l4_" not in ns(client, "nft", "list", "tables")
            assert not ns(client, "ip", "-4", "route", "show", "table", "main", "exact", "10.250.0.2/32")
            assert not ns(client, "ip", "-6", "route", "show", "table", "main", "exact", "fdab:250::3/128")
            print("PASS: two peers, IPv4/IPv6 virtual destination, 8 verified transfers, 8 ACL denials, 2 unselected bridge denials, scoped cleanup." if bridge else "PASS: two peers, IPv4/IPv6 virtual destination, 4 verified transfers, 4 denials, scoped cleanup.", flush=True)
        except Exception:
            for log in sorted(work.glob("*.log")):
                print(f"--- {log.name} ---\n{log.read_text()}", file=sys.stderr)
            raise
        finally:
            for p in children:
                if p.poll() is None:
                    p.terminate()
            for p in children:
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            for name in reversed(created):
                subprocess.run(["ip","netns","del",name], check=False)


if __name__ == "__main__":
    main()

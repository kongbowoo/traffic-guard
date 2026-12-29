#!/usr/bin/env python3
"""Three isolated namespaces, no default routes, only a few local test packets.
Run as root on Linux with iproute2 and ethtool; never uses existing interfaces.
"""
import pathlib
import os
import selectors
import time
import subprocess
import sys
import tempfile

binary = str(pathlib.Path(sys.argv[1]).resolve())
prefix = f"tgl{os.getpid()}"
left, middle, right = [prefix + suffix for suffix in ("l", "m", "r")]
namespaces = []
processes = []


def cmd(*args):
    subprocess.run(args, check=True, timeout=15)


def ns(name, *args):
    cmd("ip", "netns", "exec", name, *args)


def run(name, *args):
    proc = subprocess.Popen(["ip", "netns", "exec", name, *args],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            bufsize=0)
    processes.append(proc)
    return proc


def ready(proc, token):
    # Explicit readiness barrier, never attempt packets on an unready dataplane.
    deadline=time.monotonic()+10
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout,selectors.EVENT_READ)
        while time.monotonic()<deadline:
            if not sel.select(max(0,deadline-time.monotonic())):
                break
            line=proc.stdout.readline()
            if not line:
                raise RuntimeError(f"process exited waiting for {token}")
            line=line.decode(errors="replace")
            print(line.rstrip(),flush=True)
            if token in line:
                return
    raise RuntimeError(f"timeout waiting for {token}")


def finish(proc):
    if proc.poll() is None:
        proc.terminate()
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate(timeout=5)
    out=out.decode(errors="replace")
    print(out, end="", flush=True)
    return out


# The application-level endpoints use ordinary local TCP and UDP sockets.
UDP_SERVER = """
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("198.51.100.2",53))
s.settimeout(4)
print("UDP READY",flush=True)
expected=int(sys.argv[1])
for _ in range(expected):
    data,addr=s.recvfrom(256)
    s.sendto(data,addr)
"""
UDP_CLIENT = """
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(0.7)
# A complete DNS header + single root question (A, IN); no external resolver.
normal=bytes.fromhex("1234010000010000000000000000010001")
s.sendto(normal,("198.51.100.2",53))
assert s.recvfrom(256)[0]==normal
# One deliberately short local test datagram verifies the configured rule.
s.sendto(b"short",("198.51.100.2",53))
if sys.argv[1]=="monitor":
    assert s.recvfrom(256)[0]==b"short"
else:
    try:
        s.recvfrom(256)
    except socket.timeout:
        pass
    else:
        raise AssertionError("short DNS datagram escaped enforcement")
"""
TCP_SERVER = """
import socket,sys
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.settimeout(5)
s.bind(("198.51.100.2",int(sys.argv[1]))); s.listen(1)
print("TCP READY",flush=True)
c,_=s.accept()
with c:
    c.settimeout(5)
    assert c.recv(16)==b"hello"
    c.sendall(b"world")
"""
TCP_CLIENT = """
import socket,sys
with socket.create_connection(("198.51.100.2",int(sys.argv[1])),timeout=5) as s:
    s.sendall(b"hello")
    assert s.recv(16)==b"world"
"""

try:
    for name in (left,middle,right):
        cmd("ip","netns","add",name)
        namespaces.append(name)
        ns(name,"ip","link","set","lo","up")
    # Create both veth pairs *inside* the lab, not the caller's namespace.
    ns(middle,"ip","link","add","tg-in", "type","veth","peer","name","tg-left","netns",left)
    ns(middle,"ip","link","add","tg-out","type","veth","peer","name","tg-right","netns",right)
    for name, dev in ((left,"tg-left"),(middle,"tg-in"),(middle,"tg-out"),(right,"tg-right")):
        ns(name,"ethtool","-K",dev,"tx","off","tso","off","gso","off","gro","off")
        ns(name,"ip","link","set",dev,"up")
    ns(left,"ip","addr","add","198.51.100.1/24","dev","tg-left")
    ns(right,"ip","addr","add","198.51.100.2/24","dev","tg-right")

    with tempfile.TemporaryDirectory() as tmp:
        policy=pathlib.Path(tmp)/"policy"
        policy.write_text("object server 198.51.100.2/32\ntcp_session server strict 5 60\n"
                          "discard server dns_short\n",encoding="ascii")
        for mode in ("monitor","enforce"):
            dp=run(middle,binary,"--af-packet","-i","tg-in","--mode","inline","--peer","tg-out",
                   "--defense-policy",str(policy),"--defense-mode",mode,"--headless")
            ready(dp,"AF_PACKET ready")
            udp=run(right,sys.executable,"-u","-c",UDP_SERVER,"2" if mode=="monitor" else "1")
            ready(udp,"UDP READY")
            ns(left,sys.executable,"-c",UDP_CLIENT,mode)
            assert udp.wait(timeout=5)==0
            port="8080" if mode=="monitor" else "8081"
            tcp=run(right,sys.executable,"-u","-c",TCP_SERVER,port)
            ready(tcp,"TCP READY")
            ns(left,sys.executable,"-c",TCP_CLIENT,port)
            assert tcp.wait(timeout=5)==0
            out=finish(dp)
            assert dp.returncode==0, out
            assert "would_drop=1" in out, out
            assert ("dropped=1" if mode=="enforce" else "dropped=0") in out, out
            assert "tx_errors=0" in out, out
finally:
    for proc in processes:
        if proc.poll() is None:
            finish(proc)
    for name in reversed(namespaces):
        subprocess.run(["ip","netns","del",name],check=False,timeout=10)

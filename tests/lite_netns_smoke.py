#!/usr/bin/env python3
"""Three isolated namespaces, no default routes, only a few local test packets.
Run as root on Linux with iproute2 and ethtool; never uses existing interfaces.
"""
import pathlib
import os
import selectors
import socket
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


def wait_status(path,active,requested,state):
    deadline=time.monotonic()+8
    while time.monotonic()<deadline:
        try:
            fields=path.read_text().split()
            if len(fields)==7 and fields[3:]==[str(active),str(requested),"1",state]:
                return
        except FileNotFoundError:
            pass
        time.sleep(0.1)
    raise AssertionError(f"expected {active}/{requested}/{state}, got {path.read_text() if path.exists() else 'missing'}")

def publish(path,revision,config):
    candidate=path.with_suffix(".tmp")
    candidate.write_text(f"generation {revision}\n{config}end {revision}\n")
    candidate.replace(path)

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
        # Real local socket end-to-end through active cookie/proxy with
        # ordinary Linux TCP options offered on SYN and no checksum offload.
        policy.write_text("object proxy 198.51.100.2/32 tcp 8083 8083 100\n"
                          "tcp_session proxy strict 10 60\ntcp_proxy proxy\n")
        for mode in ("monitor","enforce"):
            dp=run(middle,binary,"--af-packet","-i","tg-in","--mode","inline","--peer","tg-out",
                   "--defense-policy",str(policy),"--defense-mode",mode,"--headless")
            ready(dp,"AF_PACKET ready")
            tcp=run(right,sys.executable,"-u","-c",TCP_SERVER,"8083")
            ready(tcp,"TCP READY")
            ns(left,sys.executable,"-c",TCP_CLIENT,"8083")
            assert tcp.wait(timeout=5)==0
            out=finish(dp)
            assert dp.returncode==0 and "tx_errors=0" in out,out
            assert ("challenge=1 authenticated=1" if mode=="enforce" else "challenge=0 authenticated=0") in out,out
        # Live generations on the same isolated pair; not a network stress test.
        # Scope TCP and UDP on the same destination. Only UDP/53 sees the DNS rule.
        base=("object dns 198.51.100.2/32 udp 53 53 100\nlimit dns ip object pps 100\n"
              "object web 198.51.100.2/32 tcp 8082 8082 100\ntcp_session web strict 5 60\n")
        policy.write_text(base)
        live=pathlib.Path(tmp)/"defense.live.conf"
        status=pathlib.Path(str(live)+".status")
        accepted=pathlib.Path(str(live)+".accepted")
        sockpath=str(pathlib.Path(tmp)/"object.sock")
        with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as metrics:
            metrics.bind(sockpath); metrics.settimeout(5)
            publish(live,1,base)
            dp=run(middle,"env",f"TG_DEFENSE_LIVE_FILE={live}",f"TG_OBJECT_SOCKET={sockpath}",
                   binary,"--af-packet","-i","tg-in","--mode","inline","--peer","tg-out",
                   "--defense-policy",str(policy),"--defense-mode","enforce","--headless")
            ready(dp,"AF_PACKET ready")
            wait_status(status,1,1,"applied")
            udp=run(right,sys.executable,"-u","-c",UDP_SERVER,"2")
            ready(udp,"UDP READY"); ns(left,sys.executable,"-c",UDP_CLIENT,"monitor")
            assert udp.wait(timeout=5)==0
            publish(live,2,base+"discard dns dns_short\n")
            wait_status(status,2,2,"applied")
            assert "discard dns dns_short" in accepted.read_text()
            udp=run(right,sys.executable,"-u","-c",UDP_SERVER,"1")
            ready(udp,"UDP READY"); ns(left,sys.executable,"-c",UDP_CLIENT,"enforce")
            assert udp.wait(timeout=5)==0
            found=rule_found=False
            until=time.monotonic()+8
            while time.monotonic()<until and not (found and rule_found):
                lines=metrics.recv(16384).decode("ascii").splitlines()
                if lines[0].startswith("TGR1 "):
                    if lines[0].split()[2:]==["2","enforce"]:
                        rule_found |= any(x.startswith("d 0 dns_short ") and int(x.split()[-1])>0 for x in lines[1:])
                    continue
                assert lines[0].split()[0]=="TG5"
                for line in lines[1:]:
                    fields=line.split()
                    if fields[0]=="dns" and int(fields[5]) and int(fields[11]):
                        found=True
            assert found and rule_found,"missing real Lite protocol-drop or generation-bound rule telemetry"
            # A malformed or incompatible candidate must leave generation 2 intact.
            publish(live,3,base.replace("udp 53 53","udp 54 54"))
            wait_status(status,2,3,"restart_required")
            finish(dp); assert dp.returncode==0
            dp=run(middle,"env",f"TG_DEFENSE_LIVE_FILE={live}",binary,"--af-packet","-i","tg-in",
                   "--mode","inline","--peer","tg-out","--defense-policy",str(policy),
                   "--defense-mode","enforce","--headless")
            ready(dp,"AF_PACKET ready"); wait_status(status,2,3,"restart_required")
            assert "discard dns dns_short" in accepted.read_text()
            # Rollback uses a newer generation; validated original content restores passage.
            publish(live,4,base)
            wait_status(status,4,4,"applied")
            udp=run(right,sys.executable,"-u","-c",UDP_SERVER,"2")
            ready(udp,"UDP READY"); ns(left,sys.executable,"-c",UDP_CLIENT,"monitor")
            assert udp.wait(timeout=5)==0
            tcp=run(right,sys.executable,"-u","-c",TCP_SERVER,"8082")
            ready(tcp,"TCP READY"); ns(left,sys.executable,"-c",TCP_CLIENT,"8082")
            assert tcp.wait(timeout=5)==0
            finish(dp); assert dp.returncode==0
            wait_status(status,4,4,"stopped")
finally:
    for proc in processes:
        if proc.poll() is None:
            finish(proc)
    for name in reversed(namespaces):
        subprocess.run(["ip","netns","del",name],check=False,timeout=10)

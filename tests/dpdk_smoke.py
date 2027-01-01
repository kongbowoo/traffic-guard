"""Run the DPDK net_pcap PMD, without PCI access, root, or physical traffic."""
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "web"))
if os.getenv("TG_DATABASE_URL"):
    sys.exit("Unset TG_DATABASE_URL for the isolated DPDK test")
import defense
import storage

exe = Path(sys.argv[1]).resolve()
cpus = sorted(os.sched_getaffinity(0))


def frames(port, q):
    # Deliberately include an unsupported EtherType. No forwarding dependency on parsing.
    packets = [bytes.fromhex("020000000001020000000002") + typ + bytes([port,q,i]) + bytes(47)
            for i,typ in enumerate([b"\x08\x06",b"\x88\xb5",b"\x81\x00"]*23)]
    for i, proto in enumerate((6, 17)):
        ip = bytes.fromhex("450000320000000040") + bytes([proto]) + bytes.fromhex("0000c0000201c0000202")
        transport = (bytes.fromhex("12342345") + bytes(8) + bytes.fromhex("5010") + bytes(6)
                     if proto == 6 else bytes.fromhex("12342345001e0000"))
        packets[i] = (packets[i][:12] + bytes.fromhex("0800") + ip + transport
                      + bytes([port, q])).ljust(64, b"\x00")
    return packets


def write(path, packets):
    with path.open("wb") as f:
        f.write(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))
        for pkt in packets:
            f.write(struct.pack("<IIII",1,0,len(pkt),len(pkt))+pkt)


def read(path):
    data = path.read_bytes()
    assert len(data)>=24
    result = []
    off = 24
    while off<len(data):
        size = struct.unpack_from("<I",data,off+8)[0]
        off += 16
        result.append(data[off:off+size])
        off += size
    return result


def run(root, queues, inline):
    count = 2 if inline else 1
    # CI can share logical CPUs. Real deployments need dedicated cores.
    cores = ",".join(f"{i}@{cpus[i%len(cpus)]}" for i in range(1+count*queues))
    args = [str(exe),"--lcores",cores,"--no-huge","--no-pci","--no-shconf","-m","192"]
    for p in range(count):
        dev = f"net_pcap{p}"
        for q in range(queues):
            write(root/f"in{p}{q}",frames(p,q))
            dev += f",rx_pcap=in{p}{q},tx_pcap=out{p}{q}"
        args += ["--vdev",dev]
    args += ["--","--port","net_pcap0","--queues",str(queues),"--allow-remote"]
    if queues>1:
        args += ["--fixed-queues"]
    if inline:
        args += ["--mode","inline","--peer","net_pcap1"]
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
        sock.bind(str(root/"metrics"))
        sock.settimeout(12)
        with subprocess.Popen(args,cwd=root,env=dict(os.environ,TG_METRICS_SOCKET=str(root/"metrics")),
                              stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) as proc:
            try:
                for _ in range(140):
                    if proc.poll() is not None:
                        raise AssertionError("unexpected exit")
                    if all((root/f"out{p}{q}").exists() for p in range(count) for q in range(queues)):
                        break
                    time.sleep(.05)
                metrics = list(map(int, sock.recv(256).split()))
                lanes = queues * count
                expected_metrics = ([2, 100, 1, 1] if lanes == 1 else
                                    [69*lanes, 64*69*lanes, lanes, lanes])
                assert metrics[2:] == expected_metrics, metrics
            finally:
                proc.send_signal(signal.SIGTERM)
                try:
                    log = proc.communicate(timeout=8)[0]
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
                print(log)
        assert proc.returncode==0
        for p in range(count):
            for q in range(queues):
                expected = frames(1-p,q) if inline else []
                assert read(root/f"out{p}{q}")==expected
                assert f"FINAL port=net_pcap{p} q={q} rx=69 tx={len(expected)} unsent=0" in log


def reject(root, options, diagnostic):
    cores = ",".join(f"{i}@{cpus[i%len(cpus)]}" for i in range(3))
    write(root/"input", frames(0, 0))
    command = [str(exe), "--lcores", cores, "--no-huge", "--no-pci", "--no-shconf",
               "-m", "192", "--vdev", "net_pcap0,rx_pcap=input,tx_pcap=output",
               "--", "--port", "net_pcap0", "--allow-remote", *options]
    result = subprocess.run(command, cwd=root, timeout=10, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    assert result.returncode == 1 and diagnostic in result.stdout, result.stdout


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    reject(root, ["--mode", "inline"], "inline requires")
    reject(root, ["--mode", "inline", "--peer", "net_pcap0"], "duplicate port")
    reject(root, ["--queues", "3"], "Need 3 workers")
    reject(root, ["--defense-mode", "enforce"], "requires inline mode")
    (root/"bad-policy").write_text("object invalid 192.0.2.1/24\n")
    reject(root, ["--defense-policy", "bad-policy"], "Defense policy rejected")


for n,mode in [(1,False),(1,True),(2,True),(2,False)]:
    with tempfile.TemporaryDirectory() as folder:
        run(Path(folder),n,mode)


def policy_frames(port, q):
    base = frames(port, q)
    syn = bytearray(base[0])
    syn[47] = 2
    result = []
    for i in range(5):
        pkt = bytearray(syn)
        pkt[-3:] = bytes([port, q, i])
        if i == 4:
            pkt[29] = 9  # broad source deny, no host exception
        result.append(bytes(pkt))
    # Same SYN category, different destination: outside the protected object.
    syn[29] = 9
    syn[33] = 99
    return result + [bytes(syn), base[1], base[2]]


def web_policy(root, lanes, limits, tcp=None, acl=None, discard=None):
    """Feed the actual management export into the net_pcap PMD tests."""
    with storage.connect(root) as db:
        storage.initialize(db)
        policy = dict(limits=limits, tcp=tcp, acl=acl or [],discard=discard or [])
        item = dict(id="", name="站点", cidr="192.0.2.2", policy=policy)
        defense.change(db, dict(kind="objects", op="save", revision=0, item=item))
        config = defense.export(db, dict(revision=1, lanes=lanes))["config"]
        (root/"policy").write_text(config)


def test_defense(root, mode, inline):
    queues = 2
    count = 2 if inline else 1
    lanes = count * queues
    cores = ",".join(f"{i}@{cpus[i%len(cpus)]}" for i in range(1+lanes))
    args = [str(exe), "--lcores", cores, "--no-huge", "--no-pci", "--no-shconf", "-m", "192"]
    for p in range(count):
        vdev = f"net_pcap{p}"
        for q in range(queues):
            write(root/f"in{p}{q}", policy_frames(p, q))
            vdev += f",rx_pcap=in{p}{q},tx_pcap=out{p}{q}"
        args += ["--vdev", vdev]
    web_policy(root, lanes, [dict(selector="syn", scope="object", unit="pps", rate=4)],
               acl=[dict(action="deny", cidr="192.0.2.0/24"),
                    dict(action="allow", cidr="192.0.2.1")])
    args += ["--", "--port", "net_pcap0", "--queues", "2", "--allow-remote",
             "--fixed-queues", "--defense-policy", "policy", "--defense-mode", mode]
    if inline:
        args += ["--mode", "inline", "--peer", "net_pcap1"]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock, socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as objsock:
        sock.bind(str(root/"metrics"))
        sock.settimeout(12)
        objsock.bind(str(root/"objects"));objsock.settimeout(12)
        with subprocess.Popen(args, cwd=root, env=dict(os.environ, TG_METRICS_SOCKET=str(root/"metrics"), TG_OBJECT_SOCKET=str(root/"objects")),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as proc:
            try:
                metrics = list(map(int, sock.recv(256).split()))
                assert metrics[2:] == [lanes*8, lanes*8*64, lanes*6, lanes], metrics
                import monitor
                _,rows=monitor.parse(objsock.recv(65536))
                expected_rate=lanes*(4-4//lanes)
                expected_hits=expected_rate+lanes
                e=rows[0][14]
                assert e["features"][0]==expected_hits and e["signals"][0]==expected_rate,rows
                assert sum(e["traffic"])==rows[0][5] and e["traffic"][0]==lanes*5,rows
                assert e["hit_bytes"]==50*expected_hits
                assert {x[0]:x[1] for x in e["sources"]}=={"192.0.2.1":expected_rate,"192.0.2.9":lanes}
                assert sum(x[3] for x in e["sources"])==(expected_hits if mode=="enforce" else 0)
            finally:
                proc.send_signal(signal.SIGTERM)
                try:
                    log = proc.communicate(timeout=8)[0]
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
                print(log)
        assert proc.returncode == 0
    hits = 5 - 4//lanes
    dropped = hits if mode == "enforce" else 0
    for p in range(count):
        for q in range(queues):
            expected = policy_frames(1-p, q) if inline else []
            if dropped:
                expected = expected[:4//lanes] + expected[5:]
            assert read(root/f"out{p}{q}") == expected
            assert f"FINAL port=net_pcap{p} q={q} rx=8 tx={len(expected)} unsent=0" in log
            assert (f"FINAL DEFENSE port=net_pcap{p} q={q} hits={hits} "
                    f"policy_drop={dropped} state_miss=0 unclassified=1 acl_allow=5 acl_deny=1") in log
            for id, action, matched in [(0,"deny",1), (1,"allow",5)]:
                line = next(l for l in log.splitlines() if
                            l.startswith(f"ACL_RULE port=net_pcap{p} q={q} id={id} "))
                assert f"action={action} matched={matched}" in line
            line = next(l for l in log.splitlines() if
                        l.startswith(f"RULE port=net_pcap{p} q={q} id=0 "))
            assert f"matched=4 exceeded={4-4//lanes}" in line


for mode, inline in [("monitor", False), ("monitor", True), ("enforce", True)]:
    with tempfile.TemporaryDirectory() as folder:
        test_defense(Path(folder), mode, inline)


def tcp_frame(src, dst, sport, dport, flags, seq, ack=0):
    ip = bytes.fromhex("450000280000000040060000") + socket.inet_aton(src) + socket.inet_aton(dst)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 4096, 0, 0)
    return (bytes.fromhex("0200000000010200000000020800") + ip + tcp).ljust(64, b"\0")


def test_tcp_sessions(root, mode, multi=False):
    queues = 2 if multi else 1
    lanes = queues * 2
    cores = ",".join(f"{i}@{cpus[i%len(cpus)]}" for i in range(1+lanes))
    args = [str(exe), "--lcores", cores, "--no-huge", "--no-pci", "--no-shconf", "-m", "192"]
    client, server = "198.51.100.2", "192.0.2.2"
    inputs = {}
    for port in range(2):
        vdev = f"net_pcap{port}"
        for q in range(queues):
            if multi:
                inputs[port,q] = [tcp_frame(client, server, 2000+port*4+q*2+i, 443, 2, 100)
                                  for i in range(2)]
            elif port == 0:
                syn = tcp_frame(client, server, 1000, 443, 2, 100)
                inputs[port,q] = [
                    tcp_frame("198.51.100.3", server, 1000, 443, 2, 100),
                    syn, syn,
                    tcp_frame(server, client, 443, 1000, 18, 200, 101),
                    tcp_frame(client, server, 1000, 443, 16, 101, 201),
                    tcp_frame(client, server, 1001, 443, 2, 300),
                    tcp_frame(client, server, 1002, 443, 16, 1, 1),
                ]
            else:
                inputs[port,q] = [tcp_frame(client, "192.0.2.99", 1000, 443, 16, 1, 1)]
            write(root/f"in{port}{q}", inputs[port,q])
            vdev += f",rx_pcap=in{port}{q},tx_pcap=out{port}{q}"
        args += ["--vdev", vdev]
    web_policy(root, lanes, [], dict(mode="strict", syn=30 if multi else 3, idle=30, close=30, new={},
                                     concurrent={} if multi else {"object":1},
                                     half_open={"object":2} if multi else {}),
               acl=[dict(action="deny",cidr="198.51.100.3")])
    args += ["--", "--port", "net_pcap0", "--peer", "net_pcap1", "--mode", "inline",
             "--queues", str(queues), "--allow-remote", "--defense-policy", "policy",
             "--defense-mode", mode]
    if multi:
        args += ["--fixed-queues"]
    received = sum(map(len, inputs.values()))
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
        sock.bind(str(root/"metrics"))
        sock.settimeout(12)
        with subprocess.Popen(args,cwd=root,env=dict(os.environ,TG_METRICS_SOCKET=str(root/"metrics")),
                              stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) as proc:
            try:
                metrics = list(map(int,sock.recv(256).split()))
                assert metrics[2:] == [received, received*64, received, 0], metrics
            finally:
                proc.send_signal(signal.SIGTERM)
                try:
                    log = proc.communicate(timeout=8)[0]
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
                print(log)
        assert proc.returncode == 0

    if not multi:
        expected = inputs[0,0] if mode == "monitor" else inputs[0,0][1:5]
        assert read(root/"out10") == expected
        assert read(root/"out00") == inputs[1,0]
        expected_new = 1 if mode == "enforce" else 2
        assert (f"FINAL TCP port=net_pcap0 q=0 TCP_SESSION new={expected_new} "
                "established=1 retransmit=1 orphan=1") in log
        assert f"concurrent=1 resource=0 dropped={2 if mode=='enforce' else 0}" in log
    else:
        sent = 0
        for port in range(2):
            for q in range(queues):
                forwarded = read(root/f"out{port}{q}")
                expected = inputs[1-port,q]
                assert all(p in expected for p in forwarded)
                assert len(forwarded) == len(set(forwarded))
                assert forwarded == [p for p in expected if p in forwarded]
                count = len(forwarded)
                sent += count
                # The TX on this port is the RX lane on the other port.
                assert f"FINAL port=net_pcap{1-port} q={q} rx=2 tx={count} unsent=0" in log
                assert f"policy_drop={2-count}" in next(
                    l for l in log.splitlines() if l.startswith(f"FINAL DEFENSE port=net_pcap{1-port} q={q} "))
        # A strict resource failure may reject an admission under contention;
        # the shared half-open limit must never be oversubscribed.
        assert 1 <= sent <= 2, sent
        table=next(line for line in reversed(log.splitlines()) if line.startswith("TCP_TABLE "))
        assert f"half_open={sent}" in table, table


for mode,multi in [("monitor",False),("enforce",False),("enforce",True)]:
    with tempfile.TemporaryDirectory() as folder:
        test_tcp_sessions(Path(folder),mode,multi)


def test_object_monitor(root,mode):
    import monitor
    root=Path(root)
    server="192.0.2.2"
    queues=1
    cores=",".join(f"{i}@{cpus[i%len(cpus)]}" for i in range(3))
    args=[str(exe),"--lcores",cores,"--no-huge","--no-pci","--no-shconf","-m","192"]
    inputs={}
    for port in range(2):
        inputs[port]=[tcp_frame(f"203.0.113.{src}",server,1000+port,443,2,100)
                      for src in (1,9,10,11)]
        inputs[port].append(tcp_frame("203.0.113.10","192.0.2.99",1000+port,443,2,100))
        write(root/f"in{port}",inputs[port])
        args+=["--vdev",f"net_pcap{port},rx_pcap=in{port},tx_pcap=out{port}"]
    web_policy(root,2,[],acl=[dict(action="allow",cidr="203.0.113.1"),
                              dict(action="deny",cidr="203.0.113.9")])
    with storage.connect(root) as db:
        obj=monitor.catalog(db)[0]
        for source in ("203.0.113.1","203.0.113.10"):
            monitor.change(db,dict(op="add",object=obj["id"],cidr=obj["cidr"],
                                  src=source,minutes=5,reason="integration"),"admin")
    monitor.publish(root)
    args+=["--","--port","net_pcap0","--peer","net_pcap1","--mode","inline",
           "--queues",str(queues),"--allow-remote","--defense-policy","policy","--defense-mode",mode]
    # Use separate sockets here to verify the optional object telemetry independently.
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
        sock.bind(str(root/"objects"))
        sock.settimeout(12)
        env=dict(os.environ,TG_OBJECT_SOCKET=str(root/"objects"),TG_BLOCKLIST_FILE=str(root/"blocklist.conf"))
        with subprocess.Popen(args,cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) as proc:
            try:
                _,rows=monitor.parse(sock.recv(16384))
                assert len(rows)==1,rows
                assert rows[0][1:4]==[obj["id"],obj["cidr"],mode],rows
                assert rows[0][5:14]==[8,320,4,4 if mode=="enforce" else 0,0,2,2,0,0],rows
                evidence=rows[0][14]
                assert sum(evidence["traffic"])==8 and evidence["traffic"][0]==8
                assert evidence["hit_bytes"]==160 and evidence["features"][0]==4
                assert sum(evidence["signals"])==0 # ACL alone is not attack diagnosis
                assert {r[0]:r[1:] for r in evidence["sources"]}=={
                    "203.0.113.9":[2,80,2 if mode=="enforce" else 0],
                    "203.0.113.10":[2,80,2 if mode=="enforce" else 0]}
                with storage.connect(root) as db:
                    monitor.change(db,dict(op="remove",object=obj["id"],src="203.0.113.10"),"admin")
                monitor.publish(root)
                # Allow main to stage the newer snapshot and RX workers to switch.
                time.sleep(2.2)
            finally:
                proc.send_signal(signal.SIGTERM)
                log=proc.communicate(timeout=10)[0]
                print(log)
    assert proc.returncode==0
    assert "Timed blocklist published revision=3" in log
    for port in range(2):
        expected=inputs[1-port]
        if mode=="enforce":
            expected=[expected[i] for i in (0,3,4)]
        assert read(root/f"out{port}")==expected


for mode in ("monitor","enforce"):
    with tempfile.TemporaryDirectory() as folder:
        test_object_monitor(folder,mode)


def test_protocol_discard(root,mode):
    import monitor
    queues=2;lanes=4
    cores=",".join(f"{i}@{cpus[i%len(cpus)]}" for i in range(1+lanes))
    args=[str(exe),"--lcores",cores,"--no-huge","--no-pci","--no-shconf","-m","192"]
    normal=tcp_frame("203.0.113.1","192.0.2.2",1234,443,2,100)
    invalid=tcp_frame("203.0.113.1","192.0.2.2",1234,443,3,100)
    outside=tcp_frame("203.0.113.1","192.0.2.99",1234,443,3,100)
    for port in range(2):
        dev=f"net_pcap{port}"
        for q in range(queues):
            write(root/f"in{port}{q}",[normal,invalid,outside])
            dev+=f",rx_pcap=in{port}{q},tx_pcap=out{port}{q}"
        args+=["--vdev",dev]
    web_policy(root,lanes,[],acl=[dict(action="allow",cidr="203.0.113.1")],
               discard=["tcp_malformed"])
    args+=["--","--port","net_pcap0","--peer","net_pcap1","--mode","inline","--queues","2",
           "--fixed-queues","--allow-remote","--defense-policy","policy","--defense-mode",mode]
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
        sock.bind(str(root/"objects"));sock.settimeout(12)
        env=dict(os.environ,TG_OBJECT_SOCKET=str(root/"objects"),TG_ATTACK_ANALYSIS="0" if mode=="monitor" else "1")
        with subprocess.Popen(args,cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) as proc:
            try:
                raw=sock.recv(65536)
                assert raw.startswith(b"TG5 "),raw
                _,rows=monitor.parse(raw)
                r=rows[0]
                assert r[5:14]==[8,320,4,4 if mode=="enforce" else 0,0,0,0,0,0],r
                assert r[14]["protocol_hits"]==4,r
                if mode=="enforce":
                    assert r[14]["features"][4]==4 and not sum(r[14]["signals"]),r
                else: assert "traffic" not in r[14],r
            finally:
                proc.send_signal(signal.SIGTERM)
                log=proc.communicate(timeout=8)[0]
                print(log)
        assert proc.returncode==0
    for port in range(2):
        for q in range(queues):
            assert read(root/f"out{port}{q}")==([normal,outside] if mode=="enforce" else [normal,invalid,outside])
            assert f"DISCARD_RULE port=net_pcap{port} q={q}" in log

for mode in ("monitor","enforce"):
    with tempfile.TemporaryDirectory() as folder:
        test_protocol_discard(Path(folder),mode)


def test_live_policy(root):
    """Repeat a benign, local PCAP input while publishing an ACL and rollback.
    No external packets or physical NICs. Check actual hit counters after all
    worker acknowledgements, not merely the control-service file revision.
    """
    import monitor
    import releases
    from copy import deepcopy
    cores=",".join(f"{i}@{cpus[i%len(cpus)]}" for i in range(2))
    write(root/"input",[tcp_frame("203.0.113.1","192.0.2.2",1234,443,3,100)])
    web_policy(root,1,[],acl=[dict(action="allow",cidr="203.0.113.1")])
    with storage.connect(root) as c:
        item=deepcopy(defense.read(c)["objects"][0])
        releases.change(c,dict(op="publish",revision=0,draft=1,lanes=1,reason="baseline"),"admin")
    releases.publish(root)
    args=[str(exe),"--lcores",cores,"--no-huge","--no-pci","--no-shconf","-m","192",
          "--vdev","net_pcap0,rx_pcap=input,tx_pcap=output,infinite_rx=1",
          "--","--port","net_pcap0","--allow-remote","--defense-policy","policy"]
    env=dict(os.environ,TG_OBJECT_SOCKET=str(root/"objects"),TG_DEFENSE_LIVE_FILE=str(root/releases.FILE))
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock, (root/"log").open("w+") as log:
        sock.bind(str(root/"objects"));sock.settimeout(8)
        with subprocess.Popen(args,cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT) as proc:
            def wait_status(active,requested,state):
                for _ in range(140):
                    s=releases.status(root)
                    if (s["active"],s["requested"],s["state"])==(active,requested,state):return
                    if proc.poll() is not None:break
                    time.sleep(.1)
                raise AssertionError((active,requested,state,releases.status(root)))
            def observe(denied,protocol=False):
                found=rule_found=False
                rows=[]
                for _ in range(20):
                    raw=sock.recv(65536)
                    if raw.startswith(b"TGR1 "):
                        if protocol:
                            import specialty_stats
                            _,revision,mode,counters=specialty_stats.parse(raw)
                            rule_found |= revision==5 and mode=="monitor" and counters.get("d:0:tcp_malformed",[0])[0]>0
                    else:
                        _,rows=monitor.parse(raw)
                        r=rows[0]
                        found |= r[5]>0 and r[7]==(r[5] if denied else 0) and r[8]==0 and r[14]["protocol_hits"]==(r[5] if protocol else 0)
                    if found and (rule_found or not protocol):return
                raise AssertionError(("unexpected rule behavior",rows,rule_found))
            try:
                wait_status(1,1,"applied");observe(False)
                with storage.connect(root) as c:
                    item["policy"]["acl"][0]["action"]="deny"
                    defense.change(c,dict(kind="objects",op="save",revision=1,item=item))
                    releases.change(c,dict(op="publish",revision=1,draft=2,lanes=1,reason="live deny"),"admin")
                releases.publish(root)
                wait_status(2,2,"applied");observe(True)
                # An incompatible topology is rejected, leaving the previous ACL active.
                with storage.connect(root) as c:
                    item["cidr"]="192.0.2.3"
                    defense.change(c,dict(kind="objects",op="save",revision=2,item=item))
                    releases.change(c,dict(op="publish",revision=2,draft=3,lanes=1,reason="incompatible"),"admin")
                releases.publish(root)
                wait_status(2,3,"restart_required");observe(True)
                with storage.connect(root) as c:
                    releases.change(c,dict(op="rollback",revision=3,target=1,reason="rollback"),"admin")
                releases.publish(root)
                wait_status(4,4,"applied");observe(False)
                assert (root/(releases.FILE+".accepted")).read_text().startswith("generation 4\n")
                with storage.connect(root) as c:
                    item["cidr"]="192.0.2.2"
                    item["policy"]["acl"][0]["action"]="allow"
                    item["policy"]["specialty"]=[dict(attack="tcp.flag_anomaly",method="malformed_drop",detector="protocol_validation")]
                    defense.change(c,dict(kind="objects",op="save",revision=3,item=item))
                    releases.change(c,dict(op="publish",revision=4,draft=4,lanes=1,reason="protocol discard"),"admin")
                releases.publish(root)
                wait_status(5,5,"applied");observe(True,protocol=True)
                with storage.connect(root) as c:
                    releases.change(c,dict(op="rollback",revision=5,target=1,reason="discard rollback"),"admin")
                releases.publish(root)
                wait_status(6,6,"applied");observe(False)
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=10)
                log.seek(0);print(log.read()[-12000:])
        assert proc.returncode==0


with tempfile.TemporaryDirectory() as folder:
    test_live_policy(Path(folder))

def checksum(data):
    if len(data)%2:data+=b"\0"
    total=sum(struct.unpack("!%dH"%(len(data)//2),data))
    while total>>16:total=(total&65535)+(total>>16)
    return (~total)&65535

def valid_tcp(frame):
    f=bytearray(frame);ip=f[14:34];tcp=f[34:54]
    ip[10:12]=struct.pack("!H",checksum(ip));f[14:34]=ip
    tcp[16:18]=struct.pack("!H",checksum(ip[12:20]+b"\0\x06\0\x14"+tcp));f[34:54]=tcp
    return bytes(f)

def test_proxy_challenge(root):
    cores=",".join(f"{i}@{cpus[i%len(cpus)]}" for i in range(3))
    client,server="198.51.100.2","192.0.2.2"
    syn=valid_tcp(tcp_frame(client,server,1000,443,2,100))
    # Invalid checksum must not produce another challenge.
    invalid=bytearray(syn);invalid[50]^=1
    write(root/"in0",[syn,bytes(invalid)])
    write(root/"in1",[valid_tcp(tcp_frame(server,"198.51.100.3",80,1000,2,200))])
    (root/"policy").write_text("object proxy 192.0.2.2/32 tcp 443 443 100\n"
                               "tcp_session proxy strict 10 60\ntcp_proxy proxy\n")
    args=[str(exe),"--lcores",cores,"--no-huge","--no-pci","--no-shconf","-m","192",
          "--vdev","net_pcap0,rx_pcap=in0,tx_pcap=out0","--vdev","net_pcap1,rx_pcap=in1,tx_pcap=out1",
          "--","--port","net_pcap0","--peer","net_pcap1","--mode","inline","--allow-remote",
          "--defense-policy","policy","--defense-mode","enforce"]
    with subprocess.Popen(args,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) as proc:
        try:
            time.sleep(3)
        finally:
            proc.send_signal(signal.SIGTERM)
            log=proc.communicate(timeout=8)[0];print(log)
    assert proc.returncode==0,log
    assert "challenge=1 authenticated=0 wire_error=0" in log,log
    assert read(root/"out1")==[],"unverified SYN forwarded to backend"
    challenges=[f for f in read(root/"out0") if f[47]==18]
    assert len(challenges)==1,challenges
    f=challenges[0]
    assert f[:12]==syn[6:12]+syn[:6] and f[26:34]==syn[30:34]+syn[26:30]
    assert struct.unpack_from("!I",f,42)[0]==101 and checksum(f[14:34])==0
    assert checksum(f[26:34]+b"\0\x06\0\x14"+f[34:54])==0

with tempfile.TemporaryDirectory() as folder:
    test_proxy_challenge(Path(folder))

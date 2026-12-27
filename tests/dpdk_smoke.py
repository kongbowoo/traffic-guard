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
        result.append(bytes(pkt))
    # Same SYN category, different destination: outside the protected object.
    syn[33] = 99
    return result + [bytes(syn), base[1], base[2]]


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
    (root/"policy").write_text("object service 192.0.2.2/32\nlimit service syn object pps 4\n")
    args += ["--", "--port", "net_pcap0", "--queues", "2", "--allow-remote",
             "--fixed-queues", "--defense-policy", "policy", "--defense-mode", mode]
    if inline:
        args += ["--mode", "inline", "--peer", "net_pcap1"]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.bind(str(root/"metrics"))
        sock.settimeout(12)
        with subprocess.Popen(args, cwd=root, env=dict(os.environ, TG_METRICS_SOCKET=str(root/"metrics")),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as proc:
            try:
                metrics = list(map(int, sock.recv(256).split()))
                assert metrics[2:] == [lanes*8, lanes*8*64, lanes*6, lanes], metrics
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
                    f"policy_drop={dropped} state_miss=0 unclassified=1") in log


for mode, inline in [("monitor", False), ("monitor", True), ("enforce", True)]:
    with tempfile.TemporaryDirectory() as folder:
        test_defense(Path(folder), mode, inline)

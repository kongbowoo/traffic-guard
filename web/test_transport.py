"""Exercise the actual C sender with deterministic counters on Linux."""
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

import server


class Transport(unittest.TestCase):
    def test_snapshot(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            server.DATA = Path(tmp)
            if server.storage.DSN and os.environ.get("TG_TEST_DB") != "isolated":
                self.fail("use isolated test database")
            server.setup()
            path = tmp + "/metrics.sock"
            sock.bind(path)
            sock.settimeout(3)
            binary = tmp + "/sender"
            subprocess.run(["cc", "-Iinclude", "-Iinclude/app", "-Iinclude/core",
                            "-Iinclude/stats", "-Iinclude/protocol", "-Iinclude/analyzer",
                            "-ffunction-sections", "-Wl,--gc-sections", "-x", "c", "-", "-o", binary],
                           cwd=root, check=True, text=True, input="""
#include "src/app/stats_collector.c"
int main(void) {
    struct stats_collector c = {0};
    c.current.timestamp = time(NULL);
    c.previous.timestamp = c.current.timestamp - 2;
    c.previous.stats.total_packets = 10;
    c.current.stats.total_packets = 40;
    c.current.stats.total_bytes = 2048;
    c.current.stats.tcp_packets = 18;
    c.current.stats.udp_packets = 12;
    publish_interval(&c);
    return 0;
}
""")
            subprocess.run([binary], env=dict(os.environ, TG_METRICS_SOCKET=path), check=True)
            sample = server.collector.parse(sock.recv(256))
            with server.db() as c:
                server.collector.save(c,sample,[])
                row = c.execute("SELECT dt,packets,bytes,tcp,udp FROM samples").fetchone()
                self.assertEqual(tuple(dict(row).values()), (2,30,2048,18,12))

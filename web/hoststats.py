"""Low-rate host resource sampling independent of network traffic.

Linux /proc and statvfs only; no subprocess, root privileges or new dependencies.
A missing metric is NULL, never a fabricated zero. CPU is a delta between reads.
"""
import os
import shutil
import time
from pathlib import Path

INTERVAL = 15
RETENTION = 7 * 86400
FIELDS = ("t","cpu_pct","cpu_count","mem_total","mem_used","disk_total","disk_used","load1","uptime")


def cpu_delta(previous, current):
    if previous is None or current is None:
        return None
    total, idle = current[0]-previous[0], current[1]-previous[1]
    if total <= 0 or not 0 <= idle <= total:
        return None
    return round(100*(total-idle)/total, 2)


class Sampler:
    def __init__(self, proc=Path("/proc")):
        self.proc = proc
        self.previous = None

    def sample(self, home, now=None):
        now = int(time.time()) if now is None else now
        cpu = count = mem_total = mem_used = disk_total = disk_used = load = uptime = None
        current = None
        try:
            lines = (self.proc/"stat").read_text().splitlines()
            fields = lines[0].split()
            counters = list(map(int, fields[1:9]))
            if fields[0] != "cpu" or len(counters)!=8 or min(counters)<0:
                raise ValueError
            current = (sum(counters),counters[3]+counters[4])
            count = sum(line.split()[0][3:].isdigit() for line in lines if line.startswith("cpu"))
            count = count or None
            cpu = cpu_delta(self.previous,current)
        except (OSError,ValueError,IndexError):
            pass
        self.previous = current
        try:
            values = {line.split(":")[0]:int(line.split()[1])*1024
                      for line in (self.proc/"meminfo").read_text().splitlines()
                      if line.startswith(("MemTotal:","MemAvailable:"))}
            total, available = values["MemTotal"],values["MemAvailable"]
            if 0 <= available <= total and total > 0:
                mem_total,mem_used = total,total-available
        except (OSError,ValueError,IndexError,KeyError):
            pass
        try:
            disk = shutil.disk_usage(home)
            if disk.total > 0 and 0 <= disk.used <= disk.total:
                disk_total,disk_used = disk.total,disk.used
        except OSError:
            pass
        try:
            load = os.getloadavg()[0]
        except (AttributeError,OSError):
            pass
        try:
            uptime = int(float((self.proc/"uptime").read_text().split()[0]))
        except (OSError,ValueError,IndexError,OverflowError):
            pass
        return (now,cpu,count,mem_total,mem_used,disk_total,disk_used,load,uptime)


def append(c, values):
    c.execute("INSERT INTO host_samples("+",".join(FIELDS)+") VALUES(?,?,?,?,?,?,?,?,?) "
              "ON CONFLICT(t) DO NOTHING",values)


def prune(c, now):
    c.execute("DELETE FROM host_samples WHERE t<?",(now-RETENTION,))


def latest(c):
    row=c.execute("SELECT * FROM host_samples ORDER BY t DESC LIMIT 1").fetchone()
    return dict(row) if row else None


def report(c, span, now=None):
    now=int(time.time()) if now is None else now
    if type(span) is not int or span not in (900,3600,86400):
        raise ValueError
    step=max(INTERVAL,span//120)
    rows=[dict(r) for r in c.execute("""SELECT max(t) t,avg(cpu_pct) cpu,
        avg(100.0*mem_used/nullif(mem_total,0)) memory,
        avg(100.0*disk_used/nullif(disk_total,0)) disk,count(*) samples
        FROM host_samples WHERE t>? AND t<=? GROUP BY (t-1)/? ORDER BY max(t)""",
        (now-span,now,step))]
    # SQLite and PostgreSQL return different types for avg(); use explicit float.
    for r in rows:
        for k in ("cpu","memory","disk"):
            if r[k] is not None:
                r[k]=float(r[k])
    return dict(now=now,end=now,span=span,step=step,latest=latest(c),series=rows,interval=INTERVAL)

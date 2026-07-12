"""Network interfaces and active connections check.

Reports the list of interfaces from ``ifconfig`` and the number of
ESTABLISHED connections from ``netstat -an`` as an ``INFO`` finding.
Per-process connection detail is grouped by application via ``lsof`` +
``ps`` resolution. ``lsof`` COMMAND is often a version string or truncated
name; ``ps comm=`` and ``.app`` path extraction give the real name.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from ..proc import run
from ..result import CheckResult
from ..severity import Severity


def _parse_interfaces(ifconfig_out: str) -> list[str]:
    names = []
    for line in ifconfig_out.splitlines():
        if line and not line.startswith((" ", "\t")):
            name = line.split(":", 1)[0]
            if name:
                names.append(name)
    return names


def _summarise_interfaces(names: list[str]) -> list[str]:
    physical = [n for n in names if n.startswith("en")]
    tunnels = [n for n in names if n.startswith("utun")]
    loopback = [n for n in names if n == "lo0"]
    other_count = len(names) - len(physical) - len(tunnels) - len(loopback)

    lines = []
    if loopback:
        lines.append("Loopback: lo0")
    if physical:
        lines.append(f"Physical / Ethernet: {', '.join(physical)}")
    if tunnels:
        lines.append(f"VPN tunnels: {', '.join(tunnels)}")
    if other_count:
        lines.append(f"Other (virtual, bridge, AWDL, etc.): {other_count}")
    return lines


def _build_pid_names() -> dict[int, str]:
    """Return {pid: friendly_name} using two resolution strategies.

    1. Extract the first ``.app`` bundle name from ``ps args=`` full path.
    2. Fallback: use ``ps comm=`` (the real binary name, e.g. "claude") when
       it differs from the lsof COMMAND string (e.g. "2.1.162").
    """
    # Single call: pid, comm, full args
    result = run(["ps", "-ax", "-o", "pid=,comm=,args="], timeout=5)
    if not result.ok:
        return {}

    pid_comm: dict[int, str] = {}
    pid_app: dict[int, str] = {}

    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 2)  # pid, comm, args
        if len(parts) < 2:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue

        comm = parts[1].strip()
        pid_comm[pid] = comm

        if len(parts) >= 3:
            args = parts[2].strip()
            m = re.search(r"/([^/]+\.app)/", args)
            if m:
                pid_app[pid] = m.group(1).removesuffix(".app")

    # Merge: prefer .app resolution; fall back to comm
    names: dict[int, str] = {}
    for pid, comm in pid_comm.items():
        names[pid] = pid_app.get(pid) or comm
    return names


@dataclass
class _AppGroup:
    display_name: str
    procs: list[tuple[str, int, int]] = field(default_factory=list)  # (cmd, pid, count)
    remotes: set[str] = field(default_factory=set)

    @property
    def total(self) -> int:
        return sum(c for _, _, c in self.procs)


def _process_groups() -> list[_AppGroup]:
    """Return connection groups, one per resolved application, sorted by count desc."""
    lsof = run(["lsof", "-i", "-P", "-n"], timeout=15)
    if not lsof.ok or not lsof.stdout:
        return []

    pid_names = _build_pid_names()

    counts: Counter[tuple[str, int]] = Counter()
    remotes: dict[tuple[str, int], set[str]] = defaultdict(set)

    for line in lsof.stdout.splitlines():
        if "(ESTABLISHED)" not in line:
            continue
        parts = line.split()
        if len(parts) < 9:
            continue
        cmd = parts[0]
        try:
            pid = int(parts[1])
        except ValueError:
            continue
        counts[(cmd, pid)] += 1

        name_field = parts[-2]
        if "->" in name_field:
            remote_part = name_field.split("->", 1)[-1]
            remote_host = re.sub(r":\d+$", "", remote_part).strip("[]")
            remotes[(cmd, pid)].add(remote_host)

    # Resolve each (cmd, pid) to its app group name
    groups: dict[str, _AppGroup] = {}
    for (cmd, pid), cnt in counts.most_common(50):
        resolved = pid_names.get(pid, cmd)
        key = resolved.lower()
        if key not in groups:
            groups[key] = _AppGroup(display_name=resolved)
        g = groups[key]
        g.procs.append((cmd, pid, cnt))
        g.remotes.update(remotes.get((cmd, pid), set()))

    return sorted(groups.values(), key=lambda g: g.total, reverse=True)[:20]


def check_network() -> CheckResult:
    ifconfig_result = run(["ifconfig"], timeout=5)
    netstat_result = run(["netstat", "-an"], timeout=10)

    if ifconfig_result.missing or netstat_result.missing:
        missing = [t for t, r in [("ifconfig", ifconfig_result), ("netstat", netstat_result)] if r.missing]
        return CheckResult(
            label="Network Interfaces & Connections",
            status="UNKNOWN",
            severity=Severity.LOW,
            info=f"Missing tool(s): {', '.join(missing)}",
        )

    interfaces = _parse_interfaces(ifconfig_result.stdout)
    established = sum(1 for line in netstat_result.stdout.splitlines() if "ESTABLISHED" in line)

    info = _summarise_interfaces(interfaces)
    info.append(f"Established connections: {established}")

    app_groups = _process_groups()
    if app_groups:
        info.append(f"# Connection Processes [{len(app_groups)}]")
        for g in app_groups:
            remotes_str = ",".join(sorted(g.remotes)[:5])
            # Encode sub-processes as cmd~pid~count triples separated by semicolons
            subs = ";".join(f"{cmd}~{pid}~{cnt}" for cmd, pid, cnt in g.procs)
            info.append(f"  {g.display_name} | {g.total} | {remotes_str} | {subs}")

    return CheckResult(
        label="Network Interfaces & Connections",
        status="INFO",
        severity=Severity.INFO,
        info=info,
        tip="Shows current-user connections. Run as administrator for a complete system-wide view.",
    )

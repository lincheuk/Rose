#!/usr/bin/env python3
"""Scenario runner and summariser for the proxy benchmark.

    bench.py list                       show the adapter table
    bench.py check --adapters A,B       verify that adapters can run (binaries present)
    bench.py run [matrix options]       run a scenario matrix, append JSON lines
    bench.py summarize FILE...          Markdown tables from result files
    bench.py selftest                   unit tests of the runner and summariser (no root)
    bench.py clean                      kill everything in the namespaces and remove them

One run = one (scenario, test, adapter, repetition). For every run the link
emulator, the sink and the adapter's processes are started from scratch and
stopped again, so runs do not influence each other.

Only the Python standard library is used. Root is required (namespaces, TUN).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import itertools
import json
import math
import os
import re
import resource
import shutil
import signal
import statistics
import string
import subprocess
import sys
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
NS_SH = HERE / "ns.sh"
DEFAULT_HOME = Path(os.environ.get("BENCH_HOME", Path.home() / ".cache" / "budbench"))
NS_DIR = Path(os.environ.get("BENCH_NS_DIR", "/run/budbench"))
CLIENT_IP = "10.77.0.1"
SERVER_IP = "10.77.0.2"
SINK_TCP_PORT = 9000
SINK_UDP_PORT = 9001
CLK_TCK = os.sysconf("SC_CLK_TCK")
TESTS = ("tcp_down", "tcp_up", "tcp_compete", "tcp_bidir", "cold", "udp", "udp_load", "overhead")
# Tests that push bulk data: on an unlimited link they make the emulator
# threads CPU-bound.
BULK_TESTS = ("tcp_down", "tcp_up", "tcp_compete", "tcp_bidir", "udp_load", "overhead")
# IPv4 and UDP headers of one tunnel datagram: what the link counts on top
# of the UDP payload, the quantity a rate-based sender is told to hold.
UDP_HEADER_BYTES = 28

# Thresholds behind the flags in result rows and summary cells. They are
# deliberately few and fixed, and are printed in every summary.
#
# A sender whose packets are tail-dropped at the bottleneck above this
# fraction is offering far more than the link carries (healthy senders in
# the recorded runs stay at or below 3 %).
OVERSEND_QUEUE_DROP_RATIO = 0.10
# Best payload share of the link rate any adapter can reach (1448/1500 for
# TCP with timestamps is 0.9653). Steady goodput above it means the window
# borrowed bytes that crossed the link earlier.
LINK_PAYLOAD_CEILING = 0.966
# CPU cost per GB is only comparable between rows that were limited by the
# link, i.e. reached at least this share of its rate.
CPU_COMPARABLE_UTILISATION = 0.90
# The emulator did not model the link faithfully for this run: stalls of its
# forwarding thread idled the modelled bottleneck for more than this share
# of the run, or a single stall exceeded LONG_STALL_MS.
# On the development machine an idle 4-core guest stalls a thread for 10 to
# 18 ms about once in 40 s and for more than 20 ms rarely; 20 ms of a
# 100 Mbit/s link is 0.2 % of a 10 s window.
STALL_IDLE_FRACTION = 0.002
LONG_STALL_MS = 20
# Other work on the machine: busy fraction of all cores while the harness
# itself was idle just before the run, and the part of the busy time during
# the run that is not the CPU time of the run's own processes.
BUSY_BEFORE_FRACTION = 0.10
BUSY_OTHER_FRACTION = 0.15
# Precision of a throughput cell: fewer repetitions or a shorter steady
# window than this gets a note in the summary.
PRECISE_MIN_REPS = 3
PRECISE_MIN_WINDOW_S = 30


class BenchError(RuntimeError):
    """A run could not be carried out."""


# --------------------------------------------------------------------------
# small helpers


def ns_file(side: str) -> str:
    return str(NS_DIR / f"ns-{side}")


def ns_cmd(side: str, argv: list[str]) -> list[str]:
    """Wraps a command so that it runs inside a namespace.

    nsenter execs the command without forking when only the network namespace
    is entered, so the PID of the child is the PID of the command itself.
    """
    return ["nsenter", f"--net={ns_file(side)}", "--", *argv]


def ns_sh(*args: str) -> str:
    out = subprocess.run([str(NS_SH), *args], check=True, capture_output=True, text=True)
    return out.stdout


def ns_pids() -> list[int]:
    return [int(p) for p in ns_sh("pids").split()]


def fmt_num(v: float) -> str:
    """Formats a number without a trailing '.0'."""
    return f"{v:g}"


def proc_cpu_seconds(pid: int) -> float | None:
    """user+system CPU seconds of a process (all its threads)."""
    try:
        data = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    # The command name may contain spaces or parentheses: split after the
    # last ')'. utime and stime are fields 14 and 15 (1-based).
    rest = data[data.rindex(")") + 2 :].split()
    return (int(rest[11]) + int(rest[12])) / CLK_TCK


def tree_user_seconds(pid: int | None) -> float | None:
    """User-mode CPU seconds of a process and its descendants; the rest of
    tree_cpu_seconds is time in system calls."""
    if pid is None:
        return None
    total = None
    for p in [pid, *children_of(pid)]:
        try:
            data = Path(f"/proc/{p}/stat").read_text()
        except OSError:
            continue
        total = (total or 0.0) + int(data[data.rindex(")") + 2 :].split()[11]) / CLK_TCK
    return total


def children_of(pid: int) -> list[int]:
    """All descendants of a process."""
    parents: dict[int, list[int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            data = Path(f"/proc/{entry}/stat").read_text()
        except OSError:
            continue
        ppid = int(data[data.rindex(")") + 2 :].split()[1])
        parents.setdefault(ppid, []).append(int(entry))
    out, stack = [], [pid]
    while stack:
        for child in parents.get(stack.pop(), []):
            out.append(child)
            stack.append(child)
    return out


def tree_cpu_seconds(pid: int | None) -> float | None:
    if pid is None:
        return None
    own = proc_cpu_seconds(pid)
    if own is None:
        return None
    return own + sum(proc_cpu_seconds(c) or 0.0 for c in children_of(pid))


def host_cpu_ticks() -> tuple[int, int]:
    """(busy, total) jiffies of the whole machine."""
    fields = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
    idle = fields[3] + fields[4]
    return sum(fields) - idle, sum(fields)


def udp_socket_drops(side: str) -> dict[str, int] | None:
    """UDP receive drops of a namespace, from its /proc/net/snmp.

    RcvbufErrors counts datagrams discarded because a socket's receive buffer
    was full, i.e. a receiver that could not keep up with the link.
    """
    text = subprocess.run(ns_cmd(side, ["cat", "/proc/net/snmp"]), capture_output=True, text=True).stdout
    rows = [ln.split() for ln in text.splitlines() if ln.startswith("Udp:")]
    if len(rows) != 2:
        return None
    table = dict(zip(rows[0][1:], rows[1][1:]))
    return {k: int(table[k]) for k in ("InErrors", "RcvbufErrors", "SndbufErrors") if k in table}


def children_rusage() -> float:
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    return ru.ru_utime + ru.ru_stime


# --------------------------------------------------------------------------
# processes


class Proc:
    """A long-running helper process with its output captured in a log file."""

    def __init__(self, name: str, argv: list[str], log: Path, env: dict[str, str] | None = None):
        self.name = name
        self.log = log
        self.logf = open(log, "wb")
        full_env = dict(os.environ)
        if env:
            full_env.update(env)
        self.popen = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=self.logf,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=full_env,
        )

    @property
    def pid(self) -> int:
        return self.popen.pid

    def alive(self) -> bool:
        return self.popen.poll() is None

    def tail(self, n: int = 15) -> str:
        try:
            lines = self.log.read_text(errors="replace").splitlines()
        except OSError:
            return ""
        return "\n".join(lines[-n:])

    def stop(self, timeout: float = 3.0) -> None:
        if self.popen.poll() is None:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(self.popen.pid, sig)
                except ProcessLookupError:
                    break
                try:
                    self.popen.wait(timeout=timeout)
                    break
                except subprocess.TimeoutExpired:
                    continue
        self.logf.close()


def wait_ready(spec: str, side: str, proc: Proc, ctx: "Context", timeout: float = 15.0) -> None:
    """Waits until a readiness condition holds.

    tcp:HOST:PORT   a TCP connect from inside the namespace succeeds
    udp:PORT        a UDP socket is bound to PORT inside the namespace
    log:REGEX       the process log matches REGEX
    sleep:SECONDS   fixed delay
    """
    kind, _, arg = spec.partition(":")
    deadline = time.monotonic() + timeout
    if kind == "sleep":
        time.sleep(float(arg))
        if not proc.alive():
            raise BenchError(f"{proc.name} exited during start-up:\n{proc.tail()}")
        return
    while True:
        if not proc.alive():
            raise BenchError(f"{proc.name} exited during start-up:\n{proc.tail()}")
        if kind == "tcp":
            rc = subprocess.run(
                ns_cmd(side, [ctx.tool, "wait-tcp", "--target", arg, "--timeout-ms", "200"]),
                capture_output=True,
            ).returncode
            if rc == 0:
                return
        elif kind == "udp":
            port = int(arg)
            table = subprocess.run(
                ns_cmd(side, ["cat", "/proc/net/udp"]), capture_output=True, text=True
            ).stdout
            for line in table.splitlines()[1:]:
                parts = line.split()
                if len(parts) > 1 and parts[1].rpartition(":")[2] == f"{port:04X}":
                    return
        elif kind == "log":
            try:
                if re.search(arg, proc.log.read_text(errors="replace")):
                    return
            except OSError:
                pass
        else:
            raise BenchError(f"unknown readiness check '{spec}'")
        if time.monotonic() > deadline:
            raise BenchError(f"{proc.name} not ready after {timeout:.0f}s ({spec}):\n{proc.tail()}")
        time.sleep(0.05)


# --------------------------------------------------------------------------
# context, adapters


class Context:
    """Paths and options shared by all runs."""

    def __init__(self, args: argparse.Namespace):
        self.home = Path(args.home).resolve()
        self.bin = Path(args.bin).resolve() if args.bin else self.home / "bin"
        self.certs = self.home / "certs"
        self.logs = self.home / "logs"
        self.linkemu = str(self.bin / "linkemu")
        self.tool = str(self.bin / "benchtool")
        self.adapters_file = Path(args.adapters_file)
        with open(self.adapters_file, "rb") as f:
            self.table = tomllib.load(f)
        self.defaults = self.table.get("defaults", {})
        self.adapters = self.table.get("adapter", {})

    def adapter(self, name: str) -> dict:
        try:
            return self.adapters[name]
        except KeyError:
            known = ", ".join(sorted(self.adapters))
            raise BenchError(f"unknown adapter '{name}' (known: {known})") from None

    def check_binaries(self, names: list[str]) -> None:
        missing = [n for n in names if not (self.bin / n).is_file()]
        if missing:
            raise BenchError(
                f"missing binaries in {self.bin}: {', '.join(missing)} (run setup.sh)"
            )


def expand(value, variables: dict[str, str]):
    """Expands ${name} placeholders in strings, lists and dicts."""
    if isinstance(value, str):
        try:
            return string.Template(value).substitute(variables)
        except KeyError as e:
            raise BenchError(f"unknown variable {e} in adapter template") from None
    if isinstance(value, list):
        return [expand(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: expand(v, variables) for k, v in value.items()}
    return value


def binary_fingerprint(path: Path) -> str:
    """First 8 hex digits of the SHA-256 of a file."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                digest.update(block)
    except OSError:
        return "missing"
    return digest.hexdigest()[:8]


def adapter_version(ctx: Context, name: str, cache: dict[str, str | None]) -> str | None:
    """The adapter's version: what its version command reports, plus a
    fingerprint of every binary it runs. A development build reports the
    same version number before and after a change; the fingerprint tells
    the two apart, so the summariser can refuse to mix them."""
    if name in cache:
        return cache[name]
    spec = ctx.adapter(name).get("version")
    version = None
    if spec:
        variables = {"bin": str(ctx.bin)}
        try:
            out = subprocess.run(
                expand(spec["cmd"], variables), capture_output=True, text=True, timeout=10
            )
            text = out.stdout + out.stderr
            m = re.search(spec.get("regex", r"(\S+)"), text)
            version = m.group(1) if m else text.strip()[:80]
        except (OSError, subprocess.SubprocessError) as e:
            version = f"unknown ({e})"
    prints = [f"{b} {binary_fingerprint(ctx.bin / b)}" for b in ctx.adapter(name).get("requires", [])]
    if prints:
        version = f"{version or 'unversioned'} ({', '.join(prints)})"
    cache[name] = version
    return version


# --------------------------------------------------------------------------
# scenario


def link_rate_variable(sc: dict, direction: str) -> float:
    """Value of the template variable `rate_<direction>_mbit` before any
    `--var` override: the bottleneck, or --brutal-default-mbit when the link
    is unlimited."""
    return sc[f"rate_{direction}_mbit"] or sc["brutal_default_mbit"]


def direction_spec(sc: dict, direction: str) -> str:
    parts = []
    rate = sc[f"rate_{direction}_mbit"]
    if rate > 0:
        parts.append(f"rate={fmt_num(rate)}mbit")
        parts.append(f"queue={fmt_num(sc['queue_ms'])}ms")
    parts.append(f"delay={fmt_num(sc[f'delay_{direction}_ms'])}ms")
    if sc["jitter_ms"] > 0:
        parts.append(f"jitter={fmt_num(sc['jitter_ms'])}ms")
        if sc["reorder"]:
            parts.append("reorder=true")
    loss = sc[f"loss_{direction}_pct"]
    if loss > 0:
        parts.append(f"loss={fmt_num(loss)}%")
    if sc["ge"]:
        parts.append(f"ge={sc['ge']}")
    if sc.get("fade"):
        parts.append(f"fade={sc['fade']}")
    if sc.get("outage"):
        parts.append(f"outage={sc['outage']}")
    parts.append(f"order={sc['order']}")
    if sc["path_mtu"] != sc["mtu"]:
        parts.append(f"mtu={sc['path_mtu']}")
    if sc["udp_rate_mbit"] > 0:
        parts.append(f"udp-rate={fmt_num(sc['udp_rate_mbit'])}mbit")
    if sc["udp_block"]:
        parts.append("udp-block=true")
    return ",".join(parts)


def link_scheduling(sc: dict, test: str) -> tuple[int, int]:
    """(SCHED_FIFO priority, TUN queue length) of the emulator for a run.

    Explicit --rt-prio / --txqueuelen win. Otherwise the forwarding threads
    run as SCHED_FIFO 10, so busy proxies cannot delay the link, with the
    kernel's default 1000-packet TUN queue. The exception is bulk data over
    an unlimited link: there the threads are CPU-bound, and a CPU-bound
    real-time thread is descheduled by the kernel once per second for tens
    of milliseconds, far longer than a 1000-packet ring can absorb. Such a
    run uses normal scheduling and a 10000-packet ring. That reduces drops
    at the ring; it does not remove them, so rows are still marked.
    """
    unthrottled = sc["rate_up_mbit"] == 0 and sc["rate_down_mbit"] == 0
    rt_prio = sc.get("rt_prio")
    if rt_prio is None:
        rt_prio = 0 if unthrottled and test in BULK_TESTS else 10
    txqueuelen = sc.get("txqueuelen") or (10000 if unthrottled else 1000)
    return rt_prio, txqueuelen


def linkemu_args(ctx: Context, sc: dict, stats: Path, ready: Path) -> list[str]:
    return [
        ctx.linkemu,
        "--ns-a", ns_file("client"),
        "--ns-b", ns_file("server"),
        "--addr-a", CLIENT_IP,
        "--addr-b", SERVER_IP,
        "--mtu", str(sc["mtu"]),
        "--txqueuelen", str(sc["txqueuelen"]),
        "--up", direction_spec(sc, "up"),
        "--down", direction_spec(sc, "down"),
        "--seed", str(sc["seed"]),
        "--spin-us", str(sc["spin_us"]),
        "--rt-prio", str(sc["rt_prio"]),
        "--long-stall-ms", str(LONG_STALL_MS),
        "--stats-file", str(stats),
        "--ready-file", str(ready),
    ]  # fmt: skip


COUNTER_RE = re.compile(r"(_packets|_bytes|_errors|_dropped|^stall_count|^stall_long_count"
                        r"|^stall_sum_ns|^stall_idle_ns)$")  # fmt: skip
NOT_COUNTERS = {"queue_limit_bytes", "queue_limit_packets", "backlog_peak_bytes",
                "pending_packets", "pending_peak_packets"}  # fmt: skip


def link_delta(before: dict, after: dict) -> dict:
    """Counter differences of both directions between two snapshots."""
    out = {}
    for direction in ("up", "down"):
        d = {}
        for key, value in after[direction].items():
            if key in NOT_COUNTERS or not COUNTER_RE.search(key):
                continue
            if isinstance(value, int) and isinstance(before[direction].get(key), int):
                d[key] = value - before[direction][key]
        out[direction] = d
    return out


class Link:
    """A running link emulator."""

    def __init__(self, ctx: Context, sc: dict, workdir: Path):
        self.stats_path = workdir / "linkemu-stats.json"
        self.ready_path = workdir / "linkemu-ready"
        self.args = linkemu_args(ctx, sc, self.stats_path, self.ready_path)
        self.proc = Proc("linkemu", self.args, workdir / "linkemu.log")
        deadline = time.monotonic() + 5
        while not self.ready_path.exists():
            if not self.proc.alive():
                raise BenchError(f"linkemu failed to start:\n{self.proc.tail()}")
            if time.monotonic() > deadline:
                raise BenchError("linkemu not ready after 5s")
            time.sleep(0.01)

    def snapshot(self) -> dict:
        """Asks for a counter snapshot (SIGUSR1) and returns it."""
        previous = self._read()
        os.kill(self.proc.pid, signal.SIGUSR1)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            current = self._read()
            if current and (not previous or current["uptime_ns"] != previous["uptime_ns"]):
                return current
            time.sleep(0.005)
        raise BenchError("linkemu did not write a statistics snapshot")

    def _read(self) -> dict | None:
        try:
            return json.loads(self.stats_path.read_text())
        except (OSError, ValueError):
            return None

    def stop(self) -> dict | None:
        self.proc.stop()
        final = self._read()
        return final if final and final.get("final") else None


# --------------------------------------------------------------------------
# measurements


def run_tool(ctx: Context, argv: list[str], timeout: float) -> dict:
    """Runs a benchtool subcommand in the client namespace, returns its JSON."""
    try:
        out = subprocess.run(
            ns_cmd("client", [ctx.tool, *argv]), capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {"error": f"benchtool {argv[0]} timed out after {timeout:.0f}s"}
    lines = [ln for ln in out.stdout.splitlines() if ln.strip()]
    if out.returncode != 0 or not lines:
        return {"error": f"benchtool {argv[0]} failed: {out.stderr.strip()[-400:]}"}
    try:
        return json.loads(lines[-1])
    except ValueError:
        return {"error": f"benchtool {argv[0]} printed no JSON: {lines[-1][:200]}"}


def start_tool(ctx: Context, argv: list[str]) -> subprocess.Popen:
    return subprocess.Popen(
        ns_cmd("client", [ctx.tool, *argv]),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def finish_tool(p: subprocess.Popen, name: str, timeout: float) -> dict:
    try:
        stdout, stderr = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        return {"error": f"benchtool {name} timed out after {timeout:.0f}s"}
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    if p.returncode != 0 or not lines:
        return {"error": f"benchtool {name} failed: {stderr.strip()[-400:]}"}
    try:
        return json.loads(lines[-1])
    except ValueError:
        return {"error": f"benchtool {name} printed no JSON"}


def socks_args(socks: str | None) -> list[str]:
    return ["--socks", socks] if socks else []


def load_args(mode: str, sc: dict, socks: str | None) -> list[str]:
    return [
        "load", "--mode", mode,
        "--target", f"{SERVER_IP}:{SINK_TCP_PORT}",
        "--duration", str(sc["duration_s"]),
        "--warmup", str(sc["warmup_s"]),
        "--streams", str(sc["streams"]),
        *socks_args(socks),
    ]  # fmt: skip


def udp_args(sc: dict, socks: str | None, size: int, duration: float) -> list[str]:
    return [
        "udp",
        "--target", f"{SERVER_IP}:{SINK_UDP_PORT}",
        "--size", str(size),
        "--pps", str(sc["udp_pps"]),
        "--duration", fmt_num(duration),
        "--label", f"{size}B",
        *socks_args(socks),
    ]  # fmt: skip


def snapshot_at(link: "Link", deadline: float) -> dict | None:
    """Sleeps until `deadline` (monotonic clock), then reads the link counters."""
    time.sleep(max(0.0, deadline - time.monotonic()))
    try:
        return link.snapshot()
    except BenchError:
        return None


def window_between(first: dict | None, second: dict | None) -> dict | None:
    """Link counter differences between two snapshots, with the exact time
    between them; None when a snapshot is missing or they are not in order."""
    if not first or not second or second["uptime_ns"] <= first["uptime_ns"]:
        return None
    window = link_delta(first, second)
    window["seconds"] = round((second["uptime_ns"] - first["uptime_ns"]) / 1e9, 4)
    return window


def measure_tcp(ctx: Context, sc: dict, socks: str | None, mode: str, link: "Link",
                compete: bool = False, bidir: bool = False) -> tuple[dict, dict | None]:  # fmt: skip
    """Runs a timed transfer and brackets its steady window at the link.

    Returns the tool output and the link counter differences over the steady
    window `[warmup, duration - 1)`: what the bottleneck actually delivered
    while the tool counted goodput. With `compete` a second, direct
    kernel-TCP transfer in the same direction runs alongside over the same
    bottleneck. With `bidir` an upload through the same proxy runs alongside
    the transfer, so both directions of the tunnel carry data.
    """
    t0 = time.monotonic()
    tool = start_tool(ctx, load_args(mode, sc, socks))
    rival = start_tool(ctx, load_args(mode, sc, None)) if compete else None
    upload = start_tool(ctx, load_args("upload", sc, socks)) if bidir else None
    snaps = [snapshot_at(link, t0 + at) for at in (sc["warmup_s"], sc["duration_s"] - 1)]
    result = {"load": finish_tool(tool, "load", 90)}
    if rival is not None:
        result["compete"] = finish_tool(rival, "load", 90)
    if upload is not None:
        result["upload"] = finish_tool(upload, "load", 90)
    return result, window_between(snaps[0], snaps[1])


def measure_udp(ctx: Context, sc: dict, socks: str | None, with_load: bool,
                link: "Link | None" = None) -> tuple[dict, dict | None]:  # fmt: skip
    """Runs the datagram probes, optionally during a download through the
    same path. With a download the link counters are bracketed over the
    download's steady window `[warmup, duration - 1)`, as `measure_tcp`
    does; the probes run inside it."""
    result: dict = {}
    load = None
    snaps: list[dict | None] = [None, None]
    probe_duration = float(sc["duration_s"])
    t0 = time.monotonic()
    if with_load:
        load = start_tool(ctx, load_args("download", sc, socks))
        probe_duration = max(1.0, sc["duration_s"] - sc["warmup_s"] - 2)
        if link is not None:
            snaps[0] = snapshot_at(link, t0 + sc["warmup_s"])
        else:
            time.sleep(max(0.0, t0 + sc["warmup_s"] - time.monotonic()))
    probes = [
        (size, start_tool(ctx, udp_args(sc, socks, size, probe_duration)))
        for size in sc["udp_sizes"]
    ]
    if load is not None and link is not None:
        snaps[1] = snapshot_at(link, t0 + sc["duration_s"] - 1)
    result["udp"] = [finish_tool(p, "udp", probe_duration + 30) for _, p in probes]
    if load is not None:
        result["load"] = finish_tool(load, "load", sc["duration_s"] + 60)
    return result, window_between(snaps[0], snaps[1])


# --------------------------------------------------------------------------
# one run


def collect_error(result: dict) -> str | None:
    errors = []
    for key in ("load", "compete", "upload", "cold", "overhead"):
        if isinstance(result.get(key), dict) and result[key].get("error"):
            errors.append(f"{key}: {result[key]['error']}")
    for item in result.get("udp", []):
        if item.get("error"):
            errors.append(f"udp: {item['error']}")
    return "; ".join(errors) or None


def run_once(ctx: Context, name: str, test: str, sc: dict, workdir: Path) -> dict:
    """Carries out one run and returns the result row (without metadata)."""
    adapter = ctx.adapter(name)
    direct = adapter.get("kind", "proxy") == "direct"
    if adapter.get("placeholder"):
        raise BenchError(f"adapter '{name}' is a placeholder: fill it in first")
    if test == "cold" and not direct and not adapter.get("lazy", False):
        raise BenchError(f"adapter '{name}' is not marked lazy: cold start cannot be measured")
    if test in ("udp", "udp_load") and not adapter.get("udp", True):
        raise BenchError(f"adapter '{name}' cannot relay UDP (udp = false in the adapter table)")
    ctx.check_binaries(["linkemu", "benchtool", *adapter.get("requires", [])])

    workdir.mkdir(parents=True, exist_ok=True)
    ns_sh("up")
    stale = ns_pids()
    if stale:
        ns_sh("killall")
    tcp_cc = sc["tcp_cc"] or adapter.get("tcp_cc", "cubic")
    for side in ("client", "server"):
        ns_sh("cc", side, tcp_cc)

    brutal, brutal_up = link_rate_variable(sc, "down"), link_rate_variable(sc, "up")
    variables = {
        "bin": str(ctx.bin),
        "work": str(workdir),
        "certs": str(ctx.certs),
        "cert": str(ctx.certs / "cert.pem"),
        "key": str(ctx.certs / "key.pem"),
        "server_ip": SERVER_IP,
        "client_ip": CLIENT_IP,
        "rate_down_mbit": fmt_num(brutal),
        "rate_up_mbit": fmt_num(brutal_up),
        "rate_down_bps": str(int(brutal * 1_000_000)),
        "rate_up_bps": str(int(brutal_up * 1_000_000)),
        "rtt_ms": fmt_num(sc["rtt_ms"]),
    }
    for key, value in {**ctx.defaults, **adapter.get("vars", {}), **sc["adapter_vars"]}.items():
        variables[key] = str(value)
    socks = None if direct else expand(adapter["socks"], variables)

    procs: list[Proc] = []
    link = None
    row: dict = {"scenario": sc, "tcp_cc": tcp_cc, "stale_pids_before": len(stale)}
    server = client = None

    def start(role: str, side: str) -> Proc:
        spec = expand(adapter[role], variables)
        cmd = spec["cmd"]
        if role == "server" and sc.get("server_cores"):
            # taskset execs the command: the PID stays the server's.
            cmd = ["taskset", "-c", sc["server_cores"], *cmd]
        p = Proc(f"{name} {role}", ns_cmd(side, cmd), workdir / f"{role}.log",
                 spec.get("env"))  # fmt: skip
        procs.append(p)
        wait_ready(spec.get("ready", "sleep:0.5"), side, p, ctx)
        return p

    try:
        for fname, content in adapter.get("files", {}).items():
            (workdir / fname).write_text(expand(content, variables))

        link = Link(ctx, sc, workdir)
        row["linkemu_args"] = link.args[1:]
        sink = Proc(
            "sink",
            ns_cmd("server", [ctx.tool, "sink", "--tcp", f"0.0.0.0:{SINK_TCP_PORT}",
                              "--udp", f"0.0.0.0:{SINK_UDP_PORT}"]),
            workdir / "sink.log",
        )  # fmt: skip
        procs.append(sink)
        wait_ready(f"tcp:127.0.0.1:{SINK_TCP_PORT}", "server", sink, ctx)

        if not direct:
            server = start("server", "server")
            if test != "cold":
                client = start("client", "client")
                if adapter.get("settle_s"):
                    time.sleep(float(adapter["settle_s"]))

        link_before = link.snapshot()
        cpu_before = {
            "server": tree_cpu_seconds(server.pid if server else None),
            "client": tree_cpu_seconds(client.pid if client else None),
            "linkemu": proc_cpu_seconds(link.proc.pid),
            "sink": proc_cpu_seconds(sink.pid),
        }
        user_before = {
            "server": tree_user_seconds(server.pid if server else None),
            "client": tree_user_seconds(client.pid if client else None),
        }
        tools_before = children_rusage()
        drops_before = {side: udp_socket_drops(side) for side in ("client", "server")}
        busy0, total0 = host_cpu_ticks()
        t0 = time.monotonic()

        window = None
        if test == "tcp_down":
            result, window = measure_tcp(ctx, sc, socks, "download", link)
        elif test == "tcp_up":
            result, window = measure_tcp(ctx, sc, socks, "upload", link)
        elif test == "tcp_compete":
            # The proxied download and a direct kernel-TCP download start
            # together and share the bottleneck.
            result, window = measure_tcp(ctx, sc, socks, "download", link, compete=True)
        elif test == "tcp_bidir":
            # A download and an upload through the same proxy start together:
            # both directions of the tunnel carry data.
            result, window = measure_tcp(ctx, sc, socks, "download", link, bidir=True)
        elif test in ("udp", "udp_load"):
            result, window = measure_udp(ctx, sc, socks, test == "udp_load", link)
        elif test == "overhead":
            # A fixed-size download that runs to completion, so wire bytes
            # and payload bytes cover exactly the same data.
            size = int(sc["overhead_mb"] * 1_000_000)
            out = run_tool(
                ctx,
                ["cold", "--target", f"{SERVER_IP}:{SINK_TCP_PORT}", "--bytes", str(size),
                 "--repeat", "1", "--second", "false", "--timeout-ms", "120000",
                 *socks_args(socks)],
                300,
            )  # fmt: skip
            first = (out.get("samples") or [{}])[0].get("first", {})
            result = {"overhead": {
                "bytes": size,
                "total_ms": first.get("total_ms"),
                "error": out.get("error") or first.get("error"),
            }}  # fmt: skip
            # Let trailing acknowledgements and FINs cross the link.
            time.sleep(0.3 + 2 * sc["rtt_ms"] / 1000)
        elif test == "cold":
            target = ["--target", f"{SERVER_IP}:{SINK_TCP_PORT}", "--bytes", str(sc["cold_bytes"])]
            if direct:
                result = {"cold": run_tool(
                    ctx, ["cold", *target, "--repeat", str(sc["cold_n"])],
                    30 + sc["cold_n"] * (2 + 8 * sc["rtt_ms"] / 1000))}  # fmt: skip
            else:
                # A fresh proxy client per sample: its first request is a
                # true cold start, including the proxy's own handshake.
                samples = []
                for _ in range(sc["cold_n"]):
                    client = start("client", "client")
                    samples.append(run_tool(ctx, ["cold", *target, *socks_args(socks)], 60))
                    client.stop()
                    procs.remove(client)
                    client = None
                result = {"cold": merge_cold(samples)}
        else:
            raise BenchError(f"unknown test '{test}'")

        elapsed = time.monotonic() - t0
        busy1, total1 = host_cpu_ticks()
        link_after = link.snapshot()
        cpu = {}
        for key, before in cpu_before.items():
            pid = {"server": server, "client": client}.get(key)
            if key == "linkemu":
                after = proc_cpu_seconds(link.proc.pid)
            elif key == "sink":
                after = proc_cpu_seconds(sink.pid)
            else:
                after = tree_cpu_seconds(pid.pid if pid else None)
            cpu[f"{key}_s"] = (
                round(after - before, 3) if after is not None and before is not None else None
            )
        for key, before in user_before.items():
            pid = {"server": server, "client": client}[key]
            after = tree_user_seconds(pid.pid if pid else None)
            if after is not None and before is not None:
                # Of `<key>_s`, the part spent outside system calls.
                cpu[f"{key}_user_s"] = round(after - before, 3)
        cpu["tools_s"] = round(children_rusage() - tools_before, 3)
        cpu["host_busy_frac"] = round((busy1 - busy0) / max(1, total1 - total0), 3)
        cpu["host_busy_s"] = round((busy1 - busy0) / CLK_TCK, 3)
        # Busy time of the machine that is not CPU time of this run's own
        # processes: other work on the machine (plus kernel work that is not
        # charged to any of them, which is small).
        own = sum(cpu.get(k) or 0.0 for k in ("server_s", "client_s", "linkemu_s", "sink_s", "tools_s"))
        cpu["other_busy_frac"] = round(
            max(0.0, (busy1 - busy0) / CLK_TCK - own) / max(1e-9, (total1 - total0) / CLK_TCK), 3)  # fmt: skip
        cpu["ncpu"] = os.cpu_count()
        row["result"] = result
        row["elapsed_s"] = round(elapsed, 3)
        row["cpu"] = cpu
        row["link"] = link_delta(link_before, link_after)
        if window is not None:
            row["link_window"] = window
        row["udp_socket_drops"] = {}
        for side, before in drops_before.items():
            after = udp_socket_drops(side)
            if before is not None and after is not None:
                row["udp_socket_drops"][side] = {k: after[k] - before[k] for k in after}
        derive(row, test, sc)
        row["error"] = collect_error(result)
    finally:
        for p in reversed(procs):
            p.stop()
        final = link.stop() if link else None
        if final:
            row["link_final"] = {
                d: {k: final[d][k] for k in (
                    "rate_bps", "queue_limit_bytes", "queue_limit_packets", "delay_ns",
                    "loss", "order", "path_mtu", "max_packet_len", "backlog_peak_bytes",
                    "pending_peak_packets", "late_us", "tun_in_tx_dropped",
                    "tun_out_rx_dropped", "write_errors", "stall_count",
                    "stall_long_count", "stall_sum_ns", "stall_max_ns", "stall_idle_ns")
                    if k in final[d]}
                for d in ("up", "down")
            }  # fmt: skip
            row["link_final"]["rt_prio"] = final.get("rt_prio")
            row["link_final"]["long_stall_ns"] = final.get("long_stall_ns")
            row["link_final"]["txqueuelen"] = final.get("txqueuelen")
        leaked = ns_pids()
        if leaked:
            ns_sh("killall")
        row["leaked_pids"] = len(leaked)
    return row


def merge_cold(samples: list[dict]) -> dict:
    """Combines single-shot cold probes (one per fresh proxy client)."""
    first, second, errors, raw = [], [], [], []
    for s in samples:
        if s.get("error"):
            errors.append(s["error"])
        for item in s.get("samples", []):
            raw.append(item)
            if "first_byte_ms" in item.get("first", {}):
                first.append(item["first"]["first_byte_ms"])
            if item.get("second") and "first_byte_ms" in item["second"]:
                second.append(item["second"]["first_byte_ms"])
    return {
        "tool": "cold",
        "repeat": len(samples),
        "first_exchange_ms": stats_of(first),
        "second_exchange_ms": stats_of(second),
        "samples": raw,
        "error": "; ".join(errors) or None,
    }


def quantile(sorted_values: list[float], q: float) -> float | None:
    if not sorted_values:
        return None
    pos = q * (len(sorted_values) - 1)
    lo, hi = int(pos), min(int(pos) + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (pos - lo)


def stats_of(values: list[float]) -> dict:
    v = sorted(values)
    r = lambda x: None if x is None else round(x, 3)  # noqa: E731
    return {
        "n": len(v),
        "median": r(quantile(v, 0.5)),
        "p90": r(quantile(v, 0.9)),
        "min": r(v[0]) if v else None,
        "max": r(v[-1]) if v else None,
        "mean": r(sum(v) / len(v)) if v else None,
    }


# --------------------------------------------------------------------------
# row health: what a result row says about its own validity
#
# These helpers work on a finished row and only need its raw fields, so the
# summariser can apply them to rows recorded before a flag existed.


def data_direction(row: dict) -> str | None:
    load = dig(row, "result", "load")
    if not load:
        return None
    return "up" if load.get("mode") == "upload" else "down"


def queue_drop_ratio(row: dict) -> float | None:
    """Share of the packets the sender put on the link in the data direction
    that the bottleneck queue tail-dropped."""
    wire = dig(row, "link", data_direction(row) or "")
    if not wire or not wire.get("rx_packets"):
        return None
    return wire.get("drop_queue_packets", 0) / wire["rx_packets"]


def steady_queue_drop_ratio(row: dict, direction: str | None = None) -> float | None:
    """The same share over the steady window only: start-up, when most
    senders overshoot once, is not in it."""
    wire = dig(row, "link_window", direction or data_direction(row) or "")
    if not wire or not wire.get("rx_packets"):
        return None
    return wire.get("drop_queue_packets", 0) / wire["rx_packets"]


def declared_mbit(row: dict, direction: str | None = None) -> float | None:
    """The rate the adapter's templates were given for a direction, in
    Mbit/s: a `--var rate_<direction>_mbit` override, else the bottleneck,
    else --brutal-default-mbit. For a Brutal adapter that is the rate it
    declared. None when the override is 0 or empty (no rate declared)."""
    direction = direction or data_direction(row)
    sc = row.get("scenario") or {}
    if not direction:
        return None
    override = (sc.get("adapter_vars") or {}).get(f"rate_{direction}_mbit")
    if override is None:
        return sc.get(f"rate_{direction}_mbit") or sc.get("brutal_default_mbit") or None
    try:
        return float(override) or None
    except ValueError:
        return None


def offered_payload_mbps(row: dict, direction: str | None = None) -> float | None:
    """UDP payload the sender put on the link in a direction during the
    steady window, in Mbit/s: the UDP packets as the emulator received them,
    before loss and queue, less IPv4 and UDP headers. This is the quantity a
    Brutal sender is told to hold, whatever became of the packets afterwards.
    None without a steady window and for a tunnel that is not carried by UDP
    (kernel-TCP adapters)."""
    window = row.get("link_window") or {}
    wire = window.get(direction or data_direction(row) or "")
    if not wire or not window.get("seconds") or not wire.get("rx_udp_packets"):
        return None
    # TCP belongs in the direction only as the competing flow of
    # tcp_compete. Anywhere else, mostly TCP means the transfer itself is
    # kernel TCP and the UDP packets are something else (the datagram probes
    # of udp_load next to a direct download).
    if wire.get("rx_tcp_bytes", 0) > wire.get("rx_udp_bytes", 0) and not dig(row, "result", "compete"):
        return None
    payload = wire.get("rx_udp_bytes", 0) - UDP_HEADER_BYTES * wire["rx_udp_packets"]
    return payload * 8 / window["seconds"] / 1e6


def offered_over_declared(row: dict, direction: str | None = None) -> float | None:
    """Offered payload rate as a multiple of the declared rate: 1 for an
    exact Brutal sender without loss, 1 / (1 - loss) when it makes up for
    random loss."""
    offered, declared = offered_payload_mbps(row, direction), declared_mbit(row, direction)
    if offered is None or not declared:
        return None
    return offered / declared


def backlog_peak_kb(row: dict, direction: str | None = None) -> float | None:
    """Largest backlog of the bottleneck queue in a direction over the life
    of the run's emulator, in kB."""
    peak = dig(row, "link_final", direction or data_direction(row) or "", "backlog_peak_bytes")
    return None if peak is None else peak / 1000


def ramp_bin(series: list[float], warmup_s: int, end_s: int) -> int | None:
    """Same rule as `ramp_s` in benchtool: the first second at or above 90 %
    of the median of the second half of the steady window."""
    if end_s <= warmup_s:
        return None
    at = lambda i: series[i] if i < len(series) else 0.0  # noqa: E731
    half = warmup_s + (end_s - warmup_s) // 2
    threshold = 0.9 * statistics.median([at(i) for i in range(half, end_s)])
    return next((i for i in range(end_s) if at(i) >= threshold), None)


def ramp_seconds(row: dict) -> int | None:
    load = dig(row, "result", "load") or {}
    if load.get("ramp_s") is not None:
        return load["ramp_s"]
    window = load.get("steady_window_s")
    if not window or load.get("series_mbps") is None:
        return None
    return ramp_bin(load["series_mbps"], window[0], window[1])


def steady_converged(row: dict) -> bool | None:
    """False when the steady window still contains ramp-up."""
    load = dig(row, "result", "load") or {}
    ramp = ramp_seconds(row)
    if ramp is None or not load.get("steady_window_s"):
        return None
    return ramp <= load["steady_window_s"][0]


def steady_total_mbps(row: dict) -> float | None:
    """Steady goodput of everything the run sent over the bottleneck."""
    own = dig(row, "result", "load", "goodput_steady_mbps")
    if own is None:
        return None
    return own + (dig(row, "result", "compete", "goodput_steady_mbps") or 0.0)


def link_utilisation(row: dict) -> float | None:
    direction, steady = data_direction(row), steady_total_mbps(row)
    rate = dig(row, "scenario", f"rate_{direction}_mbit")
    if steady is None or not rate:
        return None
    return steady / rate


def tun_drops(row: dict) -> int | None:
    """Packets the kernel dropped at the emulator's TUN queues during the
    measurement because the emulator did not read fast enough."""
    values = [dig(row, "link", d, "tun_in_tx_dropped") for d in ("up", "down")]
    values = [v for v in values if v is not None]
    return sum(values) if values else None


def stall_state(row: dict) -> tuple[float, int] | None:
    """(share of the run for which stalls idled the modelled bottleneck in
    the data direction, number of stalls longer than LONG_STALL_MS in either
    direction), or None for rows recorded before the emulator counted stalls.

    Idle link time only costs something where a transfer is trying to fill
    the link, so it is taken from the data direction of a bulk transfer (the
    worse of the two when both carry one) and is zero for tests without one
    (their link is idle by design; a stall shows there as late packets,
    which the long-stall count covers).
    """
    link = row.get("link") or {}
    if "stall_idle_ns" not in (link.get("down") or {}):
        return None
    direction = data_direction(row)
    directions = ["down", "up"] if dig(row, "result", "upload") else [direction] if direction else []
    idle = max((link[d].get("stall_idle_ns", 0) for d in directions), default=0)
    long_stalls = sum(link[d].get("stall_long_count", 0) for d in ("up", "down"))
    return idle / max(1e-9, row.get("elapsed_s") or 0.0) / 1e9, long_stalls


def longest_stall_ms(row: dict) -> float | None:
    values = [dig(row, "link_final", d, "stall_max_ns") for d in ("up", "down")]
    values = [v for v in values if v is not None]
    return max(values) / 1e6 if values else None


def link_clean(row: dict) -> bool | None:
    state = stall_state(row)
    if state is None:
        return None
    return state[0] <= STALL_IDLE_FRACTION and state[1] == 0


def host_busy(row: dict) -> bool | None:
    """True when other work on the machine competed with the run."""
    before = row.get("host_busy_before")
    other = dig(row, "cpu", "other_busy_frac")
    if before is None and other is None:
        return None
    return (before or 0.0) > BUSY_BEFORE_FRACTION or (other or 0.0) > BUSY_OTHER_FRACTION


def cpu_comparable(row: dict) -> bool | None:
    """CPU per GB means something only for a link-limited run without drops
    at the emulator's own queues."""
    if not dig(row, "result", "load"):
        return None
    util = link_utilisation(row)
    return util is not None and util >= CPU_COMPARABLE_UTILISATION and not tun_drops(row)


def row_flags(row: dict) -> list[str]:
    """Names of everything that limits how far a row can be trusted."""
    flags = []
    if host_busy(row):
        flags.append("busy")
    if link_clean(row) is False:
        flags.append("stall")
    if tun_drops(row):
        flags.append("tun")
    if steady_converged(row) is False:
        flags.append("ramp")
    util = link_utilisation(row)
    if util is not None and util > LINK_PAYLOAD_CEILING:
        flags.append("ceil")
    ratio = queue_drop_ratio(row)
    if ratio is not None and ratio > OVERSEND_QUEUE_DROP_RATIO:
        flags.append("oversend")
    return flags


FLAG_LEGEND = (
    ("busy", f"other work on the machine: more than {BUSY_BEFORE_FRACTION:.0%} of all cores busy "
             f"just before the run, or more than {BUSY_OTHER_FRACTION:.0%} busy during it beyond "
             "the run's own processes"),
    ("stall", "the emulator's forwarding thread stalled: the modelled bottleneck sat idle for more "
              f"than {STALL_IDLE_FRACTION:.1%} of the run although packets may have been waiting, "
              f"or a single stall exceeded {LONG_STALL_MS} ms"),
    ("tun", "the kernel dropped packets at the emulator's TUN queue (the emulator could not keep "
            "up): drops the scenario did not ask for"),
    ("ramp", "the steady window still contains ramp-up: the transfer first reached 90 % of its "
             "final rate after the warm-up ended (see the time-to-90 % table)"),
    ("ceil", f"steady goodput above {LINK_PAYLOAD_CEILING:.1%} of the link rate, which no adapter "
             "can sustain: the window counted bytes that crossed the link before it began"),
    ("oversend", f"more than {OVERSEND_QUEUE_DROP_RATIO:.0%} of the sender's packets were "
                 "tail-dropped at the bottleneck: it offers far more than the link carries, which "
                 "single-flow goodput does not penalise"),
)  # fmt: skip


def derive(row: dict, test: str, sc: dict) -> None:
    """Adds metrics computed from the tool output, CPU and link counters."""
    derived: dict = {}
    load = row["result"].get("load")
    rival = row["result"].get("compete")
    upload = row["result"].get("upload")
    has_proxy = row["cpu"].get("server_s") is not None
    state = stall_state(row)
    if state is not None:
        derived["stall_idle_frac"] = round(state[0], 5)
        derived["stall_long_count"] = state[1]
        derived["link_clean"] = link_clean(row)
    if tun_drops(row) is not None:
        derived["tun_drops"] = tun_drops(row)
    if load and load.get("bytes"):
        direction = "up" if load.get("mode") == "upload" else "down"
        wire = row["link"][direction]
        # Counters cover the whole tool run, so they are compared with
        # everything the receiver got until the tool finished.
        own_total = load.get("bytes_total") or load["bytes"]
        # With a competing flow the link counters cover both transfers.
        total = own_total + ((rival.get("bytes_total") or rival.get("bytes") or 0) if rival else 0)
        # An upload next to the download (tcp_bidir) travels the other way:
        # its data is not in the counters of this direction (its
        # acknowledgements are), but the proxy and the machine worked for it.
        upload_total = (upload.get("bytes_total") or upload.get("bytes") or 0) if upload else 0
        derived["data_direction"] = direction
        derived["payload_bytes"] = total
        derived["wire_bytes_delivered"] = wire["fwd_bytes"]
        derived["wire_bytes_sent"] = wire["rx_bytes"]
        derived["wire_packets_sent"] = wire["rx_packets"]
        # Delivered link bytes per payload byte: framing overhead plus
        # retransmissions that got through. Approximate (about 1 %): data in
        # flight when the counters are read is on the wire but not yet
        # counted as payload. Use the `overhead` test for exact figures.
        derived["wire_bytes_per_payload_byte"] = round(wire["fwd_bytes"] / total, 5)
        # Same for everything the sender emitted, lost packets included.
        derived["sent_bytes_per_payload_byte"] = round(wire["rx_bytes"] / total, 5)
        derived["avg_wire_packet_len"] = round(wire["rx_bytes"] / max(1, wire["rx_packets"]), 1)
        # Share of the sender's packets that the bottleneck queue dropped.
        # Single-flow goodput on an otherwise empty link does not show a
        # sender that overfills the queue; this does.
        derived["queue_drop_ratio"] = round(queue_drop_ratio(row) or 0.0, 4)
        derived["oversending"] = derived["queue_drop_ratio"] > OVERSEND_QUEUE_DROP_RATIO
        if has_proxy:
            # User-space CPU of the proxy processes only. Kernel transport
            # work done in other contexts (for kernel-TCP adapters much of
            # it runs in the emulator's write path) is not in here; the
            # machine figure below is.
            proxy_cpu = (row["cpu"].get("server_s") or 0) + (row["cpu"].get("client_s") or 0)
            derived["proxy_cpu_s_per_gb"] = round(proxy_cpu / ((own_total + upload_total) / 1e9), 3)
        # Everything the machine spent while the run lasted: proxy, kernel,
        # emulator, sink and tools (and whatever else was running).
        if row["cpu"].get("host_busy_s") is not None:
            derived["machine_cpu_s_per_gb"] = round(
                row["cpu"]["host_busy_s"] / ((total + upload_total) / 1e9), 3)  # fmt: skip
        util = link_utilisation(row)
        if util is not None:
            derived["link_utilisation"] = round(util, 4)
            derived["above_link_ceiling"] = util > LINK_PAYLOAD_CEILING
        derived["cpu_comparable"] = bool(cpu_comparable(row))
        # What the bottleneck delivered in the data direction during the
        # steady window, in wire bytes. It can never exceed the link rate,
        # so it bounds the goodput figure; it is not itself goodput
        # (headers, retransmissions and duplicates are in it).
        window = row.get("link_window")
        if window and window.get("seconds"):
            derived["link_steady_wire_mbps"] = round(
                window[direction]["fwd_bytes"] * 8 / window["seconds"] / 1e6, 3)  # fmt: skip
        if rival:
            own, other = load.get("goodput_steady_mbps"), rival.get("goodput_steady_mbps")
            derived["compete_rival_mbps"] = other
            if own is not None and other is not None and own + other > 0:
                derived["compete_share"] = round(own / (own + other), 4)
        # What the sender offered during the steady window against the rate
        # it was told to hold, and what the queue dropped of it. Goodput
        # cannot show either: it is counted behind the bottleneck and in
        # payload of the proxied connection, not of the tunnel.
        for prefix, way in (("", direction), ("upload_", "up")) if upload else (("", direction),):
            figures = (
                ("offered_payload_mbps", offered_payload_mbps(row, way), 4),
                ("offered_over_declared", offered_over_declared(row, way), 5),
                ("steady_queue_drop_ratio", steady_queue_drop_ratio(row, way), 5),
            )
            for key, value, digits in figures:
                if value is not None:
                    derived[prefix + key] = round(value, digits)
    exact = row["result"].get("overhead")
    if exact and not exact.get("error"):
        n = exact["bytes"]
        down, up = row["link"]["down"], row["link"]["up"]
        derived["payload_bytes"] = n
        derived["down_wire_bytes"] = down["fwd_bytes"]
        derived["down_wire_packets"] = down["fwd_packets"]
        derived["up_wire_bytes"] = up["fwd_bytes"]
        derived["up_wire_packets"] = up["fwd_packets"]
        # Bytes on the wire in the data direction beyond the payload, per
        # data-direction packet. Includes IP and transport headers (28 for
        # UDP, 40-52 for TCP) and the amortised handshake.
        derived["down_overhead_bytes_per_packet"] = round(
            (down["fwd_bytes"] - n) / max(1, down["fwd_packets"]), 2)
        derived["down_wire_bytes_per_payload_byte"] = round(down["fwd_bytes"] / n, 5)
        # The figures are pure framing overhead only if nothing was dropped
        # on the way: any drop means retransmissions are mixed in.
        link_drops = sum(v for d in ("up", "down") for k, v in row["link"][d].items()
                         if k.startswith("drop_") and k.endswith("_packets")
                         or k == "tun_in_tx_dropped")  # fmt: skip
        socket_drops = sum((row.get("udp_socket_drops", {}).get(side) or {}).get("RcvbufErrors", 0)
                           for side in ("client", "server"))  # fmt: skip
        derived["overhead_link_drops"] = link_drops
        derived["overhead_socket_drops"] = socket_drops
        derived["overhead_clean"] = link_drops == 0 and socket_drops == 0
        # Reverse-direction (acknowledgement) traffic per payload byte.
        derived["up_wire_bytes_per_payload_byte"] = round(up["fwd_bytes"] / n, 5)
        if has_proxy:
            proxy_cpu = (row["cpu"].get("server_s") or 0) + (row["cpu"].get("client_s") or 0)
            derived["proxy_cpu_s_per_gb"] = round(proxy_cpu / (n / 1e9), 3)
        total_ms = exact.get("total_ms")
        if total_ms:
            derived["goodput_mbps"] = round(n * 8 / total_ms / 1000, 3)
    if test == "udp":
        # Idle link: everything on the wire belongs to the probes (plus the
        # tunnel's own keep-alives and acknowledgements).
        sent = sum(u.get("sent", 0) for u in row["result"].get("udp", []))
        payload = sum(u.get("sent", 0) * u.get("size", 0) for u in row["result"].get("udp", []))
        if sent:
            up = row["link"]["up"]
            derived["udp_probes_sent"] = sent
            derived["udp_up_wire_bytes_per_probe"] = round(up["rx_bytes"] / sent, 2)
            derived["udp_up_overhead_bytes_per_probe"] = round((up["rx_bytes"] - payload) / sent, 2)
            derived["udp_up_wire_packets_per_probe"] = round(up["rx_packets"] / sent, 3)
    cold = row["result"].get("cold")
    if cold and sc["rtt_ms"] > 0:
        for key in ("first_exchange_ms", "second_exchange_ms"):
            med = (cold.get(key) or {}).get("median")
            if med is not None:
                derived[key.replace("_ms", "_rtts")] = round(med / sc["rtt_ms"], 2)
    row["derived"] = derived


# --------------------------------------------------------------------------
# matrix


def floats(text: str) -> list[float]:
    return [float(x) for x in text.split(",") if x.strip()]


def build_scenarios(args: argparse.Namespace) -> list[dict]:
    scenarios = []
    for rtt, loss, rate, queue, mtu in itertools.product(
        floats(args.rtt), floats(args.loss), floats(args.rate), floats(args.queue_ms),
        [int(x) for x in floats(args.mtu)],
    ):  # fmt: skip
        delay_up = args.delay_up if args.delay_up is not None else rtt / 2
        delay_down = rtt - delay_up
        loss_up = args.loss_up if args.loss_up is not None else loss
        loss_down = args.loss_down if args.loss_down is not None else loss
        # A flow that recovers from random loss by probing (kernel BBR) needs
        # on the order of 100 round trips to reach the link rate, so on a
        # lossy path the warm-up has to grow with the RTT. The steady window
        # keeps its length: the run gets longer by what the warm-up gains.
        warmup = args.warmup
        lossy = loss_up > 0 or loss_down > 0 or args.ge or args.fade or args.outage
        if args.warmup_rtts > 0 and lossy:
            warmup = max(warmup, math.ceil(args.warmup_rtts * rtt / 1000))
        scenarios.append({
            "rtt_ms": rtt,
            "delay_up_ms": delay_up,
            "delay_down_ms": delay_down,
            "loss_pct": loss,
            "loss_up_pct": loss_up,
            "loss_down_pct": loss_down,
            "rate_mbit": rate,
            "rate_up_mbit": args.rate_up if args.rate_up is not None else rate,
            "rate_down_mbit": rate,
            "queue_ms": queue,
            "mtu": mtu,
            "path_mtu": args.path_mtu or mtu,
            "jitter_ms": args.jitter_ms,
            "reorder": args.reorder,
            "ge": args.ge,
            "fade": args.fade,
            "outage": args.outage,
            "order": args.order,
            "udp_rate_mbit": args.udp_rate,
            "udp_block": args.udp_block,
            "spin_us": args.spin_us,
            "rt_prio": args.rt_prio,
            "txqueuelen": args.txqueuelen,
            "duration_s": args.duration + (warmup - args.warmup),
            "warmup_s": warmup,
            "streams": args.streams,
            "udp_pps": args.udp_pps,
            "udp_sizes": [int(x) for x in floats(args.udp_sizes)],
            "cold_n": args.cold_n,
            "cold_bytes": args.cold_bytes,
            "overhead_mb": args.overhead_mb,
            "tcp_cc": args.tcp_cc,
            "server_cores": args.server_cores,
            "brutal_default_mbit": args.brutal_default_mbit,
            "adapter_vars": dict(v.split("=", 1) for v in args.var),
        })  # fmt: skip
    return scenarios


def run_seed(base: int, scenario_index: int, rep: int) -> int:
    """Seed of the link's random generators for one run.

    Every scenario of an invocation and every repetition gets its own
    sequence; all adapters share it within a (scenario, repetition), so
    they face the same generator.
    """
    return base * 1_000_000 + scenario_index * 1000 + rep


def check_adapters(ctx: Context, names: list[str]) -> list[str]:
    """Reasons why the named adapters cannot run (empty when all can)."""
    problems = []
    for n in names:
        adapter = ctx.adapters.get(n)
        if adapter is None:
            problems.append(f"{n}: unknown adapter")
            continue
        if adapter.get("placeholder"):
            problems.append(f"{n}: placeholder, not implemented")
        missing = [b for b in ["linkemu", "benchtool", *adapter.get("requires", [])]
                   if not (ctx.bin / b).is_file()]  # fmt: skip
        if missing:
            problems.append(f"{n}: missing in {ctx.bin}: {', '.join(missing)} (run setup.sh)")
    return problems


def cmd_check(ctx: Context, args: argparse.Namespace) -> int:
    problems = check_adapters(ctx, [n for n in args.adapters.split(",") if n])
    for line in problems:
        print(f"bench.py check: {line}", file=sys.stderr)
    return 1 if problems else 0


def idle_busy_fraction(seconds: float) -> float:
    """Busy fraction of the whole machine over a pause in which the harness
    itself runs nothing: what other work is competing for the cores."""
    busy0, total0 = host_cpu_ticks()
    time.sleep(seconds)
    busy1, total1 = host_cpu_ticks()
    return round((busy1 - busy0) / max(1, total1 - total0), 3)


def cmd_run(ctx: Context, args: argparse.Namespace) -> int:
    names = [n for n in args.adapters.split(",") if n]
    tests = [t for t in args.tests.split(",") if t]
    for t in tests:
        if t not in TESTS:
            raise BenchError(f"unknown test '{t}' (known: {', '.join(TESTS)})")
    for n in names:
        ctx.adapter(n)
    if args.warmup + 1 >= args.duration and any(t.startswith("tcp") for t in tests):
        raise BenchError("--duration must exceed --warmup + 1")
    if args.fade and args.outage:
        raise BenchError("--fade and --outage exclude each other")
    scenarios = build_scenarios(args)
    out = Path(args.out) if args.out else ctx.home / "results" / "results.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    session = args.session or datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    total = len(scenarios) * len(tests) * len(names) * args.reps
    print(f"{total} runs -> {out} (session {session})", file=sys.stderr)

    versions: dict[str, str | None] = {}
    done = failed = 0
    # Adapters are interleaved inside each repetition so that slow drift of
    # the machine (other load, thermal) hits all of them alike.
    for sc_index, sc in enumerate(scenarios):
        for test in tests:
            for rep in range(1, args.reps + 1):
                for name in names:
                    done += 1
                    rt_prio, txqueuelen = link_scheduling(sc, test)
                    scn = dict(sc, seed=run_seed(args.seed, sc_index, rep),
                               rt_prio=rt_prio, txqueuelen=txqueuelen)  # fmt: skip
                    run_id = f"{session}-{done:04d}"
                    workdir = ctx.logs / session / f"{done:04d}-{name}-{test}"
                    label = (
                        f"[{done}/{total}] {name} {test} rtt={fmt_num(sc['rtt_ms'])}ms "
                        f"loss={fmt_num(sc['loss_pct'])}% rate={fmt_num(sc['rate_mbit'])}mbit rep={rep}"
                    )
                    print(label, file=sys.stderr, flush=True)
                    # The pause between runs doubles as the measurement of
                    # what else the machine is doing: nothing of ours runs.
                    busy_before = idle_busy_fraction(max(0.2, args.pause))
                    row = {
                        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                        "session": session,
                        "run_id": run_id,
                        "tag": args.tag,
                        "adapter": name,
                        "test": test,
                        "rep": rep,
                        "scenario_index": sc_index,
                        "scenario": scn,
                        "loadavg_before": os.getloadavg()[0],
                        "host_busy_before": busy_before,
                    }
                    try:
                        row["adapter_version"] = adapter_version(ctx, name, versions)
                        row.update(run_once(ctx, name, test, scn, workdir))
                    except BenchError as e:
                        row["error"] = str(e)
                    except (OSError, subprocess.SubprocessError) as e:
                        row["error"] = f"{type(e).__name__}: {e}"
                    except KeyboardInterrupt:
                        ns_sh("killall")
                        raise
                    row["ok"] = not row.get("error")
                    row["logs"] = str(workdir)
                    if not row["ok"]:
                        failed += 1
                        print(f"    FAILED: {row['error']}", file=sys.stderr)
                    else:
                        print(f"    {one_line(row)}", file=sys.stderr)
                    with open(out, "a") as f:
                        f.write(json.dumps(row, separators=(",", ":")) + "\n")
    print(f"finished: {done - failed} ok, {failed} failed", file=sys.stderr)
    return 1 if failed else 0


FLAG_SHOUT = {
    "busy": "HOST BUSY",
    "stall": "LINK STALLED",
    "tun": "TUN DROPS",
    "ramp": "NOT CONVERGED",
    "ceil": "ABOVE LINK CEILING",
    "oversend": "OVERSENDING",
}


def offered_text(row: dict, direction: str | None = None) -> str:
    """', offered X Mbit/s (Y of declared)' for the digest, or nothing."""
    offered = offered_payload_mbps(row, direction)
    if offered is None:
        return ""
    ratio = offered_over_declared(row, direction)
    text = f", offered {offered:.3f} Mbit/s of UDP payload"
    return text if ratio is None else f"{text} ({ratio:.4f} of declared)"


def one_line(row: dict) -> str:
    """Short human-readable digest of a result row."""
    parts = []
    res = row.get("result", {})
    d = row.get("derived", {})
    load = res.get("load")
    if load:
        parts.append(
            f"goodput {load.get('goodput_steady_mbps')} Mbit/s steady, "
            f"{load.get('goodput_mbps')} overall, 90 % after {ramp_seconds(row)} s"
        )
        if res.get("compete"):
            share = d.get("compete_share")
            parts.append(
                f"competing direct flow {d.get('compete_rival_mbps')} Mbit/s, proxied share "
                f"{'-' if share is None else format(share * 100, '.1f')} %"
            )
        if res.get("upload"):
            parts.append(
                f"upload alongside {res['upload'].get('goodput_steady_mbps')} Mbit/s steady"
                + offered_text(row, "up")
            )
        ratio = queue_drop_ratio(row)
        parts.append(
            f"sent/payload {d.get('sent_bytes_per_payload_byte')}, queue drops "
            f"{'-' if ratio is None else format(ratio * 100, '.1f')} %"
        )
        if offered_payload_mbps(row) is not None:
            parts.append(offered_text(row).lstrip(", "))
        if "proxy_cpu_s_per_gb" in d:
            parts.append(f"proxy cpu {d['proxy_cpu_s_per_gb']} s/GB")
    for u in res.get("udp", []):
        rtt = u.get("rtt_ms", {})
        parts.append(
            f"udp {u.get('size')}B loss {u.get('loss_pct')}% p50 {rtt.get('p50')} p99 {rtt.get('p99')} ms"
        )
    if res.get("overhead"):
        parts.append(
            f"overhead {d.get('down_overhead_bytes_per_packet')} B/packet down"
            f"{'' if d.get('overhead_clean') else ' (NOT CLEAN: drops occurred)'}, "
            f"wire/payload {d.get('down_wire_bytes_per_payload_byte')} down "
            f"{d.get('up_wire_bytes_per_payload_byte')} up"
        )
    cold = res.get("cold")
    if cold:
        parts.append(
            f"cold first {cold['first_exchange_ms'].get('median')} ms, "
            f"second {cold['second_exchange_ms'].get('median')} ms"
        )
    rcvbuf = sum((v or {}).get("RcvbufErrors", 0) for v in row.get("udp_socket_drops", {}).values())
    if rcvbuf:
        parts.append(f"udp socket drops {rcvbuf}")
    parts.append(f"host busy {row.get('cpu', {}).get('host_busy_frac')}")
    for flag in row_flags(row):
        detail = ""
        if flag == "tun":
            detail = f" {tun_drops(row)}"
        elif flag == "stall":
            idle, long_stalls = stall_state(row) or (0.0, 0)
            detail = f" (link idle {idle * 100:.2f} % of the run, {long_stalls} long)"
        parts.append(f"{FLAG_SHOUT[flag]}{detail}")
    if row.get("leaked_pids"):
        parts.append(f"LEAKED {row['leaked_pids']} pids")
    return "; ".join(parts)


# --------------------------------------------------------------------------
# summary


def cell(values: list[float], digits: int = 1) -> str:
    """median [min-max] of the repetitions."""
    values = [v for v in values if v is not None]
    if not values:
        return "-"
    med = statistics.median(values)
    if len(values) == 1:
        return f"{med:.{digits}f}"
    return f"{med:.{digits}f} [{min(values):.{digits}f}-{max(values):.{digits}f}]"


def run_label(sc: dict, test: str) -> str:
    """How long and how much one run of the test measured."""
    if test in ("tcp_down", "tcp_up", "tcp_compete", "tcp_bidir", "udp_load"):
        text = f"{sc['duration_s']} s, steady {sc['warmup_s']}-{sc['duration_s'] - 1}"
        if test == "udp_load":
            text += f", {sc.get('udp_pps')} pps"
        return text
    if test == "udp":
        return f"{sc['duration_s']} s, {sc.get('udp_pps')} pps"
    if test == "cold":
        return f"{sc.get('cold_n')} fresh clients"
    if test == "overhead":
        return f"{fmt_num(sc.get('overhead_mb', 0))} MB"
    return ""


def scenario_label(sc: dict, test: str = "") -> tuple:
    """The row key of the summary tables: everything that makes two runs
    different measurements. Runs of different length are different rows."""
    rate = "unlimited" if sc["rate_down_mbit"] == 0 else fmt_num(sc["rate_down_mbit"])
    if sc["rate_up_mbit"] != sc["rate_down_mbit"]:
        rate += f"/{fmt_num(sc['rate_up_mbit'])} up"
    loss = fmt_num(sc["loss_down_pct"])
    if sc["loss_up_pct"] != sc["loss_down_pct"]:
        loss += f"/{fmt_num(sc['loss_up_pct'])} up"
    extra = []
    if sc.get("ge"):
        extra.append(f"ge={sc['ge']}")
    if sc.get("fade"):
        extra.append(f"fade={sc['fade']}")
    if sc.get("outage"):
        extra.append(f"outage={sc['outage']}")
    if sc.get("jitter_ms"):
        extra.append(f"jitter={fmt_num(sc['jitter_ms'])}ms" + (" reorder" if sc.get("reorder") else ""))
    if sc.get("path_mtu") != sc.get("mtu") or sc.get("mtu") != 1500:
        extra.append(f"mtu={sc['mtu']}/{sc['path_mtu']}")
    if sc.get("order") != "loss-first":
        extra.append(sc["order"])
    if sc.get("udp_rate_mbit"):
        extra.append(f"udp-rate={fmt_num(sc['udp_rate_mbit'])}")
    if sc.get("udp_block"):
        extra.append("udp-block")
    if sc.get("streams", 1) != 1:
        extra.append(f"streams={sc['streams']}")
    if sc.get("tcp_cc"):
        extra.append(f"tcp_cc={sc['tcp_cc']}")
    if sc.get("server_cores"):
        extra.append(f"server-cores={sc['server_cores']}")
    for key, value in sorted((sc.get("adapter_vars") or {}).items()):
        extra.append(f"{key}={value}")
    queue = "none" if sc["rate_down_mbit"] == 0 else fmt_num(sc["queue_ms"])
    return (rate, fmt_num(sc["rtt_ms"]), loss, queue, run_label(sc, test), " ".join(extra))


LABEL_HEADER = "| rate Mbit/s | RTT ms | loss % | queue ms | run | extra | "


def table(title: str, groups: dict, adapters: list[str], getter, digits: int = 1,
          include=None, hide_zero: bool = False, note: str = "") -> list[str]:  # fmt: skip
    """One Markdown table: scenarios as rows, adapters as columns.

    `groups` maps a scenario label to {adapter: {"ok": rows, "failed": rows}}.
    A cell reads

        median [min-max] n=K (F/N failed) (X excluded) !flag(k/K) ...

    n is the number of repetitions behind the figure; failed runs are
    counted, never averaged in; `include`, when given, keeps only the rows
    it accepts and the others are counted as excluded; every flag from
    `row_flags` is listed with the number of repetitions it applies to.
    `-` means the runs produced no such figure, `not run` that the adapter
    was not run in the scenario.
    """
    lines = [f"### {title}", ""]
    if note:
        lines += [note, ""]
    lines.append(LABEL_HEADER + " | ".join(adapters) + " |")
    lines.append("|---|---|---|---|---|---|" + "---|" * len(adapters))
    any_value = False
    for label in sorted(groups, key=lambda k: (k[0] == "unlimited", [try_float(x) for x in k[:4]], k[4:])):
        cells = []
        for a in adapters:
            ok = groups[label].get(a, {}).get("ok", [])
            bad = groups[label].get(a, {}).get("failed", [])
            if not ok and not bad:
                cells.append("not run")
                continue
            used = [r for r in ok if include is None or include(r)]
            valued = [(r, getter(r)) for r in used]
            valued = [(r, v) for r, v in valued if v is not None]
            values = [v for _, v in valued]
            if hide_zero:
                any_value |= any(values)
            else:
                any_value |= bool(values)
            text = cell(values, digits)
            if values:
                text += f" n={len(values)}"
            if bad:
                text += f" ({len(bad)}/{len(ok) + len(bad)} failed)"
            if len(used) < len(ok):
                text += f" ({len(ok) - len(used)} excluded)"
            counts: dict[str, int] = {}
            for r, _ in valued:
                for flag in row_flags(r):
                    counts[flag] = counts.get(flag, 0) + 1
            for flag, _ in FLAG_LEGEND:
                if flag in counts:
                    text += f" !{flag}({counts[flag]}/{len(values)})"
            cells.append(text)
        lines.append("| " + " | ".join(label) + " | " + " | ".join(cells) + " |")
    lines.append("")
    return lines if any_value else []


def try_float(x: str) -> float:
    try:
        return float(x.split("/")[0])
    except ValueError:
        return float("inf")


def dig(row: dict, *path):
    cur = row
    for p in path:
        if isinstance(cur, list):
            cur = cur[p] if isinstance(p, int) and p < len(cur) else None
        elif isinstance(cur, dict):
            cur = cur.get(p)
        else:
            return None
        if cur is None:
            return None
    return cur


def describe_scenario(row: dict) -> str:
    sc = row.get("scenario") or {}
    if not sc:
        return ""
    rate, rtt, loss, queue, run, extra = scenario_label(sc, row.get("test", ""))
    text = f"rate {rate}, RTT {rtt} ms, loss {loss} %, queue {queue}"
    if run:
        text += f", {run}"
    if extra:
        text += f", {extra}"
    return text


def pct(getter):
    """Wraps a getter of a fraction into one of a percentage."""

    def get(r):
        v = getter(r)
        return None if v is None else v * 100

    return get


def precision_note(groups: dict) -> str:
    """A caveat for throughput tables whose cells rest on few or short runs."""
    weak = False
    for per_adapter in groups.values():
        for runs in per_adapter.values():
            ok = runs["ok"]
            if not ok:
                continue
            sc = ok[0]["scenario"]
            window = sc["duration_s"] - 1 - sc["warmup_s"]
            weak |= len(ok) < PRECISE_MIN_REPS or window < PRECISE_MIN_WINDOW_S
    if not weak:
        return ""
    return (
        f"Precision: at least one cell here rests on fewer than {PRECISE_MIN_REPS} repetitions or "
        f"a steady window shorter than {PRECISE_MIN_WINDOW_S} s (see n= and the run column). "
        "Goodput is counted where the application receives it, in one-second bins: data held "
        "back behind a lost packet, or one BBR ProbeRTT dip more or less, moves a short window "
        "by a per cent or two in either direction. On the development machine single runs of "
        "the same cell differed by about 2 Mbit/s (Brutal download), 5 (Brutal upload) and up "
        "to 10 (kernel BBR at 2 % loss) at a 100 Mbit/s link. Do not rank adapters on smaller "
        "differences from such cells."
    )


OFFERED_NOTE = (
    "The declared rate is the row's bottleneck rate unless the extra column says "
    "`rate_down_mbit=` / `rate_up_mbit=` (unlimited link: --brutal-default-mbit). The Brutal "
    "adapters are told to hold exactly that rate in UDP payload, so they are exact at 1.0000 "
    "without loss and at 1 / (1 - loss) when they make up for random loss (1.0101 at 1 %, "
    "1.0526 at 5 %); a Brutal sender held below that by flow control or by the application "
    "reads lower. For the other adapters nothing was declared and the figure only relates "
    "what they offered to the same rate. `-` where no rate was declared (`rate_..._mbit=0`). "
    "A steady window of T seconds resolves about one packet in T x rate: 0.06 % at 2 Mbit/s "
    "and 10 s."
)


def summarize_rows(rows: list[dict], pool: bool = False) -> str:
    """Renders result rows as Markdown. Raises BenchError when rows that do
    not belong together would be merged into one cell."""
    adapters = list(dict.fromkeys(r["adapter"] for r in rows))
    failed = [r for r in rows if not r.get("ok")]

    def grouped(test: str) -> dict:
        g: dict = {}
        for r in rows:
            if r["test"] == test and r.get("scenario"):
                per = g.setdefault(scenario_label(r["scenario"], test), {})
                per.setdefault(r["adapter"], {"ok": [], "failed": []})[
                    "ok" if r.get("ok") else "failed"
                ].append(r)
        return g

    # Rows of one cell must come from one session and one build of the
    # adapter. A results file is append-only, so without a --session filter
    # it may hold several campaigns.
    mixed = []
    for test in TESTS:
        for label, per in grouped(test).items():
            for adapter, runs in per.items():
                origins = sorted({(r.get("session") or "?", str(r.get("adapter_version")))
                                  for r in runs["ok"] + runs["failed"]})  # fmt: skip
                if len(origins) > 1:
                    mixed.append((test, label, adapter, origins))
    if mixed and not pool:
        test, label, adapter, origins = mixed[0]
        listing = "; ".join(f"session {s} (version {v})" for s, v in origins)
        raise BenchError(
            f"{len(mixed)} cell(s) would mix runs of different sessions or adapter versions, "
            f"for example {adapter} {test} [{', '.join(x for x in label if x)}]: {listing}. "
            "Select one with --session, or pass --pool to merge them knowingly."
        )

    out = ["# Benchmark summary", ""]
    sessions = sorted({r.get("session") or "?" for r in rows})
    tags = sorted({r.get("tag") for r in rows if r.get("tag")})
    stamps = sorted(r["ts"] for r in rows if r.get("ts"))
    out.append(
        f"{len(rows)} runs ({len(failed)} failed), session {', '.join(sessions) or '-'}"
        + (f", tags {', '.join(tags)}" if tags else "")
        + (f", {stamps[0]} to {stamps[-1]}" if stamps else "")
        + "."
    )
    out.append("")
    if mixed:
        out.append(
            f"**Pooled:** {len(mixed)} cell(s) merge runs of different sessions or adapter "
            "versions (--pool). Their medians describe no single build or campaign."
        )
        out.append("")
    versions: dict[str, list[str]] = {}
    for r in rows:
        v = r.get("adapter_version")
        if v and v not in versions.setdefault(r["adapter"], []):
            versions[r["adapter"]].append(v)
    versions = {a: v for a, v in versions.items() if v}
    if versions:
        out.append("Versions: " + ", ".join(f"{a} = {' and '.join(v)}" for a, v in versions.items()))
        out.append("")
    out += [
        "How to read a table: one row per scenario, one column per adapter. The row states the "
        "bottleneck rate, the round-trip time (sum of both one-way delays), the random loss per "
        "direction, the bottleneck's tail-drop queue in milliseconds of the link rate, how long "
        "each run was and which seconds count as steady, and anything else that differs from the "
        "defaults (loss placement, declared Brutal rate, burst loss, competing flow's congestion "
        "control, ...).",
        "",
        "How to read a cell: `median [min-max] n=K` over the K repetitions that produced the "
        "figure (no range when K is 1; with K = 2 the median is the mean of the two). "
        "`(F/N failed)` counts runs that ended with an error; they are never averaged in. "
        "`(X excluded)` counts runs left out of that table for the reason its title gives. "
        "`-` means no run produced the figure, `not run` that the adapter was not run in that "
        "scenario. `!flag(k/K)` marks k of the K repetitions:",
        "",
    ]
    out += [f"- `!{flag}`: {text}." for flag, text in FLAG_LEGEND]
    out += [
        "",
        "Rows recorded by an older runner lack the fields behind `!busy` and `!stall`; those "
        "flags are then absent, not known to be false.",
        "",
    ]

    def flow_tables(g: dict) -> list[str]:
        """Tables shared by every test that carries a timed bulk transfer."""
        t = []
        t += table("Packets tail-dropped at the bottleneck, % of the packets the sender put on "
                   "the link (data direction)", g, adapters, pct(queue_drop_ratio), 1)  # fmt: skip
        t += table("Bytes the sender put on the link per payload byte (headers, "
                   "retransmissions and lost packets; approximate)", g, adapters,
                   lambda r: dig(r, "derived", "sent_bytes_per_payload_byte"), 3)  # fmt: skip
        t += rate_tables(g)
        return t

    def rate_tables(g: dict, direction: str | None = None, what: str = "data direction") -> list[str]:
        """What the sender offered at the link's entrance during the steady
        window, for the data direction of the row or for a named one."""
        t = []
        t += table(f"Offered UDP payload during the steady window, Mbit/s ({what}; UDP packets "
                   "as they reach the link, before loss and queue, less 28 bytes of IPv4 and UDP "
                   "header each; `-` for a tunnel that is not carried by UDP)", g, adapters,
                   lambda r: offered_payload_mbps(r, direction), 3)  # fmt: skip
        t += table(f"Offered UDP payload over the declared rate ({what})", g, adapters,
                   lambda r: offered_over_declared(r, direction), 4, note=OFFERED_NOTE)  # fmt: skip
        t += table("Packets tail-dropped at the bottleneck during the steady window, % of the "
                   f"packets the sender put on the link in it ({what}; start-up is not in this "
                   "figure)", g, adapters, pct(lambda r: steady_queue_drop_ratio(r, direction)), 2)  # fmt: skip
        t += table(f"Largest backlog of the bottleneck queue, kB ({what}; over the life of the "
                   "run's emulator, start-up included)", g, adapters,
                   lambda r: backlog_peak_kb(r, direction))  # fmt: skip
        return t

    for test, title in (("tcp_down", "TCP download"), ("tcp_up", "TCP upload")):
        g = grouped(test)
        if not g:
            continue
        out.append(f"## {title}")
        out.append("")
        out.append(
            "One flow on an otherwise empty link. Goodput alone does not show a sender that "
            "overfills the bottleneck queue: read it together with the drop table that follows it."
        )
        out.append("")
        out += table("Steady-state goodput, Mbit/s (seconds [warm-up, duration - 1), counted "
                     "where the application receives the data)", g, adapters,
                     lambda r: dig(r, "result", "load", "goodput_steady_mbps"),
                     note=precision_note(g))  # fmt: skip
        out += flow_tables(g)
        out += table("Time to 90 % of the final rate, s (first second at or above 90 % of the "
                     "median of the second half of the steady window; start-up is its own metric)",
                     g, adapters, ramp_seconds, 0)  # fmt: skip
        out += table("Goodput over the last third of the steady window, Mbit/s (the figure "
                     "least affected by ramp-up)", g, adapters,
                     lambda r: dig(r, "result", "load", "goodput_tail_mbps"))  # fmt: skip
        out += table("Overall goodput, Mbit/s (whole transfer from the start of the connect, "
                     "start-up included)", g, adapters,
                     lambda r: dig(r, "result", "load", "goodput_mbps"))  # fmt: skip
        out += table("Wire rate the bottleneck delivered in the data direction during the steady "
                     "window, Mbit/s (all IP bytes: headers, retransmissions and duplicates "
                     "included; bounded by the link rate, so it shows link use, not goodput)",
                     g, adapters, lambda r: dig(r, "derived", "link_steady_wire_mbps"))  # fmt: skip
        cpu_note = (
            "Only link-limited runs count here (steady goodput at least "
            f"{CPU_COMPARABLE_UTILISATION:.0%} of the link rate, no drops at the emulator's own "
            "queue); the others are listed as excluded, because CPU per GB changes several-fold "
            "with the rate a run reached. Compare cells of one row only: one row is one rate."
        )
        out += table("Proxy CPU, seconds per GB of payload: user-space proxy processes only "
                     "(server + client)", g, adapters,
                     lambda r: dig(r, "derived", "proxy_cpu_s_per_gb"), 2, include=cpu_comparable,
                     note=cpu_note + " Kernel transport work is not in this figure: for the "
                     "kernel-TCP adapters (`direct-*`, `rose-snell-*`) much of it runs in the "
                     "emulator's context, for the QUIC adapters the whole transport is proxy "
                     "user time. The Snell figure is mostly the third-party opensnell client.")  # fmt: skip
        out += table("Machine CPU, seconds per GB of payload: everything that ran (proxy, "
                     "kernel, emulator, sink, load tool, other work)", g, adapters,
                     lambda r: dig(r, "derived", "machine_cpu_s_per_gb"), 2, include=cpu_comparable,
                     note=cpu_note + " The `direct-*` columns are the cost of the harness and the "
                     "kernel alone at that rate; the difference to them is what a proxy adds.")  # fmt: skip
        out += table("Packets the kernel dropped at the emulator's TUN queue (drops the "
                     "scenario did not ask for; 0 everywhere when this table is absent)",
                     g, adapters, tun_drops, 0, hide_zero=True)  # fmt: skip
        out += table("Machine CPU busy fraction during the run (all cores)",
                     g, adapters, lambda r: dig(r, "cpu", "host_busy_frac"), 2)  # fmt: skip
        out += table("Longest stall of an emulator forwarding thread, ms (either direction, "
                     "over the life of the run's emulator)", g, adapters, longest_stall_ms)  # fmt: skip
    g = grouped("tcp_compete")
    if g:
        out.append("## TCP download against a competing direct kernel-TCP download")
        out.append("")
        out.append(
            "Two downloads start together over the same bottleneck: one through the adapter, "
            "one as a plain kernel-TCP connection (congestion control: the namespaces' setting, "
            "`cubic` unless the row's extra column says `tcp_cc=`). A fair pair ends near 50 %. "
            "For the `direct-*` columns both flows are kernel TCP."
        )
        out.append("")
        out += table("Proxied flow: steady goodput, Mbit/s", g, adapters,
                     lambda r: dig(r, "result", "load", "goodput_steady_mbps"),
                     note=precision_note(g))  # fmt: skip
        out += table("Competing direct flow: steady goodput, Mbit/s", g, adapters,
                     lambda r: dig(r, "result", "compete", "goodput_steady_mbps"))  # fmt: skip
        out += table("Proxied flow's share of the two, %", g, adapters,
                     pct(lambda r: dig(r, "derived", "compete_share")))  # fmt: skip
        out += flow_tables(g)
    g = grouped("tcp_bidir")
    if g:
        out.append("## TCP download and upload together through the adapter")
        out.append("")
        out.append(
            "A download and an upload start together through the same proxy client, so both "
            "directions of the tunnel carry data and each sender's acknowledgements share a "
            "path with the other's data. The first group of tables is the download (data "
            "direction: down; the per-payload-byte figure there includes the acknowledgements "
            "of the upload), the second the upload."
        )
        out.append("")
        out += table("Download: steady goodput, Mbit/s", g, adapters,
                     lambda r: dig(r, "result", "load", "goodput_steady_mbps"),
                     note=precision_note(g))  # fmt: skip
        out += flow_tables(g)
        out += table("Upload: steady goodput, Mbit/s (measured at the sink)", g, adapters,
                     lambda r: dig(r, "result", "upload", "goodput_steady_mbps"), 3)  # fmt: skip
        out += rate_tables(g, "up", "upload direction")
    g = grouped("cold")
    if g:
        out.append("## Cold start")
        out.append("")
        out += table("First exchange on a fresh proxy session: time to first response byte, ms "
                     "(median over the fresh clients of a run)",
                     g, adapters, lambda r: dig(r, "result", "cold", "first_exchange_ms", "median"))  # fmt: skip
        out += table("Same, in round trips", g, adapters,
                     lambda r: dig(r, "derived", "first_exchange_rtts"), 2)  # fmt: skip
        out += table("Second exchange (session already up): time to first response byte, ms",
                     g, adapters, lambda r: dig(r, "result", "cold", "second_exchange_ms", "median"))  # fmt: skip
        out += table("Same, in round trips", g, adapters,
                     lambda r: dig(r, "derived", "second_exchange_rtts"), 2)  # fmt: skip
    g = grouped("overhead")
    if g:
        out.append("## Wire overhead (fixed-size download run to completion)")
        out.append("")
        out += table("Data direction: wire bytes beyond the payload per packet (IP and "
                     "transport headers included; runs in which anything was dropped are excluded)",
                     g, adapters, lambda r: dig(r, "derived", "down_overhead_bytes_per_packet"), 2,
                     include=lambda r: bool(dig(r, "derived", "overhead_clean")))  # fmt: skip
        out += table("Packets dropped during the run (link + receive sockets; 0 = clean)",
                     g, adapters, lambda r: (dig(r, "derived", "overhead_link_drops") or 0)
                     + (dig(r, "derived", "overhead_socket_drops") or 0), 0)  # fmt: skip
        out += table("Data direction: wire bytes per payload byte", g, adapters,
                     lambda r: dig(r, "derived", "down_wire_bytes_per_payload_byte"), 4)  # fmt: skip
        out += table("Reverse direction (acknowledgements): wire bytes per payload byte",
                     g, adapters, lambda r: dig(r, "derived", "up_wire_bytes_per_payload_byte"), 4)  # fmt: skip
        out += table("Proxy CPU, seconds per GB of payload (user-space proxy processes only, "
                     "at this row's rate)", g, adapters,
                     lambda r: dig(r, "derived", "proxy_cpu_s_per_gb"), 2)  # fmt: skip
    for test, title in (("udp", "UDP round trip, idle link"),
                        ("udp_load", "UDP round trip during a TCP download through the same path")):  # fmt: skip
        g = grouped(test)
        if not g:
            continue
        out.append(f"## {title}")
        out.append("")
        sizes = sorted({u.get("size") for per in g.values() for runs in per.values()
                        for r in runs["ok"] for u in dig(r, "result", "udp") or [] if u.get("size")})  # fmt: skip

        def probe(size: int, *path):
            def get(r):
                for u in dig(r, "result", "udp") or []:
                    if u.get("size") == size:
                        return dig(u, *path)
                return None
            return get

        for size in sizes:
            out += table(f"{size}-byte probes: p50 round trip, ms", g, adapters, probe(size, "rtt_ms", "p50"), 2)
            out += table(f"{size}-byte probes: p99 round trip, ms", g, adapters, probe(size, "rtt_ms", "p99"), 2)
            out += table(f"{size}-byte probes: loss, %", g, adapters, probe(size, "loss_pct"), 2)
        if test == "udp":
            out += table("Uplink wire bytes per probe minus payload (IP+UDP headers, tunnel "
                         "overhead and control traffic)", g, adapters,
                         lambda r: dig(r, "derived", "udp_up_overhead_bytes_per_probe"), 1)  # fmt: skip
        else:
            out += table("Concurrent download: steady goodput, Mbit/s", g, adapters,
                         lambda r: dig(r, "result", "load", "goodput_steady_mbps"))  # fmt: skip
            out += flow_tables(g)
    if failed:
        out.append("## Failed runs")
        out.append("")
        for r in failed:
            out.append(
                f"- {r.get('run_id')} {r.get('adapter')} {r.get('test')} rep {r.get('rep')} "
                f"[{describe_scenario(r)}]: {str(r.get('error'))[:300]}"
            )
        out.append("")
    return "\n".join(out)


def cmd_summarize(args: argparse.Namespace) -> int:
    rows = []
    for path in args.files:
        with open(path) as f:
            for line in f:
                if line.strip():
                    rows.append(json.loads(line))
    if args.session:
        rows = [r for r in rows if r.get("session") in args.session.split(",")]
    if args.tag:
        rows = [r for r in rows if r.get("tag") in args.tag.split(",")]
    text = summarize_rows(rows, pool=args.pool)
    if args.out:
        Path(args.out).write_text(text + "\n")
    else:
        print(text)
    return 0


# --------------------------------------------------------------------------
# entry point


def cmd_list(ctx: Context) -> int:
    for name, a in ctx.adapters.items():
        flags = []
        if a.get("kind") == "direct":
            flags.append("direct")
        if a.get("lazy"):
            flags.append("lazy")
        if not a.get("udp", True):
            flags.append("no-udp")
        if a.get("placeholder"):
            flags.append("PLACEHOLDER")
        req = ", ".join(a.get("requires", [])) or "-"
        missing = [n for n in a.get("requires", []) if not (ctx.bin / n).is_file()]
        state = f"missing: {', '.join(missing)}" if missing else "ready"
        print(f"{name:22s} tcp_cc={a.get('tcp_cc', 'cubic'):6s} [{' '.join(flags)}] needs {req} ({state})")
        print(f"{'':22s} {a.get('description', '')}")
    return 0


def cmd_selftest() -> int:
    import unittest

    sys.path.insert(0, str(HERE))
    suite = unittest.defaultTestLoader.loadTestsFromName("test_bench")
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    return 0 if result.wasSuccessful() else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--home", default=str(DEFAULT_HOME),
                    help="directory with bin/, certs/, logs/, results/ (env BENCH_HOME)")  # fmt: skip
    ap.add_argument("--bin", default=None, help="binary directory (default <home>/bin)")
    ap.add_argument("--adapters-file", default=str(HERE / "adapters.toml"))
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="show the adapter table")
    sub.add_parser("clean", help="remove the namespaces and everything inside")
    sub.add_parser("selftest", help="unit tests of the runner and the summariser (no root)")
    check = sub.add_parser("check", help="exit non-zero unless every named adapter can run")
    check.add_argument("--adapters", required=True, help="comma-separated adapter names")

    run = sub.add_parser("run", help="run a scenario matrix")
    run.add_argument("--adapters", required=True, help="comma-separated adapter names")
    run.add_argument("--tests", default="tcp_down", help=f"comma-separated: {', '.join(TESTS)}")
    run.add_argument("--rtt", default="100", help="round-trip times in ms (comma list)")
    run.add_argument("--delay-up", type=float, default=None,
                     help="uplink one-way delay in ms (default RTT/2)")  # fmt: skip
    run.add_argument("--loss", default="0", help="random loss %% per direction (comma list)")
    run.add_argument("--loss-up", type=float, default=None, help="override uplink loss %%")
    run.add_argument("--loss-down", type=float, default=None, help="override downlink loss %%")
    run.add_argument("--rate", default="100", help="bottleneck Mbit/s, 0 = unlimited (comma list)")
    run.add_argument("--rate-up", type=float, default=None, help="override uplink rate")
    run.add_argument("--queue-ms", default="100", help="bottleneck queue in ms of the rate (comma list)")
    run.add_argument("--mtu", default="1500", help="interface MTU (comma list)")
    run.add_argument("--path-mtu", type=int, default=0,
                     help="silently drop larger packets (default: same as --mtu)")  # fmt: skip
    run.add_argument("--jitter-ms", type=float, default=0.0)
    run.add_argument("--reorder", action="store_true", help="let jitter reorder packets")
    run.add_argument("--ge", default="",
                     help="Gilbert-Elliott loss p:r[:lossBad[:lossGood]], clocked per packet: "
                          "a burst is 1/r packets, however long that takes the sender")  # fmt: skip
    run.add_argument("--fade", default="",
                     help="time-correlated loss good:bad[:lossBad[:lossGood]], mean period "
                          "lengths as durations (e.g. 1980ms:20ms), same instants in both "
                          "directions")  # fmt: skip
    run.add_argument("--outage", default="",
                     help="drop everything for DURATION once per PERIOD, as PERIOD:DURATION "
                          "(e.g. 5s:200ms), in both directions at once")  # fmt: skip
    run.add_argument("--order", default="loss-first", choices=("loss-first", "queue-first"))
    run.add_argument("--udp-rate", type=float, default=0.0, help="police UDP only, Mbit/s")
    run.add_argument("--udp-block", action="store_true", help="drop all UDP")
    run.add_argument("--spin-us", type=int, default=30, help="linkemu busy-wait window")
    run.add_argument("--rt-prio", type=int, default=None,
                     help="SCHED_FIFO priority of the linkemu threads, so busy proxies cannot "
                          "delay the link (0 = normal scheduling). Default: 10, but 0 for bulk "
                          "data over an unlimited link, where the threads are CPU-bound")  # fmt: skip
    run.add_argument("--txqueuelen", type=int, default=0,
                     help="TUN queue length in packets (default: 1000, or 10000 on an "
                          "unlimited link)")  # fmt: skip
    run.add_argument("--duration", type=int, default=15, help="seconds per transfer or probe")
    run.add_argument("--warmup", type=int, default=3, help="seconds cut from the start")
    run.add_argument("--warmup-rtts", type=float, default=0.0,
                     help="on lossy scenarios make the warm-up at least this many round trips "
                          "and lengthen the run by the same amount, so the steady window keeps "
                          "its length (100 covers kernel BBR under random loss)")  # fmt: skip
    run.add_argument("--streams", type=int, default=1, help="parallel TCP streams")
    run.add_argument("--udp-pps", type=int, default=50)
    run.add_argument("--udp-sizes", default="100,1200")
    run.add_argument("--cold-n", type=int, default=10, help="cold-start samples per run")
    run.add_argument("--cold-bytes", type=int, default=64, help="response size of the cold probe")
    run.add_argument("--overhead-mb", type=float, default=20.0,
                     help="size of the fixed download of the overhead test, in MB")  # fmt: skip
    run.add_argument("--tcp-cc", default="",
                     help="override the adapter's kernel TCP congestion control (also that of "
                          "the competing flow of tcp_compete)")  # fmt: skip
    run.add_argument("--server-cores", default="",
                     help="CPU list the proxy server is confined to, as for taskset -c "
                          "(for example 0); run the harness itself on the other cores "
                          "(taskset -c 1-3 ./bench.py ...) to leave them to the server alone")
    run.add_argument("--brutal-default-mbit", type=float, default=1000.0,
                     help="bandwidth declared by Brutal adapters when the link is unlimited")  # fmt: skip
    run.add_argument("--var", action="append", default=[], metavar="NAME=VALUE",
                     help="override an adapter template variable, e.g. rate_down_mbit=50 to "
                          "make Brutal adapters declare a rate other than the bottleneck")  # fmt: skip
    run.add_argument("--reps", type=int, default=1)
    run.add_argument("--seed", type=int, default=1,
                     help="base seed (run seed = seed*1000000 + scenario index*1000 + rep: "
                          "the same for every adapter within a scenario and repetition)")  # fmt: skip
    run.add_argument("--pause", type=float, default=0.5,
                     help="idle seconds before each run (at least 0.2: the pause also measures "
                          "what else the machine is doing)")  # fmt: skip
    run.add_argument("--tag", default="", help="free-form label stored in every row")
    run.add_argument("--session", default="", help="session name (default: timestamp)")
    run.add_argument("--out", default="", help="results file (default <home>/results/results.jsonl)")

    summ = sub.add_parser("summarize", help="Markdown tables from result files")
    summ.add_argument("files", nargs="+")
    summ.add_argument("--session", default="", help="only these sessions (comma list)")
    summ.add_argument("--tag", default="", help="only these tags (comma list)")
    summ.add_argument("--pool", action="store_true",
                      help="merge runs of different sessions or adapter versions into one "
                           "cell instead of refusing")  # fmt: skip
    summ.add_argument("--out", default="", help="write to a file instead of standard output")
    return ap


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.command == "summarize":
            return cmd_summarize(args)
        if args.command == "selftest":
            return cmd_selftest()
        if args.command == "clean":
            ns_sh("down")
            return 0
        ctx = Context(args)
        if args.command == "list":
            return cmd_list(ctx)
        if args.command == "check":
            return cmd_check(ctx, args)
        if os.geteuid() != 0:
            raise BenchError("root is required")
        if not shutil.which("nsenter") or not shutil.which("unshare"):
            raise BenchError("nsenter/unshare (util-linux) are required")
        return cmd_run(ctx, args)
    except BenchError as e:
        print(f"bench.py: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

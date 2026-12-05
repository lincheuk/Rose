#!/usr/bin/env python3
"""Unit tests of the runner's pure parts and of the summariser.

    ./bench.py selftest          or          python3 -m unittest test_bench

No root, no namespaces, no binaries: every test works on synthetic result
rows (several of them built from counters of recorded runs).
"""

from __future__ import annotations

import argparse
import re
import tomllib
import types
import unittest
from pathlib import Path

import bench

HERE = Path(__file__).resolve().parent


def scenario(**over) -> dict:
    sc = {
        "rtt_ms": 100.0, "delay_up_ms": 50.0, "delay_down_ms": 50.0,
        "loss_pct": 0.0, "loss_up_pct": 0.0, "loss_down_pct": 0.0,
        "rate_mbit": 100.0, "rate_up_mbit": 100.0, "rate_down_mbit": 100.0,
        "queue_ms": 100.0, "mtu": 1500, "path_mtu": 1500, "jitter_ms": 0.0,
        "reorder": False, "ge": "", "fade": "", "outage": "", "order": "loss-first",
        "udp_rate_mbit": 0.0, "udp_block": False, "spin_us": 30, "rt_prio": 10,
        "txqueuelen": 1000, "duration_s": 15, "warmup_s": 5, "streams": 1,
        "udp_pps": 50, "udp_sizes": [100, 1200], "cold_n": 10, "cold_bytes": 64,
        "overhead_mb": 20.0, "tcp_cc": "", "brutal_default_mbit": 1000.0,
        "adapter_vars": {}, "seed": 1001,
    }  # fmt: skip
    sc.update(over)
    return sc


def link_side(**over) -> dict:
    side = {
        "rx_packets": 122635, "rx_bytes": 181487351, "fwd_packets": 119531,
        "fwd_bytes": 176893431, "drop_loss_packets": 0, "drop_queue_packets": 2382,
        "tun_in_tx_dropped": 0, "tun_out_rx_dropped": 0,
        "stall_count": 0, "stall_long_count": 0, "stall_sum_ns": 0, "stall_idle_ns": 0,
    }  # fmt: skip
    side.update(over)
    return side


def load_row(adapter="bud-cubic", steady=96.4, sc=None, down=None, up=None, series=None,
             payload=170498054, cpu=None, test="tcp_down", session="s1", rep=1,
             version="0.1.0", tag="", **extra) -> dict:  # fmt: skip
    """A finished tcp_down row the way run_once + cmd_run produce it."""
    sc = sc or scenario()
    if series is None:
        series = [steady] * sc["duration_s"]
    row = {
        "session": session, "run_id": f"{session}-{rep:04d}", "tag": tag, "adapter": adapter,
        "adapter_version": version, "test": test, "rep": rep, "scenario": sc,
        "ts": "2026-01-01T00:00:00+00:00", "host_busy_before": 0.01, "elapsed_s": 15.0,
        "result": {"load": {
            "mode": "upload" if test == "tcp_up" else "download",
            "bytes": payload, "bytes_total": payload, "goodput_mbps": steady * 0.95,
            "goodput_steady_mbps": steady, "series_mbps": series,
            "steady_window_s": [sc["warmup_s"], sc["duration_s"] - 1],
        }},
        "cpu": {"server_s": 1.72, "client_s": 3.52, "linkemu_s": 7.74, "sink_s": 0.02,
                "tools_s": 0.77, "host_busy_frac": 0.205, "host_busy_s": 12.3,
                "other_busy_frac": 0.0, "ncpu": 4},
        "link": {"down": down or link_side(), "up": up or link_side(
            rx_packets=40000, rx_bytes=2400000, fwd_packets=40000, fwd_bytes=2400000,
            drop_queue_packets=0)},
        "udp_socket_drops": {},
        "error": None, "ok": True,
    }  # fmt: skip
    if cpu:
        row["cpu"].update(cpu)
    row.update(extra)
    bench.derive(row, test, sc)
    return row


def window(seconds: float, down: tuple = (0, 0), up: tuple = (0, 0), tcp: bool = False,
           down_drops: int = 0) -> dict:  # fmt: skip
    """A `link_window`: (packets, bytes) the emulator received per direction
    during the steady window, all UDP unless `tcp`."""
    out: dict = {"seconds": seconds}
    for name, (packets, size) in (("down", down), ("up", up)):
        kind, other = ("tcp", "udp") if tcp else ("udp", "tcp")
        out[name] = {
            "rx_packets": packets, "rx_bytes": size,
            f"rx_{kind}_packets": packets, f"rx_{kind}_bytes": size,
            f"rx_{other}_packets": 0, f"rx_{other}_bytes": 0,
            "fwd_packets": packets, "fwd_bytes": size,
            "drop_queue_packets": down_drops if name == "down" else 0,
        }  # fmt: skip
    return out


def declared(down, up=None, **over) -> dict:
    """A scenario in which the Brutal adapters were told other rates than
    the 100 Mbit/s bottleneck."""
    up = down if up is None else up
    return scenario(adapter_vars={"rate_down_mbit": str(down), "rate_up_mbit": str(up)}, **over)


def failed_row(adapter, sc=None, test="tcp_down", session="s1", rep=2, version="0.1.0",
               error="load: connection closed before the end of the window") -> dict:  # fmt: skip
    return {
        "session": session, "run_id": f"{session}-{rep:04d}", "tag": "", "adapter": adapter,
        "adapter_version": version, "test": test, "rep": rep, "scenario": sc or scenario(),
        "error": error, "ok": False,
    }  # fmt: skip


def table_of(text: str, title_start: str) -> list[str]:
    """Lines of the Markdown table whose title starts with `title_start`."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("### " + title_start):
            j = i + 1
            while j < len(lines) and not lines[j].startswith("|"):
                j += 1
            end = j
            while end < len(lines) and lines[end].startswith("|"):
                end += 1
            return lines[j:end]
    return []


def cells(table: list[str]) -> list[list[str]]:
    return [[c.strip() for c in line.strip("|").split("|")] for line in table]


class Oversending(unittest.TestCase):
    """A sender that fills the queue faster than the link drains it."""

    def test_recorded_bbr_row_is_marked(self):
        # Counters of the recorded bud-bbr run at 100 Mbit/s, 0 % loss:
        # 227327 packets sent, 108670 of them tail-dropped.
        row = load_row("bud-bbr", steady=89.766, payload=162929663, down=link_side(
            rx_packets=227327, rx_bytes=334215163, drop_queue_packets=108670,
            fwd_packets=118657, fwd_bytes=171600000))  # fmt: skip
        d = row["derived"]
        self.assertAlmostEqual(d["queue_drop_ratio"], 0.478, places=3)
        self.assertTrue(d["oversending"])
        self.assertAlmostEqual(d["sent_bytes_per_payload_byte"], 2.05128, places=4)
        digest = bench.one_line(row)
        self.assertIn("OVERSENDING", digest)
        self.assertIn("queue drops 47.8 %", digest)
        self.assertIn("sent/payload 2.05128", digest)
        self.assertIn("oversend", bench.row_flags(row))

    def test_healthy_row_is_not_marked(self):
        row = load_row("bud-cubic")
        self.assertAlmostEqual(row["derived"]["queue_drop_ratio"], 0.0194, places=4)
        self.assertFalse(row["derived"]["oversending"])
        digest = bench.one_line(row)
        self.assertNotIn("OVERSENDING", digest)
        self.assertIn("queue drops 1.9 %", digest)
        self.assertEqual(bench.row_flags(row), [])

    def test_summary_puts_drops_next_to_goodput(self):
        rows = [
            load_row("bud-cubic"),
            load_row("bud-bbr", steady=89.766, payload=162929663, down=link_side(
                rx_packets=227327, rx_bytes=334215163, drop_queue_packets=108670)),
        ]  # fmt: skip
        text = bench.summarize_rows(rows)
        titles = [ln for ln in text.splitlines() if ln.startswith("### ")]
        self.assertTrue(titles[0].startswith("### Steady-state goodput"))
        self.assertTrue(titles[1].startswith("### Packets tail-dropped at the bottleneck"))
        self.assertTrue(titles[2].startswith("### Bytes the sender put on the link"))
        drops = cells(table_of(text, "Packets tail-dropped"))
        self.assertEqual(drops[0][-2:], ["bud-cubic", "bud-bbr"])
        self.assertEqual(drops[2][-2], "1.9 n=1")
        self.assertEqual(drops[2][-1], "47.8 n=1 !oversend(1/1)")
        goodput = cells(table_of(text, "Steady-state goodput"))
        self.assertEqual(goodput[2][-1], "89.8 n=1 !oversend(1/1)")
        self.assertIn("- `!oversend`:", text)


class LinkCeiling(unittest.TestCase):
    def test_goodput_above_what_the_link_can_carry(self):
        high = load_row("bud-brutal", steady=97.069)
        self.assertTrue(high["derived"]["above_link_ceiling"])
        self.assertIn("ABOVE LINK CEILING", bench.one_line(high))
        ok = load_row("bud-cubic", steady=96.4)
        self.assertFalse(ok["derived"]["above_link_ceiling"])
        self.assertNotIn("CEILING", bench.one_line(ok))

    def test_wire_rate_of_the_steady_window(self):
        row = load_row("bud-cubic", link_window={
            "seconds": 9.0, "down": {"fwd_bytes": 112_500_000}, "up": {"fwd_bytes": 1_000_000}})  # fmt: skip
        self.assertEqual(row["derived"]["link_steady_wire_mbps"], 100.0)
        text = bench.summarize_rows([row])
        self.assertEqual(cells(table_of(text, "Wire rate the bottleneck delivered"))[2][-1],
                         "100.0 n=1")  # fmt: skip


class CpuComparability(unittest.TestCase):
    def rows(self):
        lossy = scenario(loss_pct=2.0, loss_up_pct=2.0, loss_down_pct=2.0)
        unlimited = scenario(rate_mbit=0.0, rate_up_mbit=0.0, rate_down_mbit=0.0, rt_prio=0,
                             txqueuelen=10000)  # fmt: skip
        return [
            # Link-limited: comparable.
            load_row("hy2-official-bbr", steady=96.0),
            # Collapsed loss-based sender at 0.8 Mbit/s: not comparable.
            load_row("bud-cubic", steady=0.81, sc=lossy, payload=1_500_000,
                     down=link_side(rx_packets=1200, drop_queue_packets=0)),
            # Unlimited link with drops at the emulator's own queue.
            load_row("direct-cubic", steady=1468.0, sc=unlimited, payload=1_800_000_000,
                     down=link_side(rx_packets=1_300_000, drop_queue_packets=0,
                                    tun_in_tx_dropped=452)),
        ]  # fmt: skip

    def test_flag_per_row(self):
        comparable, collapsed, unlimited = self.rows()
        self.assertTrue(comparable["derived"]["cpu_comparable"])
        self.assertFalse(collapsed["derived"]["cpu_comparable"])
        self.assertFalse(unlimited["derived"]["cpu_comparable"])
        self.assertEqual(unlimited["derived"]["tun_drops"], 452)
        self.assertIn("TUN DROPS 452", bench.one_line(unlimited))

    def test_cpu_table_excludes_and_drop_table_lists(self):
        text = bench.summarize_rows(self.rows())
        cpu = cells(table_of(text, "Proxy CPU"))
        header = cpu[0]
        col = {name: header.index(name) for name in ("hy2-official-bbr", "bud-cubic", "direct-cubic")}
        by_loss = {(r[0], r[2]): r for r in cpu[2:]}
        self.assertRegex(by_loss[("100", "0")][col["hy2-official-bbr"]], r"^\d+\.\d\d n=1$")
        self.assertEqual(by_loss[("100", "2")][col["bud-cubic"]], "- (1 excluded)")
        # A direct adapter has no proxy processes, and the row is excluded.
        self.assertEqual(by_loss[("unlimited", "0")][col["direct-cubic"]], "- (1 excluded)")
        drops = cells(table_of(text, "Packets the kernel dropped at the emulator's TUN queue"))
        by_rate = {r[0]: r for r in drops[2:]}
        self.assertEqual(by_rate["unlimited"][col["direct-cubic"]], "452 n=1 !tun(1/1)")
        self.assertEqual(by_rate["unlimited"][3], "none")
        machine = cells(table_of(text, "Machine CPU, seconds per GB"))
        self.assertRegex(machine[2][col["hy2-official-bbr"]], r"^\d+\.\d\d n=1$")

    def test_unlimited_bulk_runs_do_not_use_realtime_threads(self):
        unlimited = scenario(rate_mbit=0.0, rate_up_mbit=0.0, rate_down_mbit=0.0,
                             rt_prio=None, txqueuelen=0)  # fmt: skip
        self.assertEqual(bench.link_scheduling(unlimited, "tcp_down"), (0, 10000))
        # Latency probes on an unlimited link keep the real-time threads.
        self.assertEqual(bench.link_scheduling(unlimited, "udp"), (10, 10000))
        self.assertEqual(bench.link_scheduling(unlimited, "cold"), (10, 10000))
        limited = scenario(rt_prio=None, txqueuelen=0)
        self.assertEqual(bench.link_scheduling(limited, "tcp_down"), (10, 1000))
        # Explicit options always win.
        forced = dict(unlimited, rt_prio=5, txqueuelen=3000)
        self.assertEqual(bench.link_scheduling(forced, "tcp_down"), (5, 3000))

        rt_prio, txqueuelen = bench.link_scheduling(unlimited, "tcp_down")
        ctx = argparse.Namespace(linkemu="/bin/linkemu")
        args = bench.linkemu_args(ctx, dict(unlimited, rt_prio=rt_prio, txqueuelen=txqueuelen),
                                  Path("/s"), Path("/r"))  # fmt: skip
        self.assertEqual(args[args.index("--txqueuelen") + 1], "10000")
        self.assertEqual(args[args.index("--rt-prio") + 1], "0")
        self.assertNotIn("rate=", args[args.index("--down") + 1])


class Convergence(unittest.TestCase):
    RAMPING = [5.5, 15.7, 24.7, 29.5, 40.2, 51.2, 67.7, 84.6, 92.2, 99.0, 76.9, 73.4, 93.0,
               95.0, 92.0, 96.7, 94.5, 94.4, 86.3, 97.2]  # fmt: skip
    CONVERGED = [5.2, 72.7, 106.5, 84.8, 96.7, 92.8, 104.3, 94.2, 95.4, 93.7, 73.5, 115.8,
                 95.3, 94.9, 95.2, 94.4, 94.5, 94.5, 80.3, 86.7]  # fmt: skip

    def test_same_rule_as_the_tool(self):
        self.assertEqual(bench.ramp_bin(self.RAMPING, 5, 19), 8)
        self.assertEqual(bench.ramp_bin(self.CONVERGED, 5, 19), 2)
        self.assertEqual(bench.ramp_bin([0.7] * 20, 5, 19), 0)
        self.assertIsNone(bench.ramp_bin([1.0] * 20, 5, 5))

    def test_only_the_ramping_cell_is_marked(self):
        sc = scenario(loss_pct=2.0, loss_up_pct=2.0, loss_down_pct=2.0, duration_s=20)
        quiet = link_side(drop_queue_packets=0)
        rows = [
            load_row("direct-bbr", steady=85.493, sc=sc, series=self.RAMPING, down=quiet),
            load_row("hy2-official-bbr", steady=94.196, sc=sc, series=self.CONVERGED, down=quiet),
        ]
        # A row from the tool carries the fields; one from an older tool is
        # judged from its series.
        rows[1]["result"]["load"].update(ramp_s=2, steady_converged=True)
        self.assertIn("NOT CONVERGED", bench.one_line(rows[0]))
        self.assertNotIn("NOT CONVERGED", bench.one_line(rows[1]))
        text = bench.summarize_rows(rows)
        goodput = cells(table_of(text, "Steady-state goodput"))
        self.assertEqual(goodput[2][-2], "85.5 n=1 !ramp(1/1)")
        self.assertEqual(goodput[2][-1], "94.2 n=1")
        ramp = cells(table_of(text, "Time to 90 % of the final rate"))
        self.assertEqual(ramp[2][-2], "8 n=1 !ramp(1/1)")
        self.assertEqual(ramp[2][-1], "2 n=1")


class EmulatorHealth(unittest.TestCase):
    def test_stall_gate(self):
        clean = load_row("a", down=link_side(stall_count=3, stall_sum_ns=6_000_000,
                                             stall_idle_ns=20_000_000))  # fmt: skip
        self.assertTrue(clean["derived"]["link_clean"])  # 20 ms of 15 s = 0.13 %
        idle = load_row("a", down=link_side(stall_idle_ns=45_000_000))
        self.assertFalse(idle["derived"]["link_clean"])  # 0.3 %
        self.assertAlmostEqual(idle["derived"]["stall_idle_frac"], 0.003)
        self.assertIn("LINK STALLED (link idle 0.30 % of the run, 0 long)", bench.one_line(idle))
        # One long stall in the acknowledgement direction is enough.
        long_stall = load_row("a", up=link_side(stall_long_count=1))
        self.assertFalse(long_stall["derived"]["link_clean"])
        self.assertEqual(bench.row_flags(long_stall), ["stall"])
        # Idle time in the acknowledgement direction does not cost capacity.
        ack_idle = load_row("a", up=link_side(stall_idle_ns=500_000_000))
        self.assertTrue(ack_idle["derived"]["link_clean"])

    def test_rows_without_the_counters_are_unknown_not_clean(self):
        old = load_row("a")
        for side in ("up", "down"):
            for key in [k for k in old["link"][side] if k.startswith("stall_")]:
                del old["link"][side][key]
        self.assertIsNone(bench.link_clean(old))
        self.assertEqual(bench.row_flags(old), [])

    def test_busy_host(self):
        self.assertIn("busy", bench.row_flags(load_row("a", host_busy_before=0.31)))
        self.assertIn("busy", bench.row_flags(load_row("a", cpu={"other_busy_frac": 0.2})))
        row = load_row("a", host_busy_before=0.31)
        self.assertIn("HOST BUSY", bench.one_line(row))
        text = bench.summarize_rows([row, load_row("a", rep=2)])
        self.assertEqual(cells(table_of(text, "Steady-state goodput"))[2][-1],
                         "96.4 [96.4-96.4] n=2 !busy(1/2)")  # fmt: skip
        old = load_row("a")
        del old["host_busy_before"], old["cpu"]["other_busy_frac"]
        self.assertIsNone(bench.host_busy(old))


class FailuresAndPooling(unittest.TestCase):
    LOSSY = dict(rtt_ms=250.0, loss_pct=5.0, loss_up_pct=5.0, loss_down_pct=5.0)

    def test_failed_runs_stay_visible_in_the_cell(self):
        sc = scenario(**self.LOSSY)
        quiet = link_side(drop_queue_packets=0)
        rows = [
            load_row("bud-bbr", steady=88.0, sc=sc, down=quiet),
            failed_row("bud-bbr", sc=sc),
            load_row("hy2", steady=93.0, sc=sc, down=quiet),
            load_row("hy2", steady=95.0, sc=sc, down=quiet, rep=2),
            failed_row("bud-cubic", sc=sc, rep=1),
            failed_row("bud-cubic", sc=sc, rep=2),
        ]
        text = bench.summarize_rows(rows)
        goodput = cells(table_of(text, "Steady-state goodput"))
        self.assertEqual(goodput[0][-3:], ["bud-bbr", "hy2", "bud-cubic"])
        self.assertEqual(goodput[2][:5], ["100", "250", "5", "100", "15 s, steady 5-14"])
        self.assertEqual(goodput[2][-3], "88.0 n=1 (1/2 failed)")
        self.assertEqual(goodput[2][-2], "94.0 [93.0-95.0] n=2")
        # An adapter whose every run failed keeps its column.
        self.assertEqual(goodput[2][-1], "- (2/2 failed)")
        self.assertIn("## Failed runs", text)
        self.assertIn(
            "- s1-0002 bud-bbr tcp_down rep 2 [rate 100, RTT 250 ms, loss 5 %, queue 100, "
            "15 s, steady 5-14]: load: connection closed",
            text,
        )
        self.assertIn("6 runs (3 failed), session s1", text)

    def test_sessions_and_builds_are_not_pooled_silently(self):
        old = scenario(**self.LOSSY)
        rows = [
            load_row("bud-bbr", steady=20.0, sc=old, session="old", version="bud aaaa"),
            load_row("bud-bbr", steady=22.0, sc=old, session="old", version="bud aaaa", rep=2),
            load_row("bud-bbr", steady=88.0, sc=old, session="new", version="bud bbbb"),
            load_row("bud-bbr", steady=90.0, sc=old, session="new", version="bud bbbb", rep=2),
        ]
        with self.assertRaises(bench.BenchError) as caught:
            bench.summarize_rows(rows)
        message = str(caught.exception)
        self.assertIn("session new (version bud bbbb)", message)
        self.assertIn("session old (version bud aaaa)", message)
        self.assertIn("--session", message)
        # One session selected: a clean table.
        text = bench.summarize_rows([r for r in rows if r["session"] == "new"])
        self.assertEqual(cells(table_of(text, "Steady-state goodput"))[2][-1],
                         "89.0 [88.0-90.0] n=2")  # fmt: skip
        # Pooling on request is labelled, and every version is listed.
        text = bench.summarize_rows(rows, pool=True)
        self.assertIn("**Pooled:**", text)
        self.assertIn("bud-bbr = bud aaaa and bud bbbb", text)
        self.assertEqual(cells(table_of(text, "Steady-state goodput"))[2][-1],
                         "55.0 [20.0-90.0] n=4")  # fmt: skip

    def test_two_builds_in_one_session_are_refused_too(self):
        rows = [load_row("a", version="1"), load_row("a", version="2", rep=2)]
        with self.assertRaises(bench.BenchError):
            bench.summarize_rows(rows)

    def test_runs_of_different_length_are_different_rows(self):
        rows = [
            load_row("a", steady=20.0, sc=scenario(duration_s=10, warmup_s=2)),
            load_row("a", steady=90.0, sc=scenario(duration_s=60, warmup_s=10)),
        ]
        goodput = cells(table_of(bench.summarize_rows(rows), "Steady-state goodput"))
        self.assertEqual([r[4] for r in goodput[2:]],
                         ["10 s, steady 2-9", "60 s, steady 10-59"])  # fmt: skip
        self.assertEqual([r[-1] for r in goodput[2:]], ["20.0 n=1", "90.0 n=1"])

    def test_adapters_of_one_session_under_different_tags_share_a_row(self):
        # validate.sh runs the kernel baselines and the proxies as separate
        # groups of one session; they belong in one table row.
        rows = [
            load_row("direct-cubic", tag="b-sanity", version=None),
            load_row("hy2-official-bbr", steady=94.0, tag="c-proxies", version="v2.14.0"),
        ]
        goodput = cells(table_of(bench.summarize_rows(rows), "Steady-state goodput"))
        self.assertEqual(len(goodput), 3)
        self.assertEqual(goodput[2][-2:], ["96.4 n=1", "94.0 n=1"])

    def test_an_adapter_that_was_not_run_says_so(self):
        rows = [load_row("a"), load_row("b", sc=scenario(rtt_ms=30.0))]
        goodput = cells(table_of(bench.summarize_rows(rows), "Steady-state goodput"))
        self.assertEqual(goodput[2][-2:], ["not run", "96.4 n=1"])
        self.assertEqual(goodput[3][-2:], ["96.4 n=1", "not run"])


class Precision(unittest.TestCase):
    def test_few_or_short_runs_get_a_note(self):
        text = bench.summarize_rows([load_row("a")])
        self.assertIn("Precision: at least one cell", text)
        long_runs = scenario(duration_s=36, warmup_s=5)
        rows = [load_row("a", sc=long_runs, rep=i) for i in range(1, 6)]
        text = bench.summarize_rows(rows)
        self.assertNotIn("Precision:", text)
        self.assertEqual(cells(table_of(text, "Steady-state goodput"))[2][-1],
                         "96.4 [96.4-96.4] n=5")  # fmt: skip
        # Five repetitions of a short window are still short.
        rows = [load_row("a", rep=i) for i in range(1, 6)]
        self.assertIn("Precision:", bench.summarize_rows(rows))


class ScenarioLabels(unittest.TestCase):
    def test_everything_that_changes_a_scenario_is_in_its_row(self):
        over = scenario(rate_mbit=50.0, rate_up_mbit=50.0, rate_down_mbit=50.0,
                        adapter_vars={"rate_down_mbit": "100", "rate_up_mbit": "100"})  # fmt: skip
        self.assertEqual(
            bench.scenario_label(over, "tcp_down"),
            ("50", "100", "0", "100", "15 s, steady 5-14", "rate_down_mbit=100 rate_up_mbit=100"),
        )
        after = scenario(order="queue-first", loss_pct=1.0, loss_up_pct=1.0, loss_down_pct=1.0)
        self.assertEqual(bench.scenario_label(after, "tcp_down")[-1], "queue-first")
        burst = scenario(outage="5s:200ms", tcp_cc="bbr", streams=4)
        self.assertEqual(bench.scenario_label(burst, "tcp_compete")[-1],
                         "outage=5s:200ms streams=4 tcp_cc=bbr")  # fmt: skip
        self.assertEqual(bench.scenario_label(scenario(fade="1980ms:20ms"), "udp")[-2:],
                         ("15 s, 50 pps", "fade=1980ms:20ms"))  # fmt: skip
        self.assertEqual(bench.scenario_label(scenario(), "cold")[4], "10 fresh clients")
        self.assertEqual(bench.scenario_label(scenario(), "overhead")[4], "20 MB")
        text = bench.summarize_rows([
            load_row("bud-brutal", steady=47.0, sc=over, down=link_side(
                rx_packets=200000, drop_queue_packets=110000)),
            load_row("bud-brutal", steady=93.0, sc=after),
        ])  # fmt: skip
        drops = cells(table_of(text, "Packets tail-dropped"))
        self.assertEqual(drops[2][5], "rate_down_mbit=100 rate_up_mbit=100")
        self.assertEqual(drops[2][-1], "55.0 n=1 !oversend(1/1)")
        self.assertEqual(drops[3][5], "queue-first")
        self.assertEqual(drops[3][-1], "1.9 n=1")

    def test_link_spec_carries_fade_and_outage(self):
        self.assertIn("fade=1980ms:20ms", bench.direction_spec(scenario(fade="1980ms:20ms"), "down"))
        spec = bench.direction_spec(scenario(outage="5s:200ms", order="queue-first"), "up")
        self.assertIn("outage=5s:200ms", spec)
        self.assertIn("order=queue-first", spec)


class CompetingFlow(unittest.TestCase):
    def test_share_and_combined_link_figures(self):
        row = load_row("bud-bbr", steady=80.0, test="tcp_compete", payload=150_000_000)
        row["result"]["compete"] = {
            "mode": "download", "bytes": 30_000_000, "bytes_total": 30_000_000,
            "goodput_mbps": 15.0, "goodput_steady_mbps": 16.0,
        }  # fmt: skip
        bench.derive(row, "tcp_compete", row["scenario"])
        d = row["derived"]
        self.assertAlmostEqual(d["compete_share"], 80 / 96, places=4)
        self.assertEqual(d["compete_rival_mbps"], 16.0)
        # Link counters cover both flows, so does the payload they are
        # compared with; the proxy's CPU is per GB of its own flow.
        self.assertEqual(d["payload_bytes"], 180_000_000)
        self.assertAlmostEqual(d["link_utilisation"], 0.96)
        self.assertAlmostEqual(d["proxy_cpu_s_per_gb"], 5.24 / 0.15, places=2)
        digest = bench.one_line(row)
        self.assertIn("competing direct flow 16.0 Mbit/s, proxied share 83.3 %", digest)
        text = bench.summarize_rows([row])
        self.assertIn("## TCP download against a competing direct kernel-TCP download", text)
        self.assertEqual(cells(table_of(text, "Proxied flow's share"))[2][-1], "83.3 n=1")
        self.assertEqual(cells(table_of(text, "Competing direct flow"))[2][-1], "16.0 n=1")
        self.assertEqual(bench.collect_error({"compete": {"error": "boom"}}), "compete: boom")


class OfferedRate(unittest.TestCase):
    """What a sender put on the link against the rate it declared."""

    # Steady windows of two recorded runs, declared 2 Mbit/s on a 100 Mbit/s
    # link at RTT 30 ms: official Hysteria, and Bud while its Brutal was a
    # congestion window only.
    OFFICIAL = window(9.9999, down=(1785, 2548423), up=(893, 53696))
    WINDOW_ONLY = window(10.0, down=(2801, 4145480), up=(1345, 90454))

    def rows(self):
        sc = declared(2, rtt_ms=30.0)
        quiet = link_side(rx_packets=2858, rx_bytes=4067040, fwd_packets=2858,
                          fwd_bytes=4064102, drop_queue_packets=0)  # fmt: skip
        return [
            load_row("hy2-official-brutal", steady=1.964, sc=sc, payload=3901656, down=quiet,
                     link_window=self.OFFICIAL,
                     link_final={"down": {"backlog_peak_bytes": 13080}, "up": {}}),
            load_row("bud-brutal", steady=3.2, sc=sc, payload=6368530, down=quiet,
                     link_window=self.WINDOW_ONLY,
                     link_final={"down": {"backlog_peak_bytes": 13320}, "up": {}}),
        ]  # fmt: skip

    def test_recorded_rows(self):
        official, window_only = self.rows()
        d = official["derived"]
        # (2548423 - 28 * 1785) * 8 / 9.9999 s
        self.assertAlmostEqual(d["offered_payload_mbps"], 1.9988, places=4)
        self.assertAlmostEqual(d["offered_over_declared"], 0.9994, places=4)
        self.assertEqual(d["steady_queue_drop_ratio"], 0.0)
        self.assertAlmostEqual(window_only["derived"]["offered_over_declared"], 1.6268, places=4)
        # Goodput is not the figure: it is counted in payload of the proxied
        # connection and behind the bottleneck.
        self.assertLess(official["result"]["load"]["goodput_steady_mbps"] / 2, 0.985)
        digest = bench.one_line(official)
        self.assertIn("offered 1.999 Mbit/s of UDP payload (0.9994 of declared)", digest)

    def test_summary_tables(self):
        text = bench.summarize_rows(self.rows())
        titles = [ln for ln in text.splitlines() if ln.startswith("### ")]
        # Goodput, then the two whole-run figures, then the sender's rate.
        self.assertTrue(titles[3].startswith("### Offered UDP payload during the steady window"))
        self.assertTrue(titles[4].startswith("### Offered UDP payload over the declared rate"))
        self.assertTrue(titles[5].startswith("### Packets tail-dropped at the bottleneck during"))
        self.assertTrue(titles[6].startswith("### Largest backlog of the bottleneck queue"))
        ratio = cells(table_of(text, "Offered UDP payload over the declared rate"))
        self.assertEqual(ratio[0][-2:], ["hy2-official-brutal", "bud-brutal"])
        self.assertEqual(ratio[2][5], "rate_down_mbit=2 rate_up_mbit=2")
        self.assertEqual(ratio[2][-2:], ["0.9994 n=1", "1.6268 n=1"])
        offered = cells(table_of(text, "Offered UDP payload during the steady window"))
        self.assertEqual(offered[2][-2:], ["1.999 n=1", "3.254 n=1"])
        drops = cells(table_of(text, "Packets tail-dropped at the bottleneck during"))
        self.assertEqual(drops[2][-2:], ["0.00 n=1", "0.00 n=1"])
        backlog = cells(table_of(text, "Largest backlog of the bottleneck queue"))
        self.assertEqual(backlog[2][-2:], ["13.1 n=1", "13.3 n=1"])
        self.assertIn("1 / (1 - loss)", text)

    def test_the_declared_rate_of_a_row(self):
        row = load_row("bud-brutal")
        # Nothing overridden: the bottleneck, per direction.
        self.assertEqual(bench.declared_mbit(row), 100.0)
        asym = load_row("bud-brutal", sc=scenario(rate_up_mbit=20.0))
        self.assertEqual(bench.declared_mbit(asym, "up"), 20.0)
        self.assertEqual(bench.declared_mbit(asym, "down"), 100.0)
        # --var wins, per direction, and the row's own direction is the default.
        over = load_row("bud-brutal", sc=declared(50, 5))
        self.assertEqual(bench.declared_mbit(over), 50.0)
        self.assertEqual(bench.declared_mbit(over, "up"), 5.0)
        up = load_row("bud-brutal", sc=declared(50, 5), test="tcp_up")
        self.assertEqual(bench.declared_mbit(up), 5.0)
        # An unlimited link: what --brutal-default-mbit said.
        free = scenario(rate_mbit=0.0, rate_up_mbit=0.0, rate_down_mbit=0.0)
        self.assertEqual(bench.declared_mbit(load_row("bud-brutal", sc=free)), 1000.0)
        # The same rule gives the template variables their values.
        self.assertEqual(bench.link_rate_variable(free, "down"), 1000.0)
        self.assertEqual(bench.link_rate_variable(scenario(rate_up_mbit=20.0), "up"), 20.0)
        # Declared 0 is "no rate declared": there is nothing to relate to.
        none = load_row("bud-brutal", sc=declared(0, 2), link_window=self.OFFICIAL)
        self.assertIsNone(bench.declared_mbit(none))
        self.assertNotIn("offered_over_declared", none["derived"])
        self.assertAlmostEqual(none["derived"]["offered_payload_mbps"], 1.9988, places=4)
        self.assertIn("offered 1.999 Mbit/s of UDP payload;", bench.one_line(none) + ";")

    def test_loss_and_queue_drops_do_not_lower_the_offered_rate(self):
        # Packets are counted where they enter the link. 110 Mbit/s offered
        # into a 100 Mbit/s link for 10 s: 9 % tail-dropped, still 1.1.
        packets = 98214
        row = load_row("bud-brutal", link_window=window(
            10.0, down=(packets, 137_500_000 + 28 * packets), down_drops=8929))  # fmt: skip
        self.assertAlmostEqual(row["derived"]["offered_over_declared"], 1.1, places=5)
        self.assertAlmostEqual(row["derived"]["steady_queue_drop_ratio"], 0.09091, places=5)
        # The whole-run share (start-up included) is a different figure.
        self.assertAlmostEqual(row["derived"]["queue_drop_ratio"], 0.0194, places=4)
        text = bench.summarize_rows([row])
        self.assertEqual(cells(table_of(text, "Packets tail-dropped at the bottleneck during"))[2][-1],
                         "9.09 n=1")  # fmt: skip
        self.assertEqual(cells(table_of(text, "Packets tail-dropped at the bottleneck, %"))[2][-1],
                         "1.9 n=1")  # fmt: skip

    def test_upload_rows_use_the_uplink(self):
        row = load_row("bud-brutal", test="tcp_up", sc=declared(96), link_window=window(
            10.0, down=(40000, 2_400_000), up=(85000, 120_000_000 + 28 * 85000)))  # fmt: skip
        self.assertEqual(row["derived"]["data_direction"], "up")
        self.assertAlmostEqual(row["derived"]["offered_payload_mbps"], 96.0)
        self.assertAlmostEqual(row["derived"]["offered_over_declared"], 1.0)

    def test_only_udp_tunnels_have_the_figure(self):
        # Kernel TCP end to end: no UDP packet, no 28-byte header to take off.
        tcp = load_row("direct-cubic", version=None, link_window=window(
            9.0, down=(80000, 112_500_000), tcp=True))  # fmt: skip
        self.assertIsNone(bench.offered_payload_mbps(tcp))
        self.assertNotIn("offered_payload_mbps", tcp["derived"])
        self.assertNotIn("offered", bench.one_line(tcp))
        # The wire-rate figure of the same window is still there.
        self.assertEqual(tcp["derived"]["link_steady_wire_mbps"], 100.0)
        quic = load_row("bud-brutal", link_window=window(9.0, down=(80000, 112_500_000)))
        text = bench.summarize_rows([tcp, quic])
        ratio = cells(table_of(text, "Offered UDP payload over the declared rate"))
        self.assertEqual(ratio[2][-2], "-")
        self.assertEqual(ratio[2][-1], "0.9801 n=1")
        # udp_load without a proxy: the download is kernel TCP and the only
        # UDP in its direction are the echoes of the probes.
        probes = window(9.0, down=(900, 610_000))
        probes["down"].update(rx_packets=80900, rx_bytes=113_110_000, rx_tcp_packets=80000,
                              rx_tcp_bytes=112_500_000)  # fmt: skip
        direct = load_row("direct-bbr", version=None, test="udp_load", link_window=probes)
        self.assertIsNone(bench.offered_payload_mbps(direct))
        # A row without a steady window (or from a runner that did not
        # bracket one) has no figure, and a summary of such rows no table.
        plain = load_row("bud-brutal")
        self.assertIsNone(bench.offered_payload_mbps(plain))
        self.assertEqual(table_of(bench.summarize_rows([plain]), "Offered UDP payload"), [])

    def test_a_competing_kernel_flow_is_not_counted_as_offered(self):
        # tcp_compete: the tunnel's datagrams and a direct TCP flow share
        # the direction. Only the tunnel was told a rate.
        mixed = window(10.0, down=(50000, 62_500_000 + 28 * 50000))
        mixed["down"].update(rx_packets=90000, rx_bytes=123_900_000, rx_tcp_packets=40000,
                             rx_tcp_bytes=60_000_000)  # fmt: skip
        row = load_row("bud-brutal", test="tcp_compete", link_window=mixed)
        row["result"]["compete"] = {"mode": "download", "bytes": 70_000_000,
                                    "goodput_steady_mbps": 46.0}  # fmt: skip
        bench.derive(row, "tcp_compete", row["scenario"])
        self.assertAlmostEqual(row["derived"]["offered_payload_mbps"], 50.0)
        self.assertAlmostEqual(row["derived"]["offered_over_declared"], 0.5)
        # Also when the direct flow took the larger part of the link.
        mixed["down"].update(rx_tcp_packets=60000, rx_tcp_bytes=90_000_000)
        self.assertAlmostEqual(bench.offered_payload_mbps(row), 50.0)


class BothDirections(unittest.TestCase):
    """tcp_bidir: a download and an upload through the same proxy."""

    # Recorded run of official Hysteria, declared 20 down and 1 up.
    WINDOW = window(6.0, down=(10710, 15297635), up=(5224, 893693))

    def row(self, **extra):
        row = load_row(
            "hy2-official-brutal", steady=19.634, test="tcp_bidir", payload=24234518,
            sc=declared(20, 1, rtt_ms=30.0, duration_s=10, warmup_s=3), link_window=self.WINDOW,
            down=link_side(rx_packets=17884, rx_bytes=25307542, fwd_packets=17884,
                           fwd_bytes=25307542, drop_queue_packets=0),
            link_final={"down": {"backlog_peak_bytes": 13080}, "up": {"backlog_peak_bytes": 8946}},
            **extra)  # fmt: skip
        row["result"]["upload"] = {
            "mode": "upload", "bytes": 954465, "bytes_total": 1217721, "goodput_mbps": 0.764,
            "goodput_steady_mbps": 0.766,
        }  # fmt: skip
        bench.derive(row, "tcp_bidir", row["scenario"])
        return row

    def test_it_is_a_bulk_test_with_a_steady_window(self):
        self.assertIn("tcp_bidir", bench.TESTS)
        self.assertIn("tcp_bidir", bench.BULK_TESTS)
        self.assertEqual(bench.run_label(scenario(), "tcp_bidir"), "15 s, steady 5-14")
        unlimited = scenario(rate_mbit=0.0, rate_up_mbit=0.0, rate_down_mbit=0.0,
                             rt_prio=None, txqueuelen=0)  # fmt: skip
        self.assertEqual(bench.link_scheduling(unlimited, "tcp_bidir"), (0, 10000))

    def test_each_direction_against_its_own_declared_rate(self):
        d = self.row()["derived"]
        self.assertEqual(d["data_direction"], "down")
        self.assertAlmostEqual(d["offered_payload_mbps"], 19.997, places=3)
        self.assertAlmostEqual(d["offered_over_declared"], 0.99985, places=5)
        # (893693 - 28 * 5224) * 8 / 6 s against the declared 1 Mbit/s. The
        # acknowledgements of the download are part of what the client sent.
        self.assertAlmostEqual(d["upload_offered_payload_mbps"], 0.9966, places=4)
        self.assertAlmostEqual(d["upload_offered_over_declared"], 0.99656, places=5)
        self.assertEqual(d["upload_steady_queue_drop_ratio"], 0.0)
        # The link counters of the data direction hold the download only;
        # the proxy worked for both transfers.
        self.assertEqual(d["payload_bytes"], 24234518)
        self.assertAlmostEqual(d["proxy_cpu_s_per_gb"], 5.24 / 0.025452239, places=2)
        self.assertAlmostEqual(d["machine_cpu_s_per_gb"], 12.3 / 0.025452239, places=2)
        # A row of one transfer has no upload figures.
        self.assertFalse([k for k in load_row("a", link_window=self.WINDOW)["derived"]
                          if k.startswith("upload_")])  # fmt: skip

    def test_digest_and_summary(self):
        row = self.row()
        digest = bench.one_line(row)
        self.assertIn("goodput 19.634 Mbit/s steady", digest)
        self.assertIn("upload alongside 0.766 Mbit/s steady, offered 0.997 Mbit/s of UDP payload "
                      "(0.9966 of declared)", digest)  # fmt: skip
        self.assertIn("; offered 19.997 Mbit/s of UDP payload (0.9999 of declared)", digest)
        text = bench.summarize_rows([row])
        self.assertIn("## TCP download and upload together through the adapter", text)
        down = cells(table_of(text, "Download: steady goodput"))
        self.assertEqual(down[2][:6], ["100", "30", "0", "100", "10 s, steady 3-9",
                                       "rate_down_mbit=20 rate_up_mbit=1"])  # fmt: skip
        self.assertEqual(down[2][-1], "19.6 n=1")
        self.assertEqual(cells(table_of(text, "Upload: steady goodput"))[2][-1], "0.766 n=1")
        self.assertEqual(
            cells(table_of(text, "Offered UDP payload over the declared rate (data direction)"))[2][-1],
            "0.9999 n=1")  # fmt: skip
        self.assertEqual(
            cells(table_of(text, "Offered UDP payload over the declared rate (upload direction)"))[2][-1],
            "0.9966 n=1")  # fmt: skip
        self.assertEqual(
            cells(table_of(text, "Largest backlog of the bottleneck queue, kB (upload direction"))[2][-1],
            "8.9 n=1")  # fmt: skip
        # Not a plain download: the row does not appear under that heading.
        self.assertNotIn("## TCP download\n", text)

    def test_a_failed_upload_fails_the_run(self):
        self.assertEqual(bench.collect_error({"load": {"bytes": 1}, "upload": {"error": "boom"}}),
                         "upload: boom")  # fmt: skip

    def test_a_stall_counts_in_whichever_direction_carries_data(self):
        # 45 ms of idle link in 15 s is over the threshold. In a plain
        # download the uplink carries acknowledgements only; here it
        # carries the upload.
        stalled_up = link_side(stall_idle_ns=45_000_000)
        self.assertEqual(bench.row_flags(self.row(up=stalled_up)), ["stall"])
        self.assertEqual(bench.row_flags(load_row("a", up=stalled_up)), [])


class Measurement(unittest.TestCase):
    """How the timed tests drive the tools and bracket the steady window,
    with the tools and the link replaced by recorders."""

    def setUp(self):
        self.started: list[list[str]] = []
        self.snapshots: list[float] = []
        self.saved = (bench.start_tool, bench.finish_tool, bench.snapshot_at, bench.time)
        self.clock = 1000.0

        def start_tool(ctx, argv):
            self.started.append(argv)
            return argv

        def finish_tool(p, name, timeout):
            return {"tool": p[0], "mode": p[p.index("--mode") + 1] if "--mode" in p else None}

        def snapshot_at(link, deadline):
            self.snapshots.append(round(deadline - 1000.0, 3))
            self.clock = max(self.clock, deadline)
            side = {"rx_packets": 100 * len(self.snapshots), "rx_bytes": 0}
            return {"uptime_ns": int((deadline - 1000.0) * 1e9), "up": dict(side), "down": dict(side)}

        def sleep(seconds):
            self.clock += seconds

        bench.start_tool, bench.finish_tool, bench.snapshot_at = start_tool, finish_tool, snapshot_at
        # Only the runner's view of the clock is replaced, not the module.
        bench.time = types.SimpleNamespace(monotonic=lambda: self.clock, sleep=sleep)

    def tearDown(self):
        bench.start_tool, bench.finish_tool, bench.snapshot_at, bench.time = self.saved

    def socks_of(self, argv):
        return argv[argv.index("--socks") + 1] if "--socks" in argv else None

    def test_bidir_uploads_through_the_same_proxy(self):
        sc = scenario(duration_s=26, warmup_s=10)
        result, win = bench.measure_tcp(None, sc, "127.0.0.1:1080", "download", object(), bidir=True)
        modes = [(a[a.index("--mode") + 1], self.socks_of(a)) for a in self.started]
        self.assertEqual(modes, [("download", "127.0.0.1:1080"), ("upload", "127.0.0.1:1080")])
        self.assertEqual(result["load"]["mode"], "download")
        self.assertEqual(result["upload"]["mode"], "upload")
        self.assertNotIn("compete", result)
        # One window for both directions: [warm-up, duration - 1).
        self.assertEqual(self.snapshots, [10.0, 25.0])
        self.assertEqual(win["seconds"], 15.0)
        self.assertEqual((win["down"]["rx_packets"], win["up"]["rx_packets"]), (100, 100))

    def test_compete_runs_a_direct_flow_and_plain_runs_one(self):
        sc = scenario()
        result, _ = bench.measure_tcp(None, sc, "127.0.0.1:1080", "download", object(), compete=True)
        self.assertEqual([self.socks_of(a) for a in self.started], ["127.0.0.1:1080", None])
        self.assertEqual(sorted(result), ["compete", "load"])
        self.started.clear()
        result, _ = bench.measure_tcp(None, sc, "127.0.0.1:1080", "upload", object())
        self.assertEqual(len(self.started), 1)
        self.assertEqual(sorted(result), ["load"])

    def test_udp_load_brackets_the_download_and_probes_inside(self):
        sc = scenario(duration_s=26, warmup_s=10)
        result, win = bench.measure_udp(None, sc, "127.0.0.1:1080", True, object())
        self.assertEqual([a[0] for a in self.started], ["load", "udp", "udp"])
        self.assertEqual(self.snapshots, [10.0, 25.0])
        self.assertEqual(win["seconds"], 15.0)
        # The probes start after the warm-up and end before the window does.
        probe = self.started[1]
        self.assertEqual(probe[probe.index("--duration") + 1], "14")
        self.assertEqual(len(result["udp"]), 2)
        self.assertEqual(result["load"]["mode"], "download")

    def test_idle_udp_has_no_window(self):
        result, win = bench.measure_udp(None, scenario(), None, False, object())
        self.assertIsNone(win)
        self.assertEqual(self.snapshots, [])
        self.assertEqual([a[0] for a in self.started], ["udp", "udp"])
        self.assertNotIn("load", result)

    def test_a_missing_snapshot_gives_no_window(self):
        first = {"uptime_ns": 5_000_000_000, "up": {"rx_packets": 1}, "down": {"rx_packets": 1}}
        later = {"uptime_ns": 9_000_000_000, "up": {"rx_packets": 3}, "down": {"rx_packets": 8}}
        self.assertIsNone(bench.window_between(first, None))
        self.assertIsNone(bench.window_between(None, later))
        self.assertIsNone(bench.window_between(later, first))
        win = bench.window_between(first, later)
        self.assertEqual((win["seconds"], win["down"]["rx_packets"]), (4.0, 7))


class Matrix(unittest.TestCase):
    def args(self, *argv):
        return bench.build_parser().parse_args(["run", "--adapters", "x", *argv])

    def test_lossy_scenarios_get_a_warm_up_in_round_trips(self):
        args = self.args("--rtt", "30,150,250", "--loss", "0,1", "--duration", "16",
                         "--warmup", "5", "--warmup-rtts", "100")  # fmt: skip
        got = {(s["rtt_ms"], s["loss_pct"]): (s["warmup_s"], s["duration_s"])
               for s in bench.build_scenarios(args)}  # fmt: skip
        self.assertEqual(got[(30.0, 0.0)], (5, 16))
        self.assertEqual(got[(250.0, 0.0)], (5, 16))
        self.assertEqual(got[(30.0, 1.0)], (5, 16))
        self.assertEqual(got[(150.0, 1.0)], (15, 26))
        self.assertEqual(got[(250.0, 1.0)], (25, 36))
        # The steady window has the same length everywhere.
        self.assertEqual({d - 1 - w for w, d in got.values()}, {10})
        # Without the option nothing changes; burst loss counts as lossy.
        plain = bench.build_scenarios(self.args("--rtt", "250", "--loss", "5"))[0]
        self.assertEqual((plain["warmup_s"], plain["duration_s"]), (3, 15))
        burst = bench.build_scenarios(
            self.args("--rtt", "150", "--outage", "5s:200ms", "--warmup-rtts", "100"))[0]  # fmt: skip
        self.assertEqual((burst["warmup_s"], burst["duration_s"]), (15, 27))
        self.assertEqual(burst["outage"], "5s:200ms")

    def test_seeds(self):
        self.assertEqual(bench.run_seed(1, 0, 1), 1_000_001)
        self.assertEqual(bench.run_seed(1, 3, 2), 1_003_002)
        seeds = {bench.run_seed(1, sc, rep) for sc in range(9) for rep in range(1, 6)}
        self.assertEqual(len(seeds), 45)

    def test_defaults_are_automatic(self):
        sc = bench.build_scenarios(self.args())[0]
        self.assertIsNone(sc["rt_prio"])
        self.assertEqual(sc["txqueuelen"], 0)


class Setup(unittest.TestCase):
    """The documented procedure (setup.sh, then matrix.sh) must be able to
    run every adapter it names."""

    def setUp(self):
        with open(HERE / "adapters.toml", "rb") as f:
            self.adapters = tomllib.load(f)["adapter"]
        self.setup = (HERE / "setup.sh").read_text()
        self.matrix = (HERE / "matrix.sh").read_text()

    def test_setup_installs_every_required_binary(self):
        installed = set(re.findall(r'install_bin\s+"[^"]+"\s+([\w-]+)', self.setup))
        installed |= set(re.findall(r'"\$BIN/([\w-]+)"', self.setup))
        if 'GOBIN="$BIN"' in self.setup:
            installed |= set(re.findall(r"/cmd/([\w-]+)@", self.setup))
        required = {b for a in self.adapters.values() for b in a.get("requires", [])}
        self.assertTrue(required, "no adapter requires anything?")
        self.assertLessEqual(required | {"linkemu", "benchtool"}, installed)
        # Every step exists and `all` runs every one of them.
        steps = set(re.findall(r"^do_(\w+)\(\)", self.setup, re.M))
        all_line = re.search(r"^\s*all\)(.*);;", self.setup, re.M).group(1)
        self.assertEqual(steps, set(re.findall(r"do_(\w+)", all_line)))

    def test_matrix_adapters_exist(self):
        default = re.search(r'ADAPTERS="\$\{ADAPTERS:-([^}]+)\}"', self.matrix).group(1)
        names = default.split(",")
        self.assertEqual(len(names), 10)
        for name in names:
            self.assertIn(name, self.adapters)
            self.assertFalse(self.adapters[name].get("placeholder"), name)
        for name in ("bud-cubic", "bud-bbr", "bud-brutal"):
            self.assertIn(name, names)

    def test_official_brutal_runs_with_hysterias_own_windows_by_default(self):
        adapter = self.adapters["hy2-official-brutal"]
        # Hysteria's defaults: 8 MB per stream, 5/2 of that per connection.
        self.assertEqual(adapter["vars"]["hy_stream_window"], str(8 << 20))
        self.assertEqual(adapter["vars"]["hy_conn_window"], str((8 << 20) * 5 // 2))
        base = {"server_ip": "10.77.0.2", "server_port": "4433", "socks_port": "1080",
                "cert": "c", "key": "k", "password": "p", "rate_up_mbit": "100",
                "rate_down_mbit": "100"}  # fmt: skip
        keys = ("initStreamReceiveWindow", "maxStreamReceiveWindow", "initConnReceiveWindow",
                "maxConnReceiveWindow")  # fmt: skip

        def windows(text: str) -> list[str]:
            section = text[text.index("\nquic:\n"):]
            return [re.search(rf"^  {key}: (\d+)$", section, re.M).group(1) for key in keys]

        files = bench.expand(adapter["files"], {**base, **adapter["vars"]})
        for name in ("server.yaml", "client.yaml"):
            self.assertEqual(windows(files[name]), ["8388608", "8388608", "20971520", "20971520"])
        # Both ends follow an override: Bud's windows for a like-for-like run.
        over = {**base, **adapter["vars"], "hy_stream_window": "16777216",
                "hy_conn_window": "134217728"}  # fmt: skip
        files = bench.expand(adapter["files"], over)
        for name in ("server.yaml", "client.yaml"):
            self.assertEqual(windows(files[name]),
                             ["16777216", "16777216", "134217728", "134217728"])  # fmt: skip

    def test_scripts_name_only_tests_and_variables_that_exist(self):
        # A misspelt --var is not an error at run time: the adapter would
        # silently run with its default.
        known = {"rate_down_mbit", "rate_up_mbit"}
        for adapter in self.adapters.values():
            known |= set(adapter.get("vars", {}))
        for script in (self.matrix, (HERE / "validate.sh").read_text()):
            for names in re.findall(r"--tests\s+([\w,]+)", script):
                for name in names.split(","):
                    self.assertIn(name, bench.TESTS)
            used = set(re.findall(r"--var\s+(\w+)=", script))
            self.assertLessEqual(used, known)
        self.assertIn("hy_stream_window", re.findall(r"--var\s+(\w+)=", self.matrix))
        self.assertIn("tcp_bidir", re.findall(r"--tests\s+([\w,]+)", self.matrix))

    def test_every_group_of_brutal_rows_exists(self):
        default = re.search(r'BRUTAL_ROWS="\$\{BRUTAL_ROWS:-([^}]+)\}"', self.matrix).group(1)
        part = self.matrix[self.matrix.index("        brutal)\n"):self.matrix.index("        burst)\n")]
        branches = re.findall(r"^ {20}(\w+)\)$", part, re.M)
        self.assertEqual(default.split(), branches)
        self.assertEqual(branches, ["exact", "bidir", "link", "outside"])

    def test_like_for_like_runs_give_hysteria_buds_windows(self):
        stream = int(re.search(r"--var hy_stream_window=(\d+)", self.matrix).group(1))
        conn = int(re.search(r"--var hy_conn_window=(\d+)", self.matrix).group(1))
        self.assertEqual((stream, conn), (16 << 20, 128 << 20))
        # The same two numbers are the defaults of the crate under test.
        config = HERE.parent.parent / "src" / "config.rs"
        found = {}
        if config.is_file():
            for name in ("stream_receive_window", "receive_window"):
                m = re.search(rf"^\s+{name}: (\d+) << 20,$", config.read_text(), re.M)
                if m:
                    found[name] = int(m.group(1)) << 20
        if len(found) != 2:
            self.skipTest("default receive windows not found in rose-bud/src/config.rs")
        self.assertEqual((stream, conn), (found["stream_receive_window"], found["receive_window"]))

    def test_check_reports_what_is_missing(self):
        ctx = argparse.Namespace(bin=Path("/nonexistent/bin"), adapters=self.adapters)
        problems = bench.check_adapters(ctx, ["bud-bbr", "direct-cubic", "nope"])
        self.assertEqual(len(problems), 3)
        self.assertIn("bud-client", problems[0])
        self.assertIn("rose", problems[0])
        self.assertIn("linkemu", problems[1])
        self.assertEqual(problems[2], "nope: unknown adapter")


if __name__ == "__main__":
    unittest.main()

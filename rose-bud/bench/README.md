# Bud benchmark harness

A reproducible way to compare proxy protocols (Bud, official Hysteria 2, Rose's
Hysteria 2 inbound, TCP-based proxying such as Snell) on one machine, under a
controlled delay, loss rate and bandwidth limit.

The machine this was built on has no `netem` qdisc and no `ip`/`tc` binaries,
so the impairment is done in userspace by a small link emulator that sits
between two network namespaces. Nothing here needs iproute2.

```
 client namespace (10.77.0.1)                      server namespace (10.77.0.2)
 ┌──────────────────────────────┐                 ┌──────────────────────────────┐
 │ benchtool load / cold / udp  │                 │ benchtool sink (TCP + UDP)   │
 │        │ SOCKS5 127.0.0.1    │                 │        ▲ local               │
 │ proxy client                 │                 │ proxy server                 │
 │        │                     │                 │        ▲                     │
 │      bb0 (TUN) ──────────────┼──▶ linkemu ─────┼──▶   bb0 (TUN)               │
 └──────────────────────────────┘   (root ns)     └──────────────────────────────┘
        loss / UDP policy → bottleneck rate + tail-drop queue → delay (per direction)
```

What the numbers can and cannot carry is spelled out under
[Reading the results](#reading-the-results) and
[Known limitations](#known-limitations). Read both before quoting a figure.

## Layout

| Path | What |
|---|---|
| `linkemu/` | Rust crate `bud-linkemu`, binary `linkemu`: the link emulator (only dependency: `libc`) |
| `tools/` | Rust crate `bud-benchtools`, binary `benchtool`: sink, load generator, cold-start and UDP probes |
| `run/ns.sh` | namespace lifecycle (create, destroy, exec, sysctls, kill everything inside) |
| `run/setup.sh` | builds/fetches all binaries into `$BENCH_HOME/bin`, creates the test certificate |
| `run/adapters.toml` | the protocols under test: how to start, wait for and stop each one |
| `run/bench.py` | scenario runner and Markdown summariser (Python standard library only) |
| `run/test_bench.py` | unit tests of the runner's logic and of the summariser (`bench.py selftest`, no root) |
| `run/validate.sh` | self-check of the harness, about 27 minutes |
| `run/matrix.sh` | the comparison matrix: default parts about two hours, optional parts on top |

Binaries, logs and results live outside the repository in `$BENCH_HOME`
(default `~/.cache/budbench`): `bin/`, `certs/`, `logs/<session>/<run>/`,
`results/*.jsonl`.

## Quick start

Everything runs as root (namespaces and TUN devices need it).

```sh
export BENCH_HOME=/somewhere/outside/the/repo
cd rose-bud/bench/run

./setup.sh                 # linkemu + benchtool, certificate, hysteria, rose, bud-client, snell-client
./bench.py list            # adapter table and which binaries are present
./bench.py selftest        # unit tests of the runner and summariser (no root needed)

# one scenario, one adapter
./bench.py run --adapters hy2-official-bbr --tests tcp_down \
    --rtt 100 --loss 1 --rate 100 --duration 20 --warmup 5

# a matrix: every combination of the comma lists, 3 repetitions each
./bench.py run --adapters direct-bbr,hy2-official-bbr,hy2-official-brutal \
    --tests tcp_down,udp_load --rtt 30,150 --loss 0,1,5 --rate 100 --reps 3 \
    --out $BENCH_HOME/results/mine.jsonl

# Markdown tables. A results file is append-only and may hold several
# sessions: name the one you mean (`run` prints it), or the summariser
# refuses to merge them.
./bench.py summarize $BENCH_HOME/results/mine.jsonl --session 20260101-120000
./validate.sh              # check the harness itself (about 27 min)
./matrix.sh                # the comparison, default parts (about 2 h)
./bench.py clean           # remove the namespaces
```

`setup.sh` accepts step names:

| Step | Installs | From |
|---|---|---|
| `tools` | `linkemu`, `benchtool` | this directory's crates, release build (`CARGO_TARGET_DIR`) |
| `cert` | `certs/cert.pem`, `key.pem` | self-signed, for the QUIC-based adapters |
| `hysteria` | `hysteria` | official release, pinned to `BENCH_HYSTERIA_VERSION` (default `v2.14.0`, the release the harness was validated with; `latest` follows upstream) |
| `rose` | `rose` | `rose-server` of this tree, release build (`BENCH_ROSE_TARGET_DIR`) |
| `bud` | `bud-client` | `rose-bud` of this tree, release build (`BENCH_BUD_TARGET_DIR`, default: the `rose` target directory) |
| `snell` | `snell-client` | opensnell at `BENCH_OPENSNELL_VERSION`, built with Go |

`rose` and `bud` are ordinary `cargo build`s of the working tree, so they are
rebuilt whenever the sources changed: re-run `./setup.sh rose bud` before a
measurement. `rose-bud` has no release profile of its own, so `bud-client` is
built with the profile of `rose-server` (thin LTO, one codegen unit,
`panic = abort`) passed through `CARGO_PROFILE_RELEASE_*`; otherwise the two
ends of a Bud tunnel would be optimised differently and the CPU figures
skewed. `bin/BUILD_INFO` records what each binary was built from, and every
result row carries a fingerprint of the binaries its adapter ran (see
`adapter_version`), because a development build reports the same version
number before and after a change.

## How a run works

One run is one (scenario, test, adapter, repetition). For each run
`bench.py`:

1. makes sure both namespaces exist (`ns.sh up`), kills anything left inside,
   and sets the kernel TCP congestion control of both namespaces;
2. starts `linkemu` with the scenario's impairment and waits for its ready file;
3. starts `benchtool sink` in the server namespace;
4. writes the adapter's config files, starts its server (server namespace)
   and client (client namespace), waiting for each readiness check;
5. snapshots link counters (SIGUSR1), process CPU times and the namespaces'
   UDP socket drop counters;
6. runs the measurement tool in the client namespace; for a timed transfer
   (the `tcp_*` tests and the download of `udp_load`) it also snapshots the
   link counters at both edges of the steady window;
7. snapshots again and computes the differences;
8. stops client, server, sink and emulator (SIGTERM, then SIGKILL), checks that
   no process is left in either namespace (`leaked_pids` in the row, anything
   found is killed), and appends one JSON line to the results file.

Before step 1 the runner idles for `--pause` seconds (0.5 by default) and
records how busy the machine was meanwhile (`host_busy_before`): nothing of
the harness runs then, so it measures other work on the machine.

Adapters are interleaved inside each repetition, so slow drift of the machine
affects all of them alike. The link's random seed is
`--seed * 1000000 + scenario index * 1000 + rep`: every scenario of an
invocation and every repetition has its own sequence, and all adapters share
it within a (scenario, repetition). The generator is consumed per packet, so
"the same sequence" means the same loss decision for the *n*-th packet, not
the same loss instants in time.

## The link emulator

`linkemu` creates one TUN interface (`bb0`) in each namespace with an address
on a /30, brings it and loopback up (plain `ioctl`s), and forwards IP packets
between the two descriptors with one thread per direction. Direction `up` is
client to server, `down` is server to client. Per direction, in this order:

1. **Path MTU**: packets larger than `mtu=` are dropped silently (no ICMP).
   The interface MTU is `--mtu` (default 1500) and is what the kernel
   enforces locally; a smaller `mtu=` in a spec models a black-hole hop.
2. **UDP policy** (optional): `udp-rate=` polices UDP only (token bucket, no
   queue), `udp-block=true` drops all UDP. Models networks that throttle UDP.
3. **Loss**: independent `loss=`, plus optionally
   - a Gilbert-Elliott burst model `ge=p:r[:lossBad[:lossGood]]` (per-packet
     transition probabilities; stationary loss
     `(p·lossBad + r·lossGood)/(p + r)`, mean burst `1/r` packets). The chain
     is clocked by packets, so a burst has no fixed length in time: with
     `ge=1%:25%` it lasts 0.5 ms for a sender at 8000 packets/s and 47 ms for
     one that has collapsed to 85 packets/s, and each direction runs its own
     chain. At 100 Mbit/s it is hardly different from independent loss;
   - time-correlated loss, `fade=<good>:<bad>[:lossBad[:lossGood]]`: good and
     bad periods with exponentially distributed lengths of the given means
     (`fade=1980ms:20ms` loses 1 % of the time in 20 ms fades), or
     `outage=<period>:<duration>`: everything is dropped for `<duration>` at
     the end of every `<period>` (`outage=5s:200ms`). The schedule depends on
     time only, and both directions share it (same origin, same seed), so a
     fade takes out data and acknowledgements at the same instants, as a
     route flap or a radio fade does. One of `fade`/`outage` per direction.

   With `order=queue-first` a packet meets the fade when it leaves the
   bottleneck, not when it joined the queue.
4. **Bottleneck**: a serial link of `rate=` bits per second of IP bytes with a
   finite tail-drop queue. Implemented as a virtual clock, so there is no
   burst allowance: packets leave exactly `len·8/rate` apart.
5. **Delay**: fixed `delay=` plus optional uniform `jitter=`. Jitter does not
   reorder unless `reorder=true`.

Choices that affect results, all recorded in every result row:

- **Queue size.** Default `queue=100ms`: bytes the link drains in 100 ms
  (1.25 MB at 100 Mbit/s), never less than two MTUs. It can also be given in
  bytes (`256kb`) or packets (`200p`). Loss-based congestion control and
  latency under load depend strongly on it.
- **Loss before the queue** (`order=loss-first`, default): lost packets do not
  use bottleneck capacity, as on a lossy long-haul path followed by a
  rate-limited access link. A sender that compensates for loss (Brutal) can
  then fill the whole link. `order=queue-first` puts the loss after the
  bottleneck, so lost packets have consumed capacity and goodput is capped at
  `rate·(1 − loss)`.
- **Delay is per direction.** RTT = up delay + down delay; the runner splits
  `--rtt` evenly unless `--delay-up` is given.
- **Loss is per direction too.** `--loss 1` means 1 % on data packets and 1 %
  on acknowledgements; a UDP echo round trip then loses 1 − 0.99² = 1.99 %.
- **Rates count IP bytes.** There is no Ethernet framing. A TCP flow with
  timestamps therefore tops out at 1448/1500 = 96.5 % of the rate as goodput.

Other properties:

- The TUN devices are opened without a virtio-net header, so the kernel
  segments TSO and UDP GSO before the device and every `read` returns one
  packet of at most the MTU (verified, see Validation).
- Monotonic clock throughout. A forwarding thread sleeps in `ppoll` until
  `--spin-us` (default 30 µs) before the next deadline, then busy-waits.
- `--rt-prio N` runs the forwarding threads as `SCHED_FIFO` so that busy proxy
  processes cannot delay the link. `bench.py` uses priority 10, except for
  bulk data over an unlimited link (`--rate 0`): there the threads are
  CPU-bound, and this kernel deschedules a CPU-bound real-time thread once
  per second for up to about 50 ms, which is 13000 to 18000 packets at the
  rates such a run reaches. Those runs use normal scheduling and a
  10000-packet TUN queue (`--txqueuelen`, otherwise the kernel's 1000). That
  reduces drops at the TUN queue; it does not remove them, so such rows are
  marked (`!tun`) rather than trusted.
- **Stalls are counted.** Whenever a forwarding thread did not run for more
  than 1 ms although it had work or a deadline (hypervisor pause, a slow
  system call), the emulator counts the stall (`stall_count`,
  `stall_sum_ns`, `stall_max_ns`, and `stall_long_count` for those above
  `--long-stall-ms`, 20 by default). Packets that arrived during a stall are
  stamped when the thread reads them, so if the bottleneck had run dry
  meanwhile the model treats it as idle although packets were waiting:
  `stall_idle_ns` adds up that time. It is an upper bound on the link time a
  stall took from the sender. A sender that keeps the queue full loses
  nothing (the counter stays 0); one that paces at the link rate with a short
  queue can lose up to that much. The emulator does not back-date arrivals;
  it reports, and the runner marks the row (`!stall`).
- `--seed` makes loss and jitter reproducible.
- On SIGUSR1 and on exit it writes JSON counters per direction: packets and
  bytes received (also split TCP/UDP), forwarded, dropped by loss, queue
  overflow, MTU and UDP policy; the largest packet seen; the peak queue
  backlog; a histogram of how late packets left relative to their deadline;
  the stall counters; and the kernel's interface counters, including
  `tun_in_tx_dropped`, the packets the kernel dropped because the emulator
  did not read fast enough.

Run `linkemu --help` for the full syntax. It can be used on its own:

```sh
./ns.sh up
$BENCH_HOME/bin/linkemu --ns-a /run/budbench/ns-client --ns-b /run/budbench/ns-server \
    --both rate=100mbit,delay=50ms,queue=100ms --down loss=1% --seed 7 &
./ns.sh exec server $BENCH_HOME/bin/benchtool sink &
./ns.sh exec client $BENCH_HOME/bin/benchtool load --mode download --target 10.77.0.2:9000
```

## Namespaces and sysctls

`ns.sh up` creates two persistent namespaces as bind mounts
(`unshare --net=/run/budbench/ns-client`), so they need no holder process and
are entered with `nsenter --net=<file>`. What is and is not per namespace on
this kernel (6.18):

| Setting | Scope | What `ns.sh` does |
|---|---|---|
| `net.ipv4.tcp_congestion_control` | per namespace | set per run from the adapter's `tcp_cc` |
| `net.ipv4.tcp_allowed_congestion_control` | global | set to all available algorithms; a non-initial namespace may only select allowed ones (otherwise `EPERM`) |
| `net.ipv4.tcp_rmem`, `tcp_wmem` | per namespace | raised to 64 MiB maximum |
| `net.ipv4.tcp_slow_start_after_idle`, `tcp_no_metrics_save` | per namespace | 0 and 1, so runs do not inherit state |
| `net.core.rmem_max`, `wmem_max` | global (read-only inside a namespace) | raised to 8 MiB in the initial namespace if lower |

The global ones are machine-wide changes: they widen what a namespace may
select and raise the ceiling a socket may request, and are not reverted by
`ns.sh down`. BBR has to be available in the kernel (`tcp_bbr` built in or
loaded) for the `*-bbr` kernel-TCP adapters.

## Measurement tools

`benchtool` prints one JSON object per invocation.

- `sink`: TCP server on port 9000 and UDP echo on port 9001. A 24-byte request
  header selects *send N bytes*, *send for T ms*, *receive and discard*
  (keeping a per-second record under a client-chosen id) or *query that
  record*.
- `load --mode download|upload`: one or more TCP streams for a fixed time
  window, directly or through SOCKS5. Goodput is measured at the receiver:
  by the tool for downloads, by the sink (queried over a direct connection)
  for uploads. Only bytes that arrive inside the window count; whatever is
  still buffered in a proxy when the window closes is abandoned. In both
  directions the window starts when the tool starts to connect, so the first
  second holds the connection and proxy-session set-up (for uploads the tool
  tells the sink how long the set-up took and the sink's per-second record
  starts that much earlier; the request's own travel time, at most one path
  delay, is the remaining offset).
  - `goodput_mbps`: bytes in the window / duration, start-up included.
  - `goodput_steady_mbps`: seconds `[warmup, duration − 1)` only. A fixed
    window: whether it is steady is what the next two fields say.
  - `ramp_s`: the second in which the transfer first reached 90 % of its
    final rate (the median of the second half of the steady window).
    "First reached", so that isolated slow seconds of a converged flow under
    loss do not count as ramp-up; a flow that is uniformly slow reports 0.
  - `steady_converged`: `ramp_s <= warmup`. When false, the steady figure
    still contains ramp-up and understates the converged rate.
  - `goodput_tail_mbps`: the last third of the steady window.
  - `series_mbps`: per-second series.
- `cold`: time from starting the connect (to the SOCKS5 port, or directly) to
  the first response byte of a 64-byte exchange, then the same on a second
  connection. The runner starts a fresh proxy client for every sample, so
  with a lazily connecting client the first exchange includes the proxy's own
  handshake. Reported as median/p90 over the samples and in round trips.
- `udp`: fixed-size probes at a fixed rate to the echo server, directly or
  through SOCKS5 UDP ASSOCIATE; loss, min/mean/p50/p90/p99/max round trip,
  duplicates, reordering and a per-second series. The first 5 probes are
  excluded from the statistics (session set-up).
- `wait-tcp`: readiness helper.

Tests offered by the runner (`--tests`):

| Test | What it runs | Main numbers |
|---|---|---|
| `tcp_down` | download for `--duration` s | steady and overall goodput, time to 90 %, tail-drop share, proxy and machine CPU s/GB |
| `tcp_up` | upload for `--duration` s | same, measured at the sink |
| `tcp_compete` | a download through the adapter and a direct kernel-TCP download, started together over the same bottleneck | both goodputs, the proxied flow's share |
| `tcp_bidir` | a download and an upload through the adapter, started together | both goodputs, and per direction what the sender offered against its declared rate |
| `cold` | `--cold-n` cold starts | first/second exchange ms and RTT multiples |
| `udp` | 100- and 1200-byte probes at 50 pps on an idle link | loss, p50/p99, wire overhead per probe |
| `udp_load` | the same probes during a download through the same path | loss, p50/p99, the download's goodput |
| `overhead` | fixed 20 MB download run to completion | exact wire bytes per payload byte and per packet |

The competing flow of `tcp_compete` uses the namespaces' kernel congestion
control: the adapter's `tcp_cc` (`cubic` for every adapter that is not
itself kernel TCP), or `--tcp-cc`, which for the kernel-TCP adapters
(`direct-*`, `rose-snell-*`) also changes the tunnel.

`tcp_bidir` loads both directions of one tunnel at once. Each sender's
acknowledgements then travel next to the other sender's data, so a sender
that holds acknowledgements back while it paces its own data, or one that
sends them on top of its rate, shows here and in no one-way test: as a
download below its rate, or as an upload direction above it. The row's data
direction is the download; the upload's figures are reported next to it
(`result.upload`, `derived.upload_*`). Give the two directions different
declared rates with `--var rate_down_mbit=20 --var rate_up_mbit=1`; with
`--var rate_down_mbit=0` the Brutal adapters declare no download rate and
their servers fall back to BBR, which puts a sender that is not Brutal next
to a paced upload.

`--warmup-rtts N` lengthens the warm-up of lossy scenarios (random, burst or
time-correlated loss) to at least N round trips and the run by the same
amount, so the steady window keeps its length. Kernel BBR under 2 % random
loss needed about 80 round trips to reach the link rate in the recorded
runs; `matrix.sh` and `validate.sh` use 100.

CPU accounting, two figures:

- `proxy_cpu_s_per_gb`: user + system time of the adapter's server and
  client processes (and their children) from `/proc/<pid>/stat`, over the
  measurement only, per GB of payload. This is user-space proxy cost, not
  the cost of the whole path. Kernel transport work runs in whatever context
  the kernel happens to be in: packets enter a namespace through the
  emulator's `write()` on the TUN descriptor, and for the kernel-TCP adapters
  that includes acknowledgement processing and the transmission it clocks
  out, which is charged to the emulator. For the QUIC adapters the whole
  transport (acknowledgements, loss recovery, crypto, pacing) is proxy user
  time. The column therefore favours TCP-based adapters. The Snell figure is
  mostly the third-party opensnell client (Go), not Rose's Snell inbound.
- `machine_cpu_s_per_gb`: busy time of the whole machine during the run per
  GB of payload: proxy, kernel, emulator, sink, load tool, and whatever else
  ran. It is on the same footing for every adapter; the `direct-*` adapters
  give the cost of harness and kernel alone, and the difference to them is
  what a proxy adds.

Each row also has `server_user_s` and `client_user_s`: of the server's and the
client's CPU time, the part spent outside system calls.

**One core for the server.** `--server-cores 0` confines the proxy server to
the given CPUs (`taskset -c`); run the harness itself on the others
(`taskset -c 1-3 ./bench.py run ... --server-cores 0`) and the emulator, the
client, the sink and the load tool leave that core to the server. The
server's share of a core is then `cpu.server_s` over the length of the run,
and its cost per GB says what one core carries. Packets still enter the
server's namespace in the emulator's context, so the kernel's receive work
for them is not on the server's core: a machine with one core in all does
that work there too.

Both depend several-fold on the rate a run reached (see Known limitations),
so the summary prints them only for link-limited runs (`cpu_comparable`:
steady goodput at least 90 % of the link rate and no drops at the emulator's
TUN queue) and each row of the table is one rate. The row also has the
emulator's, the sink's and the tools' CPU time, the fraction of the whole
machine that was busy (`host_busy_frac`) and the part of it that was not the
run's own processes (`other_busy_frac`).

## Result rows

Each line of a results file is one run:

```
ts, session, run_id, tag, adapter, adapter_version, test, rep, ok, error, logs
scenario        every parameter: rtt_ms, delay_up/down_ms, loss_up/down_pct,
                rate_up/down_mbit, queue_ms, mtu, path_mtu, jitter_ms, ge, fade,
                outage, order, seed, duration_s, warmup_s, streams, udp_pps,
                udp_sizes, tcp_cc, rt_prio, txqueuelen (as used), adapter_vars, ...
linkemu_args    the exact emulator command line
result          the tools' JSON (load / compete / upload / udp[] / cold /
                overhead)
derived         payload_bytes, wire_bytes_*, sent_bytes_per_payload_byte,
                queue_drop_ratio, oversending, link_utilisation,
                above_link_ceiling, link_steady_wire_mbps,
                offered_payload_mbps, offered_over_declared,
                steady_queue_drop_ratio (and upload_* of the three for
                tcp_bidir), proxy_cpu_s_per_gb, machine_cpu_s_per_gb,
                cpu_comparable, tun_drops, stall_idle_frac, stall_long_count,
                link_clean, compete_share, *_rtts, overhead figures
cpu             server_s, client_s, linkemu_s, sink_s, tools_s, host_busy_frac,
                host_busy_s, other_busy_frac
link            counter differences of both directions over the measurement
link_window     the same over the steady window of a timed transfer (tcp_*,
                udp_load), and its exact length in seconds
link_final      queue limit, largest packet, lateness histogram, TUN drops,
                stall counters, the emulator's scheduling (rt_prio, txqueuelen)
udp_socket_drops   per namespace: datagrams dropped at full socket buffers
tcp_cc, leaked_pids, stale_pids_before, loadavg_before, host_busy_before, elapsed_s
```

`adapter_version` is what the adapter's version command reports plus the
first 8 hex digits of the SHA-256 of each binary it runs, for example
`0.1.0 (rose 8cde81ea, bud-client 1854e008)`.

## Reading the results

`bench.py summarize FILE... [--session S] [--tag T] [--pool]` turns rows into
Markdown tables: one table per metric, one row per scenario, one column per
adapter. It is written so that a table cannot be read for more than it says.

**The row is the whole scenario.** Rate, RTT, loss per direction, queue, the
length of each run with the seconds that count as steady (or the number of
cold-start samples, the probe rate, the transfer size), and an `extra`
column with everything that differs from the defaults: `queue-first`,
`fade=`/`outage=`/`ge=`, `streams=`, `tcp_cc=`, and every `--var` (for
example `rate_down_mbit=100` on a 50 Mbit/s row is a Brutal sender told
twice the real rate). Runs of different length are different rows.

**A cell is `median [min-max] n=K`** over the K repetitions that produced
the figure. With K = 2 the median is the mean of the two. Then, as needed:

- `(F/N failed)`: F of N runs ended with an error. Failed runs are never
  averaged in, and a transfer whose tunnel died half-way is a failure, not a
  low goodput. An adapter whose every run failed keeps its column, as
  `- (N/N failed)`. The list of failed runs at the end names each one's
  scenario and error.
- `(X excluded)`: X runs were left out of that table for the reason in its
  title (CPU per GB of a run that was not link-limited; wire overhead of a
  run with drops).
- `not run`: the adapter was not run in that scenario. `-`: it was, but no
  run produced that figure.
- `!flag(k/K)`: k of the K repetitions carry a warning:

| Flag | Meaning | Threshold |
|---|---|---|
| `!busy` | other work on the machine competed with the run | more than 10 % of all cores busy during the idle pause just before the run, or more than 15 % busy during it beyond the run's own processes |
| `!stall` | the emulator did not model the link faithfully | stalls idled the bottleneck in the data direction for more than 0.2 % of the run, or a single stall of a forwarding thread exceeded 20 ms |
| `!tun` | the kernel dropped packets at the emulator's TUN queue: loss the scenario did not ask for | any |
| `!ramp` | the steady window still contains ramp-up | `steady_converged` is false |
| `!ceil` | steady goodput above what the link can carry: the window counted bytes that crossed the link before it began | above 96.6 % of the link rate (1448/1500 is the best possible) |
| `!oversend` | the sender offers far more than the link carries | more than 10 % of its packets tail-dropped at the bottleneck |

  The same flags appear in upper case in the runner's progress lines (`HOST
  BUSY`, `LINK STALLED`, `TUN DROPS`, `NOT CONVERGED`, `ABOVE LINK CEILING`,
  `OVERSENDING`). Rows written by an older runner lack the fields behind
  `!busy` and `!stall`; for them the flags are absent, not known to be false.
  The other four are recomputed from the raw row.

**Goodput never stands alone.** Directly under the steady-goodput table come
the share of the sender's packets that the bottleneck tail-dropped and the
bytes it put on the link per payload byte. One flow on an otherwise empty
link with a deep queue is not penalised for ignoring the bottleneck: in the
recorded runs a sender with 90 Mbit/s of goodput on a 100 Mbit/s link had put
178 Mbit/s on it and lost 48 % of its packets at the queue. In deployment
that sender shares the link. Then: time to 90 % of the final rate (start-up
as its own metric, so that a slow start is neither hidden in nor mistaken
for the steady figure), goodput over the last third of the window, overall
goodput, and the wire rate the bottleneck delivered during the steady window
(bounded by the link rate: it shows how full the link was, and it is not
goodput, since headers, retransmissions and duplicates are in it).

**The sender's rate is read at the link's entrance.** Goodput is counted
behind the bottleneck and in bytes of the proxied connection, so it cannot
say whether a sender that was told a rate holds it. For every row with a
steady window the summary therefore also prints, for the data direction:

- *Offered UDP payload* (`offered_payload_mbps`): the UDP packets the
  emulator received from the sender during the steady window, before loss
  and queue, less 28 bytes of IPv4 and UDP header each, per second of the
  window. This is the quantity Brutal's rate is defined in. It is absent
  for a tunnel that is not carried by UDP, and the direct flow of
  `tcp_compete` is not part of it.
- *Offered over declared* (`offered_over_declared`): the same divided by the
  rate the Brutal adapters were told for that direction, which is the
  bottleneck rate unless the row's `extra` column carries
  `rate_down_mbit=`/`rate_up_mbit=`. An exact Brutal sender reads 1.0000
  without loss and `1 / (1 - loss)` where it makes up for random loss
  (1.0101 at 1 %, 1.0526 at 5 %), provided nothing else holds it back: with
  the declared rate at or above what the path carries, flow control can
  (see the receive windows under Known limitations), and so can an
  application that does not deliver. For adapters that declare no rate the
  column only relates what they offered to the same number. The window
  resolves about one packet in all it saw: 0.06 % at 2 Mbit/s and 10 s.
- *Tail drops during the steady window* (`steady_queue_drop_ratio`): the
  share the queue dropped of what the sender offered in the window. The
  table under the goodput covers the whole run, start-up included, where
  most senders overshoot once; this one says what the sender does once it
  has settled.
- *Largest backlog of the bottleneck queue*, in kB
  (`link_final.<direction>.backlog_peak_bytes`): how far the queue ever
  filled, over the life of the run's emulator. A sender that paces below
  the link rate fills it no further than its own bursts (official Hysteria
  in recorded runs: 13 kB declared 2 Mbit/s, 60 to 72 kB declared 96, on a
  100 Mbit/s link).

`tcp_bidir` prints the four for the upload direction as well.

**Precision is stated.** A throughput table whose cells rest on fewer than 3
repetitions or a steady window under 30 s says so. Goodput is counted where
the application receives it, in one-second bins. A reliable stream releases
data in bursts after a retransmission, and a burst can straddle either edge
of the window; a BBR ProbeRTT dip (every 10 s) more or less moves a short
window too. Both effects go in both directions and also occur at 0 % random
loss wherever a sender overshoots the tail-drop queue. Single runs of the
same cell on the development machine differed by about 2 Mbit/s (Brutal
download, 9 to 14 s windows), 5 (Brutal upload) and up to 10 (kernel BBR at
2 % loss) at 100 Mbit/s. Differences below that from such cells do not rank
adapters; `PARTS=precision ./matrix.sh` (5 repetitions, 30 s windows) is the
tool for telling like from like, and like means Brutal with Brutal and BBR
with BBR.

**Sessions and builds are not mixed.** A results file is append-only. If a
cell would combine runs of different sessions or of different
`adapter_version`s (which includes the binary fingerprint), `summarize`
stops with an error that names them; choose with `--session`, or pass
`--pool` to merge knowingly (the summary then says so and lists every
version). Runs of one session under different tags do share a row.

## Adapters

`run/adapters.toml` is the table of protocols under test; its header documents
every key. An adapter is a pair of commands plus readiness checks:

```toml
[adapter.hy2-official-bbr]
requires = ["hysteria"]              # binaries expected in $BENCH_HOME/bin
lazy = true                          # client connects on first request (needed for `cold`)
socks = "127.0.0.1:${socks_port}"    # the client's SOCKS5 inbound

[adapter.hy2-official-bbr.files]     # written into the run's work directory
"server.yaml" = """ ... ${server_ip}:${server_port} ... ${cert} ... """
"client.yaml" = """ ... """

[adapter.hy2-official-bbr.server]
cmd = ["${bin}/hysteria", "server", "-c", "${work}/server.yaml"]
ready = "udp:${server_port}"         # also tcp:HOST:PORT, log:REGEX, sleep:SECONDS

[adapter.hy2-official-bbr.client]
cmd = ["${bin}/hysteria", "client", "-c", "${work}/client.yaml"]
ready = "tcp:127.0.0.1:${socks_port}"
```

Implemented:

| Adapter | Server | Client | Notes |
|---|---|---|---|
| `direct-cubic`, `direct-bbr` | none | none | kernel TCP end to end; the ceiling for any TCP-based proxy on this leg |
| `hy2-official-bbr` | official Hysteria 2 | official Hysteria 2 | no bandwidth declared, so both sides use BBR |
| `hy2-official-brutal` | official Hysteria 2 | official Hysteria 2 | client declares `${rate_up_mbit}`/`${rate_down_mbit}` = the emulated bottleneck; QUIC receive windows on both ends from `${hy_stream_window}`/`${hy_conn_window}`, by default Hysteria's own 8 MB and 20 MB |
| `rose-hy2` | `rose` with a `hysteria2` inbound | official Hysteria 2 | quinn's default congestion control |
| `rose-snell-cubic`, `rose-snell-bbr` | `rose` with a `snell` v5 inbound | opensnell `snell-client` | kernel TCP carries the tunnel; TCP tests only (`udp = false`) |
| `bud-cubic`, `bud-bbr`, `bud-brutal` | `rose` with a `bud` inbound | `bud-client` (SOCKS5: TCP CONNECT and UDP ASSOCIATE) | one adapter per congestion control, set on both sides; lazy client (its first request opens the tunnel and rides in the first datagram); `bud-brutal` declares `${rate_up_mbit}`/`${rate_down_mbit}` = the emulated bottleneck |

Template variables can be overridden per invocation with
`--var NAME=VALUE`, for example `--var fast_open=true` for the Hysteria
client, `--var snell_reuse=true` for the Snell client,
`--var bud_extra=--fast-open` (or `--no-zero-rtt`) for `bud-client`, and
`--var rate_down_mbit=50 --var rate_up_mbit=50` to make the Brutal adapters
declare a rate other than the bottleneck, and
`--var hy_stream_window=16777216 --var hy_conn_window=134217728` to run
`hy2-official-brutal` with Bud's receive windows instead of its own.
Overrides are part of the scenario and show in the `extra` column of every
table, for every adapter of the invocation whether it uses the variable or
not: run an override that concerns one adapter with that adapter alone, or
its neighbours' runs land in a row of their own as well. A misspelt name is
not an error (the adapter runs with its default), so check the generated
files in the run's log directory when adding one.

Notes on the Bud adapters:

- `bud-bbr` is Bud's own BBR (`rose-bud/src/bbr.rs`), not the one that comes
  with quinn. In the recorded runs 0.0 to 1.6 % of its packets were
  tail-dropped on a 100 Mbit/s bottleneck (`RESULTS.md`). It is still not
  Hysteria's BBR: quote the drop column next to its goodput.
- `bud-brutal` paces its rate as Hysteria's Brutal does (section 17 of
  `rose-bud/PROTOCOL.md` lists what remains different);
  `hy2-official-brutal` is its like-for-like counterpart, not
  `hy2-official-bbr`.
- The key pair in `adapters.toml` is test material for the emulated link.

### Adding an adapter

Add an `[adapter.NAME]` table (the header of `adapters.toml` documents every
key) and, if it needs a new binary, a step in `setup.sh` that installs it
into `$BENCH_HOME/bin`; `bench.py selftest` fails when an adapter requires a
binary that no step installs. The client must expose SOCKS5 with TCP CONNECT
(and UDP ASSOCIATE, or set `udp = false`) on `127.0.0.1:${socks_port}`.
Decide `lazy`: the cold-start test restarts the client for every sample and
measures from the first SOCKS5 CONNECT, which is only a cold start if the
client opens its tunnel on the first request; with `lazy = false` the `cold`
test refuses to run. `placeholder = true` marks an adapter that cannot run
yet; `bench.py check` and `matrix.sh` reject it. Check a new adapter with

```sh
./bench.py check --adapters NAME
./bench.py run --adapters NAME --tests tcp_down,tcp_up,tcp_bidir,cold,udp,udp_load,overhead --duration 10
```

## The matrix

`matrix.sh [OUTPUT.jsonl]` runs named parts (`PARTS`), all into one session,
and writes the summary next to the results file. It first runs
`bench.py check` and stops if any adapter cannot run, so a missing binary
cannot silently yield a summary without that adapter.

Default parts, about 2 h 05 min for the ten default adapters with `REPS=2`
(budgeted at 4.5 s of overhead per run; short runs on the development
machine needed about 1.6 s, so expect somewhat less):

| Part | Scenarios | Test | Run | Repetitions | Budget |
|---|---|---|---|---|---|
| `throughput` | 100 Mbit/s; RTT 30, 150, 250 ms; loss 0, 1, 5 % | `tcp_down` | 10 s steady window after a warm-up of 5 s, or of 100 round trips on lossy rows (5, 15, 25 s) | `REPS` | 82 min |
| `cpu` | 300 Mbit/s, RTT 30 ms, no loss | `tcp_down` | 16 s, warm-up 5 | `REPS` | 7 min |
| `upload` | 100 Mbit/s, RTT 150 ms, loss 0, 1 % | `tcp_up` | as `throughput` | `EXTRA_REPS` | 9 min |
| `cold` | unlimited, RTT 30, 150, 250 ms | `cold` | 6 fresh clients | 1 | 9 min |
| `udp` | 100 Mbit/s; idle: RTT 150 ms, loss 0, 1 %; under load: RTT 30, 150 ms, loss 0, 1 % | `udp`, `udp_load` | idle 10 s; under load 10 s of probes after the warm-up | 1 | 16 min |
| `overhead` | 50 Mbit/s, 5 s queue, RTT 20 ms | `overhead` | 20 MB | 1 | 2 min |

CPU per GB at 100 Mbit/s comes from the `throughput` rows at RTT 30 ms
without loss; the `cpu` part adds a second link-limited rate. The summary
excludes runs that did not fill the link from the CPU tables.

Optional parts (`PARTS="... brutal burst compete ceiling precision"`, or run
them later into the same session with `SESSION=<name> PARTS=... ./matrix.sh
<same file>`; the summary is rebuilt from the whole session):

| Part | What it adds | Budget (`EXTRA_REPS=1`) |
|---|---|---|
| `brutal` | the rate-based senders looked at as such, in four groups of rows (below) | 65 min |
| `burst` | time-correlated loss for all adapters: 1 % of the time as 20 ms fades, and a 200 ms outage every 5 s (20 s steady window = four periods) | 14 min |
| `compete` | `tcp_compete` for all adapters, against kernel CUBIC and against kernel BBR | 12 min |
| `ceiling` | unlimited link: what each adapter pushes on this machine (not a clean CPU ceiling, see Known limitations) | 4 min |
| `precision` | the four rate-based proxy adapters at RTT 100 ms, loss 0 and 2 %, 30 s windows, 5 repetitions | 29 min |

The `brutal` part runs on a 100 Mbit/s link with a 100 ms queue unless a
row says otherwise, 26 s per run with a 15 s steady window, and is read
mostly from the "offered over declared", steady-window tail-drop and backlog
tables. `BRUTAL_ROWS` selects groups (default: all four):

| Group | Rows | Adapters | Budget |
|---|---|---|---|
| `exact` | declared below the link, where only the sender limits the rate: `tcp_down` declared 2 and 10 (RTT 30, 150 ms), 20 (RTT 4 ms), 96 (RTT 30, 150, 250 ms); `tcp_up` and `udp_load` declared 96 (RTT 150 ms); `tcp_down` declared 50 with 1 and 5 % loss (RTT 30 ms) | the two Brutal adapters | 12 min |
| `bidir` | `tcp_bidir` declared 20 down and 1 up (RTT 4, 30 ms); declared 2 up and no download rate, so the server sends with BBR (RTT 30 ms) | the two Brutal adapters | 3 min |
| `link` | declared = link, RTT 30 and 150 ms: `tcp_down` with loss 0, 1, 5 %, `udp_load` with loss 0, 1 % | the two Brutal adapters, and official Hysteria once more with Bud's receive windows | 16 min |
| `outside` | Brutal outside its best case, as `tcp_down` and `udp_load` at RTT 150 ms: declared 100 on a 50 Mbit/s path (loss 0, 1 %), declared 50 on a 100 Mbit/s path, loss after the bottleneck (`queue-first`, 1 and 5 %), a 10 ms queue | the two Brutal and the two BBR proxy adapters, and official Hysteria once more with Bud's receive windows | 34 min |

Official Hysteria appears twice in `link` and `outside` because, with the
declared rate at or above what the path carries, its receive windows decide
how much it offers (see Known limitations). The runs with Bud's windows
form rows of their own, marked `hy_conn_window=134217728
hy_stream_window=16777216` in the `extra` column; compare `bud-brutal` with
those, and read the row with Hysteria's defaults as what a stock
installation does. CPU per GB of the two Brutal adapters at 100 Mbit/s
comes from the `link` row at RTT 30 ms without loss; rows that did not fill
the link are left out of the CPU tables, their `proxy_cpu_s_per_gb` is in
the raw row.

To judge a change to Bud's Brutal, run the part once per build, each build
in its own `$BENCH_HOME`, with three repetitions and nothing else on the
machine:

```sh
ADAPTERS=hy2-official-brutal,bud-brutal EXTRA_REPS=3 PARTS="brutal ceiling" ./matrix.sh
```

(about 2 h 40 min: without the BBR adapters `outside` is 20 min per
repetition.) Rows with the declared rate below the link leave the link idle
by design, so a `!stall` flag there says little.

Compared with the first version of the matrix (eight adapters, 107 min), the
default was re-cut to stay near two hours with ten adapters and RTT-scaled
warm-ups: the steady window of `throughput` and `upload` went from 14 s to
10 s (one ProbeRTT period; lossy rows gained 10 to 20 s of warm-up instead),
`upload` from `REPS` to one repetition, `cold` from 10 to 6 samples per
run, idle `udp` from four 20 s scenarios to two 10 s ones, `udp_load` from
15 s to 10 s of probes, and the unlimited-rate run moved out of the default
(`ceiling`) in favour of a link-limited 300 Mbit/s `cpu` row.

## Validation

Measured on the development machine with `run/validate.sh` (4 vCPUs,
Intel Xeon 2.1 GHz, Firecracker guest, Linux 6.18; other build jobs were
running on the same machine at the time, load average 0.3 to 3.2). Hysteria is
the official v2.14.0 release (quic-go v0.65.1 fork), `rose` is 0.1.0 from this
tree, the Snell client is opensnell at commit 49a61f2. One run per cell unless
stated. Re-run `validate.sh` on your machine and compare.

All 73 runs finished without error, with 0 leaked processes, and the largest
packet the emulator ever read was 1500 bytes.

**Status of these figures.** They were recorded with the first version of
the harness and have not been re-measured since. What changed afterwards,
and what it means for the tables below:

- They predate the Bud adapters: there is no Bud column. `validate.sh` now
  runs `bud-cubic`, `bud-bbr` and `bud-brutal` in its adapter pass.
- Lossy runs had a fixed 5 s warm-up. For kernel BBR at 2 % loss that window
  still contained ramp-up; the affected cells are annotated below.
  `validate.sh` now gives lossy runs 100 round trips of warm-up.
- One run per cell with 9 to 14 s steady windows: see
  [Reading the results](#reading-the-results) for what such a cell can
  distinguish. Differences of a few Mbit/s between the proxy adapters in
  these tables are within run-to-run spread.
- The machine was not idle. The runner did not yet record other load, stalls
  of the emulator or drops at its TUN queue per row; where the stored rows
  show such drops, the text says so.
- Upload "overall" goodput then excluded the connection set-up (the sink's
  clock started when the request arrived); it now includes it, as for
  downloads. Steady figures are unaffected.
- The unlimited-link runs used real-time emulator threads and a 1000-packet
  TUN queue; they now use normal scheduling and 10000 packets.

### Emulator

**No super-packets.** A direct TCP stream at 3.4 Gbit/s never produced a
packet above 1500 bytes. One `sendto` of 12000 bytes with `UDP_SEGMENT=1200`
arrived at the emulator as 10 packets of 1228 bytes. QUIC adapters peaked at
1469 (Hysteria) and 1480 (quinn) bytes, their path-MTU probes.

**Delay.** Direct UDP echo, 200 probes/s for 10 s, no loss, no rate limit:

| configured RTT | min | p50 | p90 | p99 | max |
|---|---|---|---|---|---|
| 20 ms | 20.12 | 20.41 | 20.55 | 21.89 | 26.0 |
| 100 ms | 100.19 | 100.43 | 100.60 | 102.58 | 105.3 |
| 300 ms | 300.15 | 300.42 | 300.56 | 302.63 | 312.4 |

The median is 0.4 ms above the configured value and p90 within 0.6 ms; that
offset includes the probe's and the echo server's own wake-ups. p99 is 2 to
2.6 ms above, the maximum 5 to 12 ms: rare stalls of the virtual machine.
The emulator's own lateness (release time minus deadline) in these runs:
mean 32 to 57 µs, 70 to 77 % of packets within 50 µs, 98.4 to 99.5 % within
250 µs, 99.5 to 99.8 % within 1 ms, worst case 2.4 to 12 ms.

**Loss.** 2000 probes/s for 15 s (30000 probes), RTT 20 ms. The emulator's
own counters give the per-direction rate; the probe sees the round trip:

| configured | up, dropped/offered | down, dropped/offered | round trip expected | round trip measured |
|---|---|---|---|---|
| 1 % independent | 313/30000 = 1.04 % | 298/29687 = 1.00 % | 1.99 % | 2.04 % |
| 5 % independent | 1507/30000 = 5.02 % | 1369/28493 = 4.80 % | 9.75 % | 9.59 % |
| Gilbert-Elliott 1%:25% (3.85 % stationary) | 1227/30000 = 4.09 % | 1016/28773 = 3.53 % | 7.54 % | 7.48 % |

All within the statistical error of the sample sizes (one standard deviation
is 0.06 % at 1 % and 0.13 % at 5 % for 30000 independent packets; burst loss
has a wider spread). A second execution of the suite with the same seeds
reproduced the same three round-trip figures to the last digit.

**Rate limit.** Direct kernel TCP, RTT 20 ms, 12 s runs, steady goodput. The
theoretical payload rate with TCP timestamps is rate × 1448/1500:

| rate | theory | CUBIC down | CUBIC up | BBR down | BBR up |
|---|---|---|---|---|---|
| 20 Mbit/s | 19.307 | 19.307 | 19.306 | 18.72 | 18.73 |
| 100 Mbit/s | 96.533 | 96.533 | 96.533 | 92.88 | 93.37 |

CUBIC keeps the queue non-empty and hits the theoretical figure to five
digits. Kernel BBR leaves 3 to 4 % unused.

**Raw capacity.** No impairment, direct kernel TCP, one stream: 3.39 Gbit/s
down and 3.71 Gbit/s up (290000 to 400000 packets per second per direction,
emulator threads CPU-bound, the kernel dropping 0.003 % at the TUN queue).
At 100 Mbit/s the emulator costs 0.6 to 0.75 of one core with the default
30 µs spin and about 0.45 with `--spin-us 0`; most of it is one sleep and
wake-up per packet.

### Kernel TCP sanity

100 Mbit/s, RTT 100 ms, queue 100 ms, 20 s download, steady goodput in Mbit/s:

| loss per direction | `direct-cubic` | `direct-bbr` |
|---|---|---|
| 0 % | 96.5 | 93.3 |
| 1 % | 1.1 | 93.4 |
| 2 % | 0.7 | 85.5 (window includes ramp-up, see below) |

CUBIC collapses to what the Mathis formula predicts
(1448·8 / (0.1 · √0.01) · 1.22 ≈ 1.4 Mbit/s at 1 %); BBR barely notices 1 %.

The 85.5 at 2 % is not a steady-state figure. Kernel BBR was still ramping
inside the window `[5, 19)`: its per-second series reads 5.5, 15.7, 24.7,
29.5, 40.2, 51.2, 67.7, 84.6, 92.2, 99.0, ..., it first reached 90 % of its
final rate in second 8, and seconds 8 to 18 average 90.3 Mbit/s. A 15 s run
of the same cell gave 74.5. The slow start-up (about 80 round trips) is a
real property of kernel BBR under random loss and is reported as its own
metric now (time to 90 %); the steady figure needs the longer warm-up.

### Adapters

100 Mbit/s, RTT 100 ms, queue 100 ms, 20 s, steady goodput in Mbit/s:

| | `hy2-official-bbr` | `hy2-official-brutal` | `rose-hy2` | `rose-snell-cubic` | `rose-snell-bbr` |
|---|---|---|---|---|---|
| download, 0 % loss | 94.1 | 94.9 | 96.4 | 96.1 | 93.6 |
| download, 2 % loss | 94.2 | 95.8 | 0.8 | 0.7 | 85.7 (includes ramp-up) |
| upload, 0 % loss | 92.7 | 98.0 | 87.0 | 96.1 | 91.5 |

The 85.7 for `rose-snell-bbr` at 2 % loss has the same cause as the 85.5 of
`direct-bbr` above: kernel BBR reached 90 % of its final rate in second 7 of
a window that starts at second 5; seconds 8 to 18 average 90.6. In three
recordings of this one cell (15 and 20 s runs) the "steady" figure read 80.7,
85.7 and 90.8, depending on run length and on whether BBR left start-up
early. Hysteria's BBR is at rate in second 2. So in these tables the TCP+BBR
figures under loss are understated by about 5 %, and their slower start is
real.

`rose-hy2` behaves like CUBIC under random loss because quinn's default
controller is loss-based, as the design document expects. The 98.0 for
Brutal upload is above the link's payload capacity (about 96.3) because of
the window-edge effect described under Reading the results: its per-second
series swings between 77 and 131 Mbit/s. A second recording of the same cell
gave 92.8, so this one cell spans 5 Mbit/s between single runs; two
recordings of Brutal download gave 94.2 and 96.3 at 0 % loss and 96.2 and
97.7 at 2 %.

**No bottleneck** (RTT 20 ms, 10 s): what each adapter pushed on this
machine. This is not a CPU-bound ceiling for every column, and the CPU
figures are taken at five different rates, so they are not comparable with
each other:

- `direct-cubic`, `rose-snell-cubic` and `rose-snell-bbr` lost packets at the
  emulator's TUN queue (452, 772 and 77449 in these rows; `hy2-official-bbr`
  660). CUBIC backs off on such drops: `direct-cubic` used a quarter of the
  machine and reached 1468 Mbit/s here against 3392 with no delay at all, and
  less than the same kernel TCP with BBR behind a proxy (2824). For
  `rose-snell-bbr` 24 % of the packets left more than 1 ms late.
- `hy2-official-brutal` sits at its declared 1000 Mbit/s
  (`--brutal-default-mbit`).
- Only `rose-hy2` and `hy2-official-brutal` ran without TUN drops.

| | `direct-cubic` | `hy2-official-bbr` | `hy2-official-brutal` | `rose-hy2` | `rose-snell-cubic` | `rose-snell-bbr` |
|---|---|---|---|---|---|---|
| goodput, Mbit/s | 1468 | 967 | 976 | 557 | 1473 | 2824 |
| proxy CPU, s/GB | - | 12.2 | 13.5 | 13.9 | 4.1 | 4.8 |
| bytes sent per payload byte | 1.038 | 1.299 | 1.047 | 1.042 | 1.042 | 1.043 |

Official Hysteria in BBR mode put 30 % more bytes on the link than it
delivered. No socket buffer overflowed and the unlimited link has no queue
to overflow, but 660 packets were dropped at the emulator's TUN queue in
that run, which cannot account for 30 %; the reason was not investigated.

For CPU cost use link-limited runs at equal rates (`matrix.sh` parts
`throughput` and `cpu`); the summariser leaves rows like these out of the
CPU tables.

**Wire overhead** (`overhead` test: 20 MB download on a 50 Mbit/s link with a
5 s queue, so nothing is dropped). Bytes on the wire beyond the payload, per
data-direction packet, IP and transport headers included:

| `direct-cubic` | `hy2-official-bbr` | `hy2-official-brutal` | `rose-hy2` | `rose-snell-cubic` | `rose-snell-bbr` |
|---|---|---|---|---|---|
| 52.00 | 53.91 | 53.89 | 53.79 | 59.35 | 59.94 |

52 is exactly IPv4 (20) + TCP with timestamps (32). Hysteria 2 comes to 28
(IPv4 + UDP) + about 26 of QUIC and framing, in line with the design
document's estimate of about 25. Snell adds about 7.5 bytes per packet on top
of TCP. The reverse direction carries 2.0 to 2.4 % of the payload volume as
acknowledgements for every adapter.

**Cold start**, RTT 200 ms, no rate limit, median of 5 fresh clients, time to
the first response byte:

| | first exchange | in RTTs | second exchange | in RTTs |
|---|---|---|---|---|
| `direct-cubic` | 401 ms | 2.0 | 401 ms | 2.0 |
| `rose-snell-cubic` / `-bbr` | 404 ms | 2.0 | 404 ms | 2.0 |
| `hy2-official-bbr` (fastOpen off, the default) | 809 ms | 4.0 | 403 ms | 2.0 |
| `hy2-official-bbr`, `--var fast_open=true` | 608 ms | 3.0 | 202 ms | 1.0 |
| `rose-hy2` (fastOpen off) | 807 ms | 4.0 | 402 ms | 2.0 |
| `rose-hy2`, `--var fast_open=true` | 606 ms | 3.0 | 202 ms | 1.0 |

The probe measures what it claims: direct TCP is one round trip for the
handshake plus one for the exchange. Hysteria 2 needs one for the QUIC
handshake, one for the authentication request, and then, without fastOpen,
one for the TCP request and one for the exchange. With fastOpen the request
reaches the server at 2.5 round trips, as the design document computes, and
the response is back at 3.0.

**UDP round trip** through SOCKS5 UDP ASSOCIATE, 50 probes/s per size,
100 Mbit/s, RTT 100 ms, queue 100 ms:

| | idle p50 / p99 ms | idle loss | under download p50 / p99 ms | under download loss |
|---|---|---|---|---|
| `direct-bbr`, 100 B | 100.5 / 101.5 | 0 % | 103.9 / 128.3 | 0 % |
| `direct-bbr`, 1200 B | 100.5 / 101.5 | 0 % | 104.0 / 128.2 | 0 % |
| `hy2-official-bbr`, 100 B | 101.0 / 103.0 | 0 % | 1136 / 2458 | 0 % |
| `hy2-official-bbr`, 1200 B | 101.2 / 103.1 | 0 % | 1555 / 3918 | 25.8 % |
| `hy2-official-brutal`, 100 B | 101.1 / 102.1 | 0 % | 200.3 / 201.3 | 2.7 % |
| `hy2-official-brutal`, 1200 B | 101.1 / 102.2 | 0 % | 200.4 / 201.9 | 1.3 % |
| `rose-hy2`, 100 B | 101.0 / 103.3 | 61 % | 4396 / 5091 | 77 % |
| `rose-hy2`, 1200 B | 101.0 / 103.2 | 47 % | 3005 / 4636 | 70 % |

Three things in this table are properties of the software under test, not of
the harness; each was checked:

- *Hysteria BBR, seconds of delay under a download.* The same probes through
  the same Hysteria tunnel stay at p50 103 ms / p99 128 ms when the download
  runs as a direct kernel-TCP flow over the same bottleneck instead of
  through the tunnel. The delay appears only when bulk data and datagrams
  share one Hysteria connection in BBR mode; it builds up over the first
  seconds and then decays (per-second series in the rows). The lost 1200-byte
  probes equal, packet for packet, the receive-buffer overflows the kernel
  counted in the client namespace (115 of 115) while the probe's own socket
  has a 4 MiB buffer: they are dropped at the Hysteria client's local UDP
  socket, which the client is not draining.
- *Hysteria Brutal, 200 ms.* Brutal declared at exactly the bottleneck keeps
  the 100 ms queue full, which adds one queue of delay and a few per cent of
  tail drops.
- *`rose-hy2`, about half of all datagrams lost on an idle link.* With one
  probe stream the loss is exactly 25 of every 50 packets, every second. The
  official server with the same client loses none. This is a defect in the
  UDP relay of Rose's `hysteria2` inbound and makes `rose-hy2` unusable as a
  UDP baseline until it is fixed.

On the idle link the uplink carried 110 to 117 bytes per probe beyond the
probe payload for the Hysteria 2 adapters (28 for a direct UDP packet). That
figure includes the tunnel's acknowledgement packets, so it is an upper bound
on the per-datagram overhead.

## Known limitations

- **Single-flow goodput does not penalise a sender that overfills the
  queue.** The throughput tables measure one flow on an otherwise empty link
  with a 100 ms tail-drop queue. A sender that ignores the bottleneck loses
  nothing there that goodput would show. Read goodput together with the
  tail-drop share and the bytes-sent-per-payload-byte tables printed next to
  it, and with the `compete` part of the matrix, where a second flow has to
  live on the same link. (With quinn's BBR, which `bud-bbr` used before it
  got a controller of its own, an early run reached 89.8 Mbit/s of goodput
  while sending 178 Mbit/s into the 100 Mbit/s link, with 47.8 % of its
  packets tail-dropped: goodput alone showed nothing of it.)
- **Userspace timing and stalls.** The emulator runs on the same virtual
  machine as everything else. Typical delivery is within tens of
  microseconds of the deadline, but a forwarding thread is stalled for more
  than 1 ms once or twice per second, for 10 to 20 ms about once in 40 s,
  and occasionally longer (stored rows show up to 54 ms). A stall delays the
  packets in flight (p99/max latency figures carry a few milliseconds of
  noise; do not use RTTs below about 10 ms), and it can also idle the
  modelled bottleneck for a sender that keeps the queue short, because
  packets that arrived meanwhile are stamped when the thread resumes. A
  model with injected stalls put that loss at up to 0.9 % of capacity for a
  sender that drains its queue to a target, and at nothing for one that
  keeps the queue full; the stored rows of real senders show no visible
  loss. The emulator counts stalls and the idle time they may have caused
  and rows above the threshold are marked `!stall`; it does not compensate.
- **A CPU-bound real-time thread is paused by the kernel.** With no rate
  limit the forwarding threads never sleep. Under `SCHED_FIFO` this kernel
  then takes such a thread off the CPU once per second for up to about
  50 ms (the fair-class server), during which a 1000-packet TUN queue
  overflows many times over. Unlimited bulk runs therefore use normal
  scheduling and a 10000-packet queue, which still overflows now and then.
- **CPU contention.** Emulator, proxy server, proxy client, sink and load
  generator share the machine's cores. At a 100 Mbit/s bottleneck the QUIC
  adapters keep 40 to 45 % of four cores busy on an otherwise idle machine
  and the link is the limit. Other work on the machine changes results; the
  runner measures it before and during every run and the summary marks the
  cells (`!busy`), but only an idle machine gives clean numbers. Check
  `udp_socket_drops` too before trusting a row.
- **The unlimited-link run is not a clean ceiling.** With `--rate 0` the only
  buffer is the kernel's TUN queue and the only limit the emulator thread.
  Loss-based senders back off on drops at that queue (`!tun`), Brutal stops
  at its declared rate, and only the rest are CPU-bound. The design
  document's "1 Gbit/s" scenarios cannot be run link-limited on four cores:
  the QUIC adapters top out below that.
- **CPU per GB depends on the rate, and on whose CPU is counted.** At
  100 Mbit/s the Go-based processes pay mostly for wake-ups, not for bytes:
  about 100 CPU seconds per GB for Hysteria against about 12 when
  unthrottled. A CPU-per-GB figure means nothing without its rate: compare
  only link-limited runs at the same rate (the summary enforces this), state
  the rate with every figure, and do not extrapolate a ratio measured at one
  rate to another. `proxy_cpu_s_per_gb` is user-space proxy CPU only and
  favours kernel-TCP adapters, whose transport work is charged elsewhere;
  `machine_cpu_s_per_gb` counts everything.
- **Only the client-server leg is emulated.** The proxy server reaches the
  sink over loopback, with no delay or loss. Real targets add their own.
- **One flow per run** unless `--streams` is raised or the test is
  `tcp_compete` (one competing kernel-TCP flow, started at the same time, in
  the same direction) or `tcp_bidir` (one upload through the same tunnel).
  There is no test with many short connections, with several competing
  flows or with a late-joining one.
- **Loss model.** The default is independent loss ahead of the bottleneck,
  the placement most favourable to senders that compensate for loss: what
  they add is discarded before it can occupy the link. `order=queue-first`
  puts the loss after the queue. `ge=` bursts are measured in packets, so
  their length in time shrinks as the sender speeds up (0.5 ms at
  100 Mbit/s for a mean burst of 4): they do not model an outage. `fade=`
  and `outage=` do, in time and in both directions at once. None of these
  is congestion loss at a policer shared with other traffic (`udp-rate=`
  polices UDP only).
- **Steady goodput is application delivery in one-second bins.** It is not
  bounded by the link within a window: bytes that crossed the link earlier
  and were held back behind a lost packet count when they are released, and
  the reverse happens at the other edge. This occurs at 0 % random loss too,
  wherever a sender overshoots the tail-drop queue. Cells above the link's
  payload capacity are marked `!ceil`; the wire rate the bottleneck
  delivered in the window is printed as a bound. See Reading the results
  for the measured spread and what it takes to compare adapters.
- **A fixed warm-up is not convergence.** Kernel BBR under random loss can
  take about 80 round trips to reach the link rate, and takes them only in
  some runs. `--warmup-rtts` scales the warm-up; `steady_converged` and the
  `!ramp` flag say whether it was enough. At RTT 250 ms and 5 % loss even
  100 round trips are an extrapolation from runs at 100 ms and 2 %: check
  the flag.
- **Wire-overhead figures** from `tcp_down`/`tcp_up` rows are approximate
  (about 1 %): counters are read while data is in flight. Use the `overhead`
  test, and only rows it marks clean.
- **Hysteria defaults.** Receive windows are left at Hysteria's defaults
  (8 MB stream, 20 MB connection; Bud's are 16 MB and 128 MB, and 8 MB and
  20 MB towards a peer that may send at a declared rate). They are
  part of what is compared wherever a Brutal sender is told a rate at or
  above what the path carries: at 100 Mbit/s declared on a 100 Mbit/s
  link, RTT 150 ms and 1 % loss, official Hysteria offered just under the
  declared rate with its own windows, and several per cent more, with the
  tail drops and the datagram loss that go with it, once it was given
  Bud's (single runs). There its low drop share is a property of its flow
  control, not of its Brutal. `hy2-official-brutal` takes the windows from
  `--var hy_stream_window=` / `hy_conn_window=`, and the `brutal` part of
  the matrix runs it both ways. With the declared rate below the link the
  default windows did not bind in the recorded runs (Hysteria offered
  0.9997 of a declared 96 Mbit/s at RTT 150 ms). `fastOpen` is off by
  default, as shipped; it changes cold-start results by one round trip
  (`--var fast_open=true`).
- **Brutal is measured in its best case by default.** Both Brutal adapters
  are told exactly the bottleneck rate, loss sits ahead of the queue and the
  flow is alone: the one configuration in which a fixed-rate sender fills
  the link and is not seen to hurt anyone. Even there it keeps the queue
  full (the declared rate is in payload terms, the link counts whole IP
  packets, so it overshoots by about 2 %), which shows as one queue of extra
  delay for datagrams in the same tunnel. Outside it, a sender that is told
  twice what the link carries reads the excess as loss and raises its rate
  to 1.25 times the declared one, 2.5 times the link rate: the test
  `brutal_never_sends_more_than_a_quarter_above_a_wrong_rate` of the crate
  (Bud's Brutal, 2.5 Mbit/s link, 30 ms RTT) measures that rate on the wire
  and about 59 % of the packets dropped at the queue. With loss after the
  bottleneck the rate goes up to 1.25 times the declared one as well. The
  `brutal` part of the matrix
  measures these cases (`--var rate_down_mbit=`, `--order queue-first`,
  `--queue-ms 10`), with `udp_load` because the damage is in loss and
  latency, not in goodput. Neither implementation lowers its rate when the
  path cannot carry it.
- **Snell UDP is not measured.** The opensnell client answers UDP ASSOCIATE
  with its TCP listener's address rather than the relay socket it opens, so a
  standard SOCKS5 client cannot send through it.
- **Two builds with one version number.** `rose --version` does not change
  between development builds. The binary fingerprint in `adapter_version`
  does, but only for the binaries in `$BENCH_HOME/bin`: re-run
  `setup.sh rose bud` after changing the sources, or the benchmark measures
  the old build.
- **Not covered yet** from the design document's plan: HTTP/3-in-tunnel
  tests, NAT rebinding/expiry, several competing flows, WireGuard, jitter
  and reordering rows in the matrix (`--jitter-ms`, `--reorder` exist).

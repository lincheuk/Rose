# Bud comparison results (2026-12-04, additions 2026-12-05)

Measured with the harness in this directory (`run/bench.py`) on a 4-vCPU virtual
machine, tree at commit `d3b58f6`. Server and client run in two network namespaces
joined by the userspace link emulator (`linkemu`); every protocol crosses the same
emulated link. 139 runs, none failed. The section "Brutal, receive windows,
acknowledgement threshold" was measured a day later with the tree that contains it.

Read the limits at the end before quoting any number.

## Setups

| Name | Server | Client | Transport |
|---|---|---|---|
| bud-bbr / bud-brutal / bud-cubic | `rose` (bud inbound) | `bud-client` | QUIC, own BBR / Brutal / quinn Cubic |
| hy2-official-bbr / -brutal | Hysteria 2.14.0 | Hysteria 2.14.0 | QUIC, Hysteria's BBR / Brutal |
| rose-hy2 | `rose` (hysteria2 inbound) | Hysteria 2.14.0 | QUIC, quinn Cubic |
| rose-snell-cubic / -bbr | `rose` (snell v5 inbound) | opensnell | kernel TCP Cubic / BBR |
| direct-cubic / -bbr | none | none | kernel TCP end to end |

Brutal setups are told the true link rate, which is Brutal's best case.

## Download goodput under random loss

One TCP download through the proxy, 100 Mbit/s bottleneck with a 100 ms tail-drop
queue, independent random loss in both directions. Steady-state goodput in Mbit/s.
Cells marked `*` are the median of 3 runs, the others are single runs. Single runs of
one cell differed by about 2 Mbit/s for Brutal and up to 10 for the BBR senders.

RTT 30 ms:

| Setup | 0 % loss | 1 % | 5 % |
|---|---|---|---|
| bud-bbr | 94.0 | 94.0 | 93.5 |
| bud-brutal | 94.4 | 94.5 | 95.7 |
| hy2-official-bbr | 93.9 | 95.9 | 92.7 |
| hy2-official-brutal | 95.1 | 95.0 | 94.5 |
| rose-snell-bbr | 93.7 | 92.6 | 86.9 |
| direct-bbr | 93.9 | 93.0 | 89.4 |
| bud-cubic | 96.4 | 4.1 | 2.0 |
| rose-hy2 | 96.4 | 4.0 | 2.1 |
| rose-snell-cubic | 96.1 | 3.7 | 1.5 |
| direct-cubic | 96.5 | 3.6 | 1.3 |

RTT 150 ms:

| Setup | 0 % loss | 1 % | 5 % |
|---|---|---|---|
| bud-bbr | 89.6 | 91.6* (91.2-91.7) | 91.2* (88.8-91.3) |
| bud-brutal | 89.5 | 95.1* (94.6-101.0) | 95.8* (94.3-99.4) |
| hy2-official-bbr | 91.9 | 82.0* (80.9-84.4) | 72.3* (71.9-77.0) |
| hy2-official-brutal | 95.1 | 96.4* (94.5-96.9) | 90.5* (88.2-90.7) |
| rose-snell-bbr | 91.2 | 90.0 | 85.3 |
| direct-bbr | 91.7 | 90.4 | 87.8 |
| bud-cubic | 86.2 | 1.2 | 0.4 |
| rose-hy2 | 96.4 | 1.2 | 0.4 |
| rose-snell-cubic | 96.1 | 1.3 | 0.3 |
| direct-cubic | 96.5 | 1.4 | 0.3 |

Values above about 96.6 are an artefact of one-second bins (data that crossed the
link before the window began), not more than the link carries.

Packets the sender put on the link that the bottleneck queue then dropped:
bud-bbr 0.0 to 1.6 %, hy2-official-bbr 0.0 to 1.0 %, hy2-official-brutal 0.0 to 4.0 %,
bud-brutal 2.5 to 7.6 %. The gap between the two Brutal setups is one of flow control,
not of Brutal. With its default receive windows (8 MB per stream, 20 MB per
connection) official Hysteria is limited by flow control at a round trip of 150 ms:
it offered 0.95 to 0.99 of the declared rate in every such row, also under loss,
where its own formula says 1.01 to 1.05. Given Bud's windows (16 MB and 128 MB) it
offered 1.12 of the declared rate at 1 % loss and had 10.9 % of that dropped at the
queue, where Bud's Brutal of that time, a congestion window without a pacer, offered
1.09 to 1.13 and had 9.2 to 12.3 % dropped (single runs). At a round trip of 30 ms,
where the windows do not bind, the two agreed: 1.03 to 1.06 offered against 1.03 to
1.07, tail drops of 1.9 to 5.3 % against 3.4 to 4.8 %.

## CPU

User-space CPU of the proxy processes (server plus client), seconds per GB of payload.
Kernel work is not included, so the kernel-TCP setups look cheaper than they are.

| Setup | at 100 Mbit/s | unlimited link: goodput | unlimited link: CPU |
|---|---|---|---|
| bud-bbr | 41.7 | 2278 Mbit/s | 6.9 s/GB |
| bud-cubic | 38.8 | 2374 Mbit/s | 6.9 s/GB |
| bud-brutal | 35.8 | 954 Mbit/s (told 1000) | 9.9 s/GB |
| hy2-official-bbr | 113.7 | 712 Mbit/s | 14.1 s/GB |
| hy2-official-brutal | 115.1 | 971 Mbit/s (told 1000) | 14.2 s/GB |
| rose-hy2 | 93.3 | 517 Mbit/s | 14.4 s/GB |
| rose-snell-cubic | 28.8 | 2835 Mbit/s | 4.6 s/GB |
| rose-snell-bbr | 29.9 | 2606 Mbit/s | 5.3 s/GB |
| direct-cubic | n/a | 2540 Mbit/s | n/a |

The unlimited-link rows are what this machine can push with everything sharing four
cores; rates differ between setups, so the CPU column there is indicative only.

## Cold start

Time from the SOCKS5 CONNECT on a client that has no tunnel yet to the first response
byte of a small request/response exchange, RTT 150 ms, median of 6 fresh clients.

| Setup | First exchange | In round trips | Second exchange |
|---|---|---|---|
| bud-* | 304 ms | 2.03 | 302 to 304 ms |
| hy2-official-* | 609 to 611 ms | 4.06 | 303 to 304 ms |
| rose-hy2 | 608 ms | 4.05 | 303 ms |
| rose-snell-* | 304 to 305 ms | 2.03 | 304 ms |
| direct-cubic | 302 ms | 2.01 | 302 ms |

A direct TCP connection needs two round trips for this exchange (connect, then
request and response). Bud adds none; Hysteria 2 adds two. Bud does not reach one
round trip here because the server holds the client's first bytes until the client is
confirmed live (PROTOCOL.md section 12).

## UDP round trip

50 probes per second through SOCKS5 UDP ASSOCIATE to an echo server, RTT 150 ms,
100 Mbit/s link. p50 / p99 round trip in ms and probe loss.

Idle link, 100-byte probes: every setup has p50 151 ms and no loss, except rose-hy2,
which loses about half of all probes (a defect of the existing hysteria2 inbound,
unrelated to Bud). p99: direct 153, hy2-official 153 to 155, bud-bbr 159,
bud-brutal 157.

While a TCP download runs through the same tunnel:

| Setup | 100-byte probes, clean link | 1200-byte probes, clean link | 100-byte probes, 1 % link loss |
|---|---|---|---|
| bud-bbr | 170 / 393, 0 % | 170 / 411, 0 % | 168 / 379, 2.6 % |
| bud-brutal | 249 / 252, 0.6 % | 249 / 251, 1.4 % | 249 / 252, 4.7 % |
| bud-cubic | 215 / 221, 0 % | 215 / 221, 0 % | (collapsed download) |
| hy2-official-bbr | 2337 / 3739, 22.6 % | 3914 / 5165, 55.8 % | 152 / 960, 1.8 % |
| hy2-official-brutal | 211 / 251, 0.2 % | 211 / 251, 1.2 % | 194 / 236, 1.6 % |
| rose-hy2 | 5208 / 5919, 79 % | 2724 / 5776, 66 % | 201 / 356, 57 % |
| direct-bbr (no tunnel) | 151 / 190, 0 % | 151 / 191, 0 % | 151 / 186, 1.6 % |

With 1 % loss per direction a round trip loses about 2 % of the probes on the link
itself. Single runs.

## Wire overhead

Bytes on the wire beyond the payload, per data packet of a TCP download (IP and
transport headers included): direct TCP 52.0, bud 52.9 to 53.6, Hysteria 2 53.9,
Snell 59.6. Per relayed UDP datagram (uplink, including the tunnel's own control
traffic): direct 28, bud 101 to 103, Hysteria 2 121 to 129.

## Brutal, receive windows, acknowledgement threshold (2026-12-05)

Measured on the same machine with the tree of this commit; "before" is the build of
commit `d3b58f6`, whose Brutal was a congestion window without a pacer. Unless a row
says otherwise these are single runs with a 10 s steady window: read differences of
a few per cent as noise. Rows were not repeated where the first run answered the
question.

### Brutal holds its rate

Offered UDP payload over the declared rate, download, 100 Mbit/s link, no loss:

| Declared, round trip | Bud | Bud before | Hysteria 2.14.0 |
|---|---|---|---|
| 2 Mbit/s, 30 ms | 1.000 | 1.623 | 1.000 |
| 2 Mbit/s, 150 ms | 1.000 | 0.994 | 1.000 |
| 10 Mbit/s, 30 ms | 0.999 | 1.007 | 1.000 |
| 10 Mbit/s, 150 ms | 0.999 | 0.998 | 1.000 |
| 20 Mbit/s, 4 ms | 0.999 | 1.067 | 0.999 |
| 96 Mbit/s, 30 / 150 / 250 ms | 0.998 / 1.000 / 1.000 | 0.998 / 0.999 / 1.000 | 1.000 / 1.000 / 1.000 |
| 50 Mbit/s, 30 ms, 1 % loss | 1.010 | 1.005 | 1.010 |
| 50 Mbit/s, 30 ms, 5 % loss | 1.054 | 1.045 | 1.053 |
| 1000 Mbit/s, unlimited link | 0.995 (976 Mbit/s) | 0.978 (960) | 0.998 (978) |

Download and upload at once, 20 Mbit/s declared down and 1 Mbit/s up: the download
gets 19.66 and 19.67 Mbit/s at 4 and 30 ms (Hysteria 19.61 and 19.63); before, 7.18
and 14.81, because the upload, three to seven times over its rate, took the
acknowledgements' place. A download on BBR beside an upload paced at 2 Mbit/s gets
85.8 Mbit/s (Hysteria 93.2, before 48.6): the paced side's acknowledgements wait for
its pacer (PROTOCOL.md section 17).

Datagrams beside a download declared at 96 of 100 Mbit/s, 150 ms: p50 / p99 of the
round trip 151 / 156 ms (Hysteria 151 / 154, before 155 / 172, idle 151).

The price of pacing every datagram, no segmentation offload: proxy CPU 34 to 38 s/GB
at 96 Mbit/s against 33 to 34 before (Hysteria 100 to 106); on the unlimited link 10.6
against 9.4 s/GB (Hysteria 12.1).

### Declared rate at the link's rate: the receive windows

100 Mbit/s declared on the 100 Mbit/s link, so that the bottleneck's 100 ms queue is
full for every implementation. Medians of 3 runs. "Dropped" is what the queue drops
of what the sender offers; the datagram columns are 50 probes per second beside the
download.

Round trip 150 ms:

| | Goodput | Dropped | Datagram p50 | Datagram loss |
|---|---|---|---|---|
| Bud, 8 / 20 MiB (the default towards a declared rate) | 94.7 | 1.0 % | 234 ms | 0.1 to 0.9 % |
| Bud, 16 / 128 MiB | 95.1 | 10.2 % | 250 ms | 4.5 to 6.6 % |
| Hysteria, 8 / 20 MB (its default) | 95.3 | 0.7 % | 210 to 236 ms | 0.6 to 2.0 % |
| Hysteria, 16 / 128 MB | 96.0 | 9.4 % | 250 ms | 7.5 to 9.4 % |

With 1 % random loss on top: Bud 8 / 20 96.9 Mbit/s, 0.2 % dropped, datagrams 213 to
218 ms and 1.2 to 2.5 % lost; Hysteria 95.4, 0.0 %, 186 to 195 ms, 1.2 to 3.0 %. With
5 %: Bud 94.4, Hysteria 91.3.

With 16 / 128 MiB, 5 of Bud's 12 runs at 150 ms ended with a closed connection after
18 to 22 s (PROTOCOL.md section 17: the QUIC library's limit of 1024 pieces of a
stream); none of 30 with 8 / 20 MiB. Those runs are not in the medians.

Round trip 30 ms: the windows are not reached and change nothing. All four rows:
95.7 to 96.5 Mbit/s, 9.7 to 10.5 % dropped, datagrams 130 ms with 6 to 14 % lost.

Proxy CPU in these rows: Bud 28 to 34 s/GB, Hysteria 93 to 103.

### Declared rate that the path does not carry

Round trip 150 ms. Bud with its default windows towards a declared rate.

| | Bud | Bud before | Hysteria |
|---|---|---|---|
| 100 declared on a 50 Mbit/s path: goodput | 47.7 (median of 3) | no run completed | 45.3 |
| the same: dropped at the queue | 34 % | | 50 % |
| the same: datagrams lost beside it | 7 to 11 % | | 27 to 30 % |
| the same with 1 % loss: goodput, dropped | 48.4, 33 % | no run completed | 43.7, 48 % |
| 50 declared on a 100 Mbit/s path: goodput | 49.1 | 49.1 | 49.0 |
| the same: datagram p50 / p99 | 151 / 154 ms | 151 / 157 | 151 / 168 |
| 100 on 100, queue of 10 ms, 1 % loss: goodput, dropped | 96.1, 17.7 % | 93.3, 23.1 % | 90.8, 13.7 % |
| 100 on 100, 1 % loss after the bottleneck: goodput, dropped | 94.2, 0.3 % | 96.7, 16.2 % | 95.0, 0.3 % |
| 100 on 100, 5 % loss after the bottleneck: goodput, dropped | 83.8, 0.1 % | 88.6, 19.3 % | 87.2, 0.0 % |

The first rows are what the bound on the flight under heavy loss is for (PROTOCOL.md
section 17). Without it Bud offered 97 to 102 Mbit/s into the 50 Mbit/s path like
Hysteria (90 to 94), and 7 of 13 runs ended with a closed connection, the earliest
after 4 s, as did all 4 runs of the build before. With it Bud offers 71 to 74 Mbit/s and all 12
runs completed.

### Acknowledgement threshold

`ack_threshold: 10` on the inbound and `--ack-threshold 10` on the client (adapters
`bud-bbr-tuned`, `bud-brutal-tuned`) against the default, an acknowledgement for
every second packet. TCP download at 100 Mbit/s (Brutal declared at 96), goodput in
Mbit/s and proxy CPU in s/GB:

| Round trip, loss | bud-bbr | bud-bbr-tuned | bud-brutal | bud-brutal-tuned |
|---|---|---|---|---|
| 30 ms, 0 % | 93.2, 30.9 | 93.7, 24.5 | 94.3, 33.6 | 94.4, 29.0 |
| 30 ms, 1 % | 93.3, 24.9 | 93.1, 18.2 | 94.4, 27.9 | 94.4, 21.4 |
| 30 ms, 5 % | 93.0, 24.5 | 94.3, 18.2 | 94.1, 26.3 | 94.2, 21.3 |
| 150 ms, 0 % | 90.0, 30.3 | 89.3, 24.2 | 94.3, 31.4 | 94.4, 27.6 |
| 150 ms, 1 % | 93.1, 24.2 | 92.6, 18.3 | 94.2, 26.3 | 94.4, 21.0 |
| 150 ms, 5 % | 86.3, 26.8 | 86.7, 19.5 | 94.1, 27.9 | 93.8, 21.0 |

Upload at 30 ms, bud-bbr against bud-bbr-tuned: 92.6, 32.0 against 92.3, 23.2 without
loss; 92.8, 26.2 against 92.3, 17.9 with 1 %. Datagrams beside a download at 30 ms:
p50 36.1 against 36.9 ms without loss, 35.8 against 36.0 ms with 1 %, the same loss.

The same goodput within the run-to-run noise in all 16 pairs, 12 to 32 % less proxy
CPU. The threshold was not the default when these rows were measured. It is now (see
"One core"): what this section calls `bud-bbr` and `bud-brutal` are the adapters
`bud-bbr-ack1` and `bud-brutal-ack1` of today, and the `-tuned` adapters are today's
`bud-bbr` and `bud-brutal`.

### The passthrough lane was not built

The lane for QUIC short-header packets was to be built only if a forwarder that
does nothing but the lane's cipher needs at most 0.80 times the server CPU of the
datagram lane, its highest run against the datagram lane's lowest. One-way flows of
1200-byte packets on loopback, server CPU per relayed packet in µs, three runs each:

| | Datagram lane | With threshold 10 | Forwarder | Forwarder / tuned: medians (worst / best) |
|---|---|---|---|---|
| Download, 8 000 packets/s | 29.6, 26.3, 31.0 | 21.9, 23.5, 24.4 | 18.5, 19.4, 16.9 | 0.79 (0.89) |
| Download, 20 000 packets/s | 26.1, 25.2, 23.2 | 22.0, 21.8, 20.8 | 16.3, 17.3, 16.9 | 0.78 (0.83) |
| Upload, 8 000 packets/s | 27.3, 29.2, 26.3 | 23.1, 23.8, 26.0 | 19.6, 20.4, 21.7 | 0.86 (0.94) |
| Upload, forwarder with the worker port sets need | | | 24.6, 24.0, 23.3 | 1.01 (1.06) |

No row meets the rule, and a lane for downloads alone with the uploads left on
datagrams comes to 0.81 to 0.86 of the tuned datagram lane before its own
bookkeeping. The acknowledgement threshold takes 13 to 20 % off the datagram lane
here for one option.

## One core (2026-12-05)

The server (`rose` with a bud inbound) confined to one core with
`bench.py --server-cores 0`, the client, the link emulator and the load tool on the
other three. TCP through the tunnel, 30 ms round trip, no loss, single runs of 16 s.
"Core" is the server's CPU time, kernel work included, as a share of the one core;
s/GB is the same time per GB of payload.

"Before" is commit `87ae123`. "After" has an acknowledgement per eleven packets
instead of every second one by default, the cipher crates of the next generation
(GHASH over several blocks at once) and no empty read after a short batch. "After,
threshold 1" is the same build with the old acknowledgement default
(`bud-bbr-ack1`), which separates the two effects.

| Link, direction | Before: Mbit/s, core, s/GB | After, threshold 1 | After |
|---|---|---|---|
| 100 Mbit/s, download | 93.5, 15.6 %, 13.4 | 94.0, 12.9 %, 11.0 | 93.7, 6.9 %, 5.9 |
| 100 Mbit/s, upload | 93.4, 25.9 %, 22.8 | 93.4, 22.4 %, 19.8 | 93.1, 18.1 %, 16.1 |
| 300 Mbit/s, download | 244.7, 21.6 %, 6.9 | | 262.7, 12.9 %, 3.9 |
| 300 Mbit/s, upload | 255.9, 51.1 %, 16.5 | | 270.9, 48.8 %, 14.7 |
| 1 Gbit/s, download | | | 931.1, 28.6 %, 2.5 |
| 1 Gbit/s, upload | | | 897.9, 83.3 %, 7.5 |
| unlimited, download | 2695, 75.8 %, 2.30 | 3074, 68.2 %, 1.79 | 3071, 67.7 %, 1.80 |
| unlimited, upload | 2262, 77.0 %, 2.63 | 3304, 83.3 %, 2.03 | 3309, 83.5 %, 2.07 |

On the unlimited link the client side is the limit, not the server's core. With the
threshold alone on the old build (`ack_threshold: 10` on both ends at `87ae123`) the
100 Mbit/s rows were 7.2 % and 19.5 %: 54 % and 25 % less than the 15.6 % and 25.9 %
of that build's default.

Uploads cost the server more than downloads at the same rate because every packet
arrives on its own: one wake-up, one `recvmmsg` and one write to the TCP socket per
packet, most of it kernel time (6.5 of 9.1 CPU seconds in the 300 Mbit/s row), where a
download reads the TCP socket in large pieces and sends with segmentation offload.
At 1 Gbit/s an upload takes most of the core.

Brutal, told the link's rate, same build ("After"):

| Link, direction | bud-bbr | bud-brutal |
|---|---|---|
| 100 Mbit/s, download | 93.7, 6.9 %, 5.9 | 94.8, 9.5 %, 8.0 |
| 100 Mbit/s, upload | 93.1, 18.1 %, 16.1 | 93.7, 14.0 %, 12.2 |
| 300 Mbit/s, download | 262.7, 12.9 %, 3.9 | 288.3, 15.9 %, 4.4 |
| 300 Mbit/s, upload | 270.9, 48.8 %, 14.7 | 282.5, 48.2 %, 13.7 |
| 1 Gbit/s, download | 931.1, 28.6 %, 2.5 | 948.1, 39.7 %, 3.4 |
| 1 Gbit/s, upload | 897.9, 83.3 %, 7.5 | 941.1, 84.6 %, 7.3 |

A Brutal download costs the server 13 to 39 % more than a BBR one: Brutal sends
without segmentation offload, one system call per packet.

For reference at `87ae123`, same conditions: hy2-official-bbr 28.7 % (download) and
44.7 % (upload) at 100 Mbit/s, 879 and 669 Mbit/s on the unlimited link;
rose-snell-bbr 2.1 % and 11.0 %, 2648 and 2117 Mbit/s.

Other round trips, `bud-bbr` at `e1085ac`, single runs of 30 s (Mbit/s over seconds
5 to 30, core, s/GB):

| Link, direction | 4 ms | 100 ms |
|---|---|---|
| 100 Mbit/s, download | 95.2, 5.4 %, 4.5 | 93.3, 5.6 %, 4.9 |
| 100 Mbit/s, upload | 94.7, 18.6 %, 16.0 | 93.1, 18.4 %, 16.5 |
| 1 Gbit/s, download | 932.2, 26.2 %, 2.3 | 887.2, 29.3 %, 2.7 |
| 1 Gbit/s, upload | 910.8, 85.7 %, 7.5 | 861.5, 75.6 %, 7.3 |

Every run of 30 s has two measurements of the round trip (ProbeRTT) in it. At
100 Mbit/s the second with one carried 81 Mbit/s at 4 ms and 58 to 66 Mbit/s at
100 ms, against 96 in the others: about 0.15 s and 0.3 to 0.4 s of the link per ten
seconds. The link's queue dropped nothing after the start in any row; the two
100 ms rows at 100 Mbit/s lost 519 and 383 packets to it in Startup. In the 1 Gbit/s
rows the link emulator itself stood still at times (1 to 3.5 % of the run, and its
entry queue overflowed in the two 100 ms rows), so their rates are a lower bound.

## Limits

* Emulated link in one VM: no real network, no reordering, no cross traffic, IPv4 only.
* Loss is random and independent of congestion, which favours senders that do not
  treat loss as congestion (BBR, Brutal) over Cubic by construction.
* One flow per run. How Bud's BBR and Brutal share a bottleneck with other flows was
  not measured (`PARTS=compete`), nor burst loss (`PARTS=burst`).
* Most cells are single 10-second windows; only the lossy 150 ms cells of the four
  BBR/Brutal setups were repeated three times.
* The Snell client is the third-party opensnell; Snell UDP could not be measured
  with it.
* Raw rows and the generated tables are not kept in the repository; reproduce with
  `run/setup.sh` and `run/matrix.sh` (see README.md).

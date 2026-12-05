# Bud comparison results (2026-12-04)

Measured with the harness in this directory (`run/bench.py`) on a 4-vCPU virtual
machine, tree at commit `d3b58f6`. Server and client run in two network namespaces
joined by the userspace link emulator (`linkemu`); every protocol crosses the same
emulated link. 139 runs, none failed.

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

## Limits

* Emulated link in one VM: no real network, no reordering, no cross traffic, IPv4 only.
* Loss is random and independent of congestion, which favours senders that do not
  treat loss as congestion (BBR, Brutal) over Cubic by construction.
* One flow per run. How Bud's BBR and Brutal share a bottleneck with other flows was
  not measured (`PARTS=compete`), nor Brutal with a wrong declared rate
  (`PARTS=brutal`), nor burst loss (`PARTS=burst`).
* Most cells are single 10-second windows; only the lossy 150 ms cells of the four
  BBR/Brutal setups were repeated three times.
* The Snell client is the third-party opensnell; Snell UDP could not be measured
  with it.
* Raw rows and the generated tables are not kept in the repository; reproduce with
  `run/setup.sh` and `run/matrix.sh` (see README.md).

# rose-bud

An async Tokio 100% pure-Rust library for the **Bud** UDP proxy protocol: QUIC's transport machinery (`quinn`) with a Noise-style 0-RTT handshake in place of TLS and a zero-overhead datagram mask, and on top of it a proxy layer that relays TCP over QUIC streams and UDP over QUIC datagrams. The crate contains a server (`BudServer`) and a small binary, `bud-server`, a standalone server. Rose is a server: there is no client here for anybody to use (see [Clients](#clients)).

A second appearance of the same proxy, `h3` (a Cargo feature, on by default), is standard QUIC with TLS 1.3 and HTTP/3 on a server that is a web site to everybody who does not authenticate: see [The HTTP/3 appearance](#the-http3-appearance).

The wire format is specified byte for byte in [`PROTOCOL.md`](PROTOCOL.md).

## Features

Transport:

- Two-message handshake (`-> e, es, [hint], psk` / `<- e, ee`, X25519 + ChaCha20-Poly1305 + BLAKE2s) carried in QUIC CRYPTO frames; no TLS, no certificates, no `ring` / `aws-lc-rs` / C dependencies
- Server authentication by a static X25519 key, per-user 32-byte keys, encrypted user id, forward secrecy from the first round trip
- **0-RTT**: what the application writes before releasing the first flight travels in the client's first datagram, next to the handshake message
- AES-128-GCM or ChaCha20-Poly1305 packet protection (chosen by the client), QUIC key update, keying material exporter
- **Datagram mask**: every UDP datagram is indistinguishable from random bytes without the server's public key, at zero bytes of overhead and one AES block per data packet; segmentation offload (GSO/GRO) and path MTU discovery stay enabled
- **Silent server**: unknown users, replays, garbage, other QUIC versions and forged packets get no reply at all (no Version Negotiation, Retry, stateless reset or CONNECTION_CLOSE)
- In-memory replay cache for first flights, coarse timestamp check, hot-reloadable users
- **Port hopping**: a server listens on a set of UDP ports, a client changes between them at random every half minute and leaves a port that stopped answering after about two seconds, without the QUIC connection noticing

The HTTP/3 appearance (feature `h3`):

- Standard QUIC version 1 and TLS 1.3 from `rose-core`'s `quinn` and `rustls` stack (still pure Rust), a real certificate, ALPN `h3`; nothing is imitated and nothing is masked
- A static web site from memory for everybody, over HTTP/3 and, on the TCP port of the same number, over HTTPS with an `alt-svc` field
- One request authenticates: `POST <auth_path>` with the first message of the handshake above, bound to the TLS connection by exported keying material, so that it can be neither replayed nor relayed. Everything else that is no GET or HEAD gets one and the same `405` in the same time
- Bounds for what visitors can take (connections in all and per address, Retry under load, silence, age, requests), a congestion controller that is chosen when the user is known, hot-reloadable users

Proxy layer:

- **TCP relay** on QUIC streams: a request of a few bytes, then raw bytes; the first request of a connection rides in the first datagram, half-close and aborts map both ways, destinations are dialled through a `rose_core::Dialer` (policy, routing and per-user traffic accounting)
- **UDP relay** in QUIC DATAGRAM frames: full-cone sessions, a one-byte header once a flow is established (flow identifiers with FlowAck / FlowReset), fragmentation for packets larger than a datagram, bounded tables everywhere
- **QUIC inside the tunnel**: flows are recognised by their Initial packet (versions 1 and 2); the client can `block` QUIC to port 443 so that applications fall back to TCP, `tunnel` it, or decide by measured loss (`auto`); path MTU probes of the inner connection are not fragmented
- **Congestion control** per side: BBR (the default; the crate's own, built for quinn's window-only controller interface), Cubic, or **Brutal** (a fixed rate with loss compensation, paced as Hysteria 2 paces it; the server sends at the rate each client declares, capped per server and per user)

## Server

```rust,no_run
use rose_bud::rose_core::Endpoint;
use rose_bud::{BudServer, BudServerConfig, BudUser, CongestionControl, Result, ServerKeys, UserKey};

async fn serve(
    keys: ServerKeys,
    alice: UserKey,
    bob: UserKey,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let users = vec![
        BudUser::new("alice", alice),
        // Never send to bob faster than 2.5 MB/s when the server runs Brutal.
        BudUser::new("bob", bob).with_send_rate_limit(2_500_000),
    ];
    let mut config = BudServerConfig::new(Endpoint::new("0.0.0.0", 443), keys, users)
        // Send to every client at the rate it declares (or `Bbr`, the default, or `Cubic`).
        .with_congestion(CongestionControl::Brutal)
        .with_max_send_rate(Some(12_500_000));
    config.udp_idle_timeout = std::time::Duration::from_secs(120);
    // `BudServer::with_dialer` takes any `rose_core::Dialer` for routing, policy and
    // accounting; `new` connects directly.
    let server = BudServer::new(config)?;
    // Serves until `shutdown` resolves, then closes every connection.
    server.run_until(shutdown).await
}
```

The fields of `BudServerConfig` and their defaults: `accept_zero_rtt` (true), `congestion` (Bbr), `max_send_rate` (none), `recv_rate` (0, not announced), `udp_enabled` (true), `flow_table_size` (1024), `quic_advice` (auto), `dial_timeout` (10 s), `handshake_timeout` (10 s), `udp_idle_timeout` (60 s), `max_udp_sessions` (256 per connection; one more replaces the idlest), `response_padding` (0, at most 4096), `replay_cache_capacity` (262144), and `transport` (`BudTransport::server_default()`: 180 s idle timeout, 16 MiB stream and 128 MiB connection windows, 100 ms initial RTT, `ack_eliciting_threshold` 10: clients acknowledge once per eleven packets). Users can be replaced while the server runs with `BudServer::update_users`; `BudServer::stats` and `BudServer::udp_stats` give the counters of its listeners and UDP relays.

The windows decide two things. A stream moves at most one stream window per round trip, so 16 MiB is about 670 Mbit/s at a round trip of 200 ms. And every stream whose reader stopped (a destination that does not take an upload on the server) holds up to one stream window of shared `STREAM` credit, while `quinn` announces new credit in steps of an eighth: both the defaults (16 and 128 MiB) and the declared-rate windows (4 and 32 MiB) therefore give shared upload `STREAM` flow-control credit headroom of seven stalled streams (`floor((W - floor(W / 8)) / w)`), stalling additional upload `STREAM` data with the eighth (up from two stalled streams with the earlier 8 and 20 MiB Hysteria values), without necessarily blocking ACKs, control frames, QUIC datagrams or the reverse download direction. The connection window is a QUIC flow-control credit allowance, not a hard process RSS cap, and download-side backpressure is governed separately by the peer's receive window and `send_window`. Towards a peer that may send at a declared rate the windows are 4 and 32 MiB instead (`DECLARED_RATE_STREAM_RECEIVE_WINDOW`, `DECLARED_RATE_RECEIVE_WINDOW`, capped per field with `.min()`): on a server whose controller is Brutal. A Brutal sender does not slow down for loss, so when the declared rate is above what the path carries it fills whatever window it is given with data full of holes; in historical baseline measurements at 100 Mbit/s and 150 ms RTT, 16 MiB per stream ended 5 of 12 downloads with quinn's 1024-piece limit ("too many gaps in stream buffer") where 8 MiB had none of 30 (and 1 % dropped at the bottleneck instead of 10 %, UDP 15 to 35 ms faster). In direct 8 / 20 vs 4 / 32 MiB measurements at 100 and 200 ms RTT, both had 0 of 40 gap disconnects, 4 / 32 MiB lowered bottleneck drops and active-transfer RSS while raising worst-case stalled-stream credit from 20 to 32 MiB. The price is one stream's ideal ceiling on long paths: 4 MiB per round trip is 335.54 Mbit/s at 100 ms RTT and 167.77 Mbit/s at 200 ms RTT (~148 Mbit/s measured with quinn's 1/8 `MAX_STREAM_DATA` refresh step; concurrent streams recover full link rate). `BudTransport::cap_windows_for_declared_rates = false` keeps the windows as set; section 17 of `PROTOCOL.md` has the details.

`max_send_rate` and `BudUser::send_rate_limit` cap the rate a client declares; they apply to Brutal only, and a client that declares no rate is not limited by them (its connection runs BBR). Without them a declared rate still counts for at most 10 Gbit/s. Brutal paces its rate with a timer and holds it at any round-trip time, also on a LAN. The lowest rate is 65 536 bytes per second (0.525 Mbit/s): `BudServer::new` refuses a configuration with a lower `max_send_rate` or `recv_rate` (0, where it means "none", stays allowed), and a lower rate that arrives from the peer or from a user's limit is paced at 65 536. Brutal connections send one datagram per system call, without segmentation offload. A Brutal sender that loses much has less in flight than its rate would have it: at most 600 packets over the lost fraction of the last five seconds, so that the holes it leaves in the receiver's streams stay below what a QUIC receiver keeps. Up to 20 % of loss that is 3.6 MB or more and rarely felt; with a rate declared at twice what the path carries it makes the sender offer about a third more than the path carries instead of twice as much (section 17 of `PROTOCOL.md`).

**Port sets.** `BudServerConfig::with_hop_ports(Some(PortSet::parse("20000-20063")?))` makes the server listen on those ports besides the one of its endpoint, at most 1024 (`MAX_LISTEN_PORTS`) in all, with one socket per port; `BudServer::stats` then reports `ports`, `reply_ports` (client addresses whose reply port is remembered), `address_looks` (how often the server looked where a client is: on a change of port or address, none for a client that stays), `reply_ports_evicted` and `reply_ports_refused` (a full table gives up entries of addresses without a connection and never that of a connected client; a connected client or a verified first flight gets an entry also when the table is full, so that the table can hold more entries than `reply_ports_capacity`, by two per connection at most). Every port takes connections, also from clients that know only one of them, and a connection is not bound to the port it began on: the server answers each client from the port it last heard that client on. Each socket asks for buffers of its own, one for receiving and one for sending: 8 MiB each up to 64 ports, less beyond that (512 MiB divided by the number of ports, 1 MiB at least; so up to 1 GiB asked for in all with 1024 ports, and Linux accounts twice what is asked), and gets what `net.core.rmem_max` and `net.core.wmem_max` allow, as below. A buffer only takes memory while datagrams wait in it. A set too large to listen on can be led to one port by a firewall rule on the server's host (`iptables -t nat -A PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 443`); the server then sees another client address for every port, every change of port is a QUIC migration with its path validation, and a client whose first port is dead cannot move during the handshake. Listening is the better choice wherever the set fits.

A busy server needs socket buffers to match: the crate asks the system for 8 MiB send and receive buffers on its UDP socket and gets what `net.core.rmem_max` and `net.core.wmem_max` allow (about 200 kB by default on Linux), so raise those two (`sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608`) on a server that carries more than a few tens of Mbit/s.

## Clients

Rose is a server, and this crate has no client: applications connect with clients of their own, and what such a client has to do is specified in [`PROTOCOL.md`](PROTOCOL.md), byte for byte and down to its timers (the handshake, 0-RTT and a refused first flight, port hopping, the UDP flows, the rate it declares).

## The HTTP/3 appearance

In the default appearance a server answers nobody without its public key and its packets look like nothing known. Where a network only lets through what it recognises, that is the wrong property, and the `h3` appearance has the opposite one: the server is a web site that answers everybody, and what is on the wire is QUIC with TLS 1.3 and HTTP/3 because that is what it is. A listener has one appearance or the other.

```rust,no_run
# #[cfg(feature = "h3")]
# mod h3 {
use rose_bud::rose_core::{Endpoint, TlsConfig};
use rose_bud::{
    BudServer, BudServerConfig, BudUser, Error, H3ServerConfig, Result, ServerAppearance,
    ServerKeys, UserKey,
};

fn server(keys: ServerKeys, alice: UserKey) -> Result<BudServer> {
    let tls = TlsConfig::from_pem_files("/etc/bud/fullchain.pem", "/etc/bud/privkey.pem")
        .map_err(Error::Core)?;
    // The certificate, the directory of the site, and the path users authenticate at.
    let h3 = H3ServerConfig::new(tls, "/var/www/site", "/api/v2/session");
    let users = vec![BudUser::new("alice", alice)];
    let config = BudServerConfig::new(Endpoint::new("0.0.0.0", 443), keys, users)
        .with_appearance(ServerAppearance::H3(h3));
    BudServer::new(config)
}
# }
```

Everything after that is the same `BudServer`: TCP and UDP relay, the congestion controls, the rates, the dialer.

**The server.** `H3ServerConfig` has the certificate (`tls`; its server names, when set, are the only ones answered), `site_dir`, `auth_path`, `tcp_fallback` (true) and `limits`. The site is mandatory and is read into memory when the listener starts: a directory with an `index.html`, at most 1024 files of at most 16 MiB and 32 MiB in all; links that lead out of it, or to a file it leaves out because its name or a directory above it begins with a dot, fail the start. `auth_path` is a path like `/api/v2/session` that only the users know; to everybody else it is a path like any other. With `tcp_fallback` the listener also binds the TCP port of the same number and serves the site there over HTTPS (TLS 1.3, HTTP/1.1), as a web server that offers HTTP/3 does; `BudServer::bind` fails when that port is taken. If a real web server has it, let that one serve the site and announce HTTP/3 (`alt-svc: h3=":443"`), and turn the fallback off. `H3Limits` bounds what a connection that has not authenticated can take: 256 of them and 16 of one address (from half of either on, an address has to be validated with a Retry packet first), 10 s for the TLS handshake, 15 s without a request, 60 s in all, 64 requests (at least 2: a connection that has made its last request is told to go away and does not become a tunnel any more); the TCP side has the same bounds. `hop_ports` is refused in this appearance, and `accept_zero_rtt` and the replay cache have nothing to do in it: there is no 0-RTT and nothing to replay.

**Clients** check the certificate against the roots of their system, a CA file, or a pin: the SHA-256 of the certificate, which `bud-server` prints at its start. A client that is refused gets an answer at once (`405`: a wrong key or path; `503`: the server has no room) instead of the silence of the other appearance. There is no 0-RTT and no port hopping, and every connection is a full TLS handshake.

**What it hides and what not** is section 19.10 of [`PROTOCOL.md`](PROTOCOL.md), and worth reading before choosing this appearance. In short: a network sees QUIC with HTTP/3 and a TLS handshake of `rustls` and `quinn`, not of a browser, and nothing here imitates one. A visitor sees a web site and cannot find the tunnel without a user key, but can tell which server software this is. The tunnel does not depend on the certificate check: somebody in the middle whom the client's check lets through learns that the client is a Bud client and the path, and can neither use nor relay what it read.

A server whose congestion control is Brutal sends without segmentation offload on every connection of this appearance, also on those that end up with BBR: the controller is chosen after the connection was made, and QUIC fixes offload when it is made. `BudServer::stats` has counters of the appearance (`h3_unauthenticated`, `h3_authenticated`, `h3_auth_failures`, `h3_refused`, `h3_retried`, `h3_requests`, `h3_tcp_connections`).

Without the feature (`default-features = false`) the crate does not depend on `rose-core`'s QUIC stack, and `--appearance h3` says that the build is without it.

## Binaries

```sh
cargo build --release --manifest-path rose-bud/Cargo.toml --bin bud-server

# Keys: a server key pair and one user key, as unpadded URL-safe base64.
bud-server keygen
#   server-private-key: ...
#   server-public-key:  ...
#   user-key:           ...
bud-server pubkey <server-private-key>   # the public key again

bud-server --listen 0.0.0.0:443 --key <server-private-key> --user alice:<user-key>

# The same behind a web site (the HTTP/3 appearance):
bud-server --listen 0.0.0.0:443 --key <server-private-key> --user alice:<user-key> \
    --appearance h3 --cert fullchain.pem --cert-key privkey.pem \
    --site /var/www/site --auth-path /api/v2/session
```

`bud-server` takes `--listen ADDR:PORTS` (one port, or a list of ports and ranges, at most 1024 ports), `--key`, `--user NAME:KEY` / `--user-secret NAME:TEXT` (repeatable; a secret is a UUID or random text of at least 16 bytes, not a password), `--congestion` (default `bbr`), `--max-send-mbps` (a cap for `brutal`; 0 for none), `--recv-mbps` (both at least 0.525), `--quic-advice`, `--ack-threshold` (let clients acknowledge downloads once per N + 1 packets: 1 to 100, default 10), `--no-udp` and `--no-zero-rtt`. For the HTTP/3 appearance it takes `--appearance h3` with `--cert FILE`, `--cert-key FILE`, `--site DIR` and `--auth-path PATH` (all four required), `--sni NAME` (repeatable: answer only these names) and `--no-tcp-fallback`; `--listen` then names one port, and the server prints the pin of its certificate and the address of the TCP fallback when it starts. On SIGINT and SIGTERM it closes its connections before it ends, so that clients go to its successor with their next request instead of waiting for a server that is gone.

The key tools live in `rose_bud::cli`, and the `rose` server binary has the same as `rose bud keygen` and `rose bud pubkey`. In `rose`, the server is an inbound of type `bud` in the JSON config (see the README of `rose-server`).

## Transport layer on its own

The proxy layer is optional: `BudListener` hands out plain `quinn::Connection`s.

```rust,no_run
use rose_bud::{BudListener, BudListenerConfig, BudUser, Result, ServerKeys, UserKey};

async fn server(keys: ServerKeys, alice: UserKey) -> Result<()> {
    let config = BudListenerConfig::new(keys, vec![BudUser::new("alice", alice)]);
    let listener = BudListener::bind("0.0.0.0:443".parse().unwrap(), config)?;
    while let Some(mut incoming) = listener.accept().await {
        tokio::spawn(async move {
            // Yielded as soon as the first datagram is verified: streams and datagrams
            // the client sent as 0-RTT data are readable right away.
            let connection = incoming.connection.clone();
            println!("{} connected from {}", incoming.user.name, incoming.remote_address);
            // Resolves once the client has proven it is live, i.e. that this is not a
            // replay of somebody's first datagram. Wait for it before doing anything
            // that is not idempotent.
            if incoming.handshake_confirmed().await {
                while let Ok((_send, _recv)) = connection.accept_bi().await {}
            }
        });
    }
    Ok(())
}
```

Keys are exchanged as unpadded URL-safe base64 (`ServerKeys::secret_base64`, `ServerPublicKey::to_base64`, `UserKey::to_base64` and the matching `from_base64`).

## Tests

```sh
cargo test --manifest-path rose-bud/Cargo.toml
cargo test --manifest-path rose-bud/Cargo.toml --no-default-features   # without the HTTP/3 appearance
```

Unit tests live in `tests/unit/` (compiled into the library) and cover the server's side of the handshake, the keys, the packet protection and mask, the wire formats, the congestion controls and the HTTP/3 codec. There is no client, so nothing here connects to a server end to end: that takes a client of its own.

## Limitations

Not implemented yet: the control stream (statistics, rate updates), the passthrough lane for inner QUIC (measured, not worth it: section 12 of the specification), classified datagram scheduling, Retry under load, a persistent or shared replay cache, per-user replay cache quotas, traffic shaping profiles. The HTTP/3 appearance imitates no browser and no other web server, serves a site of its own only (no reverse proxy to another server, no HTTP/2, no ranges or compression), and has neither 0-RTT nor port hopping (section 19.10 of the specification). Port hopping does not hide anything: whoever watches the path sees the same client address move between ports of the same server (section 10 of the specification). Brutal does not lower a rate that the path cannot carry (it bounds what is in flight under heavy loss), has no rate below 0.525 Mbit/s, and its caps only apply to clients that declare a rate. What a client sends in its first flight is held by the server until the client has proven that it is live, so a client that speaks first saves the handshake round trip but not the one after it. IPv6 is implemented but was never run. See section 12 of [`PROTOCOL.md`](PROTOCOL.md) for the complete list.

## License

GPL-3.0-or-later

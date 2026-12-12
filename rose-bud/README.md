# rose-bud

An async Tokio 100% pure-Rust library for the **Bud** UDP proxy protocol: QUIC's transport machinery (`quinn`) with a Noise-style 0-RTT handshake in place of TLS and a zero-overhead datagram mask, and on top of it a proxy layer that relays TCP over QUIC streams and UDP over QUIC datagrams. The crate contains a server (`BudServer`), a client (`BudClient`) and two small binaries: `bud-client`, a local SOCKS5 server, and `bud-server`, a standalone server.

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
- A client that notices a server that fell silent within seconds, tries the next address of a server name when one does not answer, and sends the requests of a refused first flight again by itself
- A local SOCKS5 server (`CONNECT` and `UDP ASSOCIATE`) in front of the client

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

The fields of `BudServerConfig` and their defaults: `accept_zero_rtt` (true), `congestion` (Bbr), `max_send_rate` (none), `recv_rate` (0, not announced), `udp_enabled` (true), `flow_table_size` (1024), `quic_advice` (auto), `dial_timeout` (10 s), `handshake_timeout` (10 s), `udp_idle_timeout` (60 s), `max_udp_sessions` (256 per connection; one more replaces the idlest), `response_padding` (0, at most 4096), `replay_cache_capacity` (262144), `replay_cache_per_user` (1024) and `handshakes_per_user` (64), `startup_quarantine` (false), and `transport` (`BudTransport::server_default()`: 180 s idle timeout, 16 MiB stream and 128 MiB connection windows, 100 ms initial RTT, `ack_eliciting_threshold` 10: clients acknowledge once per eleven packets). Users can be replaced while the server runs with `BudServer::update_users`; `BudServer::stats` and `BudServer::udp_stats` give the counters of its listeners and UDP relays.

**Replays and the replay cache.** Every verified first flight is kept for five minutes at least in the replay cache (an expired entry goes when the next first flight is recorded), and counts against its user's share of it: at most `replay_cache_per_user` entries and `handshakes_per_user` handshakes in progress per user (the user's key, so clients that share a key share the share), at least 1 each, and no more than the cache or the user's entries hold. A user at either limit is refused and counted in `flights_over_quota`; only a flight that was verified to the end is charged. A share is a limit, not a reservation: one user cannot fill the cache, the flights of enough users still can. The cache lives in memory, so a server that starts again can be sent first flights it took before it stopped, for up to four minutes, and dials their destinations once more (they never complete, and nothing is forwarded: section 9 of `PROTOCOL.md`). `startup_quarantine` closes that gap: every listener then takes no new connection for at least 241 s (`STARTUP_QUARANTINE`) after it was bound, on the monotonic and the wall clock both, and after that no flight whose timestamp a process before it can have accepted. `BudStats` counts what it dropped (`flights_quarantined`), whether it still runs (`quarantined`), and how often it took a wall clock that read more than an hour behind its start for a fast clock set right and followed it (`quarantine_reanchors`); `replay_cache_users` is the number of users with entries. Reading the counters lets no replay-cache entry go (it may end a start-up quarantine whose time is up): `replay_cache_entries` and `replay_cache_users` include expired entries until the next first flight lets them go. None of this applies to the HTTP/3 appearance, which has no replay cache.

The windows decide two things. A stream moves at most one stream window per round trip, so 16 MiB is about 670 Mbit/s at a round trip of 200 ms. And every stream whose reader stopped (a paused download on the client, a destination that does not take an upload on the server) holds up to one stream window of the connection window: with the defaults a connection carries on with seven such streams and comes to a halt for all streams with the eighth (with the windows towards a declared rate, below: with two, and a halt with the third, which is what Hysteria's 8 and 20 MiB give as well). The connection window is also the most memory one peer can make the other hold in stream data. Towards a peer that may send at a declared rate the windows are 8 and 20 MiB instead (`DECLARED_RATE_STREAM_RECEIVE_WINDOW`, `DECLARED_RATE_RECEIVE_WINDOW`): on a client that declares a download rate, and on a server whose controller is Brutal. A Brutal sender does not slow down for loss, so when the declared rate is above what the path carries it fills whatever window it is given with data full of holes; with 16 MiB the receiving quinn can end up with more than the 1024 pieces of a stream it keeps and then closes the connection ("too many gaps in stream buffer": 5 of 12 downloads at 100 Mbit/s and a round trip of 150 ms, none of 30 with 8 MiB), and with 8 MiB the sender is stopped by flow control before the queue at the bottleneck overflows all the time (1 % dropped there instead of 10 %, UDP in the same tunnel 15 to 35 ms faster). The price is one stream's rate on long paths: 8 MiB per round trip are 335 Mbit/s at 200 ms. `BudTransport::cap_windows_for_declared_rates = false` keeps the windows as set; section 17 of `PROTOCOL.md` has the details.

`max_send_rate` and `BudUser::send_rate_limit` cap the rate a client declares; they apply to Brutal only, and a client that declares no rate is not limited by them (its connection runs BBR). Without them a declared rate still counts for at most 10 Gbit/s. Brutal paces its rate with a timer and holds it at any round-trip time, also on a LAN. The lowest rate is 65 536 bytes per second (0.525 Mbit/s): `BudClient::new` and `BudServer::new` refuse a configuration with a lower `up_rate`, `down_rate`, `max_send_rate` or `recv_rate` (0, where it means "none", stays allowed), and a lower rate that arrives from the peer or from a user's limit is paced at 65 536. Brutal connections send one datagram per system call, without segmentation offload. A Brutal sender that loses much has less in flight than its rate would have it: at most 600 packets over the lost fraction of the last five seconds, so that the holes it leaves in the receiver's streams stay below what a QUIC receiver keeps. Up to 20 % of loss that is 3.6 MB or more and rarely felt; with a rate declared at twice what the path carries it makes the sender offer about a third more than the path carries instead of twice as much (section 17 of `PROTOCOL.md`).

**Port sets.** `BudServerConfig::with_hop_ports(Some(PortSet::parse("20000-20063")?))` makes the server listen on those ports besides the one of its endpoint, at most 1024 (`MAX_LISTEN_PORTS`) in all, with one socket per port; `BudServer::stats` then reports `ports`, `reply_ports` (client addresses whose reply port is remembered), `address_looks` (how often the server looked where a client is: on a change of port or address, none for a client that stays), `reply_ports_evicted` and `reply_ports_refused` (a full table gives up entries of addresses without a connection and never that of a connected client; a connected client or a verified first flight gets an entry also when the table is full, so that the table can hold more entries than `reply_ports_capacity`, by two per connection at most). Every port takes connections, also from clients that know only one of them, and a connection is not bound to the port it began on: the server answers each client from the port it last heard that client on. Each socket asks for buffers of its own, one for receiving and one for sending: 8 MiB each up to 64 ports, less beyond that (512 MiB divided by the number of ports, 1 MiB at least; so up to 1 GiB asked for in all with 1024 ports, and Linux accounts twice what is asked), and gets what `net.core.rmem_max` and `net.core.wmem_max` allow, as below. A buffer only takes memory while datagrams wait in it. A set too large to listen on can be led to one port by a firewall rule on the server's host (`iptables -t nat -A PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 443`); the server then sees another client address for every port, every change of port is a QUIC migration with its path validation, and a client whose first port is dead cannot move during the handshake. Listening is the better choice wherever the set fits.

A busy server needs socket buffers to match: the crate asks the system for 8 MiB send and receive buffers on its UDP socket and gets what `net.core.rmem_max` and `net.core.wmem_max` allow (about 200 kB by default on Linux), so raise those two (`sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608`) on a server that carries more than a few tens of Mbit/s. The same goes for a client on a fast line.

## Client

```rust,no_run
use rose_bud::rose_core::{Address, Destination, Endpoint};
use rose_bud::{BudClient, BudClientConfig, QuicPolicy, Result, ServerPublicKey, UserKey};

async fn fetch(server_key: ServerPublicKey, user_key: UserKey) -> Result<()> {
    let config = BudClientConfig::new(Endpoint::new("server.example", 443), server_key, user_key)
        // What this line can do, in bytes per second: (upload, download).
        .with_rates(2_500_000, 12_500_000)
        .with_quic(QuicPolicy::Block);
    // Nothing is sent yet: the connection is opened by the first request, which
    // travels in its first datagram.
    let client = BudClient::new(config)?;

    let destination = Destination::new(Address::Domain("example.com".into()), 80);
    let (mut send, mut recv) = client.connect_tcp(&destination).await?.into_split();
    send.write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n").await?;
    send.finish()?;
    let mut buffer = vec![0u8; 16 * 1024];
    while let Some(len) = recv.read(&mut buffer).await? {
        println!("{} bytes", len);
    }

    let mut udp = client.udp_session();
    let resolver = Destination::new(Address::Domain("dns.example".into()), 53);
    udp.send_to(b"...", &resolver).await?;
    if let Some((answer, from)) = udp.recv_from().await {
        println!("{} bytes from {from}", answer.len());
    }
    Ok(())
}
```

One `BudClient` keeps one outer connection and opens a new one for the next request when it died. The connection is closed when the last clone of the client, the last stream and the last UDP session are dropped, or by `BudClient::close`. The two halves of a `BudStream` implement Tokio's `AsyncRead` and `AsyncWrite`, and `BudStream::relay` copies between a stream and a local connection.

What the client does about a server that does not behave:

- A server that stopped answering (it was restarted, or a NAT on the path forgot the mapping) is given up after 15 s of sending without receiving anything (`dead_peer_timeout`); an idle client notices 15 s after its next keep-alive (they are 15 to 25 s apart). A server that is shut down in an orderly way says so, and the client reconnects with the next request.
- `server` may be a name with several addresses, and `server_addresses` may list more: an attempt that got no answer is followed by one to the next address, and an address that answered is kept. Every address that does not answer costs the requests that wait one handshake timeout (10 s), so a name should only carry addresses the server listens on.
- A Bud server answers nothing it cannot verify, so a wrong key and a wrong clock look exactly like a server that is down. `BudClient::failures` reports every attempt that failed, with the address and whether it timed out; `bud-client` prints it with a hint.
- When a server refuses the data of a first flight (`accept_zero_rtt` off), the requests that were sent in it are sent again after the handshake without the application noticing.
- With a port set (`BudClientConfig::hop`, a `HopConfig` over a `PortSet` that the server listens on), the client sends to one port at a time, drawn at random, and changes it every 24 to 36 s (`HopConfig::interval`; `None` for never). It leaves a port earlier when three datagrams to it went unanswered for 2 s, or when nothing it sent was acknowledged for 2 s (`HopConfig::silence`; it should stay above the path's round-trip time, and `None` turns both rules off), and passes over such a port for ten minutes. A transfer in progress survives the block of its port: with the defaults an upload stood still for 2.1 to 2.4 s in the tests and a download for 3.2 to 3.7 s (a client that only receives first has to send something that goes unanswered: a two-byte probe, about once per second while data arrives). Both sides send at once after such a change instead of waiting for QUIC's retransmission timer, which by then has backed off to seconds. The connection and its streams are the same before and after. `BudClient::hop_stats` counts the changes by cause. A server that is down is still given up after `dead_peer_timeout`, having been tried on several ports, and the next attempt goes to the next address. Behind a symmetric NAT every change is a QUIC migration, which works but costs a path validation each time; there `interval: None` is the better setting.
- A UDP payload is dropped, like on a full socket buffer, when more waits for the tunnel than it sends in about 75 ms (`UdpStats::dropped_congested`); a flow that offers more than the line carries does not delay the others by more than that.

## The HTTP/3 appearance

In the default appearance a server answers nobody without its public key and its packets look like nothing known. Where a network only lets through what it recognises, that is the wrong property, and the `h3` appearance has the opposite one: the server is a web site that answers everybody, and what is on the wire is QUIC with TLS 1.3 and HTTP/3 because that is what it is. A listener has one appearance or the other.

```rust,no_run
# #[cfg(feature = "h3")]
# mod h3 {
use rose_bud::rose_core::{Endpoint, TlsConfig};
use rose_bud::{
    BudClient, BudClientConfig, BudServer, BudServerConfig, BudUser, ClientAppearance, Error,
    H3ClientConfig, H3ServerConfig, H3Verify, Result, ServerAppearance, ServerKeys,
    ServerPublicKey, UserKey,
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

fn client(server_key: ServerPublicKey, alice: UserKey) -> Result<BudClient> {
    // The name to ask for, how to check the certificate, and the path.
    let h3 = H3ClientConfig::new("www.example.com", H3Verify::SystemRoots, "/api/v2/session");
    let config = BudClientConfig::new(Endpoint::new("www.example.com", 443), server_key, alice)
        .with_appearance(ClientAppearance::H3(h3));
    BudClient::new(config)
}
# }
```

Everything after that is the same `BudServer` and `BudClient`: TCP and UDP relay, the congestion controls, the rates, the dialer.

**The server.** `H3ServerConfig` has the certificate (`tls`; its server names, when set, are the only ones answered), `site_dir`, `auth_path`, `tcp_fallback` (true) and `limits`. The site is mandatory and is read into memory when the listener starts: a directory with an `index.html`, at most 1024 files of at most 16 MiB and 32 MiB in all; links that lead out of it, or to a file it leaves out because its name or a directory above it begins with a dot, fail the start. `auth_path` is a path like `/api/v2/session` that only the users know; to everybody else it is a path like any other. With `tcp_fallback` the listener also binds the TCP port of the same number and serves the site there over HTTPS (TLS 1.3, HTTP/1.1), as a web server that offers HTTP/3 does; `BudServer::bind` fails when that port is taken. If a real web server has it, let that one serve the site and announce HTTP/3 (`alt-svc: h3=":443"`), and turn the fallback off. `H3Limits` bounds what a connection that has not authenticated can take: 256 of them and 16 of one address (from half of either on, an address has to be validated with a Retry packet first), 10 s for the TLS handshake, 15 s without a request, 60 s in all, 64 requests (at least 2: a connection that has made its last request is told to go away and does not become a tunnel any more); the TCP side has the same bounds. `hop_ports` is refused in this appearance, and `accept_zero_rtt` and the replay cache have nothing to do in it: there is no 0-RTT and nothing to replay.

**The client.** `H3ClientConfig` has the server name, the path and how the certificate is checked (`H3Verify`): against the roots of the system (`SSL_CERT_FILE`, or the usual bundle files of Linux and the BSDs; on other systems use one of the next two), against the CA certificates of a file, or against a pin, the SHA-256 of the server's certificate as `openssl x509 -noout -fingerprint -sha256` prints it and `bud-server` prints at its start. A pinned certificate is taken under any name and regardless of its dates. A client that is refused gets `Error::Refused` with the status of the answer at once (`405`: a wrong key or path; `503`: the server has no room) instead of the timeout of the other appearance. There is no 0-RTT and no port hopping, and every connection is a full TLS handshake.

**What it hides and what not** is section 19.10 of [`PROTOCOL.md`](PROTOCOL.md), and worth reading before choosing this appearance. In short: a network sees QUIC with HTTP/3 and a TLS handshake of `rustls` and `quinn`, not of a browser, and nothing here imitates one. A visitor sees a web site and cannot find the tunnel without a user key, but can tell which server software this is. The tunnel does not depend on the certificate check: somebody in the middle whom the client's check lets through learns that the client is a Bud client and the path, and can neither use nor relay what it read.

A server whose congestion control is Brutal sends without segmentation offload on every connection of this appearance, also on those that end up with BBR: the controller is chosen after the connection was made, and QUIC fixes offload when it is made. `BudServer::stats` has counters of the appearance (`h3_unauthenticated`, `h3_authenticated`, `h3_auth_failures`, `h3_refused`, `h3_retried`, `h3_requests`, `h3_tcp_connections`).

Without the feature (`default-features = false`) the crate does not depend on `rose-core`'s QUIC stack, and `--appearance h3` says that the build is without it.

## Binaries

```sh
cargo build --release --manifest-path rose-bud/Cargo.toml --bin bud-client --bin bud-server

# Keys: a server key pair and one user key, as unpadded URL-safe base64.
bud-client keygen
#   server-private-key: ...
#   server-public-key:  ...
#   user-key:           ...
bud-client pubkey <server-private-key>   # the public key again

bud-server --listen 0.0.0.0:443 --key <server-private-key> --user alice:<user-key>
bud-client --listen 127.0.0.1:1080 --server server.example:443 \
    --server-key <server-public-key> --user-key <user-key>
curl --socks5-hostname 127.0.0.1:1080 https://example.com/

# The same behind a web site (the HTTP/3 appearance):
bud-server --listen 0.0.0.0:443 --key <server-private-key> --user alice:<user-key> \
    --appearance h3 --cert fullchain.pem --cert-key privkey.pem \
    --site /var/www/site --auth-path /api/v2/session
bud-client --listen 127.0.0.1:1080 --server www.example.com:443 \
    --server-key <server-public-key> --user-key <user-key> \
    --appearance h3 --auth-path /api/v2/session
```

`bud-client` options:

| Option | Meaning |
|---|---|
| `--listen ADDR:PORT` | local SOCKS5 address (default `127.0.0.1:1080`; port 0 picks one, printed on standard error) |
| `--server HOST:PORTS` | the Bud server (UDP); a name with several addresses is tried address by address. `PORTS` is one port, or a list of ports and ranges (`443,20000-20063`) that the server listens on: the client then changes between them |
| `--hop-interval TIME` | with several ports: seconds on one port. `30` (the default) means 24 to 36 s, drawn for every change; `20-60` gives the range; `off` changes port only when the one in use stops answering. At least 5 |
| `--hop-silence SECONDS` | with several ports: leave a port that did not answer for this long (default 2, at least 1; keep it above the round-trip time of the path) |
| `--server-key KEY` | the server's public key |
| `--user-key KEY` / `--user-secret TEXT` | the user's key, or a high-entropy secret to derive it from (a UUID or random text of at least 16 bytes; a shorter one is refused, and a password that can be guessed is no key) |
| `--congestion bbr\|cubic\|brutal` | congestion control of the upload direction (default `bbr`) |
| `--up-mbps N`, `--down-mbps N` | line rates in Mbit/s, at least 0.525: the Brutal upload rate (required for `brutal`), and the rate declared to the server for its Brutal |
| `--quic auto\|block\|tunnel` | QUIC to port 443 (default: the server's advice) |
| `--no-zero-rtt` | send nothing before the handshake completed |
| `--fast-open` | answer `CONNECT` before the server reported on the destination. The application's first bytes then leave without waiting for the server's response, which saves it one round trip per connection; a failed destination shows as a closed connection instead of a SOCKS5 error. (The bytes do not share the first datagram of a new tunnel with the handshake: the request has left by the time the application has read the reply.) |
| `--receive-window S,C` | receive windows in MiB, per stream and for the connection: what the server may have on its way to this client at once. Default `16,128`, and `8,20` with `--down-mbps`, because a Brutal sender is only bounded by these (see the windows paragraph above). Windows given here are used as they are |
| `--ack-threshold N` | ask the server to acknowledge once per N + 1 packets (1 to 100, default 10; 1 is every second packet, which is what QUIC does unasked). Fewer acknowledgements cost the client and the server less CPU on uploads; `bud-server` and the `bud` inbound have the same option, with the same default, for downloads |
| `--cipher aes\|chacha`, `--padding N` | packet cipher; random padding of up to N bytes per request (at most 4096). Not given, the client takes AES-128-GCM when its own processor has the instructions for it (AES and carry-less multiplication) and ChaCha20-Poly1305 otherwise. The server has to use what the client chose: for a server whose processor lacks those instructions (some small ARM boards and old virtual machines), give its clients `--cipher chacha` |

For the HTTP/3 appearance `bud-client` has `--appearance h3` with `--auth-path PATH` (required), `--sni NAME` (default: the host of `--server`), and one of `--ca-cert FILE`, `--cert-pin HEX` (64 hex digits, colons allowed) or `--insecure` in place of the system's roots. `--server` then names one port, and `--no-zero-rtt`, `--cipher` and the hop options have nothing to say.

Names of controllers and policies are accepted in any case. `bud-client` keeps running when the server cannot be reached and says so on standard error, at most once every 10 s: with the address it tried and, when the server did not answer, what to check (the two keys, the clocks, UDP reachability). A connection that was established and then broke by an error of the transport is reported the same way ("lost the connection to the server at ..."), with the error; everything it carried ended with it, and the next request opens a new one. A `CONNECT` that gets no word from the server about its destination within 20 s is answered with a SOCKS5 failure, and an application that does not finish the SOCKS5 negotiation within 10 s is dropped.

`bud-server` takes `--listen ADDR:PORTS` (one port, or a list of ports and ranges, at most 1024 ports), `--key`, `--user NAME:KEY` / `--user-secret NAME:TEXT` (repeatable), `--congestion` (default `bbr`), `--max-send-mbps` (a cap for `brutal`; 0 for none), `--recv-mbps` (both at least 0.525), `--quic-advice`, `--ack-threshold` (as on the client, for downloads), `--no-udp`, `--no-zero-rtt`, `--startup-quarantine`, and `--replay-cache-per-user N` and `--handshakes-per-user N` (the limits of one user key, above; when given, the server prints them as they apply when it starts). For the HTTP/3 appearance it takes `--appearance h3` with `--cert FILE`, `--cert-key FILE`, `--site DIR` and `--auth-path PATH` (all four required), `--sni NAME` (repeatable: answer only these names) and `--no-tcp-fallback`; `--listen` then names one port, and the server prints the pin of its certificate and the address of the TCP fallback when it starts. On SIGINT and SIGTERM it closes its connections before it ends, so that clients go to its successor with their next request instead of waiting for a server that is gone.

The command line of `bud-client` lives in `rose_bud::cli`, and the `rose` server binary exposes the same code as `rose bud keygen`, `rose bud pubkey` and `rose bud client ...`. In `rose`, the server side is an inbound of type `bud` in the JSON config (see the README of `rose-server`).

## Transport layer on its own

The proxy layer is optional: `BudListener` and `BudConnector` hand out plain `quinn::Connection`s.

```rust,no_run
use rose_bud::{
    BudConnector, BudConnectorConfig, BudListener, BudListenerConfig, BudUser, Error, Result,
    ServerKeys, ServerPublicKey, UserKey,
};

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

async fn client(server_public_key: ServerPublicKey, alice: UserKey) -> Result<()> {
    let server = "203.0.113.1:443".parse().unwrap();
    let connecting = BudConnector::connect(BudConnectorConfig::new(server, server_public_key, alice)).await?;
    // Nothing has been sent yet. What is written now rides in the first datagram.
    let (mut send, _recv) = connecting.connection().open_bi().await.map_err(Error::Connection)?;
    let _ = send.write_all(b"first request").await;
    let connection = connecting.established().await?;
    // When the server refused 0-RTT, streams opened before this point are gone and
    // their requests have to be sent again. (`BudClient` does that by itself.)
    println!("0-RTT accepted: {}", connection.zero_rtt_accepted);
    Ok(())
}
```

Keys are exchanged as unpadded URL-safe base64 (`ServerKeys::secret_base64`, `ServerPublicKey::to_base64`, `UserKey::to_base64` and the matching `from_base64`).

## Tests

```sh
cargo test --manifest-path rose-bud/Cargo.toml
cargo test --manifest-path rose-bud/Cargo.toml --no-default-features   # without the HTTP/3 appearance
```

Unit tests live in `tests/unit/` (compiled into the library) and cover the handshake, the keys, the packet protection and mask, the wire formats, the HTTP/3 codec, the user table, the replay cache with its per-user limits and the start-up quarantine. The integration tests in `tests/*.rs` are smoke tests over loopback UDP: the handshake and 0-RTT (`handshake`, `zero_rtt`) and the TCP and UDP relay (`proxy_tcp`, `proxy_udp`).

## Limitations

Not implemented yet: the control stream (statistics, rate updates), the passthrough lane for inner QUIC (measured, not worth it: section 12 of the specification), classified datagram scheduling, Retry under load, a persistent or shared replay cache, per-user replay cache quotas, traffic shaping profiles. The HTTP/3 appearance imitates no browser and no other web server, serves a site of its own only (no reverse proxy to another server, no HTTP/2, no ranges or compression), and has neither 0-RTT nor port hopping (section 19.10 of the specification). Port hopping does not hide anything: whoever watches the path sees the same client address move between ports of the same server (section 10 of the specification). Brutal does not lower a rate that the path cannot carry (it bounds what is in flight under heavy loss), has no rate below 0.525 Mbit/s, and its caps only apply to clients that declare a rate. What a client sends in its first flight is held by the server until the client has proven that it is live, so a client that speaks first saves the handshake round trip but not the one after it. IPv6 is implemented but was never run. See section 12 of [`PROTOCOL.md`](PROTOCOL.md) for the complete list.

## License

GPL-3.0-or-later

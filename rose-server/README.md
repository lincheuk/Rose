# rose-server (`rose`)

Deployable 100% pure-Rust async Tokio proxy server binary built on `rose-runtime` and (optionally) `rose-agent`.

## Two Modes (Compile-time & Runtime Pluggable)

1. **Standalone mode** (like `sing-box`, zero panel dependency; can be compiled standalone with `--no-default-features`):
   ```bash
   /usr/local/bin/Rose/rose check -m standalone -c /usr/local/bin/Rose/config.json
   /usr/local/bin/Rose/rose run -m standalone -c /usr/local/bin/Rose/config.json
   ```
2. **Panel Agent mode** (Full edition only; connects outbound to your panel over `wss://` / `ws://`, dynamically spawns/reloads nodes, reports per-node & per-user traffic/online IPs, enforces device & speed limits, and caches snapshot inside `/usr/local/bin/Rose/state/snapshot.json`):
   ```bash
   /usr/local/bin/Rose/rose check -m agent -c /usr/local/bin/Rose/agent.json
   /usr/local/bin/Rose/rose run -m agent -c /usr/local/bin/Rose/agent.json
   ```

## Deploy to `/usr/local/bin/Rose` with systemd (Linux x86-64 / ARM64)

Keep `/usr/local/bin/Rose` and the `rose` binary owned by `root:root` (`0755`), and make config files group-readable by the service account (`nobody:nogroup` on Debian/Ubuntu, or `nobody:nobody` on RHEL/Fedora/Arch):

```bash
sudo install -d -o root -g root -m 0755 /usr/local/bin/Rose
sudo install -o root -g root -m 0755 rose /usr/local/bin/Rose/rose
sudo ln -sfn /usr/local/bin/Rose/rose /usr/local/bin/rose
sudo install -o root -g nogroup -m 0640 config.example.json /usr/local/bin/Rose/config.example.json
sudo install -o root -g nogroup -m 0640 config.example.json /usr/local/bin/Rose/config.json

# Edit /usr/local/bin/Rose/config.json to replace example UUIDs/passwords/PSKs and listen addresses!
sudo ${EDITOR:-vi} /usr/local/bin/Rose/config.json
sudo rose check -m standalone -c /usr/local/bin/Rose/config.json

# Optional — Full edition Agent mode only (agent.example.json is not included in standalone archives):
# sudo install -d -o nobody -g nogroup -m 0750 /usr/local/bin/Rose/state
# sudo install -o root -g nogroup -m 0640 agent.example.json /usr/local/bin/Rose/agent.json
# sudo ${EDITOR:-vi} /usr/local/bin/Rose/agent.json
# sudo rose check -m agent -c /usr/local/bin/Rose/agent.json

sudo install -o root -g root -m 0644 rose.service /etc/systemd/system/rose.service
sudo systemctl daemon-reload
sudo systemctl enable --now rose
sudo systemctl status rose
```

## Bud inbound (experimental)

[Bud](../rose-bud) is Rose's own UDP protocol: QUIC transport with a Noise-style 0-RTT handshake instead of TLS. It needs no certificate; the server has a static key pair and every user a 32-byte key. It is **experimental**: the wire format may still change and the handshake has had no outside cryptographic review. It is available in standalone mode only (the panel agent does not know the type yet).

```bash
rose bud keygen
#   server-private-key: ...   -> "private_key" of the inbound
#   server-public-key:  ...   -> given to every client (--server-key)
#   user-key:           ...   -> "key" of one user, and that user's --user-key
rose bud pubkey <server-private-key>   # the public key again, from a private key
```

```json
{
  "tag": "bud-in",
  "type": "bud",
  "listen": "0.0.0.0",
  "port": 443,
  "private_key": "<server-private-key>",
  "users": [
    { "name": "alice", "key": "<user-key>" },
    { "name": "bob", "secret": "<long random text>", "send_mbps": 50 }
  ],
  "congestion": "brutal",
  "max_send_mbps": 200,
  "recv_mbps": 200,
  "idle_timeout_secs": 180,
  "udp": true,
  "zero_rtt": true,
  "quic": "auto"
}
```

| Field | Meaning |
| :--- | :--- |
| `private_key` | Required. The server's private key as printed by `rose bud keygen` (43 characters of unpadded URL-safe base64). |
| `users` | Required, at least one. Each has a `name` (what `routing` rules with `user` match) and either `key` (base64, from `keygen`) or `secret` (a high-entropy text the key is derived from: a UUID or random text of at least 16 bytes, not a password; a shorter one is refused; the client passes the same text as `--user-secret`). Two users must not share a key. `send_mbps` caps the Brutal rate of that user's connections (at least 0.525); it does nothing with another `congestion`. |
| `congestion` | `bbr` (default), `cubic` or `brutal`, for the server's sending direction. With `brutal` each connection is sent to at the rate its client declares (`--down-mbps`), capped by `max_send_mbps` and the user's `send_mbps`, and by 10 Gbit/s in any case. The two caps are limits, not rates: a connection whose client declares nothing runs BBR and is not rate limited. The rate is paced as Hysteria 2 paces it and is held at any round-trip time, on a LAN too; the bytes on the wire are the rate, divided by the fraction that arrives when the path loses packets. Brutal connections send one datagram per system call. |
| `max_send_mbps` | Upper bound of the Brutal rate of any connection, in Mbit/s (fractions allowed, at least 0.525: 65536 bytes per second is the lowest rate Brutal paces at, and a configuration with a lower rate here, in `recv_mbps` or in a user's `send_mbps` is not loaded). Only with `"congestion": "brutal"`; with another controller the server prints a warning when it loads the configuration and the value has no effect. |
| `recv_mbps` | The server's receive rate in Mbit/s (at least 0.525), announced to clients as the cap of their own Brutal rate. |
| `hop_ports` | More UDP ports to listen on, as a list of ports and ranges (`"20000-20063"`), for clients that change port (`--server HOST:443,20000-20063` on the client). With `port` at most 1024 ports; the inbound opens one socket per port, takes connections on each of them, and answers every client from the port it last heard it on. Clients that know only `port` work as before. For a larger set, listen on one port and redirect the others to it with a firewall rule; every change of port is then a QUIC migration. |
| `ack_threshold` | Lets clients acknowledge once per this many packets plus one (1 to 100, default 10; 1 is every second packet, which is what QUIC does unasked). Fewer acknowledgements to receive and decrypt lower the CPU cost of downloads and of UDP relayed to clients; a client still acknowledges within 25 ms and at once when packets arrive out of order. |
| `idle_timeout_secs` | Idle time after which a connection is dropped (default 180, at least 30). It is an upper bound: the client has an idle timeout of its own (180 s) and the lower of the two applies. Clients send a keep-alive every 15 to 25 s, and give up a server that answers nothing they send for 15 s. |
| `handshake_timeout_secs` | How long a client gets to prove that its first flight is not a replay (default 10, at least 1). |
| `udp` | Relay UDP (default `true`). |
| `zero_rtt` | Accept requests sent with the first datagram (default `true`). With `false`, what a client sent in its first flight is refused; clients send it again by themselves once the handshake is done, at the cost of a round trip (`--no-zero-rtt` on the client avoids the wasted first attempt). |
| `quic` | Advice to clients on QUIC flows to port 443 inside the tunnel: `auto` (default), `block` or `tunnel`. |
| `startup_quarantine` | Refuse new connections for at least 241 s after every start (default `false`). The server remembers the first datagrams of the last five minutes in memory only, so after a restart a recorded first datagram can be sent to it again and makes it connect to that destination once more (it forwards nothing). With `true` that cannot happen, at the price of four minutes without new connections at every start, restart and upgrade; `rose check` and the start of the server show it as `start-up quarantine` after the address. A system clock set back before the start weakens it (see section 9 of the [protocol](../rose-bud/PROTOCOL.md)). |
| `replay_cache_per_user` | First datagrams of one user the inbound keeps on record at a time (default 1024, at least 1). A user whose clients start more connections than that within five minutes (about 3.4 a second) is refused until the older ones expire; connections already made are not affected. Not with `h3`. |
| `handshakes_per_user` | Handshakes of one user in progress at a time (default 64, at least 1; at most `replay_cache_per_user`). Not with `h3`. |

Both limits count per user key within the inbound: clients that share a key share them. They keep one user from filling the server's record of first datagrams (262144 entries) for everybody else, but reserve nothing: enough users together still fill it. When either is set, `rose check` and the start of the server show both as they apply after the address (`per user 4096 entries, 128 handshakes`), with `(cut from N)` after a value that is larger than what it is part of.

A `tls`, `reality` or `transport` block is rejected (`tls` belongs to the second appearance, below). Destinations are dialled through the shared `routing` rules like for every other inbound, and get the time `routing.connect_timeout_secs` allows (15 s when it is not set). Unknown fields of the inbound or of a user are rejected, and so is `max_connections`, which a Bud inbound does not have.

The same binary is the client, a local SOCKS5 server (CONNECT and UDP ASSOCIATE):

```bash
rose bud client --listen 127.0.0.1:1080 --server server.example:443 \
    --server-key <server-public-key> --user-key <user-key>
rose bud --help      # all options: --congestion, --up-mbps, --down-mbps, --quic, --no-zero-rtt, ...
```

A client whose key, server key or clock (more than 120 s off) is wrong gets no answer at all. Its applications get a SOCKS5 failure, and the client says on standard error that the server did not answer and what to check. `--server` may be a name with several addresses: the client moves on to the next one when one does not answer, and stays with the one that did. An address that does not answer costs the first requests a handshake timeout (10 s), so a name should only carry addresses the inbound listens on: an inbound on `0.0.0.0` is not reachable through the name's IPv6 address.

### The HTTP/3 appearance

`"appearance": "h3"` gives the inbound the other of Bud's two appearances: standard QUIC with TLS 1.3 and HTTP/3 on a server that is a web site to everybody who does not authenticate, for networks that only let through what they recognise. It needs a certificate and a site. What it hides and what it does not is section 19.10 of [`PROTOCOL.md`](../rose-bud/PROTOCOL.md): a network sees the TLS handshake of `rustls` and `quinn`, not that of a browser.

```json
{
  "tag": "bud-h3",
  "type": "bud",
  "listen": "0.0.0.0",
  "port": 443,
  "appearance": "h3",
  "private_key": "<server-private-key>",
  "users": [{ "name": "alice", "key": "<user-key>" }],
  "tls": { "cert_path": "/etc/rose/fullchain.pem", "key_path": "/etc/rose/privkey.pem" },
  "site_dir": "/var/www/site",
  "auth_path": "/api/v2/session",
  "tcp_fallback": true
}
```

| Field | Meaning |
| :--- | :--- |
| `appearance` | `stealth` (default: everything above) or `h3`. |
| `tls` | Required with `h3`. The certificate and key the server shows, as for the other inbounds (`cert_path` and `key_path`, or `cert_pem` and `key_pem`; `server_names`, when set, are the only names answered). `alpn` is rejected: the appearance speaks `h3` over QUIC and `http/1.1` over TCP. |
| `site_dir` | Required with `h3`. The directory of the web site everybody gets, with an `index.html`. It is read into memory when the inbound starts: at most 1024 files of at most 16 MiB, 32 MiB in all. |
| `auth_path` | Required with `h3`. The path clients authenticate at (`--auth-path` on the client), such as `/api/v2/session`: it begins with a slash and has no query. Only the users know it; to everybody else it is a path like any other. |
| `tcp_fallback` | Also serve the site over HTTPS (TLS 1.3, HTTP/1.1) on the TCP port of the same number, with an `alt-svc` field that announces HTTP/3, as a web server that offers HTTP/3 does (default `true`). The inbound does not start when that port is taken. If a real web server has it, let that one serve the site and announce HTTP/3, and set this to `false`. |

`private_key`, `users`, `congestion`, `max_send_mbps`, `recv_mbps`, `ack_threshold`, `idle_timeout_secs`, `udp` and `quic` mean what they mean above; `handshake_timeout_secs` is the time a TLS handshake gets, over QUIC and on the TCP port alike. `"zero_rtt": true`, `"startup_quarantine": true`, `replay_cache_per_user`, `handshakes_per_user`, `hop_ports` and a `reality` block are rejected with `h3`: the appearance has no 0-RTT, no replay table and nothing to replay, and listens on one port. `site_dir`, `auth_path` and `tcp_fallback` are rejected without it. With `"congestion": "brutal"` every connection of the inbound sends one datagram per system call, also those that run BBR because their client declared no rate.

```bash
rose bud client --listen 127.0.0.1:1080 --server www.example.com:443 --appearance h3 \
    --auth-path /api/v2/session --server-key <server-public-key> --user-key <user-key>
```

The client checks the certificate against the roots of the system; `--ca-cert FILE` names other CA certificates, `--cert-pin HEX` takes exactly one certificate (its SHA-256 fingerprint, as `openssl x509 -noout -fingerprint -sha256` prints it and as `rose check` and the start of the server show it next to the inbound), and `--sni NAME` asks for another name than the host of `--server`. A client with a wrong key or path is told so at once (the server answers `405`, as it answers every request that is no GET or HEAD) instead of running into a timeout.

## License

GPL-3.0-or-later

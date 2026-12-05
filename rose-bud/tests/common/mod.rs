//! Shared helpers for the integration tests: an echo server, a lossy UDP relay that
//! records everything it sees, and an independent implementation of the datagram mask
//! written from `PROTOCOL.md` (so the tests can look inside captured datagrams and forge
//! correctly masked probes without using the crate's internals).

#![allow(dead_code)]

use rose_bud::{
    BudConnection, BudConnector, BudConnectorConfig, BudListener, BudListenerConfig, BudUser,
    ServerKeys, ServerPublicKey, UserKey,
};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// Upper bound for any single step of a test.
pub const STEP: Duration = Duration::from_secs(20);

/// Awaits `future`, failing the test if it takes longer than [`STEP`].
pub async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(STEP, future).await {
        Ok(value) => value,
        Err(_) => panic!("timed out: {what}"),
    }
}

/// What the echo server saw of one accepted connection.
#[derive(Clone, Debug)]
pub struct Accepted {
    pub user: String,
    pub client_hello: Vec<u8>,
    pub zero_rtt: bool,
    pub remote: SocketAddr,
}

/// An echo server: every bidirectional stream and every QUIC datagram is echoed back.
pub struct EchoServer {
    pub listener: Arc<BudListener>,
    pub addr: SocketAddr,
    /// The addresses of all ports the server listens on, `addr` first.
    pub ports: Vec<SocketAddr>,
    pub public_key: ServerPublicKey,
    pub user_key: UserKey,
    pub accepted: Arc<Mutex<Vec<Accepted>>>,
    /// Server-side handles of the accepted connections, in accept order.
    pub connections: Arc<Mutex<Vec<quinn::Connection>>>,
    /// Results of `BudIncoming::handshake_confirmed`, in completion order.
    pub confirmed: Arc<Mutex<Vec<bool>>>,
    task: JoinHandle<()>,
}

impl EchoServer {
    /// Starts a server with one user (`alice`) on a loopback port.
    pub fn start() -> Self {
        Self::start_with(|_| {})
    }

    /// Like [`EchoServer::start`], letting the caller adjust the configuration.
    pub fn start_with(adjust: impl FnOnce(&mut BudListenerConfig)) -> Self {
        Self::start_ports(1, adjust)
    }

    /// A server that listens on `count` loopback ports as one listener.
    pub fn start_ports(count: usize, adjust: impl FnOnce(&mut BudListenerConfig)) -> Self {
        let keys = ServerKeys::generate();
        let public_key = keys.public_key();
        let user_key = UserKey::generate();
        let mut config =
            BudListenerConfig::new(keys, vec![BudUser::new("alice", user_key.clone())]);
        adjust(&mut config);
        let sockets: Vec<std::net::UdpSocket> = (0..count)
            .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").expect("bind server"))
            .collect();
        let ports: Vec<SocketAddr> = sockets
            .iter()
            .map(|socket| socket.local_addr().unwrap())
            .collect();
        let listener = Arc::new(BudListener::from_sockets(sockets, config).expect("start server"));
        let addr = listener.local_addr();
        assert_eq!(addr, ports[0]);
        let accepted = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(Mutex::new(Vec::new()));
        let confirmed = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let listener = listener.clone();
            let accepted = accepted.clone();
            let connections = connections.clone();
            let confirmed = confirmed.clone();
            async move {
                while let Some(mut incoming) = listener.accept().await {
                    accepted.lock().unwrap().push(Accepted {
                        user: incoming.user.name.clone(),
                        client_hello: incoming.client_hello.clone(),
                        zero_rtt: incoming.zero_rtt,
                        remote: incoming.remote_address,
                    });
                    let connection = incoming.connection.clone();
                    connections.lock().unwrap().push(connection.clone());
                    tokio::spawn(echo_connection(connection));
                    let confirmed = confirmed.clone();
                    tokio::spawn(async move {
                        let result = incoming.handshake_confirmed().await;
                        confirmed.lock().unwrap().push(result);
                    });
                }
            }
        });
        Self {
            listener,
            addr,
            ports,
            public_key,
            user_key,
            accepted,
            connections,
            confirmed,
            task,
        }
    }

    /// A client configuration for this server's user, pointed at `target` (the server
    /// itself or a relay in front of it).
    pub fn client_config(&self, target: SocketAddr) -> BudConnectorConfig {
        BudConnectorConfig::new(target, self.public_key, self.user_key.clone())
    }

    pub fn accepted(&self) -> Vec<Accepted> {
        self.accepted.lock().unwrap().clone()
    }

    pub fn confirmed(&self) -> Vec<bool> {
        self.confirmed.lock().unwrap().clone()
    }

    /// The server-side handle of the `index`-th accepted connection.
    pub fn connection(&self, index: usize) -> quinn::Connection {
        self.connections.lock().unwrap()[index].clone()
    }

    /// Waits until `count` handshakes have been confirmed or have failed.
    pub async fn wait_confirmed(&self, count: usize) -> Vec<bool> {
        within("handshake confirmation", async {
            loop {
                let confirmed = self.confirmed();
                if confirmed.len() >= count {
                    return confirmed;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    }

    /// Datagrams the server has sent so far.
    pub fn sent(&self) -> u64 {
        self.listener.stats().datagrams_sent
    }

    /// Waits until the server has stopped sending for `quiet`, and returns the count.
    pub async fn settled_sent(&self, quiet: Duration) -> u64 {
        let mut last = self.sent();
        loop {
            tokio::time::sleep(quiet).await;
            let now = self.sent();
            if now == last {
                return now;
            }
            last = now;
        }
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.task.abort();
        self.listener.close(0u32.into(), b"");
    }
}

async fn echo_connection(connection: quinn::Connection) {
    let datagrams = tokio::spawn({
        let connection = connection.clone();
        async move {
            while let Ok(datagram) = connection.read_datagram().await {
                let _ = connection.send_datagram(datagram);
            }
        }
    });
    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        tokio::spawn(async move {
            if let Ok(data) = recv.read_to_end(64 << 20).await {
                let _ = send.write_all(&data).await;
                let _ = send.finish();
            }
        });
    }
    datagrams.abort();
}

/// Connects and completes the handshake.
pub async fn connect(config: BudConnectorConfig) -> BudConnection {
    let connecting = within("connect", BudConnector::connect(config))
        .await
        .expect("connect");
    within("handshake", connecting.established())
        .await
        .expect("handshake")
}

/// Sends `data` on a new bidirectional stream and returns what comes back.
pub async fn echo(connection: &quinn::Connection, data: &[u8]) -> Vec<u8> {
    within("echo", async {
        let (mut send, mut recv) = connection.open_bi().await.expect("open stream");
        send.write_all(data).await.expect("write");
        send.finish().expect("finish");
        recv.read_to_end(64 << 20).await.expect("read")
    })
    .await
}

/// Deterministic test data.
pub fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Direction of a datagram through the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    ToServer,
    ToClient,
}

/// One datagram the relay saw.
#[derive(Clone, Debug)]
pub struct Seen {
    pub dir: Dir,
    /// Position among the datagrams of the same direction, from 0.
    pub index: usize,
    pub data: Vec<u8>,
    pub forwarded: bool,
    /// Time since the relay started.
    pub at: Duration,
}

/// A UDP relay between one client and the server. `policy(dir, index, datagram)` decides
/// whether each datagram is forwarded (`true`) or dropped.
pub struct Relay {
    /// The address clients connect to.
    pub addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    rebind: Arc<Notify>,
    inject: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    task: JoinHandle<()>,
}

impl Relay {
    pub async fn start(
        server: SocketAddr,
        mut policy: impl FnMut(Dir, usize, &[u8]) -> bool + Send + 'static,
    ) -> Self {
        let front = UdpSocket::bind("127.0.0.1:0").await.expect("bind relay");
        let mut back = UdpSocket::bind("127.0.0.1:0").await.expect("bind relay");
        let rebind = Arc::new(Notify::new());
        let (inject, mut injected) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let addr = front.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let started = std::time::Instant::now();
        let task = tokio::spawn({
            let seen = seen.clone();
            let rebind = rebind.clone();
            async move {
                let mut client: Option<SocketAddr> = None;
                let (mut up, mut down) = (0usize, 0usize);
                let mut front_buf = vec![0u8; 65535];
                let mut back_buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        _ = rebind.notified() => {
                            back = UdpSocket::bind("127.0.0.1:0").await.expect("bind relay");
                        }
                        Some(datagram) = injected.recv() => {
                            if let Some(client) = client {
                                let _ = front.send_to(&datagram, client).await;
                            }
                        }
                        received = front.recv_from(&mut front_buf) => {
                            let Ok((len, from)) = received else { break };
                            client = Some(from);
                            let data = &front_buf[..len];
                            let forwarded = policy(Dir::ToServer, up, data);
                            seen.lock().unwrap().push(Seen {
                                dir: Dir::ToServer,
                                index: up,
                                data: data.to_vec(),
                                forwarded,
                                at: started.elapsed(),
                            });
                            up += 1;
                            if forwarded {
                                let _ = back.send_to(data, server).await;
                            }
                        }
                        received = back.recv_from(&mut back_buf) => {
                            let Ok((len, from)) = received else { break };
                            if from != server {
                                continue;
                            }
                            let data = &back_buf[..len];
                            let forwarded = policy(Dir::ToClient, down, data);
                            seen.lock().unwrap().push(Seen {
                                dir: Dir::ToClient,
                                index: down,
                                data: data.to_vec(),
                                forwarded,
                                at: started.elapsed(),
                            });
                            down += 1;
                            if let (true, Some(client)) = (forwarded, client) {
                                let _ = front.send_to(data, client).await;
                            }
                        }
                    }
                }
            }
        });
        Self {
            addr,
            seen,
            rebind,
            inject,
            task,
        }
    }

    /// Sends `datagram` to the client from the address the client takes for the
    /// server's, as someone on the path could.
    pub fn inject(&self, datagram: Vec<u8>) {
        self.inject.send(datagram).expect("relay task");
    }

    /// Makes the relay talk to the server from a new source port from now on, as a NAT
    /// that lost its mapping would.
    pub fn rebind(&self) {
        self.rebind.notify_one();
    }

    /// A relay that forwards everything.
    pub async fn transparent(server: SocketAddr) -> Self {
        Self::start(server, |_, _, _| true).await
    }

    /// Everything seen so far, in arrival order.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// The datagrams seen so far in one direction.
    pub fn datagrams(&self, dir: Dir) -> Vec<Vec<u8>> {
        self.seen()
            .into_iter()
            .filter(|s| s.dir == dir)
            .map(|s| s.data)
            .collect()
    }

    /// A human-readable trace of everything seen, for failure messages.
    pub fn trace(&self, mask_key: &[u8; 16]) -> String {
        let mut out = String::new();
        for s in self.seen() {
            let packets = match spec::unmask(mask_key, &s.data) {
                Some((_, plain)) => format!("{:?}", spec::packets(&plain)),
                None => "too short".to_string(),
            };
            out.push_str(&format!(
                "{:>8.1?} {:?} #{} {} bytes {}{}\n",
                s.at,
                s.dir,
                s.index,
                s.data.len(),
                packets,
                if s.forwarded { "" } else { "  DROPPED" },
            ));
        }
        out
    }

    /// Number of datagrams the policy dropped.
    pub fn dropped(&self) -> usize {
        self.seen().iter().filter(|s| !s.forwarded).count()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A small deterministic generator for loss patterns and probe contents.
pub struct Lcg(pub u64);

impl Lcg {
    pub fn next(&mut self) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// `true` with probability `percent`/100.
    pub fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

/// The datagram mask and the keys it needs, implemented from `PROTOCOL.md` with nothing
/// but BLAKE2s and AES.
pub mod spec {
    use aes::Aes128;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use blake2::{Blake2s256, Digest};

    pub const VERSION: u32 = 0x4275_6401;

    pub fn blake2s(parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Blake2s256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }

    pub fn hmac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..32 {
            ipad[i] ^= key[i];
            opad[i] ^= key[i];
        }
        let inner = blake2s(&[&ipad, data]);
        blake2s(&[&opad, &inner])
    }

    /// `kdf1(key, input)`: `HMAC(HMAC(key, input), 0x01)`.
    pub fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
        hmac(&hmac(key, input), &[0x01])
    }

    /// `MK`, from the server's public key.
    pub fn mask_key(server_public: &[u8; 32]) -> [u8; 16] {
        let deployment_key = blake2s(&[server_public, b"bud deploy"]);
        kdf1(&deployment_key, b"bud mask")[..16].try_into().unwrap()
    }

    /// `len` bytes of AES-128-CTR keystream with a 128-bit big-endian counter that starts
    /// at `sample`.
    fn keystream(key: &[u8; 16], sample: &[u8], len: usize) -> Vec<u8> {
        let cipher = Aes128::new(key.into());
        let mut counter = u128::from_be_bytes(sample.try_into().unwrap());
        let mut out = Vec::with_capacity(len + 16);
        while out.len() < len {
            let mut block = aes::Block::from(counter.to_be_bytes());
            cipher.encrypt_block(&mut block);
            out.extend_from_slice(&block);
            counter = counter.wrapping_add(1);
        }
        out.truncate(len);
        out
    }

    /// Whether a datagram is long-header (`true`) or short-header, and its unmasked bytes.
    /// `None` if it is shorter than the mask allows.
    pub fn unmask(key: &[u8; 16], datagram: &[u8]) -> Option<(bool, Vec<u8>)> {
        if datagram.len() < 32 {
            return None;
        }
        let split = datagram.len() - 16;
        let sample = &datagram[split..];
        let stream = keystream(key, sample, split);
        let long = (datagram[0] ^ stream[0]) & 0x80 != 0;
        if long && datagram.len() < 48 {
            return None;
        }
        let covered = if long { split } else { 16 };
        let mut out = datagram.to_vec();
        for i in 0..covered {
            out[i] ^= stream[i];
        }
        Some((long, out))
    }

    /// The kind of a QUIC packet inside an unmasked datagram.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Kind {
        Initial,
        ZeroRtt,
        Handshake,
        Retry,
        Short,
    }

    /// One packet of an unmasked datagram: its kind, its total length, and the lengths of
    /// its destination and source connection ids (0 for short headers, which do not
    /// encode them).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Packet {
        pub kind: Kind,
        pub len: usize,
        pub dcid_len: usize,
        pub scid_len: usize,
    }

    fn varint(buf: &[u8]) -> Option<(u64, usize)> {
        let first = *buf.first()?;
        let len = 1usize << (first >> 6);
        if buf.len() < len {
            return None;
        }
        let mut value = u64::from(first & 0x3f);
        for byte in &buf[1..len] {
            value = (value << 8) | u64::from(*byte);
        }
        Some((value, len))
    }

    /// Splits an unmasked datagram into its coalesced packets. Panics on anything that is
    /// not well-formed for this protocol, which is the point: tests call it on captures.
    pub fn packets(mut datagram: &[u8]) -> Vec<Packet> {
        let mut out = Vec::new();
        while !datagram.is_empty() {
            if datagram[0] & 0x80 == 0 {
                out.push(Packet {
                    kind: Kind::Short,
                    len: datagram.len(),
                    dcid_len: 0,
                    scid_len: 0,
                });
                break;
            }
            assert_eq!(datagram[0] & 0x40, 0x40, "fixed bit");
            let version = u32::from_be_bytes(datagram[1..5].try_into().unwrap());
            assert_eq!(version, VERSION, "version field");
            let dcid_len = datagram[5] as usize;
            let mut at = 6 + dcid_len;
            let scid_len = datagram[at] as usize;
            at += 1 + scid_len;
            let kind = match (datagram[0] >> 4) & 3 {
                0 => Kind::Initial,
                1 => Kind::ZeroRtt,
                2 => Kind::Handshake,
                _ => Kind::Retry,
            };
            assert_ne!(kind, Kind::Retry, "Retry is never sent");
            if kind == Kind::Initial {
                let (token_len, used) = varint(&datagram[at..]).expect("token length");
                assert_eq!(token_len, 0, "tokens are never sent");
                at += used;
            }
            let (length, used) = varint(&datagram[at..]).expect("length");
            at += used;
            let len = at + length as usize;
            assert!(len <= datagram.len(), "packet length exceeds datagram");
            out.push(Packet {
                kind,
                len,
                dcid_len,
                scid_len,
            });
            datagram = &datagram[len..];
        }
        out
    }

    /// Masks a plain datagram (at least 32 bytes, 48 with a long header).
    pub fn mask(key: &[u8; 16], datagram: &[u8]) -> Vec<u8> {
        let long = datagram[0] & 0x80 != 0;
        assert!(datagram.len() >= if long { 48 } else { 32 });
        let split = datagram.len() - 16;
        let stream = keystream(key, &datagram[split..], split);
        let covered = if long { split } else { 16 };
        let mut out = datagram.to_vec();
        for i in 0..covered {
            out[i] ^= stream[i];
        }
        out
    }
}

pub mod hoprelay;
pub mod proxy;

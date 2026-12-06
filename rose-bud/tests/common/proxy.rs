//! Helpers for the proxy-layer tests: a `BudServer` on a loopback port with a dialer
//! that records what it is asked to do, TCP and UDP targets, a relay that adds delay
//! and one that behaves like a line with a bottleneck.

use super::{Dir, within};
use blake2::{Blake2s256, Digest};
use rose_bud::rose_core::{
    Address, BoxFuture, DefaultDialer, Destination, Dialer, Endpoint, SessionContext, TrafficHook,
};
use rose_bud::{
    BudClientConfig, BudListener, BudServer, BudServerConfig, BudUser, ServerKeys, ServerPublicKey,
    UserKey,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// BLAKE2s-256 of `data`.
pub fn hash(data: &[u8]) -> [u8; 32] {
    Blake2s256::digest(data).into()
}

pub fn destination(addr: SocketAddr) -> Destination {
    Destination::new(Address::from_ip(addr.ip()), addr.port())
}

/// Bytes counted for one user.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub tcp_up: u64,
    pub tcp_down: u64,
    pub udp_up: u64,
    pub udp_down: u64,
    pub tcp_sessions: u64,
    pub tcp_sessions_closed: u64,
}

#[derive(Default)]
struct UserCounters {
    tcp_up: AtomicU64,
    tcp_down: AtomicU64,
    udp_up: AtomicU64,
    udp_down: AtomicU64,
    tcp_sessions: AtomicU64,
    tcp_sessions_closed: AtomicU64,
}

impl TrafficHook for UserCounters {
    fn on_uplink(&self, bytes: u64) {
        self.tcp_up.fetch_add(bytes, Ordering::Relaxed);
    }

    fn on_downlink(&self, bytes: u64) {
        self.tcp_down.fetch_add(bytes, Ordering::Relaxed);
    }

    fn on_close(&self) {
        self.tcp_sessions_closed.fetch_add(1, Ordering::Relaxed);
    }
}

/// A dialer that connects directly, counts traffic per user, records every destination
/// and can redirect UDP destinations (so that tests can aim at "port 443" without
/// binding it).
#[derive(Default)]
pub struct RecordingDialer {
    users: Mutex<HashMap<String, Arc<UserCounters>>>,
    tcp_requests: Mutex<Vec<(String, String)>>,
    udp_requests: Mutex<Vec<(String, String)>>,
    udp_redirects: Mutex<HashMap<u16, SocketAddr>>,
    udp_hosts: Mutex<HashMap<String, Vec<IpAddr>>>,
    udp_hold: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    denied_users: Mutex<Vec<String>>,
}

impl RecordingDialer {
    fn counters(&self, context: &SessionContext) -> Arc<UserCounters> {
        let user = context.user.clone().unwrap_or_default();
        self.users.lock().unwrap().entry(user).or_default().clone()
    }

    /// The traffic of `user` once `done` holds for it, or what it is after two seconds.
    ///
    /// The server counts a packet or a write right after handing it to the system. The
    /// answer of an echoing destination can be back at the client before the counting
    /// thread runs again, so a test that looks the moment it has its answer waits here
    /// for the count instead; what it then asserts is unchanged.
    pub async fn traffic_when(&self, user: &str, done: impl Fn(&Traffic) -> bool) -> Traffic {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let traffic = self.traffic(user);
            if done(&traffic) || tokio::time::Instant::now() >= deadline {
                return traffic;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub fn traffic(&self, user: &str) -> Traffic {
        let users = self.users.lock().unwrap();
        let Some(counters) = users.get(user) else {
            return Traffic::default();
        };
        Traffic {
            tcp_up: counters.tcp_up.load(Ordering::Relaxed),
            tcp_down: counters.tcp_down.load(Ordering::Relaxed),
            udp_up: counters.udp_up.load(Ordering::Relaxed),
            udp_down: counters.udp_down.load(Ordering::Relaxed),
            tcp_sessions: counters.tcp_sessions.load(Ordering::Relaxed),
            tcp_sessions_closed: counters.tcp_sessions_closed.load(Ordering::Relaxed),
        }
    }

    /// `(user, destination)` of every TCP connection asked for.
    pub fn tcp_requests(&self) -> Vec<(String, String)> {
        self.tcp_requests.lock().unwrap().clone()
    }

    /// `(user, destination)` of every UDP destination resolved.
    pub fn udp_requests(&self) -> Vec<(String, String)> {
        self.udp_requests.lock().unwrap().clone()
    }

    /// Sends UDP packets addressed to any host on `port` to `target` instead.
    pub fn redirect_udp_port(&self, port: u16, target: SocketAddr) {
        self.udp_redirects.lock().unwrap().insert(port, target);
    }

    /// Resolves the UDP destination `host` to `addresses`, in that order, instead of
    /// asking the system: what a name resolves to there is not the test's to decide.
    pub fn resolve_udp_host(&self, host: &str, addresses: Vec<IpAddr>) {
        self.udp_hosts
            .lock()
            .unwrap()
            .insert(host.to_string(), addresses);
    }

    /// Makes every UDP resolution wait from now on, until [`Self::release_udp`].
    pub fn hold_udp(&self) {
        *self.udp_hold.lock().unwrap() = Some(Arc::new(tokio::sync::Semaphore::new(0)));
    }

    /// Lets the resolutions held by [`Self::hold_udp`] go on.
    pub fn release_udp(&self) {
        if let Some(hold) = self.udp_hold.lock().unwrap().take() {
            hold.close();
        }
    }

    /// Refuses every session of `user` from now on.
    pub fn deny_user(&self, user: &str) {
        self.denied_users.lock().unwrap().push(user.to_string());
    }
}

impl Dialer for RecordingDialer {
    fn connect_tcp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_bud::rose_core::Result<TcpStream>> {
        self.tcp_requests.lock().unwrap().push((
            context.user.clone().unwrap_or_default(),
            destination.to_string(),
        ));
        Box::pin(async move {
            DefaultDialer::new(Some(Duration::from_secs(5)))
                .connect_tcp(context, destination)
                .await
        })
    }

    fn open_session(
        &self,
        context: &SessionContext,
    ) -> rose_bud::rose_core::Result<Option<Arc<dyn TrafficHook>>> {
        let user = context.user.clone().unwrap_or_default();
        if self.denied_users.lock().unwrap().contains(&user) {
            return Err(rose_bud::rose_core::Error::PolicyDenied(user));
        }
        let counters = self.counters(context);
        counters.tcp_sessions.fetch_add(1, Ordering::Relaxed);
        Ok(Some(counters))
    }

    fn record_udp(&self, context: &SessionContext, up_bytes: u64, down_bytes: u64) {
        let counters = self.counters(context);
        counters.udp_up.fetch_add(up_bytes, Ordering::Relaxed);
        counters.udp_down.fetch_add(down_bytes, Ordering::Relaxed);
    }

    fn resolve_udp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_bud::rose_core::Result<Vec<SocketAddr>>> {
        self.udp_requests.lock().unwrap().push((
            context.user.clone().unwrap_or_default(),
            destination.to_string(),
        ));
        let redirect = self
            .udp_redirects
            .lock()
            .unwrap()
            .get(&destination.port)
            .copied();
        let hold = self.udp_hold.lock().unwrap().clone();
        let known = self
            .udp_hosts
            .lock()
            .unwrap()
            .get(&destination.host)
            .cloned();
        Box::pin(async move {
            if let Some(hold) = hold {
                // Closing the semaphore is what releases the waiters.
                let _ = hold.acquire().await;
            }
            if let Some(target) = redirect {
                return Ok(vec![target]);
            }
            if let Some(addresses) = known {
                return Ok(addresses
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, destination.port))
                    .collect());
            }
            Ok(
                tokio::net::lookup_host((destination.host.as_str(), destination.port))
                    .await?
                    .collect(),
            )
        })
    }
}

/// A `BudServer` on a loopback port.
pub struct ProxyServer {
    pub server: BudServer<Arc<RecordingDialer>>,
    pub dialer: Arc<RecordingDialer>,
    pub listener: Arc<BudListener>,
    pub addr: SocketAddr,
    /// The addresses of all ports the server listens on, `addr` first.
    pub ports: Vec<SocketAddr>,
    pub public_key: ServerPublicKey,
    /// The key of user `alice`.
    pub user_key: UserKey,
    /// Server-side handles of the accepted connections, in accept order.
    pub connections: Arc<Mutex<Vec<quinn::Connection>>>,
    task: JoinHandle<()>,
}

impl ProxyServer {
    /// Starts a server with one user (`alice`).
    pub async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    /// Like [`ProxyServer::start`], letting the caller adjust the configuration.
    pub async fn start_with(adjust: impl FnOnce(&mut BudServerConfig)) -> Self {
        Self::start_ports(1, adjust).await
    }

    /// A server that listens on `count` loopback ports as one listener.
    pub async fn start_ports(count: usize, adjust: impl FnOnce(&mut BudServerConfig)) -> Self {
        let keys = ServerKeys::generate();
        let public_key = keys.public_key();
        let user_key = UserKey::generate();
        let mut config = BudServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            keys,
            vec![BudUser::new("alice", user_key.clone())],
        );
        adjust(&mut config);
        let dialer = Arc::new(RecordingDialer::default());
        let server = BudServer::with_dialer(config, dialer.clone()).expect("server");
        let sockets: Vec<std::net::UdpSocket> = (0..count)
            .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").expect("bind"))
            .collect();
        let ports: Vec<SocketAddr> = sockets
            .iter()
            .map(|socket| socket.local_addr().unwrap())
            .collect();
        let listener = server.bind_sockets(sockets).expect("bind");
        let addr = listener.local_addr();
        let connections = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let (server, listener, connections) =
                (server.clone(), listener.clone(), connections.clone());
            async move {
                while let Some(incoming) = listener.accept().await {
                    connections
                        .lock()
                        .unwrap()
                        .push(incoming.connection.clone());
                    let server = server.clone();
                    tokio::spawn(async move {
                        let _ = server.serve_connection(incoming).await;
                    });
                }
            }
        });
        Self {
            server,
            dialer,
            listener,
            addr,
            ports,
            public_key,
            user_key,
            connections,
            task,
        }
    }

    /// A client configuration for `alice`, talking to the server directly.
    pub fn client_config(&self) -> BudClientConfig {
        self.client_config_via(self.addr)
    }

    /// A client configuration for `alice`, talking to `target` (a relay).
    pub fn client_config_via(&self, target: SocketAddr) -> BudClientConfig {
        self.client_config_for(target, self.user_key.clone())
    }

    pub fn client_config_for(&self, target: SocketAddr, user_key: UserKey) -> BudClientConfig {
        BudClientConfig::new(Endpoint::from(target), self.public_key, user_key)
    }

    /// The server-side handle of the `index`-th accepted connection.
    ///
    /// Waits for it: a client can finish its handshake a moment before the accept loop
    /// of this helper has recorded the connection.
    pub async fn connection(&self, index: usize) -> quinn::Connection {
        within("server-side connection", async {
            loop {
                if let Some(connection) = self.connections.lock().unwrap().get(index) {
                    return connection.clone();
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
    }

    pub fn connection_count(&self) -> usize {
        self.connections.lock().unwrap().len()
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        self.task.abort();
        self.listener.close(0u32.into(), b"");
    }
}

/// What a TCP target saw of one connection.
#[derive(Clone, Debug, Default)]
pub struct TargetConnection {
    /// Bytes received so far (a sink keeps only the first one).
    pub received: Vec<u8>,
    /// Number of bytes received so far.
    pub total: u64,
    /// Whether the peer's FIN arrived.
    pub eof: bool,
}

/// How a TCP target behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetMode {
    /// Echo every byte; close when the peer closes.
    Echo,
    /// Read until the peer's FIN, then answer `received <n> bytes` and close.
    AnswerAfterFin,
    /// Send `hello from target`, close the sending side at once, keep reading.
    GreetAndHalfClose,
    /// Send this many pattern bytes, then close.
    Source(usize),
    /// Read and discard everything.
    Sink,
    /// Accept and then neither read nor write, as a destination that hangs.
    Idle,
}

/// A TCP server on a loopback port that records what it receives.
pub struct TcpTarget {
    pub addr: SocketAddr,
    connections: Arc<Mutex<Vec<Arc<Mutex<TargetConnection>>>>>,
    task: JoinHandle<()>,
}

impl TcpTarget {
    pub async fn start(mode: TargetMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let connections = connections.clone();
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let record = Arc::new(Mutex::new(TargetConnection::default()));
                    connections.lock().unwrap().push(record.clone());
                    tokio::spawn(serve_target(stream, mode, record));
                }
            }
        });
        Self {
            addr,
            connections,
            task,
        }
    }

    pub fn destination(&self) -> Destination {
        destination(self.addr)
    }

    /// Connections accepted so far.
    pub fn accepted(&self) -> usize {
        self.connections.lock().unwrap().len()
    }

    /// What the `index`-th connection has seen so far.
    pub fn connection(&self, index: usize) -> TargetConnection {
        self.connections.lock().unwrap()[index]
            .lock()
            .unwrap()
            .clone()
    }

    /// Waits until `count` connections were accepted.
    pub async fn wait_accepted(&self, count: usize) {
        within("target accept", async {
            while self.accepted() < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
    }

    /// Waits until the `index`-th connection satisfies `condition`.
    pub async fn wait_for(
        &self,
        index: usize,
        condition: impl Fn(&TargetConnection) -> bool,
    ) -> TargetConnection {
        self.wait_accepted(index + 1).await;
        within("target condition", async {
            loop {
                let connection = self.connection(index);
                if condition(&connection) {
                    return connection;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
    }
}

impl Drop for TcpTarget {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_target(stream: TcpStream, mode: TargetMode, record: Arc<Mutex<TargetConnection>>) {
    let (mut reader, mut writer) = stream.into_split();
    let mut buffer = vec![0u8; 64 * 1024];
    match mode {
        TargetMode::Echo => loop {
            match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => {
                    record.lock().unwrap().eof = true;
                    let _ = writer.shutdown().await;
                    return;
                }
                Ok(len) => {
                    {
                        let mut record = record.lock().unwrap();
                        record.received.extend_from_slice(&buffer[..len]);
                        record.total += len as u64;
                    }
                    if writer.write_all(&buffer[..len]).await.is_err() {
                        return;
                    }
                }
            }
        },
        TargetMode::AnswerAfterFin | TargetMode::GreetAndHalfClose | TargetMode::Sink => {
            if mode == TargetMode::GreetAndHalfClose {
                let _ = writer.write_all(b"hello from target").await;
                let _ = writer.shutdown().await;
            }
            loop {
                match reader.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(len) => {
                        let mut record = record.lock().unwrap();
                        record.total += len as u64;
                        if mode == TargetMode::Sink {
                            // Sinks see a lot of data: keep the count and one byte.
                            record.received.resize(1, 0);
                        } else {
                            record.received.extend_from_slice(&buffer[..len]);
                        }
                    }
                }
            }
            let total = {
                let mut record = record.lock().unwrap();
                record.eof = true;
                record.received.len()
            };
            if mode == TargetMode::AnswerAfterFin {
                let _ = writer
                    .write_all(format!("received {total} bytes").as_bytes())
                    .await;
                let _ = writer.shutdown().await;
            }
        }
        TargetMode::Idle => {
            // Holding both halves keeps the connection open without taking a byte.
            std::future::pending::<()>().await;
            drop((reader, writer));
        }
        TargetMode::Source(total) => {
            let chunk = super::pattern(64 * 1024, 11);
            let mut sent = 0;
            while sent < total {
                let take = chunk.len().min(total - sent);
                if writer.write_all(&chunk[..take]).await.is_err() {
                    return;
                }
                sent += take;
            }
            let _ = writer.shutdown().await;
            // Wait for the peer to close, so that nothing is cut off.
            while matches!(reader.read(&mut buffer).await, Ok(len) if len > 0) {}
        }
    }
}

/// A UDP server on a loopback port that echoes every datagram and records its source.
pub struct UdpEcho {
    pub addr: SocketAddr,
    sources: Arc<Mutex<Vec<SocketAddr>>>,
    task: JoinHandle<()>,
}

impl UdpEcho {
    pub async fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
        let addr = socket.local_addr().unwrap();
        let sources = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let sources = sources.clone();
            async move {
                let mut buffer = vec![0u8; 65_535];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    sources.lock().unwrap().push(from);
                    let _ = socket.send_to(&buffer[..len], from).await;
                }
            }
        });
        Self {
            addr,
            sources,
            task,
        }
    }

    pub fn destination(&self) -> Destination {
        destination(self.addr)
    }

    /// The source address of every datagram received so far.
    pub fn sources(&self) -> Vec<SocketAddr> {
        self.sources.lock().unwrap().clone()
    }
}

impl Drop for UdpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A UDP relay between one client and the server that delays every datagram by a fixed
/// time in each direction, to give loopback a round-trip time.
pub struct DelayRelay {
    pub addr: SocketAddr,
    /// Whether datagrams towards the server, and towards the client, are dropped.
    cut: [Arc<AtomicBool>; 2],
    tasks: Vec<JoinHandle<()>>,
}

impl DelayRelay {
    pub async fn start(server: SocketAddr, one_way: Duration) -> Self {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind relay"));
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind relay"));
        let addr = front.local_addr().unwrap();
        let client = Arc::new(Mutex::new(None::<SocketAddr>));
        let cut = [
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        ];
        let (up_tx, mut up_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let (down_tx, mut down_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let mut tasks = Vec::new();
        // Readers stamp each datagram with its delivery time.
        tasks.push(tokio::spawn({
            let (front, client, cut) = (front.clone(), client.clone(), cut[0].clone());
            async move {
                let mut buffer = vec![0u8; 65_535];
                while let Ok((len, from)) = front.recv_from(&mut buffer).await {
                    *client.lock().unwrap() = Some(from);
                    if !cut.load(Ordering::Relaxed) {
                        let _ = up_tx.send((Instant::now() + one_way, buffer[..len].to_vec()));
                    }
                }
            }
        }));
        tasks.push(tokio::spawn({
            let (back, cut) = (back.clone(), cut[1].clone());
            async move {
                let mut buffer = vec![0u8; 65_535];
                while let Ok((len, from)) = back.recv_from(&mut buffer).await {
                    if from == server && !cut.load(Ordering::Relaxed) {
                        let _ = down_tx.send((Instant::now() + one_way, buffer[..len].to_vec()));
                    }
                }
            }
        }));
        // Writers deliver in order when the time has come.
        tasks.push(tokio::spawn(async move {
            while let Some((at, data)) = up_rx.recv().await {
                tokio::time::sleep_until(at.into()).await;
                let _ = back.send_to(&data, server).await;
            }
        }));
        tasks.push(tokio::spawn(async move {
            while let Some((at, data)) = down_rx.recv().await {
                tokio::time::sleep_until(at.into()).await;
                let to = *client.lock().unwrap();
                if let Some(to) = to {
                    let _ = front.send_to(&data, to).await;
                }
            }
        }));
        Self { addr, cut, tasks }
    }

    /// Drops every datagram of one direction from now on: the side that sends the
    /// other way gets no acknowledgement any more, and hears nothing else either.
    pub fn cut(&self, dir: Dir) {
        let index = match dir {
            Dir::ToServer => 0,
            Dir::ToClient => 1,
        };
        self.cut[index].store(true, Ordering::Relaxed);
    }
}

impl Drop for DelayRelay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// What a [`LinkRelay`] did to the datagrams of one direction.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinkCounters {
    pub forwarded: u64,
    /// Dropped because the queue in front of the bottleneck was full.
    pub queue_drops: u64,
    /// Dropped by the line, whatever the queue.
    pub random_drops: u64,
}

struct LinkState {
    /// When the bottleneck has sent what it accepted so far.
    busy_until: Instant,
    counters: LinkCounters,
    random: u64,
}

/// A UDP relay between one client and the server that behaves like a line: a
/// bottleneck of a given rate with a tail-drop queue in front of it, a propagation
/// delay, and optionally random loss. The same in both directions, each with its own
/// queue.
pub struct LinkRelay {
    pub addr: SocketAddr,
    /// Bytes per second; may be changed while the relay runs.
    rate: Arc<AtomicU64>,
    up: Arc<Mutex<LinkState>>,
    down: Arc<Mutex<LinkState>>,
    tasks: Vec<JoinHandle<()>>,
}

/// Shape of a [`LinkRelay`].
#[derive(Clone, Copy, Debug)]
pub struct Link {
    /// Bytes per second.
    pub rate: u64,
    pub one_way: Duration,
    /// How much the bottleneck queues, as the time it takes to send it.
    pub queue: Duration,
    /// Datagrams lost by the line, per thousand.
    pub loss_permille: u32,
}

impl LinkRelay {
    pub async fn start(server: SocketAddr, link: Link) -> Self {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind relay"));
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind relay"));
        let addr = front.local_addr().unwrap();
        let client = Arc::new(Mutex::new(None::<SocketAddr>));
        let rate = Arc::new(AtomicU64::new(link.rate));
        let state = |seed: u64| {
            Arc::new(Mutex::new(LinkState {
                busy_until: Instant::now(),
                counters: LinkCounters::default(),
                random: seed,
            }))
        };
        let (up, down) = (state(0x9e37_79b9_7f4a_7c15), state(0x2545_f491_4f6c_dd1d));
        // Decides the fate of one datagram: its delivery time, or `None` for a drop.
        let schedule = {
            let rate = rate.clone();
            move |state: &Mutex<LinkState>, len: usize| -> Option<Instant> {
                let mut state = state.lock().unwrap();
                let now = Instant::now();
                state.random = state
                    .random
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                if ((state.random >> 33) % 1000) < u64::from(link.loss_permille) {
                    state.counters.random_drops += 1;
                    return None;
                }
                let start = state.busy_until.max(now);
                if start - now > link.queue {
                    state.counters.queue_drops += 1;
                    return None;
                }
                let rate = rate.load(Ordering::Relaxed).max(1);
                state.busy_until = start + Duration::from_secs_f64(len as f64 / rate as f64);
                state.counters.forwarded += 1;
                Some(state.busy_until + link.one_way)
            }
        };
        let (up_tx, mut up_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let (down_tx, mut down_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let mut tasks = Vec::new();
        tasks.push(tokio::spawn({
            let (front, client, up, schedule) =
                (front.clone(), client.clone(), up.clone(), schedule.clone());
            async move {
                let mut buffer = vec![0u8; 65_535];
                while let Ok((len, from)) = front.recv_from(&mut buffer).await {
                    *client.lock().unwrap() = Some(from);
                    if let Some(at) = schedule(&up, len) {
                        let _ = up_tx.send((at, buffer[..len].to_vec()));
                    }
                }
            }
        }));
        tasks.push(tokio::spawn({
            let (back, down) = (back.clone(), down.clone());
            async move {
                let mut buffer = vec![0u8; 65_535];
                while let Ok((len, from)) = back.recv_from(&mut buffer).await {
                    if from == server
                        && let Some(at) = schedule(&down, len)
                    {
                        let _ = down_tx.send((at, buffer[..len].to_vec()));
                    }
                }
            }
        }));
        tasks.push(tokio::spawn(async move {
            while let Some((at, data)) = up_rx.recv().await {
                tokio::time::sleep_until(at.into()).await;
                let _ = back.send_to(&data, server).await;
            }
        }));
        tasks.push(tokio::spawn(async move {
            while let Some((at, data)) = down_rx.recv().await {
                tokio::time::sleep_until(at.into()).await;
                let to = *client.lock().unwrap();
                if let Some(to) = to {
                    let _ = front.send_to(&data, to).await;
                }
            }
        }));
        Self {
            addr,
            rate,
            up,
            down,
            tasks,
        }
    }

    /// Changes the rate of the bottleneck, in bytes per second.
    pub fn set_rate(&self, rate: u64) {
        self.rate.store(rate, Ordering::Relaxed);
    }

    /// What happened to the datagrams towards the client so far.
    pub fn down(&self) -> LinkCounters {
        self.down.lock().unwrap().counters
    }

    /// What happened to the datagrams towards the server so far.
    pub fn up(&self) -> LinkCounters {
        self.up.lock().unwrap().counters
    }
}

impl Drop for LinkRelay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

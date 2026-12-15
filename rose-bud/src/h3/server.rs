//! The QUIC side of the HTTP/3 appearance's server: who gets a connection, what a
//! connection that has not authenticated may do, and how one becomes a tunnel.

use super::codec::{
    self, FRAME_DATA, FRAME_HEADERS, Fault, H3_EXCESSIVE_LOAD, H3_FRAME_ERROR, H3_FRAME_UNEXPECTED,
    H3_GENERAL_PROTOCOL_ERROR, H3_MESSAGE_ERROR, H3_NO_ERROR, H3_REQUEST_INCOMPLETE,
    H3_REQUEST_REJECTED, MAX_FIELD_SECTION, Request,
};
use super::conn::{self, FrameReader, ReadFailure};
use super::site::{Response, StaticSite, http_date_now};
use super::{
    ALPN, H3Limits, H3ServerConfig, MAX_REQUEST_BODY, PRE_AUTH_BIDI_STREAMS,
    PRE_AUTH_RECEIVE_WINDOW, PRE_AUTH_SEND_WINDOW, UNI_STREAMS,
};
use crate::config::{BudTransport, MAX_CLIENT_HELLO, MAX_SERVER_SETTINGS};
use crate::congestion::{ClosePass, Deferred, SharedControllerFactory, cubic_factory};
use crate::crypto;
use crate::keys::{ServerKeys, UID_LEN, UserKey};
use crate::listener::{
    BudIncoming, BudListenerConfig, BudUser, CongestionSelector, ServerSettings, build_user_table,
};
use crate::noise::{self, Binding, Message1, ServerHandshake};
use crate::packet::BudCipher;
use crate::socket::{BudSocket, SocketCounters};
use crate::{Error, Result};
use bytes::Bytes;
use quinn::{Connection, RecvStream, SendStream, VarInt};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use zeroize::Zeroizing;

/// The most that is passed over on a request stream in frames of unknown types,
/// two bytes counted for each of them and for each DATA frame: a frame can be empty,
/// and what is bounded here is also how many frames a request may be made of.
const MAX_UNKNOWN_FRAME_BYTES: u64 = 16 << 10;
/// How long a connection that is closed with nothing under way is kept so that the
/// GOAWAY frame before the close can leave: twice the round trip, within these.
const GOAWAY_LINGER: (Duration, Duration) = (Duration::from_millis(20), Duration::from_millis(250));

/// Counters of the appearance, for [`crate::BudStats`].
#[derive(Default)]
pub(crate) struct Counters {
    pub(crate) authenticated: AtomicU64,
    pub(crate) auth_failures: AtomicU64,
    pub(crate) refused: AtomicU64,
    pub(crate) retried: AtomicU64,
    pub(crate) requests: AtomicU64,
    pub(crate) tcp_connections: AtomicU64,
    /// Times a message 1 was read, the listener's own stand-in included.
    pub(crate) handshake_reads: AtomicU64,
}

/// What an address counts as when connections are counted per address: an IPv4
/// address, or the first 64 bits of an IPv6 address, since whoever has one address
/// of such a network has all of them.
pub(crate) fn address_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let network = u128::from(v6) & !u128::from(u64::MAX);
            IpAddr::V6(Ipv6Addr::from(network))
        }
    }
}

#[derive(Default)]
struct Held {
    total: usize,
    by_address: HashMap<IpAddr, usize>,
}

/// The places for connections that have not authenticated: so many in all, so many
/// of one address.
pub(crate) struct Slots {
    max: usize,
    per_address: usize,
    held: Mutex<Held>,
}

/// What a new connection attempt gets.
pub(crate) enum Entry {
    /// A place, kept until the value is dropped.
    Slot(Slot),
    /// No place yet: the address has to be validated first.
    Retry,
    /// No place.
    Refuse,
}

/// One place of [`Slots`].
pub(crate) struct Slot {
    slots: Arc<Slots>,
    address: IpAddr,
}

impl Slots {
    pub(crate) fn new(max: usize, per_address: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            per_address,
            held: Mutex::default(),
        })
    }

    /// Asks for a place for a connection from `remote`. With the places, or those of
    /// its address, half taken, an attempt whose address is not validated is told to
    /// validate it; with all of either taken it is refused.
    pub(crate) fn enter(self: &Arc<Self>, remote: IpAddr, validated: bool) -> Entry {
        let address = address_key(remote);
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let of_address = held.by_address.get(&address).copied().unwrap_or(0);
        if held.total >= self.max || of_address >= self.per_address {
            return Entry::Refuse;
        }
        if !validated && (held.total * 2 >= self.max || of_address * 2 >= self.per_address.max(2)) {
            return Entry::Retry;
        }
        held.total += 1;
        *held.by_address.entry(address).or_insert(0) += 1;
        Entry::Slot(Slot {
            slots: self.clone(),
            address,
        })
    }

    /// Places taken now.
    pub(crate) fn taken(&self) -> usize {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).total
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self.slots.held.lock().unwrap_or_else(|e| e.into_inner());
        held.total = held.total.saturating_sub(1);
        if let Some(count) = held.by_address.get_mut(&self.address) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.by_address.remove(&self.address);
            }
        }
    }
}

type UserTable = HashMap<[u8; UID_LEN], Arc<BudUser>>;

/// State shared by the accept loop, the connections and the TCP fallback.
pub(crate) struct Shared {
    keys: ServerKeys,
    users: RwLock<UserTable>,
    /// As in the other appearance: the key a message 1 with an unknown user id is
    /// opened under.
    stand_in: Zeroizing<[u8; 32]>,
    settings: ServerSettings,
    selector: Option<CongestionSelector>,
    /// The listener's transport settings, for what a connection gets once it has
    /// authenticated.
    transport: BudTransport,
    pub(crate) site: Arc<StaticSite>,
    /// The hash of the authentication path, which is compared with the hash of a
    /// request's path: in constant time, whatever the lengths.
    auth_path: [u8; crypto::HASH_LEN],
    pub(crate) limits: H3Limits,
    /// A message 1 nobody sent: a valid public key and random bytes. It is read in
    /// place of a request body that cannot be a message 1 or may not count as one, so
    /// that every request that is not GET or HEAD costs one X25519 operation.
    stand_in_message: Vec<u8>,
    pub(crate) counters: Counters,
    pub(crate) slots: Arc<Slots>,
    /// The places of the TCP fallback's connections.
    pub(crate) tcp_slots: Arc<Slots>,
    /// Set when the listener is closed or dropped.
    pub(crate) closing: watch::Sender<bool>,
    incoming: mpsc::Sender<BudIncoming>,
}

impl Shared {
    fn lookup_user(&self, uid: &[u8; UID_LEN]) -> Option<Arc<BudUser>> {
        self.users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(uid)
            .cloned()
    }

    pub(crate) fn set_users(&self, users: Vec<BudUser>) -> Result<()> {
        let table = build_user_table(users, &self.keys.public_key())?;
        *self.users.write().unwrap_or_else(|e| e.into_inner()) = table;
        Ok(())
    }

    /// Stops what the listener started: the connections that have not authenticated
    /// are closed, the tunnels are not.
    pub(crate) fn close(&self) {
        self.closing.send_replace(true);
    }

    /// Resolves when the listener is closed or dropped.
    pub(crate) async fn closed(&self) {
        let mut closing = self.closing.subscribe();
        let _ = closing.wait_for(|closing| *closing).await;
    }
}

/// The transport settings of a connection before it has authenticated: the
/// listener's, with the windows and stream counts of a web server that expects
/// requests. What can be raised later is raised when the connection authenticates;
/// the window of one stream and the idle timeout cannot, and stay the listener's.
fn pre_auth_transport(listener: &BudTransport) -> BudTransport {
    let mut transport = listener.clone();
    transport.max_concurrent_bidi_streams = transport
        .max_concurrent_bidi_streams
        .min(PRE_AUTH_BIDI_STREAMS);
    transport.max_concurrent_uni_streams = UNI_STREAMS;
    transport.receive_window = transport.receive_window.min(PRE_AUTH_RECEIVE_WINDOW);
    transport.send_window = transport.send_window.min(PRE_AUTH_SEND_WINDOW);
    transport
}

/// How the accept loop makes a connection.
struct Accepting {
    /// With a selector every connection has a controller that can be chosen later,
    /// and so a transport configuration of its own.
    deferred: Option<(BudTransport, quinn::ServerConfig, SharedControllerFactory)>,
    pass: Arc<ClosePass>,
}

impl Accepting {
    fn accept(
        &self,
        incoming: quinn::Incoming,
    ) -> Option<(quinn::Connecting, Option<Arc<Deferred>>)> {
        let Some((transport, base, first)) = &self.deferred else {
            return Some((incoming.accept().ok()?, None));
        };
        let deferred = Deferred::new(first.clone());
        let mut transport = transport.clone();
        transport.congestion = Some(self.pass.wrap(Some(deferred.factory())));
        // The listener's transport was built when it was bound; only the controller
        // differs here, so building cannot fail in practice.
        let mut transport = transport.build().ok()?;
        // Fixed when the connection is made, and the controller is not known then: a
        // connection that may come to run Brutal sends without segmentation offload.
        transport.enable_segmentation_offload(false);
        let mut config = base.clone();
        config.transport_config(Arc::new(transport));
        let connecting = incoming.accept_with(Arc::new(config)).ok()?;
        Some((connecting, Some(deferred)))
    }
}

/// What [`start`] hands the listener.
pub(crate) struct Started {
    pub(crate) shared: Arc<Shared>,
    pub(crate) socket: Arc<BudSocket>,
    pub(crate) endpoint: quinn::Endpoint,
    pub(crate) local_addr: SocketAddr,
    pub(crate) tcp_local_addr: Option<SocketAddr>,
    pub(crate) incoming: mpsc::Receiver<BudIncoming>,
    pub(crate) tasks: Vec<JoinHandle<()>>,
}

/// Starts serving the appearance on `udp`, and the site over HTTPS on `tcp` if there
/// is one. Must be called inside a Tokio runtime.
pub(crate) fn start(
    udp: std::net::UdpSocket,
    tcp: Option<std::net::TcpListener>,
    config: BudListenerConfig,
    h3: H3ServerConfig,
    pass: Arc<ClosePass>,
    socket_counters: Arc<SocketCounters>,
) -> Result<Started> {
    h3.validate()?;
    if matches!(&config.settings, ServerSettings::Static(bytes) if bytes.len() > MAX_SERVER_SETTINGS)
    {
        return Err(Error::Config("server settings exceed MAX_SERVER_SETTINGS"));
    }
    if config.accept_backlog == 0 {
        return Err(Error::Config("accept_backlog must be non-zero"));
    }
    let site = Arc::new(StaticSite::load(&h3.site_dir)?);
    let users = build_user_table(config.users, &config.keys.public_key())?;

    let pre_auth = pre_auth_transport(&config.transport);
    let first = config
        .transport
        .congestion
        .clone()
        .unwrap_or_else(cubic_factory);
    let mut transport = pre_auth.clone();
    transport.congestion = Some(pass.wrap(Some(first.clone())));
    let mut transport = transport.build()?;
    if config.congestion_selector.is_some() {
        transport.enable_segmentation_offload(false);
    }
    // No early data and no session tickets: a request that authenticates is bound to
    // the handshake of its connection, and there is nothing a resumed one would save.
    let server_config =
        rose_core::quic::build_server_config_with_options(&h3.tls, Some(&[ALPN]), transport, 0)
            .map_err(Error::Core)?;

    let socket = Arc::new(BudSocket::plain(udp, socket_counters)?);
    let local_addr = quinn::AsyncUdpSocket::local_addr(&*socket)?;
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        rose_core::quic::build_endpoint_config(),
        Some(server_config.clone()),
        socket.clone(),
        Arc::new(quinn::TokioRuntime),
    )?;

    let (sender, incoming) = mpsc::channel(config.accept_backlog);
    let stand_in_message = stand_in_message();
    let shared = Arc::new(Shared {
        keys: config.keys,
        users: RwLock::new(users),
        stand_in: Zeroizing::new(crypto::random_array()),
        settings: config.settings,
        selector: config.congestion_selector.clone(),
        transport: config.transport,
        site,
        auth_path: crypto::hash(&[h3.auth_path.as_bytes()]),
        slots: Slots::new(
            h3.limits.max_unauthenticated,
            h3.limits.max_unauthenticated_per_ip,
        ),
        tcp_slots: Slots::new(
            h3.limits.max_tcp_connections,
            (h3.limits.max_tcp_connections / 16).max(1),
        ),
        limits: h3.limits,
        stand_in_message,
        counters: Counters::default(),
        closing: watch::Sender::new(false),
        incoming: sender,
    });

    let accepting = Accepting {
        deferred: config
            .congestion_selector
            .is_some()
            .then_some((pre_auth, server_config, first)),
        pass,
    };
    // The TCP side first: it is the one that can still fail, and nothing may be
    // running then that would keep the UDP socket.
    let mut tasks = Vec::new();
    let mut tcp_local_addr = None;
    if let Some(tcp) = tcp {
        let (address, task) = super::tcp::start(tcp, &h3.tls, shared.clone(), local_addr.port())?;
        tcp_local_addr = Some(address);
        tasks.push(task);
    }
    tasks.push(tokio::spawn(accept_loop(
        endpoint.clone(),
        shared.clone(),
        accepting,
    )));

    Ok(Started {
        shared,
        socket,
        endpoint,
        local_addr,
        tcp_local_addr,
        incoming,
        tasks,
    })
}

/// A message 1 with the public key of a secret nobody keeps and random bytes for the
/// rest. Reading it costs what reading any message 1 from somebody without the
/// server's public key costs: the X25519 operation, and a hint that does not open.
fn stand_in_message() -> Vec<u8> {
    let mut message = vec![0u8; noise::MSG1_FIXED_LEN + crypto::TAG_LEN];
    crypto::random(&mut message);
    // The timestamp field, the public key, and behind the hint the length of the rest.
    message[..4].fill(0);
    message[4..36].copy_from_slice(&crypto::public_key(&crypto::random_array()));
    message[noise::MSG1_FIXED_LEN - 2..noise::MSG1_FIXED_LEN]
        .copy_from_slice(&(crypto::TAG_LEN as u16).to_be_bytes());
    message
}

/// Gives every connection attempt a place, a Retry packet or a refusal.
async fn accept_loop(endpoint: quinn::Endpoint, shared: Arc<Shared>, accepting: Accepting) {
    while let Some(incoming) = endpoint.accept().await {
        let entry = shared.slots.enter(
            incoming.remote_address().ip(),
            incoming.remote_address_validated(),
        );
        match entry {
            Entry::Refuse => {
                shared.counters.refused.fetch_add(1, Ordering::Relaxed);
                incoming.refuse();
            }
            // An attempt that comes back with the token of a Retry packet is
            // validated, and is not asked again.
            Entry::Retry => {
                shared.counters.retried.fetch_add(1, Ordering::Relaxed);
                let _ = incoming.retry();
            }
            Entry::Slot(slot) => {
                let Some((connecting, deferred)) = accepting.accept(incoming) else {
                    continue;
                };
                tokio::spawn(serve_connection(shared.clone(), connecting, deferred, slot));
            }
        }
    }
}

/// The cipher of a TLS 1.3 connection, as the other appearance names ciphers.
fn cipher_of(connection: &Connection) -> Option<(BudCipher, bool)> {
    let data = connection
        .handshake_data()?
        .downcast::<rose_core::quic::HandshakeData>()
        .ok()?;
    let cipher = match u16::from(data.cipher_suite?) {
        0x1301 => BudCipher::Aes128Gcm,
        0x1302 => BudCipher::Aes256Gcm,
        0x1303 => BudCipher::ChaCha20Poly1305,
        _ => return None,
    };
    Some((cipher, data.protocol.as_deref() == Some(ALPN.as_bytes())))
}

/// Requests of a connection that are being served.
#[derive(Default)]
struct InFlight {
    count: AtomicUsize,
    none: Notify,
}

struct Serving(Arc<InFlight>);

impl InFlight {
    fn enter(self: &Arc<Self>) -> Serving {
        self.count.fetch_add(1, Ordering::AcqRel);
        Serving(self.clone())
    }

    fn any(&self) -> bool {
        self.count.load(Ordering::Acquire) > 0
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.none.notify_one();
        }
    }
}

/// A request authenticated: the connection is to become a tunnel.
struct Handoff {
    incoming: BudIncoming,
    /// The congestion control the tunnel is to have, where it is not the
    /// listener's.
    chosen: Option<SharedControllerFactory>,
    /// Answered with `true` once the request loop has stopped taking streams and the
    /// connection waits to be accepted from the listener, and with `false` when the
    /// listener has no room for it or the connection has been told to go away.
    done: oneshot::Sender<bool>,
}

/// What became of a request that is neither GET nor HEAD.
enum Verdict {
    /// It authenticated the connection; this is message 2.
    Accepted(Vec<u8>),
    /// It would have, but the listener cannot take the connection now.
    Busy,
    /// Anything else.
    Refused,
}

/// One connection, as its requests see it.
struct Session {
    shared: Arc<Shared>,
    connection: Connection,
    /// Keying material exported from the TLS connection, which a message 1 has to be
    /// made for.
    ekm: [u8; 32],
    cipher: BudCipher,
    deferred: Option<Arc<Deferred>>,
    /// Whether a request that is not GET or HEAD has come. Only the first one can
    /// authenticate.
    attempted: AtomicBool,
    handoff: mpsc::Sender<Handoff>,
}

/// Serves one connection until it authenticates, is closed, or has had its time.
async fn serve_connection(
    shared: Arc<Shared>,
    connecting: quinn::Connecting,
    deferred: Option<Arc<Deferred>>,
    slot: Slot,
) {
    let limits = &shared.limits;
    let born = Instant::now();
    let connection = tokio::select! {
        connection = tokio::time::timeout(limits.handshake_timeout, connecting) => {
            match connection {
                Ok(Ok(connection)) => connection,
                // Dropping the attempt closes it.
                _ => return,
            }
        }
        () = shared.closed() => return,
    };
    let mut ekm = [0u8; 32];
    let exported = connection
        .export_keying_material(&mut ekm, noise::H3_EXPORTER_LABEL, b"")
        .is_ok();
    let Some((cipher, true)) = cipher_of(&connection).filter(|_| exported) else {
        conn::close(&connection, H3_GENERAL_PROTOCOL_ERROR);
        return;
    };
    let control = conn::start_streams(&connection);

    let (handoff, mut handoffs) = mpsc::channel(1);
    let session = Arc::new(Session {
        shared: shared.clone(),
        connection: connection.clone(),
        ekm,
        cipher,
        deferred,
        attempted: AtomicBool::new(false),
        handoff,
    });
    let in_flight = Arc::new(InFlight::default());

    let oldest = born + limits.max_age;
    let mut idle = Instant::now() + limits.idle_timeout;
    let mut requests = 0u32;
    // The first request stream this server will not serve, for GOAWAY.
    let mut next_stream = 0u64;
    // Set when no more requests are taken: what is under way may finish until then.
    let mut draining: Option<Instant> = None;
    loop {
        let deadline = draining.unwrap_or(idle.min(oldest));
        tokio::select! {
            biased;
            // Before anything else: once a request has authenticated, no stream is
            // taken here any more. The request waits for the answer before it writes
            // its response, so every stream the client opens on hearing of its
            // success is one this loop never saw.
            Some(handoff) = handoffs.recv() => {
                // A connection that was told GOAWAY has been promised that no
                // stream from there on is served: it does not become a tunnel, whose
                // streams those would be.
                let room = match draining {
                    None => shared.incoming.try_reserve().ok(),
                    Some(_) => None,
                };
                let Some(room) = room else {
                    let _ = handoff.done.send(false);
                    continue;
                };
                // All of it before the listener hands the connection out: whoever
                // accepts it finds the tunnel's limits and the tunnel's congestion
                // control, which the first packet sent from here on is under. What a
                // web server's client gets is not what a tunnel needs.
                let transport = &shared.transport;
                connection.set_receive_window(VarInt::from_u32(transport.receive_window));
                connection.set_max_concurrent_bi_streams(VarInt::from_u32(
                    transport.max_concurrent_bidi_streams,
                ));
                connection.set_send_window(transport.send_window);
                if let (Some(deferred), Some(chosen)) = (&session.deferred, handoff.chosen) {
                    deferred.select(chosen);
                }
                drop(slot);
                shared.counters.authenticated.fetch_add(1, Ordering::Relaxed);
                room.send(handoff.incoming);
                let _ = handoff.done.send(true);
                return;
            }
            _ = connection.closed() => return,
            () = shared.closed() => break,
            () = tokio::time::sleep_until(deadline) => {
                let now = Instant::now();
                if draining.is_some() {
                    break;
                }
                if now < oldest && in_flight.any() {
                    // A response that is still being taken is no silence.
                    idle = now + limits.idle_timeout;
                    continue;
                }
                // Not waited for: see `send_goaway`.
                conn::send_goaway(&control, next_stream, limits.request_timeout);
                draining = Some(now + limits.request_timeout);
            }
            () = in_flight.none.notified(), if draining.is_some() => {
                if !in_flight.any() {
                    break;
                }
            }
            stream = connection.accept_bi(), if draining.is_none() => {
                let Ok((send, recv)) = stream else { return };
                requests += 1;
                shared.counters.requests.fetch_add(1, Ordering::Relaxed);
                next_stream = next_stream.max(VarInt::from(recv.id()).into_inner() + 4);
                idle = Instant::now() + limits.idle_timeout;
                tokio::spawn(session.clone().serve_request(send, recv, in_flight.enter()));
                if requests >= limits.max_requests {
                    conn::send_goaway(&control, next_stream, limits.request_timeout);
                    draining = Some(Instant::now() + limits.request_timeout);
                }
            }
            // Nothing reads the datagrams of a connection that has not authenticated.
            datagram = connection.read_datagram() => {
                if datagram.is_err() {
                    return;
                }
            }
        }
        if draining.is_some() && !in_flight.any() {
            break;
        }
    }
    // The frame before the close only leaves when the close waits for it.
    let (least, most) = GOAWAY_LINGER;
    tokio::select! {
        () = tokio::time::sleep((connection.rtt() * 2).clamp(least, most)) => {}
        _ = connection.closed() => {}
    }
    conn::close(&connection, H3_NO_ERROR);
}

/// A request, read to its end or as far as it is read.
struct Received {
    request: Request,
    body: Vec<u8>,
    /// Whether the stream was read to its end. It is not when the body is longer
    /// than [`MAX_REQUEST_BODY`].
    whole: bool,
}

/// Reads one request: a HEADERS frame, DATA frames, at most one more HEADERS frame
/// (trailers), frames of unknown types anywhere. Every request is read like this,
/// whatever its method and path.
async fn read_request(recv: &mut RecvStream) -> std::result::Result<Received, ReadFailure> {
    let mut reader = FrameReader::new(recv);
    let mut unknown = MAX_UNKNOWN_FRAME_BYTES;
    let mut pass_over = |len: u64| {
        unknown = unknown
            .checked_sub(len.saturating_add(2))
            .ok_or(Fault::Connection(H3_EXCESSIVE_LOAD))?;
        Ok::<_, Fault>(())
    };
    let frame_len = |len: Option<u64>| len.ok_or(Fault::Connection(H3_FRAME_ERROR));

    // The header section.
    let section = loop {
        let frame_type = reader
            .varint()
            .await?
            .ok_or(Fault::Stream(H3_REQUEST_INCOMPLETE))?;
        let len = frame_len(reader.varint().await?)?;
        if !codec::allowed_on_request_stream(frame_type) || frame_type == FRAME_DATA {
            return Err(Fault::Connection(H3_FRAME_UNEXPECTED).into());
        }
        if frame_type == FRAME_HEADERS {
            if len > MAX_FIELD_SECTION as u64 {
                return Err(Fault::Stream(H3_EXCESSIVE_LOAD).into());
            }
            break reader.bytes(len as usize).await?;
        }
        pass_over(len)?;
        reader.skip(len).await?;
    };
    let request = codec::parse_request(&codec::decode_field_section(&section)?)?;

    // The body, and what may follow it.
    let mut body = Vec::new();
    let mut trailers = false;
    let whole = loop {
        let Some(frame_type) = reader.varint().await? else {
            break true;
        };
        let len = frame_len(reader.varint().await?)?;
        if !codec::allowed_on_request_stream(frame_type) {
            return Err(Fault::Connection(H3_FRAME_UNEXPECTED).into());
        }
        match frame_type {
            FRAME_DATA if trailers => return Err(Fault::Connection(H3_FRAME_UNEXPECTED).into()),
            FRAME_DATA => {
                // The body is bounded by its bytes; the number of frames it comes
                // in, which may all be empty, by this.
                pass_over(0)?;
                if body.len() as u64 + len > MAX_REQUEST_BODY as u64 {
                    break false;
                }
                body.extend_from_slice(&reader.bytes(len as usize).await?);
            }
            FRAME_HEADERS if trailers => {
                return Err(Fault::Connection(H3_FRAME_UNEXPECTED).into());
            }
            FRAME_HEADERS => {
                if len > MAX_FIELD_SECTION as u64 {
                    return Err(Fault::Stream(H3_EXCESSIVE_LOAD).into());
                }
                let section = reader.bytes(len as usize).await?;
                // Trailers have no pseudo-header fields (RFC 9114 section 4.3).
                if codec::decode_field_section(&section)?
                    .iter()
                    .any(|(name, _)| name.starts_with(':'))
                {
                    return Err(Fault::Stream(H3_MESSAGE_ERROR).into());
                }
                trailers = true;
            }
            _ => {
                pass_over(len)?;
                reader.skip(len).await?;
            }
        }
    };
    if whole
        && request
            .content_length
            .is_some_and(|length| length != body.len() as u64)
    {
        return Err(Fault::Stream(H3_MESSAGE_ERROR).into());
    }
    Ok(Received {
        request,
        body,
        whole,
    })
}

/// Writes a response and waits until the client has all of it, or wants no more.
async fn write_response(send: &mut SendStream, response: &Response, body: bool) {
    let date = http_date_now();
    let status = response.status.to_string();
    let fields = response.fields(&date);
    let mut all = Vec::with_capacity(1 + fields.len());
    all.push((":status", status.as_str()));
    all.extend(fields.iter().map(|(name, value)| (*name, value.as_str())));
    let mut head = codec::headers_frame(&all);
    let body = body && !response.body.is_empty();
    if body {
        head.extend_from_slice(&codec::frame_header(FRAME_DATA, response.body.len() as u64));
    }
    if send.write_all(&head).await.is_err() {
        return;
    }
    if body && send.write_chunk(response.body.clone()).await.is_err() {
        return;
    }
    let _ = send.finish();
    let _ = send.stopped().await;
}

impl Session {
    async fn serve_request(
        self: Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
        _serving: Serving,
    ) {
        let timeout = self.shared.limits.request_timeout;
        let received = match tokio::time::timeout(timeout, read_request(&mut recv)).await {
            Ok(Ok(received)) => received,
            Ok(Err(ReadFailure::Gone)) => return,
            Ok(Err(ReadFailure::Fault(Fault::Connection(code)))) => {
                conn::close(&self.connection, code);
                return;
            }
            Ok(Err(ReadFailure::Fault(Fault::Stream(code)))) => {
                let _ = send.reset(VarInt::from_u32(code));
                let _ = recv.stop(VarInt::from_u32(code));
                return;
            }
            // A request that does not come.
            Err(_) => {
                let _ = send.reset(VarInt::from_u32(H3_REQUEST_REJECTED));
                let _ = recv.stop(VarInt::from_u32(H3_REQUEST_REJECTED));
                return;
            }
        };
        if !received.whole {
            // The response is complete without the rest (RFC 9114 section 4.1.1).
            let _ = recv.stop(VarInt::from_u32(H3_NO_ERROR));
        }
        let method = received.request.method.as_str();
        if matches!(method, "GET" | "HEAD") {
            let response = self.shared.site.get(&received.request.path);
            write_response(&mut send, &response, method == "GET").await;
            return;
        }
        let response = match self.authenticate(&received).await {
            Verdict::Accepted(message2) => Response {
                status: 200,
                content_type: "application/octet-stream",
                body: Bytes::from(message2),
                location: None,
                allow: false,
            },
            Verdict::Busy => Response::unavailable(),
            Verdict::Refused => {
                self.shared
                    .counters
                    .auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                Response::method_not_allowed()
            }
        };
        write_response(&mut send, &response, true).await;
    }

    /// Whether the request authenticates the connection.
    ///
    /// Every request that comes here costs one reading of a message 1, with its
    /// X25519 operation: the body when it is the first such request of the
    /// connection and can be a message 1, the listener's stand-in otherwise. What
    /// decides is put together after the reading, and none of it ends the reading
    /// early: that the message opened for a user, that it was the first attempt, the
    /// fields that have to be zero, the path, the method. So the path of a request
    /// does not show in the time the answer takes, and the answer to everything that
    /// fails is one and the same.
    ///
    /// The place of a request among the requests of a connection does not show to
    /// anybody without the server public key. A body made with that key opens its
    /// hint and goes on to the lookup and `sealed1`, where the stand-in stops at the
    /// hint, so the first request with such a body takes a few microseconds longer
    /// than the requests after it: whoever holds the key and no user key can tell
    /// from it whether this server holds the private key (`PROTOCOL.md`, section
    /// 19.4).
    async fn authenticate(&self, received: &Received) -> Verdict {
        let shared = &self.shared;
        let first = !self.attempted.swap(true, Ordering::AcqRel);
        let path = received.request.path.as_bytes();
        let bound_path = &path[..path.len().min(noise::MAX_H3_PATH)];
        let own = Message1::parse(&received.body).ok();
        let real = first & received.whole & own.is_some() & (path.len() <= noise::MAX_H3_PATH);
        let Ok(stand_in) = Message1::parse(&shared.stand_in_message) else {
            return Verdict::Refused;
        };
        let message = match own {
            Some(own) if real => own,
            _ => stand_in,
        };
        let binding = Binding::H3 {
            ekm: &self.ekm,
            path: bound_path,
        };
        let mut user = None;
        let read =
            ServerHandshake::read_with(&shared.keys, &message, &shared.stand_in, binding, |uid| {
                user = shared.lookup_user(uid);
                user.as_ref()
                    .map(|user: &Arc<BudUser>| -> UserKey { user.key.clone() })
            });
        shared
            .counters
            .handshake_reads
            .fetch_add(1, Ordering::Relaxed);
        let path_matches = crypto::ct_eq(&crypto::hash(&[path]), &shared.auth_path);
        let fields = read.as_ref().is_ok_and(|handshake| {
            (handshake.flags == 0) & (handshake.payload.len() <= MAX_CLIENT_HELLO)
        });
        let accepted = read.is_ok()
            & user.is_some()
            & real
            & (message.timestamp == 0)
            & fields
            & path_matches
            & (received.request.method == "POST");
        let (Ok(handshake), Some(user), true) = (read, user, accepted) else {
            return Verdict::Refused;
        };

        // From here on the client is a known user.
        let client_hello = handshake.payload.clone();
        let settings = match &shared.settings {
            ServerSettings::Static(bytes) => bytes.clone(),
            ServerSettings::Dynamic(provider) => provider(&user, &client_hello),
        };
        if settings.len() > MAX_SERVER_SETTINGS {
            return Verdict::Busy;
        }
        let chosen = shared
            .selector
            .as_ref()
            .and_then(|selector| selector(&user, &client_hello));
        let Ok((message2, _)) = handshake.respond(&settings, crypto::random_array()) else {
            return Verdict::Busy;
        };
        let incoming = BudIncoming::confirmed(
            self.connection.clone(),
            user,
            client_hello,
            self.cipher,
            self.connection.remote_address(),
        );
        let (done, answered) = oneshot::channel();
        let handoff = Handoff {
            incoming,
            chosen,
            done,
        };
        if self.handoff.send(handoff).await.is_err() || !answered.await.unwrap_or(false) {
            // The listener has no room for the connection or is gone, or the
            // connection was told to go away before this request was read.
            return Verdict::Busy;
        }
        // The response is written after this: the tunnel's congestion control was
        // chosen before the answer came, and the first packet that carries the
        // tunnel's data is sent under it.
        Verdict::Accepted(message2)
    }
}

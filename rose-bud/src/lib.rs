//! The Bud UDP proxy protocol: transport and proxy layer.
//!
//! Bud runs QUIC's transport machinery (loss recovery, congestion control, streams,
//! datagrams, path MTU discovery, connection migration, key update) with three changes:
//!
//! * the TLS 1.3 handshake is replaced by a two-message Noise-style handshake that is
//!   authenticated by the server's static X25519 key and a per-user pre-shared key, and
//!   that lets the client send application data in its very first datagram;
//! * every UDP datagram is covered by a keyed mask, so that no byte on the wire is
//!   constant or recognisable without the server's public key;
//! * the server answers nothing it cannot authenticate: unknown clients, replays, probes
//!   and other QUIC versions get no reply at all.
//!
//! On top of that transport the proxy layer relays TCP connections on QUIC streams and
//! UDP packets in QUIC datagrams.
//!
//! The byte-exact wire format is specified in `PROTOCOL.md` next to this crate.
//!
//! # Layers
//!
//! * [`BudServer`] and [`BudClient`] are the proxy: a server that dials destinations
//!   through a [`rose_core::Dialer`], and a client that keeps one connection to it and
//!   offers [`BudClient::connect_tcp`] and [`BudClient::udp_session`]. [`socks5`] puts a
//!   local SOCKS5 server in front of a client; the `bud-client` binary is exactly that.
//! * [`BudListener`] and [`BudConnector`] are the transport on its own. They hand out
//!   plain [`quinn::Connection`]s.
//!
//! # Proxy server
//!
//! ```no_run
//! # async fn demo() -> rose_bud::Result<()> {
//! use rose_bud::rose_core::Endpoint;
//! use rose_bud::{BudServer, BudServerConfig, BudUser, ServerKeys, UserKey};
//!
//! let keys = ServerKeys::generate();
//! let users = vec![BudUser::new("alice", UserKey::generate())];
//! let config = BudServerConfig::new(Endpoint::new("0.0.0.0", 443), keys, users);
//! BudServer::new(config)?.run().await
//! # }
//! ```
//!
//! # Proxy client
//!
//! ```no_run
//! # async fn demo(server_public_key: rose_bud::ServerPublicKey, user_key: rose_bud::UserKey)
//! # -> rose_bud::Result<()> {
//! use rose_bud::rose_core::{Address, Destination, Endpoint};
//! use rose_bud::{BudClient, BudClientConfig};
//!
//! let server = Endpoint::new("203.0.113.1", 443);
//! let client = BudClient::new(BudClientConfig::new(server, server_public_key, user_key))?;
//! // The first request opens the connection and travels in its first datagram.
//! let destination = Destination::new(Address::Domain("example.com".into()), 80);
//! let mut stream = client.connect_tcp(&destination).await?;
//! stream.established().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Transport only
//!
//! ```no_run
//! # async fn demo() -> rose_bud::Result<()> {
//! use rose_bud::{BudListener, BudListenerConfig, BudUser, ServerKeys, UserKey};
//!
//! let keys = ServerKeys::generate();
//! let users = vec![BudUser::new("alice", UserKey::generate())];
//! let listener = BudListener::bind("0.0.0.0:443".parse().unwrap(), BudListenerConfig::new(keys, users))?;
//! while let Some(incoming) = listener.accept().await {
//!     // `incoming.connection` is a `quinn::Connection`; 0-RTT streams are readable now.
//!     let _ = incoming;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ```no_run
//! # async fn demo(server_public_key: rose_bud::ServerPublicKey, user_key: rose_bud::UserKey)
//! # -> rose_bud::Result<()> {
//! use rose_bud::{BudConnector, BudConnectorConfig};
//!
//! let config = BudConnectorConfig::new("203.0.113.1:443".parse().unwrap(), server_public_key, user_key);
//! let connecting = BudConnector::connect(config).await?;
//! // Written before the first flight leaves: travels in the first datagram as 0-RTT data.
//! let (mut send, _recv) = connecting.connection().open_bi().await.map_err(rose_bud::Error::Connection)?;
//! let _ = send.write_all(b"request").await;
//! let connection = connecting.established().await?;
//! # let _ = connection;
//! # Ok(())
//! # }
//! ```

mod arrival;
pub mod bbr;
mod budget;
mod cid;
pub mod cli;
mod client;
mod config;
pub mod congestion;
mod connector;
mod crypto;
mod error;
mod flight;
#[cfg(feature = "h3")]
pub mod h3;
mod hop;
mod keys;
mod listener;
mod mask;
mod noise;
mod packet;
mod ports;
pub mod protocol;
mod quarantine;
pub mod quic;
mod server;
mod session;
mod socket;
pub mod socks5;
mod stream;
pub mod udp;
mod users;
mod wire;

pub use client::{
    BudClient, BudClientConfig, BudUdpReceiver, BudUdpSender, BudUdpSession, TunnelFailure,
};
pub use config::{
    BUD_VERSION, BudTransport, DECLARED_RATE_RECEIVE_WINDOW, DECLARED_RATE_STREAM_RECEIVE_WINDOW,
    DEFAULT_ACK_THRESHOLD, INITIAL_MTU, MAX_ACK_THRESHOLD, MAX_CLIENT_HELLO, MAX_SERVER_SETTINGS,
    TransportTuner, ZERO_RTT_MAX_BIDI_STREAMS, ZERO_RTT_MAX_DATA, ZERO_RTT_MAX_DATAGRAM_FRAME,
    ZERO_RTT_MAX_STREAM_DATA, ZERO_RTT_STREAM_WINDOW_FACTOR,
};
pub use congestion::{Brutal, BrutalFactory, BrutalHandle, CongestionControl, MIN_BRUTAL_RATE};
pub use connector::{
    BudConnecting, BudConnection, BudConnector, BudConnectorConfig, ClientAppearance,
};
pub use error::{Error, Result};
#[cfg(feature = "h3")]
pub use h3::{H3ClientConfig, H3Limits, H3ServerConfig, H3Verify};
pub use hop::{HopConfig, HopStats};
pub use keys::{MIN_USER_SECRET_LEN, ServerKeys, ServerPublicKey, UID_LEN, UserKey};
pub use listener::{
    BudIncoming, BudListener, BudListenerConfig, BudStats, BudUser, CongestionSelector,
    MAX_LISTEN_PORTS, ServerAppearance, ServerSettings, SettingsProvider,
};
pub use mask::{MIN_LONG_DATAGRAM, MIN_SHORT_DATAGRAM};
pub use noise::TIMESTAMP_WINDOW_SECS;
pub use packet::BudCipher;
pub use ports::PortSet;
pub use protocol::{Hello, Settings, Status};
pub use quarantine::STARTUP_QUARANTINE;
pub use quic::QuicPolicy;
pub use server::{BudServer, BudServerConfig};
pub use session::BudHandshakeData;
pub use stream::{BudRecvStream, BudSendStream, BudStream, STREAM_ABORTED};
pub use udp::UdpStats;

/// The quinn version this crate is built on; connections are plain [`quinn::Connection`]s.
pub use quinn;
/// The Rose core crate, whose `Dialer`, `Destination` and `Endpoint` appear in this
/// crate's interfaces.
pub use rose_core;

/// Compiles the code in `README.md` as a documentation test.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

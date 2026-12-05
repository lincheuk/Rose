//! Protocol constants and the transport tuning shared by client and server.

use crate::{Error, Result};
use quinn::congestion::ControllerFactory;
use quinn::{AckFrequencyConfig, IdleTimeout, TransportConfig, VarInt};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// The private QUIC version number carried in every long header (before masking).
///
/// The value spells `"Bud"` followed by `0x01`. It matches neither QUIC v1/v2, nor the
/// reserved greasing pattern `0x?a?a?a?a`, nor any entry of the IANA QUIC versions registry.
pub const BUD_VERSION: u32 = 0x4275_6401;

/// Largest client hello (application bytes carried in handshake message 1).
pub const MAX_CLIENT_HELLO: usize = 512;
/// Largest server settings blob (application bytes carried in handshake message 2).
pub const MAX_SERVER_SETTINGS: usize = 512;

/// Connection-level flow control credit a client assumes before the handshake completes.
pub const ZERO_RTT_MAX_DATA: u32 = 1 << 20;
/// Per-stream flow control credit a client assumes before the handshake completes.
///
/// A stream opened before the handshake completed keeps this credit until the server
/// raises it with a MAX_STREAM_DATA frame: the transport parameters of message 2 only
/// apply to streams opened later. The server sends that frame once an eighth of its
/// stream receive window was consumed, which has to happen before the assumed credit
/// runs out. A server's `stream_receive_window` must therefore lie between this value
/// and [`ZERO_RTT_STREAM_WINDOW_FACTOR`] times this value.
pub const ZERO_RTT_MAX_STREAM_DATA: u32 = 2 << 20;
/// Largest ratio between a server's stream receive window and
/// [`ZERO_RTT_MAX_STREAM_DATA`]; see there.
pub const ZERO_RTT_STREAM_WINDOW_FACTOR: u32 = 8;
/// Number of bidirectional streams a client may open before the handshake completes.
pub const ZERO_RTT_MAX_BIDI_STREAMS: u32 = 64;
/// `max_datagram_frame_size` a client assumes before the handshake completes.
pub const ZERO_RTT_MAX_DATAGRAM_FRAME: u32 = 1200;

/// Largest [`BudTransport::ack_eliciting_threshold`] the command lines and `rose-server`
/// accept. A peer acknowledges within its `max_ack_delay` (25 ms) whatever the
/// threshold, so higher values change little above a few thousand packets per second
/// and nothing below.
pub const MAX_ACK_THRESHOLD: u32 = 100;

/// [`BudTransport::ack_eliciting_threshold`] of the defaults: the peer acknowledges
/// once per eleven packets instead of every second one. An acknowledgement is a
/// packet to send, receive and decrypt and, on the end that receives it, a wake-up of
/// its own at rates where packets arrive one by one. With the server on one core at
/// 100 Mbit/s this took 54 % off the server's CPU time for a download and 25 % for an
/// upload, at the same goodput (`bench/RESULTS.md`).
pub const DEFAULT_ACK_THRESHOLD: u32 = 10;

/// Per-stream receive window towards a peer that may send at a declared rate (Brutal);
/// see [`BudTransport::cap_windows_for_declared_rates`].
pub const DECLARED_RATE_STREAM_RECEIVE_WINDOW: u32 = 8 << 20;
/// Connection-level receive window towards a peer that may send at a declared rate.
pub const DECLARED_RATE_RECEIVE_WINDOW: u32 = 20 << 20;

/// Initial path MTU (UDP payload size). MTU discovery raises it after the handshake.
pub const INITIAL_MTU: u16 = 1232;

/// Hook to adjust the generated [`TransportConfig`] directly.
pub type TransportTuner = Arc<dyn Fn(&mut TransportConfig) + Send + Sync>;

/// Transport tuning applied to the QUIC machinery underneath a Bud connection.
///
/// QUIC DATAGRAM frames are always enabled; the proxy layer relies on them.
#[derive(Clone)]
pub struct BudTransport {
    /// Idle time after which the connection is dropped.
    pub max_idle_timeout: Duration,
    /// Interval of keep-alive packets, if any. Normally only the client sets this.
    pub keep_alive_interval: Option<Duration>,
    /// Initial round-trip estimate; `None` keeps quinn's default of 333 ms.
    pub initial_rtt: Option<Duration>,
    /// Congestion controller factory; `None` keeps quinn's default (Cubic).
    ///
    /// A connection whose factory builds [`Brutal`](crate::Brutal) controllers sends
    /// without segmentation offload, one datagram per system call, because the pacer
    /// has to be told of every datagram.
    pub congestion: Option<Arc<dyn ControllerFactory + Send + Sync + 'static>>,
    /// Bidirectional streams the peer may have open at once.
    pub max_concurrent_bidi_streams: u32,
    /// Unidirectional streams the peer may have open at once.
    pub max_concurrent_uni_streams: u32,
    /// Per-stream receive window in bytes: what the peer may send on one stream before
    /// the local reader has consumed any of it. It bounds the throughput of a stream at
    /// one window per round trip.
    pub stream_receive_window: u32,
    /// Connection-level receive window in bytes: what the peer may send on all streams
    /// together that has not been consumed yet.
    ///
    /// Every stream whose reader stopped (a paused download, a destination that does
    /// not take an upload) holds up to one stream window of it, and new credit is only
    /// announced in steps of an eighth. The connection therefore carries on with
    /// `floor(7/8 * receive_window / stream_receive_window)` such streams (seven with
    /// the defaults) and comes to a halt for all streams with one more. It is also the
    /// most memory one peer can make this end hold in stream data.
    pub receive_window: u32,
    /// Connection-level send buffer limit in bytes.
    pub send_window: u64,
    /// Bytes of received QUIC datagrams buffered before the oldest are dropped.
    pub datagram_receive_buffer_size: usize,
    /// Bytes of outgoing QUIC datagrams buffered before the oldest are dropped.
    ///
    /// This is quinn's limit, in bytes. The UDP relay keeps far less waiting: it stops
    /// queueing a flow's packets when what waits would take the connection more than
    /// about 75 ms to send, and counts them in `UdpStats::dropped_congested`.
    pub datagram_send_buffer_size: usize,
    /// Whether path MTU discovery runs. The initial MTU is always [`INITIAL_MTU`].
    pub mtu_discovery: bool,
    /// Whether the receive windows are lowered to
    /// [`DECLARED_RATE_STREAM_RECEIVE_WINDOW`] and [`DECLARED_RATE_RECEIVE_WINDOW`]
    /// (8 and 20 MiB, those of Hysteria) where they are larger, on connections whose
    /// peer may send at a declared rate: for a client that declares a download rate,
    /// and for a server whose controller is Brutal. `true` by default.
    ///
    /// A sender that holds its rate whatever is lost fills as much of the receiver's
    /// window as it is given with data that has holes in it. When the path carries
    /// less than was declared, a tenth of the packets is dropped, and with 16 MiB to
    /// fill the receiver ends up with more pieces of one stream than quinn keeps (1024):
    /// it then closes the whole connection with "too many gaps in stream buffer". The
    /// smaller window is used up first; the sender then waits for the receiver, which
    /// also keeps the queue in front of the bottleneck from overflowing all the time.
    /// The price is the rate of one stream on long paths: 8 MiB per round trip are
    /// 335 Mbit/s at 200 ms.
    pub cap_windows_for_declared_rates: bool,
    /// How many packets that ask for an acknowledgement the **peer** may receive before
    /// it has to send one. The defaults set [`DEFAULT_ACK_THRESHOLD`]; 1 is what QUIC
    /// does unasked (an acknowledgement for every second packet), and `None` does not
    /// ask at all, which comes to the same.
    ///
    /// The value an end sets governs the acknowledgements it receives: a server's
    /// value counts for downloads, a client's for uploads. Fewer acknowledgements are
    /// fewer packets to send, receive and decrypt on both ends. The peer still
    /// acknowledges within its `max_ack_delay` and at once when packets arrive out of
    /// order.
    pub ack_eliciting_threshold: Option<u32>,
    /// Last-step hook to adjust the generated [`TransportConfig`] directly.
    ///
    /// The values above are validated against the fixed 0-RTT parameters; changes made
    /// here are not. A server that lowers a limit below the `ZERO_RTT_*` constants makes
    /// every 0-RTT client fail with a transport parameter error. The hook must not
    /// switch segmentation offload back on for a connection that runs Brutal: its rate
    /// would no longer be held.
    pub tune: Option<TransportTuner>,
}

impl BudTransport {
    /// Defaults for a server: 100 ms initial RTT, no keep-alive, an idle timeout of
    /// 180 s, windows of 16 MiB per stream and 128 MiB per connection.
    pub fn server_default() -> Self {
        Self {
            max_idle_timeout: Duration::from_secs(180),
            keep_alive_interval: None,
            initial_rtt: Some(Duration::from_millis(100)),
            congestion: None,
            max_concurrent_bidi_streams: 1024,
            max_concurrent_uni_streams: 0,
            // The largest stream window a stream opened with 0-RTT can grow into; see
            // `ZERO_RTT_STREAM_WINDOW_FACTOR`.
            stream_receive_window: 16 << 20,
            receive_window: 128 << 20,
            send_window: 64 << 20,
            datagram_receive_buffer_size: 1_250_000,
            datagram_send_buffer_size: 1 << 20,
            mtu_discovery: true,
            cap_windows_for_declared_rates: true,
            ack_eliciting_threshold: Some(DEFAULT_ACK_THRESHOLD),
            tune: None,
        }
    }

    /// Defaults for a client: those of a server, with a 20 s keep-alive.
    ///
    /// The initial RTT of 100 ms decides when a first flight that got no answer is sent
    /// again: after about 300 ms instead of the second that quinn's default of 333 ms
    /// makes it.
    pub fn client_default() -> Self {
        Self {
            keep_alive_interval: Some(Duration::from_secs(20)),
            ..Self::server_default()
        }
    }

    /// These settings for a connection whose peer may send at a declared rate; see
    /// [`BudTransport::cap_windows_for_declared_rates`].
    pub(crate) fn towards_declared_rate(mut self) -> Self {
        if self.cap_windows_for_declared_rates {
            self.stream_receive_window = self
                .stream_receive_window
                .min(DECLARED_RATE_STREAM_RECEIVE_WINDOW);
            self.receive_window = self.receive_window.min(DECLARED_RATE_RECEIVE_WINDOW);
        }
        self
    }

    /// Checks the limits a server must offer so that 0-RTT clients stay within them.
    pub(crate) fn validate_server(&self) -> Result<()> {
        if self.max_concurrent_bidi_streams < ZERO_RTT_MAX_BIDI_STREAMS {
            return Err(Error::Config(
                "max_concurrent_bidi_streams is below the fixed 0-RTT limit",
            ));
        }
        if self.stream_receive_window < ZERO_RTT_MAX_STREAM_DATA {
            return Err(Error::Config(
                "stream_receive_window is below the fixed 0-RTT limit",
            ));
        }
        if self.stream_receive_window / ZERO_RTT_STREAM_WINDOW_FACTOR > ZERO_RTT_MAX_STREAM_DATA {
            return Err(Error::Config(
                "stream_receive_window is too large for streams opened with 0-RTT",
            ));
        }
        if self.receive_window < ZERO_RTT_MAX_DATA {
            return Err(Error::Config(
                "receive_window is below the fixed 0-RTT limit",
            ));
        }
        Ok(())
    }

    pub(crate) fn build(&self) -> Result<TransportConfig> {
        if self.datagram_receive_buffer_size < ZERO_RTT_MAX_DATAGRAM_FRAME as usize {
            return Err(Error::Config(
                "datagram_receive_buffer_size is below the fixed 0-RTT datagram size",
            ));
        }
        let idle = IdleTimeout::try_from(self.max_idle_timeout)
            .map_err(|_| Error::Config("max_idle_timeout out of range"))?;
        let mut transport = TransportConfig::default();
        transport
            .max_idle_timeout(Some(idle))
            .keep_alive_interval(self.keep_alive_interval)
            .max_concurrent_bidi_streams(VarInt::from_u32(self.max_concurrent_bidi_streams))
            .max_concurrent_uni_streams(VarInt::from_u32(self.max_concurrent_uni_streams))
            .stream_receive_window(VarInt::from_u32(self.stream_receive_window))
            .receive_window(VarInt::from_u32(self.receive_window))
            .send_window(self.send_window)
            .datagram_receive_buffer_size(Some(self.datagram_receive_buffer_size))
            .datagram_send_buffer_size(self.datagram_send_buffer_size)
            .initial_mtu(INITIAL_MTU);
        if let Some(rtt) = self.initial_rtt {
            transport.initial_rtt(rtt);
        }
        if !self.mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        if self
            .ack_eliciting_threshold
            .is_some_and(|threshold| !(1..=MAX_ACK_THRESHOLD).contains(&threshold))
        {
            return Err(Error::Config("ack_eliciting_threshold must be 1 to 100"));
        }
        if let Some(threshold) = self.ack_eliciting_threshold {
            let mut frequency = AckFrequencyConfig::default();
            frequency.ack_eliciting_threshold(VarInt::from_u32(threshold));
            transport.ack_frequency_config(Some(frequency));
        }
        if let Some(factory) = &self.congestion {
            transport.congestion_controller_factory(factory.clone());
            // Brutal's pacer charges what quinn reports as sent, and with segmentation
            // offload quinn reports a batch after building it and some batches not at
            // all. Without it every transmit is one datagram and every one is reported.
            if crate::congestion::builds_brutal(factory) {
                transport.enable_segmentation_offload(false);
            }
        }
        if let Some(tune) = &self.tune {
            tune(&mut transport);
        }
        Ok(transport)
    }
}

impl fmt::Debug for BudTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudTransport")
            .field("max_idle_timeout", &self.max_idle_timeout)
            .field("keep_alive_interval", &self.keep_alive_interval)
            .field("initial_rtt", &self.initial_rtt)
            .field("custom_congestion", &self.congestion.is_some())
            .field(
                "max_concurrent_bidi_streams",
                &self.max_concurrent_bidi_streams,
            )
            .field(
                "max_concurrent_uni_streams",
                &self.max_concurrent_uni_streams,
            )
            .field("stream_receive_window", &self.stream_receive_window)
            .field("receive_window", &self.receive_window)
            .field("send_window", &self.send_window)
            .field(
                "datagram_receive_buffer_size",
                &self.datagram_receive_buffer_size,
            )
            .field("datagram_send_buffer_size", &self.datagram_send_buffer_size)
            .field("mtu_discovery", &self.mtu_discovery)
            .field(
                "cap_windows_for_declared_rates",
                &self.cap_windows_for_declared_rates,
            )
            .field("ack_eliciting_threshold", &self.ack_eliciting_threshold)
            .field("custom_tune", &self.tune.is_some())
            .finish()
    }
}

/// QUIC variable-length integer encoding (RFC 9000 section 16).
///
/// The encoding holds 62 bits. A larger value is written as the largest one: the only
/// numbers of that size here are rates, where both mean "more than any path carries".
pub(crate) fn put_varint(out: &mut Vec<u8>, value: u64) {
    let (bytes, len) = varint(value);
    out.extend_from_slice(&bytes[..len]);
}

/// A QUIC variable-length integer: its bytes and how many of them count.
pub(crate) fn varint(value: u64) -> ([u8; 8], usize) {
    let value = value.min(MAX_VARINT);
    let mut bytes = [0u8; 8];
    let len = if value < 1 << 6 {
        bytes[0] = value as u8;
        1
    } else if value < 1 << 14 {
        bytes[..2].copy_from_slice(&((value as u16) | 0x4000).to_be_bytes());
        2
    } else if value < 1 << 30 {
        bytes[..4].copy_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
        4
    } else {
        bytes = (value | 0xc000_0000_0000_0000).to_be_bytes();
        8
    };
    (bytes, len)
}

/// The largest value a QUIC variable-length integer holds.
pub(crate) const MAX_VARINT: u64 = (1 << 62) - 1;

/// Decodes a QUIC variable-length integer, returning the value and its encoded length.
pub(crate) fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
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

/// Whether encoded transport parameters carry an `initial_source_connection_id` (0x0f) of
/// length zero, as every client's must: clients have no connection id.
///
/// quinn compares this parameter with the source connection id of the first Initial
/// packet and answers a mismatch with a CONNECTION_CLOSE, so the server checks it before
/// quinn sees the packet.
pub(crate) fn has_empty_initial_source_cid(mut params: &[u8]) -> bool {
    let mut found = false;
    while !params.is_empty() {
        let Some((id, used)) = get_varint(params) else {
            return false;
        };
        params = &params[used..];
        let Some((len, used)) = get_varint(params) else {
            return false;
        };
        params = &params[used..];
        let Ok(len) = usize::try_from(len) else {
            return false;
        };
        if params.len() < len {
            return false;
        }
        if id == 0x0f {
            if len != 0 || found {
                return false;
            }
            found = true;
        }
        params = &params[len..];
    }
    found
}

/// The transport parameters a client assumes for the server before message 2 arrives,
/// in wire encoding.
pub(crate) fn zero_rtt_parameters() -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    let mut put = |id: u64, value: u64| {
        let mut encoded = Vec::with_capacity(8);
        put_varint(&mut encoded, value);
        put_varint(&mut out, id);
        put_varint(&mut out, encoded.len() as u64);
        out.extend_from_slice(&encoded);
    };
    put(0x04, u64::from(ZERO_RTT_MAX_DATA)); // initial_max_data
    put(0x05, u64::from(ZERO_RTT_MAX_STREAM_DATA)); // initial_max_stream_data_bidi_local
    put(0x06, u64::from(ZERO_RTT_MAX_STREAM_DATA)); // initial_max_stream_data_bidi_remote
    put(0x08, u64::from(ZERO_RTT_MAX_BIDI_STREAMS)); // initial_max_streams_bidi
    put(0x20, u64::from(ZERO_RTT_MAX_DATAGRAM_FRAME)); // max_datagram_frame_size
    out
}

#[cfg(test)]
#[path = "../tests/unit/config.rs"]
mod tests;

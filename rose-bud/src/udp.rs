//! UDP relay over QUIC DATAGRAM frames: the four datagram forms, the per-direction flow
//! tables behind the compact form, fragmentation and reassembly, and the rules for QUIC
//! flows inside the tunnel.
//!
//! `Mux` is the state of one direction pair of one outer connection. It is symmetric:
//! the client and the server run the same code, each binding flow identifiers for what it
//! sends and keeping a receive table for what the peer bound. It does no I/O; callers
//! hand it datagrams and get datagrams back. The wire format is specified in
//! `PROTOCOL.md`, sections 15 and 16.

use crate::config::{get_varint, put_varint, varint};
use crate::quic::{MIN_INITIAL_DATAGRAM, QUIC_BLOCK_PORT, classify_quic_initial, is_long_header};
use bytes::{BufMut, Bytes, BytesMut};
use rose_core::Destination;
use rose_core::address::{decode_socks5_destination, encode_socks5_destination};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Form tag of a compact datagram: `varint(flow << 2 | 0) | payload`.
pub const FORM_COMPACT: u64 = 0;
/// Form tag of a full datagram:
/// `varint(session << 2 | 1) | varint flow to bind (0 = none) | address | payload`.
pub const FORM_FULL: u64 = 1;
/// Form tag of a fragment:
/// `varint(flow << 2 | 2) | packet id (2) | index (1) | count (1) | piece`.
pub const FORM_FRAGMENT: u64 = 2;
/// Form tag of a control datagram: `varint(flow << 2 | 3) | operation (1)`.
pub const FORM_CONTROL: u64 = 3;

/// Control operation: the flow identifier is bound; the sender may use the compact form.
pub const OP_FLOW_ACK: u8 = 1;
/// Control operation: the flow identifier is unknown; the sender must rebind it.
pub const OP_FLOW_RESET: u8 = 2;
/// Control operation: nothing, for flow identifier 0. A client with a port set sends
/// it to have something acknowledged (section 15.2 of `PROTOCOL.md`).
pub const OP_PROBE: u8 = 3;

/// The probe datagram.
pub(crate) fn probe() -> Bytes {
    Bytes::from_static(&[FORM_CONTROL as u8, OP_PROBE])
}

/// Largest UDP payload that is relayed.
pub const MAX_UDP_PAYLOAD: usize = 65_535;

/// A flow must have been idle this long before its identifier may be given to another
/// flow, so that no datagram of the old binding can still be in flight.
const MIN_REUSE_IDLE: Duration = Duration::from_secs(5);
/// A bound flow is acknowledged again at most this often while full datagrams keep
/// arriving (the previous acknowledgement may have been lost).
const REACK_INTERVAL: Duration = Duration::from_millis(20);
/// Burst and refill of the FlowReset limiter: at most 16 at once, 20 per second.
const RESET_BURST: u32 = 16;
const RESET_REFILL_INTERVAL: Duration = Duration::from_millis(50);
/// A FlowReset for the same flow is not repeated within this time.
const RESET_REPEAT: Duration = Duration::from_millis(100);
/// How many recent FlowResets are remembered for that rule: the limiter lets
/// through at most a burst and two refills within [`RESET_REPEAT`], so this many
/// make the rule hold for every flow.
const RESET_MEMORY: usize = RESET_BURST as usize + 2;
/// Partially reassembled packets are dropped after this time.
const REASSEMBLY_TTL: Duration = Duration::from_secs(5);
/// Packets under reassembly at once.
const REASSEMBLY_SLOTS: usize = 64;
/// Bytes held by packets under reassembly.
const REASSEMBLY_BYTES: usize = 4 << 20;

/// Counters of the UDP relay of one endpoint, for metrics and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpStats {
    /// Packets sent in compact form (after the peer acknowledged the flow).
    pub tx_compact: u64,
    /// Packets sent in full form (address included).
    pub tx_full: u64,
    /// Packets that had to be sent as fragments.
    pub tx_fragmented: u64,
    /// Fragment datagrams sent.
    pub tx_fragments: u64,
    /// Packets received in compact form.
    pub rx_compact: u64,
    /// Packets received in full form.
    pub rx_full: u64,
    /// Fragment datagrams received.
    pub rx_fragments: u64,
    /// Packets completed from fragments.
    pub rx_reassembled: u64,
    /// FlowAck datagrams sent and received.
    pub flow_acks_sent: u64,
    pub flow_acks_received: u64,
    /// FlowReset datagrams sent and received.
    pub flow_resets_sent: u64,
    pub flow_resets_received: u64,
    /// Flows recognised as QUIC by their first uplink packet.
    pub quic_flows: u64,
    /// Packets dropped because their flow is a blocked QUIC flow.
    pub dropped_blocked: u64,
    /// QUIC packets above the flow's baseline length that did not fit a datagram.
    pub dropped_oversize: u64,
    /// Compact datagrams or fragments dropped because the flow was unknown.
    pub dropped_unknown_flow: u64,
    /// Datagrams that could not be parsed, sent or reassembled.
    pub dropped_malformed: u64,
    /// Packets dropped because more was waiting for the outer connection than it sends
    /// in about 75 ms.
    pub dropped_congested: u64,
}

macro_rules! counters {
    ($($field:ident),* $(,)?) => {
        /// Shared, lock-free form of [`UdpStats`].
        #[derive(Debug, Default)]
        pub(crate) struct UdpCounters {
            $(pub(crate) $field: AtomicU64,)*
        }

        impl UdpCounters {
            pub(crate) fn snapshot(&self) -> UdpStats {
                UdpStats {
                    $($field: self.$field.load(Ordering::Relaxed),)*
                }
            }
        }
    };
}

counters!(
    tx_compact,
    tx_full,
    tx_fragmented,
    tx_fragments,
    rx_compact,
    rx_full,
    rx_fragments,
    rx_reassembled,
    flow_acks_sent,
    flow_acks_received,
    flow_resets_sent,
    flow_resets_received,
    quic_flows,
    dropped_blocked,
    dropped_oversize,
    dropped_unknown_flow,
    dropped_malformed,
    dropped_congested,
);

impl UdpCounters {
    /// Counts a packet that was dropped because the outer connection is congested.
    pub(crate) fn count_congested(&self) {
        bump(&self.dropped_congested);
    }
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// A flow: one session (one UDP socket on the client side) and one remote address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    pub(crate) session: u64,
    pub(crate) dest: Destination,
}

/// Direction of a packet through the tunnel, from the client's point of view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    /// Client to server.
    Up,
    /// Server to client.
    Down,
}

/// What happened to a packet handed to [`Mux::encode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encoded {
    /// One or more datagrams were appended to the output.
    Sent,
    /// The flow is a blocked QUIC flow.
    Blocked,
    /// A QUIC packet above the flow's baseline length that does not fit (`PROTOCOL.md`, section 16.3).
    Oversize,
    /// The packet cannot be carried at all.
    Unsendable,
}

/// A packet delivered by [`Mux::receive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Received {
    pub(crate) session: u64,
    /// Uplink: where the packet goes. Downlink: where it came from.
    pub(crate) dest: Destination,
    pub(crate) payload: Bytes,
}

/// Baseline lengths of a QUIC flow (`PROTOCOL.md`, section 16.3).
#[derive(Clone, Copy, Debug)]
struct QuicFlow {
    /// `max(1200, length of the first uplink Initial datagram)`.
    up: u16,
    /// The largest of `up` and the lengths of the downlink long-header datagrams seen
    /// so far; `None` until the first of them.
    down: Option<u16>,
}

/// Sender-side state of a flow.
#[derive(Debug)]
struct TxFlow {
    /// The identifier bound to this flow, or 0 while it has none.
    id: u64,
    /// Whether the peer acknowledged the binding.
    acked: bool,
    last_used: Instant,
    /// Whether an uplink packet of this flow was seen (and classified).
    uplink_seen: bool,
    quic: Option<QuicFlow>,
    blocked: bool,
}

/// Receiver-side binding of a flow identifier.
#[derive(Debug)]
struct RxFlow {
    session: u64,
    dest: Destination,
    last_ack: Instant,
}

struct Partial {
    created: Instant,
    parts: Vec<Option<Bytes>>,
    received: usize,
    bytes: usize,
}

/// Reassembly of fragmented packets. A packet is delivered only when every fragment
/// arrived; one lost fragment loses the packet.
#[derive(Default)]
struct Reassembler {
    partial: HashMap<(u64, u16), Partial>,
    bytes: usize,
}

impl Reassembler {
    fn remove(&mut self, key: &(u64, u16)) -> Option<Partial> {
        let entry = self.partial.remove(key)?;
        self.bytes -= entry.bytes;
        Some(entry)
    }

    fn expire(&mut self, now: Instant) {
        let expired: Vec<_> = self
            .partial
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.created) >= REASSEMBLY_TTL)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.remove(&key);
        }
    }

    fn make_room(&mut self, incoming: usize, now: Instant) {
        if self.partial.len() < REASSEMBLY_SLOTS && self.bytes + incoming <= REASSEMBLY_BYTES {
            return;
        }
        self.expire(now);
        while self.partial.len() >= REASSEMBLY_SLOTS || self.bytes + incoming > REASSEMBLY_BYTES {
            let Some(oldest) = self
                .partial
                .iter()
                .min_by_key(|(_, p)| p.created)
                .map(|(key, _)| *key)
            else {
                return;
            };
            self.remove(&oldest);
        }
    }

    /// Adds one fragment; returns the whole packet when it is complete.
    fn add(
        &mut self,
        key: (u64, u16),
        index: u8,
        count: u8,
        piece: Bytes,
        now: Instant,
    ) -> Option<Bytes> {
        if count < 2 || index >= count || piece.is_empty() {
            return None;
        }
        if let Some(partial) = self.partial.get(&key) {
            if partial.parts.len() == usize::from(count)
                && partial.parts[usize::from(index)].as_ref() == Some(&piece)
            {
                // A duplicate changes nothing.
                return None;
            }
            if partial.parts.len() != usize::from(count)
                || partial.parts[usize::from(index)].is_some()
                || now.saturating_duration_since(partial.created) >= REASSEMBLY_TTL
            {
                // The packet id was reused for another packet: the old one is lost.
                // That is also the case when a different piece arrives for a place
                // that is taken, or when the pieces that are there have expired;
                // joining old and new pieces would deliver a packet nobody sent.
                self.remove(&key);
            }
        }
        if !self.partial.contains_key(&key) {
            self.make_room(piece.len(), now);
            self.partial.insert(
                key,
                Partial {
                    created: now,
                    parts: vec![None; usize::from(count)],
                    received: 0,
                    bytes: 0,
                },
            );
        }
        let entry = self.partial.get_mut(&key)?;
        let slot = &mut entry.parts[usize::from(index)];
        // Headers included, a reassembled message never needs more than this.
        if entry.bytes + piece.len() > MAX_UDP_PAYLOAD + 512 {
            self.remove(&key);
            return None;
        }
        entry.bytes += piece.len();
        entry.received += 1;
        self.bytes += piece.len();
        *slot = Some(piece);
        if entry.received < entry.parts.len() {
            return None;
        }
        let entry = self.remove(&key)?;
        let mut whole = BytesMut::with_capacity(entry.bytes);
        for part in entry.parts.into_iter().flatten() {
            whole.put_slice(&part);
        }
        Some(whole.freeze())
    }
}

/// Flow tables, datagram codec and reassembly for one outer connection.
pub(crate) struct Mux {
    counters: Arc<UdpCounters>,

    // Sending.
    tx: HashMap<FlowKey, TxFlow>,
    tx_ids: HashMap<u64, FlowKey>,
    free_ids: BinaryHeap<Reverse<u64>>,
    /// Identifiers of flows that ended, with the time from which they may be bound
    /// again: [`MIN_REUSE_IDLE`] after their last packet. Until then a FlowAck or a
    /// FlowReset that is still on its way would be taken for the new flow's.
    quarantine: BinaryHeap<Reverse<(Instant, u64)>>,
    next_id: u64,
    /// Identifiers `1..=peer_table` may be bound; the peer's receive table size.
    peer_table: u64,
    /// Upper bound on entries in `tx`.
    tx_capacity: usize,
    next_packet_id: u16,
    last_pressure_sweep: Option<Instant>,

    // Receiving.
    rx: HashMap<u64, RxFlow>,
    /// Identifiers `1..=local_table` are accepted from the peer.
    local_table: u64,
    reassembler: Reassembler,
    reset_tokens: u32,
    reset_refilled: Option<Instant>,
    /// The flows reset most recently, as a ring.
    recent_resets: [Option<(u64, Instant)>; RESET_MEMORY],
    next_reset: usize,
}

impl Mux {
    /// `local_table` is the receive table size this endpoint advertised, `peer_table`
    /// the one the peer advertised (or is assumed to have before its settings arrive).
    pub(crate) fn new(local_table: u32, peer_table: u32, counters: Arc<UdpCounters>) -> Self {
        Self {
            counters,
            tx: HashMap::new(),
            tx_ids: HashMap::new(),
            free_ids: BinaryHeap::new(),
            quarantine: BinaryHeap::new(),
            next_id: 1,
            peer_table: u64::from(peer_table),
            tx_capacity: Self::tx_capacity(peer_table),
            next_packet_id: 0,
            last_pressure_sweep: None,
            rx: HashMap::new(),
            local_table: u64::from(local_table),
            reassembler: Reassembler::default(),
            reset_tokens: RESET_BURST,
            reset_refilled: None,
            recent_resets: [None; RESET_MEMORY],
            next_reset: 0,
        }
    }

    /// The counters this table reports to.
    pub(crate) fn counters(&self) -> Arc<UdpCounters> {
        self.counters.clone()
    }

    /// How many datagrams may wait for the connection: four for every peer
    /// the other side lets this side name, and never fewer than 4096.
    fn tx_capacity(peer_table: u32) -> usize {
        (peer_table as usize).saturating_mul(4).max(4096)
    }

    /// Updates the peer's receive table size once it is known. Flows bound above the new
    /// size are unbound and fall back to the full form.
    pub(crate) fn set_peer_table(&mut self, peer_table: u32) {
        self.peer_table = u64::from(peer_table);
        self.tx_capacity = Self::tx_capacity(peer_table);
        let over: Vec<u64> = self
            .tx_ids
            .keys()
            .copied()
            .filter(|id| *id > self.peer_table)
            .collect();
        for id in over {
            if let Some(key) = self.tx_ids.remove(&id)
                && let Some(flow) = self.tx.get_mut(&key)
            {
                flow.id = 0;
                flow.acked = false;
            }
        }
        self.free_ids.retain(|Reverse(id)| *id <= self.peer_table);
        self.quarantine
            .retain(|Reverse((_, id))| *id <= self.peer_table);
        self.next_id = self.next_id.min(self.peer_table + 1);
    }

    fn allocate_id(&mut self, now: Instant) -> u64 {
        while let Some(Reverse((ready, id))) = self.quarantine.peek().copied()
            && ready <= now
        {
            self.quarantine.pop();
            self.free_ids.push(Reverse(id));
        }
        if let Some(Reverse(id)) = self.free_ids.pop() {
            return id;
        }
        if self.next_id <= self.peer_table {
            self.next_id += 1;
            return self.next_id - 1;
        }
        0
    }

    fn remove_flow(&mut self, key: &FlowKey) {
        if let Some(flow) = self.tx.remove(key)
            && flow.id != 0
        {
            self.tx_ids.remove(&flow.id);
            self.quarantine
                .push(Reverse((flow.last_used + MIN_REUSE_IDLE, flow.id)));
        }
    }

    /// Forgets sender-side flows that were idle for `idle` or longer.
    pub(crate) fn sweep(&mut self, now: Instant, idle: Duration) {
        let idle = idle.max(MIN_REUSE_IDLE);
        let stale: Vec<FlowKey> = self
            .tx
            .iter()
            .filter(|(_, flow)| now.saturating_duration_since(flow.last_used) >= idle)
            .map(|(key, _)| key.clone())
            .collect();
        for key in stale {
            self.remove_flow(&key);
        }
        self.reassembler.expire(now);
    }

    /// A sweep with the shortest safe idle time, at most once per second, used when the
    /// table or the identifier space is exhausted.
    fn pressure_sweep(&mut self, now: Instant) {
        if self
            .last_pressure_sweep
            .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(1))
        {
            return;
        }
        self.last_pressure_sweep = Some(now);
        self.sweep(now, MIN_REUSE_IDLE);
    }

    /// Forgets the sender-side flows of a session that ended.
    pub(crate) fn remove_session(&mut self, session: u64) {
        let keys: Vec<FlowKey> = self
            .tx
            .keys()
            .filter(|key| key.session == session)
            .cloned()
            .collect();
        for key in keys {
            self.remove_flow(&key);
        }
    }

    /// Forgets every binding of the receive table, as an endpoint that lost its state
    /// would. Used by tests of the FlowReset path.
    pub(crate) fn forget_received_flows(&mut self) {
        self.rx.clear();
    }

    /// Number of sender-side flows currently tracked.
    #[cfg(test)]
    pub(crate) fn flow_count(&self) -> usize {
        self.tx.len()
    }

    /// The sender-side state of `key`, created on first use. `None` when the table is
    /// full of active flows; the packet is then handled without state.
    fn flow(&mut self, key: &FlowKey, now: Instant) -> Option<&mut TxFlow> {
        if !self.tx.contains_key(key) {
            if self.tx.len() >= self.tx_capacity {
                self.pressure_sweep(now);
                if self.tx.len() >= self.tx_capacity {
                    return None;
                }
            }
            self.tx.insert(
                key.clone(),
                TxFlow {
                    id: 0,
                    acked: false,
                    last_used: now,
                    uplink_seen: false,
                    quic: None,
                    blocked: false,
                },
            );
        }
        let flow = self.tx.get_mut(key)?;
        flow.last_used = now;
        Some(flow)
    }

    /// Looks at an uplink packet before it is relayed. The first uplink packet of a flow
    /// decides whether the flow is QUIC; with `block_quic`, a QUIC flow to port 443 is
    /// blocked for as long as the flow lives. Returns whether the packet may be relayed.
    pub(crate) fn observe_uplink(
        &mut self,
        key: &FlowKey,
        packet: &[u8],
        block_quic: bool,
        now: Instant,
    ) -> bool {
        let counters = self.counters.clone();
        let block_port = key.dest.port == QUIC_BLOCK_PORT;
        let Some(flow) = self.flow(key, now) else {
            // No room to remember the flow: judge the packet on its own.
            let blocked = block_quic && block_port && classify_quic_initial(packet).is_some();
            if blocked {
                bump(&counters.dropped_blocked);
            }
            return !blocked;
        };
        if !flow.uplink_seen {
            flow.uplink_seen = true;
            if classify_quic_initial(packet).is_some() {
                bump(&counters.quic_flows);
                flow.quic = Some(QuicFlow {
                    up: baseline(packet.len()),
                    down: None,
                });
                flow.blocked = block_quic && block_port;
            }
        }
        if flow.blocked {
            bump(&counters.dropped_blocked);
        }
        !flow.blocked
    }

    /// Whether `key` is currently known as a QUIC flow.
    #[cfg(test)]
    pub(crate) fn is_quic(&self, key: &FlowKey) -> bool {
        self.tx.get(key).is_some_and(|flow| flow.quic.is_some())
    }

    /// Encodes one UDP payload of flow `key` into datagrams of at most `max_datagram`
    /// bytes, appended to `out`.
    pub(crate) fn encode(
        &mut self,
        key: &FlowKey,
        payload: &[u8],
        direction: Direction,
        max_datagram: usize,
        now: Instant,
        out: &mut Vec<Bytes>,
    ) -> Encoded {
        let counters = self.counters.clone();
        if payload.len() > MAX_UDP_PAYLOAD {
            bump(&counters.dropped_malformed);
            return Encoded::Unsendable;
        }
        let mut quic = None;
        let (id, acked) = match self.flow(key, now) {
            Some(flow) => {
                if flow.blocked {
                    bump(&counters.dropped_blocked);
                    return Encoded::Blocked;
                }
                if let Some(state) = &mut flow.quic {
                    if direction == Direction::Down && is_long_header(payload) {
                        // The downlink starts from the uplink's baseline and only
                        // grows: a server's first long-header datagram may be a short
                        // one (an acknowledgement, a Retry) and says nothing about
                        // what the path carries.
                        let seen = baseline(payload.len());
                        state.down = Some(state.down.unwrap_or(state.up).max(seen));
                    }
                    quic = Some(match direction {
                        Direction::Up => state.up,
                        Direction::Down => state.down.unwrap_or(state.up),
                    });
                }
                (flow.id, flow.acked)
            }
            None => (0, false),
        };
        let id = if id == 0 && self.tx.contains_key(key) {
            let mut id = self.allocate_id(now);
            if id == 0 && self.peer_table > 0 {
                self.pressure_sweep(now);
                // The sweep never removes this flow: it was used just now.
                id = self.allocate_id(now);
            }
            if id != 0 {
                self.tx_ids.insert(id, key.clone());
                if let Some(flow) = self.tx.get_mut(key) {
                    flow.id = id;
                }
            }
            id
        } else {
            id
        };

        let compact = id != 0 && acked;
        if compact {
            // Nearly every packet of a flow: a few bytes of header and no need to cut.
            // The header is written straight into the datagram.
            let (head, len) = varint(id << 2 | FORM_COMPACT);
            if len + payload.len() <= max_datagram {
                let mut datagram = BytesMut::with_capacity(len + payload.len());
                datagram.put_slice(&head[..len]);
                datagram.put_slice(payload);
                out.push(datagram.freeze());
                bump(&counters.tx_compact);
                return Encoded::Sent;
            }
        }

        // Header of the unfragmented message.
        let mut head = Vec::with_capacity(32);
        if compact {
            put_varint(&mut head, id << 2 | FORM_COMPACT);
        } else {
            put_varint(&mut head, key.session << 2 | FORM_FULL);
            put_varint(&mut head, id);
            if encode_socks5_destination(&key.dest, &mut head).is_err() {
                bump(&counters.dropped_malformed);
                return Encoded::Unsendable;
            }
        }

        if head.len() + payload.len() <= max_datagram {
            let mut datagram = BytesMut::with_capacity(head.len() + payload.len());
            datagram.put_slice(&head);
            datagram.put_slice(payload);
            out.push(datagram.freeze());
            bump(if compact {
                &counters.tx_compact
            } else {
                &counters.tx_full
            });
            return Encoded::Sent;
        }

        // Section 16.3: a short-header QUIC packet longer than the baseline is a path
        // MTU probe of the inner connection and must not be made to fit.
        if let Some(baseline) = quic
            && !is_long_header(payload)
            && payload.len() > usize::from(baseline)
        {
            bump(&counters.dropped_oversize);
            return Encoded::Oversize;
        }

        let mut frag_head = Vec::with_capacity(12);
        put_varint(&mut frag_head, id << 2 | FORM_FRAGMENT);
        let packet_id = self.next_packet_id;
        self.next_packet_id = self.next_packet_id.wrapping_add(1);
        frag_head.extend_from_slice(&packet_id.to_be_bytes());
        let overhead = frag_head.len() + 2;
        let Some(piece) = max_datagram.checked_sub(overhead).filter(|p| *p > 0) else {
            bump(&counters.dropped_malformed);
            return Encoded::Unsendable;
        };
        let total = head.len() + payload.len();
        let count = total.div_ceil(piece);
        let Ok(count) = u8::try_from(count) else {
            bump(&counters.dropped_malformed);
            return Encoded::Unsendable;
        };
        // The message is `head` followed by `payload`; cut it without joining it first.
        let mut offset = 0usize;
        for index in 0..count {
            let take = piece.min(total - offset);
            let mut datagram = BytesMut::with_capacity(overhead + take);
            datagram.put_slice(&frag_head);
            datagram.put_u8(index);
            datagram.put_u8(count);
            let end = offset + take;
            if offset < head.len() {
                datagram.put_slice(&head[offset..end.min(head.len())]);
            }
            if end > head.len() {
                let start = offset.max(head.len()) - head.len();
                datagram.put_slice(&payload[start..end - head.len()]);
            }
            offset = end;
            out.push(datagram.freeze());
            bump(&counters.tx_fragments);
        }
        bump(&counters.tx_fragmented);
        bump(if compact {
            &counters.tx_compact
        } else {
            &counters.tx_full
        });
        Encoded::Sent
    }

    fn control(flow: u64, op: u8) -> Bytes {
        let mut out = Vec::with_capacity(9);
        put_varint(&mut out, flow << 2 | FORM_CONTROL);
        out.push(op);
        Bytes::from(out)
    }

    /// Whether a FlowReset for `flow` may be sent now.
    fn may_reset(&mut self, flow: u64, now: Instant) -> bool {
        if self
            .recent_resets
            .iter()
            .flatten()
            .any(|&(recent, at)| recent == flow && now.saturating_duration_since(at) < RESET_REPEAT)
        {
            return false;
        }
        let refilled = self.reset_refilled.get_or_insert(now);
        let intervals = (now.saturating_duration_since(*refilled).as_millis()
            / RESET_REFILL_INTERVAL.as_millis()) as u32;
        if intervals > 0 {
            self.reset_tokens = self.reset_tokens.saturating_add(intervals).min(RESET_BURST);
            *refilled += RESET_REFILL_INTERVAL * intervals;
        }
        if self.reset_tokens == 0 {
            return false;
        }
        self.reset_tokens -= 1;
        self.recent_resets[self.next_reset] = Some((flow, now));
        self.next_reset = (self.next_reset + 1) % RESET_MEMORY;
        true
    }

    /// Processes one received datagram. Control datagrams to send back (FlowAck,
    /// FlowReset) are appended to `replies`. Returns the UDP packet the datagram
    /// carried or completed, if any.
    pub(crate) fn receive(
        &mut self,
        datagram: Bytes,
        now: Instant,
        replies: &mut Vec<Bytes>,
    ) -> Option<Received> {
        self.receive_inner(datagram, now, replies, false)
    }

    fn receive_inner(
        &mut self,
        datagram: Bytes,
        now: Instant,
        replies: &mut Vec<Bytes>,
        reassembled: bool,
    ) -> Option<Received> {
        let counters = self.counters.clone();
        let malformed = || {
            bump(&counters.dropped_malformed);
            None
        };
        let Some((first, used)) = get_varint(&datagram) else {
            return malformed();
        };
        let id = first >> 2;
        let body = datagram.slice(used..);
        match first & 3 {
            FORM_COMPACT => {
                let Some(flow) = self.rx.get(&id) else {
                    bump(&counters.dropped_unknown_flow);
                    if self.may_reset(id, now) {
                        replies.push(Self::control(id, OP_FLOW_RESET));
                        bump(&counters.flow_resets_sent);
                    }
                    return None;
                };
                bump(&counters.rx_compact);
                Some(Received {
                    session: flow.session,
                    dest: flow.dest.clone(),
                    payload: body,
                })
            }
            FORM_FULL => {
                let Some((bind, used)) = get_varint(&body) else {
                    return malformed();
                };
                let Ok((dest, rest)) = decode_socks5_destination(&body[used..]) else {
                    return malformed();
                };
                let payload = body.slice(body.len() - rest.len()..);
                if bind != 0 && bind <= self.local_table {
                    let ack = match self.rx.get_mut(&bind) {
                        Some(flow) if flow.session == id && flow.dest == dest => {
                            let due =
                                now.saturating_duration_since(flow.last_ack) >= REACK_INTERVAL;
                            if due {
                                flow.last_ack = now;
                            }
                            due
                        }
                        _ => {
                            self.rx.insert(
                                bind,
                                RxFlow {
                                    session: id,
                                    dest: dest.clone(),
                                    last_ack: now,
                                },
                            );
                            true
                        }
                    };
                    if ack {
                        replies.push(Self::control(bind, OP_FLOW_ACK));
                        bump(&counters.flow_acks_sent);
                    }
                }
                bump(&counters.rx_full);
                Some(Received {
                    session: id,
                    dest,
                    payload,
                })
            }
            FORM_FRAGMENT => {
                // A fragment never carries fragments.
                if reassembled || body.len() < 5 {
                    return malformed();
                }
                bump(&counters.rx_fragments);
                let packet_id = u16::from_be_bytes([body[0], body[1]]);
                let (index, count) = (body[2], body[3]);
                let whole =
                    self.reassembler
                        .add((id, packet_id), index, count, body.slice(4..), now)?;
                bump(&counters.rx_reassembled);
                self.receive_inner(whole, now, replies, true)
            }
            _ => {
                let [op] = body[..] else {
                    return malformed();
                };
                match op {
                    OP_FLOW_ACK => {
                        bump(&counters.flow_acks_received);
                        if let Some(flow) =
                            self.tx_ids.get(&id).and_then(|key| self.tx.get_mut(key))
                        {
                            flow.acked = true;
                        }
                    }
                    OP_FLOW_RESET => {
                        bump(&counters.flow_resets_received);
                        if let Some(flow) =
                            self.tx_ids.get(&id).and_then(|key| self.tx.get_mut(key))
                        {
                            flow.acked = false;
                        }
                    }
                    // A probe asks for nothing but the acknowledgement QUIC gave it.
                    OP_PROBE => {}
                    // Unknown operations are ignored.
                    _ => {}
                }
                None
            }
        }
    }
}

/// `max(1200, length)` as the baseline of a QUIC flow.
fn baseline(length: usize) -> u16 {
    length.clamp(MIN_INITIAL_DATAGRAM, usize::from(u16::MAX)) as u16
}

#[cfg(test)]
#[path = "../tests/unit/udp.rs"]
mod tests;

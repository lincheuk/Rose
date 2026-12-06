//! The UDP socket handed to quinn: applies the datagram mask in both directions and lets
//! an [`Admission`] policy drop received datagrams before quinn can react to them.
//!
//! Built on [`quinn::udp::UdpSocketState`], so segmentation offload (GSO), receive
//! coalescing (GRO) and the don't-fragment setting that path MTU discovery needs all stay
//! in effect: the mask never changes a datagram's length.

use crate::congestion::PathKick;
use crate::hop::{Hop, HopShared, random_below};
use crate::mask::{Mask, Shape};
use quinn::udp::{BATCH_SIZE, RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::{Duration, Instant};
use tokio::io::Interest;

/// Decides which received datagrams quinn gets to see.
pub(crate) trait Admission: Send + Sync + 'static {
    /// `datagram` is already unmasked. Returning `false` drops it without a trace.
    fn admit(&self, shape: Shape, datagram: &[u8], remote: SocketAddr) -> bool;

    /// Whether a datagram from `remote` that was just admitted begins a connection
    /// whose first flight this side verified from that address: the one kind of
    /// datagram from an address without a connection that is known to come from a
    /// client.
    fn begins(&self, _shape: Shape, _datagram: &[u8], _remote: SocketAddr) -> bool {
        false
    }
}

/// Datagram counters of one socket.
#[derive(Default)]
pub(crate) struct SocketCounters {
    /// Datagrams handed to the kernel.
    pub(crate) sent: AtomicU64,
    /// Outgoing datagrams discarded because they were too short to mask (never expected).
    pub(crate) unmaskable: AtomicU64,
    /// Datagrams read from the kernel.
    pub(crate) received: AtomicU64,
    /// Received datagrams dropped before quinn saw them.
    pub(crate) dropped: AtomicU64,
    /// Reads that failed with an error other than "nothing to read".
    pub(crate) receive_errors: AtomicU64,
}

thread_local! {
    /// Scratch space for masking outgoing batches (quinn lends the plaintext immutably).
    static SEND_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    /// The socket set and, in it, the UDP socket whose send buffer the last `try_send`
    /// on this thread found full. Only written by a [`BudSocket`] with several sockets;
    /// quinn asks the poller on the same thread right after the refused send. Not
    /// every refused send is followed by that question (the endpoint's own datagrams
    /// are not), so an entry can be left behind: a poller only takes the entry of its
    /// own socket set.
    static BLOCKED: Cell<Option<(u64, usize)>> = const { Cell::new(None) };
}

/// One bound UDP socket.
struct Port {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    /// With several sockets: queues this socket for reading and wakes the endpoint
    /// driver.
    waker: Waker,
    /// Reads of this socket that failed in a row.
    errors: AtomicU32,
}

/// Which sockets may have something to read. Only built for more than one socket.
struct Ready {
    state: Mutex<ReadyState>,
    /// The endpoint driver's waker.
    driver: Mutex<Option<Waker>>,
    /// The socket read last and the number of batches read from it in a row.
    last: AtomicUsize,
    streak: AtomicU32,
}

/// The queue and what decides whether a socket goes into it, behind one lock. As
/// separate atomic flags they lost sockets: the reader took a socket out and then
/// looked whether it paused, the end of a pause cleared that and then looked whether
/// the socket was queued, and each could see the other's old value. The socket was
/// then neither queued nor paused nor waited for, and never read again.
struct ReadyState {
    queue: VecDeque<usize>,
    /// Whether a socket is in `queue`.
    queued: Vec<bool>,
    /// Whether a socket waits out [`RECEIVE_ERROR_PAUSE`]. It is not handed out for
    /// reading then, and the end of the pause queues it.
    paused: Vec<bool>,
}

impl ReadyState {
    fn push(&mut self, index: usize, front: bool) {
        if std::mem::replace(&mut self.queued[index], true) {
            return;
        }
        if front {
            self.queue.push_front(index);
        } else {
            self.queue.push_back(index);
        }
    }
}

/// The pause of the one socket of a set without a queue.
#[derive(Default)]
struct Pause {
    /// Only changed with `waker` locked.
    set: AtomicBool,
    /// Who is told when the pause ends: the task that asked last.
    waker: Mutex<Option<Waker>>,
}

impl Pause {
    /// Whether the socket pauses. `waker` is then woken when it no longer does.
    fn holds(&self, waker: &Waker) -> bool {
        if !self.set.load(Ordering::Acquire) {
            return false;
        }
        let mut slot = self.waker.lock().unwrap();
        // Looked at again under the lock: the pause either still holds, and its end
        // finds this waker, or it is over.
        if !self.set.load(Ordering::Acquire) {
            return false;
        }
        if !slot.as_ref().is_some_and(|old| old.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
        true
    }

    /// Starts a pause that ends by itself after [`RECEIVE_ERROR_PAUSE`].
    fn start(self: &Arc<Self>, waker: &Waker) {
        {
            let mut slot = self.waker.lock().unwrap();
            *slot = Some(waker.clone());
            if self.set.swap(true, Ordering::AcqRel) {
                return;
            }
        }
        let pause = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(RECEIVE_ERROR_PAUSE).await;
            let waker = {
                let mut slot = pause.waker.lock().unwrap();
                pause.set.store(false, Ordering::Release);
                slot.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        });
    }
}

/// Batches read from one socket before the others get their turn.
/// Whether a read that returns fewer datagrams than it had room for has emptied the
/// socket. True where quinn-udp reads with `recvmmsg` and the runtime is told about
/// every arrival (epoll, edge-triggered); elsewhere a read takes one datagram at a
/// time and says nothing about the rest.
const SHORT_BATCH_EMPTIES: bool = cfg!(any(target_os = "linux", target_os = "android"));

const READ_STREAK: u32 = 16;

/// The number of the next socket set; see [`BudSocket::id`].
static NEXT_SOCKET_ID: AtomicU64 = AtomicU64::new(1);

/// After this many failed reads in a row a socket is read again only after
/// [`RECEIVE_ERROR_PAUSE`].
const RECEIVE_ERROR_STREAK: u32 = 8;
const RECEIVE_ERROR_PAUSE: Duration = Duration::from_millis(20);

impl Ready {
    fn new(sockets: usize) -> Self {
        Self {
            state: Mutex::new(ReadyState {
                queue: VecDeque::with_capacity(sockets),
                queued: vec![false; sockets],
                paused: vec![false; sockets],
            }),
            driver: Mutex::new(None),
            last: AtomicUsize::new(0),
            streak: AtomicU32::new(0),
        }
    }

    fn push_back(&self, index: usize) {
        self.state.lock().unwrap().push(index, false);
    }

    fn push_front(&self, index: usize) {
        self.state.lock().unwrap().push(index, true);
    }

    /// The next socket to read. One that pauses is taken out of the queue and not
    /// handed out: [`Ready::pause`] puts it back when the pause ends.
    fn pop(&self) -> Option<usize> {
        let mut state = self.state.lock().unwrap();
        loop {
            let index = state.queue.pop_front()?;
            state.queued[index] = false;
            if !state.paused[index] {
                return Some(index);
            }
        }
    }

    /// Keeps socket `index` from being read for [`RECEIVE_ERROR_PAUSE`], then queues
    /// it and wakes the driver. One pause has one task to end it.
    fn pause(self: &Arc<Self>, index: usize) {
        if std::mem::replace(&mut self.state.lock().unwrap().paused[index], true) {
            return;
        }
        let ready = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(RECEIVE_ERROR_PAUSE).await;
            {
                let mut state = ready.state.lock().unwrap();
                state.paused[index] = false;
                state.push(index, false);
            }
            ready.wake_driver();
        });
    }

    fn wake_driver(&self) {
        if let Some(waker) = &*self.driver.lock().unwrap() {
            waker.wake_by_ref();
        }
    }

    /// Queues `index` for its next read: in front, so that a socket is emptied before
    /// the next one is read, unless it had [`READ_STREAK`] batches in a row.
    fn stay(&self, index: usize) {
        if self.last.swap(index, Ordering::Relaxed) != index {
            self.streak.store(0, Ordering::Relaxed);
        }
        if self.streak.fetch_add(1, Ordering::Relaxed) + 1 >= READ_STREAK {
            self.streak.store(0, Ordering::Relaxed);
            self.push_back(index);
        } else {
            self.push_front(index);
        }
    }
}

struct PortWaker {
    index: usize,
    ready: Arc<Ready>,
}

impl Wake for PortWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.ready.push_back(self.index);
        self.ready.wake_driver();
    }
}

/// For each client address of a server with several sockets, the socket it was last
/// heard on. Entries exist only for sockets other than the first.
///
/// A datagram gets an entry by passing the socket's filter, which needs no key: a
/// recorded datagram passes it from any source address somebody writes on it. So
/// the entry of an address at which a connection is known is never given up for
/// another address: a full table gives up entries of addresses without a
/// connection only, and an address with a connection or with a verified first
/// flight gets its entry also when nothing can go for it. The size of the table
/// bounds the entries of addresses without a connection; the others are two per
/// connection at most (the address that lasted and the one after it) and those
/// of the first flights of a moment ago. For an address without a connection a
/// full table is searched at most once per second unless a whole share of it can
/// go, so that made-up addresses cost no search each.
pub(crate) struct ReplyPorts {
    map: RwLock<HashMap<SocketAddr, ReplyEntry>>,
    /// The connections to tell when their client is heard on another socket: for
    /// each address the connections known there, [`PATHS_PER_ADDRESS`] at most.
    paths: Mutex<Paths>,
    /// The size at which `paths` is next swept for connections that ended.
    paths_sweep_at: AtomicUsize,
    /// Seconds without a datagram after which an entry may go.
    ttl: u32,
    capacity: usize,
    /// The size at which the next sweep for expired entries runs.
    sweep_at: AtomicUsize,
    evicted: AtomicU64,
    /// Datagrams that got no entry: the table was full, and nothing could go for them.
    refused: AtomicU64,
    /// Entries of addresses without a connection: those the last search of a full
    /// table left, and every entry made since. Too high by the entries made since
    /// for addresses with a connection, which costs a search; too low by the
    /// connections that ended since and the first flights no connection came of,
    /// which the next search finds, a second later at most.
    spare: AtomicUsize,
    /// The second of the last search of a full table, plus one; 0: none yet.
    searched: AtomicU32,
    /// Searches of a full table.
    searches: AtomicU64,
    /// Looks at the address of a connection's client, by whoever follows it.
    looks: AtomicU64,
    started: Instant,
}

struct ReplyEntry {
    index: AtomicU16,
    /// Seconds since the table was made.
    seen: AtomicU32,
    /// The second from which the entry is one of an address without a connection
    /// unless a connection is known there; 0 when no first flight came from the
    /// address. A verified first flight is noted here before the listener has
    /// made the connection and told the table of it, a moment later: until then
    /// the entry is that of a client like any other, and a search of the table
    /// in between must not take it.
    begun: AtomicU32,
}

/// The entry of a verified first flight is kept as that of a client for the second
/// of the flight and the one after it.
const FLIGHT_SECONDS: u32 = 2;

/// Entries of the reply table of a server; one that is full evicts.
pub(crate) const REPLY_PORTS_CAPACITY: usize = 65_536;

/// The reply table is not swept for expired entries below this size.
const REPLY_PORTS_MIN_SWEEP: usize = 1024;

/// A full reply table makes room by this share of its entries, the oldest ones.
const EVICTION_SHARE: usize = 16;

/// The table of connections to kick is not swept for ended ones below this size.
const PATHS_MIN_SWEEP: usize = 1024;

/// Connections the reply table knows at one address. More than one is rare: a
/// client that began again from the same socket before its last connection was
/// given up, an address quinn tries for a connection. The bound is for whoever
/// holds a user's key and writes one address on many first flights: every
/// connection known at an address is looked at for every change of socket there.
/// Such a sender does not get his handshakes completed at an address that is not
/// his, so a connection whose handshake completed takes the place of one whose
/// handshake did not when all places are taken.
const PATHS_PER_ADDRESS: usize = 4;

type Paths = HashMap<SocketAddr, Vec<Weak<PathKick>>>;

impl ReplyPorts {
    pub(crate) fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
            paths: Mutex::new(HashMap::new()),
            paths_sweep_at: AtomicUsize::new(PATHS_MIN_SWEEP),
            ttl: ttl.as_secs().min(u64::from(u32::MAX)) as u32,
            capacity: capacity.max(1),
            sweep_at: AtomicUsize::new(REPLY_PORTS_MIN_SWEEP),
            evicted: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            spare: AtomicUsize::new(0),
            searched: AtomicU32::new(0),
            searches: AtomicU64::new(0),
            looks: AtomicU64::new(0),
            started: Instant::now(),
        }
    }

    /// Address and port only: an IPv6 socket address also carries a flow label and a
    /// scope id.
    pub(crate) fn key(remote: SocketAddr) -> SocketAddr {
        SocketAddr::new(remote.ip(), remote.port())
    }

    fn now(&self) -> u32 {
        self.started.elapsed().as_secs().min(u64::from(u32::MAX)) as u32
    }

    /// The socket to answer `remote` from.
    pub(crate) fn get(&self, remote: SocketAddr) -> usize {
        self.map
            .read()
            .unwrap()
            .get(&Self::key(remote))
            .map_or(0, |entry| usize::from(entry.index.load(Ordering::Relaxed)))
    }

    /// The client of the connection that `kick` belongs to is at `remote`: has
    /// `kick` given whenever a client at that address is heard on another socket
    /// than before, for as long as somebody else holds `kick`. Returns whether the
    /// table knows the connection there now.
    ///
    /// Several connections can be known at one address, and none of them costs
    /// another its place when it ends: a connection that begins where another one
    /// lives (the same client again, before the server gave the first one up; or a
    /// first flight of somebody with a user's key and that address written on it),
    /// and a connection that quinn moved there before it has verified the address.
    ///
    /// When [`PATHS_PER_ADDRESS`] others live at the address, the connection is
    /// not known there, and it is worth asking again.
    pub(crate) fn claim(&self, remote: SocketAddr, kick: &Arc<PathKick>) -> bool {
        self.place(remote, kick, false)
    }

    /// [`ReplyPorts::claim`] for the address the client has shown to be at: that
    /// of its first flight, or one that lasted. When all places there are taken, a
    /// connection whose handshake completed takes the place of one whose
    /// handshake did not, which is told so that it asks again. An address quinn
    /// only tries for a connection takes nobody's place: anybody on the path can
    /// make quinn try one.
    pub(crate) fn claim_shown(&self, remote: SocketAddr, kick: &Arc<PathKick>) -> bool {
        self.place(remote, kick, true)
    }

    fn place(&self, remote: SocketAddr, kick: &Arc<PathKick>, shown: bool) -> bool {
        let mut paths = self.paths.lock().unwrap();
        if paths.len() >= self.paths_sweep_at.load(Ordering::Relaxed) {
            paths.retain(|_, known| {
                known.retain(|kick| kick.strong_count() > 0);
                !known.is_empty()
            });
            // Twice what is left: a table that stays near one size is not swept for
            // every connection.
            self.paths_sweep_at
                .store((paths.len() * 2).max(PATHS_MIN_SWEEP), Ordering::Relaxed);
        }
        let known = paths.entry(Self::key(remote)).or_default();
        known.retain(|kick| kick.strong_count() > 0);
        if known
            .iter()
            .any(|known| std::ptr::eq(known.as_ptr(), Arc::as_ptr(kick)))
        {
            return true;
        }
        if known.len() >= PATHS_PER_ADDRESS {
            if !shown || !kick.confirmed() {
                return false;
            }
            let unconfirmed = known
                .iter()
                .position(|known| known.upgrade().is_none_or(|known| !known.confirmed()));
            let Some(unconfirmed) = unconfirmed else {
                return false;
            };
            if let Some(gone) = known.swap_remove(unconfirmed).upgrade() {
                gone.path_changed();
            }
        }
        known.push(Arc::downgrade(kick));
        true
    }

    /// The client of the connection that `kick` belongs to is no longer at
    /// `remote`.
    pub(crate) fn release(&self, remote: SocketAddr, kick: &Arc<PathKick>) {
        let remote = Self::key(remote);
        let mut paths = self.paths.lock().unwrap();
        if let Some(known) = paths.get_mut(&remote) {
            known.retain(|known| !std::ptr::eq(known.as_ptr(), Arc::as_ptr(kick)));
            if known.is_empty() {
                paths.remove(&remote);
            }
        }
    }

    /// A client at `key` changed socket: every connection known there is kicked.
    fn moved(&self, key: SocketAddr) {
        let mut paths = self.paths.lock().unwrap();
        if let Some(known) = paths.get_mut(&key) {
            known.retain(|kick| match kick.upgrade() {
                Some(kick) => {
                    kick.kick();
                    true
                }
                None => false,
            });
            if known.is_empty() {
                paths.remove(&key);
            }
        }
    }

    /// An admitted datagram from `remote` arrived on socket `index`; `flight` says
    /// that it was a verified first flight.
    fn heard(&self, remote: SocketAddr, index: usize, flight: bool) {
        self.note(remote, index, self.now(), flight);
    }

    /// [`ReplyPorts::heard`] at second `now` for a datagram that is no first flight.
    #[cfg(test)]
    pub(crate) fn heard_at(&self, remote: SocketAddr, index: usize, now: u32) {
        self.note(remote, index, now, false);
    }

    fn note(&self, remote: SocketAddr, index: usize, now: u32, flight: bool) {
        let key = Self::key(remote);
        {
            let map = self.map.read().unwrap();
            match map.get(&key) {
                Some(entry) if index != 0 => {
                    let before = entry.index.swap(index as u16, Ordering::Relaxed);
                    entry.seen.store(now, Ordering::Relaxed);
                    if flight {
                        entry
                            .begun
                            .store(now.saturating_add(FLIGHT_SECONDS), Ordering::Relaxed);
                    }
                    drop(map);
                    if usize::from(before) != index {
                        self.moved(key);
                    }
                    return;
                }
                None if index == 0 => return,
                // What `make_room` would refuse is refused here, without the lock
                // that keeps every reader and sender out.
                None if !flight
                    && map.len() >= self.capacity
                    && self.nothing_to_go(map.len(), now)
                    && !Self::connected(&self.paths.lock().unwrap(), &key) =>
                {
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                _ => {}
            }
        }
        let mut map = self.map.write().unwrap();
        if index == 0 {
            let known = map.remove(&key).is_some();
            drop(map);
            if known {
                self.moved(key);
            }
            return;
        }
        if !map.contains_key(&key) {
            if map.len() >= self.capacity {
                if !self.make_room(&mut map, key, now, flight) {
                    // Answered from the first socket.
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            } else if map.len() >= self.sweep_at.load(Ordering::Relaxed) {
                self.sweep(&mut map, now);
            }
            self.spare.fetch_add(1, Ordering::Relaxed);
        }
        // An entry that another reader made in between keeps what a first flight
        // noted in it.
        let begun = if flight {
            now.saturating_add(FLIGHT_SECONDS)
        } else {
            map.get(&key)
                .map_or(0, |entry| entry.begun.load(Ordering::Relaxed))
        };
        let before = map.insert(
            key,
            ReplyEntry {
                index: AtomicU16::new(index as u16),
                seen: AtomicU32::new(now),
                begun: AtomicU32::new(begun),
            },
        );
        drop(map);
        // From the first socket, or (after a race with another reader) from another one.
        if before.is_none_or(|entry| usize::from(entry.index.into_inner()) != index) {
            self.moved(key);
        }
    }

    /// Drops the entries that lapsed.
    fn sweep(&self, map: &mut HashMap<SocketAddr, ReplyEntry>, now: u32) {
        let ttl = self.ttl;
        map.retain(|_, entry| now.saturating_sub(entry.seen.load(Ordering::Relaxed)) <= ttl);
        self.sweep_at.store(
            (map.len() * 2).max(REPLY_PORTS_MIN_SWEEP),
            Ordering::Relaxed,
        );
    }

    /// How many entries a full table of `len` gives up at once.
    fn share(len: usize) -> usize {
        (len / EVICTION_SHARE).max(1)
    }

    /// Whether a search of the full table is left out: less than a share of it is
    /// known to be without a connection, and it was searched in this second
    /// already.
    fn nothing_to_go(&self, len: usize, now: u32) -> bool {
        self.spare.load(Ordering::Relaxed) < Self::share(len)
            && self.searched.load(Ordering::Relaxed) == now.saturating_add(1)
    }

    /// Whether a connection is known at `key`.
    fn connected(paths: &Paths, key: &SocketAddr) -> bool {
        paths
            .get(key)
            .is_some_and(|known| known.iter().any(|kick| kick.strong_count() > 0))
    }

    /// A full table and the new address `key`: returns whether the address gets an
    /// entry, after making room for it if that is possible. `flight` says that the
    /// address sent a verified first flight.
    ///
    /// Room is made by entries that lapsed, and then by a sixteenth of the table at
    /// once, so that a full table is not searched for every new address: the
    /// entries heard longest ago among the addresses without a connection. The
    /// entry of an address with a connection never goes: anybody can write such an
    /// address on a datagram, so that nothing a datagram shows before it is
    /// decrypted may cost a connected client its entry.
    ///
    /// A client (an address with a connection or with a first flight) gets its
    /// entry also when no room could be made: the table then grows past its size,
    /// by no more than two entries per connection and those of the first flights
    /// of the last [`FLIGHT_SECONDS`] seconds, which are kept like those of
    /// connected clients. For any other address the table is
    /// only searched when a whole share of it may go, or once in a second: what
    /// such an address costs must not grow with the table. That holds for a client
    /// as well, whose address is as easily written on a datagram.
    fn make_room(
        &self,
        map: &mut HashMap<SocketAddr, ReplyEntry>,
        key: SocketAddr,
        now: u32,
        flight: bool,
    ) -> bool {
        let paths = self.paths.lock().unwrap();
        let client = flight || Self::connected(&paths, &key);
        if self.nothing_to_go(map.len(), now) {
            return client;
        }
        self.searched
            .store(now.saturating_add(1), Ordering::Relaxed);
        self.searches.fetch_add(1, Ordering::Relaxed);
        self.sweep(map, now);

        let mut spare: Vec<(u32, SocketAddr)> = map
            .iter()
            .filter(|(key, entry)| {
                now >= entry.begun.load(Ordering::Relaxed) && !Self::connected(&paths, key)
            })
            .map(|(key, entry)| (entry.seen.load(Ordering::Relaxed), *key))
            .collect();
        // Nothing goes when the sweep made room. A share goes also when the
        // addresses with a connection fill the table by themselves and the new
        // address is refused all the same: the size bounds the entries of
        // addresses without a connection, and there is no room for any then.
        let count = if map.len() < self.capacity {
            0
        } else {
            Self::share(map.len()).min(spare.len())
        };
        if count > 0 {
            // The `count` heard longest ago, in any order, come first.
            if count < spare.len() {
                spare.select_nth_unstable_by_key(count - 1, |(seen, _)| *seen);
            }
            for (_, gone) in &spare[..count] {
                map.remove(gone);
            }
            self.evicted.fetch_add(count as u64, Ordering::Relaxed);
        }
        self.spare.store(spare.len() - count, Ordering::Relaxed);
        map.len() < self.capacity || client
    }

    pub(crate) fn len(&self) -> usize {
        self.map.read().unwrap().len()
    }

    /// How often a full table was searched for entries to evict.
    #[cfg(test)]
    pub(crate) fn searches(&self) -> u64 {
        self.searches.load(Ordering::Relaxed)
    }

    pub(crate) fn evicted(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }

    /// Whoever follows a connection looked at its client's address.
    pub(crate) fn looked(&self) {
        self.looks.fetch_add(1, Ordering::Relaxed);
    }

    /// How often that happened.
    pub(crate) fn looks(&self) -> u64 {
        self.looks.load(Ordering::Relaxed)
    }

    /// Datagrams from addresses without a connection that got no entry.
    pub(crate) fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// The connections known at `remote`.
    #[cfg(test)]
    pub(crate) fn paths_at(&self, remote: SocketAddr) -> Vec<Weak<PathKick>> {
        let paths = self.paths.lock().unwrap();
        paths.get(&Self::key(remote)).cloned().unwrap_or_default()
    }

    /// Whether a connection is known at `remote`.
    #[cfg(test)]
    pub(crate) fn knows(&self, remote: SocketAddr) -> bool {
        Self::connected(&self.paths.lock().unwrap(), &Self::key(remote))
    }
}

/// The segmentation limit of a socket set: the lowest any of its sockets reported.
/// quinn-udp lowers a socket's limit when a batch failed on it, and that batch is lost.
pub(crate) fn fold_gso(current: usize, socket: usize) -> usize {
    current.min(socket).max(1)
}

pub(crate) struct BudSocket {
    /// One for a client and for a server on one port.
    ports: Vec<Port>,
    ready: Option<Arc<Ready>>,
    /// The pause of the one socket of a set without `ready`.
    pause: Arc<Pause>,
    /// Server on several ports.
    replies: Option<ReplyPorts>,
    /// The lowest segmentation limit of the sockets.
    gso: AtomicUsize,
    /// Client with a port set.
    hop: Option<(Arc<HopShared>, Mutex<Hop>)>,
    mask: Mask,
    admission: Arc<dyn Admission>,
    counters: Arc<SocketCounters>,
    id: u64,
}

/// Size requested for the kernel's send and receive buffers of a UDP socket.
const SOCKET_BUFFER: usize = 8 << 20;

/// What the sockets of one set ask for together, as long as each gets at least
/// [`MIN_SOCKET_BUFFER`].
const SOCKET_BUFFER_TOTAL: usize = 512 << 20;
const MIN_SOCKET_BUFFER: usize = 1 << 20;

/// The buffer size each of `sockets` sockets asks for.
pub(crate) fn socket_buffer(sockets: usize) -> usize {
    (SOCKET_BUFFER_TOTAL / sockets.max(1)).clamp(MIN_SOCKET_BUFFER, SOCKET_BUFFER)
}

impl BudSocket {
    /// Wraps a bound UDP socket. Must be called inside a Tokio runtime.
    pub(crate) fn new(
        socket: std::net::UdpSocket,
        mask: Mask,
        admission: Arc<dyn Admission>,
        counters: Arc<SocketCounters>,
    ) -> io::Result<Self> {
        Self::build(vec![socket], None, None, mask, admission, counters)
    }

    /// The socket of a client that sends to the ports `hop` chooses.
    pub(crate) fn hopping(
        socket: std::net::UdpSocket,
        hop: Hop,
        mask: Mask,
        admission: Arc<dyn Admission>,
        counters: Arc<SocketCounters>,
    ) -> io::Result<Self> {
        Self::build(vec![socket], None, Some(hop), mask, admission, counters)
    }

    /// The sockets of a server that listens on several ports of one address. Each
    /// client is answered from the socket it was last heard on; `replies` remembers
    /// which.
    pub(crate) fn listening(
        sockets: Vec<std::net::UdpSocket>,
        replies: ReplyPorts,
        mask: Mask,
        admission: Arc<dyn Admission>,
        counters: Arc<SocketCounters>,
    ) -> io::Result<Self> {
        if sockets.is_empty() || sockets.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a listener needs between 1 and 65535 sockets",
            ));
        }
        let replies = (sockets.len() > 1).then_some(replies);
        Self::build(sockets, replies, None, mask, admission, counters)
    }

    fn build(
        sockets: Vec<std::net::UdpSocket>,
        replies: Option<ReplyPorts>,
        hop: Option<Hop>,
        mask: Mask,
        admission: Arc<dyn Admission>,
        counters: Arc<SocketCounters>,
    ) -> io::Result<Self> {
        let ready = (sockets.len() > 1).then(|| Arc::new(Ready::new(sockets.len())));
        let buffer = socket_buffer(sockets.len());
        let mut ports = Vec::with_capacity(sockets.len());
        let mut gso = usize::MAX;
        for (index, socket) in sockets.into_iter().enumerate() {
            socket.set_nonblocking(true)?;
            let state = UdpSocketState::new((&socket).into())?;
            // The system default (about 200 kB on Linux) overflows within milliseconds at
            // the rates a tunnel carries, and every overflow is packet loss. Ask for more;
            // the kernel grants what its limits allow, and a refusal is not an error.
            if state.recv_buffer_size((&socket).into()).unwrap_or(0) < buffer {
                let _ = state.set_recv_buffer_size((&socket).into(), buffer);
            }
            if state.send_buffer_size((&socket).into()).unwrap_or(0) < buffer {
                let _ = state.set_send_buffer_size((&socket).into(), buffer);
            }
            gso = fold_gso(gso, state.max_gso_segments());
            let waker = match &ready {
                Some(ready) => {
                    // Every socket starts queued, so that the first poll registers its
                    // waker.
                    ready.push_back(index);
                    Waker::from(Arc::new(PortWaker {
                        index,
                        ready: ready.clone(),
                    }))
                }
                None => Waker::noop().clone(),
            };
            ports.push(Port {
                io: tokio::net::UdpSocket::from_std(socket)?,
                state,
                waker,
                errors: AtomicU32::new(0),
            });
        }
        Ok(Self {
            ports,
            ready,
            pause: Arc::default(),
            replies,
            gso: AtomicUsize::new(gso),
            hop: hop.map(|hop| (hop.shared().clone(), Mutex::new(hop))),
            mask,
            admission,
            counters,
            id: NEXT_SOCKET_ID.fetch_add(1, Ordering::Relaxed),
        })
    }

    /// What tells this socket set from every other one of the process.
    fn id(&self) -> u64 {
        self.id
    }

    /// The number of UDP sockets.
    pub(crate) fn port_count(&self) -> usize {
        self.ports.len()
    }

    /// The reply table of a server on several ports.
    pub(crate) fn replies(&self) -> Option<&ReplyPorts> {
        self.replies.as_ref()
    }

    /// The hopping state of a client with a port set.
    #[cfg(test)]
    pub(crate) fn hop(&self) -> Option<&Arc<HopShared>> {
        self.hop.as_ref().map(|(shared, _)| shared)
    }

    /// Unmasks and filters every datagram in one receive buffer, compacting the survivors
    /// to the front so they stay aligned to `meta.stride`. Returns whether any is left,
    /// and whether one of them is a verified first flight ([`Admission::begins`]; only
    /// asked of a socket with a reply table).
    fn filter(&self, buf: &mut [u8], meta: &mut RecvMeta) -> (bool, bool) {
        let total = meta.len.min(buf.len());
        let stride = if meta.stride == 0 { total } else { meta.stride };
        let (mut read, mut write) = (0, 0);
        let mut flight = false;
        while read < total {
            let len = stride.min(total - read);
            let datagram = &mut buf[read..read + len];
            self.counters.received.fetch_add(1, Ordering::Relaxed);
            let keep = match self.mask.unmask(datagram) {
                Some(shape) => {
                    let keep = self.admission.admit(shape, datagram, meta.addr);
                    if keep && shape == Shape::Long && self.replies.is_some() {
                        flight |= self.admission.begins(shape, datagram, meta.addr);
                    }
                    keep
                }
                None => false,
            };
            if keep {
                if write != read {
                    buf.copy_within(read..read + len, write);
                }
                write += len;
            } else {
                self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
            read += len;
        }
        meta.len = write;
        if meta.stride == 0 {
            // quinn splits buffers by `stride`; zero would never make progress.
            meta.stride = write;
        }
        (write > 0, flight)
    }

    /// What every receive buffer goes through: `index` is the socket it was read from.
    fn accept(&self, index: usize, buf: &mut [u8], meta: &mut RecvMeta) {
        // A buffer holds datagrams of one source. For a client with a port set, every
        // port of the server's set is the server: quinn knows it by one address.
        let server_port = self.hop.as_ref().and_then(|(shared, _)| {
            let port = shared.server_port(meta.addr)?;
            meta.addr = shared.canonical();
            Some((shared, port))
        });
        let (any, flight) = self.filter(buf, meta);
        if !any {
            return;
        }
        if let Some((shared, port)) = server_port {
            shared.accepted_from(port);
        }
        if let Some(replies) = &self.replies {
            replies.heard(meta.addr, index, flight);
        }
    }

    /// Reads from one socket: the number of buffers for quinn, and whether the read
    /// found the socket empty behind them.
    fn recv_from(
        &self,
        index: usize,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<(usize, bool)> {
        let port = &self.ports[index];
        // quinn reads until a socket says that nothing is left, which at rates where
        // datagrams arrive one by one is a second system call for every datagram, to
        // learn nothing. Where a batch is read with one call (`recvmmsg`), a batch
        // that comes back short already says it: the kernel stopped because the
        // queue was empty. The read then ends like one that found nothing, which is
        // what makes tokio forget the readiness it took note of *before* the read; a
        // datagram that arrives later is reported anew.
        //
        // The kernel also ends a batch early for an error on a later datagram. A
        // signal is not one of them: these sockets do not block, and a read that does
        // not wait is not interrupted. What is left is an error of the socket itself
        // that turns up between two datagrams of one batch, which for a socket
        // without a peer address means no memory for the read. The datagrams behind
        // it then wait for the next one to arrive, as they would have waited for
        // memory.
        let capacity = bufs.len().min(meta.len()).min(BATCH_SIZE);
        let mut emptied = None;
        let read = port.io.try_io(Interest::READABLE, || {
            let count = port.state.recv((&port.io).into(), bufs, meta)?;
            if SHORT_BATCH_EMPTIES && count < capacity {
                emptied = Some(count);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(count)
        });
        let (count, emptied) = match emptied {
            Some(count) => (count, true),
            None => (read?, false),
        };
        for (buf, meta) in bufs.iter_mut().zip(meta.iter_mut()).take(count) {
            self.accept(index, buf, meta);
        }
        // Buffers emptied by the filter are reported with `len == 0`; quinn skips them
        // and polls again.
        Ok((count, emptied))
    }
}

impl BudSocket {
    /// A read of socket `index` failed with something else than "nothing to read".
    /// The error is not passed on: quinn ends the whole endpoint for it, and what a
    /// UDP socket reports while reading (a message about an earlier datagram, no
    /// memory for this one) is over with the next read. The read is not repeated at
    /// once either, as quinn's own socket does it: should the error stay, that loop
    /// would never leave this call and take the thread with it. `waker` is asked to
    /// bring the socket back instead: after everything else that waits for the
    /// thread, and after a pause once its reads keep failing, so that an error that
    /// does stay does not keep a processor busy with nothing. The pause is the
    /// socket's own. The other sockets of a set are read meanwhile, and a socket
    /// that pauses is not read, so that one pause has one task to end it.
    fn receive_failed(&self, index: usize, waker: &Waker) {
        self.counters.receive_errors.fetch_add(1, Ordering::Relaxed);
        let port = &self.ports[index];
        let errors = port.errors.load(Ordering::Relaxed);
        if errors < RECEIVE_ERROR_STREAK {
            port.errors.store(errors + 1, Ordering::Relaxed);
            waker.wake_by_ref();
            return;
        }
        match &self.ready {
            Some(ready) => ready.pause(index),
            None => self.pause.start(waker),
        }
    }

    /// A read of socket `index` came back with datagrams.
    fn received(&self, index: usize) {
        let errors = &self.ports[index].errors;
        if errors.load(Ordering::Relaxed) != 0 {
            errors.store(0, Ordering::Relaxed);
        }
    }
}

impl fmt::Debug for BudSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudSocket")
            .field("local_addr", &self.ports[0].io.local_addr().ok())
            .field("sockets", &self.ports.len())
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for BudSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WritePoller {
            socket: self,
            pending: None,
            pace: None,
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        SEND_SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            scratch.clear();
            scratch.extend_from_slice(transmit.contents);
            let segment = transmit.segment_size.unwrap_or(scratch.len()).max(1);
            // Mask every segment. Only the last one can be shorter than the others; if it
            // is too short to mask it is left out rather than sent in the clear.
            let (mut masked_len, mut segments) = (0, 0u64);
            for datagram in scratch.chunks_mut(segment) {
                if !self.mask.mask(datagram) {
                    self.counters.unmaskable.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                masked_len += datagram.len();
                segments += 1;
            }
            if masked_len == 0 {
                return Ok(());
            }
            // A client with a port set sends to the port of its choice, a server with
            // several sockets from the one the client was last heard on.
            let mut hop = match &self.hop {
                Some((shared, hop)) if transmit.destination == shared.canonical() => {
                    Some((hop.lock().unwrap(), Instant::now()))
                }
                _ => None,
            };
            let destination = match &mut hop {
                Some((hop, now)) => hop.destination(*now, &mut random_below),
                None => transmit.destination,
            };
            let index = match &self.replies {
                Some(replies) => replies.get(transmit.destination).min(self.ports.len() - 1),
                None => 0,
            };
            let port = &self.ports[index];
            let masked = Transmit {
                destination,
                // No ECN marks on the wire: quinn would otherwise set ECT(0) on every packet.
                ecn: None,
                contents: &scratch[..masked_len],
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            };
            let sent = port.io.try_io(Interest::WRITABLE, || {
                port.state.send((&port.io).into(), &masked)
            });
            if self.ports.len() > 1 {
                if sent
                    .as_ref()
                    .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
                {
                    BLOCKED.set(Some((self.id(), index)));
                }
                // The limit of a socket only ever goes down, after a send that the
                // kernel refused, so there is next to never anything to write.
                let segments = port.state.max_gso_segments().max(1);
                if segments < self.gso.load(Ordering::Relaxed) {
                    self.gso.fetch_min(segments, Ordering::Relaxed);
                }
            }
            sent?;
            if let Some((hop, now)) = &mut hop {
                // After the send: quinn offers a refused transmit again, and it must
                // count once.
                hop.sent(*now, segments.min(u64::from(u32::MAX)) as u32);
            }
            self.counters.sent.fetch_add(segments, Ordering::Relaxed);
            Ok(())
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(ready_ports) = &self.ready else {
            loop {
                if self.pause.holds(cx.waker()) {
                    // The task that ends the pause wakes whoever asked last.
                    return Poll::Pending;
                }
                ready!(self.ports[0].io.poll_recv_ready(cx))?;
                match self.recv_from(0, bufs, meta) {
                    Ok((count, _)) => {
                        self.received(0);
                        return Poll::Ready(Ok(count));
                    }
                    // The readiness was stale and is cleared now: ask again.
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        self.receive_failed(0, cx.waker());
                        return Poll::Pending;
                    }
                }
            }
        };
        // Several sockets: each reports its readiness through its own waker, which
        // queues the socket and wakes the endpoint driver. The driver's waker is stored
        // before the queue is looked at, so that a wake-up between "queue empty" and
        // `Pending` is not lost.
        {
            let mut driver = ready_ports.driver.lock().unwrap();
            if !driver
                .as_ref()
                .is_some_and(|waker| waker.will_wake(cx.waker()))
            {
                *driver = Some(cx.waker().clone());
            }
        }
        // Sockets whose read failed in this call. They are asked for again when the
        // call is left, however it is left, and not queued at once: the loop below
        // would meet them again.
        let mut failed = Vec::new();
        let mut result = Poll::Pending;
        // A socket that pauses is not handed out here; the end of its pause queues it.
        while let Some(index) = ready_ports.pop() {
            let port = &self.ports[index];
            match port
                .io
                .poll_recv_ready(&mut Context::from_waker(&port.waker))
            {
                // The socket's waker is registered now; it queues the socket again.
                Poll::Pending => continue,
                Poll::Ready(Err(error)) => {
                    // The runtime no longer watches the socket. quinn ends the
                    // endpoint for this; should it ask again, it meets the socket
                    // again.
                    ready_ports.push_back(index);
                    result = Poll::Ready(Err(error));
                    break;
                }
                Poll::Ready(Ok(())) => {}
            }
            // Either there is more to read or the readiness was stale and has to be
            // asked for again: both need another visit. Staying with a socket until it
            // is empty keeps what queued up on the port a client just left ahead of
            // what it already sent to the next one. A socket that gave nothing waits
            // behind the others for its visit, and one whose read failed does not
            // keep the others from theirs.
            match self.recv_from(index, bufs, meta) {
                Ok((count, emptied)) => {
                    self.received(index);
                    if emptied {
                        // Nothing is left there: the others come first.
                        ready_ports.push_back(index);
                    } else {
                        ready_ports.stay(index);
                    }
                    result = Poll::Ready(Ok(count));
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    ready_ports.push_back(index);
                }
                // Once per call: a socket can come up a second time when its own
                // waker queued it in between.
                Err(_) if failed.contains(&index) => {}
                Err(_) => failed.push(index),
            }
        }
        for index in failed {
            // The socket's waker queues it and wakes the driver; a pause does the
            // same when it ends.
            self.receive_failed(index, &self.ports[index].waker);
        }
        result
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.ports[0].io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.ports.len() == 1 {
            self.ports[0].state.max_gso_segments()
        } else {
            self.gso.load(Ordering::Relaxed)
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.ports[0].state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.ports[0].state.may_fragment()
    }
}

type WritableFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

/// Per-task write-readiness poller, so that any number of connections can wait for the
/// same socket at once.
///
/// quinn creates one per connection and polls it right after it built a transmit, which
/// makes it the place where a connection's Brutal pacer gets its timer: the controller
/// leaves the time of its next packet behind (`crate::congestion::take_pacing_wake`),
/// and the poller wakes the connection's driver at that time.
///
/// A socket set with several sockets has no single socket to wait for: the poller waits
/// for the one that refused this thread's last datagram, if any.
///
/// The timer lives and dies with the poller. quinn replaces the poller only in
/// `Endpoint::rebind`, which this crate does not call; a rebind would lose an armed
/// wake-up.
struct WritePoller {
    socket: Arc<BudSocket>,
    pending: Option<WritableFuture>,
    /// Wakes the connection when its pacer lets the next packet go.
    pace: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl fmt::Debug for WritePoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WritePoller")
    }
}

impl UdpPoller for WritePoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // First, and whatever the socket says: the transmit quinn is about to send may
        // have emptied the pacer's bucket.
        if let Some(at) = crate::congestion::take_pacing_wake() {
            let at = tokio::time::Instant::from_std(at);
            let sleep = match &mut this.pace {
                Some(sleep) => {
                    sleep.as_mut().reset(at);
                    sleep
                }
                pace => pace.insert(Box::pin(tokio::time::sleep_until(at))),
            };
            // Polled once to register the waker; the result does not matter, since a
            // time that has come already finds the pacer's gate open. Outside the
            // task's cooperative budget: with the budget used up a sleep returns
            // without having set its timer.
            let _ = Pin::new(&mut tokio::task::coop::unconstrained(sleep.as_mut())).poll(cx);
        }
        let socket = &this.socket;
        let future = match &mut this.pending {
            Some(future) => future,
            pending => {
                // With several sockets nobody knows which one the next transmit will
                // use. Wait only for one that refused a datagram on this thread just
                // now; otherwise the send finds out.
                let index = if socket.ports.len() == 1 {
                    0
                } else {
                    match BLOCKED.get() {
                        Some((id, index)) if id == socket.id() => {
                            BLOCKED.set(None);
                            // An entry a set at the same place left before this one
                            // existed can name a socket this one does not have.
                            if index >= socket.ports.len() {
                                return Poll::Ready(Ok(()));
                            }
                            index
                        }
                        _ => return Poll::Ready(Ok(())),
                    }
                };
                // Nearly always the socket is known to be writable, and that is
                // answered without a future to wait with. The closure does nothing:
                // `try_io` only runs it when the socket counts as writable.
                if socket.ports[index]
                    .io
                    .try_io(Interest::WRITABLE, || Ok(()))
                    .is_ok()
                {
                    return Poll::Ready(Ok(()));
                }
                let socket = socket.clone();
                pending.insert(Box::pin(
                    async move { socket.ports[index].io.writable().await },
                ))
            }
        };
        let result = ready!(future.as_mut().poll(cx));
        this.pending = None;
        Poll::Ready(result)
    }
}

#[cfg(test)]
#[path = "../tests/unit/socket.rs"]
mod tests;

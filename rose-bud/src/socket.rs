//! The UDP socket handed to quinn: applies the datagram mask in both directions and lets
//! an [`Admission`] policy drop received datagrams before quinn can react to them.
//!
//! Built on [`quinn::udp::UdpSocketState`], so segmentation offload (GSO), receive
//! coalescing (GRO) and the don't-fragment setting that path MTU discovery needs all stay
//! in effect: the mask never changes a datagram's length.

use crate::mask::{Mask, Shape};
use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::cell::RefCell;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use tokio::io::Interest;

/// Decides which received datagrams quinn gets to see.
pub(crate) trait Admission: Send + Sync + 'static {
    /// `datagram` is already unmasked. Returning `false` drops it without a trace.
    fn admit(&self, shape: Shape, datagram: &[u8], remote: SocketAddr) -> bool;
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
}

thread_local! {
    /// Scratch space for masking outgoing batches (quinn lends the plaintext immutably).
    static SEND_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub(crate) struct BudSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    mask: Mask,
    admission: Arc<dyn Admission>,
    counters: Arc<SocketCounters>,
}

/// Size requested for the kernel's send and receive buffers of the UDP socket.
const SOCKET_BUFFER: usize = 8 << 20;

impl BudSocket {
    /// Wraps a bound UDP socket. Must be called inside a Tokio runtime.
    pub(crate) fn new(
        socket: std::net::UdpSocket,
        mask: Mask,
        admission: Arc<dyn Admission>,
        counters: Arc<SocketCounters>,
    ) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let state = UdpSocketState::new((&socket).into())?;
        // The system default (about 200 kB on Linux) overflows within milliseconds at
        // the rates a tunnel carries, and every overflow is packet loss. Ask for more;
        // the kernel grants what its limits allow, and a refusal is not an error.
        if state.recv_buffer_size((&socket).into()).unwrap_or(0) < SOCKET_BUFFER {
            let _ = state.set_recv_buffer_size((&socket).into(), SOCKET_BUFFER);
        }
        if state.send_buffer_size((&socket).into()).unwrap_or(0) < SOCKET_BUFFER {
            let _ = state.set_send_buffer_size((&socket).into(), SOCKET_BUFFER);
        }
        Ok(Self {
            io: tokio::net::UdpSocket::from_std(socket)?,
            state,
            mask,
            admission,
            counters,
        })
    }

    /// Unmasks and filters every datagram in one receive buffer, compacting the survivors
    /// to the front so they stay aligned to `meta.stride`.
    fn filter(&self, buf: &mut [u8], meta: &mut RecvMeta) {
        let total = meta.len.min(buf.len());
        let stride = if meta.stride == 0 { total } else { meta.stride };
        let (mut read, mut write) = (0, 0);
        while read < total {
            let len = stride.min(total - read);
            let datagram = &mut buf[read..read + len];
            self.counters.received.fetch_add(1, Ordering::Relaxed);
            let keep = match self.mask.unmask(datagram) {
                Some(shape) => self.admission.admit(shape, datagram, meta.addr),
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
    }
}

impl fmt::Debug for BudSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudSocket")
            .field("local_addr", &self.io.local_addr().ok())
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
            let masked = Transmit {
                destination: transmit.destination,
                // No ECN marks on the wire: quinn would otherwise set ECT(0) on every packet.
                ecn: None,
                contents: &scratch[..masked_len],
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            };
            self.io.try_io(Interest::WRITABLE, || {
                self.state.send((&self.io).into(), &masked)
            })?;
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
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            if let Ok(count) = self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), bufs, meta)
            }) {
                for (buf, meta) in bufs.iter_mut().zip(meta.iter_mut()).take(count) {
                    self.filter(buf, meta);
                }
                // Buffers emptied by the filter are reported with `len == 0`; quinn skips
                // them and polls again.
                return Poll::Ready(Ok(count));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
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
        let future = this.pending.get_or_insert_with(|| {
            let socket = socket.clone();
            Box::pin(async move { socket.io.writable().await })
        });
        let result = ready!(future.as_mut().poll(cx));
        this.pending = None;
        Poll::Ready(result)
    }
}

#[cfg(test)]
#[path = "../tests/unit/socket.rs"]
mod tests;

//! What both ends of an HTTP/3 connection do with streams: reading frames, and the
//! unidirectional streams that last as long as the connection.

use super::codec::{
    self, FRAME_DATA, FRAME_HEADERS, FRAME_PUSH_PROMISE, FRAME_SETTINGS, Fault,
    H3_CLOSED_CRITICAL_STREAM, H3_EXCESSIVE_LOAD, H3_FRAME_ERROR, H3_FRAME_UNEXPECTED,
    H3_MISSING_SETTINGS, H3_STREAM_CREATION_ERROR, STREAM_CONTROL, STREAM_PUSH,
    STREAM_QPACK_DECODER, STREAM_QPACK_ENCODER,
};
use super::{MAX_CONTROL_STREAM_BYTES, MAX_QPACK_STREAM_BYTES, MAX_UNI_STREAMS_TOTAL};
use crate::config::get_varint;
use quinn::{Connection, ReadError, RecvStream, SendStream, VarInt};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Mutex;

/// Why reading a stream stopped short of what was asked for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadFailure {
    /// The peer actively reset this stream (`RESET_STREAM`).
    Reset,
    /// The underlying QUIC connection is already lost; callers must exit without
    /// calling `connection.close`, which would overwrite `close_reason()` with
    /// `LocallyClosed`.
    ConnectionLost,
    /// This stream handle is already closed or stopped; does not imply the whole
    /// connection is gone or that the peer closed a critical stream.
    ClosedStream,
    /// Local ordered-read API misuse (after an unordered read); not a peer protocol
    /// error.
    IllegalOrderedRead,
    /// Client-only 0-RTT stream rejection; unexpected local state on a server stream,
    /// so the task exits without overwriting the connection's close reason.
    ZeroRttRejected,
    /// What was read breaks an HTTP/3 or QPACK rule.
    Fault(Fault),
}

impl From<Fault> for ReadFailure {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

fn map_read_error(error: ReadError) -> ReadFailure {
    match error {
        ReadError::Reset(_) => ReadFailure::Reset,
        ReadError::ConnectionLost(_) => ReadFailure::ConnectionLost,
        ReadError::ClosedStream => ReadFailure::ClosedStream,
        ReadError::IllegalOrderedRead => ReadFailure::IllegalOrderedRead,
        ReadError::ZeroRttRejected => ReadFailure::ZeroRttRejected,
    }
}

/// Reads the varints and frames of a stream, a chunk of the stream at a time.
pub(crate) struct FrameReader<'a> {
    recv: &'a mut RecvStream,
    buffer: Vec<u8>,
    /// How far into `buffer` has been handed out.
    at: usize,
    finished: bool,
}

impl<'a> FrameReader<'a> {
    pub(crate) fn new(recv: &'a mut RecvStream) -> Self {
        Self {
            recv,
            buffer: Vec::new(),
            at: 0,
            finished: false,
        }
    }

    fn unread(&self) -> &[u8] {
        &self.buffer[self.at..]
    }

    /// Reads more of the stream. `false` at its end.
    async fn fill(&mut self) -> Result<bool, ReadFailure> {
        if self.finished {
            return Ok(false);
        }
        // What was handed out is let go of before more is read, so that the buffer
        // never holds more than what its caller still waits for and one chunk:
        // a stream of small frames whose ends fall inside a chunk would otherwise
        // stay in memory from its first byte to its last.
        if self.at > 0 {
            self.buffer.drain(..self.at);
            self.at = 0;
        }
        let mut chunk = [0u8; 4096];
        match self.recv.read(&mut chunk).await {
            Ok(Some(len)) => {
                self.buffer.extend_from_slice(&chunk[..len]);
                Ok(true)
            }
            Ok(None) => {
                self.finished = true;
                Ok(false)
            }
            Err(error) => Err(map_read_error(error)),
        }
    }

    /// Reads the unidirectional stream type varint at the start of a peer stream.
    ///
    /// Per RFC 9114 §6.2, a receiver MUST tolerate unidirectional streams being closed
    /// or reset prior to receiving the stream header. Ending on FIN before the varint
    /// completes returns `Ok(None)` instead of `H3_FRAME_ERROR`, while frame-level
    /// varints still use [`Self::varint`].
    async fn stream_type(&mut self) -> Result<Option<u64>, ReadFailure> {
        loop {
            if let Some((value, used)) = get_varint(self.unread()) {
                self.at += used;
                return Ok(Some(value));
            }
            if !self.fill().await? {
                return Ok(None);
            }
        }
    }

    /// The next varint, or `None` when the stream ended before its first byte. A
    /// stream that ends inside one is a frame cut short.
    pub(crate) async fn varint(&mut self) -> Result<Option<u64>, ReadFailure> {
        loop {
            if let Some((value, used)) = get_varint(self.unread()) {
                self.at += used;
                return Ok(Some(value));
            }
            let had = !self.unread().is_empty();
            if !self.fill().await? {
                return if had {
                    Err(Fault::Connection(H3_FRAME_ERROR).into())
                } else {
                    Ok(None)
                };
            }
        }
    }

    /// The next `len` bytes. The caller bounds `len`.
    pub(crate) async fn bytes(&mut self, len: usize) -> Result<Vec<u8>, ReadFailure> {
        while self.unread().len() < len {
            if !self.fill().await? {
                return Err(Fault::Connection(H3_FRAME_ERROR).into());
            }
        }
        let out = self.unread()[..len].to_vec();
        self.at += len;
        Ok(out)
    }

    /// Passes over the next `len` bytes without keeping them.
    pub(crate) async fn skip(&mut self, mut len: u64) -> Result<(), ReadFailure> {
        loop {
            let have = (self.unread().len() as u64).min(len);
            self.at += have as usize;
            len -= have;
            if len == 0 {
                return Ok(());
            }
            if !self.fill().await? {
                return Err(Fault::Connection(H3_FRAME_ERROR).into());
            }
        }
    }

    /// Up to `limit` bytes of the stream, to its end. `None` when more than that came.
    async fn drain(&mut self, limit: usize) -> Result<Option<()>, ReadFailure> {
        let mut total = 0;
        loop {
            total += self.unread().len();
            self.at = self.buffer.len();
            if total > limit {
                return Ok(None);
            }
            if !self.fill().await? {
                return Ok(Some(()));
            }
        }
    }
}

/// The three unidirectional streams an HTTP/3 endpoint opens: control, with its
/// SETTINGS frame, and the two of QPACK. Closing any of them is a connection error
/// for the peer (RFC 9114 section 6.2.1), so they are kept for as long as the
/// connection lives ([`start_streams`]).
pub(crate) struct CriticalStreams {
    control: SendStream,
    _qpack: [SendStream; 2],
}

async fn open_critical_streams(connection: &Connection) -> Option<CriticalStreams> {
    let mut control = connection.open_uni().await.ok()?;
    control
        .write_all(&codec::control_stream_preface())
        .await
        .ok()?;
    let mut encoder = connection.open_uni().await.ok()?;
    encoder
        .write_all(&[STREAM_QPACK_ENCODER as u8])
        .await
        .ok()?;
    let mut decoder = connection.open_uni().await.ok()?;
    decoder
        .write_all(&[STREAM_QPACK_DECODER as u8])
        .await
        .ok()?;
    Some(CriticalStreams {
        control,
        _qpack: [encoder, decoder],
    })
}

/// Closes the connection with an HTTP/3 error code.
pub(crate) fn close(connection: &Connection, code: u32) {
    connection.close(VarInt::from_u32(code), b"");
}

/// This end's critical streams, once they are open, for whoever has a frame for the
/// control stream.
pub(crate) type Control = Arc<Mutex<Option<CriticalStreams>>>;

/// Opens this end's critical streams and reads the peer's unidirectional streams, in
/// tasks that last until the connection is closed and no shorter: whatever else
/// happens to the connection, a request loop that ends or a tunnel that begins, the
/// streams stay open and the peer's are read.
///
/// Of the peer's streams, the control stream is read frame by frame and the QPACK
/// streams are read and dropped, each up to a bound; a stream of another type is told
/// to stop at once. At most [`MAX_UNI_STREAMS_TOTAL`] streams are taken.
pub(crate) fn start_streams(connection: &Connection) -> Control {
    let control = Control::default();
    tokio::spawn(hold_own_streams(connection.clone(), control.clone()));
    tokio::spawn(read_peer_streams(connection.clone()));
    control
}

async fn hold_own_streams(connection: Connection, control: Control) {
    // A peer that allows no unidirectional streams keeps this waiting, and nothing
    // else.
    tokio::select! {
        own = open_critical_streams(&connection) => *control.lock().await = own,
        _ = connection.closed() => return,
    }
    connection.closed().await;
    // Only now, with the connection gone, may the streams go.
    control.lock().await.take();
}

/// Writes a GOAWAY frame that names `stream_id` on the control stream, if it is open,
/// without waiting for it: the frame is written by a task of its own, which gives up
/// after `patience`.
///
/// Whether the frame can be written is the peer's to decide, by the flow control
/// credit it gives on that stream and on the connection, and a peer that reads
/// nothing gives none. Whoever sends the frame is about to end the connection and
/// must not be kept from that by the peer it ends it for.
pub(crate) fn send_goaway(control: &Control, stream_id: u64, patience: Duration) {
    let control = control.clone();
    tokio::spawn(async move {
        let write = async {
            if let Some(streams) = &mut *control.lock().await {
                let _ = streams
                    .control
                    .write_all(&codec::goaway_frame(stream_id))
                    .await;
            }
        };
        let _ = tokio::time::timeout(patience, write).await;
    });
}

#[derive(Default)]
struct PeerStreams {
    control: AtomicBool,
    encoder: AtomicBool,
    decoder: AtomicBool,
}

async fn read_peer_streams(connection: Connection) {
    let peer = Arc::new(PeerStreams::default());
    let mut taken = 0;
    while let Ok(recv) = connection.accept_uni().await {
        taken += 1;
        if taken > MAX_UNI_STREAMS_TOTAL {
            close(&connection, H3_EXCESSIVE_LOAD);
            break;
        }
        tokio::spawn(read_peer_stream(connection.clone(), recv, peer.clone()));
    }
}

async fn read_peer_stream(connection: Connection, mut recv: RecvStream, peer: Arc<PeerStreams>) {
    let fault = match peer_stream(&mut recv, &peer).await {
        Ok(())
        | Err(
            ReadFailure::Reset
            | ReadFailure::ConnectionLost
            | ReadFailure::ClosedStream
            | ReadFailure::IllegalOrderedRead
            | ReadFailure::ZeroRttRejected,
        ) => return,
        Err(ReadFailure::Fault(fault)) => fault,
    };
    match fault {
        Fault::Connection(code) => close(&connection, code),
        Fault::Stream(code) => {
            let _ = recv.stop(VarInt::from_u32(code));
        }
    }
}

async fn peer_stream(recv: &mut RecvStream, peer: &PeerStreams) -> Result<(), ReadFailure> {
    let mut reader = FrameReader::new(recv);
    let Some(stream_type) = reader.stream_type().await? else {
        // A stream that ended before its type header completed (RFC 9114 §6.2).
        return Ok(());
    };
    let once = |seen: &AtomicBool| {
        if seen.swap(true, Ordering::AcqRel) {
            Err(Fault::Connection(H3_STREAM_CREATION_ERROR))
        } else {
            Ok(())
        }
    };
    match stream_type {
        STREAM_CONTROL => {
            once(&peer.control)?;
            control_stream(&mut reader).await
        }
        STREAM_QPACK_ENCODER | STREAM_QPACK_DECODER => {
            once(if stream_type == STREAM_QPACK_ENCODER {
                &peer.encoder
            } else {
                &peer.decoder
            })?;
            match reader.drain(MAX_QPACK_STREAM_BYTES).await {
                Ok(None) => Err(Fault::Connection(H3_EXCESSIVE_LOAD).into()),
                // RFC 9204 §4.2: peer FIN or RESET_STREAM on a QPACK stream is a
                // connection error; connection loss and local read stops are not.
                Ok(Some(())) | Err(ReadFailure::Reset) => {
                    Err(Fault::Connection(H3_CLOSED_CRITICAL_STREAM).into())
                }
                Err(
                    failure @ (ReadFailure::ConnectionLost
                    | ReadFailure::ClosedStream
                    | ReadFailure::IllegalOrderedRead
                    | ReadFailure::ZeroRttRejected
                    | ReadFailure::Fault(_)),
                ) => Err(failure),
            }
        }
        // Nobody was given a push identifier to push with.
        STREAM_PUSH => Err(Fault::Connection(H3_STREAM_CREATION_ERROR).into()),
        _ => Err(Fault::Stream(H3_STREAM_CREATION_ERROR).into()),
    }
}

/// Reads a peer's control stream: SETTINGS first and once, then whatever frames a
/// control stream may carry, passed over. It never ends while the connection lives.
async fn control_stream(reader: &mut FrameReader<'_>) -> Result<(), ReadFailure> {
    let closed = || ReadFailure::Fault(Fault::Connection(H3_CLOSED_CRITICAL_STREAM));
    let reset_is_closed = |failure| match failure {
        ReadFailure::Reset => closed(),
        ReadFailure::ConnectionLost
        | ReadFailure::ClosedStream
        | ReadFailure::IllegalOrderedRead
        | ReadFailure::ZeroRttRejected
        | ReadFailure::Fault(_) => failure,
    };
    let mut budget = MAX_CONTROL_STREAM_BYTES as u64;
    let mut first = true;
    loop {
        let frame_type = reader
            .varint()
            .await
            .map_err(reset_is_closed)?
            .ok_or_else(closed)?;
        let len = reader
            .varint()
            .await
            .map_err(reset_is_closed)?
            .ok_or(Fault::Connection(H3_FRAME_ERROR))?;
        budget = budget
            .checked_sub(len.saturating_add(2))
            .ok_or(Fault::Connection(H3_EXCESSIVE_LOAD))?;
        match (first, frame_type) {
            (true, FRAME_SETTINGS) => {
                let payload = reader.bytes(len as usize).await.map_err(reset_is_closed)?;
                codec::check_settings(&payload)?;
            }
            (true, _) => return Err(Fault::Connection(H3_MISSING_SETTINGS).into()),
            (false, FRAME_SETTINGS | FRAME_DATA | FRAME_HEADERS | FRAME_PUSH_PROMISE)
            | (false, 0x02 | 0x06 | 0x08 | 0x09) => {
                return Err(Fault::Connection(H3_FRAME_UNEXPECTED).into());
            }
            (false, _) => reader.skip(len).await.map_err(reset_is_closed)?,
        }
        first = false;
    }
}

#[cfg(test)]
#[path = "../../tests/unit/h3_conn.rs"]
mod tests;

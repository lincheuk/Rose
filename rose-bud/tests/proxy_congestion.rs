//! Congestion controller selection on both sides, and Brutal's rate: on loopback, on
//! paths with a round-trip time, a bottleneck and loss, and next to traffic in the other
//! direction.
//!
//! The rate tests read what the sender put on the wire from its `udp_tx` counters over
//! an interval they time themselves. What a pacer may send at most in a given time does
//! not depend on the machine, so the upper bounds are exact; the lower bounds leave
//! three percent for a machine that is late with its timers.
//!
//! That is not enough for a machine that does not run the process at all for a while
//! (one core that something else wants as well, a virtual machine that is not run):
//! a pacer does not make up for time beyond what its bucket holds. A watch sees such
//! pauses by its own wake-ups and takes them, less what a bucket makes up for, out
//! of the time a lower bound is asked of ([`Wire::share`]). The bounds themselves are
//! what they would be on a machine that never pauses, and on such a machine nothing
//! is taken out. A watch cannot tell a machine that ran something else from a
//! process that was too busy to wake it, which is what these tests are there to
//! find; so no more than [`TAKEN_AT_MOST`] of the time is taken out, and a
//! measurement that would need more fails.
//!
//! A lower bound does need a machine that can send at the rate at all. The rates are
//! therefore a fraction of what one core carries in an unoptimised build, and the tests
//! that carry a load take turns ([`quiet`]) instead of running next to each other.

mod common;

use common::proxy::*;
use common::*;
use rose_bud::congestion::controller_kind;
use rose_bud::{Brutal, BudClient, BudClientConfig, BudUser, CongestionControl, Error, UserKey};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, MutexGuard};
use tokio::task::JoinHandle;

/// Held by a test while it carries a load, so that what it measures is its own doing
/// and not that of the test next to it.
async fn quiet() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::const_new(());
    TURN.lock().await
}

/// The target rate of the Brutal controller of a connection, if it runs one.
fn brutal_target(connection: &quinn::Connection) -> Option<u64> {
    let state = connection.congestion_state().into_any();
    state.downcast_ref::<Brutal>().map(Brutal::target_rate)
}

async fn connected(config: BudClientConfig) -> BudClient {
    let client = BudClient::new(config).expect("client");
    within("handshake", client.connect())
        .await
        .expect("handshake");
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cubic_and_bbr_are_selected_on_both_sides() {
    for control in [CongestionControl::Cubic, CongestionControl::Bbr] {
        let server = ProxyServer::start_with(|config| config.congestion = control).await;
        let client = connected(server.client_config().with_congestion(control)).await;
        let connection = client.connection().expect("connection");
        assert_eq!(controller_kind(&connection), Some(control));
        assert_eq!(controller_kind(&server.connection(0).await), Some(control));
        assert!(client.brutal().is_none());
    }

    // Without a choice both sides run BBR.
    let server = ProxyServer::start().await;
    let client = connected(server.client_config()).await;
    for connection in [
        client.connection().expect("connection"),
        server.connection(0).await,
    ] {
        assert_eq!(controller_kind(&connection), Some(CongestionControl::Bbr));
    }

    // The two sides choose independently, each for what it sends.
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Cubic).await;
    let client = connected(server.client_config()).await;
    assert_eq!(
        controller_kind(&client.connection().expect("connection")),
        Some(CongestionControl::Bbr)
    );
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Cubic)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_sends_at_the_declared_rate_under_the_limits() {
    let bob = UserKey::generate();
    let server = ProxyServer::start_with({
        let bob = bob.clone();
        move |config| {
            config.congestion = CongestionControl::Brutal;
            config.max_send_rate = Some(3_000_000);
            config
                .users
                .push(BudUser::new("bob", bob).with_send_rate_limit(1_000_000));
        }
    })
    .await;

    // What the client asks for, when that is the lowest.
    let _alice = connected(server.client_config().with_rates(0, 2_000_000)).await;
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Brutal)
    );
    assert_eq!(brutal_target(&server.connection(0).await), Some(2_000_000));
    // The server-wide limit.
    let _greedy = connected(server.client_config().with_rates(0, 50_000_000)).await;
    assert_eq!(brutal_target(&server.connection(1).await), Some(3_000_000));
    // The per-user limit.
    let bob_config = server
        .client_config_for(server.addr, bob.clone())
        .with_rates(0, 5_000_000);
    let _bob = connected(bob_config).await;
    assert_eq!(brutal_target(&server.connection(2).await), Some(1_000_000));

    // A client that declares nothing is not sent to at a limit: a limit is what a
    // connection may get, not what the path to its client carries. It runs BBR.
    let _silent = connected(server.client_config()).await;
    let connection = server.connection(3).await;
    assert_eq!(controller_kind(&connection), Some(CongestionControl::Bbr));
    assert_eq!(brutal_target(&connection), None);
    // The same for a user with a limit of its own.
    let _silent_bob = connected(server.client_config_for(server.addr, bob)).await;
    let connection = server.connection(4).await;
    assert_eq!(controller_kind(&connection), Some(CongestionControl::Bbr));
    assert_eq!(brutal_target(&connection), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_without_any_rate_falls_back_to_bbr() {
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    let _silent = connected(server.client_config()).await;
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Bbr)
    );
    // With a declared rate the same server uses Brutal.
    let _declared = connected(server.client_config().with_rates(0, 750_000)).await;
    assert_eq!(brutal_target(&server.connection(1).await), Some(750_000));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_sends_at_its_upload_rate_capped_by_the_server() {
    // A client cannot run Brutal without knowing its upload rate.
    let server = ProxyServer::start().await;
    let config = server
        .client_config()
        .with_congestion(CongestionControl::Brutal);
    assert!(matches!(BudClient::new(config), Err(Error::Config(_))));

    // The server says nothing about what it can receive: the configured rate stands.
    let config = server
        .client_config()
        .with_congestion(CongestionControl::Brutal)
        .with_rates(4_000_000, 0);
    let client = connected(config).await;
    let connection = client.connection().expect("connection");
    assert_eq!(
        controller_kind(&connection),
        Some(CongestionControl::Brutal)
    );
    assert_eq!(brutal_target(&connection), Some(4_000_000));
    assert_eq!(client.brutal().expect("handle").rate(), 4_000_000);
    // The server's own controller is not affected by the client's choice.
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Bbr)
    );

    // The server announces a lower receive rate: that one applies after the handshake.
    let server = ProxyServer::start_with(|config| config.recv_rate = 1_500_000).await;
    let config = server
        .client_config()
        .with_congestion(CongestionControl::Brutal)
        .with_rates(4_000_000, 0);
    let client = connected(config).await;
    assert_eq!(
        client.server_settings().expect("settings").rx_rate,
        1_500_000
    );
    assert_eq!(
        brutal_target(&client.connection().expect("connection")),
        Some(1_500_000)
    );
    // A higher one does not raise the client's rate.
    let config = server
        .client_config()
        .with_congestion(CongestionControl::Brutal)
        .with_rates(1_000_000, 0);
    let client = connected(config).await;
    assert_eq!(
        brutal_target(&client.connection().expect("connection")),
        Some(1_000_000)
    );
}

/// Downloads `total` bytes through `client` and returns the rate in bytes per second,
/// measured from the first byte to the last.
async fn download_rate(client: &BudClient, total: usize) -> f64 {
    let source = TcpTarget::start(TargetMode::Source(total)).await;
    let stream = client
        .connect_tcp(&source.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    send.finish().expect("finish");
    let mut buffer = vec![0u8; 64 * 1024];
    let mut received = 0usize;
    let mut first = None;
    let mut counted = 0usize;
    loop {
        let read = tokio::time::timeout(Duration::from_secs(60), recv.read(&mut buffer))
            .await
            .expect("download stalled")
            .expect("read");
        let Some(len) = read else { break };
        received += len;
        match first {
            None => first = Some(Instant::now()),
            Some(_) => counted += len,
        }
    }
    assert_eq!(received, total);
    counted as f64 / first.expect("data").elapsed().as_secs_f64()
}

/// Uploads `total` bytes through `client` and returns the rate in bytes per second,
/// measured at the target from its first byte to its last.
async fn upload_rate(client: &BudClient, total: usize) -> f64 {
    let sink = TcpTarget::start(TargetMode::Sink).await;
    let stream = client
        .connect_tcp(&sink.destination())
        .await
        .expect("connect_tcp");
    let (mut send, _recv) = stream.into_split();
    let writer = tokio::spawn(async move {
        let chunk = pattern(64 * 1024, 5);
        let mut sent = 0;
        while sent < total {
            let take = chunk.len().min(total - sent);
            send.write_all(&chunk[..take]).await.expect("write");
            sent += take;
        }
        send.finish().expect("finish");
        send
    });
    sink.wait_accepted(1).await;
    let mut first: Option<(Instant, u64)> = None;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let seen = sink.connection(0).total;
        if first.is_none() && seen > 0 {
            first = Some((Instant::now(), seen));
        }
        if seen == total as u64 {
            break;
        }
        assert!(Instant::now() < deadline, "upload stalled at {seen} bytes");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let _send = writer.await.expect("writer");
    let (start, already) = first.expect("data");
    (total as u64 - already) as f64 / start.elapsed().as_secs_f64()
}

/// One way delay of the relay in the rate tests: a 40 ms round trip.
const ONE_WAY: Duration = Duration::from_millis(20);

/// The largest datagram of a connection once the path MTU search is through.
const PACKET: u64 = 1452;

/// What Brutal's bucket holds at most at `rate`: 4 ms of it, or ten packets.
fn burst(rate: f64) -> f64 {
    (rate * 0.004).max((10 * PACKET) as f64)
}

/// A watch sleeps this long at a time, to see how late it is woken.
const TICK: Duration = Duration::from_millis(5);

/// A task that is woken this much later than it asked for was not kept by the
/// coarseness of the timer (a millisecond or two; 15.6 ms where Windows runs its
/// default tick) but by a machine that ran something else: another process on the
/// only core, or nothing of this machine at all (a virtual one).
const PAUSE: Duration = Duration::from_millis(20);

/// The share of the time watched that may be taken out for pauses. Above it the
/// machine, or this process on it, was too busy for a lower bound to say anything.
const TAKEN_AT_MOST: f64 = 0.15;

/// The share of its target a sender with data waiting is to hold.
const HOLDS: f64 = 0.97;

/// What a connection put on the wire in a stretch of time.
struct Wire {
    /// Bytes of UDP payload.
    bytes: u64,
    /// The time they were counted over: begun before the first count was read and
    /// ended after the second, so that nothing counted was sent outside of it.
    seconds: f64,
    /// Packets the connection declared lost so far, since it began.
    lost: u64,
    /// The times, in seconds, for which the machine did not run this process although
    /// it had work, at most: what the watch itself was woken late by, each time that
    /// was [`PAUSE`] or more, and the time it had asked to sleep on top, for the part
    /// of the pause before the wake-up was due.
    pauses: Vec<f64>,
}

impl Wire {
    /// Watches what `connection` sends for `time`.
    async fn watch(connection: &quinn::Connection, time: Duration) -> Self {
        let start = Instant::now();
        let before = connection.stats().udp_tx.bytes;
        let mut pauses = Vec::new();
        loop {
            let nap = time.saturating_sub(start.elapsed()).min(TICK);
            if nap.is_zero() {
                break;
            }
            let asked = Instant::now();
            tokio::time::sleep(nap).await;
            let late = asked.elapsed().saturating_sub(nap);
            if late >= PAUSE {
                pauses.push((late + nap).as_secs_f64());
            }
        }
        let after = connection.stats();
        Self {
            bytes: after.udp_tx.bytes - before,
            seconds: start.elapsed().as_secs_f64(),
            lost: after.path.lost_packets,
            pauses,
        }
    }

    /// The time, in seconds, the machine took from a pacer at `rate`. A pacer makes
    /// up for a pause with what its bucket holds and for no more, so that much of
    /// every pause is not counted.
    fn taken(&self, rate: f64) -> f64 {
        let bucket = burst(rate) / rate;
        self.pauses
            .iter()
            .map(|pause| (pause - bucket).max(0.0))
            .sum()
    }

    /// The time, in seconds, a pacer at `rate` had for sending: the time watched
    /// without what the machine took from the process.
    ///
    /// Fails when that is more than [`TAKEN_AT_MOST`] of the time: there is no
    /// telling then what the sender would have held.
    fn given(&self, rate: f64) -> f64 {
        let taken = self.taken(rate);
        assert!(
            taken <= TAKEN_AT_MOST * self.seconds,
            "this process was not run for {:.0} ms of {:.0} ms (late wake-ups in ms: \
             {}): the machine was too busy, or the process is, for a rate to be measured",
            taken * 1000.0,
            self.seconds * 1000.0,
            self.paused()
        );
        self.seconds - taken
    }

    /// What the connection sent of what `target` bytes per second come to in the
    /// time it had for sending. This is what a lower bound is asked of: a sender
    /// cannot hold a rate while its machine does not run it, and what it sends less
    /// then is the machine's doing. An upper bound is asked of the time itself
    /// ([`Wire::rate`]).
    fn share(&self, target: u64) -> f64 {
        self.bytes as f64 / (target as f64 * self.given(target as f64))
    }

    /// The pauses of the machine in milliseconds, for the eye.
    fn paused(&self) -> String {
        let pauses: Vec<_> = self
            .pauses
            .iter()
            .map(|pause| (pause * 1000.0).round())
            .collect();
        format!("{pauses:?}")
    }

    /// Bytes per second.
    fn rate(&self) -> f64 {
        self.bytes as f64 / self.seconds
    }

    /// Checks the upper bound of a pacer whose rate was at most `rate` bytes per
    /// second all the time: what the time paid for, a full bucket, and one packet for
    /// whatever was sent past the gate. No machine is slow or fast enough to break it.
    fn assert_at_most(&self, what: &str, rate: f64) {
        let most = rate * self.seconds + burst(rate) + PACKET as f64;
        assert!(
            self.bytes as f64 <= most,
            "{what}: {} bytes in {:.3} s, at most {most:.0} at {rate:.0} B/s",
            self.bytes,
            self.seconds
        );
    }

    /// Checks that a sender with data waiting held `target`: not a byte more than the
    /// pacer allows, and at least 97 % of it in the time it had ([`Wire::share`]).
    ///
    /// The pacer sends at the target over the acknowledged fraction. On a path that
    /// loses nothing that is the target; should the connection have declared a packet
    /// lost all the same (a receiver that was not scheduled for long enough to
    /// overflow a socket buffer), the bound is that of the lowest fraction, 0.8.
    fn assert_holds(&self, what: &str, target: u64) {
        let ratio = self.share(target);
        println!(
            "{what}: target {target} B/s, on the wire {:.0} B/s, {ratio:.4} of the target \
             in the time it had (pauses of the machine in ms: {}), {} lost",
            self.rate(),
            self.paused(),
            self.lost
        );
        let ceiling = if self.lost == 0 { 1.0 } else { 1.25 };
        self.assert_at_most(what, target as f64 * ceiling);
        assert!(ratio >= HOLDS, "{what}: {ratio:.4} of the target");
    }
}

/// Whether the Brutal controller of `connection` still paces. `false` would mean that
/// it found its wake-ups uncollected and fell back to limiting by its window.
fn paces(connection: &quinn::Connection) -> bool {
    let state = connection.congestion_state().into_any();
    state
        .downcast_ref::<Brutal>()
        .expect("a Brutal connection")
        .is_paced()
}

/// The rate the Brutal controller of `connection` paces at, in bytes per second.
fn pacing_rate(connection: &quinn::Connection) -> u64 {
    let state = connection.congestion_state().into_any();
    state
        .downcast_ref::<Brutal>()
        .expect("a Brutal connection")
        .pacing_rate()
}

/// A transfer through the tunnel that goes on until it is dropped.
struct Load {
    /// Bytes that arrived at the receiving end of the tunnel so far.
    delivered: Arc<AtomicU64>,
    task: JoinHandle<()>,
    _target: TcpTarget,
}

impl Load {
    /// A download with more data than any test takes.
    async fn download(client: &BudClient) -> Self {
        let target = TcpTarget::start(TargetMode::Source(usize::MAX / 2)).await;
        let stream = client
            .connect_tcp(&target.destination())
            .await
            .expect("connect_tcp");
        let (mut send, mut recv) = stream.into_split();
        send.finish().expect("finish");
        let delivered = Arc::new(AtomicU64::new(0));
        let task = tokio::spawn({
            let delivered = delivered.clone();
            async move {
                let _send = send;
                let mut buffer = vec![0u8; 64 * 1024];
                while let Ok(Some(len)) = recv.read(&mut buffer).await {
                    delivered.fetch_add(len as u64, Ordering::Relaxed);
                }
            }
        });
        Self {
            delivered,
            task,
            _target: target,
        }
    }

    /// An upload that writes as fast as the tunnel takes it.
    async fn upload(client: &BudClient) -> Self {
        let target = TcpTarget::start(TargetMode::Sink).await;
        let stream = client
            .connect_tcp(&target.destination())
            .await
            .expect("connect_tcp");
        let (mut send, recv) = stream.into_split();
        let delivered = Arc::new(AtomicU64::new(0));
        let task = tokio::spawn({
            let delivered = delivered.clone();
            async move {
                let _recv = recv;
                let block = pattern(16 * 1024, 7);
                while send.write_all(&block).await.is_ok() {
                    delivered.fetch_add(block.len() as u64, Ordering::Relaxed);
                }
            }
        });
        Self {
            delivered,
            task,
            _target: target,
        }
    }

    fn delivered(&self) -> u64 {
        self.delivered.load(Ordering::Relaxed)
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A client whose own sending direction runs Brutal at `up`, declaring `down` to the
/// server (zero: nothing).
fn brutal_client(config: BudClientConfig, up: u64, down: u64) -> BudClientConfig {
    config
        .with_congestion(CongestionControl::Brutal)
        .with_rates(up, down)
}

/// Without a relay there is no round-trip time to speak of, and a window of ten packets
/// per round trip is no limit at all: before Brutal had a pacer, a connection declared
/// at 2 Mbit/s sent several hundred times that on loopback.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_holds_its_rate_on_loopback() {
    let _quiet = quiet().await;
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    for (index, target) in [250_000u64, 750_000].into_iter().enumerate() {
        let client = connected(server.client_config().with_rates(0, target)).await;
        let connection = server.connection(index).await;
        assert_eq!(brutal_target(&connection), Some(target));
        let load = Load::download(&client).await;
        // The first burst and the search for the path MTU are over after this.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let wire = Wire::watch(&connection, Duration::from_millis(2500)).await;
        wire.assert_holds("download on loopback", target);
        assert!(paces(&connection));
        drop(load);
        client.close();
    }

    // The client's direction.
    let server = ProxyServer::start().await;
    let target = 250_000;
    let client = connected(brutal_client(server.client_config(), target, 0)).await;
    let connection = client.connection().expect("connection");
    let load = Load::upload(&client).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let wire = Wire::watch(&connection, Duration::from_millis(2500)).await;
    wire.assert_holds("upload on loopback", target);
    assert!(paces(&connection));
    assert!(client.brutal().expect("handle").is_paced());
    drop(load);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_download_holds_the_declared_rate() {
    let _quiet = quiet().await;
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    let relay = DelayRelay::start(server.addr, ONE_WAY).await;

    let mut measured = Vec::new();
    for (index, target) in [250_000u64, 750_000].into_iter().enumerate() {
        let client = connected(server.client_config_via(relay.addr).with_rates(0, target)).await;
        let connection = server.connection(index).await;
        assert_eq!(brutal_target(&connection), Some(target));
        // Four seconds of data at the target rate; what the server puts on the wire is
        // watched in the middle of them.
        let watch = tokio::spawn({
            let connection = connection.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Wire::watch(&connection, Duration::from_millis(2500)).await
            }
        });
        let rate = download_rate(&client, 4 * target as usize).await;
        watch
            .await
            .expect("watch")
            .assert_holds("brutal download", target);
        assert!(paces(&connection));
        // What arrives is the payload of those packets, a little less than the rate.
        // (This one is timed at the receiving end, from its first read to its last.)
        let ratio = rate / target as f64;
        println!("brutal download: target {target} B/s, delivered {rate:.0} B/s ({ratio:.3})");
        assert!(
            (0.9..=1.05).contains(&ratio),
            "target {target}, delivered {rate:.0}"
        );
        measured.push(rate);
        client.close();
    }
    // Three times the target is clearly more than the smaller target.
    assert!(measured[1] > 1.5 * measured[0], "{measured:?}");

    // The same path without a rate limit is faster still: the limits above are Brutal's
    // doing, not the path's. How fast this machine is at the moment does not matter
    // for that, so the comparison is with what was measured a moment ago, not with a
    // number.
    let unlimited = ProxyServer::start().await;
    let relay = DelayRelay::start(unlimited.addr, ONE_WAY).await;
    let client = connected(unlimited.client_config_via(relay.addr)).await;
    // Long enough for the start of the connection not to weigh on the average.
    let rate = download_rate(&client, 16_000_000).await;
    println!("download on the same path without a rate: {rate:.0} B/s");
    assert!(
        rate > 1.3 * measured[1],
        "{rate:.0} B/s without a rate, {measured:?} with"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_upload_holds_the_configured_rate() {
    let _quiet = quiet().await;
    let server = ProxyServer::start().await;
    let relay = DelayRelay::start(server.addr, ONE_WAY).await;

    for target in [250_000u64, 750_000] {
        let config = server
            .client_config_via(relay.addr)
            .with_congestion(CongestionControl::Brutal)
            .with_rates(target, 0);
        let client = connected(config).await;
        let connection = client.connection().expect("connection");
        assert_eq!(brutal_target(&connection), Some(target));
        let watch = tokio::spawn({
            let connection = connection.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Wire::watch(&connection, Duration::from_millis(2500)).await
            }
        });
        let rate = upload_rate(&client, 4 * target as usize).await;
        watch
            .await
            .expect("watch")
            .assert_holds("brutal upload", target);
        assert!(paces(&connection));
        assert!(client.brutal().expect("handle").is_paced());
        let ratio = rate / target as f64;
        println!("brutal upload: target {target} B/s, delivered {rate:.0} B/s ({ratio:.3})");
        assert!(
            (0.9..=1.05).contains(&ratio),
            "target {target}, delivered {rate:.0}"
        );
        client.close();
    }
}

/// A line of 10 Mbit/s with a round trip of 100 ms and a queue of 100 ms. (The rate is
/// kept low because these tests run next to each other in an unoptimised build, where
/// the processor is the bottleneck before long.)
const LINE: Link = Link {
    rate: 1_250_000,
    one_way: Duration::from_millis(50),
    queue: Duration::from_millis(100),
    loss_permille: 0,
};
/// What is in flight on [`LINE`] when it is exactly full.
const LINE_BDP: u64 = 125_000;

/// The same line at 5 Mbit/s, for the tests that hold Brutal to its rate within a few
/// percent: a sender that the processor keeps waiting cannot be that exact.
const SLOW_LINE: Link = Link {
    rate: 625_000,
    ..LINE
};

/// What a download did to the server's connection while it ran.
struct Flight {
    /// Bytes per second that arrived at the client.
    goodput: f64,
    /// Fraction of the packets the server sent that it declared lost.
    loss: f64,
    /// The largest congestion window seen after the first two seconds.
    window: u64,
}

/// Downloads through `client` for `time` and watches the `index`-th connection of
/// `server`. The first `warm_up` of it is not counted: the search for the path's rate
/// is allowed to overshoot once.
async fn fly(
    server: &ProxyServer,
    index: usize,
    client: &BudClient,
    warm_up: Duration,
    time: Duration,
) -> Flight {
    let source = TcpTarget::start(TargetMode::Source(usize::MAX / 2)).await;
    let stream = client
        .connect_tcp(&source.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    send.finish().expect("finish");
    let connection = server.connection(index).await;
    let reader = tokio::spawn(async move {
        let mut buffer = vec![0u8; 64 * 1024];
        let start = Instant::now();
        let (mut counted, mut counted_from) = (0u64, None);
        while start.elapsed() < warm_up + time {
            let Ok(Some(len)) = recv.read(&mut buffer).await else {
                break;
            };
            if start.elapsed() >= warm_up {
                counted_from.get_or_insert_with(Instant::now);
                counted += len as u64;
            }
        }
        recv.stop();
        counted as f64 / counted_from.expect("data").elapsed().as_secs_f64()
    });
    tokio::time::sleep(warm_up).await;
    let before = connection.stats().path;
    let mut window = 0;
    let end = Instant::now() + time;
    while Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(50)).await;
        window = window.max(connection.stats().path.cwnd);
    }
    let after = connection.stats().path;
    let goodput = reader.await.expect("reader");
    let sent = after.sent_packets - before.sent_packets;
    Flight {
        goodput,
        loss: (after.lost_packets - before.lost_packets) as f64 / sent.max(1) as f64,
        window,
    }
}

/// quinn's own BBR kept a window of two bandwidth-delay products, which quinn's pacer
/// turns into twice the rate of the path: on this line it lost half of what it sent,
/// for as long as there was data. The controller in `rose_bud::bbr` must fill the line
/// and no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bbr_fills_a_line_without_overdriving_it() {
    let _quiet = quiet().await;
    let server = ProxyServer::start_with(|config| config.congestion = CongestionControl::Bbr).await;
    let relay = LinkRelay::start(server.addr, LINE).await;
    let client = connected(server.client_config_via(relay.addr)).await;
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Bbr)
    );
    let flight = fly(
        &server,
        0,
        &client,
        Duration::from_secs(2),
        Duration::from_secs(6),
    )
    .await;
    println!(
        "bbr on 1.25 MB/s: goodput {:.0} B/s, loss {:.3}, window {} B, link {:?}",
        flight.goodput,
        flight.loss,
        flight.window,
        relay.down()
    );
    assert!(flight.loss < 0.05, "loss {:.3}", flight.loss);
    assert!(
        flight.window <= 3 * LINE_BDP,
        "window {} for a bandwidth-delay product of {LINE_BDP}",
        flight.window
    );
    assert!(
        flight.goodput > 0.8 * LINE.rate as f64,
        "goodput {:.0} B/s",
        flight.goodput
    );
}

/// By default the peer acknowledges once per eleven packets
/// ([`rose_bud::DEFAULT_ACK_THRESHOLD`]). On a line whose bandwidth-delay product is
/// less than that, a window that follows the delivery rate would wait for the peer's
/// timer once per round trip and shrink with every estimate: 15 % and 32 % of these
/// two lines before the controller allowed for what the peer holds back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bbr_fills_short_and_slow_lines_with_few_acknowledgements() {
    let _quiet = quiet().await;
    // 20 Mbit/s with a round trip of 4 ms, 5 Mbit/s with one of 10 ms.
    for (rate, one_way) in [(2_500_000, 2), (625_000, 5)] {
        let line = Link {
            rate,
            one_way: Duration::from_millis(one_way),
            ..LINE
        };
        let server =
            ProxyServer::start_with(|config| config.congestion = CongestionControl::Bbr).await;
        assert_eq!(
            rose_bud::BudTransport::server_default().ack_eliciting_threshold,
            Some(rose_bud::DEFAULT_ACK_THRESHOLD)
        );
        let relay = LinkRelay::start(server.addr, line).await;
        let client = connected(server.client_config_via(relay.addr)).await;
        let flight = fly(
            &server,
            0,
            &client,
            Duration::from_secs(2),
            Duration::from_secs(4),
        )
        .await;
        let share = flight.goodput / rate as f64;
        println!(
            "bbr on {rate} B/s with a round trip of {} ms: {share:.3} of the line, loss {:.3}, \
             window {} B",
            2 * one_way,
            flight.loss,
            flight.window
        );
        assert!(share > 0.6, "{share:.3} of {rate} B/s");
        assert!(flight.loss < 0.05, "loss {:.3}", flight.loss);
    }
}

/// The same for a server that runs Brutal and a client that declared no rate: the
/// connection falls back to BBR, even when the server has a rate cap, and must not be
/// driven at the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_brutal_server_does_not_overdrive_clients_that_declared_nothing() {
    let _quiet = quiet().await;
    let server = ProxyServer::start_with(|config| {
        config.congestion = CongestionControl::Brutal;
        // Four times what the line carries.
        config.max_send_rate = Some(5_000_000);
    })
    .await;
    let relay = LinkRelay::start(server.addr, LINE).await;
    let client = connected(server.client_config_via(relay.addr)).await;
    let flight = fly(
        &server,
        0,
        &client,
        Duration::from_secs(2),
        Duration::from_secs(5),
    )
    .await;
    println!(
        "brutal server, silent client: goodput {:.0} B/s, loss {:.3}, window {} B",
        flight.goodput, flight.loss, flight.window
    );
    assert!(flight.loss < 0.05, "loss {:.3}", flight.loss);
    assert!(flight.window <= 3 * LINE_BDP, "window {}", flight.window);
    assert!(
        flight.goodput > 0.8 * LINE.rate as f64,
        "goodput {:.0} B/s",
        flight.goodput
    );
}

/// A line that becomes four times slower: the estimate has to follow within about
/// fifteen round trips instead of holding on to the old rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bbr_follows_a_line_that_got_slower() {
    let _quiet = quiet().await;
    let server = ProxyServer::start().await;
    let relay = LinkRelay::start(server.addr, LINE).await;
    let client = connected(server.client_config_via(relay.addr)).await;
    let source = TcpTarget::start(TargetMode::Source(usize::MAX / 2)).await;
    let stream = client
        .connect_tcp(&source.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    send.finish().expect("finish");
    let reader = tokio::spawn(async move {
        let mut buffer = vec![0u8; 64 * 1024];
        while let Ok(Some(_)) = recv.read(&mut buffer).await {}
    });
    let connection = server.connection(0).await;
    tokio::time::sleep(Duration::from_secs(3)).await;

    let slow = LINE.rate / 4;
    relay.set_rate(slow);
    // Fifteen round trips to notice and to drain.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let before = connection.stats().path;
    let mut window = 0;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        window = window.max(connection.stats().path.cwnd);
    }
    let after = connection.stats().path;
    let sent = after.sent_packets - before.sent_packets;
    let loss = (after.lost_packets - before.lost_packets) as f64 / sent.max(1) as f64;
    println!("bbr after 1.25 -> 0.3125 MB/s: loss {loss:.3}, window {window} B, {sent} packets");
    assert!(loss < 0.1, "loss {loss:.3}");
    assert!(
        window <= 3 * LINE_BDP / 4,
        "window {window} for a bandwidth-delay product of {}",
        LINE_BDP / 4
    );
    // Still sending at about the rate that is left.
    assert!(
        sent as f64 * 1200.0 > 0.6 * 2.0 * slow as f64,
        "{sent} packets"
    );
    reader.abort();
}

/// Loss that is not congestion must not slow BBR down, which is the reason it is the
/// default of both ends: Cubic, the default before, delivers a few percent of this
/// line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bbr_keeps_its_rate_on_a_lossy_line() {
    let _quiet = quiet().await;
    let server = ProxyServer::start().await;
    let lossy = Link {
        loss_permille: 20,
        ..LINE
    };
    let relay = LinkRelay::start(server.addr, lossy).await;
    let client = connected(server.client_config_via(relay.addr)).await;
    for connection in [
        client.connection().expect("connection"),
        server.connection(0).await,
    ] {
        assert_eq!(controller_kind(&connection), Some(CongestionControl::Bbr));
    }
    let flight = fly(
        &server,
        0,
        &client,
        Duration::from_secs(2),
        Duration::from_secs(5),
    )
    .await;
    println!(
        "defaults (bbr) on 1.25 MB/s with 2 % loss: goodput {:.0} B/s, loss {:.3}",
        flight.goodput, flight.loss
    );
    assert!(
        flight.goodput > 0.7 * LINE.rate as f64,
        "goodput {:.0} B/s",
        flight.goodput
    );
    assert!(flight.loss < 0.08, "loss {:.3}", flight.loss);
}

/// Whether this machine's sockets send several datagrams with one system call.
fn segmentation_offload() -> bool {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    quinn::udp::UdpSocketState::new((&socket).into())
        .is_ok_and(|state| state.max_gso_segments() > 1)
}

/// With segmentation offload quinn tells the controller of a batch after it was built,
/// and of some batches not at all. Brutal's pacer counts every datagram, so its
/// connections go without.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_sends_one_datagram_per_system_call() {
    let _quiet = quiet().await;
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;

    // The server's direction of a connection whose client declared a rate.
    let client = connected(server.client_config().with_rates(0, 1_500_000)).await;
    let connection = server.connection(0).await;
    download_rate(&client, 1_500_000).await;
    let sent = connection.stats().udp_tx;
    assert!(sent.datagrams > 1000, "{sent:?}");
    assert_eq!(sent.ios, sent.datagrams, "{sent:?}");
    assert!(paces(&connection));

    // The client's direction.
    let uploader = connected(brutal_client(server.client_config(), 1_500_000, 0)).await;
    upload_rate(&uploader, 1_500_000).await;
    let sent = uploader.connection().expect("connection").stats().udp_tx;
    assert!(sent.datagrams > 1000, "{sent:?}");
    assert_eq!(sent.ios, sent.datagrams, "{sent:?}");

    // A connection of the same server that runs BBR, because its client declared
    // nothing, keeps its batches where the machine has them.
    let silent = connected(server.client_config()).await;
    let connection = server.connection(2).await;
    assert_eq!(controller_kind(&connection), Some(CongestionControl::Bbr));
    download_rate(&silent, 8_000_000).await;
    let sent = connection.stats().udp_tx;
    if segmentation_offload() {
        assert!(sent.datagrams > sent.ios, "{sent:?}");
    } else {
        println!("no segmentation offload on this machine: {sent:?}");
        assert_eq!(sent.ios, sent.datagrams, "{sent:?}");
    }
}

/// Floods a client that uploads at `target` with UDP payloads of `sizes`, twice as many
/// bytes as it can send, and watches what it puts on the wire.
async fn flood_of(sizes: Vec<usize>, target: u64) -> Wire {
    let server = ProxyServer::start().await;
    let relay = DelayRelay::start(server.addr, Duration::from_millis(10)).await;
    let client = connected(brutal_client(
        server.client_config_via(relay.addr),
        target,
        0,
    ))
    .await;
    // Takes the packets and answers nothing.
    let hole = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let destination = destination(hole.local_addr().unwrap());
    let (sender, _answers) = client.udp_session().split();
    let flood = tokio::spawn(async move {
        let payload = vec![0x55u8; 1500];
        let started = Instant::now();
        let (mut offered, mut index) = (0u64, 0usize);
        loop {
            // As many bytes as twice the rate asks for by now.
            let due = (started.elapsed().as_secs_f64() * 2.0 * target as f64) as u64;
            while offered < due {
                let size = sizes[index % sizes.len()];
                sender
                    .send_to(&payload[..size], &destination)
                    .await
                    .expect("send_to");
                offered += size as u64;
                index += 1;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    let connection = client.connection().expect("connection");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let wire = Wire::watch(&connection, Duration::from_millis(2500)).await;
    let sent = connection.stats().udp_tx;
    assert_eq!(sent.ios, sent.datagrams, "{sent:?}");
    assert!(paces(&connection));
    // The flood was more than the tunnel takes: the rest was refused, not queued.
    assert!(client.udp_stats().dropped_congested > 0);
    flood.abort();
    wire
}

/// Relayed UDP makes packets of every size. With segmentation offload quinn left a
/// batch that such a packet ended unreported, and a paced upload of mixed sizes went
/// out at up to 1.3 times its rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_holds_its_rate_for_datagrams_of_mixed_sizes() {
    let _quiet = quiet().await;
    const TARGET: u64 = 625_000;
    let wire = flood_of(vec![600, 900, 1300], TARGET).await;
    wire.assert_holds("upload of 600, 900 and 1300 byte payloads", TARGET);

    let mut random = 12_345u64;
    let sizes = (0..997)
        .map(|_| {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            50 + ((random >> 33) % 1300) as usize
        })
        .collect();
    let wire = flood_of(sizes, TARGET).await;
    wire.assert_holds("upload of payloads of 50 to 1349 bytes", TARGET);
}

/// Brutal sends what the receiver is to get, over the fraction that arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_compensates_loss_by_the_ack_rate() {
    let _quiet = quiet().await;
    const TARGET: u64 = 625_000;
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    // A line with room to spare that loses 2 % of the packets of either direction.
    let link = Link {
        rate: 2 * TARGET,
        one_way: Duration::from_millis(15),
        queue: Duration::from_millis(100),
        loss_permille: 20,
    };
    let relay = LinkRelay::start(server.addr, link).await;
    let client = connected(server.client_config_via(relay.addr).with_rates(0, TARGET)).await;
    let connection = server.connection(0).await;
    let _load = Load::download(&client).await;
    // The fraction is taken over the last five seconds.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let wire = Wire::watch(&connection, Duration::from_secs(3)).await;
    let (ratio, raw) = (wire.share(TARGET), wire.rate() / TARGET as f64);
    let line = relay.down();
    println!(
        "brutal at 2 % loss: on the wire {:.0} B/s ({raw:.4} of the target), {ratio:.4} of \
         the target in the time it had (pauses of the machine in ms: {}), {line:?}",
        wire.rate(),
        wire.paused()
    );
    // 1 / 0.98 is 1.0204. The lower bound is asked of the time the sender had, the
    // upper one of the time itself.
    assert!(ratio >= 0.99, "{ratio:.4} of the target");
    assert!(raw <= 1.04, "{raw:.4} of the target");
    // Whatever the path loses, never more than a quarter on top.
    wire.assert_at_most("brutal at 2 % loss", TARGET as f64 / 0.8);
    assert!(line.random_drops > 0);
    assert_eq!(line.queue_drops, 0, "{line:?}");
    assert!(paces(&connection));
}

/// The smoothed round-trip time of `connection`, read every 50 ms for `time`: the
/// median of the readings.
async fn median_rtt(connection: &quinn::Connection, time: Duration) -> Duration {
    let mut readings = Vec::new();
    let end = Instant::now() + time;
    while Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(50)).await;
        readings.push(connection.stats().path.rtt);
    }
    readings.sort();
    readings[readings.len() / 2]
}

/// A rate a little below what the line carries is sent as evenly as the line sends:
/// nothing queues up in front of the bottleneck.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_below_the_line_rate_leaves_the_queue_empty() {
    let _quiet = quiet().await;
    let declared = SLOW_LINE.rate * 96 / 100;
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    let relay = LinkRelay::start(server.addr, SLOW_LINE).await;
    let client = connected(server.client_config_via(relay.addr).with_rates(0, declared)).await;
    let connection = server.connection(0).await;
    let _load = Load::download(&client).await;
    // The first burst of ten packets has left the queue after this.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let time = Duration::from_secs(3);
    let (wire, rtt) = tokio::join!(
        Wire::watch(&connection, time),
        median_rtt(&connection, time)
    );
    let line = relay.down();
    println!("brutal at 96 % of a line: smoothed rtt {rtt:?}, {line:?}");
    wire.assert_holds("brutal at 96 % of a line", declared);
    assert_eq!(line.queue_drops, 0, "{line:?}");
    // The path alone is 100 ms. A whole bucket that arrives at once waits 23 ms, what
    // accrues in a few milliseconds a few milliseconds.
    assert!(
        rtt < 2 * SLOW_LINE.one_way + Duration::from_millis(15),
        "smoothed rtt {rtt:?}"
    );
    assert!(paces(&connection));
}

/// A short queue in front of the bottleneck: 40 ms of this line, 17 packets, less than
/// two of the pacer's buckets. (On a line of 100 Mbit/s that is what 10 ms hold; a
/// queue of less than one bucket of ten packets overflows whenever a full bucket is
/// sent at once, with any pacer of this kind.) The pacer never has more than one bucket
/// ahead of a line that is faster than its rate, so the queue does not overflow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_does_not_overflow_a_short_queue() {
    let _quiet = quiet().await;
    let declared = SLOW_LINE.rate * 98 / 100;
    let link = Link {
        queue: Duration::from_millis(40),
        loss_permille: 10,
        ..SLOW_LINE
    };
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    let relay = LinkRelay::start(server.addr, link).await;
    let client = connected(server.client_config_via(relay.addr).with_rates(0, declared)).await;
    let connection = server.connection(0).await;
    let _load = Load::download(&client).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = relay.down();
    let wire = Wire::watch(&connection, Duration::from_secs(4)).await;
    let after = relay.down();
    let queue = after.queue_drops - before.queue_drops;
    let offered =
        queue + after.forwarded - before.forwarded + after.random_drops - before.random_drops;
    let share = queue as f64 / offered as f64;
    println!(
        "brutal at 98 % of a line with a 40 ms queue and 1 % loss: on the wire {:.0} B/s, \
         {queue} of {offered} packets dropped at the queue ({:.2} %)",
        wire.rate(),
        100.0 * share
    );
    assert!(offered > 1000, "{offered} packets");
    assert!(share < 0.01, "{queue} of {offered} packets");
    wire.assert_at_most("brutal with a short queue", declared as f64 / 0.8);
    assert!(paces(&connection));
}

/// Nothing lowers a rate that the path cannot carry, here as little as in Hysteria:
/// the sender loses the excess at the bottleneck, takes it for loss to make up for, and
/// ends at a quarter above the declared rate, where the compensation stops. This test
/// says so, and that the connection goes on delivering what the line carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_never_sends_more_than_a_quarter_above_a_wrong_rate() {
    let _quiet = quiet().await;
    // 2.5 Mbit/s with a round trip of 30 ms, declared as 5 Mbit/s.
    let line = Link {
        rate: 312_500,
        one_way: Duration::from_millis(15),
        ..LINE
    };
    let declared = 2 * line.rate;
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    let relay = LinkRelay::start(server.addr, line).await;
    let client = connected(server.client_config_via(relay.addr).with_rates(0, declared)).await;
    let connection = server.connection(0).await;
    let started = Instant::now();
    let load = Load::download(&client).await;
    // From the first packet on: the compensation is bounded, not only its average.
    let early = Wire::watch(&connection, Duration::from_secs(4)).await;
    early.assert_at_most("the first seconds at a wrong rate", declared as f64 / 0.8);
    let before = load.delivered();
    let wire = Wire::watch(&connection, Duration::from_secs(4)).await;
    let (delivered, run) = (load.delivered(), started.elapsed().as_secs_f64());
    let ratio = wire.rate() / declared as f64;
    println!(
        "brutal declared at twice the line: on the wire {:.0} B/s ({ratio:.4} of the declared \
         rate), delivered {:.0} B/s over the run and {} bytes in its last seconds, {:?}",
        wire.rate(),
        delivered as f64 / run,
        delivered - before,
        relay.down()
    );
    wire.assert_at_most("brutal at a wrong rate", declared as f64 / 0.8);
    assert!(ratio <= 1.27, "{ratio:.4} of the declared rate");
    // More than half of what is sent is lost: the sender is at the end of its
    // compensation. The controller says so exactly; what the wire shows of it in a
    // few seconds also depends on how the machine kept up.
    let pacing = pacing_rate(&connection);
    assert!(
        pacing.abs_diff(declared * 5 / 4) <= 1,
        "paced at {pacing} B/s for a declared {declared}"
    );
    assert!(ratio > 1.0, "{ratio:.4} of the declared rate");
    // And still the line is used, to the end. (What is delivered in a few seconds
    // says little: a stream waits for every packet that has to be sent again, and
    // then hands over at once what arrived meanwhile.)
    assert!(
        delivered as f64 > 0.5 * line.rate as f64 * run,
        "{delivered} bytes delivered in {run:.1} s"
    );
    assert!(delivered > before, "nothing was delivered at the end");
    assert!(paces(&connection));
}

/// A paced sender with data waiting acknowledges only with its data packets, one packet
/// time apart: 22 ms at the lowest rate. A sender in the other direction then has more
/// in flight than two round trips of a short path make, and its window must have room
/// for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paced_download_keeps_its_rate_next_to_a_slow_paced_upload() {
    let _quiet = quiet().await;
    const DOWN: u64 = 1_000_000;
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    for (index, up) in [rose_bud::MIN_BRUTAL_RATE, 125_000].into_iter().enumerate() {
        // A round trip of 4 ms. (A relay for each client: it serves one at a time.)
        let relay = DelayRelay::start(server.addr, Duration::from_millis(2)).await;
        let config = brutal_client(server.client_config_via(relay.addr), up, DOWN);
        let client = connected(config).await;
        let (downward, upward) = (
            server.connection(index).await,
            client.connection().expect("connection"),
        );
        assert_eq!(brutal_target(&downward), Some(DOWN));
        assert_eq!(brutal_target(&upward), Some(up));
        let _upload = Load::upload(&client).await;
        let _download = Load::download(&client).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let time = Duration::from_secs(3);
        let (down, sent_up) =
            tokio::join!(Wire::watch(&downward, time), Wire::watch(&upward, time));
        let ratio = down.share(DOWN);
        println!(
            "download at {DOWN} B/s next to an upload at {up} B/s: {:.0} B/s, {ratio:.4} of \
             the target in the time it had (pauses of the machine in ms: {}), {} lost; the \
             upload {:.0} B/s, {} lost",
            down.rate(),
            down.paused(),
            down.lost,
            sent_up.rate(),
            sent_up.lost
        );
        let ceiling = if down.lost == 0 { 1.0 } else { 1.25 };
        down.assert_at_most("the download", DOWN as f64 * ceiling);
        assert!(ratio >= 0.95, "{ratio:.4} of the download's target");
        // The upload has data waiting all the time and holds its own rate.
        sent_up.assert_holds("the upload", up);
        assert!(paces(&downward) && paces(&upward));
        client.close();
    }
}

/// The same hold of acknowledgements costs a sender that is not Brutal more: BBR takes
/// acknowledgements that arrive in groups for a slower path. This is known and stays
/// until the QUIC library lets a paced sender acknowledge on its own; the test keeps it
/// from getting worse unnoticed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bbr_download_next_to_a_paced_upload() {
    let _quiet = quiet().await;
    // A round trip of 30 ms.
    let line = Link {
        one_way: Duration::from_millis(15),
        ..LINE
    };
    const UP: u64 = 250_000;
    let server = ProxyServer::start().await;
    let relay = LinkRelay::start(server.addr, line).await;
    let client = connected(brutal_client(server.client_config_via(relay.addr), UP, 0)).await;
    let (downward, upward) = (
        server.connection(0).await,
        client.connection().expect("connection"),
    );
    assert_eq!(controller_kind(&downward), Some(CongestionControl::Bbr));
    let _upload = Load::upload(&client).await;
    let download = Load::download(&client).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = download.delivered();
    let sent_up = Wire::watch(&upward, Duration::from_secs(4)).await;
    let delivered = (download.delivered() - before) as f64 / sent_up.seconds;
    let share = delivered / line.rate as f64;
    println!(
        "bbr download on {} B/s next to an upload paced at {UP} B/s: {delivered:.0} B/s \
         ({share:.3} of the line); the upload {:.0} B/s",
        line.rate,
        sent_up.rate()
    );
    assert!(share >= 0.75, "{share:.3} of the line");
    sent_up.assert_holds("the upload", UP);
    assert!(paces(&upward));
}

/// A connection is closed in the middle of an upload, while the pacer holds
/// everything back: the packet that says so does not wait for the pacer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_a_paced_connection_reaches_the_peer() {
    let _quiet = quiet().await;
    let server = ProxyServer::start().await;
    // A round trip of 20 ms.
    let relay = DelayRelay::start(server.addr, Duration::from_millis(10)).await;
    let config = brutal_client(
        server.client_config_via(relay.addr),
        rose_bud::MIN_BRUTAL_RATE,
        0,
    );
    let client = connected(config).await;
    let connection = server.connection(0).await;
    // In the middle of an upload the bucket is empty: a packet every 22 ms.
    let _upload = Load::upload(&client).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(client.brutal().expect("handle").pacing_wakes() > 10);
    let closing = Instant::now();
    client.close();
    let reason = tokio::time::timeout(Duration::from_secs(10), connection.closed())
        .await
        .expect("the close did not arrive");
    let took = closing.elapsed();
    println!("close of a connection paced at the lowest rate: seen after {took:?}");
    assert!(
        matches!(reason, quinn::ConnectionError::ApplicationClosed(_)),
        "{reason:?}"
    );
    // The way there is 10 ms. The bound is far above that on purpose: what it has
    // to tell apart is a close that was sent from one that only the idle timeout,
    // three minutes, would bring to the server's notice.
    assert!(took < Duration::from_secs(1), "{took:?}");
}

/// Waits until `connection` has all but stopped sending although it has data: what
/// it has in flight fills its window, and nothing is acknowledged any more. What
/// still leaves are the probes of its timer, a packet or two at a time.
async fn window_full(connection: &quinn::Connection) {
    within("a full window", async {
        loop {
            let before = connection.stats().udp_tx.datagrams;
            tokio::time::sleep(Duration::from_millis(250)).await;
            if connection.stats().udp_tx.datagrams - before <= 4 {
                break;
            }
        }
    })
    .await;
}

/// The packet that closes a connection is not subject to congestion control (RFC 9002
/// section 7). The library asks the window for it all the same while data waits, and
/// a connection that is closed takes no acknowledgements any more: with a full window
/// the peer was never told, and kept its end until its idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_leaves_past_a_full_window() {
    let _quiet = quiet().await;
    for control in [
        CongestionControl::Cubic,
        CongestionControl::Bbr,
        CongestionControl::Brutal,
    ] {
        let server = ProxyServer::start_with(|config| config.congestion = control).await;
        let relay = DelayRelay::start(server.addr, Duration::from_millis(10)).await;
        let config = server.client_config_via(relay.addr);
        let config = match control {
            CongestionControl::Brutal => brutal_client(config, 250_000, 0),
            other => config.with_congestion(other),
        };
        let client = connected(config).await;
        let (downward, upward) = (
            server.connection(0).await,
            client.connection().expect("connection"),
        );
        let _upload = Load::upload(&client).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        // From here on the client hears nothing; what it sends still arrives.
        relay.cut(Dir::ToClient);
        window_full(&upward).await;
        let closing = Instant::now();
        client.close();
        let reason = tokio::time::timeout(Duration::from_secs(5), downward.closed())
            .await
            .unwrap_or_else(|_| panic!("{control}: the close did not arrive"));
        let took = closing.elapsed();
        println!("{control}: close of a client with a full window seen after {took:?}");
        assert!(
            matches!(reason, quinn::ConnectionError::ApplicationClosed(_)),
            "{control}: {reason:?}"
        );
        assert!(took < Duration::from_secs(1), "{control}: {took:?}");
    }
}

/// The same for a server that is shut down: every client is told, also those whose
/// connection had a full window. A connection with a controller of its own (a
/// declared rate, a server on several ports) is one of them like any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_a_listener_reaches_clients_past_full_windows() {
    let _quiet = quiet().await;
    for (control, ports, declared) in [
        (CongestionControl::Bbr, 1, 0),
        (CongestionControl::Brutal, 1, 250_000),
        (CongestionControl::Bbr, 2, 0),
    ] {
        let what = format!("{control} on {ports} port(s)");
        let server = ProxyServer::start_ports(ports, |config| config.congestion = control).await;
        let relay = DelayRelay::start(server.addr, Duration::from_millis(10)).await;
        let config = server.client_config_via(relay.addr);
        let config = match declared {
            0 => config.with_congestion(CongestionControl::Bbr),
            rate => brutal_client(config, rate, rate),
        };
        let client = connected(config).await;
        let (downward, upward) = (
            server.connection(0).await,
            client.connection().expect("connection"),
        );
        assert_eq!(controller_kind(&downward), Some(control));
        let _download = Load::download(&client).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        // From here on the server hears nothing; what it sends still arrives.
        relay.cut(Dir::ToServer);
        window_full(&downward).await;
        let closing = Instant::now();
        server.listener.close(7u32.into(), b"shutdown");
        let reason = tokio::time::timeout(Duration::from_secs(5), upward.closed())
            .await
            .unwrap_or_else(|_| panic!("{what}: the close did not arrive"));
        let took = closing.elapsed();
        println!("{what}: close of a server with a full window seen after {took:?}");
        match reason {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, 7u32.into(), "{what}");
                assert_eq!(&close.reason[..], b"shutdown", "{what}");
            }
            other => panic!("{what}: {other:?}"),
        }
        assert!(took < Duration::from_secs(1), "{what}: {took:?}");
    }
}

/// UDP packets relayed next to a paced download wait for the pacer like everything
/// else, and that is at most a packet time: they are not held up behind the download.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_is_not_starved_under_a_brutal_download() {
    let _quiet = quiet().await;
    const PROBES: u64 = 150;
    let declared = SLOW_LINE.rate * 96 / 100;
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    let relay = LinkRelay::start(server.addr, SLOW_LINE).await;
    let echo = UdpEcho::start().await;
    let client = connected(server.client_config_via(relay.addr).with_rates(0, declared)).await;
    let connection = server.connection(0).await;
    let _load = Load::download(&client).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let (sender, mut receiver) = client.udp_session().split();
    let started = Instant::now();
    let destination = echo.destination();
    let prober = tokio::spawn(async move {
        for sequence in 0..PROBES {
            let mut payload = vec![0u8; 100];
            payload[..8].copy_from_slice(&sequence.to_be_bytes());
            let stamp = started.elapsed().as_micros() as u64;
            payload[8..16].copy_from_slice(&stamp.to_be_bytes());
            sender
                .send_to(&payload, &destination)
                .await
                .expect("send_to");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The session lasts as long as its sending half.
        sender
    });
    let mut times = Vec::new();
    // The last answer is waited for as long as any step of a test.
    while (times.len() as u64) < PROBES {
        let Ok(Some((payload, _))) = tokio::time::timeout(STEP, receiver.recv_from()).await else {
            break;
        };
        let stamp = u64::from_be_bytes(payload[8..16].try_into().unwrap());
        times.push(
            started
                .elapsed()
                .saturating_sub(Duration::from_micros(stamp)),
        );
    }
    let _sender = prober.await.expect("prober");
    assert_eq!(times.len() as u64, PROBES, "probes were lost");
    times.sort();
    let median = times[times.len() / 2];
    println!(
        "udp next to a download at 96 % of the line: median {median:?}, slowest {:?}, {:?}",
        times[times.len() - 1],
        relay.down()
    );
    assert!(
        median < 2 * SLOW_LINE.one_way + Duration::from_millis(20),
        "median {median:?}"
    );
    assert_eq!(client.udp_stats().dropped_congested, 0);
    assert!(paces(&connection));
}

/// A server on several ports follows the address of each client, and is told to look
/// at it by the connection's congestion controllers: one that is made or cloned for
/// a path, one of a path that is dropped. The datagram budget of a Brutal connection
/// asks quinn for a copy of the controller every 50 ms and drops it; that, and
/// whatever else a connection does while its client stays where it is, must not
/// count as either. (It did once: twenty looks per second and connection.)
///
/// Nothing here shows that the budget asked at all. That was checked by hand, and is
/// to be checked again when the way of relayed datagrams to the budget changes: with
/// `copied: false` in `Witnessed::clone_box` the count grows (55 against 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_stays_where_it_is_costs_no_looks_at_its_address() {
    let _quiet = quiet().await;
    let server =
        ProxyServer::start_ports(2, |config| config.congestion = CongestionControl::Brutal).await;
    let echo = UdpEcho::start().await;
    let client = connected(brutal_client(server.client_config(), 300_000, 300_000)).await;
    let connection = server.connection(0).await;
    let _loads = (Load::upload(&client).await, Load::download(&client).await);
    let (sender, mut receiver) = client.udp_session().split();
    let destination = echo.destination();
    let exchange = |payload: [u8; 100]| {
        let (sender, destination) = (&sender, &destination);
        async move {
            sender
                .send_to(&payload, destination)
                .await
                .expect("send_to");
        }
    };
    // The handshake and the first datagrams in both directions are behind it, and
    // so are the looks every connection begins with (the first one of whoever
    // follows it, the first path, the end of the handshake), once the count is
    // there and rests for half a second: a look that came late would be taken for
    // one of those this test is about.
    exchange([0; 100]).await;
    within("echo", receiver.recv_from()).await.expect("echo");
    let mut before = 0;
    within("the looks a connection begins with", async {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let looks = server.listener.stats().address_looks;
            if looks >= 1 && looks == before {
                break;
            }
            before = looks;
        }
    })
    .await;
    assert!(
        (1..=4).contains(&before),
        "{before} looks for one handshake"
    );

    // Three seconds of both loads and relayed UDP. The budget only asks when a
    // datagram finds another one waiting, hence several at once: their answers
    // reach the server together, behind a download that fills the pacer.
    for sequence in 0..150u8 {
        for _ in 0..6 {
            exchange([sequence; 100]).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut echoed = 0;
    while tokio::time::timeout(Duration::from_millis(300), receiver.recv_from())
        .await
        .is_ok_and(|datagram| datagram.is_some())
    {
        echoed += 1;
    }
    assert!(echoed > 300, "{echoed} of 900 came back");
    assert!(paces(&connection));
    assert_eq!(brutal_target(&connection), Some(300_000));
    assert_eq!(server.listener.stats().address_looks, before);
}

/// Pacing rests on the connection driver collecting each wake-up the controller asks
/// for. A controller that finds them uncollected stops pacing for good; no connection
/// of this crate may ever get there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_brutal_connection_stays_paced() {
    let _quiet = quiet().await;
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    let mut clients = Vec::new();
    for _ in 0..3 {
        let config = brutal_client(server.client_config(), 300_000, 300_000);
        let client = connected(config).await;
        let loads = (Load::upload(&client).await, Load::download(&client).await);
        clients.push((client, loads));
    }
    // Hundreds of wake-ups are asked for, on whichever thread the driver runs, and
    // each is collected. How long a hundred of them take is the machine's business
    // (three connections and their loads on one core take several seconds), so the
    // count is waited for and not expected after a fixed time; a connection that
    // stopped pacing stays so, and is found below however long it took.
    let deadline = Instant::now() + Duration::from_secs(30);
    for (client, _) in &clients {
        let handle = client.brutal().expect("handle");
        while handle.pacing_wakes() <= 100 && handle.is_paced() {
            assert!(
                Instant::now() < deadline,
                "{} wake-ups",
                handle.pacing_wakes()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    for (index, (client, _)) in clients.iter().enumerate() {
        let handle = client.brutal().expect("handle");
        assert!(handle.pacing_wakes() > 100, "{}", handle.pacing_wakes());
        assert!(handle.is_paced());
        assert!(paces(&client.connection().expect("connection")));
        assert!(paces(&server.connection(index).await));
    }
}

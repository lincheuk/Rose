//! `bud-server`: a standalone Bud proxy server with direct outbound connections.

use rose_bud::rose_core::Endpoint;
use rose_bud::{
    BudServer, BudServerConfig, BudUser, CongestionControl, MAX_ACK_THRESHOLD, MIN_BRUTAL_RATE,
    PortSet, QuicPolicy, ServerKeys, UserKey,
};
use std::process::ExitCode;

const USAGE: &str = "\
Usage:
  bud-server --key PRIVATE_KEY (--user NAME:KEY | --user-secret NAME:TEXT)... [options]

Options:
  --listen ADDR:PORTS       UDP address to listen on (default 0.0.0.0:443). PORTS is a
                            port, or a list of ports and ranges such as 443,20000-20063
                            (at most 1024 ports) for clients that change port
  --key PRIVATE_KEY         the server's private key (base64, from `bud-client keygen`)
  --user NAME:KEY           a user and its key (base64); may be repeated
  --user-secret NAME:TEXT   a user whose key is derived from a high-entropy secret
  --congestion NAME         bbr (default), cubic or brutal (send at the rate each client
                            declares; clients that declare none get bbr)
  --max-send-mbps N         cap of the Brutal rate of any connection, in Mbit/s (0: no cap,
                            otherwise at least 0.525); without effect unless --congestion
                            is brutal
  --recv-mbps N             the server's receive rate announced to clients, in Mbit/s
                            (at least 0.525)
  --quic-advice POLICY      advice to clients on QUIC to port 443: auto, block or tunnel
  --ack-threshold N         let clients acknowledge once per N + 1 packets (1 to 100,
                            default 10; 1 is every second packet, as QUIC does unasked)
  --no-udp                  do not relay UDP
  --no-zero-rtt             do not accept requests in the first flight";

/// Parses `ADDR:PORTS`. The endpoint carries the first port listed; the set is `None`
/// for a single port. Port 0 on its own lets the system pick one.
fn parse_endpoint(text: &str) -> Result<(Endpoint, Option<PortSet>), String> {
    let (host, ports) = text
        .rsplit_once(':')
        .ok_or_else(|| format!("{text}: expected ADDR:PORT"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if ports.trim() == "0" {
        return Ok((Endpoint::new(host, 0), None));
    }
    let ports = PortSet::parse(ports).map_err(|e| format!("{text}: invalid port ({e})"))?;
    let endpoint = Endpoint::new(host, ports.first());
    Ok((endpoint, (ports.len() > 1).then_some(ports)))
}

/// Parses a rate in Mbit/s into bytes per second. Zero stands for "not set"; anything
/// else below the lowest rate Brutal paces at is refused.
/// The highest rate an option takes, in Mbit/s: far above any path, far below where
/// the number stops fitting what carries it.
const MAX_RATE_MBPS: f64 = 1_000_000.0;

fn parse_rate(text: &str) -> Result<u64, String> {
    let mbps: f64 = text
        .parse()
        .map_err(|_| format!("{text}: expected a rate in Mbit/s"))?;
    if !(mbps.is_finite() && mbps >= 0.0) {
        return Err(format!("{text}: expected a rate in Mbit/s"));
    }
    if mbps > MAX_RATE_MBPS {
        return Err(format!(
            "{text}: the highest rate is {MAX_RATE_MBPS} Mbit/s"
        ));
    }
    let rate = (mbps * 125_000.0) as u64;
    if mbps > 0.0 && rate < MIN_BRUTAL_RATE {
        return Err(format!(
            "{text}: the lowest rate is 0.525 Mbit/s ({MIN_BRUTAL_RATE} bytes per second)"
        ));
    }
    Ok(rate)
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<BudServerConfig, String> {
    let (mut listen, mut hop_ports) = (Endpoint::new("0.0.0.0", 443), None);
    let (mut keys, mut users) = (None, Vec::new());
    let (mut congestion, mut max_send, mut recv) = (CongestionControl::default(), None, 0);
    let (mut udp, mut zero_rtt, mut advice) = (true, true, QuicPolicy::Auto);
    let mut ack_threshold = None;
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--listen" => (listen, hop_ports) = parse_endpoint(&value()?)?,
            "--key" => {
                keys = Some(
                    ServerKeys::from_base64(&value()?)
                        .map_err(|_| "--key: invalid key".to_string())?,
                )
            }
            "--user" | "--user-secret" => {
                let value = value()?;
                let (name, secret) = value
                    .split_once(':')
                    .ok_or_else(|| format!("{flag}: expected NAME:VALUE"))?;
                if name.is_empty() || secret.is_empty() {
                    return Err(format!("{flag}: neither NAME nor VALUE may be empty"));
                }
                let key = if flag == "--user" {
                    UserKey::from_base64(secret).map_err(|_| format!("{flag}: invalid key"))?
                } else {
                    UserKey::from_secret(secret)
                };
                users.push(BudUser::new(name, key));
            }
            "--congestion" => {
                congestion = value()?
                    .to_ascii_lowercase()
                    .parse()
                    .map_err(|e| format!("--congestion: {e}"))?
            }
            "--max-send-mbps" => max_send = Some(parse_rate(&value()?)?).filter(|rate| *rate > 0),
            "--recv-mbps" => recv = parse_rate(&value()?)?,
            "--quic-advice" => {
                advice = value()?
                    .to_ascii_lowercase()
                    .parse()
                    .map_err(|e| format!("--quic-advice: {e}"))?
            }
            "--ack-threshold" => {
                ack_threshold = match value()?.parse::<u32>() {
                    Ok(threshold @ 1..=MAX_ACK_THRESHOLD) => Some(threshold),
                    _ => return Err(format!("--ack-threshold: 1 to {MAX_ACK_THRESHOLD}")),
                }
            }
            "--no-udp" => udp = false,
            "--no-zero-rtt" => zero_rtt = false,
            other => return Err(format!("unknown option {other}")),
        }
    }
    let keys = keys.ok_or("--key is required")?;
    if users.is_empty() {
        return Err("at least one --user or --user-secret is required".into());
    }
    if max_send.is_some() && congestion != CongestionControl::Brutal {
        eprintln!(
            "bud-server: warning: --max-send-mbps has no effect with --congestion {congestion}"
        );
    }
    let mut config = BudServerConfig::new(listen, keys, users)
        .with_hop_ports(hop_ports)
        .with_congestion(congestion)
        .with_max_send_rate(max_send)
        .with_recv_rate(recv)
        .with_udp_enabled(udp)
        .with_accept_zero_rtt(zero_rtt)
        .with_quic_advice(advice);
    if ack_threshold.is_some() {
        config.transport.ack_eliciting_threshold = ack_threshold;
    }
    Ok(config)
}

async fn run(config: BudServerConfig) -> Result<(), String> {
    let server = BudServer::new(config).map_err(|e| e.to_string())?;
    let listener = server.bind().await.map_err(|e| e.to_string())?;
    match listener.stats().ports {
        1 => eprintln!("bud-server: listening on {}", listener.local_addr()),
        ports => eprintln!(
            "bud-server: listening on {} and {} more ports",
            listener.local_addr(),
            ports - 1
        ),
    }
    // On SIGINT and SIGTERM every connection is closed with a CONNECTION_CLOSE, so that
    // clients open a new one at once instead of sending into the void until they give
    // the old one up.
    server
        .serve_listener_until(listener, shutdown_signal())
        .await
        .map_err(|e| e.to_string())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).ok();
        let terminated = async {
            match &mut terminate {
                Some(terminate) => {
                    terminate.recv().await;
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = terminated => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn main() -> ExitCode {
    let args = std::env::args().skip(1);
    if std::env::args()
        .nth(1)
        .is_none_or(|arg| matches!(arg.as_str(), "-h" | "--help" | "help"))
    {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let config = match parse(args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("bud-server: {error}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("bud-server: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bud-server: {error}");
            ExitCode::FAILURE
        }
    }
}

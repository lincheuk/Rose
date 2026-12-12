//! JSON configuration loader that builds a `rose-runtime` `Runtime` and shared `RouterDialer`.

use crate::json::{self, JsonValue};
use rose_core::{Address, BoxFuture, DefaultDialer, Dialer, Endpoint, RealityConfig, TlsConfig, Uuid};
use rose_runtime::inbounds::{
    BudInbound, DokodemoUdpInbound, Hysteria2Inbound, HysteriaInbound, MasqueInbound,
    ShadowsocksUdpInbound, TuicInbound,
};
use rose_runtime::protocols::{
    AnyTlsProtocol, DokodemoProtocol, HttpProtocol, MixedProtocol, NaiveProtocol,
    ShadowsocksProtocol, SnellProtocol, SnellV6Protocol, SocksProtocol, TrojanProtocol,
    VlessProtocol, VmessProtocol,
};
use rose_runtime::transports::{
    GrpcTransport, H2Transport, HttpUpgradeTransport, MkcpTransport, ObfsTransport, QuicTransport,
    ShadowTlsTransport, WsTransport, XhttpTransport,
};
use rose_runtime::{
    AllOfRule, CidrRule, ComposedInbound, DomainStrategy, DomainSuffixRule, ExactHostRule, Inbound,
    PortRule,
    RouterDialer, Runtime, ShutdownSignal, StreamProtocol, StreamTransport, TcpTransport, UserRule,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub type ConfigResult<T> = std::result::Result<T, String>;

pub struct LoadedServer {
    pub runtime: Runtime,
    pub inbound_summaries: Vec<String>,
}

pub fn load_file(path: &Path) -> ConfigResult<LoadedServer> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
    load_str(&raw)
}

pub fn load_str(raw: &str) -> ConfigResult<LoadedServer> {
    let root = json::parse(raw).map_err(|e| e.to_string())?;
    let obj = expect_object(&root, "root")?;
    reject_unknown_keys(obj, &["routing", "inbounds"], "root")?;

    let dialer = match obj.get("routing") {
        Some(v) => parse_routing(v, "routing")?,
        None => Arc::new(DefaultDialer::new(Some(Duration::from_secs(15)))),
    };

    let inbounds_arr: &[JsonValue] = match obj.get("inbounds") {
        Some(v) => expect_array(v, "inbounds")?,
        None => &[],
    };

    let mut runtime = Runtime::new();
    let mut summaries = Vec::new();

    for (idx, item) in inbounds_arr.iter().enumerate() {
        let path = format!("inbounds[{idx}]");
        let item_obj = expect_object(item, &path)?;
        let built = build_inbounds(item_obj, &path, Arc::clone(&dialer))?;
        for (inbound, summary) in built {
            runtime
                .add_arc_inbound(inbound)
                .map_err(|e| format!("{path}: {e}"))?;
            summaries.push(summary);
        }
    }

    Ok(LoadedServer {
        runtime,
        inbound_summaries: summaries,
    })
}

fn parse_routing(val: &JsonValue, path: &str) -> ConfigResult<Arc<dyn Dialer>> {
    let obj = expect_object(val, path)?;
    reject_unknown_keys(
        obj,
        &["connect_timeout_secs", "domain_strategy", "rules"],
        path,
    )?;
    let connect_timeout = opt_u64(obj, "connect_timeout_secs", path)?
        .map(Duration::from_secs)
        .or(Some(Duration::from_secs(15)));
    let mut router =
        RouterDialer::new(Arc::new(DefaultDialer::new(connect_timeout))).with_dial_timeout(connect_timeout);
    if let Some(ds) = opt_str(obj, "domain_strategy", path)? {
        let strategy =
            DomainStrategy::parse(ds).map_err(|e| format!("{path}.domain_strategy: {e}"))?;
        router = router.with_domain_strategy(strategy);
    }

    if let Some(rules_val) = obj.get("rules") {
        let rules = expect_array(rules_val, &format!("{path}.rules"))?;
        for (idx, rule_val) in rules.iter().enumerate() {
            let rpath = format!("{path}.rules[{idx}]");
            let robj = expect_object(rule_val, &rpath)?;
            reject_unknown_keys(
                robj,
                &[
                    "action",
                    "cidr",
                    "domain_suffix",
                    "host",
                    "port",
                    "port_range",
                    "user",
                ],
                &rpath,
            )?;
            let action = opt_str(robj, "action", &rpath)?.unwrap_or("reject");
            if !action.eq_ignore_ascii_case("reject") {
                return Err(format!(
                    "{rpath}.action: unsupported action '{action}' (supported: 'reject')"
                ));
            }
            // All matchers in one rule object are combined with logical AND
            // (Xray-compatible), e.g. `{cidr: 10.0.0.0/8, port: 22}` rejects only 10/8:22.
            let mut all_of = AllOfRule::new();
            let mut matched_any = false;
            if let Some(cidr) = opt_str(robj, "cidr", &rpath)? {
                let rule = CidrRule::parse(cidr).map_err(|e| format!("{rpath}.cidr: {e}"))?;
                all_of.push(rule);
                matched_any = true;
            }
            if let Some(suffix) = opt_str(robj, "domain_suffix", &rpath)? {
                all_of.push(DomainSuffixRule::new(suffix));
                matched_any = true;
            }
            if let Some(host) = opt_str(robj, "host", &rpath)? {
                all_of.push(ExactHostRule::new(host));
                matched_any = true;
            }
            if let Some(port) = opt_u16(robj, "port", &rpath)? {
                all_of.push(PortRule::exact(port));
                matched_any = true;
            }
            if let Some(range_val) = robj.get("port_range") {
                let arr = expect_array(range_val, &format!("{rpath}.port_range"))?;
                if arr.len() != 2 {
                    return Err(format!("{rpath}.port_range must be [start, end]"));
                }
                let start = expect_u16(&arr[0], &format!("{rpath}.port_range[0]"))?;
                let end = expect_u16(&arr[1], &format!("{rpath}.port_range[1]"))?;
                all_of.push(PortRule::range(start, end));
                matched_any = true;
            }
            if let Some(user) = opt_str(robj, "user", &rpath)? {
                all_of.push(UserRule::new(user));
                matched_any = true;
            }
            if !matched_any {
                return Err(format!(
                    "{rpath}: specify at least one matcher (cidr, domain_suffix, host, port, port_range, user)"
                ));
            }
            router = router.reject(all_of);
        }
    }

    Ok(Arc::new(router))
}

/// Direct VLESS inbound used when Vision flow (`xtls-rprx-vision`) is active over TCP+TLS/REALITY,
/// preserving zero-copy direct socket splicing inside `rose-vless`.
struct DirectVlessInbound {
    tag: String,
    server: rose_vless::VlessServer,
}

impl Inbound for DirectVlessInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "vless-direct"
    }

    fn run<'a>(&'a self, mut shutdown: ShutdownSignal) -> BoxFuture<'a, rose_runtime::Result<()>> {
        Box::pin(async move {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => Ok(()),
                res = self.server.run() => res.map_err(|e| rose_runtime::Error::inbound(&self.tag, e)),
            }
        })
    }
}

fn build_inbounds(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
    dialer: Arc<dyn Dialer>,
) -> ConfigResult<Vec<(Arc<dyn Inbound>, String)>> {
    let tag = req_str(obj, "tag", path)?.to_owned();
    let proto_type = req_str(obj, "type", path)?.to_ascii_lowercase();
    let listen_host = opt_str(obj, "listen", path)?.unwrap_or("0.0.0.0");
    let listen_port = req_u16(obj, "port", path)?;
    let listen = Endpoint::new(listen_host, listen_port);

    // Bud has a TLS layer in one of its two appearances only; say so before a
    // certificate is looked for.
    if proto_type == "bud" {
        match bud_appearance(obj, path)? {
            BudAppearance::Stealth => reject_tls_fields(obj, path, "bud")?,
            BudAppearance::H3 => reject_bud_h3_reality(obj, path)?,
        }
    }
    let tls = match obj.get("tls") {
        Some(v) if !matches!(v, JsonValue::Null) => Some(parse_tls(v, &format!("{path}.tls"))?),
        _ => None,
    };
    let reality = match obj.get("reality") {
        Some(v) if !matches!(v, JsonValue::Null) => {
            Some(parse_reality(v, &format!("{path}.reality"))?)
        }
        _ => None,
    };
    if tls.is_some() && reality.is_some() {
        return Err(format!("{path}: cannot enable both 'tls' and 'reality'"));
    }

    let max_connections = opt_usize(obj, "max_connections", path)?;
    let handshake_timeout = opt_u64(obj, "handshake_timeout_secs", path)?
        .map(Duration::from_secs)
        .or(Some(Duration::from_secs(10)));
    validate_inbound_keys(obj, &proto_type, path)?;

    // 1. Integrated QUIC protocols (standalone Inbounds, no external transport layer).
    match proto_type.as_str() {
        "hysteria" => {
            reject_transport_field(obj, path, "hysteria")?;
            let tls_cfg = tls.ok_or_else(|| format!("{path}.tls is required for hysteria"))?;
            let mut cfg = rose_hysteria::ServerConfig::new(listen.clone(), tls_cfg);
            let users = parse_hysteria_users(obj, path)?;
            if !users.is_empty() {
                cfg = cfg.with_users(users);
            } else {
                cfg.allow_anonymous = opt_bool(obj, "allow_anonymous", path)?.unwrap_or(false);
            }
            if let Some(obfs) = opt_str(obj, "obfs", path)? {
                cfg = cfg.with_obfs(obfs);
            }
            cfg.dialer = Some(dialer);
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            let server =
                rose_hysteria::HysteriaServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            let summary = format!("{tag} (hysteria @ {listen})");
            return Ok(vec![(Arc::new(HysteriaInbound::new(tag, server)), summary)]);
        }
        "hysteria2" => {
            reject_transport_field(obj, path, "hysteria2")?;
            let tls_cfg = tls.ok_or_else(|| format!("{path}.tls is required for hysteria2"))?;
            let users = parse_hysteria2_users(obj, path)?;
            let mut cfg = rose_hysteria2::ServerConfig::new(listen.clone(), users, tls_cfg);
            if let Some(sal) = opt_str(obj, "salamander", path)? {
                cfg = cfg.with_salamander(sal);
            }
            if let Some(bps) = opt_u64(obj, "send_bps", path)? {
                cfg = cfg.with_send_bps(bps);
            } else if let Some(up_mbps) = opt_u64(obj, "up_mbps", path)? {
                cfg = cfg.with_send_bps(up_mbps.saturating_mul(125_000));
            }
            if let Some(bps) = opt_u64(obj, "recv_bps", path)? {
                cfg = cfg.with_recv_bps(bps);
            } else if let Some(down_mbps) = opt_u64(obj, "down_mbps", path)? {
                cfg = cfg.with_recv_bps(down_mbps.saturating_mul(125_000));
            }
            if let Some(ignore) = opt_bool(obj, "ignore_client_bandwidth", path)? {
                cfg = cfg.with_ignore_client_bandwidth(ignore);
            }
            if let Some(auth_secs) = opt_u64(obj, "auth_timeout_secs", path)? {
                cfg = cfg.with_auth_timeout(Duration::from_secs(auth_secs.max(1)));
            }
            if let Some(udp) = opt_bool(obj, "udp", path)? {
                cfg = cfg.with_udp_enabled(udp);
            }
            let server = rose_hysteria2::Hysteria2Server::with_dialer(cfg, dialer)
                .map_err(|e| format!("{path}: {e}"))?;
            let summary = format!("{tag} (hysteria2 @ {listen})");
            return Ok(vec![(Arc::new(Hysteria2Inbound::new(tag, server)), summary)]);
        }
        "tuic" => {
            reject_transport_field(obj, path, "tuic")?;
            let tls_cfg = tls.ok_or_else(|| format!("{path}.tls is required for tuic"))?;
            let users = parse_tuic_users(obj, path)?;
            let mut cfg = rose_tuic::ServerConfig::new(listen.clone(), users, tls_cfg);
            if let Some(cc) = opt_str(obj, "congestion_control", path)? {
                let parsed = rose_core::quic::CongestionControl::parse(cc)
                    .map_err(|e| format!("{path}.congestion_control: {e}"))?;
                cfg = cfg.with_congestion_control(parsed);
            }
            let server = rose_tuic::TuicServer::with_dialer(cfg, dialer)
                .map_err(|e| format!("{path}: {e}"))?;
            let summary = format!("{tag} (tuic @ {listen})");
            return Ok(vec![(Arc::new(TuicInbound::new(tag, server)), summary)]);
        }
        "bud" => {
            reject_transport_field(obj, path, "bud")?;
            // A limit that would be accepted and then not enforced.
            if max_connections.is_some() {
                return Err(format!(
                    "{path}.max_connections: inbound type 'bud' has no connection limit"
                ));
            }
            let cfg = bud_config(obj, path, listen.clone(), handshake_timeout, tls)?;
            let more_ports = cfg.listen_ports().len() - 1;
            // What `rose check` and the start of the server say of the `h3`
            // appearance: whether TCP is served too, and the pin of the certificate,
            // which is what a client passes as `--cert-pin`.
            let h3 = match &cfg.appearance {
                rose_bud::ServerAppearance::H3(h3) => {
                    let pin: String = h3
                        .tls
                        .certificate_chain
                        .first()
                        .map(|leaf| rose_core::quic::certificate_pin(leaf))
                        .unwrap_or_default()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect();
                    let tcp = if h3.tcp_fallback {
                        ", https on tcp"
                    } else {
                        ""
                    };
                    Some(format!("{tcp}, certificate pin {pin}"))
                }
                rose_bud::ServerAppearance::Stealth => None,
            };
            // Said only when it is on: otherwise a restart that refuses connections
            // for four minutes looks like a fault.
            let quarantine = if cfg.startup_quarantine {
                ", start-up quarantine"
            } else {
                ""
            };
            // The limits of one user, when the configuration sets either, as they
            // apply: each one at most the one it is part of.
            let limits = if BUD_USER_LIMITS
                .iter()
                .any(|key| obj.get(*key).is_some_and(|v| !matches!(v, JsonValue::Null)))
            {
                let entries = cfg.replay_cache_per_user.min(cfg.replay_cache_capacity);
                let handshakes = cfg.handshakes_per_user.min(entries);
                let cut = |limit: usize, asked: usize| {
                    if limit < asked {
                        format!(" (cut from {asked})")
                    } else {
                        String::new()
                    }
                };
                format!(
                    ", per user {entries} entries{}, {handshakes} handshakes{}",
                    cut(entries, cfg.replay_cache_per_user),
                    cut(handshakes, cfg.handshakes_per_user)
                )
            } else {
                String::new()
            };
            let server = rose_bud::BudServer::with_dialer(cfg, dialer)
                .map_err(|e| format!("{path}: {e}"))?;
            let summary = match (h3, more_ports) {
                (Some(h3), _) => format!("{tag} (bud h3 @ {listen}{h3})"),
                (None, 0) => format!("{tag} (bud @ {listen}{limits}{quarantine})"),
                (None, more) => {
                    format!("{tag} (bud @ {listen} +{more} ports{limits}{quarantine})")
                }
            };
            return Ok(vec![(Arc::new(BudInbound::new(tag, server)), summary)]);
        }
        "masque" => {
            reject_transport_field(obj, path, "masque")?;
            let tls_cfg = tls.ok_or_else(|| format!("{path}.tls is required for masque"))?;
            let mut cfg = rose_masque::ServerConfig::new(listen.clone(), tls_cfg);
            let users = parse_masque_users(obj, path)?;
            if !users.is_empty() {
                cfg = cfg.with_users(users);
            } else {
                cfg.allow_anonymous = opt_bool(obj, "allow_anonymous", path)?.unwrap_or(false);
            }
            cfg.dialer = Some(dialer);
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            let server =
                rose_masque::MasqueServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            let summary = format!("{tag} (masque @ {listen})");
            return Ok(vec![(Arc::new(MasqueInbound::new(tag, server)), summary)]);
        }
        _ => {}
    }

    // 2. Direct VLESS over TCP+TLS/REALITY (also handles `"transport": null` and preserves Vision).
    let (is_direct_tcp_transport, tcp_accept_proxy_protocol) = match obj.get("transport") {
        None | Some(JsonValue::Null) => (true, false),
        Some(v) => {
            let tobj = expect_object(v, &format!("{path}.transport"))?;
            let kind = opt_str(tobj, "type", &format!("{path}.transport"))?
                .unwrap_or("tcp")
                .to_ascii_lowercase();
            validate_transport_keys(tobj, &kind, &format!("{path}.transport"))?;
            let pp = if kind == "tcp" {
                opt_bool(tobj, "accept_proxy_protocol", &format!("{path}.transport"))?
                    .unwrap_or(false)
            } else {
                false
            };
            (kind == "tcp", pp)
        }
    };
    if proto_type == "vless" && is_direct_tcp_transport && (tls.is_some() || reality.is_some()) {
        let users = parse_vless_users(obj, path)?;
        if tcp_accept_proxy_protocol {
            if users.iter().any(|u| u.flow == rose_vless::FLOW_VISION) {
                return Err(format!(
                    "{path}.transport.accept_proxy_protocol: PROXY protocol is not supported together with VLESS xtls-rprx-vision"
                ));
            }
            // Fall through to ComposedInbound(TcpTransport + VlessProtocol) so PROXY protocol works.
        } else {
            let mut cfg = rose_vless::ServerConfig::new(listen.clone(), users);
            if let Some(t) = tls {
                cfg = cfg.with_tls(t);
            } else if let Some(r) = reality {
                cfg = cfg.with_reality(r);
            }
            cfg.dialer = Some(dialer);
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server = rose_vless::VlessServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            let summary = format!("{tag} (vless+tls/reality @ {listen})");
            return Ok(vec![(Arc::new(DirectVlessInbound { tag, server }), summary)]);
        }
    }

    // 3. Build StreamProtocol + optional paired UDP inbound (shadowsocks / dokodemo).
    let mut extra_inbounds: Vec<(Arc<dyn Inbound>, String)> = Vec::new();
    let protocol: Arc<dyn StreamProtocol> = match proto_type.as_str() {
        "vless" => {
            let users = parse_vless_users(obj, path)?;
            let mut cfg = rose_vless::ServerConfig::new(listen.clone(), users);
            cfg.dialer = Some(dialer);
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server = rose_vless::VlessServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Arc::new(VlessProtocol::new(server))
        }
        "vmess" => {
            let users = parse_vmess_users(obj, path)?;
            let mut cfg = rose_vmess::ServerConfig::new(listen.clone(), users);
            cfg.dialer = Some(dialer);
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server = rose_vmess::VmessServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Arc::new(VmessProtocol::new(server))
        }
        "trojan" => {
            let users = parse_trojan_users(obj, path)?;
            let mut cfg = rose_trojan::ServerConfig::new(listen.clone(), users);
            cfg.dialer = Some(dialer);
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            if let Some(fb_val) = obj.get("fallbacks") {
                let fb_arr = expect_array(fb_val, &format!("{path}.fallbacks"))?;
                let mut fallbacks = Vec::with_capacity(fb_arr.len());
                for (i, item) in fb_arr.iter().enumerate() {
                    let fpath = format!("{path}.fallbacks[{i}]");
                    let fobj = expect_object(item, &fpath)?;
                    reject_unknown_keys(fobj, &["dest", "name", "alpn", "path", "xver"], &fpath)?;
                    let dest = parse_endpoint(req_str(fobj, "dest", &fpath)?, &format!("{fpath}.dest"))?;
                    let mut fb = rose_trojan::Fallback::new(dest);
                    if let Some(name) = opt_str(fobj, "name", &fpath)? {
                        fb = fb.with_name(name);
                    }
                    if let Some(alpn) = opt_str(fobj, "alpn", &fpath)? {
                        fb = fb.with_alpn(alpn);
                    }
                    if let Some(p) = opt_str(fobj, "path", &fpath)? {
                        fb = fb.with_path(p);
                    }
                    if let Some(xver) = opt_u64(fobj, "xver", &fpath)? {
                        let xver = u8::try_from(xver)
                            .map_err(|_| format!("{fpath}.xver out of range"))?;
                        fb = fb.with_xver(xver);
                    }
                    fallbacks.push(fb);
                }
                cfg = cfg.with_fallbacks(fallbacks);
            }
            let server =
                rose_trojan::TrojanServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Arc::new(TrojanProtocol::new(server))
        }
        "shadowsocks" => {
            let method_str = req_str(obj, "method", path)?;
            let method = rose_shadowsocks::Method::parse(method_str)
                .map_err(|e| format!("{path}.method: {e}"))?;
            let password = opt_str(obj, "password", path)?.unwrap_or("");
            let mut cfg =
                rose_shadowsocks::ServerConfig::new(listen.clone(), method, password);
            let users = parse_ss_users(obj, path)?;
            if !users.is_empty() {
                cfg = cfg.with_users(users);
            }
            cfg.dialer = Some(dialer);
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server = rose_shadowsocks::ShadowsocksServer::new(cfg)
                .map_err(|e| format!("{path}: {e}"))?;
            if opt_bool(obj, "udp", path)?.unwrap_or(false) {
                let udp_tag = format!("{tag}-udp");
                let summary = format!("{udp_tag} (shadowsocks-udp @ {listen})");
                extra_inbounds.push((
                    Arc::new(ShadowsocksUdpInbound::new(udp_tag, server.clone())),
                    summary,
                ));
            }
            Arc::new(ShadowsocksProtocol::new(server))
        }
        "snell" => {
            let psk = req_str(obj, "psk", path)?;
            let version = opt_u64(obj, "version", path)?.unwrap_or(5);
            match version {
                4 | 5 => {
                    let mut cfg = rose_snell::ServerConfig::new(listen.clone(), psk.as_bytes());
                    cfg.multi_user = obj.get("users").is_some_and(|v| !matches!(v, JsonValue::Null));
                    cfg.users = parse_snell_users(obj, path)?;
                    if let Some(obfs) = opt_str(obj, "obfs", path)? {
                        cfg.obfs_mode = match obfs.to_ascii_lowercase().as_str() {
                            "none" | "" => rose_snell::ObfsMode::None,
                            "http" => rose_snell::ObfsMode::Http,
                            "tls" => rose_snell::ObfsMode::Tls,
                            other => return Err(format!("{path}.obfs: unknown mode '{other}'")),
                        };
                    }
                    cfg.dialer = Some(dialer);
                    if let Some(ht) = handshake_timeout {
                        cfg.handshake_timeout = Some(ht);
                    }
                    let server =
                        rose_snell::SnellServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
                    Arc::new(SnellProtocol::new(server))
                }
                6 => {
                    let mut cfg = rose_snell::V6ServerConfig::new(listen.clone(), psk.as_bytes());
                    cfg.multi_user = obj.get("users").is_some_and(|v| !matches!(v, JsonValue::Null));
                    cfg.users = parse_snell_users(obj, path)?;
                    if let Some(mode) = opt_str(obj, "mode", path)? {
                        cfg.mode = match mode.to_ascii_lowercase().as_str() {
                            "default" => rose_snell::V6Mode::Default,
                            "unshaped" => rose_snell::V6Mode::Unshaped,
                            "unsafe-raw" => rose_snell::V6Mode::UnsafeRaw,
                            other => {
                                return Err(format!("{path}.mode: unknown snell-v6 mode '{other}'"))
                            }
                        };
                    }
                    guard_snell_unsafe_raw(cfg.mode, listen_host, obj, path)?;
                    cfg.dialer = Some(dialer);
                    if let Some(ht) = handshake_timeout {
                        cfg.handshake_timeout = Some(ht);
                    }
                    let server =
                        rose_snell::SnellV6Server::new(cfg).map_err(|e| format!("{path}: {e}"))?;
                    Arc::new(SnellV6Protocol::new(server))
                }
                other => {
                    return Err(format!(
                        "{path}.version: unsupported snell version {other} (supported: 4, 5, 6)"
                    ));
                }
            }
        }
        "snell-v6" => {
            if let Some(v) = opt_u64(obj, "version", path)?
                && v != 6
            {
                return Err(format!(
                    "{path}.version: snell-v6 only supports version 6, got {v}"
                ));
            }
            let psk = req_str(obj, "psk", path)?;
            let mut cfg = rose_snell::V6ServerConfig::new(listen.clone(), psk.as_bytes());
            cfg.multi_user = obj.get("users").is_some_and(|v| !matches!(v, JsonValue::Null));
            cfg.users = parse_snell_users(obj, path)?;
            if let Some(mode) = opt_str(obj, "mode", path)? {
                cfg.mode = match mode.to_ascii_lowercase().as_str() {
                    "default" => rose_snell::V6Mode::Default,
                    "unshaped" => rose_snell::V6Mode::Unshaped,
                    "unsafe-raw" => rose_snell::V6Mode::UnsafeRaw,
                    other => return Err(format!("{path}.mode: unknown snell-v6 mode '{other}'")),
                };
            }
            guard_snell_unsafe_raw(cfg.mode, listen_host, obj, path)?;
            cfg.dialer = Some(dialer);
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server =
                rose_snell::SnellV6Server::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Arc::new(SnellV6Protocol::new(server))
        }
        "socks" => {
            let mut cfg = rose_socks::ServerConfig::new(listen.clone());
            let users = parse_userpass_list(obj, path)?
                .into_iter()
                .map(|(u, p)| rose_socks::SocksUser::new(u, p))
                .collect::<Vec<_>>();
            if !users.is_empty() {
                cfg = cfg.with_users(users);
            } else {
                warn_if_public_open_proxy(&tag, "socks", listen_host);
            }
            cfg.dialer = Some(dialer);
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server = rose_socks::SocksServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Arc::new(SocksProtocol::new(server))
        }
        "http" => {
            let mut cfg = rose_http::ServerConfig::new(listen.clone());
            let users = parse_userpass_list(obj, path)?
                .into_iter()
                .map(|(u, p)| rose_http::HttpUser::new(u, p))
                .collect::<Vec<_>>();
            if !users.is_empty() {
                cfg = cfg.with_users(users);
            } else {
                warn_if_public_open_proxy(&tag, "http", listen_host);
            }
            cfg.dialer = Some(dialer);
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server =
                rose_http::HttpProxyServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Arc::new(HttpProtocol::new(server))
        }
        "mixed" => {
            let mut cfg = rose_mixed::ServerConfig::new(listen.clone());
            let users = parse_userpass_list(obj, path)?
                .into_iter()
                .map(|(u, p)| rose_mixed::MixedUser::new(u, p))
                .collect::<Vec<_>>();
            if !users.is_empty() {
                cfg = cfg.with_users(users);
            } else {
                warn_if_public_open_proxy(&tag, "mixed", listen_host);
            }
            cfg.dialer = Some(dialer);
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server = rose_mixed::MixedServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Arc::new(MixedProtocol::new(server))
        }
        "dokodemo" => {
            let mut cfg = rose_dokodemo::ServerConfig::new(listen.clone());
            if let Some(target) = opt_str(obj, "target", path)? {
                let ep = parse_endpoint(target, &format!("{path}.target"))?;
                let addr = match ep.host.parse::<IpAddr>() {
                    Ok(ip) => Address::from_ip(ip),
                    Err(_) => Address::Domain(ep.host),
                };
                cfg = cfg.with_target(addr, ep.port);
            }
            cfg.dialer = Some(dialer);
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server =
                rose_dokodemo::DokodemoServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            if opt_bool(obj, "udp", path)?.unwrap_or(false) {
                let udp_tag = format!("{tag}-udp");
                let summary = format!("{udp_tag} (dokodemo-udp @ {listen})");
                extra_inbounds.push((
                    Arc::new(DokodemoUdpInbound::new(udp_tag, server.clone())),
                    summary,
                ));
            }
            Arc::new(DokodemoProtocol::new(server))
        }
        "anytls" => {
            let users = parse_anytls_users(obj, path)?;
            let mut cfg = rose_anytls::ServerConfig::new(listen.clone(), users);
            if let Some(ht) = handshake_timeout {
                cfg = cfg.with_handshake_timeout(Some(ht));
            }
            let server = rose_anytls::AnyTlsServer::with_dialer(cfg, dialer)
                .map_err(|e| format!("{path}: {e}"))?;
            Arc::new(AnyTlsProtocol::new(server))
        }
        "naive" => {
            let users = parse_userpass_list(obj, path)?
                .into_iter()
                .map(|(u, p)| rose_naive::NaiveUser::new(u, p))
                .collect::<Vec<_>>();
            let mut cfg = rose_naive::ServerConfig::new(listen.clone(), users);
            if let Some(ht) = handshake_timeout {
                cfg = cfg.with_handshake_timeout(Some(ht));
            }
            let server = rose_naive::NaiveServer::with_dialer(cfg, dialer)
                .map_err(|e| format!("{path}: {e}"))?;
            Arc::new(NaiveProtocol::new(server))
        }
        other => {
            return Err(format!(
                "{path}.type: unsupported inbound protocol '{other}'"
            ));
        }
    };

    // 4. Build outer StreamTransport.
    let transport = build_transport(
        obj.get("transport"),
        &format!("{path}.transport"),
        listen.clone(),
        tls,
        reality,
        max_connections,
        handshake_timeout,
    )?;

    let transport_label = transport.transport_name();
    let proto_label = protocol.protocol_name();
    let summary = format!("{tag} ({transport_label} -> {proto_label} @ {listen})");
    let composed = ComposedInbound::new(tag, transport, protocol);

    let mut out: Vec<(Arc<dyn Inbound>, String)> = Vec::with_capacity(1 + extra_inbounds.len());
    out.push((Arc::new(composed), summary));
    out.extend(extra_inbounds);
    Ok(out)
}

fn reject_transport_field(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
    proto: &str,
) -> ConfigResult<()> {
    if obj
        .get("transport")
        .is_some_and(|v| !matches!(v, JsonValue::Null))
    {
        return Err(format!(
            "{path}.transport: '{proto}' uses built-in QUIC transport and does not accept a 'transport' block"
        ));
    }
    Ok(())
}

fn reject_tls_fields(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
    proto: &str,
) -> ConfigResult<()> {
    for key in ["tls", "reality"] {
        if obj.get(key).is_some_and(|v| !matches!(v, JsonValue::Null)) {
            return Err(format!(
                "{path}.{key}: '{proto}' authenticates with its own key handshake and does not accept a '{key}' block"
            ));
        }
    }
    Ok(())
}

fn build_transport(
    val: Option<&JsonValue>,
    path: &str,
    listen: Endpoint,
    tls: Option<TlsConfig>,
    reality: Option<RealityConfig>,
    max_connections: Option<usize>,
    handshake_timeout: Option<Duration>,
) -> ConfigResult<Arc<dyn StreamTransport>> {
    let Some(val) = val.filter(|v| !matches!(v, JsonValue::Null)) else {
        let mut tcp = TcpTransport::bind(listen);
        if let Some(mc) = max_connections {
            tcp = tcp
                .with_max_connections(Some(mc))
                .map_err(|e| format!("{path}: {e}"))?;
        }
        if let Some(ht) = handshake_timeout {
            tcp = tcp.with_handshake_timeout(Some(ht));
        }
        if let Some(t) = tls {
            tcp = tcp.with_tls(t).map_err(|e| format!("{path}: {e}"))?;
        } else if let Some(r) = reality {
            tcp = tcp.with_reality(r).map_err(|e| format!("{path}: {e}"))?;
        }
        return Ok(Arc::new(tcp));
    };

    let obj = expect_object(val, path)?;
    let kind = opt_str(obj, "type", path)?.unwrap_or("tcp").to_ascii_lowercase();
    warn_if_client_ip_trust_open(obj, path);
    validate_transport_keys(obj, &kind, path)?;

    match kind.as_str() {
        "tcp" => {
            let mut tcp = TcpTransport::bind(listen);
            if let Some(pp) = opt_bool(obj, "accept_proxy_protocol", path)? {
                tcp = tcp.with_accept_proxy_protocol(pp);
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                let tp = rose_core::parse_trusted_proxies(&tp_raw)
                    .map_err(|e| format!("{path}.trusted_proxies: {e}"))?;
                tcp = tcp.with_trusted_proxies(tp);
            }
            if let Some(mc) = max_connections {
                tcp = tcp
                    .with_max_connections(Some(mc))
                    .map_err(|e| format!("{path}: {e}"))?;
            }
            if let Some(ht) = handshake_timeout {
                tcp = tcp.with_handshake_timeout(Some(ht));
            }
            if let Some(t) = tls {
                tcp = tcp.with_tls(t).map_err(|e| format!("{path}: {e}"))?;
            } else if let Some(r) = reality {
                tcp = tcp.with_reality(r).map_err(|e| format!("{path}: {e}"))?;
            }
            Ok(Arc::new(tcp))
        }
        "ws" => {
            let mut cfg = rose_ws::ServerConfig::new(listen);
            if let Some(p) = opt_str(obj, "path", path)? {
                cfg = cfg.with_path(p);
            }
            if let Some(h) = opt_str(obj, "host", path)? {
                cfg = cfg.with_host(h);
            }
            if let Some(xff) = opt_string_vec(obj, "trusted_x_forwarded_for", path)? {
                cfg = cfg.with_trusted_x_forwarded_for(xff);
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                let tp = rose_core::parse_trusted_proxies(&tp_raw)
                    .map_err(|e| format!("{path}.trusted_proxies: {e}"))?;
                cfg = cfg.with_trusted_proxies(tp);
            }
            if let Some(mc) = max_connections {
                cfg = cfg.with_max_connections(Some(mc));
            }
            if let Some(t) = tls {
                cfg = cfg.with_tls(t);
            } else if let Some(r) = reality {
                cfg = cfg.with_reality(r);
            }
            if let Some(ht) = handshake_timeout {
                cfg = cfg.with_handshake_timeout(Some(ht));
            }
            Ok(Arc::new(WsTransport::new(rose_ws::WsServer::new(cfg))))
        }
        "grpc" => {
            let mut cfg = rose_grpc::ServerConfig::new(listen);
            if let Some(s) = opt_str(obj, "service_name", path)? {
                cfg = cfg.with_service_name(s);
            }
            if let Some(a) = opt_str(obj, "authority", path)? {
                cfg = cfg.with_authority(a);
            }
            if let Some(xff) = opt_string_vec(obj, "trusted_x_forwarded_for", path)? {
                cfg = cfg.with_trusted_x_forwarded_for(xff);
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                let tp = rose_core::parse_trusted_proxies(&tp_raw)
                    .map_err(|e| format!("{path}.trusted_proxies: {e}"))?;
                cfg = cfg.with_trusted_proxies(tp);
            }
            if let Some(mc) = max_connections {
                cfg = cfg.with_max_connections(Some(mc));
            }
            if let Some(t) = tls {
                cfg = cfg.with_tls(t);
            } else if let Some(r) = reality {
                cfg = cfg.with_reality(r);
            }
            if let Some(ht) = handshake_timeout {
                cfg = cfg.with_handshake_timeout(Some(ht));
            }
            Ok(Arc::new(GrpcTransport::new(rose_grpc::GrpcServer::new(cfg))))
        }
        "xhttp" => {
            let mut cfg = rose_xhttp::ServerConfig::new(listen.to_string());
            if let Some(p) = opt_str(obj, "path", path)? {
                cfg.path = p.to_owned();
            }
            if let Some(h) = opt_str(obj, "host", path)? {
                cfg.host = h.to_owned();
            }
            if let Some(m) = opt_str(obj, "mode", path)? {
                cfg.mode = match m.to_ascii_lowercase().as_str() {
                    "auto" => rose_xhttp::XhttpMode::Auto,
                    "packet-up" => rose_xhttp::XhttpMode::PacketUp,
                    "stream-up" => rose_xhttp::XhttpMode::StreamUp,
                    "stream-one" => rose_xhttp::XhttpMode::StreamOne,
                    other => return Err(format!("{path}.mode: unknown xhttp mode '{other}'")),
                };
            }
            if let Some(xff) = opt_string_vec(obj, "trusted_x_forwarded_for", path)? {
                cfg.trusted_x_forwarded_for = xff;
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                cfg.trusted_proxies = tp_raw;
            }
            if let Some(ms) = opt_u64(obj, "max_sessions", path)? {
                cfg.max_sessions = (ms as usize).max(1);
            }
            cfg.tls = tls;
            cfg.reality = reality;
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server =
                rose_xhttp::XhttpServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Ok(Arc::new(XhttpTransport::new(server)))
        }
        "httpupgrade" => {
            let mut cfg = rose_httpupgrade::ServerConfig::new(listen);
            if let Some(p) = opt_str(obj, "path", path)? {
                cfg = cfg.with_path(p);
            }
            if let Some(h) = opt_str(obj, "host", path)? {
                cfg = cfg.with_host(h);
            }
            if let Some(xff) = opt_string_vec(obj, "trusted_x_forwarded_for", path)? {
                cfg = cfg.with_trusted_x_forwarded_for(xff);
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                let tp = rose_core::parse_trusted_proxies(&tp_raw)
                    .map_err(|e| format!("{path}.trusted_proxies: {e}"))?;
                cfg = cfg.with_trusted_proxies(tp);
            }
            if let Some(mc) = max_connections {
                cfg = cfg.with_max_connections(Some(mc));
            }
            if let Some(t) = tls {
                cfg = cfg.with_tls(t);
            } else if let Some(r) = reality {
                cfg = cfg.with_reality(r);
            }
            if let Some(ht) = handshake_timeout {
                cfg = cfg.with_handshake_timeout(Some(ht));
            }
            Ok(Arc::new(HttpUpgradeTransport::new(
                rose_httpupgrade::HttpUpgradeServer::new(cfg),
            )))
        }
        "h2" => {
            let mut cfg = rose_h2::ServerConfig::new(listen);
            if let Some(p) = opt_str(obj, "path", path)? {
                cfg = cfg.with_path(p);
            }
            if let Some(hosts) = opt_string_vec(obj, "hosts", path)? {
                cfg = cfg.with_hosts(hosts);
            }
            if let Some(xff) = opt_string_vec(obj, "trusted_x_forwarded_for", path)? {
                cfg = cfg.with_trusted_x_forwarded_for(xff);
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                let tp = rose_core::parse_trusted_proxies(&tp_raw)
                    .map_err(|e| format!("{path}.trusted_proxies: {e}"))?;
                cfg = cfg.with_trusted_proxies(tp);
            }
            cfg.tls = tls;
            cfg.reality = reality;
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            let server =
                rose_h2::H2TransportServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Ok(Arc::new(H2Transport::new(server)))
        }
        "quic" => {
            let tls_cfg = tls.ok_or_else(|| format!("{path}: quic transport requires 'tls'"))?;
            let mut cfg = rose_quic::ServerConfig::new(listen, tls_cfg);
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            let server =
                rose_quic::QuicTransportServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Ok(Arc::new(QuicTransport::new(server)))
        }
        "mkcp" => {
            if tls.is_some() || reality.is_some() {
                return Err(format!(
                    "{path}: mkcp transport does not support top-level 'tls' or 'reality'"
                ));
            }
            let mut cfg = rose_mkcp::MkcpConfig::new(listen);
            if let Some(sec) = opt_str(obj, "security", path)? {
                let security = match sec.to_ascii_lowercase().as_str() {
                    "none" | "" => rose_mkcp::MkcpSecurity::None,
                    "original" => rose_mkcp::MkcpSecurity::Original,
                    "aes-128-gcm" => {
                        let seed = opt_str(obj, "seed", path)?.unwrap_or("").to_owned();
                        rose_mkcp::MkcpSecurity::Aes128Gcm { seed }
                    }
                    other => return Err(format!("{path}.security: unknown mode '{other}'")),
                };
                cfg = cfg.with_security(security);
            }
            if let Some(hdr) = opt_str(obj, "header", path)? {
                let header = match hdr.to_ascii_lowercase().as_str() {
                    "none" | "" => rose_mkcp::MkcpHeader::None,
                    "srtp" => rose_mkcp::MkcpHeader::Srtp,
                    "utp" => rose_mkcp::MkcpHeader::Utp,
                    "wechat-video" => rose_mkcp::MkcpHeader::WechatVideo,
                    "dtls" => rose_mkcp::MkcpHeader::Dtls,
                    "wireguard" => rose_mkcp::MkcpHeader::Wireguard,
                    "dns" => {
                        let domain = req_str(obj, "dns_domain", path)?.to_owned();
                        rose_mkcp::MkcpHeader::Dns { domain }
                    }
                    other => return Err(format!("{path}.header: unknown disguise '{other}'")),
                };
                cfg = cfg.with_header(header);
            }
            let server = rose_mkcp::MkcpServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Ok(Arc::new(MkcpTransport::new(server)))
        }
        "obfs" => {
            if tls.is_some() || reality.is_some() {
                return Err(format!(
                    "{path}: obfs transport does not support top-level 'tls' or 'reality'"
                ));
            }
            let mode = match opt_str(obj, "mode", path)?.unwrap_or("http").to_ascii_lowercase().as_str() {
                "http" => rose_obfs::ObfsMode::Http,
                "tls" => rose_obfs::ObfsMode::Tls,
                other => return Err(format!("{path}.mode: unknown obfs mode '{other}'")),
            };
            let mut cfg = rose_obfs::ServerConfig::new(listen, mode);
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server = rose_obfs::ObfsServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            Ok(Arc::new(ObfsTransport::new(server)))
        }
        "shadowtls" => {
            if tls.is_some() || reality.is_some() {
                return Err(format!(
                    "{path}: shadowtls transport does not support top-level 'tls' or 'reality'"
                ));
            }
            let version = match opt_u64(obj, "version", path)?.unwrap_or(3) {
                1 => rose_shadowtls::ShadowTlsVersion::V1,
                2 => rose_shadowtls::ShadowTlsVersion::V2,
                3 => rose_shadowtls::ShadowTlsVersion::V3,
                other => return Err(format!("{path}.version: unsupported version {other} (1..=3)")),
            };
            let hs = parse_endpoint(req_str(obj, "handshake", path)?, &format!("{path}.handshake"))?;
            let target = rose_shadowtls::HandshakeTarget::new(hs.host, hs.port);
            let mut cfg = rose_shadowtls::ServerConfig::new(listen.clone(), version, target);
            if let Some(pw) = opt_str(obj, "password", path)? {
                cfg = cfg.with_password(pw);
            }
            if let Some(users_val) = obj.get("users") {
                let arr = expect_array(users_val, &format!("{path}.users"))?;
                let mut users = Vec::with_capacity(arr.len());
                for (i, item) in arr.iter().enumerate() {
                    let upath = format!("{path}.users[{i}]");
                    let uobj = expect_object(item, &upath)?;
                    let name = req_str(uobj, "name", &upath)?;
                    let pw = req_str(uobj, "password", &upath)?;
                    users.push(rose_shadowtls::ShadowTlsUser::new(name, pw));
                }
                cfg = cfg.with_users(users);
            }
            if let Some(strict) = opt_bool(obj, "strict_mode", path)? {
                cfg.strict_mode = strict;
            }
            let server =
                rose_shadowtls::ShadowTlsServer::new(cfg).map_err(|e| format!("{path}: {e}"))?;
            let mut st = ShadowTlsTransport::bind(listen, server);
            if let Some(mc) = max_connections {
                st = st
                    .with_max_connections(Some(mc))
                    .map_err(|e| format!("{path}: {e}"))?;
            }
            Ok(Arc::new(st))
        }
        other => Err(format!("{path}.type: unsupported transport '{other}'")),
    }
}

fn parse_tls(val: &JsonValue, path: &str) -> ConfigResult<TlsConfig> {
    let obj = expect_object(val, path)?;
    reject_unknown_keys(
        obj,
        &[
            "cert_pem",
            "key_pem",
            "cert_path",
            "key_path",
            "alpn",
            "server_names",
        ],
        path,
    )?;
    let mut cfg = if let (Some(cert_pem), Some(key_pem)) = (
        opt_str(obj, "cert_pem", path)?,
        opt_str(obj, "key_pem", path)?,
    ) {
        TlsConfig::from_pem(cert_pem, key_pem).map_err(|e| format!("{path}: {e}"))?
    } else {
        let cert_path = req_str(obj, "cert_path", path)?;
        let key_path = req_str(obj, "key_path", path)?;
        TlsConfig::from_pem_files(cert_path, key_path).map_err(|e| format!("{path}: {e}"))?
    };
    if let Some(alpn) = opt_string_vec(obj, "alpn", path)? {
        cfg = cfg.with_alpn(alpn);
    }
    if let Some(sni) = opt_string_vec(obj, "server_names", path)? {
        cfg = cfg.with_server_names(sni);
    }
    cfg.validate().map_err(|e| format!("{path}: {e}"))?;
    Ok(cfg)
}

fn parse_reality(val: &JsonValue, path: &str) -> ConfigResult<RealityConfig> {
    let obj = expect_object(val, path)?;
    reject_unknown_keys(
        obj,
        &[
            "private_key",
            "dest",
            "server_names",
            "short_ids",
            "alpn",
            "max_time_diff_secs",
            "min_client_ver",
            "max_client_ver",
            "dest_connect_timeout_secs",
            "imitate_dest",
        ],
        path,
    )?;
    let priv_key = req_str(obj, "private_key", path)?;
    let dest = parse_endpoint(req_str(obj, "dest", path)?, &format!("{path}.dest"))?;
    let mut cfg = RealityConfig::from_base64url_key(priv_key, dest)
        .map_err(|e| format!("{path}.private_key: {e}"))?;
    if let Some(names) = opt_string_vec(obj, "server_names", path)? {
        cfg = cfg.with_server_names(names);
    }
    if let Some(sids) = opt_string_vec(obj, "short_ids", path)? {
        cfg = cfg
            .with_hex_short_ids(&sids)
            .map_err(|e| format!("{path}.short_ids: {e}"))?;
    }
    if let Some(alpn) = opt_string_vec(obj, "alpn", path)? {
        cfg = cfg.with_alpn(alpn);
    }
    if let Some(diff) = opt_u64(obj, "max_time_diff_secs", path)? {
        cfg = cfg.with_max_time_diff(Duration::from_secs(diff));
    }
    if let Some(min_v) = opt_str(obj, "min_client_ver", path)? {
        let ver = rose_core::reality::parse_client_ver(min_v)
            .map_err(|e| format!("{path}.min_client_ver: {e}"))?;
        cfg = cfg.with_min_client_ver(ver);
    }
    if let Some(max_v) = opt_str(obj, "max_client_ver", path)? {
        let ver = rose_core::reality::parse_client_ver(max_v)
            .map_err(|e| format!("{path}.max_client_ver: {e}"))?;
        cfg = cfg.with_max_client_ver(ver);
    }
    if let Some(secs) = opt_u64(obj, "dest_connect_timeout_secs", path)? {
        cfg = cfg.with_dest_connect_timeout(Some(Duration::from_secs(secs.max(1))));
    }
    if let Some(imitate) = opt_bool(obj, "imitate_dest", path)? {
        cfg = cfg.with_imitate_dest(imitate);
    }
    cfg.validate().map_err(|e| format!("{path}: {e}"))?;
    Ok(cfg)
}

fn parse_endpoint(s: &str, path: &str) -> ConfigResult<Endpoint> {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| format!("{path}: expected [ipv6]:port, got '{s}'"))?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("{path}: invalid port '{port_part}'"))?;
        return Ok(Endpoint::new(host, port));
    }
    let (host, port_part) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| format!("{path}: expected host:port, got '{s}'"))?;
    let port: u16 = port_part
        .parse()
        .map_err(|_| format!("{path}: invalid port '{port_part}'"))?;
    Ok(Endpoint::new(host, port))
}

fn parse_vless_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_vless::VlessUser>> {
    let arr = expect_array(
        obj.get("users")
            .ok_or_else(|| format!("{path}.users is required"))?,
        &format!("{path}.users"),
    )?;
    let mut users = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let uuid_str = req_str(uobj, "uuid", &upath)?;
        let mut user =
            rose_vless::VlessUser::parse(uuid_str).map_err(|e| format!("{upath}.uuid: {e}"))?;
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            user = user.with_name(name);
        }
        if let Some(flow) = opt_str(uobj, "flow", &upath)? {
            user = user.with_flow(flow);
        }
        users.push(user);
    }
    Ok(users)
}

fn parse_vmess_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_vmess::VmessUser>> {
    let arr = expect_array(
        obj.get("users")
            .ok_or_else(|| format!("{path}.users is required"))?,
        &format!("{path}.users"),
    )?;
    let mut users = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let uuid_str = req_str(uobj, "uuid", &upath)?;
        let mut user =
            rose_vmess::VmessUser::parse(uuid_str).map_err(|e| format!("{upath}.uuid: {e}"))?;
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            user = user.with_name(name);
        }
        users.push(user);
    }
    Ok(users)
}

fn parse_trojan_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_trojan::TrojanUser>> {
    let arr = expect_array(
        obj.get("users")
            .ok_or_else(|| format!("{path}.users is required"))?,
        &format!("{path}.users"),
    )?;
    let mut users = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let mut user = rose_trojan::TrojanUser::new(req_str(uobj, "password", &upath)?);
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            user = user.with_name(name);
        }
        users.push(user);
    }
    Ok(users)
}

fn parse_ss_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_shadowsocks::ShadowsocksUser>> {
    let Some(val) = obj.get("users") else {
        return Ok(Vec::new());
    };
    let arr = expect_array(val, &format!("{path}.users"))?;
    let mut users = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let mut user = rose_shadowsocks::ShadowsocksUser::new(req_str(uobj, "password", &upath)?);
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            user = user.with_name(name);
        }
        users.push(user);
    }
    Ok(users)
}

fn parse_snell_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_snell::SnellUser>> {
    let Some(val) = obj.get("users") else {
        return Ok(Vec::new());
    };
    let arr = expect_array(val, &format!("{path}.users"))?;
    let mut users = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let key = req_str(uobj, "key", &upath)?;
        let user = match opt_str(uobj, "name", &upath)? {
            Some(name) => rose_snell::SnellUser::named(name, key.as_bytes()),
            None => rose_snell::SnellUser::new(key.as_bytes()),
        };
        users.push(user);
    }
    Ok(users)
}

fn parse_anytls_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_anytls::AnyTlsUser>> {
    let arr = expect_array(
        obj.get("users")
            .ok_or_else(|| format!("{path}.users is required"))?,
        &format!("{path}.users"),
    )?;
    let mut users = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let mut user = rose_anytls::AnyTlsUser::new(req_str(uobj, "password", &upath)?);
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            user = user.with_name(name);
        }
        users.push(user);
    }
    Ok(users)
}

fn parse_hysteria_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_hysteria::HysteriaUser>> {
    let Some(val) = obj.get("users") else {
        return Ok(Vec::new());
    };
    let arr = expect_array(val, &format!("{path}.users"))?;
    let mut users = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let name = opt_str(uobj, "name", &upath)?.unwrap_or("default");
        let auth = req_str(uobj, "auth", &upath)?;
        users.push(rose_hysteria::HysteriaUser::new(name, auth.as_bytes().to_vec()));
    }
    Ok(users)
}

fn parse_hysteria2_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_hysteria2::Hysteria2User>> {
    let arr = expect_array(
        obj.get("users")
            .ok_or_else(|| format!("{path}.users is required"))?,
        &format!("{path}.users"),
    )?;
    let mut users = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let mut user = rose_hysteria2::Hysteria2User::new(req_str(uobj, "password", &upath)?);
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            user = user.with_name(name);
        }
        users.push(user);
    }
    Ok(users)
}

fn parse_tuic_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_tuic::TuicUser>> {
    let arr = expect_array(
        obj.get("users")
            .ok_or_else(|| format!("{path}.users is required"))?,
        &format!("{path}.users"),
    )?;
    let mut users = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let uuid: Uuid = req_str(uobj, "uuid", &upath)?
            .parse()
            .map_err(|e| format!("{upath}.uuid: {e}"))?;
        let password = req_str(uobj, "password", &upath)?;
        let mut user = rose_tuic::TuicUser::new(uuid, password);
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            user = user.with_name(name);
        }
        users.push(user);
    }
    Ok(users)
}

/// The shortest `idle_timeout_secs` a Bud inbound accepts. A client that has nothing
/// to send keeps its connection alive with a packet every 15 to 25 s; with less than
/// that every idle connection would end between two of them.
const BUD_MIN_IDLE_TIMEOUT_SECS: u64 = 30;

/// What a Bud inbound looks like from outside: `"appearance"` in its JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BudAppearance {
    /// `"stealth"`, and what an inbound without the field has.
    Stealth,
    /// `"h3"`: a web server with a certificate.
    H3,
}

fn bud_appearance(obj: &BTreeMap<String, JsonValue>, path: &str) -> ConfigResult<BudAppearance> {
    match opt_str(obj, "appearance", path)? {
        None | Some("stealth") => Ok(BudAppearance::Stealth),
        Some("h3") => Ok(BudAppearance::H3),
        Some(other) => Err(format!(
            "{path}.appearance: unknown appearance \"{other}\" (expected \"stealth\" or \"h3\")"
        )),
    }
}

/// The limits of one user in the replay table of a Bud inbound, which only the
/// `stealth` appearance has.
const BUD_USER_LIMITS: [&str; 2] = ["replay_cache_per_user", "handshakes_per_user"];

/// The fields of a Bud inbound that only the `h3` appearance has, besides `tls`.
const BUD_H3_FIELDS: [&str; 3] = ["site_dir", "auth_path", "tcp_fallback"];

fn reject_bud_h3_reality(obj: &BTreeMap<String, JsonValue>, path: &str) -> ConfigResult<()> {
    if obj
        .get("reality")
        .is_some_and(|v| !matches!(v, JsonValue::Null))
    {
        return Err(format!(
            "{path}.reality: the \"h3\" appearance of 'bud' shows a certificate of its own ('tls') and does not accept a 'reality' block"
        ));
    }
    Ok(())
}

/// Reads what the `h3` appearance of a Bud inbound needs, and refuses what it cannot
/// have: nothing here is taken and then ignored.
fn bud_h3_config(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
    tls: Option<TlsConfig>,
) -> ConfigResult<rose_bud::H3ServerConfig> {
    let h3 = "the \"h3\" appearance";
    let tls = tls.ok_or_else(|| format!("{path}.tls is required for {h3} of 'bud'"))?;
    // The appearance speaks `h3` over QUIC and `http/1.1` over TCP, whatever a
    // configuration says.
    if let Some(JsonValue::Object(tls)) = obj.get("tls")
        && tls
            .get("alpn")
            .is_some_and(|v| !matches!(v, JsonValue::Null))
    {
        return Err(format!(
            "{path}.tls.alpn: {h3} of 'bud' sets its ALPN protocols itself; remove the field"
        ));
    }
    if opt_bool(obj, "zero_rtt", path)? == Some(true) {
        return Err(format!(
            "{path}.zero_rtt: {h3} has no 0-RTT; remove the field or set it to false"
        ));
    }
    if opt_bool(obj, "startup_quarantine", path)? == Some(true) {
        return Err(format!(
            "{path}.startup_quarantine: {h3} keeps no replay table to protect; remove the field or set it to false"
        ));
    }
    for key in BUD_USER_LIMITS {
        if obj.get(key).is_some_and(|v| !matches!(v, JsonValue::Null)) {
            return Err(format!(
                "{path}.{key}: {h3} keeps no replay table; remove the field"
            ));
        }
    }
    if obj
        .get("hop_ports")
        .is_some_and(|v| !matches!(v, JsonValue::Null))
    {
        return Err(format!(
            "{path}.hop_ports: {h3} listens on one port, as a web server does; remove the field"
        ));
    }
    let site_dir = opt_str(obj, "site_dir", path)?.ok_or_else(|| {
        format!("{path}.site_dir is required for {h3}: the web site everybody gets")
    })?;
    let auth_path = opt_str(obj, "auth_path", path)?.ok_or_else(|| {
        format!("{path}.auth_path is required for {h3}: the path clients authenticate at")
    })?;
    // Found now and not when the inbound starts. The directory is read again then.
    let site = std::path::Path::new(site_dir);
    if !site.is_dir() {
        return Err(format!("{path}.site_dir: {site_dir} is not a directory"));
    }
    if !site.join("index.html").is_file() {
        return Err(format!("{path}.site_dir: {site_dir} has no index.html"));
    }
    let mut config = rose_bud::H3ServerConfig::new(tls, site_dir, auth_path);
    if let Some(tcp_fallback) = opt_bool(obj, "tcp_fallback", path)? {
        config.tcp_fallback = tcp_fallback;
    }
    Ok(config)
}

/// Reads the options of a Bud inbound. `tls` is the inbound's `tls` block, which
/// only the `h3` appearance has.
fn bud_config(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
    listen: Endpoint,
    handshake_timeout: Option<Duration>,
    tls: Option<TlsConfig>,
) -> ConfigResult<rose_bud::BudServerConfig> {
    let h3 = match bud_appearance(obj, path)? {
        BudAppearance::H3 => Some(bud_h3_config(obj, path, tls)?),
        BudAppearance::Stealth => {
            for key in BUD_H3_FIELDS {
                if obj.get(key).is_some_and(|v| !matches!(v, JsonValue::Null)) {
                    return Err(format!(
                        "{path}.{key}: belongs to \"appearance\": \"h3\"; the \"stealth\" appearance has no web site"
                    ));
                }
            }
            None
        }
    };
    let keys = rose_bud::ServerKeys::from_base64(req_str(obj, "private_key", path)?)
        .map_err(|e| format!("{path}.private_key: {e}"))?;
    let users = parse_bud_users(obj, path)?;
    let user_limits = users.iter().any(|user| user.send_rate_limit.is_some());
    let mut cfg = rose_bud::BudServerConfig::new(listen, keys, users);
    // Destinations are dialled through the shared dialer, which always gives up by
    // itself (`routing.connect_timeout_secs`, 15 s when not set), as for every other
    // inbound. Bud's own dial timeout would only cut that short.
    cfg = cfg.with_dial_timeout(None);
    if let Some(cc) = opt_str(obj, "congestion", path)? {
        cfg = cfg.with_congestion(
            cc.to_ascii_lowercase()
                .parse()
                .map_err(|e| format!("{path}.congestion: {e}"))?,
        );
    }
    if let Some(rate) = opt_mbps(obj, "max_send_mbps", path)? {
        cfg = cfg.with_max_send_rate(Some(rate));
    }
    if cfg.congestion != rose_bud::CongestionControl::Brutal
        && (cfg.max_send_rate.is_some() || user_limits)
    {
        // Not an error: configurations written for `brutal` keep loading when the
        // controller is changed. But nobody should take the limits for enforced.
        eprintln!(
            "[rose] WARNING: inbound at {path}: max_send_mbps and send_mbps only limit the rate of \"congestion\": \"brutal\"; with \"{}\" they have no effect",
            cfg.congestion
        );
    }
    if let Some(rate) = opt_mbps(obj, "recv_mbps", path)? {
        cfg = cfg.with_recv_rate(rate);
    }
    if let Some(ports) = opt_str(obj, "hop_ports", path)? {
        let ports = rose_bud::PortSet::parse(ports)
            .map_err(|e| format!("{path}.hop_ports: {e} (expected ports and ranges, such as \"20000-20063\")"))?;
        if cfg.listen.port == 0 {
            return Err(format!(
                "{path}.hop_ports: needs a \"port\" other than 0 (clients have to know every port of the set)"
            ));
        }
        cfg = cfg.with_hop_ports(Some(ports));
        if cfg.listen_ports().len() > rose_bud::MAX_LISTEN_PORTS {
            return Err(format!(
                "{path}.hop_ports: more than {} ports with \"port\"; for a larger set listen on one port and redirect the others to it with a firewall rule",
                rose_bud::MAX_LISTEN_PORTS
            ));
        }
    }
    if let Some(threshold) = opt_u64(obj, "ack_threshold", path)? {
        let max = u64::from(rose_bud::MAX_ACK_THRESHOLD);
        if !(1..=max).contains(&threshold) {
            return Err(format!("{path}.ack_threshold: {threshold} is out of range (1 to {max})"));
        }
        cfg.transport.ack_eliciting_threshold = Some(threshold as u32);
    }
    if let Some(secs) = opt_u64(obj, "idle_timeout_secs", path)? {
        let idle = Duration::from_secs(secs);
        if secs < BUD_MIN_IDLE_TIMEOUT_SECS || rose_bud::quinn::IdleTimeout::try_from(idle).is_err()
        {
            return Err(format!(
                "{path}.idle_timeout_secs: {secs} is out of range (at least {BUD_MIN_IDLE_TIMEOUT_SECS}: clients keep an idle connection alive every 15 to 25 s)"
            ));
        }
        cfg.transport.max_idle_timeout = idle;
    }
    if let Some(ht) = handshake_timeout {
        if ht.is_zero() {
            return Err(format!("{path}.handshake_timeout_secs: must be greater than 0"));
        }
        cfg.handshake_timeout = ht;
    }
    if let Some(mut h3) = h3 {
        // The one handshake a connection of this appearance has is that of TLS.
        h3.limits.handshake_timeout = cfg.handshake_timeout;
        cfg = cfg
            .with_accept_zero_rtt(false)
            .with_appearance(rose_bud::ServerAppearance::H3(h3));
    }
    if let Some(udp) = opt_bool(obj, "udp", path)? {
        cfg = cfg.with_udp_enabled(udp);
    }
    if let Some(zero_rtt) = opt_bool(obj, "zero_rtt", path)?
        && matches!(cfg.appearance, rose_bud::ServerAppearance::Stealth)
    {
        cfg = cfg.with_accept_zero_rtt(zero_rtt);
    }
    if let Some(quic) = opt_str(obj, "quic", path)? {
        cfg = cfg.with_quic_advice(
            quic.to_ascii_lowercase()
                .parse()
                .map_err(|e| format!("{path}.quic: {e}"))?,
        );
    }
    // Refuses new connections for at least 241 s after every start, so that first
    // flights recorded before the restart cannot be replayed into the empty replay
    // table. `bud_h3_config` has refused `true` for the `h3` appearance.
    if let Some(quarantine) = opt_bool(obj, "startup_quarantine", path)?
        && matches!(cfg.appearance, rose_bud::ServerAppearance::Stealth)
    {
        cfg = cfg.with_startup_quarantine(quarantine);
    }
    // What one user (one key, however many clients share it) may hold of the replay
    // table: `bud_h3_config` has refused both for the `h3` appearance. Above the table,
    // or the user's entries, a limit is cut to that.
    if let Some(entries) = bud_user_limit(obj, "replay_cache_per_user", path)? {
        cfg = cfg.with_replay_cache_per_user(entries);
    }
    if let Some(handshakes) = bud_user_limit(obj, "handshakes_per_user", path)? {
        cfg = cfg.with_handshakes_per_user(handshakes);
    }
    Ok(cfg)
}

/// A limit of one user in the replay table: a whole number, at least 1.
fn bud_user_limit(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> ConfigResult<Option<usize>> {
    match opt_u64(obj, key, path)? {
        None => Ok(None),
        Some(0) => Err(format!("{path}.{key}: must be at least 1")),
        Some(limit) => Ok(Some(usize::try_from(limit).unwrap_or(usize::MAX))),
    }
}

fn parse_bud_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_bud::BudUser>> {
    let arr = expect_array(
        obj.get("users")
            .ok_or_else(|| format!("{path}.users is required"))?,
        &format!("{path}.users"),
    )?;
    let mut users = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        reject_unknown_keys(uobj, &["name", "key", "secret", "send_mbps"], &upath)?;
        let name = req_str(uobj, "name", &upath)?;
        if name.is_empty() {
            return Err(format!("{upath}.name must not be empty"));
        }
        let key = match (opt_str(uobj, "key", &upath)?, opt_str(uobj, "secret", &upath)?) {
            (Some(key), None) => {
                rose_bud::UserKey::from_base64(key).map_err(|e| format!("{upath}.key: {e}"))?
            }
            (None, Some(secret)) => rose_bud::UserKey::from_secret(secret)
                .map_err(|e| format!("{upath}.secret: {e}"))?,
            _ => return Err(format!("{upath}: specify exactly one of 'key' or 'secret'")),
        };
        // Users are told apart by their key alone; the listener would refuse this at bind.
        if let Some(other) = users
            .iter()
            .find(|u: &&rose_bud::BudUser| u.key == key)
        {
            return Err(format!(
                "{upath}: user '{name}' has the same key as user '{}'",
                other.name
            ));
        }
        let mut user = rose_bud::BudUser::new(name, key);
        if let Some(rate) = opt_mbps(uobj, "send_mbps", &upath)? {
            user = user.with_send_rate_limit(rate);
        }
        users.push(user);
    }
    Ok(users)
}

fn parse_masque_users(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<rose_masque::MasqueUser>> {
    Ok(parse_userpass_list(obj, path)?
        .into_iter()
        .map(|(u, p)| rose_masque::MasqueUser::new(u, p))
        .collect())
}

fn parse_userpass_list(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<Vec<(String, String)>> {
    let Some(val) = obj.get("users") else {
        return Ok(Vec::new());
    };
    let arr = expect_array(val, &format!("{path}.users"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let user = req_str(uobj, "username", &upath)?.to_owned();
        let pass = req_str(uobj, "password", &upath)?.to_owned();
        out.push((user, pass));
    }
    Ok(out)
}

fn expect_object<'a>(
    val: &'a JsonValue,
    path: &str,
) -> ConfigResult<&'a BTreeMap<String, JsonValue>> {
    val.as_object()
        .ok_or_else(|| format!("{path}: expected JSON object"))
}

fn expect_array<'a>(val: &'a JsonValue, path: &str) -> ConfigResult<&'a [JsonValue]> {
    val.as_array()
        .ok_or_else(|| format!("{path}: expected JSON array"))
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> ConfigResult<&'a str> {
    opt_str(obj, key, path)?.ok_or_else(|| format!("{path}.{key} is required"))
}

fn opt_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> ConfigResult<Option<&'a str>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| format!("{path}.{key}: expected string")),
    }
}

fn opt_bool(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> ConfigResult<Option<bool>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("{path}.{key}: expected boolean")),
    }
}

fn opt_u64(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> ConfigResult<Option<u64>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{path}.{key}: expected non-negative integer")),
    }
}

/// Reads a rate given in Mbit/s (fractions allowed) and returns it in bytes per second.
/// Rates below the lowest one Bud's Brutal paces at are refused: a limit that is not
/// held would be worse than none.
fn opt_mbps(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> ConfigResult<Option<u64>> {
    let mbps = match obj.get(key) {
        None | Some(JsonValue::Null) => return Ok(None),
        Some(JsonValue::UInt(n)) => *n as f64,
        Some(JsonValue::Int(n)) => *n as f64,
        Some(JsonValue::Float(n)) => *n,
        Some(_) => return Err(format!("{path}.{key}: expected a rate in Mbit/s")),
    };
    // Anything above 1 Tbit/s is a unit mistake rather than a line rate.
    if !(mbps > 0.0 && mbps <= 1_000_000.0) {
        return Err(format!(
            "{path}.{key}: expected a rate in Mbit/s between 0 (exclusive) and 1000000"
        ));
    }
    let rate = (mbps * 125_000.0) as u64;
    if rate < rose_bud::MIN_BRUTAL_RATE {
        return Err(format!(
            "{path}.{key}: the lowest rate is 0.525 Mbit/s ({} bytes per second)",
            rose_bud::MIN_BRUTAL_RATE
        ));
    }
    Ok(Some(rate))
}

fn opt_usize(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> ConfigResult<Option<usize>> {
    match opt_u64(obj, key, path)? {
        None => Ok(None),
        Some(n) => usize::try_from(n)
            .map(Some)
            .map_err(|_| format!("{path}.{key}: integer out of usize range")),
    }
}

fn expect_u16(val: &JsonValue, path: &str) -> ConfigResult<u16> {
    let n = val
        .as_u64()
        .ok_or_else(|| format!("{path}: expected non-negative integer"))?;
    u16::try_from(n).map_err(|_| format!("{path}: port {n} out of u16 range"))
}

fn req_u16(obj: &BTreeMap<String, JsonValue>, key: &str, path: &str) -> ConfigResult<u16> {
    opt_u16(obj, key, path)?.ok_or_else(|| format!("{path}.{key} is required"))
}

fn opt_u16(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> ConfigResult<Option<u16>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => expect_u16(v, &format!("{path}.{key}")).map(Some),
    }
}

fn opt_string_vec(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> ConfigResult<Option<Vec<String>>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let arr = expect_array(v, &format!("{path}.{key}"))?;
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("{path}.{key}[{i}]: expected string"))?;
                out.push(s.to_owned());
            }
            Ok(Some(out))
        }
    }
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    path: &str,
) -> ConfigResult<()> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{path}.{key}: unknown configuration field"));
        }
    }
    Ok(())
}

fn validate_inbound_keys(
    obj: &BTreeMap<String, JsonValue>,
    proto_type: &str,
    path: &str,
) -> ConfigResult<()> {
    const COMMON: &[&str] = &[
        "tag",
        "type",
        "listen",
        "port",
        "tls",
        "reality",
        "transport",
        "max_connections",
        "handshake_timeout_secs",
    ];
    let extra: &[&str] = match proto_type {
        "hysteria" => &["users", "allow_anonymous", "obfs"],
        "hysteria2" => &[
            "users",
            "salamander",
            "send_bps",
            "up_mbps",
            "recv_bps",
            "down_mbps",
            "ignore_client_bandwidth",
            "auth_timeout_secs",
            "udp",
        ],
        "tuic" => &["users", "congestion_control"],
        "bud" => &[
            "private_key",
            "users",
            "appearance",
            "site_dir",
            "auth_path",
            "tcp_fallback",
            "congestion",
            "max_send_mbps",
            "recv_mbps",
            "hop_ports",
            "ack_threshold",
            "idle_timeout_secs",
            "udp",
            "zero_rtt",
            "quic",
            "startup_quarantine",
            "replay_cache_per_user",
            "handshakes_per_user",
        ],
        "masque" => &["users", "allow_anonymous"],
        "vless" | "vmess" | "anytls" | "naive" => &["users"],
        "trojan" => &["users", "fallbacks"],
        "shadowsocks" => &["method", "password", "users", "udp"],
        "snell" => &[
            "psk",
            "version",
            "users",
            "obfs",
            "mode",
            "allow_unsafe_raw_public",
        ],
        "snell-v6" => &["psk", "version", "users", "mode", "allow_unsafe_raw_public"],
        "socks" | "http" | "mixed" => &["users"],
        "dokodemo" => &["target", "udp"],
        _ => return Ok(()),
    };
    for key in obj.keys() {
        if !COMMON.contains(&key.as_str()) && !extra.contains(&key.as_str()) {
            return Err(format!(
                "{path}.{key}: unknown configuration field for inbound type '{proto_type}'"
            ));
        }
    }
    Ok(())
}

fn validate_transport_keys(
    obj: &BTreeMap<String, JsonValue>,
    kind: &str,
    path: &str,
) -> ConfigResult<()> {
    let allowed: &[&str] = match kind {
        "tcp" => &["type", "accept_proxy_protocol", "trusted_proxies"],
        "ws" | "httpupgrade" => &["type", "path", "host", "trusted_x_forwarded_for", "trusted_proxies"],
        "grpc" => &["type", "service_name", "authority", "trusted_x_forwarded_for", "trusted_proxies"],
        "xhttp" => &[
            "type",
            "path",
            "host",
            "mode",
            "trusted_x_forwarded_for",
            "trusted_proxies",
            "max_sessions",
        ],
        "h2" => &["type", "path", "hosts", "trusted_x_forwarded_for", "trusted_proxies"],
        "quic" => &["type"],
        "mkcp" => &["type", "security", "seed", "header", "dns_domain"],
        "obfs" => &["type", "mode"],
        "shadowtls" => &["type", "version", "handshake", "password", "users", "strict_mode"],
        _ => return Ok(()),
    };
    reject_unknown_keys(obj, allowed, path)
}

fn is_loopback_listen(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn guard_snell_unsafe_raw(
    mode: rose_snell::V6Mode,
    listen_host: &str,
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> ConfigResult<()> {
    if mode == rose_snell::V6Mode::UnsafeRaw && !is_loopback_listen(listen_host) {
        if !opt_bool(obj, "allow_unsafe_raw_public", path)?.unwrap_or(false) {
            return Err(format!(
                "{path}.mode: 'unsafe-raw' disables encryption and PSK authentication; bind to loopback (127.0.0.1/::1) or set 'allow_unsafe_raw_public': true to override"
            ));
        }
        eprintln!(
            "[rose] WARNING: inbound at {path} runs Snell v6 in plaintext 'unsafe-raw' mode on non-loopback address {listen_host}"
        );
    }
    Ok(())
}

fn warn_if_public_open_proxy(tag: &str, proto: &str, listen_host: &str) {
    if !is_loopback_listen(listen_host) {
        eprintln!(
            "[rose] WARNING: inbound '{tag}' ({proto}) has no users configured and binds non-loopback address {listen_host} (open proxy risk)"
        );
    }
}

/// Warns when a transport derives the client IP from PROXY protocol or forwarding
/// headers while accepting them from *any* peer (empty `trusted_proxies`). Any
/// directly connecting client could then spoof its source IP (bypassing per-user
/// device limits and polluting online-IP reports). Kept as a warning (not an
/// error) so existing CDN deployments keep working.
fn warn_if_client_ip_trust_open(obj: &BTreeMap<String, JsonValue>, path: &str) {
    let pp = opt_bool(obj, "accept_proxy_protocol", path)
        .ok()
        .flatten()
        .unwrap_or(false);
    let xff = opt_string_vec(obj, "trusted_x_forwarded_for", path)
        .ok()
        .flatten()
        .is_some_and(|v| v.iter().any(|s| !s.trim().is_empty()));
    let restricted = opt_string_vec(obj, "trusted_proxies", path)
        .ok()
        .flatten()
        .is_some_and(|v| !v.is_empty());
    if (pp || xff) && !restricted {
        eprintln!(
            "[WARN] {path}: {} accepted from any peer because 'trusted_proxies' is empty; \
             clients can spoof their source IP (device limits / online IPs). \
             Set 'trusted_proxies' to your load balancer / CDN ranges.",
            if pp { "PROXY protocol" } else { "trusted_x_forwarded_for" }
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_multi_protocol_config_and_validates_errors() {
        let cfg = r#"{
            "routing": {
                "connect_timeout_secs": 10,
                "rules": [
                    { "cidr": "127.0.0.0/8", "action": "reject" },
                    { "domain_suffix": "ads.example.com", "action": "reject" },
                    { "port": 25, "action": "reject" }
                ]
            },
            "inbounds": [
                {
                    "tag": "vless-ws",
                    "type": "vless",
                    "listen": "127.0.0.1",
                    "port": 10001,
                    "users": [{ "name": "alice", "uuid": "11111111-2222-3333-4444-555555555555" }],
                    "transport": { "type": "ws", "path": "/ws" }
                },
                {
                    "tag": "ss-in",
                    "type": "shadowsocks",
                    "listen": "127.0.0.1",
                    "port": 10002,
                    "method": "aes-256-gcm",
                    "password": "secret-password",
                    "udp": true
                },
                {
                    "tag": "snell-obfs",
                    "type": "snell",
                    "listen": "127.0.0.1",
                    "port": 10003,
                    "psk": "my-secret-psk",
                    "transport": { "type": "obfs", "mode": "http" }
                },
                {
                    "tag": "mixed-local",
                    "type": "mixed",
                    "listen": "127.0.0.1",
                    "port": 1080
                }
            ]
        }"#;

        let loaded = load_str(cfg).unwrap();
        assert_eq!(loaded.inbound_summaries.len(), 5); // 4 TCP/WS/Obfs + 1 SS UDP

        // Duplicate tag is rejected.
        let dup = r#"{
            "inbounds": [
                { "tag": "dup", "type": "socks", "port": 1080 },
                { "tag": "dup", "type": "http", "port": 8080 }
            ]
        }"#;
        assert!(load_str(dup).is_err());

        // Unknown protocol type is rejected.
        let bad = r#"{ "inbounds": [{ "tag": "x", "type": "unknown", "port": 1080 }] }"#;
        assert!(load_str(bad).is_err());
    }

    #[test]
    fn example_config_parses_cleanly() {
        let example = include_str!("../config.example.json");
        let loaded = load_str(example).unwrap();
        assert!(!loaded.inbound_summaries.is_empty());
    }

    #[test]
    fn empty_inbounds_and_snell_version_field_work() {
        let empty = r#"{
            "routing": { "connect_timeout_secs": 15, "rules": [] },
            "inbounds": []
        }"#;
        let loaded = load_str(empty).unwrap();
        assert!(loaded.inbound_summaries.is_empty());

        let snell_versions = r#"{
            "inbounds": [
                { "tag": "s4", "type": "snell", "version": 4, "port": 10004, "psk": "psk-v4-secret-key" },
                { "tag": "s5", "type": "snell", "version": 5, "port": 10005, "psk": "psk-v5-secret-key" },
                { "tag": "s6", "type": "snell", "version": 6, "port": 10006, "psk": "psk-v6-secret-key", "mode": "default" }
            ]
        }"#;
        let loaded = load_str(snell_versions).unwrap();
        assert_eq!(loaded.inbound_summaries.len(), 3);
        assert!(loaded.inbound_summaries[2].contains("snell-v6"));

        let bad_ver = r#"{
            "inbounds": [
                { "tag": "bad", "type": "snell", "version": 3, "port": 10003, "psk": "psk-secret" }
            ]
        }"#;
        assert!(load_str(bad_ver).is_err());
    }

    #[test]
    fn rejects_unknown_keys_and_public_snell_unsafe_raw() {
        // Misnamed top-level key
        let bad_root = r#"{ "bogus": 1, "inbounds": [] }"#;
        assert!(load_str(bad_root).is_err());

        // Common typo: handshake_timeout instead of handshake_timeout_secs
        let bad_inbound = r#"{
            "inbounds": [
                {
                    "tag": "socks-typo",
                    "type": "socks",
                    "listen": "127.0.0.1",
                    "port": 1080,
                    "handshake_timeout": 5
                }
            ]
        }"#;
        assert!(load_str(bad_inbound).is_err());

        // Unknown transport key
        let bad_transport = r#"{
            "inbounds": [
                {
                    "tag": "vless-typo",
                    "type": "vless",
                    "listen": "127.0.0.1",
                    "port": 10001,
                    "users": [{ "name": "alice", "uuid": "11111111-2222-3333-4444-555555555555" }],
                    "transport": { "type": "ws", "path": "/ws", "unknown_opt": true }
                }
            ]
        }"#;
        assert!(load_str(bad_transport).is_err());

        // Unknown routing key
        let bad_routing = r#"{ "routing": { "bogus": true }, "inbounds": [] }"#;
        assert!(load_str(bad_routing).is_err());

        // Snell v6 unsafe-raw on non-loopback is rejected by default
        let public_unsafe_raw = r#"{
            "inbounds": [
                {
                    "tag": "s6-raw",
                    "type": "snell-v6",
                    "listen": "0.0.0.0",
                    "port": 10006,
                    "psk": "psk-v6-secret-key",
                    "mode": "unsafe-raw"
                }
            ]
        }"#;
        assert!(load_str(public_unsafe_raw).is_err());

        // Snell v6 unsafe-raw on loopback is allowed
        let local_unsafe_raw = r#"{
            "inbounds": [
                {
                    "tag": "s6-raw-local",
                    "type": "snell-v6",
                    "listen": "127.0.0.1",
                    "port": 10006,
                    "psk": "psk-v6-secret-key",
                    "mode": "unsafe-raw"
                }
            ]
        }"#;
        assert!(load_str(local_unsafe_raw).is_ok());

        // Explicit opt-in allows non-loopback unsafe-raw
        let explicit_unsafe_raw = r#"{
            "inbounds": [
                {
                    "tag": "s6-raw-optin",
                    "type": "snell-v6",
                    "listen": "0.0.0.0",
                    "port": 10006,
                    "psk": "psk-v6-secret-key",
                    "mode": "unsafe-raw",
                    "allow_unsafe_raw_public": true
                }
            ]
        }"#;
        assert!(load_str(explicit_unsafe_raw).is_ok());
    }

    fn bud_inbound(private_key: &str, body: &str) -> String {
        format!(
            r#"{{ "inbounds": [{{ "tag": "bud-in", "type": "bud", "listen": "127.0.0.1", "port": 4433, "private_key": "{private_key}", {body} }}] }}"#
        )
    }

    #[test]
    fn bud_inbound_loads_with_every_option() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();

        let minimal = bud_inbound(
            &private_key,
            &format!(r#""users": [{{ "name": "alice", "key": "{user_key}" }}]"#),
        );
        let loaded = load_str(&minimal).unwrap();
        assert_eq!(loaded.inbound_summaries, ["bud-in (bud @ 127.0.0.1:4433)"]);

        for congestion in ["cubic", "bbr", "brutal", "BBR"] {
            let full = bud_inbound(
                &private_key,
                &format!(
                    r#""users": [
                        {{ "name": "alice", "key": "{user_key}", "send_mbps": 50 }},
                        {{ "name": "bob", "secret": "a long random text for bob" }}
                    ],
                    "congestion": "{congestion}", "max_send_mbps": 100, "recv_mbps": 0.75,
                    "idle_timeout_secs": 300, "handshake_timeout_secs": 5,
                    "udp": false, "zero_rtt": false, "quic": "block",
                    "tls": null, "transport": null"#
                ),
            );
            let loaded = load_str(&full).unwrap();
            assert_eq!(loaded.inbound_summaries.len(), 1, "{congestion}");
        }
    }

    #[test]
    fn bud_inbound_rejects_bad_keys_and_users() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let users = format!(r#""users": [{{ "name": "alice", "key": "{user_key}" }}]"#);
        let err = |raw: String| load_str(&raw).err().expect("config must be rejected");

        // Missing and malformed server key.
        let missing = format!(
            r#"{{ "inbounds": [{{ "tag": "b", "type": "bud", "port": 4433, {users} }}] }}"#
        );
        assert!(err(missing).contains("private_key is required"));
        for bad in ["", "not-a-key", &private_key[1..], &format!("{private_key}A")] {
            assert!(err(bud_inbound(bad, &users)).contains(".private_key:"), "{bad:?}");
        }

        // Missing, empty and malformed user lists.
        assert!(err(bud_inbound(&private_key, r#""udp": true"#)).contains("users is required"));
        assert!(err(bud_inbound(&private_key, r#""users": []"#)).contains("at least one user"));
        for (bad_users, expect) in [
            (r#"[{ "key": "KEY" }]"#, "name is required"),
            (r#"[{ "name": "alice" }]"#, "exactly one of 'key' or 'secret'"),
            (r#"[{ "name": "alice", "key": "KEY", "secret": "s" }]"#, "exactly one of"),
            (r#"[{ "name": "alice", "secret": "" }]"#, "secret: user secret too short"),
            (r#"[{ "name": "alice", "secret": "fifteen bytes !" }]"#, "at least 16 bytes"),
            (r#"[{ "name": "", "key": "KEY" }]"#, "name must not be empty"),
            (r#"[{ "name": "alice", "key": "KEY", "send_mbps": 0.000001 }]"#, "send_mbps:"),
            (r#"[{ "name": "alice", "key": "short" }]"#, "users[0].key:"),
            (r#"[{ "name": "alice", "key": "KEY", "send_mbps": 0 }]"#, "send_mbps:"),
            (
                r#"[{ "name": "alice", "key": "KEY" }, { "name": "bob", "key": "KEY" }]"#,
                "same key as user 'alice'",
            ),
        ] {
            let body = format!(r#""users": {}"#, bad_users.replace("KEY", &user_key));
            let message = err(bud_inbound(&private_key, &body));
            assert!(message.contains(expect), "{bad_users}: {message}");
        }
    }

    #[test]
    fn bud_inbound_rejects_foreign_blocks_and_bad_options() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let users = format!(r#""users": [{{ "name": "alice", "key": "{user_key}" }}]"#);
        for (option, expect) in [
            (r#""transport": { "type": "ws", "path": "/" }"#, "does not accept a 'transport' block"),
            (
                r#""tls": { "cert_path": "cert.pem", "key_path": "key.pem" }"#,
                "does not accept a 'tls' block",
            ),
            (r#""reality": { "dest": "example.com:443" }"#, "does not accept a 'reality' block"),
            (r#""congestion": "reno""#, ".congestion:"),
            (r#""congestion": 1"#, ".congestion: expected string"),
            (r#""max_send_mbps": 0"#, ".max_send_mbps:"),
            (r#""max_send_mbps": -5"#, ".max_send_mbps:"),
            (r#""recv_mbps": "fast""#, ".recv_mbps:"),
            (r#""idle_timeout_secs": 0"#, ".idle_timeout_secs:"),
            (r#""idle_timeout_secs": 18446744073709551615"#, ".idle_timeout_secs:"),
            (r#""handshake_timeout_secs": 0"#, ".handshake_timeout_secs:"),
            // Below the interval at which clients keep an idle connection alive.
            (r#""idle_timeout_secs": 20"#, ".idle_timeout_secs:"),
            // Less than a byte per second.
            (r#""max_send_mbps": 0.000001"#, ".max_send_mbps:"),
            (r#""recv_mbps": 0.000001"#, ".recv_mbps:"),
            (r#""udp": "yes""#, ".udp: expected boolean"),
            (r#""zero_rtt": 1"#, ".zero_rtt: expected boolean"),
            (r#""quic": "sometimes""#, ".quic:"),
            (r#""startup_quarantine": "yes""#, ".startup_quarantine: expected boolean"),
            (r#""replay_cache_per_user": 0"#, ".replay_cache_per_user: must be at least 1"),
            (r#""handshakes_per_user": 0"#, ".handshakes_per_user: must be at least 1"),
            (r#""handshakes_per_user": "many""#, ".handshakes_per_user:"),
            (r#""replay_cache_per_user": -1"#, ".replay_cache_per_user:"),
        ] {
            let raw = bud_inbound(&private_key, &format!("{users}, {option}"));
            let message = load_str(&raw).err().expect("config must be rejected");
            assert!(message.contains(expect), "{option}: {message}");
        }
    }

    /// The options of a Bud inbound as the server would run with them.
    fn bud_options(body: &str) -> rose_bud::BudServerConfig {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let raw = format!(
            r#"{{ "private_key": "{private_key}", "users": [{{ "name": "alice", "key": "{user_key}" }}] {body} }}"#
        );
        let parsed = json::parse(&raw).unwrap();
        let inbound = expect_object(&parsed, "inbound").unwrap();
        bud_config(
            inbound,
            "inbound",
            Endpoint::new("127.0.0.1", 4433),
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn bud_inbound_defaults() {
        let cfg = bud_options("");
        assert_eq!(cfg.congestion, rose_bud::CongestionControl::Bbr);
        assert_eq!(cfg.max_send_rate, None);
        assert_eq!(cfg.transport.max_idle_timeout, Duration::from_secs(180));
        assert_eq!(cfg.handshake_timeout, Duration::from_secs(10));
        assert!(cfg.udp_enabled && cfg.accept_zero_rtt);
        // The shared dialer always gives up by itself (`routing.connect_timeout_secs`,
        // 15 s when not set), so Bud does not put a shorter limit of its own in front.
        assert_eq!(cfg.dial_timeout, None);

        let cfg = bud_options(
            r#", "congestion": "Brutal", "max_send_mbps": 0.75, "idle_timeout_secs": 30"#,
        );
        assert_eq!(cfg.congestion, rose_bud::CongestionControl::Brutal);
        assert_eq!(cfg.max_send_rate, Some(93_750));
        assert_eq!(cfg.transport.max_idle_timeout, Duration::from_secs(30));
    }

    /// Bud's Brutal does not pace below 65536 bytes per second. A lower limit would not
    /// be held, so it is refused when the configuration is loaded.
    #[test]
    fn bud_rates_below_the_lowest_brutal_rate_are_rejected() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let inbound = |option: &str, send_mbps: &str| {
            bud_inbound(
                &private_key,
                &format!(
                    r#""users": [{{ "name": "alice", "key": "{user_key}"{send_mbps} }}],
                    "congestion": "brutal"{option}"#
                ),
            )
        };
        for low in ["0.5", "0.524", "0.1", "0.000001"] {
            for (option, send_mbps, key) in [
                (format!(r#", "max_send_mbps": {low}"#), String::new(), ".max_send_mbps:"),
                (format!(r#", "recv_mbps": {low}"#), String::new(), ".recv_mbps:"),
                (String::new(), format!(r#", "send_mbps": {low}"#), ".users[0].send_mbps:"),
            ] {
                let message =
                    load_str(&inbound(&option, &send_mbps)).err().expect("config must be rejected");
                assert!(message.contains(key), "{low}: {message}");
                assert!(
                    message.contains("the lowest rate is 0.525 Mbit/s (65536 bytes per second)"),
                    "{low}: {message}"
                );
            }
        }
        // The lowest rate itself and everything above it load.
        for rate in ["0.525", "0.524288", "1", "2.5"] {
            let raw = inbound(
                &format!(r#", "max_send_mbps": {rate}, "recv_mbps": {rate}"#),
                &format!(r#", "send_mbps": {rate}"#),
            );
            assert!(load_str(&raw).is_ok(), "{rate}");
        }
        let cfg = bud_options(r#", "max_send_mbps": 0.524288, "recv_mbps": 0.525"#);
        assert_eq!(cfg.max_send_rate, Some(rose_bud::MIN_BRUTAL_RATE));
        assert_eq!(cfg.recv_rate, 65_625);
    }

    #[test]
    fn bud_inbound_startup_quarantine_is_off_unless_asked_for() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let users = format!(r#""users": [{{ "name": "alice", "key": "{user_key}" }}]"#);

        assert!(!bud_options("").startup_quarantine);
        assert!(!bud_options(r#", "startup_quarantine": false"#).startup_quarantine);
        assert!(bud_options(r#", "startup_quarantine": true"#).startup_quarantine);

        let summary = |more: &str| {
            load_str(&bud_inbound(&private_key, &format!("{users}{more}")))
                .unwrap()
                .inbound_summaries
        };
        assert_eq!(
            summary(r#", "startup_quarantine": true"#),
            ["bud-in (bud @ 127.0.0.1:4433, start-up quarantine)"]
        );
        assert_eq!(
            summary(r#", "startup_quarantine": true, "hop_ports": "20000-20002""#),
            ["bud-in (bud @ 127.0.0.1:4433 +3 ports, start-up quarantine)"]
        );
        assert_eq!(
            summary(r#", "startup_quarantine": false"#),
            ["bud-in (bud @ 127.0.0.1:4433)"]
        );
    }

    #[test]
    fn bud_inbound_takes_the_limits_of_one_user() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let users = format!(r#""users": [{{ "name": "alice", "key": "{user_key}" }}]"#);

        let defaults = bud_options("");
        assert_eq!((defaults.replay_cache_per_user, defaults.handshakes_per_user), (1024, 64));
        let set = bud_options(r#", "replay_cache_per_user": 4096, "handshakes_per_user": 128"#);
        assert_eq!((set.replay_cache_per_user, set.handshakes_per_user), (4096, 128));

        // The summary says what applies when either is set, and what was cut.
        let summary = |more: &str| {
            load_str(&bud_inbound(&private_key, &format!("{users}{more}")))
                .unwrap()
                .inbound_summaries
        };
        for (more, expect) in [
            (
                r#", "replay_cache_per_user": 4096, "handshakes_per_user": 128"#,
                "bud-in (bud @ 127.0.0.1:4433, per user 4096 entries, 128 handshakes)",
            ),
            (
                r#", "handshakes_per_user": 64"#,
                "bud-in (bud @ 127.0.0.1:4433, per user 1024 entries, 64 handshakes)",
            ),
            (
                r#", "replay_cache_per_user": 300000"#,
                "bud-in (bud @ 127.0.0.1:4433, per user 262144 entries (cut from 300000), 64 handshakes)",
            ),
            (
                r#", "replay_cache_per_user": 100, "handshakes_per_user": 200, "startup_quarantine": true"#,
                "bud-in (bud @ 127.0.0.1:4433, per user 100 entries, 100 handshakes (cut from 200), start-up quarantine)",
            ),
            (
                r#", "replay_cache_per_user": null, "handshakes_per_user": null"#,
                "bud-in (bud @ 127.0.0.1:4433)",
            ),
        ] {
            assert_eq!(summary(more), [expect], "{more}");
        }
    }

    #[test]
    fn bud_inbound_takes_more_ports() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let users = format!(r#""users": [{{ "name": "alice", "key": "{user_key}" }}]"#);

        let cfg = bud_options(r#", "hop_ports": "20000-20062,4433""#);
        assert_eq!(cfg.listen_ports().len(), 64);
        assert_eq!(cfg.listen_ports().first(), 4433);
        assert!(cfg.listen_ports().contains(20_062) && !cfg.listen_ports().contains(20_063));
        assert_eq!(bud_options("").listen_ports().len(), 1);

        let loaded =
            load_str(&bud_inbound(&private_key, &format!(r#"{users}, "hop_ports": "20000-20002""#)))
                .unwrap();
        assert_eq!(loaded.inbound_summaries, ["bud-in (bud @ 127.0.0.1:4433 +3 ports)"]);

        for (option, expect) in [
            (r#""hop_ports": 20000"#, ".hop_ports: expected string"),
            (r#""hop_ports": """#, ".hop_ports:"),
            (r#""hop_ports": "20000-""#, ".hop_ports:"),
            (r#""hop_ports": "0-10""#, ".hop_ports:"),
            (r#""hop_ports": "30000-20000""#, ".hop_ports:"),
            (r#""hop_ports": "20000-21023""#, ".hop_ports: more than 1024 ports"),
        ] {
            let raw = bud_inbound(&private_key, &format!("{users}, {option}"));
            let message = load_str(&raw).err().expect("config must be rejected");
            assert!(message.contains(expect), "{option}: {message}");
        }
        // The system would pick the inbound's own port; no client could know the set.
        let raw = bud_inbound(&private_key, &format!(r#"{users}, "hop_ports": "20000-20002""#))
            .replace(r#""port": 4433"#, r#""port": 0"#);
        let message = load_str(&raw).err().expect("config must be rejected");
        assert!(message.contains(".hop_ports: needs a \"port\" other than 0"), "{message}");
        // 1023 more ports and the inbound's own make 1024.
        let raw = bud_inbound(&private_key, &format!(r#"{users}, "hop_ports": "20000-21022""#));
        assert!(load_str(&raw).is_ok());
    }

    #[test]
    fn bud_inbound_takes_an_acknowledgement_threshold() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let users = format!(r#""users": [{{ "name": "alice", "key": "{user_key}" }}]"#);

        assert_eq!(
            bud_options("").transport.ack_eliciting_threshold,
            Some(rose_bud::DEFAULT_ACK_THRESHOLD)
        );
        let cfg = bud_options(r#", "ack_threshold": 10"#);
        assert_eq!(cfg.transport.ack_eliciting_threshold, Some(10));
        for option in [
            r#""ack_threshold": 0"#,
            r#""ack_threshold": 101"#,
            r#""ack_threshold": "10""#,
        ] {
            let raw = bud_inbound(&private_key, &format!("{users}, {option}"));
            let message = load_str(&raw).err().expect("config must be rejected");
            assert!(message.contains(".ack_threshold:"), "{option}: {message}");
        }
    }

    /// Typing mistakes must not silently turn an option off.
    #[test]
    fn bud_inbound_rejects_unknown_fields() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let users = format!(r#""users": [{{ "name": "alice", "key": "{user_key}" }}]"#);
        for (body, expect) in [
            (format!(r#"{users}, "congestion_control": "bbr""#), ".congestion_control: unknown"),
            (format!(r#"{users}, "max_send_mpbs": 100"#), ".max_send_mpbs: unknown"),
            (format!(r#"{users}, "salamander": "x""#), ".salamander: unknown"),
            (format!(r#"{users}, "max_connections": 100"#), ".max_connections: inbound type 'bud'"),
            (
                format!(r#""users": [{{ "name": "alice", "key": "{user_key}", "send_mpbs": 5 }}]"#),
                ".users[0].send_mpbs: unknown",
            ),
        ] {
            let message = load_str(&bud_inbound(&private_key, &body))
                .err()
                .expect("config must be rejected");
            assert!(message.contains(expect), "{body}: {message}");
        }
    }

    /// A directory for the web site of a Bud inbound, removed with the value.
    struct SiteDir(std::path::PathBuf);

    impl SiteDir {
        fn new(name: &str, index: bool) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("rose-config-test-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            if index {
                std::fs::write(
                    dir.join("index.html"),
                    "<!doctype html><title>a site</title>",
                )
                .unwrap();
            }
            Self(dir)
        }

        /// The path as it stands inside a JSON string.
        fn json(&self) -> String {
            json_path(&self.0)
        }
    }

    impl Drop for SiteDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn json_path(path: &std::path::Path) -> String {
        path.to_str().unwrap().replace('\\', "\\\\")
    }

    /// A `tls` block with the certificate the tests of `rose-bud` use.
    fn bud_tls(more: &str) -> String {
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../rose-bud/tests/common/h3");
        format!(
            r#""tls": {{ "cert_path": "{}", "key_path": "{}"{more} }}"#,
            json_path(&fixtures.join("leaf.pem")),
            json_path(&fixtures.join("leaf.key")),
        )
    }

    /// The body of a Bud inbound of the `h3` appearance: one user, the certificate,
    /// `site`, an authentication path and `more`.
    fn bud_h3_body(site: &SiteDir, more: &str) -> String {
        let user_key = rose_bud::UserKey::generate().to_base64();
        format!(
            r#""users": [{{ "name": "alice", "key": "{user_key}" }}], "appearance": "h3", {},
               "site_dir": "{}", "auth_path": "/api/v1/sync"{more}"#,
            bud_tls(""),
            site.json(),
        )
    }

    /// The options of a Bud inbound of the `h3` appearance as the server would run
    /// with them.
    fn bud_h3_options(site: &SiteDir, more: &str) -> rose_bud::BudServerConfig {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let raw = format!(
            r#"{{ "private_key": "{private_key}", {} }}"#,
            bud_h3_body(site, more)
        );
        let parsed = json::parse(&raw).unwrap();
        let inbound = expect_object(&parsed, "inbound").unwrap();
        let tls = parse_tls(inbound.get("tls").unwrap(), "inbound.tls").unwrap();
        bud_config(
            inbound,
            "inbound",
            Endpoint::new("127.0.0.1", 4433),
            Some(Duration::from_secs(7)),
            Some(tls),
        )
        .unwrap()
    }

    #[test]
    fn bud_inbound_takes_the_h3_appearance() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let site = SiteDir::new("h3-loads", true);

        let loaded = load_str(&bud_inbound(&private_key, &bud_h3_body(&site, ""))).unwrap();
        // The summary has the pin of the certificate, as `openssl x509 -noout
        // -fingerprint -sha256` prints it for the certificate of these tests.
        let pin = "77f41fd7653664fd51b3c8feb90f343e737df7213e4d441d06a4289af64478c2";
        assert_eq!(
            loaded.inbound_summaries,
            [format!(
                "bud-in (bud h3 @ 127.0.0.1:4433, https on tcp, certificate pin {pin})"
            )]
        );
        let without = bud_h3_body(&site, r#", "tcp_fallback": false"#);
        let loaded = load_str(&bud_inbound(&private_key, &without)).unwrap();
        assert_eq!(
            loaded.inbound_summaries,
            [format!(
                "bud-in (bud h3 @ 127.0.0.1:4433, certificate pin {pin})"
            )]
        );

        // Everything the appearance can be given, and what says nothing either way.
        let full = bud_h3_body(
            &site,
            r#", "tcp_fallback": true, "congestion": "brutal", "max_send_mbps": 100,
               "recv_mbps": 50, "ack_threshold": 4, "idle_timeout_secs": 300,
               "handshake_timeout_secs": 5, "udp": false, "zero_rtt": false, "quic": "block",
               "startup_quarantine": false, "replay_cache_per_user": null,
               "handshakes_per_user": null, "hop_ports": null, "reality": null,
               "transport": null"#,
        );
        let loaded = load_str(&bud_inbound(&private_key, &full)).unwrap();
        assert_eq!(loaded.inbound_summaries.len(), 1);

        let cfg = bud_h3_options(&site, "");
        let rose_bud::ServerAppearance::H3(h3) = &cfg.appearance else {
            panic!("the inbound has the stealth appearance");
        };
        assert_eq!(h3.auth_path, "/api/v1/sync");
        assert_eq!(h3.site_dir, site.0);
        assert!(
            h3.tcp_fallback,
            "the fallback is on unless it is turned off"
        );
        // The handshake of this appearance is that of TLS: one limit for both.
        assert_eq!(h3.limits.handshake_timeout, Duration::from_secs(7));
        assert_eq!(cfg.handshake_timeout, Duration::from_secs(7));
        assert!(!cfg.accept_zero_rtt, "the appearance has no 0-RTT");
        assert!(!cfg.startup_quarantine);
        assert_eq!(cfg.hop_ports, None);
        assert_eq!(cfg.congestion, rose_bud::CongestionControl::Bbr);
        assert!(cfg.udp_enabled);

        let cfg = bud_h3_options(&site, r#", "tcp_fallback": false, "zero_rtt": false"#);
        let rose_bud::ServerAppearance::H3(h3) = &cfg.appearance else {
            panic!("the inbound has the stealth appearance");
        };
        assert!(!h3.tcp_fallback && !cfg.accept_zero_rtt);
    }

    #[test]
    fn bud_h3_appearance_rejects_what_it_cannot_have() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let users = format!(r#""users": [{{ "name": "alice", "key": "{user_key}" }}]"#);
        let site = SiteDir::new("h3-rejects", true);
        let bare = SiteDir::new("h3-no-index", false);
        let err = |body: String| {
            load_str(&bud_inbound(&private_key, &body))
                .err()
                .expect("config must be rejected")
        };

        for (more, expect) in [
            (
                r#", "zero_rtt": true"#,
                ".zero_rtt: the \"h3\" appearance has no 0-RTT",
            ),
            (r#", "zero_rtt": 1"#, ".zero_rtt: expected boolean"),
            (
                r#", "startup_quarantine": true"#,
                ".startup_quarantine: the \"h3\" appearance keeps no replay table",
            ),
            (
                r#", "startup_quarantine": "on""#,
                ".startup_quarantine: expected boolean",
            ),
            (
                r#", "replay_cache_per_user": 1024"#,
                ".replay_cache_per_user: the \"h3\" appearance keeps no replay table",
            ),
            (
                r#", "handshakes_per_user": 64"#,
                ".handshakes_per_user: the \"h3\" appearance keeps no replay table",
            ),
            (
                r#", "hop_ports": "20000-20063""#,
                ".hop_ports: the \"h3\" appearance listens on one port",
            ),
            (
                r#", "reality": { "dest": "example.com:443" }"#,
                ".reality: the \"h3\" appearance of 'bud' shows a certificate of its own",
            ),
            (
                r#", "tcp_fallback": "yes""#,
                ".tcp_fallback: expected boolean",
            ),
            (
                r#", "transport": { "type": "ws", "path": "/" }"#,
                "does not accept a 'transport' block",
            ),
            (
                r#", "max_connections": 100"#,
                ".max_connections: inbound type 'bud'",
            ),
            (r#", "site": "/srv/www""#, ".site: unknown"),
            (
                r#", "handshake_timeout_secs": 0"#,
                ".handshake_timeout_secs:",
            ),
        ] {
            let message = err(bud_h3_body(&site, more));
            assert!(message.contains(expect), "{more}: {message}");
        }

        // The three things the appearance does not work without.
        let tls = bud_tls("");
        let site_dir = format!(r#""site_dir": "{}""#, site.json());
        let auth_path = r#""auth_path": "/api/v1/sync""#;
        let h3 = r#""appearance": "h3""#;
        for (body, expect) in [
            (
                format!("{users}, {h3}, {site_dir}, {auth_path}"),
                ".tls is required for the \"h3\" appearance",
            ),
            (
                format!(r#"{users}, {h3}, "tls": null, {site_dir}, {auth_path}"#),
                ".tls is required for the \"h3\" appearance",
            ),
            (
                format!("{users}, {h3}, {tls}, {auth_path}"),
                ".site_dir is required",
            ),
            (
                format!("{users}, {h3}, {tls}, {site_dir}"),
                ".auth_path is required",
            ),
            (
                format!(r#"{users}, {h3}, {tls}, {site_dir}, "auth_path": null"#),
                ".auth_path is required",
            ),
            (
                format!(r#"{users}, {h3}, {tls}, "site_dir": 7, {auth_path}"#),
                ".site_dir: expected string",
            ),
        ] {
            let message = err(body.clone());
            assert!(message.contains(expect), "{body}: {message}");
        }

        // A site that is not there, and one without a first page.
        let missing = format!("{}/nothing-here", site.json());
        for (dir, expect) in [
            (missing.as_str(), "is not a directory"),
            (
                &*format!("{}/index.html", site.json()),
                "is not a directory",
            ),
            (&*bare.json(), "has no index.html"),
        ] {
            let body = format!(r#"{users}, {h3}, {tls}, "site_dir": "{dir}", {auth_path}"#);
            let message = err(body);
            assert!(
                message.contains(".site_dir:") && message.contains(expect),
                "{dir}: {message}"
            );
        }

        // A path a request cannot have.
        for bad in [
            "",
            "/",
            "api/v1/sync",
            "/api?x=1",
            "/a b",
            "/a#b",
            "/\u{e9}",
        ] {
            let body = format!(r#"{users}, {h3}, {tls}, {site_dir}, "auth_path": "{bad}""#);
            let message = err(body);
            assert!(message.contains("auth_path must"), "{bad:?}: {message}");
        }

        // The appearance sets the protocols itself.
        let body = format!(
            r#"{users}, {h3}, {}, {site_dir}, {auth_path}"#,
            bud_tls(r#", "alpn": ["h3", "h2"]"#)
        );
        assert!(err(body).contains(".tls.alpn: the \"h3\" appearance of 'bud' sets its ALPN"));
        // A certificate that is not there is said to be so, as for any inbound.
        let body = format!(
            r#"{users}, {h3}, "tls": {{ "cert_path": "no-cert.pem", "key_path": "no-key.pem" }}, {site_dir}, {auth_path}"#
        );
        assert!(err(body).contains(".tls:"));

        // An appearance there is not.
        for (appearance, expect) in [
            (r#""http3""#, ".appearance: unknown appearance \"http3\""),
            (r#""H3""#, ".appearance: unknown appearance \"H3\""),
            (r#""""#, ".appearance: unknown appearance \"\""),
            ("3", ".appearance: expected string"),
            ("true", ".appearance: expected string"),
        ] {
            let body =
                format!(r#"{users}, "appearance": {appearance}, {tls}, {site_dir}, {auth_path}"#);
            let message = err(body);
            assert!(message.contains(expect), "{appearance}: {message}");
        }
    }

    /// What belongs to the web server of the `h3` appearance is not taken and then
    /// ignored by an inbound that has none.
    #[test]
    fn bud_stealth_appearance_rejects_the_fields_of_h3() {
        let private_key = rose_bud::ServerKeys::generate().secret_base64();
        let user_key = rose_bud::UserKey::generate().to_base64();
        let users = format!(r#""users": [{{ "name": "alice", "key": "{user_key}" }}]"#);
        let site = SiteDir::new("stealth-rejects", true);
        let tls = bud_tls("");
        let site_dir = format!(r#""site_dir": "{}""#, site.json());

        for appearance in [
            "",
            r#""appearance": "stealth", "#,
            r#""appearance": null, "#,
        ] {
            for (option, expect) in [
                (tls.as_str(), "does not accept a 'tls' block"),
                (
                    site_dir.as_str(),
                    ".site_dir: belongs to \"appearance\": \"h3\"",
                ),
                (
                    r#""auth_path": "/api/v1/sync""#,
                    ".auth_path: belongs to \"appearance\": \"h3\"",
                ),
                (
                    r#""tcp_fallback": true"#,
                    ".tcp_fallback: belongs to \"appearance\": \"h3\"",
                ),
                (
                    r#""tcp_fallback": false"#,
                    ".tcp_fallback: belongs to \"appearance\": \"h3\"",
                ),
                (
                    r#""reality": { "dest": "example.com:443" }"#,
                    "does not accept a 'reality' block",
                ),
            ] {
                let raw = bud_inbound(&private_key, &format!("{appearance}{users}, {option}"));
                let message = load_str(&raw).err().expect("config must be rejected");
                assert!(message.contains(expect), "{appearance}{option}: {message}");
            }

            // What the appearance has always taken, it takes when it is named.
            let raw = bud_inbound(
                &private_key,
                &format!(
                    r#"{appearance}{users}, "zero_rtt": true, "hop_ports": "20000-20003",
                       "tls": null, "site_dir": null, "auth_path": null, "tcp_fallback": null"#
                ),
            );
            let loaded = load_str(&raw).unwrap();
            assert_eq!(
                loaded.inbound_summaries,
                ["bud-in (bud @ 127.0.0.1:4433 +4 ports)"]
            );
        }

        let cfg = bud_options(r#", "appearance": "stealth""#);
        assert!(matches!(
            cfg.appearance,
            rose_bud::ServerAppearance::Stealth
        ));
        assert!(cfg.accept_zero_rtt);
    }
}

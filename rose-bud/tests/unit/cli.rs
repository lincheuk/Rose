use super::*;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn client(list: &[&str]) -> ClientOptions {
    match parse_args(args(list)).expect("valid arguments") {
        Command::Client(options) => *options,
        other => panic!("expected the client command, got {other:?}"),
    }
}

#[test]
fn help_and_keygen_are_recognised() {
    assert!(matches!(parse_args(args(&[])), Ok(Command::Help)));
    assert!(matches!(parse_args(args(&["--help"])), Ok(Command::Help)));
    assert!(matches!(parse_args(args(&["help"])), Ok(Command::Help)));
    assert!(matches!(parse_args(args(&["keygen"])), Ok(Command::Keygen)));
    assert!(parse_args(args(&["keygen", "extra"])).is_err());
    // A help flag is honoured wherever an option may stand.
    for list in [
        &["--server", "h:1", "--help"][..],
        &["client", "-h"],
        &["run", "--listen", "127.0.0.1:0", "--help", "--bogus"],
    ] {
        assert!(
            matches!(parse_args(args(list)), Ok(Command::Help)),
            "{list:?}"
        );
    }
}

#[test]
fn pubkey_prints_the_public_key_of_a_private_key() {
    let keys = ServerKeys::generate();
    let private = keys.secret_base64();
    match parse_args(args(&["pubkey", private.as_str()])).unwrap() {
        Command::Pubkey(key) => assert_eq!(key, private),
        other => panic!("expected the pubkey command, got {other:?}"),
    }
    assert_eq!(
        pubkey(&private).unwrap(),
        format!("{}\n", keys.public_key().to_base64())
    );
    // The key generator's two lines belong together.
    let text = keygen();
    let values: Vec<&str> = text
        .lines()
        .map(|line| line.split_once(':').unwrap().1.trim())
        .collect();
    assert_eq!(pubkey(values[0]).unwrap().trim(), values[1]);
    assert!(pubkey("not a key").is_err());
    assert!(parse_args(args(&["pubkey"])).is_err());
    assert!(parse_args(args(&["pubkey", private.as_str(), "extra"])).is_err());
}

#[test]
fn keygen_prints_three_usable_keys() {
    let text = keygen();
    let values: Vec<&str> = text
        .lines()
        .map(|line| line.split_once(':').expect("label: value").1.trim())
        .collect();
    assert_eq!(values.len(), 3);
    assert!(text.starts_with("server-private-key: "));
    let keys = ServerKeys::from_base64(values[0]).unwrap();
    assert_eq!(keys.public_key().to_base64(), values[1]);
    UserKey::from_base64(values[2]).unwrap();
    assert_ne!(keygen(), text);
}

#[test]
fn client_options_are_parsed_with_and_without_the_command_word() {
    let server_key = ServerKeys::generate().public_key().to_base64();
    let user_key = UserKey::generate();
    let user_text = user_key.to_base64();
    let base = [
        "--server",
        "server.example:4433",
        "--server-key",
        server_key.as_str(),
        "--user-key",
        user_text.as_str(),
    ];

    let plain = client(&base);
    assert_eq!(plain.listen, "127.0.0.1:1080");
    assert_eq!(plain.config.server, Endpoint::new("server.example", 4433));
    assert_eq!(plain.config.congestion, CongestionControl::Bbr);
    assert!(plain.config.zero_rtt);
    assert!(!plain.socks.fast_open);

    for word in ["run", "client"] {
        let mut list = vec![word];
        list.extend_from_slice(&base);
        list.extend_from_slice(&[
            "--listen",
            "127.0.0.1:0",
            "--congestion",
            "brutal",
            "--up-mbps",
            "20",
            "--down-mbps",
            "0.75",
            "--quic",
            "block",
            "--no-zero-rtt",
            "--fast-open",
            "--cipher",
            "chacha",
            "--padding",
            "64",
        ]);
        let options = client(&list);
        assert_eq!(options.listen, "127.0.0.1:0");
        assert_eq!(options.config.congestion, CongestionControl::Brutal);
        assert_eq!(options.config.up_rate, 2_500_000);
        assert_eq!(options.config.down_rate, 93_750);
        assert_eq!(options.config.quic, Some(QuicPolicy::Block));
        assert!(!options.config.zero_rtt);
        assert!(options.socks.fast_open);
        assert_eq!(options.config.cipher, BudCipher::ChaCha20Poly1305);
        assert_eq!(options.config.request_padding, 64);
    }

    let derived = client(&[
        "--server",
        "[::1]:443",
        "--server-key",
        server_key.as_str(),
        "--user-secret",
        "correct horse battery staple",
    ]);
    assert_eq!(derived.config.server, Endpoint::new("::1", 443));

    // Names are matched without regard to case.
    let mut list = base.to_vec();
    list.extend_from_slice(&["--congestion", "Cubic", "--quic", "TUNNEL"]);
    let options = client(&list);
    assert_eq!(options.config.congestion, CongestionControl::Cubic);
    assert_eq!(options.config.quic, Some(QuicPolicy::Tunnel));
    // The largest padding the protocol allows.
    let mut list = base.to_vec();
    list.extend_from_slice(&["--padding", "4096"]);
    assert_eq!(client(&list).config.request_padding, 4096);
    assert_eq!(
        derived.config.user_key.uid(),
        UserKey::from_secret("correct horse battery staple").uid()
    );
}

#[test]
fn rates_below_the_lowest_brutal_rate_are_rejected() {
    assert_eq!(parse_rate("0"), Ok(0));
    assert_eq!(parse_rate("0.0"), Ok(0));
    assert_eq!(parse_rate("0.525"), Ok(65_625));
    assert_eq!(parse_rate("0.524288"), Ok(65_536));
    assert_eq!(parse_rate("1"), Ok(125_000));
    for text in ["0.5", "0.524", "0.1", "0.000001", "1e-9"] {
        let error = parse_rate(text).expect_err(text);
        assert_eq!(
            error,
            format!("{text}: the lowest rate is 0.525 Mbit/s (65536 bytes per second)")
        );
    }
    for text in ["-1", "nan", "inf", "fast", ""] {
        let error = parse_rate(text).expect_err(text);
        assert!(error.ends_with("expected a rate in Mbit/s"), "{error}");
    }

    let server_key = ServerKeys::generate().public_key().to_base64();
    let user_key = UserKey::generate().to_base64();
    let base = [
        "--server",
        "h:1",
        "--server-key",
        server_key.as_str(),
        "--user-key",
        user_key.as_str(),
    ];
    for (flag, value, accepted) in [
        ("--up-mbps", "0.5", false),
        ("--down-mbps", "0.5", false),
        ("--down-mbps", "0.3", false),
        ("--up-mbps", "0.525", true),
        ("--down-mbps", "0.525", true),
        ("--down-mbps", "0", true),
    ] {
        let mut list = base.to_vec();
        list.extend_from_slice(&[flag, value]);
        match parse_args(args(&list)) {
            Ok(_) => assert!(accepted, "{flag} {value} was accepted"),
            Err(error) => {
                assert!(!accepted, "{flag} {value}: {error}");
                assert!(error.contains("the lowest rate is 0.525 Mbit/s"), "{error}");
            }
        }
    }
}

#[test]
fn bad_client_options_are_refused() {
    let server_key = ServerKeys::generate().public_key().to_base64();
    let user_key = UserKey::generate().to_base64();
    let (sk, uk) = (server_key.as_str(), user_key.as_str());
    let bad: [&[&str]; 9] = [
        &["client"],
        &["--server", "h:1", "--server-key", sk],
        &["--server", "h:1", "--user-key", uk],
        &["--server-key", sk, "--user-key", uk],
        &["--server", "h", "--server-key", sk, "--user-key", uk],
        &["--server", "h:1", "--server-key", "short", "--user-key", uk],
        &["--server", "h:1", "--server-key", sk, "--user-key", "short"],
        &[
            "--server",
            "h:1",
            "--server-key",
            sk,
            "--user-key",
            uk,
            "--bogus",
        ],
        &[
            "--server",
            "h:1",
            "--server-key",
            sk,
            "--user-key",
            uk,
            "--up-mbps",
        ],
    ];
    for list in bad {
        assert!(parse_args(args(list)).is_err(), "{list:?} must be refused");
    }
    for (flag, value) in [
        ("--congestion", "reno"),
        ("--quic", "maybe"),
        ("--cipher", "des"),
        ("--up-mbps", "-1"),
        ("--padding", "many"),
        // More than a request may carry: every request would fail.
        ("--padding", "4097"),
        ("--padding", "65535"),
        // A key derived from nothing is a key everybody has.
        ("--user-secret", ""),
        // Brutal has no rate to send at.
        ("--congestion", "brutal"),
    ] {
        let list = [
            "--server",
            "h:1",
            "--server-key",
            sk,
            "--user-key",
            uk,
            flag,
            value,
        ];
        assert!(parse_args(args(&list)).is_err(), "{flag} {value}");
    }
}

#[test]
fn usage_names_the_commands_it_was_given() {
    let text = usage("rose bud client", "rose bud keygen", "rose bud pubkey");
    assert!(text.contains("  rose bud client --server HOST:PORT"));
    assert!(text.contains("\n  rose bud keygen\n"));
    assert!(text.contains("\n  rose bud pubkey PRIVATE_KEY\n"));
    assert!(text.contains("--congestion"));
    assert!(text.contains("bbr (default)"));
}

#[test]
fn failures_are_reported_with_what_to_check() {
    let timeout = TunnelFailure {
        server: Some("192.0.2.1:443".parse().unwrap()),
        timed_out: true,
        reason: "handshake timed out".into(),
        ports: 1,
        lost: false,
    };
    let line = failure_line("bud-client", &timeout, 0);
    assert!(line.starts_with("bud-client: no connection to the server at 192.0.2.1:443: "));
    for hint in ["--server-key", "user key", "120 s", "UDP"] {
        assert!(line.contains(hint), "{line}");
    }
    let other = TunnelFailure {
        server: None,
        timed_out: false,
        reason: "failed to lookup address".into(),
        ports: 0,
        lost: false,
    };
    let line = failure_line("rose bud", &other, 3);
    assert_eq!(
        line,
        "rose bud: no connection to the server: failed to lookup address [3 more since the last report]"
    );
    let lost = TunnelFailure {
        server: Some("192.0.2.1:443".parse().unwrap()),
        timed_out: false,
        reason: "too many gaps in stream buffer".into(),
        ports: 1,
        lost: true,
    };
    assert_eq!(
        failure_line("bud-client", &lost, 0),
        "bud-client: lost the connection to the server at 192.0.2.1:443: too many gaps in stream buffer"
    );
}

fn hopping(server: &str, more: &[&str]) -> Result<ClientOptions, String> {
    let server_key = ServerKeys::generate().public_key().to_base64();
    let mut list = vec![
        "--server",
        server,
        "--server-key",
        server_key.as_str(),
        "--user-secret",
        "a long random text",
    ];
    list.extend_from_slice(more);
    match parse_args(args(&list))? {
        Command::Client(options) => Ok(*options),
        other => panic!("expected the client command, got {other:?}"),
    }
}

#[test]
fn a_port_list_turns_port_hopping_on() {
    let seconds = Duration::from_secs;
    // One port: as before.
    let options = hopping("server.example:443", &[]).unwrap();
    assert!(options.config.hop.is_none());
    assert_eq!(options.config.server.port, 443);

    let options = hopping("server.example:443,20000-20063", &[]).unwrap();
    let hop = options.config.hop.expect("port hopping");
    assert_eq!(hop.ports.len(), 65);
    assert_eq!(hop.ports.first(), 443);
    assert_eq!(
        options.config.server.port, 443,
        "the first port names the server"
    );
    assert_eq!(options.config.server.host, "server.example");
    assert_eq!(hop.interval, Some((seconds(24), seconds(36))));
    assert_eq!(hop.silence, Some(seconds(2)));
    assert_eq!(hop.first_port, None);

    // An IPv6 literal with a list.
    let options = hopping("[2001:db8::1]:8443,9000-9001", &[]).unwrap();
    assert_eq!(options.config.server.host, "2001:db8::1");
    assert_eq!(options.config.server.port, 8443);
    assert_eq!(
        options.config.hop.unwrap().ports.to_string(),
        "8443,9000-9001"
    );

    for bad in [
        "h:", "h:0", "h:1,", "h:20-10", "h:1,x", "h:70000", ":443,444",
    ] {
        assert!(hopping(bad, &[]).is_err(), "{bad}");
    }
}

#[test]
fn the_hop_options_are_parsed() {
    let seconds = Duration::from_secs;
    let server = "h:443,444";
    let interval = |text: &str| {
        hopping(server, &["--hop-interval", text])
            .map(|options| options.config.hop.unwrap().interval)
    };
    assert_eq!(interval("30").unwrap(), Some((seconds(24), seconds(36))));
    assert_eq!(interval("10").unwrap(), Some((seconds(8), seconds(12))));
    // Twenty per cent below the shortest time allowed would be too short.
    assert_eq!(interval("5").unwrap(), Some((seconds(5), seconds(6))));
    assert_eq!(interval("20-60").unwrap(), Some((seconds(20), seconds(60))));
    assert_eq!(interval("7-7").unwrap(), Some((seconds(7), seconds(7))));
    assert_eq!(interval("off").unwrap(), None);
    for bad in [
        "4", "0", "-3", "60-20", "3-10", "abc", "", "10-", "inf", "nan",
    ] {
        assert!(interval(bad).is_err(), "{bad:?}");
    }

    let silence = |text: &str| {
        hopping(server, &["--hop-silence", text]).map(|options| options.config.hop.unwrap().silence)
    };
    assert_eq!(silence("2").unwrap(), Some(seconds(2)));
    assert_eq!(silence("1").unwrap(), Some(seconds(1)));
    assert_eq!(silence("3.5").unwrap(), Some(Duration::from_millis(3500)));
    for bad in ["0.5", "0", "-1", "x", "inf"] {
        assert!(silence(bad).is_err(), "{bad:?}");
    }
    // Both are meaningless with one port, and say so.
    for option in [["--hop-interval", "30"], ["--hop-silence", "2"]] {
        let error = hopping("h:443", &option).unwrap_err();
        assert!(error.contains("several ports"), "{error}");
    }
    assert!(
        usage("bud-client", "bud-client keygen", "bud-client pubkey").contains("--hop-interval")
    );
}

#[test]
fn a_timeout_names_the_number_of_ports_tried() {
    let failure = TunnelFailure {
        server: Some("192.0.2.1:443".parse().unwrap()),
        timed_out: true,
        reason: "handshake timed out".into(),
        ports: 3,
        lost: false,
    };
    let line = failure_line("bud-client", &failure, 0);
    assert!(
        line.contains("handshake timed out on any of the 3 ports tried"),
        "{line}"
    );
}

#[test]
fn the_receive_windows_are_parsed() {
    let options = hopping("h:443", &[]).unwrap();
    assert_eq!(options.config.transport.stream_receive_window, 16 << 20);
    assert_eq!(options.config.transport.receive_window, 128 << 20);
    assert!(options.config.transport.cap_windows_for_declared_rates);
    let options = hopping("h:443", &["--receive-window", "8,20"]).unwrap();
    assert_eq!(options.config.transport.stream_receive_window, 8 << 20);
    assert_eq!(options.config.transport.receive_window, 20 << 20);
    // Windows that were asked for are not lowered for a declared rate.
    let options = hopping(
        "h:443",
        &["--receive-window", "16,128", "--down-mbps", "50"],
    )
    .unwrap();
    assert!(!options.config.transport.cap_windows_for_declared_rates);
    for bad in ["8", "8,", "0,20", "20,8", "8,4096", "a,b", "8,20,30"] {
        let error = hopping("h:443", &["--receive-window", bad]).unwrap_err();
        assert!(error.contains("--receive-window"), "{bad}: {error}");
    }
    assert!(
        usage("bud-client", "bud-client keygen", "bud-client pubkey").contains("--receive-window")
    );
}

#[test]
fn the_acknowledgement_threshold_is_parsed() {
    let options = hopping("h:443", &[]).unwrap();
    assert_eq!(
        options.config.transport.ack_eliciting_threshold,
        Some(crate::DEFAULT_ACK_THRESHOLD)
    );
    let options = hopping("h:443", &["--ack-threshold", "10"]).unwrap();
    assert_eq!(options.config.transport.ack_eliciting_threshold, Some(10));
    for bad in ["0", "101", "-1", "ten"] {
        let error = hopping("h:443", &["--ack-threshold", bad]).unwrap_err();
        assert!(error.contains("--ack-threshold"), "{bad}: {error}");
    }
}

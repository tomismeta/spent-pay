use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::json;
use spent_pay::cursor::{
    CURSOR_VERSION, InspectCursorExpected, InspectCursorPayload, ListCursorExpected, ListCursorKey,
    ListCursorPayload, decode_inspect_cursor, decode_list_cursor, encode_inspect_cursor,
    encode_list_cursor,
};
use spent_pay::ip_guard::{DestinationPolicy, is_public_ip};
use spent_pay::json_strict::{
    SecretGuard, StrictJsonError, canonical_json, decode_strict, strict_i64,
};
use spent_pay::os::{
    canonicalize_root_and_check_sockets, egid, euid, peer_credentials, random_uuid_v4,
};
use spent_pay::rail::crypto::{
    BASE_USDC_ADDRESS, TEMPO_USDCE_ADDRESS, parse_atomic_amount, parse_evm_address_strict_eip55,
    to_eip55,
};
use spent_pay::rail::mpp_tempo::{
    compute_tempo_valid_before, parse_mpp_tempo_challenge, parse_rfc3339_utc_secs,
};
use spent_pay::rail::x402_base::parse_x402_base_challenge;
use spent_pay::service::{render_launchd_plist, render_systemd_unit, render_systemd_user_unit};
use spent_pay::traffic::{
    Breaker, BreakerEvent, BreakerState, TrafficGateState, TrafficProfile, TrafficResponseHeaders,
    apply_breaker_event, claim_probe, classify_http_response, parse_imf_fixdate,
};
use spent_pay::transport::{
    HttpRequestSpec, PreWireGateFn, SharedHttpTransport, TransportFault, TransportResult,
};
use spent_pay::work::{AttemptStateKind, FulfillmentOutcome, OrthogonalState, PaymentOutcome};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

#[test]
fn ip_guard_and_transport_block_private_ips_and_enable_pq_tls() {
    for raw in [
        "127.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(!is_public_ip(ip), "expected blocked: {raw}");
    }
    for raw in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(is_public_ip(ip), "expected allowed: {raw}");
    }

    let transport = SharedHttpTransport::new(&DestinationPolicy::DirectPublicHttps, 2_000);
    let base_url = format!("https://{}:9", Ipv4Addr::LOCALHOST);
    let req = HttpRequestSpec {
        method: "POST",
        base_url: &base_url,
        resolved_path: "/v1/pay",
        headers: vec![],
        body: Some(b"{}"),
        static_auth: None,
        timeout_ms: 2_000,
    };
    match transport.execute_single_send(&req) {
        TransportResult::LocalAbort(TransportFault::DestinationBlocked) => {}
        other => panic!("expected DestinationBlocked, got {other:?}"),
    }

    let provider = spent_pay::transport::shared_crypto_provider();
    assert!(
        provider
            .kx_groups
            .iter()
            .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768),
        "expected hybrid PQ X25519MLKEM768 in rustls aws-lc-rs provider"
    );
}

#[test]
fn post_connect_pre_wire_gate_aborts_before_http_byte_zero() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let received_bytes = Arc::new(AtomicUsize::new(0));
    let rx_clone = Arc::clone(&received_bytes);
    let srv = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 256];
            if let Ok(n) = stream.read(&mut buf) {
                rx_clone.fetch_add(n, Ordering::AcqRel);
            }
        }
    });

    let base_url = format!("http://{addr}");
    let policy = DestinationPolicy::LoopbackRelay(addr);
    let shared = SharedHttpTransport::new(&policy, 2_000);
    let req = HttpRequestSpec {
        method: "POST",
        base_url: &base_url,
        resolved_path: "/charge",
        headers: vec![],
        body: Some(br#"{"amount":100}"#),
        static_auth: None,
        timeout_ms: 2_000,
    };
    let gate: PreWireGateFn = Box::new(|| Err("paused".to_owned()));
    let (res, reason) = shared.execute_single_send_gated(&req, Some(gate));
    assert!(matches!(
        res,
        TransportResult::LocalAbort(TransportFault::PreDispatchIo)
    ));
    assert_eq!(reason.as_deref(), Some("paused"));
    srv.join().unwrap();
    assert_eq!(received_bytes.load(Ordering::Acquire), 0);
}

#[test]
fn strict_json_cursors_and_os_helpers() {
    assert_eq!(
        decode_strict(br#"{"a":{"x":1,"x":2}}"#, None),
        Err(StrictJsonError::DuplicateKey)
    );
    assert_eq!(
        decode_strict(
            br#"{"msg":"tok\u0065n_999"}"#,
            Some(SecretGuard::raw_str("token_999"))
        ),
        Err(StrictJsonError::SecretEchoRedacted)
    );
    assert_eq!(
        decode_strict(br#"{"a":1}{"b":2}"#, None),
        Err(StrictJsonError::TrailingBytes)
    );
    let a = decode_strict(br#"{"b":2,"a":{"y":1,"x":0}}"#, None).unwrap();
    let b = decode_strict(br#"{"a":{"x":0,"y":1},"b":2}"#, None).unwrap();
    assert_eq!(canonical_json(&a), canonical_json(&b));
    assert_eq!(strict_i64(&decode_strict(b"42", None).unwrap()), Some(42));
    assert_eq!(strict_i64(&decode_strict(b"1.0", None).unwrap()), None);

    let p = ListCursorPayload {
        v: CURSOR_VERSION,
        authority_uuid: "auth-1".into(),
        mode: "works".into(),
        viewer_is_admin: true,
        viewer_uid: 501,
        route_filter: Some("search".into()),
        since_unix: Some(100),
        last_key: ListCursorKey {
            kind_rank: 0,
            updated_at_unix: 1700,
            item_id: "wrk-1".into(),
        },
    };
    let tok = encode_list_cursor(&p).unwrap();
    let exp = ListCursorExpected {
        authority_uuid: "auth-1",
        mode: "works",
        viewer_is_admin: true,
        viewer_uid: 501,
        route_filter: Some("search"),
        since_unix: Some(100),
    };
    assert_eq!(decode_list_cursor(&tok, &exp).unwrap(), p.last_key);
    let mut bad = exp.clone();
    bad.viewer_uid = 502;
    assert!(decode_list_cursor(&tok, &bad).is_err());

    let ip = InspectCursorPayload {
        v: CURSOR_VERSION,
        authority_uuid: "auth-1".into(),
        viewer_uid: 501,
        work_key: "wk-1".into(),
        work_id: "wrk-1".into(),
        last_evidence_id: 7,
    };
    let itok = encode_inspect_cursor(&ip).unwrap();
    let iexp = InspectCursorExpected {
        authority_uuid: "auth-1",
        viewer_uid: 501,
        work_key: "wk-1",
        work_id: "wrk-1",
    };
    assert_eq!(decode_inspect_cursor(&itok, &iexp).unwrap(), 7);

    let (s1, _s2) = UnixStream::pair().unwrap();
    let (uid, gid) = peer_credentials(&s1).unwrap();
    assert_eq!(uid, euid());
    assert_eq!(gid, egid());
    assert_eq!(random_uuid_v4().unwrap().len(), 36);

    let base = std::env::temp_dir().join("spent_pay_socklen_test");
    let deep = base.join("a".repeat(95));
    std::fs::create_dir_all(&deep).unwrap();
    assert!(canonicalize_root_and_check_sockets(&deep).is_err());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn x402_and_mpp_parsers_enforce_strict_pinning_and_policy() {
    let usdc = parse_evm_address_strict_eip55(BASE_USDC_ADDRESS).unwrap();
    let pinned_rec =
        parse_evm_address_strict_eip55("0x1111111111111111111111111111111111111111").unwrap();
    let dual_challenge = json!({
        "x402Version": 2,
        "accepts": [
            {
                "scheme": "exact",
                "network": "eip155:8453",
                "amount": "7000",
                "asset": BASE_USDC_ADDRESS,
                "payTo": "0x1111111111111111111111111111111111111111",
                "maxTimeoutSeconds": 60,
                "extra": { "name": "USD Coin", "version": "2", "vendorTag": "keep-verbatim" }
            },
            {
                "scheme": "exact",
                "network": "eip155:8453",
                "amount": "7000",
                "asset": BASE_USDC_ADDRESS,
                "payTo": "0x1111111111111111111111111111111111111111",
                "maxTimeoutSeconds": 604800,
                "extra": { "name": "GatewayWalletBatched", "version": "1", "verifyingContract": "0x7777777777777777777777777777777777777777" }
            }
        ]
    });
    let hdr = vec![(
        "payment-required".to_owned(),
        STANDARD.encode(dual_challenge.to_string().as_bytes()),
    )];
    let parsed =
        parse_x402_base_challenge(&hdr, "eip155:8453", usdc, &[pinned_rec], "USD Coin", "2")
            .unwrap();
    assert_eq!(parsed.amount, 7000);
    assert!(parsed.accepted_raw_json.contains("vendorTag"));

    let split_challenge = json!({
        "x402Version": 2,
        "accepts": [{
            "scheme": "exact",
            "network": "eip155:8453",
            "amount": "7000",
            "asset": BASE_USDC_ADDRESS,
            "payTo": "0x1111111111111111111111111111111111111111",
            "maxTimeoutSeconds": 60,
            "splits": [{"to": "0x2222222222222222222222222222222222222222", "amount": "100"}],
            "extra": { "name": "USD Coin", "version": "2" }
        }]
    });
    let split_hdr = vec![(
        "payment-required".to_owned(),
        STANDARD.encode(split_challenge.to_string().as_bytes()),
    )];
    assert_eq!(
        parse_x402_base_challenge(
            &split_hdr,
            "eip155:8453",
            usdc,
            &[pinned_rec],
            "USD Coin",
            "2"
        )
        .unwrap_err()
        .error_code(),
        "unsupported_split_payment"
    );

    let usdce = parse_evm_address_strict_eip55(TEMPO_USDCE_ADDRESS).unwrap();
    let rec2 =
        parse_evm_address_strict_eip55("0x2222222222222222222222222222222222222222").unwrap();
    let req_no_fp = URL_SAFE_NO_PAD.encode(
        json!({
            "amount": "1000",
            "currency": TEMPO_USDCE_ADDRESS,
            "recipient": to_eip55(rec2),
            "methodDetails": { "chainId": 4217 }
        })
        .to_string()
        .as_bytes(),
    );
    let multi_hdr = vec![
        ("www-authenticate".to_owned(), "Payment id=\"stripe1\", realm=\"example.com\", method=\"stripe\", intent=\"charge\", request=\"e30\"".to_owned()),
        ("www-authenticate".to_owned(), format!("Payment id=\"tempo1\", realm=\"api.example.com\", method=\"tempo\", intent=\"charge\", request=\"{req_no_fp}\", expires=\"2026-12-30T01:30:00Z\"")),
    ];
    assert_eq!(
        parse_mpp_tempo_challenge(&multi_hdr, 4217, usdce, &[rec2], false)
            .unwrap_err()
            .error_code(),
        "fee_limit_exceeded"
    );
    let ok_0x76 = parse_mpp_tempo_challenge(&multi_hdr, 4217, usdce, &[rec2], true).unwrap();
    assert!(!ok_0x76.fee_payer);
    assert_eq!(ok_0x76.amount, 1000);
    assert!(ok_0x76.expires_unix.is_some());

    let now = parse_rfc3339_utc_secs("2026-12-30T01:29:50Z").unwrap();
    let exp = parse_rfc3339_utc_secs("2026-12-30T01:30:00Z").unwrap();
    assert!(compute_tempo_valid_before(now, 25, true, Some(exp)).is_err());
    assert_eq!(
        compute_tempo_valid_before(now - 30, 25, true, Some(exp)).unwrap(),
        now - 5
    );

    assert!(parse_atomic_amount("010").is_err());
    assert!(parse_atomic_amount("1.5").is_err());
    assert_eq!(parse_atomic_amount("0").unwrap(), 0);
    assert_eq!(parse_atomic_amount("25000000").unwrap(), 25_000_000);
    assert!(parse_evm_address_strict_eip55("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913").is_ok());
    assert!(parse_evm_address_strict_eip55("0x833589FCD6EDB6E08F4C7C32D4F71B54BDA02913").is_err());
    assert!(parse_evm_address_strict_eip55("0x833589fcd6eDb6E08f4c7C32D4f71b54bdA02913").is_err());
}

#[test]
fn traffic_service_and_orthogonal_state_machine_rules() {
    let b0 = Breaker::new();
    let b1 = apply_breaker_event(b0, BreakerEvent::Outage, 1_000, 1, None, true, false, 0);
    assert_eq!(b1.state, BreakerState::Suspect);
    let b2 = apply_breaker_event(b1, BreakerEvent::Outage, 5_000, 2, None, true, false, 3);
    assert_eq!(b2.state, BreakerState::Open);
    assert!(!claim_probe(b2, 30_000, 7, false).won);
    assert!(claim_probe(b2, 30_000, 7, true).won);
    assert_eq!(
        parse_imf_fixdate("Sun, 06 Nov 1994 08:49:37 GMT"),
        Some(784_111_777)
    );
    let mut gate = TrafficGateState::from_persisted(
        Breaker::new(),
        2_000,
        Some("http_429".into()),
        0,
        1_900,
        10_000,
    );
    assert!(gate.check_dispatch_deferral(false, 1_400, 10_000).is_some());
    let obs = classify_http_response(
        TrafficProfile::Default,
        429,
        &TrafficResponseHeaders::default(),
        b"",
        100,
    );
    assert!(obs.restriction.is_some());

    let u = render_systemd_unit(
        Path::new("/usr/local/bin/spent-pay"),
        Path::new("/srv/spent-pay/base"),
        Path::new("/var/lib/spent-pay/.spent-pay-targets"),
    )
    .unwrap();
    assert!(u.contains("User=spent-pay"));
    assert!(u.contains("UMask=0077"));
    assert!(
        u.contains("Environment=\"SPENT_PAY_ANCHOR_DIR=/var/lib/spent-pay/.spent-pay-targets\"")
    );
    let u_custom = render_systemd_unit(
        Path::new("/usr/local/bin/spent-pay"),
        Path::new("/srv/spent-pay/base"),
        Path::new("/var/lib/custom%anchor"),
    )
    .unwrap();
    assert!(u_custom.contains("Environment=\"SPENT_PAY_ANCHOR_DIR=/var/lib/custom%%anchor\""));
    let usr = render_systemd_user_unit(Path::new("/usr/local/bin/spent-pay"), Path::new("/srv/p"))
        .unwrap();
    assert!(usr.contains("NoNewPrivileges=yes"));
    let plist = render_launchd_plist(
        "com.spent-pay.base",
        Path::new("/usr/local/bin/spent-pay"),
        Path::new("/srv/p"),
    )
    .unwrap();
    assert!(plist.contains("<integer>63</integer>"));
    assert!(
        render_launchd_plist(
            "bad\nlabel",
            Path::new("/usr/local/bin/spent-pay"),
            Path::new("/srv/p"),
        )
        .is_err()
    );

    let settled = OrthogonalState {
        state: AttemptStateKind::PaymentSettledUnfulfilled,
        payment: PaymentOutcome::Settled,
        fulfillment: FulfillmentOutcome::Unknown,
        closed: false,
    };
    assert!(settled.apply_operator_not_executed().is_err());
    assert!(settled.can_replace().is_err());
    assert!(settled.can_close().is_ok());
    assert!(settled.apply_operator_executed().is_ok());

    let expired = OrthogonalState {
        state: AttemptStateKind::PaymentExpiredUnexecuted,
        payment: PaymentOutcome::ExpiredUnsettled,
        fulfillment: FulfillmentOutcome::Unknown,
        closed: false,
    };
    assert!(expired.can_replace().is_err());
    let not_exec = expired.apply_operator_not_executed().unwrap();
    assert!(not_exec.can_replace().is_ok());
}

#[test]
fn cli_service_and_pause_arg_validation() {
    use spent_pay::cli::{
        ParsedPreviewArgs, ParsedService, parse_pause_args, parse_preview_args, parse_service_args,
    };
    use std::path::PathBuf;

    let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        parse_preview_args(&s(&["pay"])).unwrap(),
        ParsedPreviewArgs {
            route: "pay".into(),
            json_arg: None,
            use_stdin: false,
            probe: false,
        }
    );
    assert_eq!(
        parse_preview_args(&s(&["pay", "--probe", "--json", "{\"body\":{}}"])).unwrap(),
        ParsedPreviewArgs {
            route: "pay".into(),
            json_arg: Some("{\"body\":{}}".into()),
            use_stdin: false,
            probe: true,
        }
    );
    assert_eq!(
        parse_preview_args(&s(&["--probe", "--stdin", "--", "pay"])).unwrap(),
        ParsedPreviewArgs {
            route: "pay".into(),
            json_arg: None,
            use_stdin: true,
            probe: true,
        }
    );
    assert!(parse_preview_args(&s(&["--probe"])).is_err());
    assert!(parse_preview_args(&s(&["pay", "--probe", "--json", "{}", "--stdin"])).is_err());
    assert!(parse_preview_args(&s(&["pay", "--probe", "--bogus"])).is_err());
    assert_eq!(
        parse_service_args(&s(&["--systemd"])).unwrap(),
        ParsedService::Systemd { anchor_dir: None }
    );
    assert_eq!(
        parse_service_args(&s(&["--systemd", "--anchor-dir", "/var/lib/custom"])).unwrap(),
        ParsedService::Systemd {
            anchor_dir: Some(PathBuf::from("/var/lib/custom"))
        }
    );
    assert_eq!(
        parse_service_args(&s(&["--systemd-user"])).unwrap(),
        ParsedService::SystemdUser
    );
    assert_eq!(
        parse_service_args(&s(&["--launchd", "--label", "com.example.pay"])).unwrap(),
        ParsedService::Launchd {
            label: "com.example.pay".into()
        }
    );
    assert!(parse_service_args(&s(&["systemd"])).is_err());
    assert!(parse_service_args(&s(&["--systemd", "--launchd"])).is_err());
    assert!(parse_service_args(&s(&["--systemd", "extra"])).is_err());
    assert!(parse_service_args(&s(&["--systemd", "--label", "x"])).is_err());
    assert!(parse_service_args(&s(&["--systemd-user", "--anchor-dir", "/tmp"])).is_err());
    assert!(parse_service_args(&s(&["--launchd", "--anchor-dir", "/tmp"])).is_err());
    assert!(parse_service_args(&s(&["--launchd", "--label", "   "])).is_err());

    assert_eq!(parse_pause_args(&s(&[])).unwrap(), None);
    assert_eq!(
        parse_pause_args(&s(&["--reason", "maintenance"])).unwrap(),
        Some("maintenance".into())
    );
    assert!(parse_pause_args(&s(&["--reason", ""])).is_err());
    assert!(parse_pause_args(&s(&["--reason", "   "])).is_err());
    let long = "x".repeat(600);
    assert!(parse_pause_args(&[String::from("--reason"), long]).is_err());
    assert!(parse_pause_args(&s(&["--reason", "a", "--reason", "b"])).is_err());
}

#[test]
fn clear_signing_pure_integer_decimal_formatting() {
    use spent_pay::rail::RailKind;
    use spent_pay::rail::crypto::{
        AssetDisplaySpec, BASE_USDC_ADDRESS, TEMPO_OUSD_ADDRESS, TEMPO_USDCE_ADDRESS,
        asset_display_spec, format_atomic_decimal, format_atomic_display,
    };

    let base_usdc = asset_display_spec(RailKind::X402EvmEip3009, BASE_USDC_ADDRESS);
    assert_eq!(base_usdc.symbol, "USDC");
    assert_eq!(base_usdc.decimals, 6);
    assert_eq!(format_atomic_display(0, base_usdc), "0.000000 USDC");
    assert_eq!(format_atomic_display(7000, base_usdc), "0.007000 USDC");
    assert_eq!(format_atomic_display(1_000_000, base_usdc), "1.000000 USDC");

    let tempo_usdce = asset_display_spec(RailKind::MppTempoCharge, TEMPO_USDCE_ADDRESS);
    assert_eq!(tempo_usdce.symbol, "USDC.e");
    assert_eq!(
        format_atomic_display(25_500_000, tempo_usdce),
        "25.500000 USDC.e"
    );

    let tempo_ousd = asset_display_spec(RailKind::MppTempoCharge, TEMPO_OUSD_ADDRESS);
    assert_eq!(tempo_ousd.symbol, "OUSD");
    assert_eq!(
        format_atomic_display(u64::MAX, tempo_ousd),
        "18446744073709.551615 OUSD"
    );

    let fallback = asset_display_spec(
        RailKind::X402EvmEip3009,
        "0x0000000000000000000000000000000000000001",
    );
    assert_eq!(
        fallback,
        AssetDisplaySpec {
            symbol: "ATOMIC",
            decimals: 0
        }
    );
    assert_eq!(format_atomic_decimal(42, 0), "42");
    assert_eq!(format_atomic_display(42, fallback), "42 ATOMIC");

    use spent_pay::ipc::{IpcResponse, encode_reply_bounded, validate_ipc_response_envelope};
    let huge_inspect = IpcResponse::ok(json!({
        "work_key": "wk-huge-inspect",
        "work": {
            "work_key": "wk-huge-inspect",
            "route": "pay",
            "revision": 0,
            "disposition": "http_success_validated",
            "closed": false,
            "attempts": [{
                "attempt_ref": "att-1",
                "revision": 0,
                "state": "http_success_validated",
                "payment": { "amount": "2000" },
                "receipt": { "raw_utf8": "\u{0000}".repeat(4000) }
            }],
            "evidence": [{ "id": 1, "kind": "http_success_validated" }],
            "has_more_evidence": false
        },
        "next_cursor": "cur-next",
        "replayed": serde_json::Value::Null
    }));
    let bounded = encode_reply_bounded(&huge_inspect, 2048);
    assert!(bounded.len() <= 2048);
    let parsed: IpcResponse = serde_json::from_slice(&bounded).unwrap();
    validate_ipc_response_envelope(&parsed).unwrap();
    let d = parsed.data.unwrap();
    assert_eq!(d["work_key"], "wk-huge-inspect");
    assert_eq!(d["next_cursor"], "cur-next");
    assert_eq!(d["receipts_omitted"], true);
    assert_eq!(d["work"]["attempts"][0]["attempt_ref"], "att-1");
    assert!(d["work"]["attempts"][0]["receipt"].is_null());
    assert_eq!(d["work"]["attempts"][0]["receipt_omitted"], true);
    assert_eq!(d["work"]["evidence"][0]["id"], 1);
}

#[test]
fn unverified_402_probe_diagnostics_and_systemd_credential_modes() {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use spent_pay::rail::crypto::{BASE_USDC_ADDRESS, TEMPO_USDCE_ADDRESS};
    use spent_pay::rail::inspect_unverified_402_challenges;
    use std::os::unix::fs::PermissionsExt;

    let x402_body = json!({
        "x402Version": 2,
        "accepts": [{
            "scheme": "exact",
            "network": "eip155:8453",
            "asset": BASE_USDC_ADDRESS.to_ascii_lowercase(),
            "payTo": "0x480cd46e6fade651a0437deadda53d5c8e7d846a",
            "amount": "1000",
            "maxTimeoutSeconds": 60,
            "extra": {"name": "USD Coin", "version": "2"}
        }]
    });
    let mpp_req = URL_SAFE_NO_PAD.encode(
        json!({
            "amount": "1000",
            "currency": TEMPO_USDCE_ADDRESS.to_ascii_lowercase(),
            "recipient": "0x7f51327a5a0927815dcca531aa97ec7252354091",
            "methodDetails": {"chainId": 4217, "feePayer": false}
        })
        .to_string()
        .as_bytes(),
    );
    let hdrs = vec![
        (
            "payment-required".to_owned(),
            STANDARD.encode(x402_body.to_string().as_bytes()),
        ),
        (
            "www-authenticate".to_owned(),
            format!(
                "Payment id=\"c1\", realm=\"mpp.alchemy.com\", method=\"tempo\", intent=\"charge\", request=\"{mpp_req}\""
            ),
        ),
    ];
    let items = inspect_unverified_402_challenges(&hdrs);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["rail"], "x402_evm_eip3009");
    assert_eq!(
        items[0]["recipient"],
        "0x480CD46E6faDe651a0437DeaddA53D5c8e7D846A"
    );
    assert_eq!(items[0]["quoted_amount"], "1000");
    assert_eq!(items[1]["rail"], "mpp_tempo_charge");
    assert_eq!(
        items[1]["recipient"],
        "0x7f51327A5A0927815DCcA531aa97Ec7252354091"
    );
    assert_eq!(items[1]["fee_payer"], false);

    let malformed_x402 = json!({
        "x402Version": 2,
        "accepts": [{
            "scheme": "ex\u{200b}act",
            "network": "eip155:8453",
            "asset": BASE_USDC_ADDRESS,
            "payTo": "0x480cd46e\u{200b}6fade651a0437deadda53d5c8e7d846a",
            "amount": "10\u{200b}00",
            "maxTimeoutSeconds": 60
        }]
    });
    let malformed_items = inspect_unverified_402_challenges(&[(
        "payment-required".to_owned(),
        STANDARD.encode(malformed_x402.to_string().as_bytes()),
    )]);
    assert_eq!(malformed_items.len(), 1);
    assert!(malformed_items[0]["scheme"].is_null());
    assert!(malformed_items[0]["recipient"].is_null());
    assert!(malformed_items[0]["quoted_amount"].is_null());

    let bin = env!("CARGO_BIN_EXE_spent-pay");
    let uid_hex = spent_pay::os::random_uuid_v4().unwrap();
    let base = std::path::PathBuf::from(format!(
        "/tmp/sp-sd-{}-{}",
        std::process::id(),
        &uid_hex[..8]
    ));
    let root = base.join("r");
    let cred_dir = base.join("c");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&cred_dir).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cred_ok_mode = if spent_pay::os::euid() == 0 {
        0o500
    } else {
        0o700
    };
    let cred_file = cred_dir.join("signing_key");
    std::fs::write(
        &cred_file,
        "0x4242424242424242424242424242424242424242424242424242424242424242\n",
    )
    .unwrap();
    std::fs::set_permissions(&cred_file, std::fs::Permissions::from_mode(0o400)).unwrap();
    std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(cred_ok_mode)).unwrap();
    let cfg = format!(
        "[authority]\norigin = \"https://api.example.com\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{BASE_USDC_ADDRESS}\"\nsystemd_credential = \"signing_key\"\nrpc_urls = [\"https://rpc1.example.com\", \"https://rpc2.example.com\"]\n[routes.search]\nmethod = \"GET\"\npath = \"/s\"\nmax_amount = \"1000\"\nrecipients = [\"0x1111111111111111111111111111111111111111\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n"
    );
    let toml_path = root.join("target.toml");
    std::fs::write(&toml_path, &cfg).unwrap();
    std::fs::set_permissions(&toml_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let ok_out = std::process::Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .env("CREDENTIALS_DIRECTORY", &cred_dir)
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );

    if spent_pay::os::euid() != 0 {
        std::fs::set_permissions(&cred_file, std::fs::Permissions::from_mode(0o440)).unwrap();
        let bad_grp_file = std::process::Command::new(bin)
            .args(["--root", root.to_str().unwrap(), "check"])
            .env("CREDENTIALS_DIRECTORY", &cred_dir)
            .output()
            .unwrap();
        assert_eq!(bad_grp_file.status.code(), Some(1));
        std::fs::set_permissions(&cred_file, std::fs::Permissions::from_mode(0o400)).unwrap();

        std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let bad_grp_dir = std::process::Command::new(bin)
            .args(["--root", root.to_str().unwrap(), "check"])
            .env("CREDENTIALS_DIRECTORY", &cred_dir)
            .output()
            .unwrap();
        assert_eq!(bad_grp_dir.status.code(), Some(1));
        std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(cred_ok_mode)).unwrap();
    }

    std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let bad_dir = std::process::Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .env("CREDENTIALS_DIRECTORY", &cred_dir)
        .output()
        .unwrap();
    assert_eq!(bad_dir.status.code(), Some(1));

    let rel_dir = std::process::Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .env("CREDENTIALS_DIRECTORY", "relative/creds")
        .output()
        .unwrap();
    assert_eq!(rel_dir.status.code(), Some(1));

    let no_env = std::process::Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    assert_eq!(no_env.status.code(), Some(0));
    let no_env_json: serde_json::Value = serde_json::from_slice(&no_env.stdout).unwrap();
    assert_eq!(
        no_env_json["data"]["signing_key"]["status"],
        "unavailable_outside_service"
    );
    assert!(no_env_json["data"]["canonical_root"].is_string());
    assert!(no_env_json["data"]["funding"].is_null());

    let cfg_with_static = cfg.replace(
        "systemd_credential = \"signing_key\"\n",
        "systemd_credential = \"signing_key\"\ncredential_file = \"api_key\"\n",
    );
    std::fs::write(&toml_path, &cfg_with_static).unwrap();
    let missing_static = std::process::Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    assert_eq!(missing_static.status.code(), Some(1));
    let api_key_path = root.join("api_key");
    std::fs::write(&api_key_path, "sk-test-token-1234\n").unwrap();
    std::fs::set_permissions(&api_key_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    let ok_static = std::process::Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    assert_eq!(ok_static.status.code(), Some(0));
    let ok_static_json: serde_json::Value = serde_json::from_slice(&ok_static.stdout).unwrap();
    assert!(
        ok_static_json["data"]["signing_key"]["note"]
            .as_str()
            .unwrap()
            .contains("deferred")
    );
    let _ = std::fs::remove_file(&api_key_path);
    std::fs::write(&toml_path, &cfg).unwrap();

    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
    let bad_root = std::process::Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    assert_eq!(bad_root.status.code(), Some(1));
    let bad_root_json: serde_json::Value = serde_json::from_slice(&bad_root.stdout).unwrap();
    assert_eq!(bad_root_json["error"]["code"], "invalid_root");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    for ex in ["examples/base_x402.toml", "examples/tempo_mpp.toml"] {
        let ex_root = base.join(ex.replace(['/', '.'], "_"));
        std::fs::create_dir_all(&ex_root).unwrap();
        std::fs::set_permissions(&ex_root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let ex_src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(ex);
        let ex_dst = ex_root.join("target.toml");
        std::fs::copy(&ex_src, &ex_dst).unwrap();
        std::fs::set_permissions(&ex_dst, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ex_key = ex_root.join("signing_key");
        std::fs::write(
            &ex_key,
            "0x4242424242424242424242424242424242424242424242424242424242424242\n",
        )
        .unwrap();
        std::fs::set_permissions(&ex_key, std::fs::Permissions::from_mode(0o400)).unwrap();
        let ex_chk = std::process::Command::new(bin)
            .args(["--root", ex_root.to_str().unwrap(), "check"])
            .output()
            .unwrap();
        assert_eq!(
            ex_chk.status.code(),
            Some(0),
            "example {ex} failed single-UID check: {}",
            String::from_utf8_lossy(&ex_chk.stdout)
        );
    }

    let _ = std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn query_plan_invariants_avoid_full_table_scans() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(include_str!("../src/storage/schema.sql"))
        .unwrap();

    let explain = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Vec<String> {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        stmt.query_map(params, |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };

    let action_plan = explain(
        "SELECT action_basis, current_revision, attempt_count, local_abort_count
         FROM works
         WHERE action_basis IN ('unresolved', 'admitted', 'after_local_abort', 'after_not_executed')",
        &[],
    );
    assert!(
        action_plan
            .iter()
            .any(|p| p.contains("SEARCH works USING INDEX idx_works_basis_page")),
        "unexpected action_counts plan: {action_plan:?}"
    );
    assert!(
        !action_plan.iter().any(|p| p.contains("SCAN works")),
        "action_counts regressed to full table scan: {action_plan:?}"
    );

    let unresolved_plan = explain(
        "SELECT COUNT(*) FROM attempts a JOIN works w ON w.work_id = a.work_id
         WHERE a.state IN ('probe_sent', 'admitted', 'outcome_unknown', 'payment_settled_unfulfilled', 'payment_expired_unexecuted', 'quarantined_unpaid_success', 'disputed')
           AND (w.close_seal_seq IS NULL OR a.state = 'disputed')",
        &[],
    );
    assert!(
        unresolved_plan
            .iter()
            .any(|p| p.contains("SEARCH a USING INDEX idx_attempts_state")),
        "unexpected unresolved_attempts plan: {unresolved_plan:?}"
    );
    assert!(
        !unresolved_plan.iter().any(|p| p.contains("MULTI-INDEX OR")),
        "unresolved_attempts regressed to MULTI-INDEX OR: {unresolved_plan:?}"
    );

    let cursor_plan = explain(
        "SELECT work_id FROM works WHERE 1=1
           AND updated_at_unix <= ?1 AND (updated_at_unix < ?2 OR work_id > ?3)
         ORDER BY updated_at_unix DESC, work_id ASC LIMIT ?4",
        &[&1700000000_i64, &1700000000_i64, &"w_5000", &201_i64],
    );
    assert!(
        cursor_plan
            .iter()
            .any(|p| p.contains("SEARCH works USING COVERING INDEX idx_works_updated")),
        "paginated list_works regressed from indexed seek: {cursor_plan:?}"
    );

    let needs_action_plan = explain(
        "SELECT work_id FROM works WHERE 1=1
           AND action_basis IN ('unresolved', 'admitted', 'after_not_executed', 'after_local_abort')
           AND (action_basis <> 'after_local_abort' OR local_abort_count >= ?1 OR attempt_count >= ?2)
         ORDER BY updated_at_unix DESC, work_id ASC LIMIT ?3",
        &[&3_i64, &3_i64, &51_i64],
    );
    assert!(
        needs_action_plan
            .iter()
            .any(|p| p.contains("SEARCH works USING INDEX idx_works_basis_page (action_basis=?)")),
        "unresolved_only list_works did not use single idx_works_basis_page probe: {needs_action_plan:?}"
    );
    assert!(
        !needs_action_plan.iter().any(|p| p.contains("SCAN works")),
        "unresolved_only list_works regressed to full table scan: {needs_action_plan:?}"
    );
    assert!(
        !needs_action_plan
            .iter()
            .any(|p| p.contains("MULTI-INDEX OR")),
        "unresolved_only list_works regressed to MULTI-INDEX OR: {needs_action_plan:?}"
    );

    let batch_states_plan = explain(
        "SELECT work_id, revision, state FROM attempts WHERE work_id IN (?1, ?2)",
        &[&"w1", &"w2"],
    );
    assert!(
        batch_states_plan
            .iter()
            .any(|p| p.contains("SEARCH attempts USING INDEX idx_attempts_work_id")),
        "batch attempt states regressed: {batch_states_plan:?}"
    );

    let disjoint_pending_plan = explain(
        "SELECT COUNT(*) FROM approvals a
         WHERE a.state = 'pending'
           AND a.expires_at_unix > ?1
           AND a.work_key <> ?2
           AND NOT EXISTS (SELECT 1 FROM works w WHERE w.work_key = a.work_key)
           AND NOT EXISTS (SELECT 1 FROM work_tombstones t WHERE t.work_key = a.work_key)",
        &[&1_700_000_000_i64, &""],
    );
    assert!(
        disjoint_pending_plan
            .iter()
            .any(|p| p.contains("SEARCH w USING COVERING INDEX")),
        "disjoint pending approvals count did not use covering index on works: {disjoint_pending_plan:?}"
    );
    assert!(
        disjoint_pending_plan
            .iter()
            .any(|p| p.contains("SEARCH t USING COVERING INDEX")),
        "disjoint pending approvals count did not use covering index on work_tombstones: {disjoint_pending_plan:?}"
    );
    assert!(
        !disjoint_pending_plan
            .iter()
            .any(|p| p.contains("SCAN works") || p.contains("SCAN work_tombstones")),
        "disjoint pending approvals count regressed to full table scan: {disjoint_pending_plan:?}"
    );
}

#[test]
fn preview_probe_tempo_timing_approval_total_cost_and_two_uid_check_custody() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt as _;

    let bin = env!("CARGO_BIN_EXE_spent-pay");
    let uid_hex = spent_pay::os::random_uuid_v4().unwrap();
    let base = std::path::PathBuf::from(format!(
        "/tmp/sp-r2-{}-{}",
        std::process::id(),
        &uid_hex[..8]
    ));
    let root = base.join("r");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let req_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "amount": "1000",
            "currency": spent_pay::rail::crypto::TEMPO_USDCE_ADDRESS,
            "recipient": "0x1111111111111111111111111111111111111111",
            "methodDetails": { "chainId": 4217, "feePayer": false }
        })
        .to_string()
        .as_bytes(),
    );
    let srv = std::thread::spawn(move || {
        for i in 0..3 {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                match sock.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req_buf.extend_from_slice(&tmp[..n]);
                        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let hdr = if i == 0 {
                format!(
                    "Payment id=\"c1\", realm=\"127.0.0.1\", method=\"tempo\", intent=\"charge\", expires=\"2020-01-01T00:00:00Z\", request=\"{req_b64}\""
                )
            } else {
                format!(
                    "Payment id=\"c2\", realm=\"127.0.0.1\", method=\"tempo\", intent=\"charge\", request=\"{req_b64}\""
                )
            };
            let resp = format!(
                "HTTP/1.1 402 Payment Required\r\nWWW-Authenticate: {hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Write);
        }
    });

    let alt_op_uid = if spent_pay::os::euid() == 1 { 2 } else { 1 };
    let write_cfg = |above: &str| {
        let cfg = format!(
            "[authority]\norigin = \"http://127.0.0.1:{port}\"\nrail = \"mpp_tempo_charge\"\nchain = \"eip155:4217\"\nasset = \"{}\"\nsigning_key_file = \"signing_key\"\noperator_uid = {alt_op_uid}\nallow_sender_fee = true\ntempo_gas_limit = 120000\ntempo_max_fee_per_gas = 1439999999\nrpc_urls = [\"http://127.0.0.1:{port}/r1\", \"http://127.0.0.1:{port}/r2\"]\nloopback_relay = \"http://127.0.0.1:{port}\"\n[routes.search]\nmethod = \"GET\"\npath = \"/s\"\nmax_amount = \"10000\"\nrecipients = [\"0x1111111111111111111111111111111111111111\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.search.approval]\nabove = \"{above}\"\nttl_secs = 300\n",
            spent_pay::rail::crypto::TEMPO_USDCE_ADDRESS
        );
        let tp = root.join("target.toml");
        std::fs::write(&tp, cfg).unwrap();
        std::fs::set_permissions(&tp, std::fs::Permissions::from_mode(0o600)).unwrap();
    };

    write_cfg("1050");
    let expired_out = std::process::Command::new(bin)
        .args([
            "--root",
            root.to_str().unwrap(),
            "preview",
            "search",
            "--probe",
        ])
        .output()
        .unwrap();
    assert_eq!(expired_out.status.code(), Some(3));
    let expired_json: serde_json::Value = serde_json::from_slice(&expired_out.stdout).unwrap();
    assert_eq!(expired_json["error"]["code"], "challenge_invalid");
    assert_eq!(expired_json["data"]["probe"]["matched"], false);

    let fee_gate_out = std::process::Command::new(bin)
        .args([
            "--root",
            root.to_str().unwrap(),
            "preview",
            "search",
            "--probe",
        ])
        .output()
        .unwrap();
    assert_eq!(fee_gate_out.status.code(), Some(0));
    let fee_gate_json: serde_json::Value = serde_json::from_slice(&fee_gate_out.stdout).unwrap();
    assert_eq!(fee_gate_json["data"]["probe"]["matched"], true);
    assert_eq!(
        fee_gate_json["data"]["probe"]["would_require_approval"],
        true
    );

    write_cfg("0");
    let zero_gate_out = std::process::Command::new(bin)
        .args([
            "--root",
            root.to_str().unwrap(),
            "preview",
            "search",
            "--probe",
        ])
        .output()
        .unwrap();
    assert_eq!(zero_gate_out.status.code(), Some(0));
    let zero_gate_json: serde_json::Value = serde_json::from_slice(&zero_gate_out.stdout).unwrap();
    assert_eq!(
        zero_gate_json["data"]["probe"]["would_require_approval"],
        true
    );
    srv.join().unwrap();

    if let Some(alt_gid) = (1..=1000_u32)
        .filter(|&g| g != spent_pay::os::egid())
        .find(|&g| {
            let p = base.join("gid_probe");
            let _ = std::fs::create_dir(&p);
            let ok = std::os::unix::fs::chown(&p, None, Some(g)).is_ok();
            let _ = std::fs::remove_dir(&p);
            ok
        })
    {
        let two_root = base.join("two_uid");
        std::fs::create_dir_all(&two_root).unwrap();
        let cfg = format!(
            "[authority]\norigin = \"https://api.example.com\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{BASE_USDC_ADDRESS}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"https://rpc1.example.com\", \"https://rpc2.example.com\"]\n[routes.search]\nmethod = \"GET\"\npath = \"/s\"\nmax_amount = \"1000\"\nrecipients = [\"0x1111111111111111111111111111111111111111\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n"
        );
        std::fs::write(two_root.join("target.toml"), cfg).unwrap();
        std::fs::set_permissions(
            two_root.join("target.toml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::fs::write(
            two_root.join("signing_key"),
            "0x4242424242424242424242424242424242424242424242424242424242424242\n",
        )
        .unwrap();
        std::fs::set_permissions(
            two_root.join("signing_key"),
            std::fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        std::os::unix::fs::chown(&two_root, None, Some(alt_gid)).unwrap();
        std::fs::set_permissions(&two_root, std::fs::Permissions::from_mode(0o710)).unwrap();

        let ok_chk = std::process::Command::new(bin)
            .args(["--root", two_root.to_str().unwrap(), "check"])
            .output()
            .unwrap();
        assert_eq!(ok_chk.status.code(), Some(0));

        let db = two_root.join("effects.sqlite3");
        std::fs::write(&db, b"dummy").unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        let bad_chk = std::process::Command::new(bin)
            .args(["--root", two_root.to_str().unwrap(), "check"])
            .output()
            .unwrap();
        assert_eq!(bad_chk.status.code(), Some(1));
        let bad_json: serde_json::Value = serde_json::from_slice(&bad_chk.stdout).unwrap();
        assert_eq!(bad_json["error"]["code"], "invalid_root");
        assert_eq!(bad_json["data"]["valid"], false);
        assert_eq!(bad_json["data"]["custody"]["credential_custody"], false);
    }

    let _ = std::fs::remove_dir_all(&base);
}
#[test]
fn ip_guard_special_use_v6_cred_bounds_ipc_fallback_and_tempo_modes() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use spent_pay::config::{read_target_config_from_dir, validate_static_credential_file};
    use spent_pay::daemon::inspect_custody_mode;
    use spent_pay::ip_guard::is_public_ipv6;
    use spent_pay::ipc::{IpcResponse, UNCERTAIN_DIRECTIVE, encode_reply_bounded};
    use spent_pay::rail::crypto::TEMPO_USDCE_ADDRESS;
    use spent_pay::rail::mpp_tempo::parse_mpp_tempo_challenge;
    use spent_pay::storage::AuthorityStore;
    use std::net::Ipv6Addr;
    use std::os::unix::fs::PermissionsExt as _;

    for blocked in [
        "2001::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "2001:2::1",
        "2001:2:0:ffff::1",
        "2001:10::1",
        "2001:1f::1",
        "2002:c000:0201::1",
        "3fff::1",
        "3fff:0fff:ffff::1",
    ] {
        let ip: Ipv6Addr = blocked.parse().unwrap();
        assert!(!is_public_ipv6(ip), "expected {blocked} to be blocked");
    }
    for allowed in ["2606:4700::1", "2001:4860:4860::8888", "3fff:1000::1"] {
        let ip: Ipv6Addr = allowed.parse().unwrap();
        assert!(is_public_ipv6(ip), "expected {allowed} to be public");
    }

    let uid_hex = spent_pay::os::random_uuid_v4().unwrap();
    let base = std::path::PathBuf::from(format!(
        "/tmp/sp-s3-u-{}-{}",
        std::process::id(),
        &uid_hex[..8]
    ));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&anchor).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_txt = format!(
        "[authority]\norigin = \"https://api.example.com\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{BASE_USDC_ADDRESS}\"\nsigning_key_file = \"signing_key\"\ncredential_file = \"api_key\"\nrpc_urls = [\"https://rpc1.example.com\", \"https://rpc2.example.com\"]\n[routes.search]\nmethod = \"GET\"\npath = \"/s\"\nmax_amount = \"1000\"\nrecipients = [\"0x1111111111111111111111111111111111111111\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n"
    );
    std::fs::write(root.join("target.toml"), &cfg_txt).unwrap();
    std::fs::set_permissions(
        root.join("target.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::write(
        root.join("signing_key"),
        "0x4242424242424242424242424242424242424242424242424242424242424242\n",
    )
    .unwrap();
    std::fs::set_permissions(
        root.join("signing_key"),
        std::fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    let rfd = spent_pay::os::open_dir_nofollow(&root).unwrap();
    let cfg = read_target_config_from_dir(&rfd).unwrap();

    for bad_cred in [b"abc\n".as_slice(), b"abcd\x07ef\n", b"abcd\x7fef\n"] {
        let _ = std::fs::remove_file(root.join("api_key"));
        std::fs::write(root.join("api_key"), bad_cred).unwrap();
        std::fs::set_permissions(root.join("api_key"), std::fs::Permissions::from_mode(0o400))
            .unwrap();
        assert!(
            validate_static_credential_file(&rfd, &cfg, None).is_err(),
            "expected bad credential to fail"
        );
    }
    let _ = std::fs::remove_file(root.join("api_key"));
    std::fs::write(root.join("api_key"), b"abcd\n").unwrap();
    std::fs::set_permissions(root.join("api_key"), std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(validate_static_credential_file(&rfd, &cfg, None).is_ok());

    let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
    let pd = cfg.policy_digest().unwrap();
    let canon = spent_pay::os::canonicalize_root_and_check_sockets(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o770)).unwrap();
    let report = inspect_custody_mode(&canon.path, None, Some("signing_key"), Some("api_key"));
    assert!(
        !report.duplicate_fence,
        "0770 root must fail duplicate_fence"
    );
    assert!(
        AuthorityStore::init(&canon.path, &cfg, &signer, &pd, Some(&anchor)).is_err(),
        "0770 root must fail AuthorityStore::init"
    );
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        AuthorityStore::init(&canon.path, &cfg, &signer, &pd, Some(&anchor)).is_err(),
        "0755 root must fail AuthorityStore::init"
    );
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let big_resp = IpcResponse::uncertain(
        "outcome_unknown",
        "x".repeat(400),
        Some(serde_json::json!({
            "work_key": "wk-oversize",
            "blob": "y".repeat(5000),
        })),
    );
    let tier2 = encode_reply_bounded(&big_resp, 600);
    let tier2_val: serde_json::Value = serde_json::from_slice(&tier2).unwrap();
    assert_eq!(tier2_val["exit_code"], 4);
    assert!(
        tier2_val["error"]["message"]
            .as_str()
            .unwrap()
            .contains(UNCERTAIN_DIRECTIVE),
        "tier2 missing directive: {tier2_val}"
    );
    let tier3 = encode_reply_bounded(&big_resp, 80);
    let tier3_val: serde_json::Value = serde_json::from_slice(&tier3).unwrap();
    assert_eq!(tier3_val["exit_code"], 4);
    assert!(
        tier3_val["error"]["message"]
            .as_str()
            .unwrap()
            .contains(UNCERTAIN_DIRECTIVE),
        "tier3 missing directive: {tier3_val}"
    );

    let rec = spent_pay::rail::crypto::parse_evm_address_strict_eip55(
        "0x1111111111111111111111111111111111111111",
    )
    .unwrap();
    let cur = spent_pay::rail::crypto::parse_evm_address_strict_eip55(TEMPO_USDCE_ADDRESS).unwrap();
    let make_hdr = |md: serde_json::Value| {
        let req = serde_json::json!({
            "amount": "1000",
            "currency": TEMPO_USDCE_ADDRESS,
            "recipient": "0x1111111111111111111111111111111111111111",
            "methodDetails": md,
        });
        let b64 = URL_SAFE_NO_PAD.encode(req.to_string().as_bytes());
        vec![(
            "www-authenticate".to_owned(),
            format!(
                "Payment id=\"m1\", realm=\"api.example.com\", method=\"tempo\", intent=\"charge\", request=\"{b64}\""
            ),
        )]
    };
    let push_only = make_hdr(serde_json::json!({
        "chainId": 4217,
        "feePayer": true,
        "supportedModes": ["push"]
    }));
    assert!(parse_mpp_tempo_challenge(&push_only, 4217, cur, &[rec], false).is_err());

    let push_and_pull = make_hdr(serde_json::json!({
        "chainId": 4217,
        "feePayer": true,
        "supportedModes": ["push", "pull"]
    }));
    assert!(parse_mpp_tempo_challenge(&push_and_pull, 4217, cur, &[rec], false).is_ok());

    let null_modes = make_hdr(serde_json::json!({
        "chainId": 4217,
        "feePayer": true,
        "supportedModes": null
    }));
    assert!(parse_mpp_tempo_challenge(&null_modes, 4217, cur, &[rec], false).is_ok());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn offline_keygen_custody_exclusivity_concurrency_and_cli_contract() {
    use spent_pay::cli::parse_keygen_args;
    use spent_pay::config::{
        KeygenError, generate_signing_key_file, load_signer, read_target_config_from_dir,
    };
    use spent_pay::os::{euid, open_dir_nofollow};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::sync::{Arc, Barrier};

    let uid_hex = spent_pay::os::random_uuid_v4().unwrap();
    let base = std::path::PathBuf::from(format!(
        "/tmp/sp-kg-{}-{}",
        std::process::id(),
        &uid_hex[..8]
    ));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();

    for (name, mode) in [("d700", 0o700), ("d710", 0o710), ("d711", 0o711)] {
        let dir = base.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        let kp = dir.join("signing_key");
        let info = generate_signing_key_file(&kp)
            .unwrap_or_else(|e| panic!("expected mode {mode:o} accepted: {e:?}"));
        let meta = std::fs::symlink_metadata(&kp).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.uid(), euid());
        assert_eq!(meta.mode() & 0o7777, 0o400);
        assert_eq!(meta.nlink(), 1);
        let contents = std::fs::read_to_string(&kp).unwrap();
        assert_eq!(contents.len(), 67);
        assert!(contents.starts_with("0x"));
        assert!(contents.ends_with('\n'));
        assert!(
            contents[2..66]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );

        let toml = format!(
            "[authority]\norigin = \"https://api.example.com\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{BASE_USDC_ADDRESS}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"https://rpc1.example.com\", \"https://rpc2.example.com\"]\n[routes.search]\nmethod = \"GET\"\npath = \"/s\"\nmax_amount = \"1000\"\nrecipients = [\"0x1111111111111111111111111111111111111111\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n"
        );
        std::fs::write(dir.join("target.toml"), toml).unwrap();
        std::fs::set_permissions(
            dir.join("target.toml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let root_fd = open_dir_nofollow(&dir).unwrap();
        let cfg = read_target_config_from_dir(&root_fd).unwrap();
        let loaded = load_signer(&root_fd, &cfg).unwrap();
        assert_eq!(loaded.payer_eip55, info.payer_address);
        assert_eq!(loaded.key_fingerprint, info.key_fingerprint);
    }

    let k1 = generate_signing_key_file(&base.join("d700/k1")).unwrap();
    let k2 = generate_signing_key_file(&base.join("d700/k2")).unwrap();
    assert_ne!(k1.payer_address, k2.payer_address);
    assert_ne!(k1.key_fingerprint, k2.key_fingerprint);

    let orig_k1 = std::fs::read(&k1.path).unwrap();
    assert!(matches!(
        generate_signing_key_file(&k1.path),
        Err(KeygenError::InvalidInput(m)) if m.contains("refusing to overwrite")
    ));
    assert_eq!(std::fs::read(&k1.path).unwrap(), orig_k1);

    let dangling_target = base.join("d700/never_created");
    let dangling_link = base.join("d700/dangling_link");
    symlink(&dangling_target, &dangling_link).unwrap();
    assert!(matches!(
        generate_signing_key_file(&dangling_link),
        Err(KeygenError::InvalidInput(m)) if m.contains("refusing to overwrite")
    ));
    assert!(!dangling_target.exists());

    for (name, mode) in [("d770", 0o770), ("d755", 0o755), ("d777", 0o777)] {
        let dir = base.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(matches!(
            generate_signing_key_file(&dir.join("k")),
            Err(KeygenError::InvalidInput(_))
        ));
        assert!(!dir.join("k").exists());
    }
    assert!(matches!(
        generate_signing_key_file(std::path::Path::new("/tmp/sp-kg-forbidden-root-key")),
        Err(KeygenError::InvalidInput(_))
    ));
    assert!(matches!(
        generate_signing_key_file(std::path::Path::new(
            "/private/tmp/sp-kg-forbidden-priv-key"
        )),
        Err(KeygenError::InvalidInput(_))
    ));

    let parent_link = base.join("parent_link");
    symlink(base.join("d700"), &parent_link).unwrap();
    assert!(matches!(
        generate_signing_key_file(&parent_link.join("via_link")),
        Err(KeygenError::InvalidInput(_))
    ));

    for bad_path in [
        base.join("d700/."),
        base.join("d700/.."),
        std::path::PathBuf::from(format!("{}/d700/", base.display())),
        base.join("missing_parent/k"),
    ] {
        assert!(
            matches!(
                generate_signing_key_file(&bad_path),
                Err(KeygenError::InvalidInput(_))
            ),
            "expected bad path rejected: {}",
            bad_path.display()
        );
    }

    let trunc_dir = base.join("trunc_root");
    std::fs::create_dir_all(&trunc_dir).unwrap();
    std::fs::set_permissions(&trunc_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(trunc_dir.join("signing_key"), "0x1234\n").unwrap();
    std::fs::set_permissions(
        trunc_dir.join("signing_key"),
        std::fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    std::fs::copy(base.join("d700/target.toml"), trunc_dir.join("target.toml")).unwrap();
    std::fs::set_permissions(
        trunc_dir.join("target.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let trunc_fd = open_dir_nofollow(&trunc_dir).unwrap();
    let trunc_cfg = read_target_config_from_dir(&trunc_fd).unwrap();
    assert!(load_signer(&trunc_fd, &trunc_cfg).is_err());

    let race_path = Arc::new(base.join("d700/race_key"));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = Arc::clone(&race_path);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            generate_signing_key_file(&p)
        }));
    }
    let mut wins = Vec::new();
    let mut losses = 0_usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(info) => wins.push(info),
            Err(KeygenError::InvalidInput(m)) if m.contains("refusing to overwrite") => losses += 1,
            Err(other) => panic!("unexpected race error: {other:?}"),
        }
    }
    assert_eq!(wins.len(), 1);
    assert_eq!(losses, 7);
    let race_contents = std::fs::read_to_string(&*race_path).unwrap();
    assert_eq!(race_contents.len(), 67);

    let s = |arr: &[&str]| arr.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
    assert!(parse_keygen_args(&s(&["--out", "key"])).is_ok());
    assert!(parse_keygen_args(&s(&["--out=key"])).is_ok());
    assert!(parse_keygen_args(&s(&["--out", "./-key"])).is_ok());
    assert!(parse_keygen_args(&s(&["--out=./-key"])).is_ok());
    for bad in [
        &[][..],
        &["--out"],
        &["--out="],
        &["--out", "-"],
        &["--out=-"],
        &["--out", "a", "--out", "b"],
        &["--out", "a", "extra"],
        &["--", "--out", "a"],
        &["--unknown", "a"],
    ] {
        assert!(
            parse_keygen_args(&s(bad)).is_err(),
            "expected rejected keygen args: {bad:?}"
        );
    }

    let bin = env!("CARGO_BIN_EXE_spent-pay");
    let help = std::process::Command::new(bin)
        .args(["keygen", "--help"])
        .env_remove("SPENT_PAY_ROOT")
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("keygen --out"));

    let root_reject = std::process::Command::new(bin)
        .args(["--root", base.to_str().unwrap(), "keygen", "--out", "k"])
        .output()
        .unwrap();
    assert_eq!(root_reject.status.code(), Some(1));
    let rj: serde_json::Value = serde_json::from_slice(&root_reject.stdout).unwrap();
    assert_eq!(rj["error"]["code"], "invalid_arguments");

    let cli_root = base.join("cli_root");
    std::fs::create_dir_all(&cli_root).unwrap();
    std::fs::set_permissions(&cli_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::copy(base.join("d700/target.toml"), cli_root.join("target.toml")).unwrap();
    std::fs::set_permissions(
        cli_root.join("target.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let cli_key = cli_root.join("signing_key");
    let kg_out = std::process::Command::new(bin)
        .args(["keygen", "--out", cli_key.to_str().unwrap()])
        .env("SPENT_PAY_ROOT", "/nonexistent/ignored/root")
        .output()
        .unwrap();
    assert_eq!(
        kg_out.status.code(),
        Some(0),
        "keygen CLI failed: {}",
        String::from_utf8_lossy(&kg_out.stdout)
    );
    let stdout_s = String::from_utf8_lossy(&kg_out.stdout);
    let stderr_s = String::from_utf8_lossy(&kg_out.stderr);
    let secret_hex = std::fs::read_to_string(&cli_key).unwrap();
    let raw_64 = secret_hex.trim().strip_prefix("0x").unwrap();
    for chunk in [
        raw_64,
        &raw_64[..16],
        &raw_64[16..32],
        &raw_64[32..48],
        &raw_64[48..64],
    ] {
        assert!(!stdout_s.contains(chunk), "secret leaked to stdout");
        assert!(!stderr_s.contains(chunk), "secret leaked to stderr");
    }
    let kg_json: serde_json::Value = serde_json::from_str(&stdout_s).unwrap();
    assert_eq!(kg_json["contract_version"], 1);
    assert_eq!(kg_json["exit_code"], 0);
    assert_eq!(kg_json["next"], "done");
    assert_eq!(kg_json["data"]["mode"], "0400");
    assert_eq!(kg_json["data"]["backup_required"], true);
    let payer_addr = kg_json["data"]["payer_address"].as_str().unwrap();

    let chk_out = std::process::Command::new(bin)
        .args(["--root", cli_root.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(chk_out.status.code(), Some(0));
    let chk_json: serde_json::Value = serde_json::from_slice(&chk_out.stdout).unwrap();
    assert_eq!(chk_json["data"]["valid"], true);
    assert_eq!(chk_json["data"]["payer_address"], payer_addr);
    assert_eq!(chk_json["data"]["funding"]["payer_address"], payer_addr);

    let dash_out = std::process::Command::new(bin)
        .current_dir(&cli_root)
        .args(["keygen", "--out=./-dashkey"])
        .env_remove("SPENT_PAY_ROOT")
        .output()
        .unwrap();
    assert_eq!(dash_out.status.code(), Some(0));
    assert!(cli_root.join("-dashkey").exists());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn uncertain_directive_punctuation_separator_in_normal_and_bounded_replies() {
    use spent_pay::ipc::{IpcResponse, UNCERTAIN_DIRECTIVE, encode_reply_bounded};

    let no_period = IpcResponse::uncertain(
        "rpc_quorum_failed",
        "RPC returned block 257 for requested height 129",
        None,
    );
    let msg1 = &no_period.error.as_ref().unwrap().message;
    assert_eq!(
        msg1,
        &format!("RPC returned block 257 for requested height 129. {UNCERTAIN_DIRECTIVE}")
    );

    let with_period = IpcResponse::uncertain("rpc_quorum_failed", "RPC quorum failed.", None);
    let msg2 = &with_period.error.as_ref().unwrap().message;
    assert_eq!(msg2, &format!("RPC quorum failed. {UNCERTAIN_DIRECTIVE}"));
    assert!(!msg2.contains(".. "));

    let empty = IpcResponse::uncertain("outcome_unknown", "", None);
    assert_eq!(&empty.error.as_ref().unwrap().message, UNCERTAIN_DIRECTIVE);

    let big = IpcResponse::uncertain(
        "outcome_unknown",
        "RPC returned truncated error without period",
        Some(serde_json::json!({
            "work_key": "wk-punct",
            "blob": "x".repeat(4000)
        })),
    );
    let tier2 = encode_reply_bounded(&big, 512);
    let tier2_val: serde_json::Value = serde_json::from_slice(&tier2).unwrap();
    let t2_msg = tier2_val["error"]["message"].as_str().unwrap();
    assert!(t2_msg.contains(UNCERTAIN_DIRECTIVE));
    assert!(t2_msg.contains(". Payment or execution"));
}

#[test]
fn eip55_uppercase_x402_transfer_method_tempo_auth_rpc_uri_and_tls_gate_order() {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use spent_pay::config::{TargetConfig, validate_static_credential_file};
    use spent_pay::ip_guard::{DestinationPolicy, is_public_ipv4, parse_loopback_socket_addr};
    use spent_pay::os::{open_dir_nofollow, random_uuid_v4};
    use spent_pay::rail::crypto::{
        BASE_USDC_ADDRESS, TEMPO_USDCE_ADDRESS, parse_evm_address_strict_eip55, to_eip55,
    };
    use spent_pay::rail::mpp_tempo::parse_mpp_tempo_challenge;
    use spent_pay::rail::x402_base::parse_x402_base_challenge;
    use spent_pay::transport::{
        HttpRequestSpec, SharedHttpTransport, TransportFault, TransportResult,
    };
    use std::io::Write as _;
    use std::net::{Ipv4Addr, TcpListener};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // 1. Canonical uppercase-only EIP-55 addresses round-trip cleanly; non-canonical uppercase rejected.
    for tail in [0x0au8, 0x0c, 0x0e, 0x0f] {
        let mut raw = [0u8; 20];
        raw[19] = tail;
        let canon = to_eip55(raw);
        assert_eq!(parse_evm_address_strict_eip55(&canon).unwrap(), raw);
    }
    assert!(parse_evm_address_strict_eip55("0x000000000000000000000000000000000000000B").is_err());

    // 2. Zero-address recipient, 3 RPC URLs, trailing-dot duplicate host, userinfo, and ineffective approval.above rejected.
    let base_cfg = |rpcs: &str, rec: &str, extra: &str| {
        format!(
            "[authority]\norigin = \"https://api.example.com\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{BASE_USDC_ADDRESS}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [{rpcs}]\n[routes.pay]\nmethod = \"GET\"\npath = \"/v1/q\"\nmax_amount = \"1000\"\nrecipients = [\"{rec}\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n{extra}"
        )
    };
    assert!(
        TargetConfig::parse_str(&base_cfg(
            "\"https://rpc1.example.com\", \"https://rpc2.example.com\"",
            "0x0000000000000000000000000000000000000000",
            ""
        ))
        .is_err()
    );
    assert!(
        TargetConfig::parse_str(&base_cfg(
            "\"https://rpc1.example.com\", \"https://rpc2.example.com\", \"https://rpc3.example.com\"",
            "0x1111111111111111111111111111111111111111",
            ""
        ))
        .is_err()
    );
    assert!(
        TargetConfig::parse_str(&base_cfg(
            "\"https://rpc.example.com\", \"https://rpc.example.com.\"",
            "0x1111111111111111111111111111111111111111",
            ""
        ))
        .is_err()
    );
    assert!(
        TargetConfig::parse_str(&base_cfg(
            "\"https://a@rpc1.example.com\", \"https://b@rpc2.example.com\"",
            "0x1111111111111111111111111111111111111111",
            ""
        ))
        .is_err()
    );
    assert!(
        TargetConfig::parse_str(&base_cfg(
            "\"https://rpc1.example.com\", \"https://rpc2.example.com\"",
            "0x1111111111111111111111111111111111111111",
            "[routes.pay.approval]\nabove = \"1000\"\nttl_secs = 300\n"
        ))
        .is_err()
    );
    assert_eq!(
        parse_loopback_socket_addr("http://127.0.0.1:8545?apikey=secret")
            .unwrap()
            .port(),
        8545
    );
    assert!(!is_public_ipv4(Ipv4Addr::new(192, 88, 99, 1)));

    // 3. Base x402 extra.assetTransferMethod allowlist (absent or "eip3009" only; permit2 skipped).
    let usdc = parse_evm_address_strict_eip55(BASE_USDC_ADDRESS).unwrap();
    let rec = parse_evm_address_strict_eip55("0x1111111111111111111111111111111111111111").unwrap();
    let mk_opt = |method_extra: serde_json::Value| {
        let mut extra = serde_json::json!({ "name": "USD Coin", "version": "2" });
        if !method_extra.is_null() {
            extra["assetTransferMethod"] = method_extra;
        }
        serde_json::json!({
            "scheme": "exact",
            "network": "eip155:8453",
            "asset": BASE_USDC_ADDRESS,
            "payTo": "0x1111111111111111111111111111111111111111",
            "amount": "5000",
            "maxTimeoutSeconds": 60,
            "extra": extra
        })
    };
    let permit2_only = STANDARD.encode(
        serde_json::json!({ "x402Version": 2, "accepts": [mk_opt(serde_json::json!("permit2"))] })
            .to_string(),
    );
    assert!(
        parse_x402_base_challenge(
            &[("payment-required".into(), permit2_only)],
            "eip155:8453",
            usdc,
            &[rec],
            "USD Coin",
            "2",
        )
        .is_err()
    );
    let dual = STANDARD.encode(
        serde_json::json!({
            "x402Version": 2,
            "accepts": [mk_opt(serde_json::json!("permit2")), mk_opt(serde_json::json!("eip3009"))]
        })
        .to_string(),
    );
    let dual_ok = parse_x402_base_challenge(
        &[("payment-required".into(), dual)],
        "eip155:8453",
        usdc,
        &[rec],
        "USD Coin",
        "2",
    )
    .unwrap();
    assert_eq!(dual_ok.amount, 5000);

    // 4. Tempo WWW-Authenticate rejects duplicate keys, empty keys, and missing post-quote delimiters.
    let usdce = parse_evm_address_strict_eip55(TEMPO_USDCE_ADDRESS).unwrap();
    let req_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "amount": "5000",
            "currency": TEMPO_USDCE_ADDRESS,
            "recipient": "0x1111111111111111111111111111111111111111",
            "methodDetails": { "chainId": 4217, "feePayer": true }
        })
        .to_string(),
    );
    for bad_hdr in [
        format!(
            "Payment id=\"1\", realm=\"a\", realm=\"b\", method=\"tempo\", intent=\"charge\", request=\"{req_b64}\""
        ),
        format!(
            "Payment =junk, id=\"1\", realm=\"a\", method=\"tempo\", intent=\"charge\", request=\"{req_b64}\""
        ),
        format!(
            "Payment id=\"1\", realm=\"a\"method=\"tempo\", intent=\"charge\", request=\"{req_b64}\""
        ),
        format!(
            "Payment id=\"1\", realm=\"a\" method=\"tempo\", intent=\"charge\", request=\"{req_b64}\""
        ),
    ] {
        assert!(
            parse_mpp_tempo_challenge(
                &[("www-authenticate".into(), bad_hdr)],
                4217,
                usdce,
                &[rec],
                false,
            )
            .is_err()
        );
    }
    let bws_hdr = format!(
        "Basic realm = \"merchant\", Payment id = \"1\", realm = \"a\", method = \"tempo\", intent = \"charge\", request = \"{req_b64}\""
    );
    let bws_ok = parse_mpp_tempo_challenge(
        &[("www-authenticate".into(), bws_hdr)],
        4217,
        usdce,
        &[rec],
        false,
    )
    .unwrap();
    assert_eq!(bws_ok.amount, 5000);
    assert!(
        parse_mpp_tempo_challenge(
            &[(
                "www-authenticate".into(),
                format!(
                    "Payment  = \"junk\", id = \"1\", method = \"tempo\", intent = \"charge\", request = \"{req_b64}\""
                )
            )],
            4217,
            usdce,
            &[rec],
            false,
        )
        .is_err()
    );

    // 5. Non-ASCII credential_file rejected at config validation time.
    let id = random_uuid_v4().unwrap();
    let dir = std::path::PathBuf::from(format!("/tmp/spay-nonascii-{}", &id[..8]));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(dir.join("api_key"), "secret_caf\u{00e9}\n").unwrap();
    std::fs::set_permissions(dir.join("api_key"), std::fs::Permissions::from_mode(0o400)).unwrap();
    let cred_cfg = TargetConfig::parse_str(&format!(
        "[authority]\norigin = \"https://api.example.com\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{BASE_USDC_ADDRESS}\"\nsigning_key_file = \"signing_key\"\ncredential_file = \"api_key\"\nrpc_urls = [\"https://rpc1.example.com\", \"https://rpc2.example.com\"]\n[routes.pay]\nmethod = \"GET\"\npath = \"/v1/q\"\nmax_amount = \"1000\"\nrecipients = [\"0x1111111111111111111111111111111111111111\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n"
    ))
    .unwrap();
    let rfd = open_dir_nofollow(&dir).unwrap();
    assert!(validate_static_credential_file(&rfd, &cred_cfg, None).is_err());
    let _ = std::fs::remove_dir_all(&dir);

    // 6. Post-TLS gate does NOT run before TLS handshake completes (bad TLS server fails TlsFailure with gate_called == false).
    let tls_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_addr = tls_l.local_addr().unwrap();
    let tls_srv = std::thread::spawn(move || {
        use std::io::Read as _;
        if let Ok((mut s, _)) = tls_l.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            let _ = s.flush();
            let _ = s.shutdown(std::net::Shutdown::Write);
            while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
        }
    });
    let gate_called = Arc::new(AtomicBool::new(false));
    let gate_called_c = Arc::clone(&gate_called);
    let tr = SharedHttpTransport::new(&DestinationPolicy::LoopbackRelay(tls_addr), 2_000);
    let base_url = format!("https://{tls_addr}");
    let spec = HttpRequestSpec {
        method: "GET",
        base_url: &base_url,
        resolved_path: "/v1/q",
        headers: vec![],
        body: None,
        static_auth: None,
        timeout_ms: 2_000,
    };
    let (res, _) = tr.execute_single_send_gated(
        &spec,
        Some(Box::new(move || {
            gate_called_c.store(true, Ordering::Release);
            Ok(())
        })),
    );
    tls_srv.join().unwrap();
    assert!(
        matches!(res, TransportResult::LocalAbort(TransportFault::TlsFailure)),
        "expected TlsFailure, got {res:?}"
    );
    assert!(
        !gate_called.load(Ordering::Acquire),
        "pre-wire gate must execute strictly after TLS handshake succeeds"
    );

    // 7. Invalid explicit URI ports rejected; uppercase HTTP loopback scheme matches rpc_destination_policy.
    for bad_origin in [
        "https://api.example.com:99999",
        "https://api.example.com:0",
        "https://api.example.com:",
        "https://api.example.com:abc",
    ] {
        let toml = format!(
            "[authority]\norigin = \"{bad_origin}\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{BASE_USDC_ADDRESS}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"https://rpc1.example.com\", \"https://rpc2.example.com\"]\n[routes.pay]\nmethod = \"GET\"\npath = \"/v1/q\"\nmax_amount = \"1000\"\nrecipients = [\"0x1111111111111111111111111111111111111111\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n"
        );
        assert!(
            TargetConfig::parse_str(&toml).is_err(),
            "bad explicit port must be rejected: {bad_origin}"
        );
    }
    let upper_rpc_cfg = TargetConfig::parse_str(&format!(
        "[authority]\norigin = \"HTTP://127.0.0.1:8080\"\nloopback_relay = \"HTTP://127.0.0.1:8080\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{BASE_USDC_ADDRESS}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"HTTP://127.0.0.1:8545\", \"HTTP://127.0.0.1:8546\"]\n[routes.pay]\nmethod = \"GET\"\npath = \"/v1/q\"\nmax_amount = \"1000\"\nrecipients = [\"0x1111111111111111111111111111111111111111\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n"
    ))
    .unwrap();
    match upper_rpc_cfg.rpc_destination_policy().unwrap() {
        DestinationPolicy::LoopbackAllowlist(addrs) => assert_eq!(addrs.len(), 2),
        other => panic!("expected LoopbackAllowlist for uppercase HTTP RPCs, got {other:?}"),
    }

    // 8. Non-opening fchmodat_regular_if_needed tightens regular 0644 -> 0600 and rejects symlinks & hardlinks.
    use std::os::unix::fs::MetadataExt as _;
    let sid_id = random_uuid_v4().unwrap();
    let sid_dir = std::path::PathBuf::from(format!("/tmp/spay-sidecar-{}", &sid_id[..8]));
    std::fs::create_dir_all(&sid_dir).unwrap();
    std::fs::set_permissions(&sid_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let reg = sid_dir.join("effects.sqlite3-wal");
    std::fs::write(&reg, b"wal").unwrap();
    std::fs::set_permissions(&reg, std::fs::Permissions::from_mode(0o644)).unwrap();
    let dfd = open_dir_nofollow(&sid_dir).unwrap();
    spent_pay::os::fchmodat_regular_if_needed(
        &dfd,
        std::ffi::OsStr::new("effects.sqlite3-wal"),
        0o600,
    )
    .unwrap();
    assert_eq!(
        std::fs::symlink_metadata(&reg).unwrap().mode() & 0o7777,
        0o600
    );
    let hl = sid_dir.join("hardlink_copy");
    std::fs::hard_link(&reg, &hl).unwrap();
    assert!(
        spent_pay::os::fchmodat_regular_if_needed(
            &dfd,
            std::ffi::OsStr::new("effects.sqlite3-wal"),
            0o600,
        )
        .is_err(),
        "hardlinked sidecar must be rejected"
    );
    let _ = std::fs::remove_file(&hl);
    let sym = sid_dir.join("effects.sqlite3-shm");
    std::os::unix::fs::symlink(&reg, &sym).unwrap();
    assert!(
        spent_pay::os::fchmodat_regular_if_needed(
            &dfd,
            std::ffi::OsStr::new("effects.sqlite3-shm"),
            0o600,
        )
        .is_err(),
        "symlink sidecar must be rejected"
    );
    let _ = std::fs::remove_dir_all(&sid_dir);

    // 9. Ticket-keyed record_restriction and pre-wire continuation reservation cleanup.
    let mut tg = spent_pay::traffic::TrafficGateState::from_persisted(
        spent_pay::traffic::Breaker::new(),
        0,
        None,
        5_000,
        1_700_000_000,
        10_000,
    );
    tg.continuation_reservation = Some((42, 10_000));
    tg.record_restriction(
        &spent_pay::traffic::RestrictionObservation {
            not_before_unix: 1_700_000_001,
            reason: "http_429".into(),
        },
        1_700_000_000,
        10_000,
        41,
    );
    assert_eq!(
        tg.continuation_reservation,
        Some((42, 10_000)),
        "older delayed start_seq must NOT clear a newer probe's continuation reservation"
    );
    tg.record_restriction(
        &spent_pay::traffic::RestrictionObservation {
            not_before_unix: 1_700_000_001,
            reason: "http_429".into(),
        },
        1_700_000_000,
        10_000,
        42,
    );
    assert!(tg.continuation_reservation.is_none());
    let defer = tg.check_dispatch_deferral(false, 1_700_000_002, 12_000);
    assert!(
        matches!(defer, Some((_, ref r)) if r == "min_spacing"),
        "5s min_spacing floor must survive shorter 1s restriction: {defer:?}"
    );
    let mut tg2 = spent_pay::traffic::TrafficGateState::from_persisted(
        spent_pay::traffic::Breaker::new(),
        0,
        None,
        5_000,
        1_700_000_000,
        10_000,
    );
    tg2.continuation_reservation = Some((99, 10_000));
    tg2.clear_continuation_reservation(99, false);
    assert!(tg2.continuation_reservation.is_none());
    assert!(
        tg2.check_dispatch_deferral(false, 1_700_000_000, 10_500)
            .is_none(),
        "pre-wire abort must not charge unearned min_spacing_ms"
    );

    // 10. Strict RFC 9110 IMF-fixdate weekday and field-width validation.
    assert!(spent_pay::traffic::parse_imf_fixdate("Tue, 31 Dec 2030 23:59:59 GMT").is_some());
    for bad_date in [
        "garbage 31 Dec 2030 23:59:59 GMT",
        "Tue 31 Dec 2030 23:59:59 GMT",
        "Tue, 1 Dec 2030 23:59:59 GMT",
        "Tue, 31 Dec 230 23:59:59 GMT",
        "Tue, 31 Dec 2030 1:59:59 GMT",
        "Tue, 31 Dec 2030 23:5:59 GMT",
        "Tue, 31 Dec 2030 23:59:5 GMT",
    ] {
        assert!(
            spent_pay::traffic::parse_imf_fixdate(bad_date).is_none(),
            "malformed IMF-fixdate must be rejected: {bad_date}"
        );
    }

    // 11. Trailing-dot hosts and malformed bracketed IPv6 literals rejected; canonical IPv6 duplicates caught.
    for (origin, rpc1, rpc2) in [
        (
            "https://api.example.com.",
            "https://rpc1.example.com",
            "https://rpc2.example.com",
        ),
        (
            "https://api.example.com",
            "https://rpc1.example.com.",
            "https://rpc2.example.com",
        ),
        (
            "https://[1:2:3]:443",
            "https://rpc1.example.com",
            "https://rpc2.example.com",
        ),
        (
            "https://api.example.com",
            "https://[1:2:3]:443",
            "https://rpc2.example.com",
        ),
        (
            "https://api.example.com",
            "https://[2001:db8::1]:443",
            "https://[2001:0db8:0000::1]:8443",
        ),
    ] {
        let toml = format!(
            "[authority]\norigin = \"{origin}\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{BASE_USDC_ADDRESS}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"{rpc1}\", \"{rpc2}\"]\n[routes.pay]\nmethod = \"GET\"\npath = \"/v1/q\"\nmax_amount = \"1000\"\nrecipients = [\"0x1111111111111111111111111111111111111111\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n"
        );
        assert!(
            TargetConfig::parse_str(&toml).is_err(),
            "trailing-dot, malformed IPv6, or duplicate IPv6 host must be rejected: {origin} {rpc1} {rpc2}"
        );
    }
    let valid_v6_toml = format!(
        "[authority]\norigin = \"https://[2001:db8::9]:443\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{BASE_USDC_ADDRESS}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"https://[2001:db8::1]:443\", \"https://[2001:db8::2]:443\"]\n[routes.pay]\nmethod = \"GET\"\npath = \"/v1/q\"\nmax_amount = \"1000\"\nrecipients = [\"0x1111111111111111111111111111111111111111\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n"
    );
    assert!(TargetConfig::parse_str(&valid_v6_toml).is_ok());
}

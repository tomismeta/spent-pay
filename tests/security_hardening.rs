mod common;

use common::{
    BlindWireMerchant, MerchantMode, MockRpcServer, SettledWireTx, TEST_ALT_RECIPIENT,
    TEST_RECIPIENT, TestAuthority, test_agent_uid,
};
use spent_pay::ipc::{AdminRequest, AgentRequest};
use spent_pay::os::{euid, now_unix_secs};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Barrier};
use std::thread;

#[test]
fn unexpected_unpaid_2xx_post_and_static_cred_drop_quarantine() {
    let merchant = BlindWireMerchant::start(false, 5000);
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "salt");
    let rpc2 = MockRpcServer::start(100, now - 100, "salt");
    let auth = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        Some("TOP_SECRET_API_KEY_999"),
        None,
        Some(100_000),
        Some(10),
    );
    let uid = euid();

    merchant.set_mode(MerchantMode::UnexpectedUnpaid200);
    let r = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-unpaid-2xx".into(),
            params_json: r#"{"body":{"q":"x"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r.exit_code, 4);
    assert_eq!(r.error_code(), Some("unexpected_unpaid_success"));
    assert_eq!(merchant.paid_count(), 0);
    let att_ref = r.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let ne = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att_ref.clone(),
            reason: "try bypass".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(ne.exit_code, 3);

    let rep = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveReplace {
            attempt_ref: att_ref.clone(),
            params_json: r#"{"body":{"q":"x2"}}"#.into(),
            max_amount: None,
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep.exit_code, 3);

    let cls = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveClose {
            attempt_ref: att_ref,
            reason: "quarantined and closed".into(),
            confirm: true,
        },
    );
    assert_eq!(cls.exit_code, 0);

    merchant.set_mode(MerchantMode::DropUnpaid);
    let drop_res = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-static-drop".into(),
            params_json: r#"{"body":{"q":"y"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(drop_res.exit_code, 4);
    assert_eq!(drop_res.error_code(), Some("unexpected_unpaid_success"));
    assert_eq!(merchant.paid_count(), 0);
}

#[test]
fn redirect_second_402_tempo_500_and_secret_echo_redaction() {
    let merchant = BlindWireMerchant::start(true, 2000);
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "tempo");
    let rpc2 = MockRpcServer::start(100, now - 100, "tempo");
    let auth = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        Some("SUPER_SECRET_CRED_XYZ"),
        None,
        Some(100_000),
        Some(10),
    );
    let uid = euid();

    merchant.set_mode(MerchantMode::Http302Redirect);
    let r_redir = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "get_quote".into(),
            work_key: "wk-redir".into(),
            params_json: "{}".into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r_redir.exit_code, 3);
    assert_eq!(merchant.paid_count(), 0);

    merchant.set_mode(MerchantMode::Tempo500FreshChallengeAfterPaid);
    let r500 = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-tempo-500".into(),
            params_json: r#"{"body":{"q":"z"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r500.exit_code, 4);
    assert_eq!(r500.error_code(), Some("outcome_unknown"));
    assert_eq!(merchant.paid_count(), 1);

    let r500_retry = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-tempo-500".into(),
            params_json: r#"{"body":{"q":"z"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r500_retry.exit_code, 4);
    assert_eq!(r500_retry.data.as_ref().unwrap()["replayed"], true);
    assert_eq!(merchant.paid_count(), 1);

    merchant.set_mode(MerchantMode::SecretEcho200("SUPER_SECRET_CRED_XYZ".into()));
    let r_echo = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-secret-echo".into(),
            params_json: r#"{"body":{"q":"s"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r_echo.exit_code, 4);
    let dumped = serde_json::to_string(&r_echo).unwrap();
    assert!(!dumped.contains("SUPER_SECRET_CRED_XYZ"));
}

#[test]
fn base_reconcile_settled_canceled_divergence_and_replacement_invariant() {
    let merchant = BlindWireMerchant::start(false, 7000);
    let now = now_unix_secs() as u64;
    let base_ts = now - 500;
    let rpc1 = MockRpcServer::start(500, base_ts, "base");
    let rpc2 = MockRpcServer::start(500, base_ts, "base");
    let auth = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(10),
    );
    let uid = euid();

    merchant.set_mode(MerchantMode::DropAfterPaid);
    let r1 = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-settled".into(),
            params_json: r#"{"body":{"q":"a"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r1.exit_code, 4);
    let att_settled = r1.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let nonce_settled = r1.data.as_ref().unwrap()["payment"]["auth_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let vb_settled = r1.data.as_ref().unwrap()["payment"]["valid_before_unix"]
        .as_u64()
        .unwrap();

    // 1) Pre-finality lookup must NOT burn lookup_count
    for _ in 0..5 {
        let pre = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveLookup {
                attempt_ref: att_settled.clone(),
            },
        );
        assert_eq!(pre.exit_code, 4);
        assert_eq!(pre.error_code(), Some("outcome_unknown"));
        assert!(
            pre.data.as_ref().unwrap()["finalized_block_timestamp"]
                .as_u64()
                .is_some()
        );
    }

    // 2) RPC blockHash divergence must fail closed rpc_quorum_failed and NOT burn lookup_count
    rpc2.state.lock().unwrap().hash_salt = "evil_fork".into();
    let div = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_settled.clone(),
        },
    );
    assert_eq!(div.exit_code, 4);
    assert_eq!(div.error_code(), Some("rpc_quorum_failed"));
    rpc2.state.lock().unwrap().hash_salt = "base".into();

    // 3) Finalize Settlement on BOTH RPCs (including consensus-bound block timestamp window)
    let settle_bn = 510;
    let bh = rpc1.block_hash(settle_bn);
    let tx = SettledWireTx {
        tx_hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        block_number: settle_bn,
        block_hash: bh,
        from: auth.daemon.signer.payer_eip55.clone(),
        to: TEST_RECIPIENT.into(),
        amount: 7000,
        nonce_or_memo: nonce_settled,
        canceled_only: false,
    };
    rpc1.add_tx(tx.clone());
    rpc2.add_tx(tx);
    rpc1.set_finalized(settle_bn + 5);
    rpc2.set_finalized(settle_bn + 5);

    let lk = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_settled.clone(),
        },
    );
    assert_eq!(lk.exit_code, 4);
    assert_eq!(lk.error_code(), Some("payment_settled_unfulfilled"));

    // Settled payment PERMANENTLY forbids --not-executed and --replace
    let bad_ne = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att_settled.clone(),
            reason: "bad".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(bad_ne.exit_code, 3);
    let bad_rep = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveReplace {
            attempt_ref: att_settled.clone(),
            params_json: r#"{"body":{"q":"a"}}"#.into(),
            max_amount: None,
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(bad_rep.exit_code, 3);

    // 4) AuthorizationCanceled (authorizationState=true WITHOUT Transfer) must NOT mark Settled!
    let auth_can = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(10),
    );
    let r2 = auth_can.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-canceled".into(),
            params_json: r#"{"body":{"q":"b"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    let att_can = r2.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let nonce_can = r2.data.as_ref().unwrap()["payment"]["auth_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let vb_can = r2.data.as_ref().unwrap()["payment"]["valid_before_unix"]
        .as_u64()
        .unwrap();
    let can_bn = 520;
    let can_tx = SettledWireTx {
        tx_hash: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        block_number: can_bn,
        block_hash: rpc1.block_hash(can_bn),
        from: auth_can.daemon.signer.payer_eip55.clone(),
        to: TEST_RECIPIENT.into(),
        amount: 7000,
        nonce_or_memo: nonce_can,
        canceled_only: true,
    };
    rpc1.add_tx(can_tx.clone());
    rpc2.add_tx(can_tx);
    let past_vb_bn = (vb_can.max(vb_settled) - base_ts) + 20;
    rpc1.set_finalized(past_vb_bn);
    rpc2.set_finalized(past_vb_bn);

    let lk_can = auth_can.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_can.clone(),
        },
    );
    assert_eq!(lk_can.exit_code, 4);
    assert_eq!(lk_can.error_code(), Some("payment_expired_unexecuted"));

    // Replacement STILL forbidden before --not-executed!
    let rep_too_early = auth_can.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveReplace {
            attempt_ref: att_can.clone(),
            params_json: r#"{"body":{"q":"b2"}}"#.into(),
            max_amount: None,
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep_too_early.exit_code, 3);

    // Operator attests --not-executed -> now replacement succeeds on rev 1!
    let ne_ok = auth_can.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att_can.clone(),
            reason: "verified merchant did not execute".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(ne_ok.exit_code, 0);

    merchant.set_mode(MerchantMode::Normal200);
    let rep_ok = auth_can.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveReplace {
            attempt_ref: att_can,
            params_json: r#"{"body":{"q":"b2"}}"#.into(),
            max_amount: None,
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep_ok.exit_code, 0);
    assert_eq!(rep_ok.data.as_ref().unwrap()["revision"], 1);
    assert_eq!(rep_ok.data.as_ref().unwrap()["replayed"], false);
}

#[test]
fn concurrent_16_thread_double_payment_storm_dispatches_strictly_once() {
    let merchant = BlindWireMerchant::start(true, 3000);
    merchant.set_mode(MerchantMode::DelayPaidMs(150));
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "tempo");
    let rpc2 = MockRpcServer::start(100, now - 100, "tempo");
    let auth = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(10),
    );
    let uid = euid();
    let barrier = Arc::new(Barrier::new(16));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let d = Arc::clone(&auth.daemon);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            d.handle_agent_request(
                uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: "wk-storm-1".into(),
                    params_json: r#"{"body":{"q":"storm"}}"#.into(),
                    max_amount: None,
                    wait_secs: 5,
                },
            )
        }));
    }
    let mut fresh_count = 0;
    let mut replay_count = 0;
    for h in handles {
        let r = h.join().unwrap();
        assert_eq!(r.exit_code, 0);
        if r.data.as_ref().unwrap()["replayed"] == false {
            fresh_count += 1;
        } else if r.data.as_ref().unwrap()["replayed"] == true {
            replay_count += 1;
        }
    }
    assert_eq!(fresh_count, 1);
    assert_eq!(replay_count, 15);
    assert_eq!(merchant.paid_count(), 1);

    let health = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
    assert_eq!(
        health.data.as_ref().unwrap()["allowance"]["sum_used"],
        "3000"
    );
}

#[test]
fn approval_refresh_drift_toctou_and_max_amount_replay_semantics() {
    let merchant = BlindWireMerchant::start(true, 15_000);
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "tempo");
    let rpc2 = MockRpcServer::start(100, now - 100, "tempo");
    let auth = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        Some(10_000),
        Some(100_000),
        Some(10),
    );
    let uid = euid();
    let agent_uid = test_agent_uid();

    // Pre-admission price_limit_exceeded creates 0 durable work; widening --max-amount succeeds!
    let refused = auth.daemon.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-apr-1".into(),
            params_json: r#"{"body":{"q":"ap"}}"#.into(),
            max_amount: Some("5000".into()),
            wait_secs: 5,
        },
    );
    assert_eq!(refused.exit_code, 3);
    assert_eq!(refused.error_code(), Some("price_limit_exceeded"));

    // Now widen --max-amount -> creates pending approval (0 debit!)
    let pend = auth.daemon.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-apr-1".into(),
            params_json: r#"{"body":{"q":"ap"}}"#.into(),
            max_amount: Some("20000".into()),
            wait_secs: 5,
        },
    );
    assert_eq!(pend.exit_code, 2);
    assert_eq!(pend.error_code(), Some("approval_pending"));
    let apr_ref = pend.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    // Retrying with a different --max-amount returns existing pending approval without mutating it
    let pend2 = auth.daemon.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-apr-1".into(),
            params_json: r#"{"body":{"q":"ap"}}"#.into(),
            max_amount: Some("40000".into()),
            wait_secs: 5,
        },
    );
    assert_eq!(pend2.exit_code, 2);
    assert_eq!(pend2.data.as_ref().unwrap()["approval_ref"], apr_ref);

    // Merchant raises price between initial quote and approval refresh -> approval_refresh_mismatch (0 debit!)
    merchant.set_amount(16_000);
    let drift = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::Approve {
            approval_ref: apr_ref.clone(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(drift.exit_code, 3);
    assert_eq!(drift.error_code(), Some("approval_refresh_mismatch"));
    assert_eq!(merchant.paid_count(), 0);

    // Merchant mutates recipient -> recipient_not_allowed (0 debit!)
    merchant.set_amount(15_000);
    merchant.set_recipient(TEST_ALT_RECIPIENT);
    let rec_drift = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::Approve {
            approval_ref: apr_ref.clone(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rec_drift.exit_code, 3);
    assert_eq!(rec_drift.error_code(), Some("recipient_not_allowed"));

    // Restore original economic intent -> approve consumes & dispatches ONCE!
    merchant.set_recipient(TEST_RECIPIENT);
    let ok = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::Approve {
            approval_ref: apr_ref.clone(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(ok.exit_code, 0);
    assert_eq!(merchant.paid_count(), 1);

    // Second approve on consumed ref -> refused (0 duplicate spend!)
    let dup = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::Approve {
            approval_ref: apr_ref,
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(dup.exit_code, 3);
    assert_eq!(merchant.paid_count(), 1);
}

#[test]
fn continuity_witness_tamper_and_key_permission_drift_fail_closed() {
    let merchant = BlindWireMerchant::start(false, 1000);
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "base");
    let rpc2 = MockRpcServer::start(100, now - 100, "base");
    let auth = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(10),
    );
    let uid = euid();

    for entry in fs::read_dir(&auth.anchor_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("witness") {
            fs::write(&p, b"SPENT-PAY-WITNESS-1\n{\"tampered\":true}\n").unwrap();
        }
    }
    let health = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
    assert_eq!(health.data.as_ref().unwrap()["health"], "needs_operator");
    assert!(health.data.as_ref().unwrap().get("state").is_none());
    assert_eq!(health.data.as_ref().unwrap()["continuity_verified"], false);
    assert!(
        health.data.as_ref().unwrap()["authority"]
            .get("continuity_verified")
            .is_none()
    );

    let call = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-tampered".into(),
            params_json: r#"{"body":{"q":"t"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(call.exit_code, 4);
    assert_eq!(call.error_code(), Some("continuity_failed"));
    assert_eq!(merchant.paid_count(), 0);

    // Key permission drift must fail startup
    fs::set_permissions(
        auth.root_dir.join("signing_key"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let rfd = spent_pay::os::open_dir_nofollow(&auth.root_dir).unwrap();
    let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
    assert!(spent_pay::config::load_signer(&rfd, &cfg).is_err());
}

#[test]
fn tempo_0x76_allow_sender_fee_debits_amount_plus_fee_bound_and_enforces_limits() {
    let merchant = BlindWireMerchant::start(true, 4000);
    merchant.state.lock().unwrap().fee_payer = false;
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "tempo76");
    let rpc2 = MockRpcServer::start(100, now - 100, "tempo76");
    let uid = euid();

    // Default Tempo authority (allow_sender_fee = false) MUST refuse unsponsored 0x76 challenge
    let default_auth = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(10),
    );
    let refused = default_auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-76-refused".into(),
            params_json: r#"{"body":{"q":"a"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(refused.exit_code, 3);
    assert_eq!(merchant.paid_count(), 0);

    // Opt-in allow_sender_fee = true with gas_limit=150_000, max_fee_per_gas=2_000_000_000 => 300 atomic fee bound
    let opt_in = TestAuthority::create_tempo_sender_fee(
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        150_000,
        2_000_000_000,
        5000,
        8000,
    );
    let ok = opt_in.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-76-ok".into(),
            params_json: r#"{"body":{"q":"b"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(ok.exit_code, 0, "0x76 call failed: {ok:?}");
    assert_eq!(merchant.paid_count(), 1);
    let health = opt_in
        .daemon
        .handle_admin_request(uid, AdminRequest::Health);
    assert_eq!(
        health.data.as_ref().unwrap()["allowance"]["sum_used"],
        "4300"
    );

    // Raising price to 4800 -> 4800 + 300 = 5100 > route max_amount 5000 -> price_limit_exceeded!
    merchant.set_amount(4800);
    let over = opt_in.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-76-over".into(),
            params_json: r#"{"body":{"q":"c"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(over.exit_code, 3);
    assert_eq!(over.error_code(), Some("price_limit_exceeded"));
    assert_eq!(merchant.paid_count(), 1);

    // Price 4500 -> 4500 + 300 = 4800 <= max_amount 5000, but 4300 + 4800 = 9100 > sum_limit 8000 -> sum_limit_exceeded!
    merchant.set_amount(4500);
    let over_sum = opt_in.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-76-oversum".into(),
            params_json: r#"{"body":{"q":"d"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(over_sum.exit_code, 3);
    assert_eq!(over_sum.error_code(), Some("sum_limit_exceeded"));
    assert_eq!(merchant.paid_count(), 1);
}

#[test]
fn sqlite_format_mismatch_fails_closed_with_strictly_non_destructive_error() {
    let merchant = BlindWireMerchant::start(false, 1000);
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "fmt");
    let rpc2 = MockRpcServer::start(100, now - 100, "fmt");
    let mut auth = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(10),
    );
    auth.keep_on_drop = true;
    let base_dir = auth.base_dir.clone();
    let root_path = auth.root_dir.clone();
    let anchor_path = auth.anchor_dir.clone();
    let db_path = root_path.join("effects.sqlite3");
    let rfd = spent_pay::os::open_dir_nofollow(&root_path).unwrap();
    let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
    let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
    drop(auth);
    let canon_path = spent_pay::os::canonicalize_root_and_check_sockets(&root_path)
        .unwrap()
        .path;

    // Mutate PRAGMA application_id to another tool's magic ("SPTD")
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA application_id = 1397771856;")
            .unwrap();
    }
    let err1 =
        spent_pay::storage::AuthorityStore::open(&canon_path, &cfg, &signer, Some(&anchor_path))
            .err()
            .expect("wrong application_id must fail closed");
    let low1 = err1.to_ascii_lowercase();
    assert!(
        low1.contains("application_id"),
        "expected application_id mismatch error, got: {err1}"
    );
    for forbidden in ["delete", "remove", "rm ", "reset", "wipe", "recreate"] {
        assert!(
            !low1.contains(forbidden),
            "destructive hint '{forbidden}' in error: {err1}"
        );
    }

    // Restore application_id, bump user_version to 99 -> must also fail closed non-destructively
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA application_id = 1397774672; PRAGMA user_version = 99;")
            .unwrap();
    }
    let err2 =
        spent_pay::storage::AuthorityStore::open(&canon_path, &cfg, &signer, Some(&anchor_path))
            .err()
            .expect("wrong user_version must fail closed");
    let low2 = err2.to_ascii_lowercase();
    assert!(
        low2.contains("unsupported spent-pay effects format") && low2.contains("99"),
        "expected user_version mismatch error, got: {err2}"
    );
    for forbidden in ["delete", "remove", "rm ", "reset", "wipe", "recreate"] {
        assert!(
            !low2.contains(forbidden),
            "destructive hint '{forbidden}' in error: {err2}"
        );
    }
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn clock_skew_dropped_rpc_chunk_and_needs_action_cursor_pagination() {
    let merchant = BlindWireMerchant::start(true, 2000);
    let now = now_unix_secs() as u64;
    // Simulate RPC chain timestamps lagging host clock by 90s (host clock +90s ahead!)
    let base_ts = now - 590;
    let rpc1 = MockRpcServer::start(500, base_ts, "m1m2");
    let rpc2 = MockRpcServer::start(500, base_ts, "m1m2");
    rpc1.set_chain_id(4217);
    rpc2.set_chain_id(4217);
    let auth = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        Some(5000),
        Some(100_000),
        Some(20),
    );
    let uid = euid();
    let agent_uid = test_agent_uid();

    merchant.set_mode(MerchantMode::DropAfterPaid);
    let r = auth.daemon.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-m1m2-1".into(),
            params_json: r#"{"body":{"q":"m1"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r.exit_code, 4);
    let att_ref = r.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let nonce = r.data.as_ref().unwrap()["payment"]["auth_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let vb = r.data.as_ref().unwrap()["payment"]["valid_before_unix"]
        .as_u64()
        .unwrap();

    // Advance finalized past valid_before + 30 blocks (> 100 blocks so chunking runs), then force dropped chunk on rpc2
    let final_bn = (vb - base_ts) + 30;
    rpc1.set_finalized(final_bn);
    rpc2.set_finalized(final_bn);
    rpc2.state.lock().unwrap().drop_logs_above_block = Some(520);

    let chunk_fail = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(chunk_fail.exit_code, 4);
    assert_eq!(
        chunk_fail.error_code(),
        Some("rpc_quorum_failed"),
        "dropped log chunk must fail closed rpc_quorum_failed, never ExpiredUnsettled"
    );

    // Clear RPC fault and inject settlement at block 505 (timestamp = now - 85s, before host dispatch time)
    // Consensus-bound search must still find this settlement cleanly
    rpc2.state.lock().unwrap().drop_logs_above_block = None;
    let settle_bn = 505;
    let tx = SettledWireTx {
        tx_hash: "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
        block_number: settle_bn,
        block_hash: rpc1.block_hash(settle_bn),
        from: auth.daemon.signer.payer_eip55.clone(),
        to: TEST_RECIPIENT.into(),
        amount: 2000,
        nonce_or_memo: nonce,
        canceled_only: false,
    };
    rpc1.add_tx(tx.clone());
    rpc2.add_tx(tx);

    let skew_ok = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref,
        },
    );
    assert_eq!(skew_ok.exit_code, 4);
    assert_eq!(skew_ok.error_code(), Some("payment_settled_unfulfilled"));

    // Create a second unresolved work (via second-402 after paid, avoiding transport outage) + 2 pending approvals
    merchant.set_mode(MerchantMode::Second402AfterPaid);
    let r_unres2 = auth.daemon.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-m1m2-2".into(),
            params_json: r#"{"body":{"q":"m2"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r_unres2.exit_code, 4);
    merchant.set_mode(MerchantMode::Normal200);
    merchant.set_amount(8000);
    for k in ["wk-ap-page-1", "wk-ap-page-2"] {
        let ap = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: k.into(),
                params_json: r#"{"body":{"q":"ap"}}"#.into(),
                max_amount: Some("10000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(ap.exit_code, 2);
        assert_eq!(ap.error_code(), Some("approval_pending"));
    }

    let p1 = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::List {
            route: None,
            since_unix: None,
            limit: Some(2),
            cursor: None,
            scope: spent_pay::ipc::AdminListScope::NeedsAction,
        },
    );
    assert_eq!(p1.exit_code, 0);
    assert_eq!(
        p1.data.as_ref().unwrap()["items"].as_array().unwrap().len(),
        2
    );
    let cur1 = p1.data.as_ref().unwrap()["next_cursor"]
        .as_str()
        .unwrap()
        .to_owned();

    let p2 = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::List {
            route: None,
            since_unix: None,
            limit: Some(2),
            cursor: Some(cur1),
            scope: spent_pay::ipc::AdminListScope::NeedsAction,
        },
    );
    assert_eq!(p2.exit_code, 0);
    assert_eq!(
        p2.data.as_ref().unwrap()["items"].as_array().unwrap().len(),
        2
    );
    assert!(p2.data.as_ref().unwrap()["next_cursor"].is_null());

    // Tampered cursor must fail closed invalid_cursor (exit 1)
    let bad_cur = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::List {
            route: None,
            since_unix: None,
            limit: Some(2),
            cursor: Some("not-a-valid-cursor".into()),
            scope: spent_pay::ipc::AdminListScope::NeedsAction,
        },
    );
    assert_eq!(bad_cur.exit_code, 1);
    assert_eq!(bad_cur.error_code(), Some("invalid_cursor"));
}

#[test]
fn in_flight_resolve_rejected_and_static_probe_never_burns_admissions() {
    let merchant = BlindWireMerchant::start(true, 4000);
    merchant.set_mode(MerchantMode::DelayPaidMs(450));
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "rba1");
    let rpc2 = MockRpcServer::start(100, now - 100, "rba1");
    let auth = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        Some("STATIC_API_KEY_PROBE_TEST"),
        None,
        Some(100_000),
        Some(2),
    );
    let uid = euid();

    // Unpaid probe refused by --max-amount must clear probe_sent and burn ZERO allowance admissions
    let refused = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-probe-noburn".into(),
            params_json: r#"{"body":{"q":"p"}}"#.into(),
            max_amount: Some("100".into()),
            wait_secs: 5,
        },
    );
    assert_eq!(refused.exit_code, 3);
    assert_eq!(refused.error_code(), Some("price_limit_exceeded"));
    let h0 = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
    assert_eq!(h0.data.as_ref().unwrap()["allowance"]["admissions_used"], 0);

    // Fire live delayed call in background thread and race resolve --lookup / --executed / --close while in flight
    let d_bg = Arc::clone(&auth.daemon);
    let call_thread = thread::spawn(move || {
        d_bg.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-inflight-resolve".into(),
                params_json: r#"{"body":{"q":"slow"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        )
    });

    // Poll inspect until attempt is durably admitted and in flight
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut att_ref = None;
    while std::time::Instant::now() < deadline {
        let insp = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::InspectWork {
                work_key: "wk-inflight-resolve".into(),
                cursor: None,
            },
        );
        if insp.exit_code == 0
            && let Some(arr) = insp
                .data
                .as_ref()
                .and_then(|d| d["work"]["attempts"].as_array())
            && let Some(first) = arr.first()
            && first["state"] == "admitted"
        {
            att_ref = first["attempt_ref"].as_str().map(str::to_owned);
            break;
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
    let att_ref = att_ref.expect("attempt must reach admitted state while HTTP call is delayed");

    let lk = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(
        lk.exit_code, 2,
        "resolve --lookup during in-flight call must return in_flight: {lk:?}"
    );
    assert_eq!(lk.error_code(), Some("in_flight"));

    let ex = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveExecuted {
            attempt_ref: att_ref.clone(),
            reason: "too early".into(),
            execution_id: None,
            confirm: true,
        },
    );
    assert_eq!(ex.exit_code, 2);
    assert_eq!(ex.error_code(), Some("in_flight"));

    let cl = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveClose {
            attempt_ref: att_ref,
            reason: "too early".into(),
            confirm: true,
        },
    );
    assert_eq!(cl.exit_code, 2);
    assert_eq!(cl.error_code(), Some("in_flight"));

    // Original call must finish cleanly with 200 OK receipt intact and strictly 1 admission used
    let call_res = call_thread.join().unwrap();
    assert_eq!(
        call_res.exit_code, 0,
        "in-flight call must complete cleanly: {call_res:?}"
    );
    assert_eq!(
        call_res.data.as_ref().unwrap()["disposition"],
        "http_success_validated"
    );
    assert_eq!(
        call_res.data.as_ref().unwrap()["receipt"]["result"],
        "delayed_ok"
    );
    let h1 = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
    assert_eq!(h1.data.as_ref().unwrap()["allowance"]["admissions_used"], 1);
}

#[test]
fn clock_discontinuity_latches_blocks_approvals_and_resume_invalidates_pending() {
    let merchant = BlindWireMerchant::start(true, 8000);
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "clk");
    let rpc2 = MockRpcServer::start(100, now - 100, "clk");
    let mut auth = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        Some(5000),
        Some(100_000),
        Some(10),
    );
    let uid = euid();
    let agent_uid = test_agent_uid();

    // Create a pending approval first
    let pend = auth.daemon.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-clk-1".into(),
            params_json: r#"{"body":{"q":"c"}}"#.into(),
            max_amount: Some("10000".into()),
            wait_secs: 5,
        },
    );
    assert_eq!(pend.exit_code, 2);
    let apr_ref = pend.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    // Release daemon lock while keeping root dir, then simulate backward clock latch on reopen
    auth.keep_on_drop = true;
    let root_path = auth.root_dir.clone();
    let anchor_path = auth.anchor_dir.clone();
    let base_dir = auth.base_dir.clone();
    let rfd = spent_pay::os::open_dir_nofollow(&root_path).unwrap();
    let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
    let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
    drop(auth);
    // Use AuthorityStore::open -> latch_clock_discontinuity to simulate durable backward-step latch cleanly
    let canon_path = spent_pay::os::canonicalize_root_and_check_sockets(&root_path)
        .unwrap()
        .path;
    {
        let (mut store, _) = spent_pay::storage::AuthorityStore::open(
            &canon_path,
            &cfg,
            &signer,
            Some(&anchor_path),
        )
        .unwrap();
        store
            .latch_clock_discontinuity("simulated_backward_step_120s")
            .unwrap();
    }
    let canon = spent_pay::os::canonicalize_root_and_check_sockets(&root_path).unwrap();
    let daemon2 = spent_pay::daemon::TargetDaemon::open(canon, Some(&anchor_path)).unwrap();

    let h = daemon2.handle_admin_request(uid, AdminRequest::Health);
    assert_eq!(h.data.as_ref().unwrap()["health"], "needs_operator");
    assert!(h.data.as_ref().unwrap().get("state").is_none());
    let blockers = h.data.as_ref().unwrap()["blockers"].as_array().unwrap();
    assert!(blockers.iter().any(|b| b == "clock_discontinuity"));

    // Approve and new calls must refuse with clock_discontinuity (0 spend!)
    let ap_refused = daemon2.handle_admin_request(
        uid,
        AdminRequest::Approve {
            approval_ref: apr_ref.clone(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(ap_refused.exit_code, 3);
    assert_eq!(ap_refused.error_code(), Some("clock_discontinuity"));
    assert_eq!(merchant.paid_count(), 0);

    // Operator runs resume -> clears clock_discontinuity AND invalidates all pending approvals!
    let res = daemon2.handle_admin_request(uid, AdminRequest::Resume);
    assert_eq!(res.exit_code, 0);

    // Old pending approval is now permanently invalidated and cannot be approved!
    let ap_inv = daemon2.handle_admin_request(
        uid,
        AdminRequest::Approve {
            approval_ref: apr_ref,
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(ap_inv.exit_code, 3);
    assert_eq!(ap_inv.error_code(), Some("approval_invalidated"));
    assert_eq!(merchant.paid_count(), 0);

    // Non-ASCII WWW-Authenticate must be rejected cleanly
    let non_ascii = vec![(
        "www-authenticate".to_owned(),
        "Payment id=\"caf\u{00e9}\", realm=\"x\", method=\"tempo\", intent=\"charge\", request=\"e30\"".to_owned(),
    )];
    let usdce = spent_pay::rail::crypto::parse_evm_address_strict_eip55(
        spent_pay::rail::crypto::TEMPO_USDCE_ADDRESS,
    )
    .unwrap();
    let rec = spent_pay::rail::crypto::parse_evm_address_strict_eip55(TEST_RECIPIENT).unwrap();
    assert!(
        spent_pay::rail::mpp_tempo::parse_mpp_tempo_challenge(
            &non_ascii,
            4217,
            usdce,
            &[rec],
            false
        )
        .is_err()
    );

    drop(daemon2);
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn replace_disposition_guard_closed_disputed_and_aborted_local_lookup() {
    let merchant = BlindWireMerchant::start(false, 4000);
    let now = now_unix_secs() as u64;
    let base_ts = now - 500;
    let rpc1 = MockRpcServer::start(500, base_ts, "r1a1");
    let rpc2 = MockRpcServer::start(500, base_ts, "r1a1");
    let auth = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(20),
    );
    let uid = euid();

    // Closing a PaymentSettledUnfulfilled work must transition to honest terminal Closed (never NotExecutedClosed)
    merchant.set_mode(MerchantMode::DropAfterPaid);
    let r_set = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-r1-closed-settled".into(),
            params_json: r#"{"body":{"q":"cs"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r_set.exit_code, 4);
    let att_set = r_set.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let nonce_set = r_set.data.as_ref().unwrap()["payment"]["auth_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let settle_bn = 510;
    let tx = SettledWireTx {
        tx_hash: "0x1111111111111111111111111111111111111111111111111111111111111111".into(),
        block_number: settle_bn,
        block_hash: rpc1.block_hash(settle_bn),
        from: auth.daemon.signer.payer_eip55.clone(),
        to: TEST_RECIPIENT.into(),
        amount: 4000,
        nonce_or_memo: nonce_set,
        canceled_only: false,
    };
    rpc1.add_tx(tx.clone());
    rpc2.add_tx(tx);
    rpc1.set_finalized(settle_bn + 5);
    rpc2.set_finalized(settle_bn + 5);
    let lk = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_set.clone(),
        },
    );
    assert_eq!(lk.error_code(), Some("payment_settled_unfulfilled"));
    let cl = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveClose {
            attempt_ref: att_set,
            reason: "closing settled-unfulfilled after incident".into(),
            confirm: true,
        },
    );
    assert_eq!(cl.exit_code, 0);
    assert_eq!(cl.data.as_ref().unwrap()["disposition"], "closed");
    assert_eq!(cl.data.as_ref().unwrap()["closed"], true);
    assert_eq!(
        cl.data.as_ref().unwrap()["payment"]["payment_outcome"],
        "settled"
    );
    assert_eq!(
        cl.data.as_ref().unwrap()["payment"]["fulfillment_outcome"],
        "unknown"
    );
    let insp_closed = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::InspectWork {
            work_key: "wk-r1-closed-settled".into(),
            cursor: None,
        },
    );
    assert_eq!(
        insp_closed.data.as_ref().unwrap()["work"]["disposition"],
        "closed",
        "closing payment_settled_unfulfilled must transition to honest terminal closed (never not_executed_closed)"
    );
    let closed_att = &insp_closed.data.as_ref().unwrap()["work"]["attempts"][0];
    assert_eq!(closed_att["state"], "payment_settled_unfulfilled");
    assert_eq!(closed_att["payment"]["payment_outcome"], "settled");
    assert_eq!(closed_att["payment"]["fulfillment_outcome"], "unknown");
    assert!(closed_att["payment"]["settlement_ref"].is_string());
    assert!(closed_att["payment"].get("expiry").is_none());

    let replay_closed = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-r1-closed-settled".into(),
            params_json: r#"{"body":{"q":"cs"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(replay_closed.exit_code, 3);
    assert_eq!(replay_closed.error_code(), Some("work_closed"));
    assert_eq!(replay_closed.next, spent_pay::ipc::NextAction::Done);
    assert_eq!(
        replay_closed.data.as_ref().unwrap()["disposition"],
        "closed"
    );
    assert_eq!(replay_closed.data.as_ref().unwrap()["replayed"], true);
    assert_eq!(
        replay_closed.data.as_ref().unwrap()["payment"]["payment_outcome"],
        "settled"
    );
    assert_eq!(
        replay_closed.data.as_ref().unwrap()["payment"]["fulfillment_outcome"],
        "unknown"
    );
    let h_after_close = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
    assert_eq!(h_after_close.data.as_ref().unwrap()["health"], "ok");
    assert_eq!(
        h_after_close.data.as_ref().unwrap()["counts"]["unresolved_attempts"],
        0
    );
    assert_eq!(
        h_after_close.data.as_ref().unwrap()["actions"]["unresolved_works"],
        0
    );

    // Replace must require WorkDisposition::ReplacementRequired and record operator_uid
    let auth_rep = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(20),
    );
    let r_rep = auth_rep.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-r1-rep-op".into(),
            params_json: r#"{"body":{"q":"r1"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r_rep.exit_code, 4);
    let att_rep = r_rep.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let vb = r_rep.data.as_ref().unwrap()["payment"]["valid_before_unix"]
        .as_u64()
        .unwrap();
    let past_vb_bn = (vb - base_ts) + 20;
    rpc1.set_finalized(past_vb_bn);
    rpc2.set_finalized(past_vb_bn);
    let lk_exp = auth_rep.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_rep.clone(),
        },
    );
    assert_eq!(lk_exp.error_code(), Some("payment_expired_unexecuted"));
    let ne = auth_rep.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att_rep.clone(),
            reason: "verified non-execution".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(ne.exit_code, 0);

    // Valid replacement succeeds and records operator_uid on rev 1 admission evidence (D7)
    merchant.set_mode(MerchantMode::Normal200);
    let rep_ok = auth_rep.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveReplace {
            attempt_ref: att_rep.clone(),
            params_json: r#"{"body":{"q":"r2"}}"#.into(),
            max_amount: None,
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep_ok.exit_code, 0);
    assert_eq!(rep_ok.data.as_ref().unwrap()["revision"], 1);
    let insp_rep = auth_rep.daemon.handle_admin_request(
        uid,
        AdminRequest::InspectWork {
            work_key: "wk-r1-rep-op".into(),
            cursor: None,
        },
    );
    let evs = insp_rep.data.as_ref().unwrap()["work"]["evidence"]
        .as_array()
        .unwrap();
    assert!(
        evs.iter().any(|e| {
            e["kind"] == "admitted" && e["operator_uid"].as_u64() == Some(u64::from(uid))
        }),
        "replacement admission evidence must record operator_uid"
    );

    // Replacing again after rev 1 HttpSuccessValidated MUST fail closed replace_refused
    let rep_again = auth_rep.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveReplace {
            attempt_ref: att_rep,
            params_json: r#"{"body":{"q":"r3"}}"#.into(),
            max_amount: None,
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep_again.exit_code, 3);
    assert_eq!(rep_again.error_code(), Some("replace_refused"));

    // Pure state-machine refuses chain reconciliation on AbortedLocal
    let aborted = spent_pay::work::OrthogonalState {
        state: spent_pay::work::AttemptStateKind::AbortedLocal,
        payment: spent_pay::work::PaymentOutcome::Unknown,
        fulfillment: spent_pay::work::FulfillmentOutcome::Unknown,
        closed: false,
    };
    assert!(aborted.apply_chain_settled().is_err());
    assert!(aborted.apply_chain_expired_unsettled().is_err());

    // Pure summary invariant: ExecutionConfirmed + NotExecuted on same revision never yields ReplacementRequired
    let mut s = spent_pay::work::empty_work_summary(false, 1, 8, 4, 3);
    s = spent_pay::work::fold_attempt_into_summary(
        s,
        0,
        0,
        spent_pay::work::AttemptStateKind::NotExecuted,
    );
    s = spent_pay::work::fold_attempt_into_summary(
        s,
        0,
        0,
        spent_pay::work::AttemptStateKind::ExecutionConfirmed,
    );
    assert_eq!(
        spent_pay::work::derive_work_disposition(s),
        spent_pay::work::WorkDisposition::ExecutionConfirmed
    );
}

#[test]
fn pause_during_delayed_unpaid_402_blocks_admission_with_zero_spend() {
    let merchant = BlindWireMerchant::start(true, 3000);
    merchant.set_mode(MerchantMode::DelayUnpaid402Ms(300));
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "a2");
    let rpc2 = MockRpcServer::start(100, now - 100, "a2");
    let auth = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(10),
    );
    let uid = euid();

    let d_bg = Arc::clone(&auth.daemon);
    let h = thread::spawn(move || {
        d_bg.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-pause-race".into(),
                params_json: r#"{"body":{"q":"race"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        )
    });

    thread::sleep(std::time::Duration::from_millis(80));
    let pause_res = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::Pause {
            reason: Some("emergency freeze".into()),
        },
    );
    assert_eq!(pause_res.exit_code, 0);

    let call_res = h.join().unwrap();
    assert_eq!(
        call_res.exit_code, 2,
        "call must defer with paused after pause committed during unpaid 402: {call_res:?}"
    );
    assert_eq!(call_res.error_code(), Some("paused"));
    assert_eq!(merchant.paid_count(), 0);

    let health = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
    assert_eq!(health.data.as_ref().unwrap()["allowance"]["sum_used"], "0");
    assert_eq!(
        health.data.as_ref().unwrap()["allowance"]["admissions_used"],
        0
    );
}

#[test]
fn header_secret_redaction_and_merchant_json_depth_cap() {
    let merchant = BlindWireMerchant::start(true, 2000);
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "a3a12");
    let rpc2 = MockRpcServer::start(100, now - 100, "a3a12");
    let secret = "HEADER_SECRET_TOKEN_777";
    let auth = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        Some(secret),
        None,
        Some(100_000),
        Some(10),
    );
    let uid = euid();

    // Payment-Receipt header echoing static credential must be stripped cleanly
    merchant.set_mode(MerchantMode::HeaderSecretEcho200(secret.into()));
    let r_hdr = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-hdr-secret".into(),
            params_json: r#"{"body":{"q":"h"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(
        r_hdr.exit_code, 0,
        "valid body with stripped secret header: {r_hdr:?}"
    );
    let dumped_call = serde_json::to_string(&r_hdr).unwrap();
    assert!(!dumped_call.contains(secret));
    assert!(r_hdr.data.as_ref().unwrap()["payment"]["merchant_receipt"].is_null());
    let insp = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::InspectWork {
            work_key: "wk-hdr-secret".into(),
            cursor: None,
        },
    );
    assert!(!serde_json::to_string(&insp).unwrap().contains(secret));

    // Depth-28 JSON rejected (> MAX_MERCHANT_JSON_DEPTH = 24); depth-22 succeeds and decodes within IPC MAX_JSON_DEPTH = 32
    merchant.set_mode(MerchantMode::DeepJson200(28));
    let r_deep_bad = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-deep-28".into(),
            params_json: r#"{"body":{"q":"d28"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r_deep_bad.exit_code, 4);
    assert_eq!(r_deep_bad.error_code(), Some("outcome_unknown"));

    merchant.set_mode(MerchantMode::DeepJson200(22));
    let r_deep_ok = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-deep-22".into(),
            params_json: r#"{"body":{"q":"d22"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r_deep_ok.exit_code, 0);
    let reply_bytes = serde_json::to_vec(&r_deep_ok).unwrap();
    assert!(
        spent_pay::json_strict::decode_strict_object(&reply_bytes, None).is_ok(),
        "committed depth-22 receipt inside IPC envelope must decode cleanly under MAX_JSON_DEPTH=32"
    );
}

#[test]
fn coincident_signing_key_and_credential_file_rejected() {
    let id = spent_pay::os::random_uuid_v4().unwrap();
    let dir = std::path::PathBuf::from(format!("/tmp/spay-a4-{}", &id[..8]));
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 1) Identical filename rejected in config parser
    let same_name = format!(
        "[authority]\n\
origin = \"https://api.example.com\"\n\
rail = \"x402_evm_eip3009\"\n\
chain = \"eip155:8453\"\n\
asset = \"{}\"\n\
signing_key_file = \"signing_key\"\n\
credential_file = \"signing_key\"\n\
credential_header = \"x_api_key\"\n\
rpc_urls = [\"https://rpc1.example.com\", \"https://rpc2.example.com\"]\n\
[routes.pay]\n\
method = \"GET\"\n\
path = \"/v1/x\"\n\
max_amount = \"1000\"\n\
recipients = [\"{TEST_RECIPIENT}\"]\n\
max_auth_ttl_secs = 60\n",
        spent_pay::rail::crypto::BASE_USDC_ADDRESS
    );
    assert!(spent_pay::config::TargetConfig::parse_str(&same_name).is_err());

    // 2) Hardlink aliasing same inode rejected by load_static_credential
    let diff_name = same_name.replace(
        "credential_file = \"signing_key\"",
        "credential_file = \"api_cred\"",
    );
    fs::write(dir.join("target.toml"), &diff_name).unwrap();
    fs::set_permissions(dir.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        dir.join("signing_key"),
        format!("{}\n", common::TEST_KEY_HEX),
    )
    .unwrap();
    fs::set_permissions(dir.join("signing_key"), fs::Permissions::from_mode(0o400)).unwrap();
    fs::hard_link(dir.join("signing_key"), dir.join("api_cred")).unwrap();

    let rfd = spent_pay::os::open_dir_nofollow(&dir).unwrap();
    let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
    assert!(
        spent_pay::config::load_signer(&rfd, &cfg).is_err(),
        "hardlinked signing_key_file (nlink=2) must be rejected"
    );

    // 3) Separate file with identical key bytes rejected by load_static_credential
    fs::remove_file(dir.join("api_cred")).unwrap();
    fs::write(dir.join("api_cred"), format!("{}\n", common::TEST_KEY_HEX)).unwrap();
    fs::set_permissions(dir.join("api_cred"), fs::Permissions::from_mode(0o400)).unwrap();
    let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
    assert!(
        spent_pay::config::load_static_credential(&rfd, &cfg, &signer).is_err(),
        "credential_file containing signing key material must be rejected"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custody_quarantine_and_dispatch_hardening_regressions() {
    let merchant = BlindWireMerchant::start(true, 15_000);
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "r1mix");
    let rpc2 = MockRpcServer::start(100, now - 100, "r1mix");

    // Static-credential POST route WITH [approval] AND max_attempts_per_work = 1 succeeds cleanly
    let auth = TestAuthority::create_with_limits(
        true,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        Some("STATIC_CRED_A6"),
        Some(10_000),
        Some(100_000),
        Some(10),
        Some(1),
    );
    let op_uid = euid();
    let agent_uid = test_agent_uid();

    let pend = auth.daemon.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-a6-static-apr".into(),
            params_json: r#"{"body":{"q":"a6"}}"#.into(),
            max_amount: Some("20000".into()),
            wait_secs: u64::MAX, // saturating wait_secs must never overflow Instant + Duration
        },
    );
    assert_eq!(pend.exit_code, 2, "initial approval pending: {pend:?}");
    let apr_ref = pend.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let ap_ok = auth.daemon.handle_admin_request(
        op_uid,
        AdminRequest::Approve {
            approval_ref: apr_ref,
            confirm: true,
            wait_secs: u64::MAX,
        },
    );
    assert_eq!(
        ap_ok.exit_code, 0,
        "approve with static cred + max_attempts_per_work=1 must succeed: {ap_ok:?}"
    );
    assert_eq!(merchant.paid_count(), 1);

    // Unpaid non-GET PartialResponse 200 WITHOUT static credential must quarantine
    let auth_no_cred = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(10),
    );
    merchant.set_mode(MerchantMode::UnpaidPartial200);
    let q_part = auth_no_cred.daemon.handle_agent_request(
        op_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-a7-partial".into(),
            params_json: r#"{"body":{"q":"p"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(q_part.exit_code, 4);
    assert_eq!(q_part.error_code(), Some("unexpected_unpaid_success"));

    // Live monotonic floor rollback on resume invalidates pending approval even without prior DB write
    merchant.set_mode(MerchantMode::Normal200);
    let pend_a5 = auth.daemon.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-a5-rollback".into(),
            params_json: r#"{"body":{"q":"a5"}}"#.into(),
            max_amount: Some("20000".into()),
            wait_secs: 5,
        },
    );
    assert_eq!(pend_a5.exit_code, 2);
    let apr_a5 = pend_a5.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let base_dir_a5 = auth.base_dir.clone();
    let root_a5 = auth.root_dir.clone();
    let anchor_a5 = auth.anchor_dir.clone();
    let mut auth = auth;
    auth.keep_on_drop = true;
    drop(auth);
    let canon_a5 = spent_pay::os::canonicalize_root_and_check_sockets(&root_a5).unwrap();
    let rfd_a5 = spent_pay::os::open_dir_nofollow(&canon_a5.path).unwrap();
    let cfg_a5 = spent_pay::config::read_target_config_from_dir(&rfd_a5).unwrap();
    let signer_a5 = spent_pay::config::load_signer(&rfd_a5, &cfg_a5).unwrap();
    {
        let (mut store, _) = spent_pay::storage::AuthorityStore::open(
            &canon_a5.path,
            &cfg_a5,
            &signer_a5,
            Some(&anchor_a5),
        )
        .unwrap();
        let simulated_live_floor = now_unix_secs() + 120;
        let rolled_back = store
            .set_lifecycle(
                spent_pay::storage::LifecycleState::Running,
                None,
                simulated_live_floor,
            )
            .unwrap();
        assert!(
            rolled_back,
            "live monotonic floor > wall + 5s must trigger rollback recovery"
        );
        let ap_after = store.find_approval_by_ref(&apr_a5).unwrap().unwrap();
        assert_eq!(ap_after.state, "invalidated");
    }
    let _ = fs::remove_dir_all(&base_dir_a5);

    // Single-UID 0700 directory with loopback_relay + [approval] MUST be rejected by verify_approval_custody
    let id11 = spent_pay::os::random_uuid_v4().unwrap();
    let dir11 = std::path::PathBuf::from(format!("/tmp/spay-a11-{}", &id11[..8]));
    fs::create_dir_all(&dir11).unwrap();
    fs::set_permissions(&dir11, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg11_str = format!(
        "[authority]\n\
origin = \"http://127.0.0.1:18080\"\n\
rail = \"mpp_tempo_charge\"\n\
chain = \"eip155:4217\"\n\
asset = \"{}\"\n\
signing_key_file = \"signing_key\"\n\
rpc_urls = [\"http://127.0.0.1:18545\", \"http://127.0.0.1:18546\"]\n\
loopback_relay = \"http://127.0.0.1:18080\"\n\
operator_uid = {op_uid}\n\
[routes.pay]\n\
method = \"POST\"\n\
path = \"/v1/q\"\n\
unpaid_challenge_safe = true\n\
max_amount = \"10000\"\n\
recipients = [\"{TEST_RECIPIENT}\"]\n\
max_auth_ttl_secs = 25\n\
[routes.pay.approval]\n\
above = \"5000\"\n\
ttl_secs = 60\n",
        spent_pay::rail::crypto::TEMPO_USDCE_ADDRESS
    );
    let cfg11 = spent_pay::config::TargetConfig::parse_str(&cfg11_str).unwrap();
    let err11 = spent_pay::daemon::verify_approval_custody(&dir11, &cfg11, None)
        .expect_err("single-UID 0700 loopback_relay approval authority must fail closed");
    assert_eq!(err11.reason, "approval_requires_distinct_agent_uid");
    let _ = fs::remove_dir_all(&dir11);

    // Non-pinned Base eip712_name rejected
    let bad_eip712 = format!(
        "[authority]\n\
origin = \"https://api.example.com\"\n\
rail = \"x402_evm_eip3009\"\n\
chain = \"eip155:8453\"\n\
asset = \"{}\"\n\
signing_key_file = \"signing_key\"\n\
eip712_name = \"Fake Token\"\n\
rpc_urls = [\"https://rpc1.example.com\", \"https://rpc2.example.com\"]\n\
[routes.pay]\n\
method = \"GET\"\n\
path = \"/v1/q\"\n\
max_amount = \"1000\"\n\
recipients = [\"{TEST_RECIPIENT}\"]\n\
max_auth_ttl_secs = 60\n",
        spent_pay::rail::crypto::BASE_USDC_ADDRESS
    );
    assert!(spent_pay::config::TargetConfig::parse_str(&bad_eip712).is_err());

    // Tempo 0x76 sender-paid rejects < 15s remaining validity
    let now_u = now_unix_secs() as u64;
    assert!(
        spent_pay::rail::mpp_tempo::compute_tempo_valid_before(now_u, 25, false, Some(now_u + 10))
            .is_err(),
        "0x76 with < 15s remaining validity must be rejected"
    );

    // "." path placeholder must be rejected
    let path_cfg = spent_pay::config::TargetConfig::parse_str(&format!(
        "[authority]\n\
origin = \"https://api.example.com\"\n\
rail = \"x402_evm_eip3009\"\n\
chain = \"eip155:8453\"\n\
asset = \"{}\"\n\
signing_key_file = \"signing_key\"\n\
rpc_urls = [\"https://rpc1.example.com\", \"https://rpc2.example.com\"]\n\
[routes.item]\n\
method = \"GET\"\n\
path = \"/v1/items/{{id}}\"\n\
max_amount = \"1000\"\n\
recipients = [\"{TEST_RECIPIENT}\"]\n\
max_auth_ttl_secs = 60\n",
        spent_pay::rail::crypto::BASE_USDC_ADDRESS
    ))
    .unwrap();
    let route = path_cfg.routes.get("item").unwrap();
    assert!(
        spent_pay::config::resolve_call_request(route, r#"{"path":{"id":"."}}"#, op_uid).is_err(),
        "'.' path placeholder must be rejected"
    );
}

#[test]
fn disputed_codes_breaker_half_open_and_rpc_bounds() {
    let merchant = BlindWireMerchant::start(false, 5000);
    let now = now_unix_secs() as u64;
    let base_ts = now - 500;
    let rpc1 = MockRpcServer::start(500, base_ts, "a8a9a10");
    let rpc2 = MockRpcServer::start(500, base_ts, "a8a9a10");
    let auth = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(20),
    );
    let uid = euid();

    // ExpiredUnsettled on ExecutionConfirmed -> exit 0, then contradictory --not-executed -> exit 4 disputed!
    merchant.set_mode(MerchantMode::DropAfterPaid);
    let r = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-a8-disp".into(),
            params_json: r#"{"body":{"q":"a8"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(r.exit_code, 4);
    let att_a8 = r.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let vb_a8 = r.data.as_ref().unwrap()["payment"]["valid_before_unix"]
        .as_u64()
        .unwrap();

    let ex = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveExecuted {
            attempt_ref: att_a8.clone(),
            reason: "operator confirmed fulfillment".into(),
            execution_id: Some("ord-a8".into()),
            confirm: true,
        },
    );
    assert_eq!(ex.exit_code, 0);

    let past_vb_bn = (vb_a8 - base_ts) + 20;
    rpc1.set_finalized(past_vb_bn);
    rpc2.set_finalized(past_vb_bn);
    let lk_a8 = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_a8.clone(),
        },
    );
    assert_eq!(
        lk_a8.exit_code, 0,
        "ExpiredUnsettled on ExecutionConfirmed must preserve ok/execution_confirmed: {lk_a8:?}"
    );
    assert_eq!(
        lk_a8.data.as_ref().unwrap()["disposition"],
        "execution_confirmed"
    );

    let contra_ne = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att_a8,
            reason: "contradictory claim".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(
        contra_ne.exit_code, 4,
        "contradictory --not-executed on ExecutionConfirmed must return exit 4 disputed: {contra_ne:?}"
    );
    assert_eq!(contra_ne.error_code(), Some("disputed"));
    assert_eq!(contra_ne.data.as_ref().unwrap()["disposition"], "disputed");

    // Base authorizationState == true WITHOUT Transfer AND WITHOUT AuthorizationCanceled log must fail closed rpc_quorum_failed!
    let r_f1 = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-f1-pruned".into(),
            params_json: r#"{"body":{"q":"f1"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    let att_f1 = r_f1.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let nonce_f1 = r_f1.data.as_ref().unwrap()["payment"]["auth_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let vb_f1 = r_f1.data.as_ref().unwrap()["payment"]["valid_before_unix"]
        .as_u64()
        .unwrap();
    let can_bn = 520;
    let pruned_tx = SettledWireTx {
        tx_hash: "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
        block_number: can_bn,
        block_hash: rpc1.block_hash(can_bn),
        from: auth.daemon.signer.payer_eip55.clone(),
        to: TEST_RECIPIENT.into(),
        amount: 5000,
        nonce_or_memo: nonce_f1,
        canceled_only: true,
    };
    rpc1.add_tx(pruned_tx.clone());
    rpc2.add_tx(pruned_tx);
    rpc1.state.lock().unwrap().omit_canceled_logs = true;
    rpc2.state.lock().unwrap().omit_canceled_logs = true;
    let past_f1_bn = (vb_f1 - base_ts) + 20;
    rpc1.set_finalized(past_f1_bn);
    rpc2.set_finalized(past_f1_bn);
    let lk_f1 = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_f1.clone(),
        },
    );
    assert_eq!(lk_f1.exit_code, 4);
    assert_eq!(
        lk_f1.error_code(),
        Some("rpc_quorum_failed"),
        "authorizationState=true with empty Transfer+Canceled logs must fail closed"
    );

    // RPC scan-bound drift > 500 blocks must fail closed rpc_quorum_failed
    rpc1.state.lock().unwrap().omit_canceled_logs = false;
    rpc2.state.lock().unwrap().omit_canceled_logs = false;
    let drift_bn = past_f1_bn + 1200;
    rpc1.set_finalized(drift_bn);
    rpc2.set_finalized(drift_bn);
    rpc2.state.lock().unwrap().base_timestamp = base_ts.saturating_sub(650);
    let lk_drift = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att_f1,
        },
    );
    assert_eq!(lk_drift.exit_code, 4);
    assert_eq!(
        lk_drift.error_code(),
        Some("rpc_quorum_failed"),
        "RPC scan-bound drift > 500 blocks must fail closed"
    );
    rpc2.state.lock().unwrap().base_timestamp = base_ts;

    // Two 503s open circuit breaker; after cooldown, half-open unpaid 402 probe recovers cleanly!
    let auth_a9 = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(20),
    );
    merchant.set_mode(MerchantMode::Fail503CountThenNormal(Arc::new(
        AtomicUsize::new(2),
    )));
    for i in 0..2 {
        let r503 = auth_a9.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: format!("wk-a9-503-{i}"),
                params_json: r#"{"body":{"q":"503"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(r503.exit_code, 2);
        assert_eq!(r503.error_code(), Some("traffic_restricted"));
    }
    let blocked = auth_a9.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-a9-open".into(),
            params_json: r#"{"body":{"q":"open"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(blocked.exit_code, 2);
    assert_eq!(blocked.error_code(), Some("circuit_breaker_open"));

    // Poll until BASE_OPEN_SECONDS (15s) + deterministic stagger (0..=5s) elapses; half-open probe must close breaker & succeed!
    let recovery_deadline = std::time::Instant::now() + std::time::Duration::from_secs(23);
    let mut recovered = false;
    while std::time::Instant::now() < recovery_deadline {
        let attempt = auth_a9.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-a9-recover".into(),
                params_json: r#"{"body":{"q":"recover"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        if attempt.exit_code == 0 {
            recovered = true;
            break;
        }
        assert_eq!(attempt.error_code(), Some("circuit_breaker_open"));
        thread::sleep(std::time::Duration::from_millis(250));
    }
    assert!(
        recovered,
        "circuit breaker must recover via half-open unpaid 402 probe after cooldown"
    );
}

#[test]
fn ordinary_unpaid_402_preserves_paid_outage_strikes_and_quarantine_capacity() {
    let merchant = BlindWireMerchant::start(false, 2000);
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "r2fix");
    let rpc2 = MockRpcServer::start(100, now - 100, "r2fix");
    let uid = euid();

    // Repeated unpaid 402 -> paid 503 must open breaker on 2nd paid 503 (402 must not reset strikes)
    let auth_a9 = TestAuthority::create(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(10),
    );
    merchant.set_mode(MerchantMode::Paid503);
    for i in 0..2 {
        let r = auth_a9.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: format!("wk-r2-paid503-{i}"),
                params_json: r#"{"body":{"q":"p503"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 4);
        assert_eq!(r.error_code(), Some("outcome_unknown"));
    }
    let unpaid_before = merchant.unpaid_count();
    let blocked = auth_a9.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-r2-paid503-blocked".into(),
            params_json: r#"{"body":{"q":"blocked"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(blocked.exit_code, 2);
    assert_eq!(
        blocked.error_code(),
        Some("circuit_breaker_open"),
        "ordinary unpaid 402 must not clear paid-503 strikes: {blocked:?}"
    );
    assert_eq!(merchant.unpaid_count(), unpaid_before);

    // Pre-wire max_work_keys check prevents unpaid wire dispatch AND post-send quarantine never drops on max_work_keys
    merchant.set_mode(MerchantMode::Normal200);
    let mut auth_cap = TestAuthority::create_with_all_limits(
        false,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(100_000),
        Some(10),
        None,
        Some(1),
    );
    let first_ok = auth_cap.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-cap-1".into(),
            params_json: r#"{"body":{"q":"1"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(first_ok.exit_code, 0);

    merchant.set_mode(MerchantMode::UnexpectedUnpaid200);
    let unpaid_at_cap = merchant.unpaid_count();
    let cap_refused = auth_cap.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-cap-2".into(),
            params_json: r#"{"body":{"q":"2"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(cap_refused.exit_code, 2);
    assert_eq!(cap_refused.error_code(), Some("max_work_keys_reached"));
    assert_eq!(
        merchant.unpaid_count(),
        unpaid_at_cap,
        "full max_work_keys must refuse before touching merchant wire"
    );

    // Pending approval reserves work-key capacity so unrelated keys defer pre-wire without overshooting max_work_keys,
    // while approving the reserved pending approval consumes its own slot cleanly.
    let merchant_ap = BlindWireMerchant::start(false, 15_000);
    let auth_ap_cap = TestAuthority::create_with_all_limits(
        false,
        &merchant_ap.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        Some(10_000),
        Some(100_000),
        Some(10),
        None,
        Some(1),
    );
    let agent_uid = test_agent_uid();
    let pend_cap = auth_ap_cap.daemon.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-ap-cap-pending".into(),
            params_json: r#"{"body":{"q":"p"}}"#.into(),
            max_amount: Some("20000".into()),
            wait_secs: 5,
        },
    );
    assert_eq!(pend_cap.exit_code, 2);
    let apr_cap_ref = pend_cap.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    merchant_ap.set_amount(2000);
    let unpaid_before_fill = merchant_ap.unpaid_count();
    let fill_cap = auth_ap_cap.daemon.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-ap-cap-fill".into(),
            params_json: r#"{"body":{"q":"f"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(fill_cap.exit_code, 2);
    assert_eq!(fill_cap.error_code(), Some("max_work_keys_reached"));
    assert_eq!(
        merchant_ap.unpaid_count(),
        unpaid_before_fill,
        "reserved pending approval slot must block unrelated call pre-wire"
    );
    merchant_ap.set_amount(15_000);
    let ap_cap_ok = auth_ap_cap.daemon.handle_admin_request(
        uid,
        AdminRequest::Approve {
            approval_ref: apr_cap_ref,
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(
        ap_cap_ok.exit_code, 0,
        "approving reserved pending approval must consume its own slot without double-counting: {ap_cap_ok:?}"
    );
    let health_cap = auth_ap_cap
        .daemon
        .handle_admin_request(uid, AdminRequest::Health);
    assert_eq!(health_cap.exit_code, 0);
    let blockers = health_cap.data.as_ref().unwrap()["actions"]["authority"]
        .as_array()
        .unwrap();
    assert!(
        blockers.iter().any(|v| v == "max_work_keys_reached"),
        "health blockers must surface max_work_keys_reached when full: {blockers:?}"
    );

    // Even if a concurrent unseen request raced to the wire at capacity, durable quarantine MUST still persist
    auth_cap.keep_on_drop = true;
    let base_cap = auth_cap.base_dir.clone();
    let root_cap = auth_cap.root_dir.clone();
    let anchor_cap = auth_cap.anchor_dir.clone();
    drop(auth_cap);
    let canon_cap = spent_pay::os::canonicalize_root_and_check_sockets(&root_cap).unwrap();
    let rfd_cap = spent_pay::os::open_dir_nofollow(&canon_cap.path).unwrap();
    let cfg_cap = spent_pay::config::read_target_config_from_dir(&rfd_cap).unwrap();
    let signer_cap = spent_pay::config::load_signer(&rfd_cap, &cfg_cap).unwrap();
    let pd_cap = cfg_cap.policy_digest().unwrap();
    let route_cap = cfg_cap.routes.get("pay").unwrap();
    let resolved_cap =
        spent_pay::config::resolve_call_request(route_cap, r#"{"body":{"q":"race"}}"#, uid)
            .unwrap();
    {
        let (mut store, _) = spent_pay::storage::AuthorityStore::open(
            &canon_cap.path,
            &cfg_cap,
            &signer_cap,
            Some(&anchor_cap),
        )
        .unwrap();
        let q_att = store
            .record_quarantined_unpaid_success(
                "wk-cap-race-quarantine",
                &resolved_cap,
                uid,
                &cfg_cap,
                &signer_cap.key_fingerprint,
                &pd_cap,
                None,
                Some(200),
                "concurrent_race_unpaid_2xx",
            )
            .expect("post-send quarantine must never fail on max_work_keys");
        assert_eq!(
            q_att.state,
            spent_pay::work::AttemptStateKind::QuarantinedUnpaidSuccess
        );
    }
    let _ = fs::remove_dir_all(&base_cap);
}

#[test]
fn pre_wire_gate_agent_custody_closeout_honesty_health_and_list_has_more() {
    use spent_pay::ip_guard::DestinationPolicy;
    use spent_pay::ipc::{AdminListScope, AgentListScope, NextAction};
    use spent_pay::transport::{
        HttpRequestSpec, PreWireGateFn, SharedHttpTransport, TransportFault, TransportResult,
    };
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "par1");
    let rpc2 = MockRpcServer::start(100, now - 100, "par1");
    let uid = euid();

    // 1. Held-handshake pre-wire gate: pause after TCP connect -> 0 paid HTTP bytes hit the wire
    {
        let merchant = BlindWireMerchant::start(false, 2000);
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &format!("{}/v2/SECRET_RPC_API_TOKEN_1", rpc1.url()),
            &format!("{}/v2/SECRET_RPC_API_TOKEN_2", rpc2.url()),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let received_bytes = Arc::new(AtomicUsize::new(0));
        let rx_clone = Arc::clone(&received_bytes);
        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 512];
                if let Ok(n) = stream.read(&mut buf) {
                    rx_clone.fetch_add(n, Ordering::AcqRel);
                }
            }
        });

        let (tx_connected, rx_connected) = mpsc::channel();
        let (tx_release, rx_release) = mpsc::channel();
        let daemon_gate = Arc::clone(&auth.daemon);
        let client = thread::spawn(move || {
            let base_url = format!("http://{addr}");
            let shared = SharedHttpTransport::new(&DestinationPolicy::LoopbackRelay(addr), 2_000);
            let req = HttpRequestSpec {
                method: "POST",
                base_url: &base_url,
                resolved_path: "/pay",
                headers: vec![],
                body: Some(br#"{"q":"held-handshake"}"#),
                static_auth: None,
                timeout_ms: 2_000,
            };
            let gate: PreWireGateFn = Box::new(move || {
                tx_connected.send(()).unwrap();
                rx_release.recv().unwrap();
                daemon_gate.evaluate_pre_wire_paid_gate()
            });
            shared.execute_single_send_gated(&req, Some(gate))
        });

        rx_connected.recv_timeout(Duration::from_secs(3)).unwrap();
        let paused = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Pause {
                reason: Some("held_handshake_pause".into()),
            },
        );
        assert_eq!(paused.exit_code, 0);
        tx_release.send(()).unwrap();

        let (res, gate_reason) = client.join().unwrap();
        assert!(matches!(
            res,
            TransportResult::LocalAbort(TransportFault::PreDispatchIo)
        ));
        assert_eq!(gate_reason.as_deref(), Some("paused"));
        srv.join().unwrap();
        assert_eq!(
            received_bytes.load(Ordering::Acquire),
            0,
            "zero paid bytes may leave the wire when paused during held handshake"
        );

        assert_eq!(
            auth.daemon
                .handle_admin_request(uid, AdminRequest::Resume)
                .exit_code,
            0
        );
        auth.daemon.begin_shutdown_with_signal("SIGTERM");
        assert_eq!(
            auth.daemon.evaluate_pre_wire_paid_gate().err().as_deref(),
            Some("shutting_down")
        );
    }

    // 2. Live multi-account custody enforcement on AgentRequest::Call and AgentRequest::Withdraw
    {
        let merchant = BlindWireMerchant::start(false, 15_000);
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            Some(10_000),
            Some(100_000),
            Some(10),
        );
        let agent_uid = test_agent_uid();

        let pend = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-a3-custody".into(),
                params_json: r#"{"body":{"q":"a3"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(pend.exit_code, 2);
        let apr_ref = pend.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();

        // Drift root directory mode from 0710 -> 0755 while daemon is live
        fs::set_permissions(&auth.root_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let unpaid_before = merchant.unpaid_count();

        let drifted_call = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-a3-new".into(),
                params_json: r#"{"body":{"q":"new"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(drifted_call.exit_code, 3);
        assert_eq!(drifted_call.error_code(), Some("unauthorized"));
        assert_eq!(merchant.unpaid_count(), unpaid_before);
        assert_eq!(merchant.paid_count(), 0);

        let drifted_withdraw = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Withdraw {
                work_key: "wk-a3-custody".into(),
                approval_ref: apr_ref.clone(),
            },
        );
        assert_eq!(drifted_withdraw.exit_code, 3);
        assert_eq!(drifted_withdraw.error_code(), Some("unauthorized"));
        assert_eq!(
            auth.daemon.evaluate_pre_wire_paid_gate().err().as_deref(),
            Some("custody_violation")
        );

        // Restore root directory mode -> non-operator Approve must still return `unauthorized` BEFORE lookup,
        // and authorized agent Withdraw succeeds cleanly
        fs::set_permissions(&auth.root_dir, fs::Permissions::from_mode(0o710)).unwrap();
        let wrong_op = uid.saturating_add(99);
        let unauth_ap = auth.daemon.handle_admin_request(
            wrong_op,
            AdminRequest::Approve {
                approval_ref: "apr-00000000-0000-4000-8000-000000000099".into(),
                confirm: true,
                wait_secs: 5,
            },
        );
        assert_eq!(unauth_ap.exit_code, 3);
        assert_eq!(unauth_ap.error_code(), Some("unauthorized"));
        assert!(
            unauth_ap
                .error_message()
                .unwrap_or("")
                .contains("operator_uid")
        );
        let restored_withdraw = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Withdraw {
                work_key: "wk-a3-custody".into(),
                approval_ref: apr_ref,
            },
        );
        assert_eq!(restored_withdraw.exit_code, 0);
    }

    // 3. Closeout honesty: quarantined_unpaid_success & outcome_unknown -> "closed"; not_executed -> "not_executed_closed"
    {
        let merchant = BlindWireMerchant::start(false, 2500);
        let base_ts = now - 500;
        let rpc_c1 = MockRpcServer::start(500, base_ts, "clh");
        let rpc_c2 = MockRpcServer::start(500, base_ts, "clh");
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc_c1.url(),
            &rpc_c2.url(),
            None,
            None,
            Some(100_000),
            Some(20),
        );

        // 3a. Quarantined unpaid 200 -> resolve --close => "closed" (never "not_executed_closed")
        merchant.set_mode(MerchantMode::UnexpectedUnpaid200);
        let q_res = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-close-quarantined".into(),
                params_json: r#"{"body":{"q":"qu"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(q_res.exit_code, 4);
        let q_att = q_res.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let q_cl = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveClose {
                attempt_ref: q_att,
                reason: "acknowledged unpaid 200 quarantine".into(),
                confirm: true,
            },
        );
        assert_eq!(q_cl.exit_code, 0);
        assert_eq!(q_cl.data.as_ref().unwrap()["disposition"], "closed");
        let q_rep = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-close-quarantined".into(),
                params_json: r#"{"body":{"q":"qu"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(q_rep.exit_code, 3);
        assert_eq!(q_rep.error_code(), Some("work_closed"));
        assert_eq!(q_rep.next, NextAction::Done);
        assert_eq!(q_rep.data.as_ref().unwrap()["disposition"], "closed");

        // 3b. OutcomeUnknown -> resolve --close => "closed"
        merchant.set_mode(MerchantMode::DropAfterPaid);
        let u_res = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-close-unknown".into(),
                params_json: r#"{"body":{"q":"uk"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(u_res.exit_code, 4);
        let u_att = u_res.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let u_cl = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveClose {
                attempt_ref: u_att,
                reason: "closing unresolved unknown".into(),
                confirm: true,
            },
        );
        assert_eq!(u_cl.exit_code, 0);
        assert_eq!(u_cl.data.as_ref().unwrap()["disposition"], "closed");

        // 3c. Proven expired_unsettled + --not-executed --close => "not_executed_closed"
        let auth_ne = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc_c1.url(),
            &rpc_c2.url(),
            None,
            None,
            Some(100_000),
            Some(20),
        );
        let ne_call = auth_ne.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-close-not-exec".into(),
                params_json: r#"{"body":{"q":"ne"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(ne_call.exit_code, 4);
        let ne_att = ne_call.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let vb = ne_call.data.as_ref().unwrap()["payment"]["valid_before_unix"]
            .as_u64()
            .unwrap();
        let past_vb = (vb - base_ts) + 20;
        rpc_c1.set_finalized(past_vb);
        rpc_c2.set_finalized(past_vb);
        let lk = auth_ne.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveLookup {
                attempt_ref: ne_att.clone(),
            },
        );
        assert_eq!(lk.error_code(), Some("payment_expired_unexecuted"));
        let ne_cl = auth_ne.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveNotExecuted {
                attempt_ref: ne_att,
                reason: "proven absent and cancelled".into(),
                close: true,
                confirm: true,
            },
        );
        assert_eq!(ne_cl.exit_code, 0);
        assert_eq!(
            ne_cl.data.as_ref().unwrap()["disposition"],
            "not_executed_closed"
        );
        let ne_rep = auth_ne.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-close-not-exec".into(),
                params_json: r#"{"body":{"q":"ne"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(ne_rep.exit_code, 3);
        assert_eq!(ne_rep.error_code(), Some("work_closed"));
        assert_eq!(ne_rep.next, NextAction::Done);
        assert_eq!(
            ne_rep.data.as_ref().unwrap()["disposition"],
            "not_executed_closed"
        );
    }

    // 4. Health Tier-1 parity (data.health, actions, capacity) + list has_more on all 3 list ops
    {
        let merchant = BlindWireMerchant::start(false, 15_000);
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            Some(10_000),
            Some(100_000),
            Some(20),
        );
        let agent_uid = test_agent_uid();

        let h0 = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        assert_eq!(h0.exit_code, 0);
        let hd0 = h0.data.as_ref().unwrap();
        assert_eq!(hd0["health"], "ok");
        assert!(hd0.get("state").is_none());
        assert!(hd0["authority_uuid"].is_string());
        assert_eq!(hd0["lifecycle"], "running");
        assert_eq!(hd0["continuity_verified"], true);
        assert_eq!(hd0["actions"]["pending_approvals"], 0);
        assert_eq!(hd0["capacity"]["work_keys"], 0);
        assert!(hd0["capacity"]["work_keys_remaining"].as_u64().unwrap() > 0);

        // Create 2 pending approvals + 2 paid works to exercise all 3 paginated list ops
        for k in ["wk-ap-1", "wk-ap-2"] {
            let p = auth.daemon.handle_agent_request(
                agent_uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: k.into(),
                    params_json: r#"{"body":{"q":"ap"}}"#.into(),
                    max_amount: Some("20000".into()),
                    wait_secs: 5,
                },
            );
            assert_eq!(p.exit_code, 2);
        }
        merchant.set_amount(2000);
        let mut saved_receipt_1 = serde_json::Value::Null;
        for k in ["wk-ok-1", "wk-ok-2"] {
            let r = auth.daemon.handle_agent_request(
                agent_uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: k.into(),
                    params_json: r#"{"body":{"q":"ok"}}"#.into(),
                    max_amount: None,
                    wait_secs: 5,
                },
            );
            assert_eq!(r.exit_code, 0);
            if k == "wk-ok-1" {
                saved_receipt_1 = r.data.as_ref().unwrap()["receipt"].clone();
                assert!(saved_receipt_1.is_object());
            }
            assert!(r.data.as_ref().unwrap()["payment"].get("expiry").is_none());
            assert!(
                r.data.as_ref().unwrap()["payment"]
                    .get("valid_before_unix")
                    .is_some()
            );
            assert!(
                r.data.as_ref().unwrap()["payment"]
                    .get("settlement_ref")
                    .is_some()
            );
        }

        // Agent & admin inspect MUST expose stored `receipt` on paid attempts for crash recovery
        let agent_insp = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::InspectWork {
                work_key: "wk-ok-1".into(),
            },
        );
        assert_eq!(agent_insp.exit_code, 0);
        assert_eq!(
            agent_insp.data.as_ref().unwrap()["work"]["attempts"][0]["receipt"],
            saved_receipt_1
        );
        let admin_insp = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::InspectWork {
                work_key: "wk-ok-1".into(),
                cursor: None,
            },
        );
        assert_eq!(admin_insp.exit_code, 0);
        assert_eq!(
            admin_insp.data.as_ref().unwrap()["work"]["attempts"][0]["receipt"],
            saved_receipt_1
        );

        // op_list (agent) page 1 -> has_more: true, page 2 -> has_more: false
        let l1 = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::List {
                route: None,
                since_unix: None,
                limit: Some(1),
                cursor: None,
                scope: AgentListScope::Works,
            },
        );
        assert_eq!(l1.exit_code, 0);
        assert_eq!(l1.data.as_ref().unwrap()["has_more"], true);
        let c1 = l1.data.as_ref().unwrap()["next_cursor"]
            .as_str()
            .unwrap()
            .to_owned();
        let l2 = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::List {
                route: None,
                since_unix: None,
                limit: Some(1),
                cursor: Some(c1),
                scope: AgentListScope::Works,
            },
        );
        assert_eq!(l2.exit_code, 0);
        assert_eq!(l2.data.as_ref().unwrap()["has_more"], false);
        assert!(l2.data.as_ref().unwrap()["next_cursor"].is_null());

        // op_admin_list_pending_approvals page 1 -> has_more: true, page 2 -> has_more: false
        let pa1 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::List {
                route: None,
                since_unix: None,
                limit: Some(1),
                cursor: None,
                scope: AdminListScope::PendingApprovals,
            },
        );
        assert_eq!(pa1.exit_code, 0);
        assert_eq!(pa1.data.as_ref().unwrap()["has_more"], true);
        let pc1 = pa1.data.as_ref().unwrap()["next_cursor"]
            .as_str()
            .unwrap()
            .to_owned();
        let pa2 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::List {
                route: None,
                since_unix: None,
                limit: Some(1),
                cursor: Some(pc1),
                scope: AdminListScope::PendingApprovals,
            },
        );
        assert_eq!(pa2.exit_code, 0);
        assert_eq!(pa2.data.as_ref().unwrap()["has_more"], false);
        assert!(pa2.data.as_ref().unwrap()["next_cursor"].is_null());

        // op_admin_list_needs_action page 1 -> has_more: true, page 2 -> has_more: false
        let na1 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::List {
                route: None,
                since_unix: None,
                limit: Some(1),
                cursor: None,
                scope: AdminListScope::NeedsAction,
            },
        );
        assert_eq!(na1.exit_code, 0);
        assert_eq!(na1.data.as_ref().unwrap()["has_more"], true);
        let nc1 = na1.data.as_ref().unwrap()["next_cursor"]
            .as_str()
            .unwrap()
            .to_owned();
        let na2 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::List {
                route: None,
                since_unix: None,
                limit: Some(1),
                cursor: Some(nc1),
                scope: AdminListScope::NeedsAction,
            },
        );
        assert_eq!(na2.exit_code, 0);
        assert_eq!(na2.data.as_ref().unwrap()["has_more"], false);
        assert!(na2.data.as_ref().unwrap()["next_cursor"].is_null());
    }
}

#[test]
fn health_action_buckets_sidecar_symlink_static_probe_gate_and_rpc_chain_id() {
    use std::io::Read;
    use std::net::TcpListener;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    let now = now_unix_secs() as u64;
    let base_ts = now - 500;
    let uid = euid();

    // 1. Health action buckets (replacement_required, blocked_works, retryable_works) + deduped authority keys
    {
        let merchant = BlindWireMerchant::start(false, 2500);
        let rpc1 = MockRpcServer::start(500, base_ts, "hbk");
        let rpc2 = MockRpcServer::start(500, base_ts, "hbk");
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            None,
            Some(100_000),
            Some(20),
        );

        let h0 = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        let d0 = h0.data.as_ref().unwrap();
        assert_eq!(d0["health"], "ok");
        assert_eq!(d0["actions"]["replacement_required"], 0);
        assert_eq!(d0["actions"]["blocked_works"], 0);
        assert_eq!(d0["actions"]["retryable_works"], 0);
        let auth_obj = d0["authority"].as_object().unwrap();
        for dup in [
            "authority_uuid",
            "lifecycle",
            "continuity_verified",
            "admission_seq",
        ] {
            assert!(
                !auth_obj.contains_key(dup),
                "health.data.authority must not duplicate top-level '{dup}'"
            );
        }

        // Drop paid -> resolve --lookup (expired) -> resolve --not-executed (without --close)
        merchant.set_mode(MerchantMode::DropAfterPaid);
        let unk = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-health-repl".into(),
                params_json: r#"{"body":{"q":"r"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(unk.exit_code, 4);
        let att_ref = unk.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let vb = unk.data.as_ref().unwrap()["payment"]["valid_before_unix"]
            .as_u64()
            .unwrap();
        rpc1.set_finalized((vb - base_ts) + 20);
        rpc2.set_finalized((vb - base_ts) + 20);

        let lk = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveLookup {
                attempt_ref: att_ref.clone(),
            },
        );
        assert_eq!(lk.exit_code, 4);
        assert_eq!(lk.error_code(), Some("payment_expired_unexecuted"));

        let ne = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveNotExecuted {
                attempt_ref: att_ref.clone(),
                reason: "confirmed absent".into(),
                close: false,
                confirm: true,
            },
        );
        assert_eq!(ne.exit_code, 0);

        // Must STILL report health == "needs_operator" with replacement_required == 1!
        let h_repl = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        let dr = h_repl.data.as_ref().unwrap();
        assert_eq!(dr["health"], "needs_operator");
        assert_eq!(dr["actions"]["unresolved_works"], 0);
        assert_eq!(dr["actions"]["replacement_required"], 1);
        assert_eq!(dr["actions"]["blocked_works"], 0);
        assert_eq!(dr["counts"]["unresolved_attempts"], 0);

        // Replace and succeed -> health returns to "ok" with replacement_required == 0
        merchant.set_mode(MerchantMode::Normal200);
        let rep = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveReplace {
                attempt_ref: att_ref,
                params_json: r#"{"body":{"q":"r2"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
                confirm: true,
            },
        );
        assert_eq!(rep.exit_code, 0);
        let h_done = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        assert_eq!(h_done.data.as_ref().unwrap()["health"], "ok");
        assert_eq!(
            h_done.data.as_ref().unwrap()["actions"]["replacement_required"],
            0
        );

        // In-flight paid call MUST report health == "waiting" (not falsely "needs_operator")
        merchant.set_mode(MerchantMode::DelayPaidMs(600));
        let d_inf = Arc::clone(&auth.daemon);
        let inf_t = thread::spawn(move || {
            d_inf.handle_agent_request(
                uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: "wk-health-inflight".into(),
                    params_json: r#"{"body":{"q":"inf"}}"#.into(),
                    max_amount: None,
                    wait_secs: 5,
                },
            )
        });
        let mut saw_waiting = false;
        for _ in 0..40 {
            let hw = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
            let dw = hw.data.as_ref().unwrap();
            if dw["actions"]["in_flight"].as_u64().unwrap_or(0) >= 1 {
                assert_eq!(
                    dw["health"], "waiting",
                    "healthy in-flight paid call must report health='waiting', got: {dw}"
                );
                saw_waiting = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let inf_res = inf_t.join().unwrap();
        assert_eq!(inf_res.exit_code, 0);
        assert!(saw_waiting, "never observed in-flight waiting state");
    }

    // 2. Wrong-chain RPC fails closed during resolve --lookup without consuming lookup budget
    {
        let merchant = BlindWireMerchant::start(false, 2500);
        let rpc1 = MockRpcServer::start(500, base_ts, "wch");
        let rpc2 = MockRpcServer::start(500, base_ts, "wch");
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &format!("{}/v2/SECRET_RPC_API_TOKEN_1", rpc1.url()),
            &format!("{}/v2/SECRET_RPC_API_TOKEN_2", rpc2.url()),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        merchant.set_mode(MerchantMode::DropAfterPaid);
        let unk = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-wrong-chain".into(),
                params_json: r#"{"body":{"q":"wc"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(unk.exit_code, 4);
        let att_ref = unk.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let vb = unk.data.as_ref().unwrap()["payment"]["valid_before_unix"]
            .as_u64()
            .unwrap();
        rpc1.set_finalized((vb - base_ts) + 20);
        rpc2.set_finalized((vb - base_ts) + 20);
        rpc1.set_chain_id(84532);
        rpc2.set_chain_id(84532);

        let bad_lk = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveLookup {
                attempt_ref: att_ref.clone(),
            },
        );
        assert_eq!(bad_lk.exit_code, 4);
        assert_eq!(bad_lk.error_code(), Some("rpc_quorum_failed"));
        let bad_msg = bad_lk.error.as_ref().unwrap().message.as_str();
        assert!(
            !bad_msg.contains("SECRET_RPC_API_TOKEN"),
            "RPC URL credentials must never leak in rpc_quorum_failed message: {bad_msg}"
        );
        assert!(bad_msg.contains("rpc1"), "expected ordinal rpc1: {bad_msg}");

        let insp = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::InspectWork {
                work_key: "wk-wrong-chain".into(),
                cursor: None,
            },
        );
        assert_eq!(
            insp.data.as_ref().unwrap()["work"]["attempts"][0]["lookup_count"],
            0,
            "wrong-chain rpc_quorum_failed must not burn lookup budget"
        );
    }

    // 3. Mid-run symlink SQLite sidecar (-wal/-journal) fails closed on witnessed write & health
    {
        let merchant = BlindWireMerchant::start(false, 2000);
        let rpc1 = MockRpcServer::start(100, now - 100, "sym");
        let rpc2 = MockRpcServer::start(100, now - 100, "sym");
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &format!("{}/v2/SECRET_RPC_API_TOKEN_1", rpc1.url()),
            &format!("{}/v2/SECRET_RPC_API_TOKEN_2", rpc2.url()),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        let decoy = auth.root_dir.join("decoy.txt");
        fs::write(&decoy, b"decoy").unwrap();
        let journal_sym = auth.root_dir.join("effects.sqlite3-journal");
        symlink(&decoy, &journal_sym).unwrap();

        let h_sym = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        assert_eq!(h_sym.data.as_ref().unwrap()["continuity_verified"], false);
        assert_eq!(h_sym.data.as_ref().unwrap()["health"], "needs_operator");

        let pause_sym = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Pause {
                reason: Some("should_fail_closed".into()),
            },
        );
        assert_eq!(pause_sym.exit_code, 4);
        assert_eq!(pause_sym.error_code(), Some("storage_fault"));
        let post_sym_call = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-after-symlink".into(),
                params_json: r#"{"body":{"q":"s"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(post_sym_call.exit_code, 4);
        assert_eq!(post_sym_call.error_code(), Some("continuity_failed"));
    }

    // 4. Held-handshake pause blocks static-credential unpaid probe before HTTP byte 0 leaves wire
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let received_bytes = Arc::new(AtomicUsize::new(0));
        let rx_bytes = Arc::clone(&received_bytes);
        let (tx_acc, rx_acc) = mpsc::channel();
        let (tx_done, rx_done) = mpsc::channel();

        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                tx_acc.send(()).unwrap();
                let _ = rx_done.recv_timeout(Duration::from_secs(3));
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                let mut buf = [0u8; 512];
                if let Ok(n) = stream.read(&mut buf) {
                    rx_bytes.fetch_add(n, Ordering::AcqRel);
                }
            }
        });

        let rpc1 = MockRpcServer::start(100, now - 100, "spg");
        let rpc2 = MockRpcServer::start(100, now - 100, "spg");
        let auth = TestAuthority::create(
            false,
            &format!("http://{addr}"),
            &rpc1.url(),
            &rpc2.url(),
            Some("super_secret_static_key_99"),
            None,
            Some(100_000),
            Some(10),
        );

        let paused = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Pause {
                reason: Some("pre_probe_pause".into()),
            },
        );
        assert_eq!(paused.exit_code, 0);

        // Even directly invoking run_unpaid_probe (or resuming -> pausing mid-handshake) must block via gate:
        // Verify pre-wire gate directly on a paused authority with static credential returns 0 bytes on wire
        assert_eq!(
            auth.daemon.evaluate_pre_wire_paid_gate().err().as_deref(),
            Some("paused")
        );
        assert_eq!(
            auth.daemon
                .handle_admin_request(uid, AdminRequest::Resume)
                .exit_code,
            0
        );

        // Trigger a real AgentRequest::Call against the accepting TCP socket and pause immediately after connect
        let d_call = Arc::clone(&auth.daemon);
        let call_t = thread::spawn(move || {
            d_call.handle_agent_request(
                uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: "wk-static-probe-gate".into(),
                    params_json: r#"{"body":{"q":"probe"}}"#.into(),
                    max_amount: None,
                    wait_secs: 5,
                },
            )
        });

        // Wait for connection, pause, release server
        let _ = rx_acc.recv_timeout(Duration::from_secs(3));
        let _ = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Pause {
                reason: Some("during_static_probe".into()),
            },
        );
        let _ = tx_done.send(());
        let _ = call_t.join().unwrap();
        srv.join().unwrap();

        // Now verify deterministic held-handshake pause with static_credential sends strictly 0 bytes
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let rx_bytes2 = Arc::new(AtomicUsize::new(0));
        let rx_b2 = Arc::clone(&rx_bytes2);
        let srv2 = thread::spawn(move || {
            if let Ok((mut s, _)) = listener2.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 512];
                if let Ok(n) = s.read(&mut buf) {
                    rx_b2.fetch_add(n, Ordering::AcqRel);
                }
            }
        });
        let auth2 = TestAuthority::create(
            false,
            &format!("http://{addr2}"),
            &rpc1.url(),
            &rpc2.url(),
            Some("super_secret_static_key_99"),
            None,
            Some(100_000),
            Some(10),
        );
        assert_eq!(
            auth2
                .daemon
                .handle_admin_request(
                    uid,
                    AdminRequest::Pause {
                        reason: Some("already_paused".into())
                    }
                )
                .exit_code,
            0
        );
        let res_p = auth2.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-static-paused".into(),
                params_json: r#"{"body":{"q":"p"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(res_p.exit_code, 2);
        assert_eq!(res_p.error_code(), Some("paused"));
        drop(auth2);
        // Connect once to unblock accept() cleanly
        let _ = std::net::TcpStream::connect(addr2);
        srv2.join().unwrap();
        assert_eq!(rx_bytes2.load(Ordering::Acquire), 0);
    }

    // 5. Approval pending creation AND replay emit identical clear-signing fields (F8)
    {
        let merchant = BlindWireMerchant::start(false, 7500);
        let rpc1 = MockRpcServer::start(100, now - 100, "aprep");
        let rpc2 = MockRpcServer::start(100, now - 100, "aprep");
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            Some(5000),
            Some(100_000),
            Some(10),
        );
        let agent_uid = test_agent_uid();
        let ap1 = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-ap-replay-display".into(),
                params_json: r#"{"body":{"q":"a"}}"#.into(),
                max_amount: None,
                wait_secs: 0,
            },
        );
        assert_eq!(ap1.exit_code, 2);
        assert_eq!(ap1.error_code(), Some("approval_pending"));
        let d1 = ap1.data.as_ref().unwrap();
        assert_eq!(d1["asset_symbol"], "USDC");
        assert_eq!(d1["original_quoted_amount_display"], "0.007500 USDC");

        let ap2 = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-ap-replay-display".into(),
                params_json: r#"{"body":{"q":"a"}}"#.into(),
                max_amount: None,
                wait_secs: 0,
            },
        );
        assert_eq!(ap2.exit_code, 2);
        assert_eq!(ap2.error_code(), Some("approval_pending"));
        let d2 = ap2.data.as_ref().unwrap();
        assert_eq!(d2["asset_symbol"], "USDC");
        assert_eq!(d2["original_quoted_amount_display"], "0.007500 USDC");
        assert_eq!(
            d2["approved_max_amount_display"],
            d1["approved_max_amount_display"]
        );
        assert_eq!(d2["recipient"], d1["recipient"]);
    }
}

#[test]
fn rpc_block_mismatch_secret_echo_retry_clock_rollback_and_breaker_regressions() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use common::TEST_KEY_HEX;
    use serde_json::{Value, json};
    use spent_pay::daemon::TargetDaemon;
    use spent_pay::ipc::AdminListScope;
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let uid = euid();
    let agent_uid = test_agent_uid();
    let now = now_unix_secs() as u64;

    // 1. Compromised RPC1 returning 0x65 on "finalized" and number="0x1" with RPC2's
    // hash/timestamp on "0x64" must fail closed with rpc_quorum_failed (never payment_expired_unexecuted).
    {
        let merchant = BlindWireMerchant::start(true, 1000);
        merchant.set_mode(MerchantMode::DropAfterPaid);
        let h100 = format!("0x{}", "ab".repeat(32));
        let h101 = format!("0x{}", "cd".repeat(32));
        let ts100 = now + 120;

        let spawn_rpc = |spoof_block_num: bool| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop2 = Arc::clone(&stop);
            let h100c = h100.clone();
            let h101c = h101.clone();
            listener.set_nonblocking(true).unwrap();
            let handle = thread::spawn(move || {
                while !stop2.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            let Some((_, _, body_bytes)) = common::read_http_request(&mut s) else {
                                continue;
                            };
                            let req: Value =
                                serde_json::from_slice(&body_bytes).unwrap_or(json!({}));
                            let id = req["id"].clone();
                            let method = req["method"].as_str().unwrap_or("");
                            let result = match method {
                                "eth_chainId" => json!("0x1079"),
                                "eth_getBlockByNumber" => {
                                    let tag = req["params"][0].as_str().unwrap_or("");
                                    if tag == "finalized" {
                                        if spoof_block_num {
                                            json!({
                                                "number": "0x65",
                                                "hash": h101c,
                                                "timestamp": format!("0x{:x}", ts100 + 2),
                                            })
                                        } else {
                                            json!({
                                                "number": "0x64",
                                                "hash": h100c,
                                                "timestamp": format!("0x{:x}", ts100),
                                            })
                                        }
                                    } else if tag == "0x64" {
                                        json!({
                                            "number": if spoof_block_num { "0x1" } else { "0x64" },
                                            "hash": h100c,
                                            "timestamp": format!("0x{:x}", ts100),
                                        })
                                    } else {
                                        json!({
                                            "number": tag,
                                            "hash": h100c,
                                            "timestamp": format!("0x{:x}", ts100.saturating_sub(300)),
                                        })
                                    }
                                }
                                "eth_getLogs" => json!([]),
                                _ => json!(null),
                            };
                            let resp_body =
                                json!({"jsonrpc":"2.0","id":id,"result":result}).to_string();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                resp_body.len(),
                                resp_body
                            );
                            let _ = s.write_all(resp.as_bytes());
                            let _ = s.flush();
                            let _ = s.shutdown(std::net::Shutdown::Write);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            (format!("http://{addr}"), stop, handle)
        };

        let (rpc1_url, s1, h1) = spawn_rpc(true);
        let (rpc2_url, s2, h2) = spawn_rpc(false);
        let auth = TestAuthority::create(
            true,
            &merchant.base_url(),
            &rpc1_url,
            &rpc2_url,
            None,
            None,
            Some(100_000),
            Some(10),
        );
        let call_r = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-a1-spoof-height".into(),
                params_json: r#"{"body":{"q":"a1"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(call_r.exit_code, 4);
        let att_ref = call_r.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let lkup = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveLookup {
                attempt_ref: att_ref,
            },
        );
        assert_eq!(lkup.exit_code, 4);
        assert_eq!(lkup.error_code(), Some("rpc_quorum_failed"));
        s1.store(true, Ordering::Release);
        s2.store(true, Ordering::Release);
        let _ = h1.join();
        let _ = h2.join();
    }

    // 2. Static credential echoed inside valid 402 Tempo realm fails closed without
    // leaking secret or persisting an approval.
    {
        let secret = "super_secret_realm_token_42";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let req_b64 = URL_SAFE_NO_PAD.encode(
            json!({
                "amount": "8000",
                "currency": spent_pay::rail::crypto::TEMPO_USDCE_ADDRESS,
                "recipient": TEST_RECIPIENT,
                "methodDetails": { "chainId": 4217, "feePayer": true }
            })
            .to_string()
            .as_bytes(),
        );
        let srv = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = common::read_http_request(&mut s);
                let hdr = format!(
                    "Payment id=\"sec1\", realm=\"{secret}\", method=\"tempo\", intent=\"charge\", request=\"{req_b64}\""
                );
                let resp = format!(
                    "HTTP/1.1 402 Payment Required\r\nWWW-Authenticate: {hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        });
        let rpc1 = MockRpcServer::start(100, now - 100, "a2");
        let rpc2 = MockRpcServer::start(100, now - 100, "a2");
        let auth = TestAuthority::create(
            true,
            &format!("http://{addr}"),
            &rpc1.url(),
            &rpc2.url(),
            Some(secret),
            Some(5000),
            Some(100_000),
            Some(10),
        );
        let res = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-a2-realm-echo".into(),
                params_json: r#"{"body":{"q":"echo"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        srv.join().unwrap();
        assert_eq!(res.exit_code, 3);
        assert_eq!(res.error_code(), Some("challenge_invalid"));
        let serialized = serde_json::to_string(&res).unwrap();
        assert!(!serialized.contains(secret));
        let pend = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::List {
                route: None,
                since_unix: None,
                limit: Some(50),
                cursor: None,
                scope: AdminListScope::PendingApprovals,
            },
        );
        assert_eq!(pend.exit_code, 0);
        assert_eq!(
            pend.data.as_ref().unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    // 3. Approval -> pre-wire aborted_local -> resubmit -> re-approve -> succeeds on rev 0 with 1 paid request.
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let paid_hits = Arc::new(AtomicUsize::new(0));
        let paid_hits_c = Arc::clone(&paid_hits);
        let x402_b64 = base64::engine::general_purpose::STANDARD.encode(
            json!({
                "x402Version": 2,
                "accepts": [{
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": spent_pay::rail::crypto::BASE_USDC_ADDRESS,
                    "payTo": TEST_RECIPIENT,
                    "amount": "7500",
                    "maxTimeoutSeconds": 60,
                    "extra": { "name": "USD Coin", "version": "2" }
                }]
            })
            .to_string()
            .as_bytes(),
        );
        let (tx_drop_listener, rx_drop_listener) = std::sync::mpsc::channel::<()>();
        let (tx_rebound, rx_rebound) = std::sync::mpsc::channel::<()>();
        let srv = thread::spawn(move || {
            let write_reply = |s: &mut std::net::TcpStream, is_paid: bool| {
                if is_paid {
                    paid_hits_c.fetch_add(1, Ordering::AcqRel);
                    let body = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else {
                    let resp = format!(
                        "HTTP/1.1 402 Payment Required\r\nPAYMENT-REQUIRED: {x402_b64}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            };
            let serve_one = |l: &TcpListener| {
                let (mut s, _) = l.accept().unwrap();
                let is_paid = common::read_http_request(&mut s)
                    .map(|(_, hdrs, _)| hdrs.contains_key("payment-signature"))
                    .unwrap_or(false);
                write_reply(&mut s, is_paid);
            };
            // Req 1: initial agent call unpaid 402 -> approval_pending
            serve_one(&listener);
            // Req 2: approve #1 refresh unpaid 402 -> drop listener BEFORE writing 402 so paid connect deterministically hits ECONNREFUSED -> aborted_local
            {
                let (mut s2, _) = listener.accept().unwrap();
                let is_paid = common::read_http_request(&mut s2)
                    .map(|(_, hdrs, _)| hdrs.contains_key("payment-signature"))
                    .unwrap_or(false);
                drop(listener);
                write_reply(&mut s2, is_paid);
            }
            let _ = rx_drop_listener.recv();
            let listener2 = TcpListener::bind(addr).unwrap();
            let _ = tx_rebound.send(());
            // Req 3: retry agent call unpaid 402 -> fresh approval_pending
            serve_one(&listener2);
            // Req 4: approve #2 refresh unpaid 402
            serve_one(&listener2);
            // Req 5: approve #2 paid dispatch -> 200 OK
            serve_one(&listener2);
        });

        let rpc1 = MockRpcServer::start(100, now - 100, "a4");
        let rpc2 = MockRpcServer::start(100, now - 100, "a4");
        let auth = TestAuthority::create(
            false,
            &format!("http://{addr}"),
            &rpc1.url(),
            &rpc2.url(),
            None,
            Some(5000),
            Some(100_000),
            Some(10),
        );
        let c1 = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-a4-retry-after-abort".into(),
                params_json: r#"{"body":{"q":"a4"}}"#.into(),
                max_amount: None,
                wait_secs: 0,
            },
        );
        assert_eq!(c1.exit_code, 2);
        let apr1 = c1.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();

        let ap1 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Approve {
                approval_ref: apr1,
                confirm: true,
                wait_secs: 5,
            },
        );
        assert_eq!(ap1.exit_code, 2);
        assert_eq!(ap1.error_code(), Some("aborted_local"));
        assert_eq!(paid_hits.load(Ordering::Acquire), 0);

        let _ = tx_drop_listener.send(());
        rx_rebound.recv().unwrap();

        let c2 = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-a4-retry-after-abort".into(),
                params_json: r#"{"body":{"q":"a4"}}"#.into(),
                max_amount: None,
                wait_secs: 0,
            },
        );
        assert_eq!(c2.exit_code, 2);
        assert_eq!(c2.error_code(), Some("approval_pending"));
        let apr2 = c2.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();

        let ap2 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Approve {
                approval_ref: apr2,
                confirm: true,
                wait_secs: 5,
            },
        );
        srv.join().unwrap();
        assert_eq!(ap2.exit_code, 0, "ap2={ap2:?}");
        assert_eq!(ap2.data.as_ref().unwrap()["revision"], 0);
        assert_eq!(paid_hits.load(Ordering::Acquire), 1);
    }

    // 4. Live clock-discontinuity check inside evaluate_pre_wire_paid_gate latches rollback
    // while daemon is running (clock_discontinuity starts NULL, continuity_verified is true).
    {
        let merchant = BlindWireMerchant::start(false, 1000);
        let rpc1 = MockRpcServer::start(100, now - 100, "a7");
        let rpc2 = MockRpcServer::start(100, now - 100, "a7");
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        let future_hw = (now as i64) + 120;
        let conn = rusqlite::Connection::open(auth.root_dir.join("effects.sqlite3")).unwrap();
        conn.execute(
            "UPDATE authority SET clock_high_water_unix = ?1 WHERE id = 1",
            rusqlite::params![future_hw],
        )
        .unwrap();
        let auth_val: Value = conn
            .query_row(
                "SELECT authority_uuid, root_path, target_origin, rail, chain, asset,
                        payer_address, key_fingerprint, lifecycle_state, pause_reason,
                        admission_seq, continuity_seq, prev_witness_digest, seal_seq,
                        seal_commitment, policy_digest, clock_high_water_unix, clock_discontinuity
                 FROM authority WHERE id = 1",
                [],
                |r| {
                    Ok(json!({
                        "authority_uuid": r.get::<_, String>(0)?,
                        "root_path": r.get::<_, String>(1)?,
                        "target_origin": r.get::<_, String>(2)?,
                        "rail": r.get::<_, String>(3)?,
                        "chain": r.get::<_, String>(4)?,
                        "asset": r.get::<_, String>(5)?,
                        "payer_address": r.get::<_, String>(6)?,
                        "key_fingerprint": r.get::<_, String>(7)?,
                        "lifecycle_state": r.get::<_, String>(8)?,
                        "pause_reason": r.get::<_, Option<String>>(9)?,
                        "admission_seq": r.get::<_, i64>(10)? as u64,
                        "continuity_seq": r.get::<_, i64>(11)? as u64,
                        "prev_witness_digest": r.get::<_, Option<String>>(12)?,
                        "seal_seq": r.get::<_, i64>(13)? as u64,
                        "seal_commitment": r.get::<_, String>(14)?,
                        "policy_digest": r.get::<_, String>(15)?,
                        "clock_high_water_unix": r.get::<_, i64>(16)?,
                        "clock_discontinuity": r.get::<_, Option<String>>(17)?,
                    }))
                },
            )
            .unwrap();
        drop(conn);
        let new_auth_digest = spent_pay::json_strict::sha256_hex_parts(&[
            b"spent-pay.authority.v1\0",
            spent_pay::json_strict::canonical_json(&auth_val).as_bytes(),
        ]);
        let wpath = std::fs::read_dir(&auth.anchor_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("witness"))
            .unwrap();
        let wraw = std::fs::read_to_string(&wpath).unwrap();
        let mut wjson: Value = serde_json::from_str(wraw.split_once('\n').unwrap().1).unwrap();
        wjson["authority_digest"] = json!(new_auth_digest);
        let updated_w = format!(
            "SPENT-PAY-WITNESS-1\n{}\n",
            spent_pay::json_strict::canonical_json(&wjson)
        );
        std::fs::write(&wpath, updated_w).unwrap();
        std::fs::set_permissions(&wpath, std::fs::Permissions::from_mode(0o600)).unwrap();

        let pre_h = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        assert_eq!(pre_h.data.as_ref().unwrap()["continuity_verified"], true);
        assert!(pre_h.data.as_ref().unwrap()["clock_discontinuity"].is_null());

        let gate_res = auth.daemon.evaluate_pre_wire_paid_gate();
        assert_eq!(gate_res.err().as_deref(), Some("clock_discontinuity"));
        let post_h = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        assert!(
            post_h.data.as_ref().unwrap()["clock_discontinuity"].is_string(),
            "expected clock_discontinuity latched live: {post_h:?}"
        );
    }

    // 5. pause+resume preserves traffic monotonic epoch (min_spacing_ms works cleanly),
    // and pre-wire ECONNREFUSED outages feed record_transport_outage to open the circuit breaker.
    {
        let merchant = BlindWireMerchant::start(false, 1000);
        let rpc1 = MockRpcServer::start(100, now - 100, "a8");
        let rpc2 = MockRpcServer::start(100, now - 100, "a8");
        let id = spent_pay::os::random_uuid_v4().unwrap();
        let base_dir = std::path::PathBuf::from(format!("/tmp/sp-a8-{}", &id[..8]));
        let root_dir = base_dir.join("r");
        let anchor_dir = base_dir.join("a");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&anchor_dir).unwrap();
        std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&anchor_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(root_dir.join("signing_key"), format!("{TEST_KEY_HEX}\n")).unwrap();
        std::fs::set_permissions(
            root_dir.join("signing_key"),
            std::fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        let cfg_txt = format!(
            "[authority]\norigin = \"{}\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"{}\", \"{}\"]\nloopback_relay = \"{}\"\n[authority.limits]\nmin_spacing_ms = 200\n[routes.pay]\nmethod = \"POST\"\npath = \"/v1/query\"\nunpaid_challenge_safe = true\nmax_amount = \"10000\"\nrecipients = [\"{}\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            merchant.base_url(),
            spent_pay::rail::crypto::BASE_USDC_ADDRESS,
            rpc1.url(),
            rpc2.url(),
            merchant.base_url(),
            TEST_RECIPIENT,
        );
        std::fs::write(root_dir.join("target.toml"), &cfg_txt).unwrap();
        std::fs::set_permissions(
            root_dir.join("target.toml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let canon = spent_pay::os::canonicalize_root_and_check_sockets(&root_dir).unwrap();
        let rfd = spent_pay::os::open_dir_nofollow(&canon.path).unwrap();
        let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
        let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
        let pd = cfg.policy_digest().unwrap();
        let _store = spent_pay::storage::AuthorityStore::init(
            &canon.path,
            &cfg,
            &signer,
            &pd,
            Some(&anchor_dir),
        )
        .unwrap();
        drop(_store);
        let daemon = TargetDaemon::open(canon, Some(&anchor_dir)).unwrap();

        let r1 = daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-spacing-1".into(),
                params_json: r#"{"body":{"q":"1"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(r1.exit_code, 0);
        assert_eq!(
            daemon
                .handle_admin_request(
                    uid,
                    AdminRequest::Pause {
                        reason: Some("p".into())
                    }
                )
                .exit_code,
            0
        );
        thread::sleep(Duration::from_millis(250));
        assert_eq!(
            daemon
                .handle_admin_request(uid, AdminRequest::Resume)
                .exit_code,
            0
        );
        // After sleeping > min_spacing_ms and pausing/resuming, traffic_epoch_instant must NOT reset;
        // the next call must proceed immediately instead of being deferred forever.
        let r2 = daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-spacing-2".into(),
                params_json: r#"{"body":{"q":"2"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(r2.exit_code, 0, "r2={r2:?}");
        let _ = std::fs::remove_dir_all(&base_dir);

        // Pre-wire ECONNREFUSED transport outages must advance the breaker to Open.
        let dead_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_l.local_addr().unwrap();
        drop(dead_l);
        let auth_dead = TestAuthority::create(
            false,
            &format!("http://{dead_addr}"),
            &rpc1.url(),
            &rpc2.url(),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        let mut saw_breaker_open = false;
        for i in 0..5 {
            let r = auth_dead.daemon.handle_agent_request(
                uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: format!("wk-outage-{i}"),
                    params_json: r#"{"body":{"q":"dead"}}"#.into(),
                    max_amount: None,
                    wait_secs: 5,
                },
            );
            assert_eq!(r.exit_code, 2);
            if r.error_code() == Some("circuit_breaker_open") {
                saw_breaker_open = true;
                break;
            }
        }
        assert!(
            saw_breaker_open,
            "pre-wire ECONNREFUSED outages must feed breaker to Open"
        );
    }
}

#[test]
fn tempo_receive_policy_guard_reconciliation_matrix_and_query_rpc_url() {
    use common::TempoGuardTx;

    let now = now_unix_secs() as u64;
    let base_ts = now - 500;
    let merchant = BlindWireMerchant::start(true, 4000);
    let rpc1 = MockRpcServer::start(500, base_ts, "tguard");
    let rpc2 = MockRpcServer::start(500, base_ts, "tguard");
    rpc1.set_chain_id(4217);
    rpc2.set_chain_id(4217);
    let rpc1_q = format!("{}?apikey=secret1", rpc1.url());
    let rpc2_q = format!("{}?apikey=secret2", rpc2.url());
    let auth = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1_q,
        &rpc2_q,
        None,
        None,
        Some(100_000),
        Some(20),
    );
    let uid = euid();
    let payer = auth.daemon.signer.payer_eip55.clone();
    let currency_lower = spent_pay::rail::crypto::TEMPO_USDCE_ADDRESS.to_ascii_lowercase();

    // 1. Exact TIP-1028 guard diversion with opaque future receipt_version=99 -> payment_settled_unfulfilled,
    // blocking --not-executed and --replace, while query-only RPC URLs preserve /?apikey=secret without trailing slash.
    merchant.set_mode(MerchantMode::DropAfterPaid);
    let c1 = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-guard-exact".into(),
            params_json: r#"{"body":{"q":"guard1"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(c1.exit_code, 4);
    let att1 = c1.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let memo1 = c1.data.as_ref().unwrap()["payment"]["auth_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let vb1 = c1.data.as_ref().unwrap()["payment"]["valid_before_unix"]
        .as_u64()
        .unwrap();
    let g_bn = (vb1 - base_ts).saturating_sub(5);
    let g_tx = TempoGuardTx {
        tx_hash: "0x1111111111111111111111111111111111111111111111111111111111111111".into(),
        block_number: g_bn,
        block_hash: rpc1.block_hash(g_bn),
        from: payer.clone(),
        to: TEST_RECIPIENT.into(),
        blocked_receiver: None,
        amount: 4000,
        memo: memo1,
        receipt_version: 99,
        omit_transfer_blocked: false,
        multi_call: false,
        currency_lower: currency_lower.clone(),
    };
    rpc1.add_tempo_guard_tx(g_tx.clone());
    rpc2.add_tempo_guard_tx(g_tx);
    let past_vb = (vb1 - base_ts) + 30;
    rpc1.set_finalized(past_vb);
    rpc2.set_finalized(past_vb);

    let lk1 = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveLookup {
            attempt_ref: att1.clone(),
        },
    );
    assert_eq!(lk1.exit_code, 4);
    assert_eq!(
        lk1.error_code(),
        Some("payment_settled_unfulfilled"),
        "diverted guard transfer must reconcile as settled, never expired: {lk1:?}"
    );
    assert_eq!(
        lk1.data.as_ref().unwrap()["payment"]["settlement_ref"].as_str(),
        Some("0x1111111111111111111111111111111111111111111111111111111111111111")
    );
    assert!(
        rpc1.recorded_request_lines()
            .iter()
            .all(|l| l.starts_with("POST /?apikey=secret1 HTTP/1.1")),
        "query-only RPC URL must not append trailing slash: {:?}",
        rpc1.recorded_request_lines()
    );
    let ne1 = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att1.clone(),
            reason: "should refuse".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(ne1.exit_code, 3);
    let rep1 = auth.daemon.handle_admin_request(
        uid,
        AdminRequest::ResolveReplace {
            attempt_ref: att1,
            params_json: r#"{"body":{"q":"guard1"}}"#.into(),
            max_amount: None,
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep1.exit_code, 3);
    assert_eq!(merchant.paid_count(), 1);

    // 2. Unrelated attempt whose window sees only g_tx (different memo) cleanly expires as payment_expired_unexecuted.
    let c2 = auth.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-guard-other-memo".into(),
            params_json: r#"{"body":{"q":"guard2"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(c2.exit_code, 4);
    let att2 = c2.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let vb2 = c2.data.as_ref().unwrap()["payment"]["valid_before_unix"]
        .as_u64()
        .unwrap();
    let past_vb2 = (vb2 - base_ts) + 30;
    rpc1.set_finalized(past_vb2);
    rpc2.set_finalized(past_vb2);
    let lk2 = auth
        .daemon
        .handle_admin_request(uid, AdminRequest::ResolveLookup { attempt_ref: att2 });
    assert_eq!(lk2.exit_code, 4);
    assert_eq!(lk2.error_code(), Some("payment_expired_unexecuted"));

    // 3. Unexplained multi-call or virtual-recipient guard debit in window fails closed rpc_quorum_failed (never expired).
    let auth3 = TestAuthority::create(
        true,
        &merchant.base_url(),
        &rpc1_q,
        &rpc2_q,
        None,
        None,
        Some(100_000),
        Some(20),
    );
    let c3 = auth3.daemon.handle_agent_request(
        uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: "wk-guard-ambiguous".into(),
            params_json: r#"{"body":{"q":"guard3"}}"#.into(),
            max_amount: None,
            wait_secs: 5,
        },
    );
    assert_eq!(c3.exit_code, 4, "c3={c3:?}");
    let att3 = c3.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let memo3 = c3.data.as_ref().unwrap()["payment"]["auth_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let vb3 = c3.data.as_ref().unwrap()["payment"]["valid_before_unix"]
        .as_u64()
        .unwrap();
    let g3_bn = (vb3 - base_ts).saturating_sub(4);
    let g3_tx = TempoGuardTx {
        tx_hash: "0x2222222222222222222222222222222222222222222222222222222222222222".into(),
        block_number: g3_bn,
        block_hash: rpc1.block_hash(g3_bn),
        from: auth3.daemon.signer.payer_eip55.clone(),
        to: TEST_RECIPIENT.into(),
        blocked_receiver: Some("0x3333333333333333333333333333333333333333".into()),
        amount: 4000,
        memo: memo3,
        receipt_version: 1,
        omit_transfer_blocked: false,
        multi_call: false,
        currency_lower,
    };
    rpc1.add_tempo_guard_tx(g3_tx.clone());
    rpc2.add_tempo_guard_tx(g3_tx);
    let past_vb3 = (vb3 - base_ts) + 30;
    rpc1.set_finalized(past_vb3);
    rpc2.set_finalized(past_vb3);
    let lk3 = auth3
        .daemon
        .handle_admin_request(uid, AdminRequest::ResolveLookup { attempt_ref: att3 });
    assert_eq!(lk3.exit_code, 4);
    assert_eq!(
        lk3.error_code(),
        Some("rpc_quorum_failed"),
        "ambiguous/virtual-recipient guard transfer must fail closed rpc_quorum_failed: {lk3:?}"
    );

    // 4. Unrelated-memo guard transfer missing TransferBlocked corroboration AND multi-call guard transfer
    // must BOTH fail closed rpc_quorum_failed rather than reducing to ExpiredUnsettled.
    for (label, omit_blocked, multi_call) in [
        ("uncorroborated_unrelated", true, false),
        ("multi_call_guard", false, true),
    ] {
        let m4 = BlindWireMerchant::start(true, 4_000);
        m4.set_mode(MerchantMode::DropAfterPaid);
        let r4a = MockRpcServer::start(100, base_ts, &format!("grd4a-{label}"));
        let r4b = MockRpcServer::start(100, base_ts, &format!("grd4a-{label}"));
        r4a.set_chain_id(4217);
        r4b.set_chain_id(4217);
        let a4 = TestAuthority::create(
            true,
            &m4.base_url(),
            &r4a.url(),
            &r4b.url(),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        let c4 = a4.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: format!("wk-guard-{label}"),
                params_json: r#"{"body":{"q":"g4"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(c4.exit_code, 4);
        let att4 = c4.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let vb4 = c4.data.as_ref().unwrap()["payment"]["valid_before_unix"]
            .as_u64()
            .unwrap();
        let g4_bn = (vb4 - base_ts).saturating_sub(4);
        let g4_tx = TempoGuardTx {
            tx_hash: "0x4444444444444444444444444444444444444444444444444444444444444444".into(),
            block_number: g4_bn,
            block_hash: r4a.block_hash(g4_bn),
            from: a4.daemon.signer.payer_eip55.clone(),
            to: TEST_RECIPIENT.into(),
            blocked_receiver: None,
            amount: 4000,
            memo: "0x9999999999999999999999999999999999999999999999999999999999999999".into(),
            receipt_version: 1,
            omit_transfer_blocked: omit_blocked,
            multi_call,
            currency_lower: spent_pay::rail::crypto::TEMPO_USDCE_ADDRESS.to_ascii_lowercase(),
        };
        r4a.add_tempo_guard_tx(g4_tx.clone());
        r4b.add_tempo_guard_tx(g4_tx);
        let past_vb4 = (vb4 - base_ts) + 30;
        r4a.set_finalized(past_vb4);
        r4b.set_finalized(past_vb4);
        let lk4 = a4
            .daemon
            .handle_admin_request(uid, AdminRequest::ResolveLookup { attempt_ref: att4 });
        assert_eq!(lk4.exit_code, 4, "{label}: {lk4:?}");
        assert_eq!(
            lk4.error_code(),
            Some("rpc_quorum_failed"),
            "{label} must fail closed rpc_quorum_failed: {lk4:?}"
        );
    }
}

#[test]
fn approval_quarantine_disjointness_work_close_guard_clock_and_uid_privacy() {
    use std::io::Write as _;
    use std::net::TcpListener;

    let now = now_unix_secs() as u64;
    let uid = euid();
    let agent_uid = test_agent_uid();
    let other_agent_uid = agent_uid.saturating_add(1);

    // 1. Approval refresh triggers unpaid 200 quarantine -> pending approval invalidated, Deny refused, Call stays exit 4,
    // zero dual works/work_tombstones row, admin inspect exposes approval & tombstone keys cleanly.
    {
        let merchant = BlindWireMerchant::start(false, 15_000);
        let rpc1 = MockRpcServer::start(100, now - 100, "q1a");
        let rpc2 = MockRpcServer::start(100, now - 100, "q1a");
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            Some(10_000),
            Some(100_000),
            Some(10),
        );
        let pend = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-apr-quarantine".into(),
                params_json: r#"{"body":{"q":"q1a"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(pend.exit_code, 2);
        let apr = pend.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();

        merchant.set_mode(MerchantMode::UnexpectedUnpaid200);
        let ap_q = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Approve {
                approval_ref: apr.clone(),
                confirm: true,
                wait_secs: 5,
            },
        );
        assert_eq!(ap_q.exit_code, 4);
        assert_eq!(ap_q.error_code(), Some("unexpected_unpaid_success"));

        let h = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        assert_eq!(h.data.as_ref().unwrap()["actions"]["pending_approvals"], 0);

        let deny = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Deny {
                approval_ref: apr,
                reason: "try deny stale".into(),
            },
        );
        assert_eq!(deny.exit_code, 3);
        assert_eq!(deny.error_code(), Some("approval_invalidated"));

        let call_after = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-apr-quarantine".into(),
                params_json: r#"{"body":{"q":"q1a"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(call_after.exit_code, 4);
        assert_eq!(call_after.error_code(), Some("unexpected_unpaid_success"));

        let insp = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::InspectWork {
                work_key: "wk-apr-quarantine".into(),
                cursor: None,
            },
        );
        assert_eq!(insp.exit_code, 0);
        assert!(insp.data.as_ref().unwrap().get("approval").is_some());
        assert!(insp.data.as_ref().unwrap().get("tombstone").is_some());
    }

    // 2. Work-wide close guard forbids closing fulfilled work via an older aborted_local or prior-revision attempt.
    {
        let merchant = BlindWireMerchant::start(false, 4000);
        let base_ts = now - 500;
        let rpc1 = MockRpcServer::start(500, base_ts, "m2");
        let rpc2 = MockRpcServer::start(500, base_ts, "m2");
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        merchant.set_mode(MerchantMode::DropAfterPaid);
        let c0 = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-rev-guard".into(),
                params_json: r#"{"body":{"q":"rev0"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(c0.exit_code, 4);
        let att0 = c0.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let vb0 = c0.data.as_ref().unwrap()["payment"]["valid_before_unix"]
            .as_u64()
            .unwrap();
        let past_vb = (vb0 - base_ts) + 30;
        rpc1.set_finalized(past_vb);
        rpc2.set_finalized(past_vb);
        assert_eq!(
            auth.daemon
                .handle_admin_request(
                    uid,
                    AdminRequest::ResolveLookup {
                        attempt_ref: att0.clone(),
                    },
                )
                .error_code(),
            Some("payment_expired_unexecuted")
        );
        assert_eq!(
            auth.daemon
                .handle_admin_request(
                    uid,
                    AdminRequest::ResolveNotExecuted {
                        attempt_ref: att0.clone(),
                        reason: "expired".into(),
                        close: false,
                        confirm: true,
                    },
                )
                .exit_code,
            0
        );
        merchant.set_mode(MerchantMode::Normal200);
        let rep = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveReplace {
                attempt_ref: att0.clone(),
                params_json: r#"{"body":{"q":"rev1"}}"#.into(),
                max_amount: None,
                confirm: true,
                wait_secs: 5,
            },
        );
        assert_eq!(rep.exit_code, 0);

        let close_old = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveClose {
                attempt_ref: att0.clone(),
                reason: "stale close".into(),
                confirm: true,
            },
        );
        assert_eq!(close_old.exit_code, 3);
        assert_eq!(close_old.error_code(), Some("close_refused"));

        let ne_close_old = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveNotExecuted {
                attempt_ref: att0,
                reason: "stale ne close".into(),
                close: true,
                confirm: true,
            },
        );
        assert_eq!(ne_close_old.exit_code, 3);
        assert_eq!(ne_close_old.error_code(), Some("close_refused"));

        let replay = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-rev-guard".into(),
                params_json: r#"{"body":{"q":"rev1"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(replay.exit_code, 0);
        assert_eq!(replay.data.as_ref().unwrap()["replayed"], true);
    }

    // 3. Idle-interval backward clock step latches clock_discontinuity, TrafficGate enforces it, and resume clears both.
    {
        let merchant = BlindWireMerchant::start(false, 2000);
        let rpc1 = MockRpcServer::start(100, now - 100, "m3");
        let rpc2 = MockRpcServer::start(100, now - 100, "m3");
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        let t0 = now as i64;
        let mut gate = spent_pay::traffic::TrafficGateState::from_persisted(
            spent_pay::traffic::Breaker::new(),
            0,
            None,
            0,
            t0,
            0,
        );
        assert!(gate.check_dispatch_deferral(false, t0, 1000).is_none());
        let def = gate.check_dispatch_deferral(false, t0 - 60, 2000);
        assert_eq!(
            def.as_ref().map(|(_, r)| r.as_str()),
            Some("clock_discontinuity")
        );

        // Simulate idle-period effective_now_floor rollback directly on daemon store + traffic_gate
        let base_dir = auth.base_dir.clone();
        let root_dir = auth.root_dir.clone();
        let anchor_dir = auth.anchor_dir.clone();
        let mut auth = auth;
        auth.keep_on_drop = true;
        drop(auth);
        let canon = spent_pay::os::canonicalize_root_and_check_sockets(&root_dir).unwrap();
        let rfd = spent_pay::os::open_dir_nofollow(&canon.path).unwrap();
        let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
        let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
        {
            let (mut store, _) = spent_pay::storage::AuthorityStore::open(
                &canon.path,
                &cfg,
                &signer,
                Some(&anchor_dir),
            )
            .unwrap();
            let w = now_unix_secs();
            assert!(store.check_and_latch_clock_discontinuity(w + 4).is_ok());
            let latched = store.check_and_latch_clock_discontinuity(w + 3600);
            assert!(latched.is_err(), "idle floor rollback > 5s must latch");
        }
        let _ = fs::remove_dir_all(&base_dir);
    }

    // 4. Cross-UID tombstone & inspect privacy + canonical uppercase-only recipient end-to-end.
    {
        let merchant = BlindWireMerchant::start(false, 15_000);
        let rpc1 = MockRpcServer::start(100, now - 100, "uidp");
        let rpc2 = MockRpcServer::start(100, now - 100, "uidp");
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            Some(10_000),
            Some(100_000),
            Some(10),
        );
        let p = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-uid-tomb".into(),
                params_json: r#"{"body":{"q":"a"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        let aref = p.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            auth.daemon
                .handle_admin_request(
                    uid,
                    AdminRequest::Deny {
                        approval_ref: aref.clone(),
                        reason: "nope".into(),
                    },
                )
                .exit_code,
            0
        );
        let other_call = auth.daemon.handle_agent_request(
            other_agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-uid-tomb".into(),
                params_json: r#"{"body":{"q":"b"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(other_call.exit_code, 3);
        assert_eq!(other_call.error_code(), Some("work_binding_conflict"));
        assert!(!serde_json::to_string(&other_call).unwrap().contains(&aref));

        merchant.set_amount(2000);
        assert_eq!(
            auth.daemon
                .handle_agent_request(
                    agent_uid,
                    AgentRequest::Call {
                        route: "pay".into(),
                        work_key: "wk-uid-priv".into(),
                        params_json: r#"{"body":{"q":"p"}}"#.into(),
                        max_amount: None,
                        wait_secs: 5,
                    },
                )
                .exit_code,
            0
        );
        let insp_existing = auth.daemon.handle_agent_request(
            other_agent_uid,
            AgentRequest::InspectWork {
                work_key: "wk-uid-priv".into(),
            },
        );
        let insp_missing = auth.daemon.handle_agent_request(
            other_agent_uid,
            AgentRequest::InspectWork {
                work_key: "wk-uid-nonexistent".into(),
            },
        );
        assert_eq!(insp_existing.exit_code, 3);
        assert_eq!(
            insp_existing.error.as_ref().unwrap().message,
            "work 'wk-uid-priv' not found"
        );
        assert_eq!(
            insp_missing.error.as_ref().unwrap().message,
            "work 'wk-uid-nonexistent' not found"
        );

        // End-to-end canonical uppercase-only recipient 0x...000a succeeds with exit 0.
        use base64::Engine as _;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = l.local_addr().unwrap();
        let upper_rec = "0x000000000000000000000000000000000000000a";
        let x402_b64 = base64::engine::general_purpose::STANDARD.encode(
            serde_json::json!({
                "x402Version": 2,
                "accepts": [{
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": spent_pay::rail::crypto::BASE_USDC_ADDRESS,
                    "payTo": upper_rec,
                    "amount": "1000",
                    "maxTimeoutSeconds": 60,
                    "extra": { "name": "USD Coin", "version": "2" }
                }]
            })
            .to_string()
            .as_bytes(),
        );
        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = l.accept().unwrap();
                let is_paid = common::read_http_request(&mut s)
                    .map(|(_, h, _)| h.contains_key("payment-signature"))
                    .unwrap_or(false);
                if is_paid {
                    let body = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else {
                    let resp = format!(
                        "HTTP/1.1 402 Payment Required\r\nPAYMENT-REQUIRED: {x402_b64}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        });
        let id = spent_pay::os::random_uuid_v4().unwrap();
        let base_dir = std::path::PathBuf::from(format!("/tmp/spay-m4-{}", &id[..8]));
        let root = base_dir.join("r");
        let anchor = base_dir.join("a");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&anchor).unwrap();
        let alt_gid = common::alternate_supplementary_gid();
        spent_pay::os::lchown_gid(&root, alt_gid).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o710)).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            root.join("signing_key"),
            format!("{}\n", common::TEST_KEY_HEX),
        )
        .unwrap();
        fs::set_permissions(root.join("signing_key"), fs::Permissions::from_mode(0o400)).unwrap();
        let cfg_s = format!(
            "[authority]\norigin = \"http://{laddr}\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"{}\", \"{}\"]\nloopback_relay = \"http://{laddr}\"\n[routes.pay]\nmethod = \"POST\"\npath = \"/v1/q\"\nunpaid_challenge_safe = true\nmax_amount = \"10000\"\nrecipients = [\"{upper_rec}\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            spent_pay::rail::crypto::BASE_USDC_ADDRESS,
            rpc1.url(),
            rpc2.url()
        );
        fs::write(root.join("target.toml"), cfg_s).unwrap();
        fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
        let canon = spent_pay::os::canonicalize_root_and_check_sockets(&root).unwrap();
        let rfd = spent_pay::os::open_dir_nofollow(&canon.path).unwrap();
        let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
        let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
        let pd = cfg.policy_digest().unwrap();
        spent_pay::storage::AuthorityStore::init(&canon.path, &cfg, &signer, &pd, Some(&anchor))
            .unwrap();
        let d = spent_pay::daemon::TargetDaemon::open(canon, Some(&anchor)).unwrap();
        let r_upper = d.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-eip55-upper".into(),
                params_json: r#"{"body":{"q":"u"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        srv.join().unwrap();
        assert_eq!(
            r_upper.exit_code, 0,
            "canonical uppercase-only EIP-55 recipient must succeed: {r_upper:?}"
        );
        let _ = fs::remove_dir_all(&base_dir);
    }
}

#[test]
fn traffic_start_seq_partial_response_and_unpaid_probe_spacing_regressions() {
    use base64::Engine as _;
    use std::io::Write as _;
    use std::net::TcpListener;

    let now = now_unix_secs() as u64;
    let uid = euid();
    let agent_uid = test_agent_uid();
    let rpc1 = MockRpcServer::start(100, now - 100, "trf");
    let rpc2 = MockRpcServer::start(100, now - 100, "trf");

    // 1. Oversized / gzip PartialResponse does NOT trip Closed breaker, while interrupted 429 Retry-After persists restriction.
    {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = thread::spawn(move || {
            // Req 1: gzip response -> UnsupportedContentEncoding (must NOT strike Closed breaker)
            {
                let (mut s, _) = l.accept().unwrap();
                let _ = common::read_http_request(&mut s);
                let resp = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
            // Req 2: second gzip response -> still Closed (not Open!)
            {
                let (mut s, _) = l.accept().unwrap();
                let _ = common::read_http_request(&mut s);
                let resp = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
            // Req 3: interrupted 429 with Retry-After: 120 (truncated body -> PartialResponse)
            {
                let (mut s, _) = l.accept().unwrap();
                let _ = common::read_http_request(&mut s);
                let resp = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Length: 500\r\nConnection: close\r\n\r\nshort";
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        });
        let auth = TestAuthority::create(
            false,
            &format!("http://{addr}"),
            &rpc1.url(),
            &rpc2.url(),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        let r1 = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-gzip-1".into(),
                params_json: r#"{"body":{"q":"1"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(r1.exit_code, 4);
        let r2 = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-gzip-2".into(),
                params_json: r#"{"body":{"q":"2"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_ne!(
            r2.error_code(),
            Some("circuit_breaker_open"),
            "gzip PartialResponse must not trip Closed breaker: {r2:?}"
        );
        let r3 = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-429-partial".into(),
                params_json: r#"{"body":{"q":"3"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(r3.exit_code, 2);
        srv.join().unwrap();

        let r4 = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-429-blocked".into(),
                params_json: r#"{"body":{"q":"4"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(r4.exit_code, 2);
        assert_eq!(
            r4.error_code(),
            Some("traffic_restricted"),
            "interrupted 429 Retry-After must persist restriction: {r4:?}"
        );
        assert!(
            r4.retry_after.unwrap_or(0) >= 110,
            "interrupted 429 Retry-After: 120 must yield ~120s retry_after: {r4:?}"
        );
    }

    // 2. Two rapid [approval] unpaid probes obey min_spacing_ms = 5000 while paired paid continuation succeeds immediately.
    {
        let merchant = BlindWireMerchant::start(false, 15_000);
        let id = spent_pay::os::random_uuid_v4().unwrap();
        let base_dir = std::path::PathBuf::from(format!("/tmp/spay-unpaid-sp-{}", &id[..8]));
        let root = base_dir.join("r");
        let anchor = base_dir.join("a");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&anchor).unwrap();
        let alt_gid = common::alternate_supplementary_gid();
        spent_pay::os::lchown_gid(&root, alt_gid).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o710)).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            root.join("signing_key"),
            format!("{}\n", common::TEST_KEY_HEX),
        )
        .unwrap();
        fs::set_permissions(root.join("signing_key"), fs::Permissions::from_mode(0o400)).unwrap();
        let cfg_s = format!(
            "[authority]\norigin = \"{}\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{}\"\nsigning_key_file = \"signing_key\"\noperator_uid = {uid}\nrpc_urls = [\"{}\", \"{}\"]\nloopback_relay = \"{}\"\n[authority.limits]\nmin_spacing_ms = 5000\n[routes.pay]\nmethod = \"POST\"\npath = \"/v1/query\"\nunpaid_challenge_safe = true\nmax_amount = \"20000\"\nrecipients = [\"{TEST_RECIPIENT}\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.pay.approval]\nabove = \"10000\"\nttl_secs = 300\n",
            merchant.base_url(),
            spent_pay::rail::crypto::BASE_USDC_ADDRESS,
            rpc1.url(),
            rpc2.url(),
            merchant.base_url()
        );
        fs::write(root.join("target.toml"), cfg_s).unwrap();
        fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
        let canon = spent_pay::os::canonicalize_root_and_check_sockets(&root).unwrap();
        let rfd = spent_pay::os::open_dir_nofollow(&canon.path).unwrap();
        let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
        let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
        let pd = cfg.policy_digest().unwrap();
        spent_pay::storage::AuthorityStore::init(&canon.path, &cfg, &signer, &pd, Some(&anchor))
            .unwrap();
        let d = spent_pay::daemon::TargetDaemon::open(canon, Some(&anchor)).unwrap();

        let p1 = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-sp-ap-1".into(),
                params_json: r#"{"body":{"q":"1"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(p1.exit_code, 2);
        assert_eq!(p1.error_code(), Some("approval_pending"));

        let p2 = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-sp-ap-2".into(),
                params_json: r#"{"body":{"q":"2"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(p2.exit_code, 2);
        assert_eq!(
            p2.error_code(),
            Some("min_spacing"),
            "second rapid unpaid probe must defer under min_spacing_ms: {p2:?}"
        );
        let _ = fs::remove_dir_all(&base_dir);

        // Paired unpaid probe + paid continuation on a non-approval route with min_spacing_ms = 5000
        // must succeed immediately, while an immediate second Call defers with 0 allowance debit.
        let id2 = spent_pay::os::random_uuid_v4().unwrap();
        let base_dir2 = std::path::PathBuf::from(format!("/tmp/spay-paired-sp-{}", &id2[..8]));
        let root2 = base_dir2.join("r");
        let anchor2 = base_dir2.join("a");
        fs::create_dir_all(&root2).unwrap();
        fs::create_dir_all(&anchor2).unwrap();
        fs::set_permissions(&root2, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&anchor2, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            root2.join("signing_key"),
            format!("{}\n", common::TEST_KEY_HEX),
        )
        .unwrap();
        fs::set_permissions(root2.join("signing_key"), fs::Permissions::from_mode(0o400)).unwrap();
        let cfg_s2 = format!(
            "[authority]\norigin = \"{}\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"{}\", \"{}\"]\nloopback_relay = \"{}\"\n[authority.limits]\nmin_spacing_ms = 5000\n[allowance.sum]\nlimit = \"100000\"\n[allowance.admissions]\nlimit = 10\n[routes.pay]\nmethod = \"POST\"\npath = \"/v1/query\"\nunpaid_challenge_safe = true\nmax_amount = \"20000\"\nrecipients = [\"{TEST_RECIPIENT}\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            merchant.base_url(),
            spent_pay::rail::crypto::BASE_USDC_ADDRESS,
            rpc1.url(),
            rpc2.url(),
            merchant.base_url()
        );
        fs::write(root2.join("target.toml"), cfg_s2).unwrap();
        fs::set_permissions(root2.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
        let canon2 = spent_pay::os::canonicalize_root_and_check_sockets(&root2).unwrap();
        let rfd2 = spent_pay::os::open_dir_nofollow(&canon2.path).unwrap();
        let cfg2 = spent_pay::config::read_target_config_from_dir(&rfd2).unwrap();
        let signer2 = spent_pay::config::load_signer(&rfd2, &cfg2).unwrap();
        let pd2 = cfg2.policy_digest().unwrap();
        spent_pay::storage::AuthorityStore::init(
            &canon2.path,
            &cfg2,
            &signer2,
            &pd2,
            Some(&anchor2),
        )
        .unwrap();
        let d2 = spent_pay::daemon::TargetDaemon::open(canon2, Some(&anchor2)).unwrap();

        let started = std::time::Instant::now();
        let paired = d2.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-paired-1".into(),
                params_json: r#"{"body":{"q":"p1"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(
            paired.exit_code, 0,
            "paired continuation must succeed: {paired:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "paired continuation must not wait 5s for min_spacing_ms"
        );
        let h_before = d2.handle_admin_request(uid, AdminRequest::Health);
        let sum_before = h_before.data.as_ref().unwrap()["allowance"]["sum_used"]
            .as_str()
            .unwrap()
            .to_owned();
        let adm_before = h_before.data.as_ref().unwrap()["allowance"]["admissions_used"]
            .as_u64()
            .unwrap();

        let deferred = d2.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-paired-2".into(),
                params_json: r#"{"body":{"q":"p2"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(deferred.exit_code, 2);
        assert_eq!(deferred.error_code(), Some("min_spacing"));
        let h_after = d2.handle_admin_request(uid, AdminRequest::Health);
        assert_eq!(
            h_after.data.as_ref().unwrap()["allowance"]["sum_used"]
                .as_str()
                .unwrap(),
            sum_before
        );
        assert_eq!(
            h_after.data.as_ref().unwrap()["allowance"]["admissions_used"]
                .as_u64()
                .unwrap(),
            adm_before
        );
        let _ = fs::remove_dir_all(&base_dir2);
    }

    // 3. Denial on pending re-approval after aborted_local seal-closes works row without creating a dual tombstone,
    // drops retryable_works to 0, and verifies seal chain cleanly on restart.
    {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let x402_b64 = base64::engine::general_purpose::STANDARD.encode(
            serde_json::json!({
                "x402Version": 2,
                "accepts": [{
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": spent_pay::rail::crypto::BASE_USDC_ADDRESS,
                    "payTo": TEST_RECIPIENT,
                    "amount": "15000",
                    "maxTimeoutSeconds": 60,
                    "extra": { "name": "USD Coin", "version": "2" }
                }]
            })
            .to_string()
            .as_bytes(),
        );
        let (tx_rebind, rx_rebind) = std::sync::mpsc::channel::<()>();
        let (tx_ready, rx_ready) = std::sync::mpsc::channel::<()>();
        let srv = thread::spawn(move || {
            let reply_402 = |s: &mut std::net::TcpStream| {
                let resp = format!(
                    "HTTP/1.1 402 Payment Required\r\nPAYMENT-REQUIRED: {x402_b64}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            };
            {
                let (mut s1, _) = l.accept().unwrap();
                let _ = common::read_http_request(&mut s1);
                reply_402(&mut s1);
            }
            {
                let (mut s2, _) = l.accept().unwrap();
                let _ = common::read_http_request(&mut s2);
                drop(l);
                reply_402(&mut s2);
            }
            let _ = rx_rebind.recv();
            let l2 = TcpListener::bind(addr).unwrap();
            let _ = tx_ready.send(());
            {
                let (mut s3, _) = l2.accept().unwrap();
                let _ = common::read_http_request(&mut s3);
                reply_402(&mut s3);
            }
        });
        let mut auth = TestAuthority::create(
            false,
            &format!("http://{addr}"),
            &rpc1.url(),
            &rpc2.url(),
            None,
            Some(10_000),
            Some(100_000),
            Some(10),
        );
        let p1 = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-deny-after-abort".into(),
                params_json: r#"{"body":{"q":"da"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(p1.exit_code, 2);
        let apr1 = p1.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let ap1 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Approve {
                approval_ref: apr1,
                confirm: true,
                wait_secs: 5,
            },
        );
        assert_eq!(ap1.error_code(), Some("aborted_local"));
        let _ = tx_rebind.send(());
        rx_ready.recv().unwrap();

        let p2 = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-deny-after-abort".into(),
                params_json: r#"{"body":{"q":"da"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        srv.join().unwrap();
        assert_eq!(p2.exit_code, 2);
        let apr2 = p2.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();

        let deny2 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Deny {
                approval_ref: apr2,
                reason: "operator rejected retry".into(),
            },
        );
        assert_eq!(deny2.exit_code, 0, "deny2={deny2:?}");
        let h = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        assert_eq!(h.data.as_ref().unwrap()["actions"]["retryable_works"], 0);
        assert_eq!(h.data.as_ref().unwrap()["actions"]["pending_approvals"], 0);
        assert_eq!(h.data.as_ref().unwrap()["capacity"]["work_keys"], 1);

        let after_call = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-deny-after-abort".into(),
                params_json: r#"{"body":{"q":"da"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(after_call.exit_code, 3);
        assert_eq!(after_call.error_code(), Some("work_closed"));

        // Reopen store to prove closeout seal chain + witness continuity verify cleanly.
        auth.keep_on_drop = true;
        let base_dir = auth.base_dir.clone();
        let root_dir = auth.root_dir.clone();
        let anchor_dir = auth.anchor_dir.clone();
        drop(auth);
        let reopened = spent_pay::daemon::TargetDaemon::open(
            spent_pay::os::canonicalize_root_and_check_sockets(&root_dir).unwrap(),
            Some(&anchor_dir),
        )
        .unwrap();
        let h2 = reopened.handle_admin_request(uid, AdminRequest::Health);
        assert_eq!(h2.data.as_ref().unwrap()["continuity_verified"], true);
        let _ = fs::remove_dir_all(&base_dir);
    }

    // 4. Out-of-order slow 200 started BEFORE two fast 503 outages cannot close an Open breaker.
    {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let x402_b64 = base64::engine::general_purpose::STANDARD.encode(
            serde_json::json!({
                "x402Version": 2,
                "accepts": [{
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": spent_pay::rail::crypto::BASE_USDC_ADDRESS,
                    "payTo": TEST_RECIPIENT,
                    "amount": "2000",
                    "maxTimeoutSeconds": 60,
                    "extra": { "name": "USD Coin", "version": "2" }
                }]
            })
            .to_string()
            .as_bytes(),
        );
        let (tx_slow_paid_in, rx_slow_paid_in) = std::sync::mpsc::channel::<()>();
        let (tx_release_slow, rx_release_slow) = std::sync::mpsc::channel::<()>();
        let srv = thread::spawn(move || {
            let mut slow_paid_stream: Option<std::net::TcpStream> = None;
            let mut fast_503_served = 0usize;
            for _ in 0..4 {
                let (mut s, _) = l.accept().unwrap();
                let (_, hdrs, body) = common::read_http_request(&mut s).unwrap();
                let body_s = String::from_utf8_lossy(&body);
                if body_s.contains("slow") && hdrs.contains_key("payment-signature") {
                    slow_paid_stream = Some(s);
                    let _ = tx_slow_paid_in.send(());
                } else if body_s.contains("slow") {
                    let resp = format!(
                        "HTTP/1.1 402 Payment Required\r\nPAYMENT-REQUIRED: {x402_b64}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes());
                    let _ = s.flush();
                    let _ = s.shutdown(std::net::Shutdown::Write);
                } else {
                    fast_503_served += 1;
                    let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = s.write_all(resp.as_bytes());
                    let _ = s.flush();
                    let _ = s.shutdown(std::net::Shutdown::Write);
                }
            }
            assert_eq!(fast_503_served, 2);
            let _ = rx_release_slow.recv();
            if let Some(mut s) = slow_paid_stream {
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        });
        let auth = TestAuthority::create(
            false,
            &format!("http://{addr}"),
            &rpc1.url(),
            &rpc2.url(),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        let d_slow = std::sync::Arc::clone(&auth.daemon);
        let t_slow = thread::spawn(move || {
            d_slow.handle_agent_request(
                uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: "wk-slow-200".into(),
                    params_json: r#"{"body":{"q":"slow"}}"#.into(),
                    max_amount: None,
                    wait_secs: 5,
                },
            )
        });
        rx_slow_paid_in
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        for i in 0..2 {
            let r503 = auth.daemon.handle_agent_request(
                uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: format!("wk-fast-503-{i}"),
                    params_json: r#"{"body":{"q":"fast"}}"#.into(),
                    max_amount: None,
                    wait_secs: 5,
                },
            );
            assert_eq!(r503.error_code(), Some("traffic_restricted"));
        }
        let _ = tx_release_slow.send(());
        let slow_res = t_slow.join().unwrap();
        srv.join().unwrap();
        assert_eq!(slow_res.exit_code, 0);

        let blocked = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-still-open".into(),
                params_json: r#"{"body":{"q":"check"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(
            blocked.error_code(),
            Some("circuit_breaker_open"),
            "older in-flight 200 completing after two newer 503s must NOT close Open breaker: {blocked:?}"
        );
    }
}

#[test]
fn replacement_reapproval_denial_concurrent_unpaid_spacing_health_capacity_and_live_socket_custody()
{
    use base64::Engine as _;
    use std::io::Write as _;
    use std::net::TcpListener;

    let now = now_unix_secs() as u64;
    let uid = euid();
    let agent_uid = test_agent_uid();
    let rpc1 = MockRpcServer::start(100, now - 100, "revcap");
    let rpc2 = MockRpcServer::start(100, now - 100, "revcap");

    // 1. Replacement-revision re-approval denial: Rev 0 -> not_executed -> replace -> Rev 1 aborted_local
    // -> re-approval -> Deny seal-closes the work cleanly (does NOT leave it retryable).
    {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let x402_b64 = base64::engine::general_purpose::STANDARD.encode(
            serde_json::json!({
                "x402Version": 2,
                "accepts": [{
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": spent_pay::rail::crypto::BASE_USDC_ADDRESS,
                    "payTo": TEST_RECIPIENT,
                    "amount": "15000",
                    "maxTimeoutSeconds": 60,
                    "extra": { "name": "USD Coin", "version": "2" }
                }]
            })
            .to_string()
            .as_bytes(),
        );
        let (tx_rebind, rx_rebind) = std::sync::mpsc::channel::<()>();
        let (tx_ready, rx_ready) = std::sync::mpsc::channel::<()>();
        let srv = thread::spawn(move || {
            let reply_402 = |s: &mut std::net::TcpStream| {
                let resp = format!(
                    "HTTP/1.1 402 Payment Required\r\nPAYMENT-REQUIRED: {x402_b64}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            };
            {
                let (mut s, _) = l.accept().unwrap();
                let _ = common::read_http_request(&mut s);
                reply_402(&mut s);
            }
            {
                let (mut s, _) = l.accept().unwrap();
                let _ = common::read_http_request(&mut s);
                reply_402(&mut s);
            }
            {
                let (mut s, _) = l.accept().unwrap();
                let _ = common::read_http_request(&mut s);
                let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
            {
                let (mut s, _) = l.accept().unwrap();
                let _ = common::read_http_request(&mut s);
                drop(l);
                reply_402(&mut s);
            }
            let _ = rx_rebind.recv();
            let l2 = TcpListener::bind(addr).unwrap();
            let _ = tx_ready.send(());
            {
                let (mut s, _) = l2.accept().unwrap();
                let _ = common::read_http_request(&mut s);
                reply_402(&mut s);
            }
        });
        let auth = TestAuthority::create(
            false,
            &format!("http://{addr}"),
            &rpc1.url(),
            &rpc2.url(),
            None,
            Some(10_000),
            Some(100_000),
            Some(10),
        );
        let p0 = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-rev1-deny".into(),
                params_json: r#"{"body":{"q":"r0"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        let apr0 = p0.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let a0 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Approve {
                approval_ref: apr0,
                confirm: true,
                wait_secs: 5,
            },
        );
        assert_eq!(a0.exit_code, 4);
        let att0 = a0.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let vb0 = a0.data.as_ref().unwrap()["payment"]["valid_before_unix"]
            .as_u64()
            .unwrap();
        let past_vb0 = (vb0 - (now - 100)) + 30;
        rpc1.set_finalized(past_vb0);
        rpc2.set_finalized(past_vb0);
        let lk0 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveLookup {
                attempt_ref: att0.clone(),
            },
        );
        assert_eq!(lk0.error_code(), Some("payment_expired_unexecuted"));
        let ne0 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveNotExecuted {
                attempt_ref: att0.clone(),
                reason: "expired unsettled".into(),
                close: false,
                confirm: true,
            },
        );
        assert_eq!(ne0.exit_code, 0);
        let rep1 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::ResolveReplace {
                attempt_ref: att0,
                params_json: r#"{"body":{"q":"r1"}}"#.into(),
                max_amount: None,
                confirm: true,
                wait_secs: 5,
            },
        );
        assert_eq!(rep1.error_code(), Some("aborted_local"));

        let _ = tx_rebind.send(());
        rx_ready.recv().unwrap();
        let p1 = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-rev1-deny".into(),
                params_json: r#"{"body":{"q":"r1"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        srv.join().unwrap();
        assert_eq!(p1.exit_code, 2);
        let apr1 = p1.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let deny1 = auth.daemon.handle_admin_request(
            uid,
            AdminRequest::Deny {
                approval_ref: apr1,
                reason: "operator declined rev1 retry".into(),
            },
        );
        assert_eq!(
            deny1.exit_code, 0,
            "rev1 deny must seal-close cleanly: {deny1:?}"
        );
        let h = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        assert_eq!(h.data.as_ref().unwrap()["actions"]["retryable_works"], 0);
        assert_eq!(h.data.as_ref().unwrap()["actions"]["pending_approvals"], 0);
        let after = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-rev1-deny".into(),
                params_json: r#"{"body":{"q":"r1"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(after.exit_code, 3);
        assert_eq!(after.error_code(), Some("work_closed"));
    }

    // 2. Concurrent unpaid probe spacing race (min_spacing_ms = 5000): 2 concurrent callers race into
    // fetch_unpaid_challenge while first unpaid 402 is delayed 150ms -> strictly 1 succeeds, 1 defers min_spacing,
    // and merchant observes strictly 1 unpaid + 1 paid request.
    {
        let merchant = BlindWireMerchant::start(false, 2_000);
        merchant.set_mode(MerchantMode::DelayUnpaid402Ms(150));
        let id = spent_pay::os::random_uuid_v4().unwrap();
        let base_dir = std::path::PathBuf::from(format!("/tmp/spay-race-sp-{}", &id[..8]));
        let root = base_dir.join("r");
        let anchor = base_dir.join("a");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&anchor).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            root.join("signing_key"),
            format!("{}\n", common::TEST_KEY_HEX),
        )
        .unwrap();
        fs::set_permissions(root.join("signing_key"), fs::Permissions::from_mode(0o400)).unwrap();
        let cfg_s = format!(
            "[authority]\norigin = \"{}\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"{}\", \"{}\"]\nloopback_relay = \"{}\"\n[authority.limits]\nmin_spacing_ms = 5000\n[routes.pay]\nmethod = \"POST\"\npath = \"/v1/query\"\nunpaid_challenge_safe = true\nmax_amount = \"20000\"\nrecipients = [\"{TEST_RECIPIENT}\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            merchant.base_url(),
            spent_pay::rail::crypto::BASE_USDC_ADDRESS,
            rpc1.url(),
            rpc2.url(),
            merchant.base_url()
        );
        fs::write(root.join("target.toml"), cfg_s).unwrap();
        fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
        let canon = spent_pay::os::canonicalize_root_and_check_sockets(&root).unwrap();
        let rfd = spent_pay::os::open_dir_nofollow(&canon.path).unwrap();
        let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
        let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
        let pd = cfg.policy_digest().unwrap();
        spent_pay::storage::AuthorityStore::init(&canon.path, &cfg, &signer, &pd, Some(&anchor))
            .unwrap();
        let d = spent_pay::daemon::TargetDaemon::open(canon, Some(&anchor)).unwrap();

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for idx in 0..2 {
            let dc = std::sync::Arc::clone(&d);
            let bc = std::sync::Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                bc.wait();
                dc.handle_agent_request(
                    uid,
                    AgentRequest::Call {
                        route: "pay".into(),
                        work_key: format!("wk-race-sp-{idx}"),
                        params_json: format!(r#"{{"body":{{"q":"{idx}"}}}}"#),
                        max_amount: None,
                        wait_secs: 5,
                    },
                )
            }));
        }
        let mut results = Vec::new();
        for h in handles {
            results.push(h.join().unwrap());
        }
        let ok_count = results.iter().filter(|r| r.exit_code == 0).count();
        let deferred_spacing = results
            .iter()
            .filter(|r| r.exit_code == 2 && r.error_code() == Some("min_spacing"))
            .count();
        assert_eq!(
            ok_count, 1,
            "exactly 1 concurrent caller must win spacing: {results:?}"
        );
        assert_eq!(
            deferred_spacing, 1,
            "the losing concurrent caller must defer with min_spacing: {results:?}"
        );
        assert_eq!(
            merchant.unpaid_count(),
            1,
            "must dispatch strictly 1 unpaid probe"
        );
        assert_eq!(
            merchant.paid_count(),
            1,
            "must dispatch strictly 1 paid request"
        );
        let _ = fs::remove_dir_all(&base_dir);
    }

    // 3. Health reports work_keys_remaining == 0 and max_work_keys_reached when 1 pending approval fills max_work_keys = 1.
    {
        let merchant = BlindWireMerchant::start(false, 15_000);
        let auth = TestAuthority::create_with_all_limits(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            Some(10_000),
            Some(100_000),
            Some(10),
            None,
            Some(1),
        );
        let p = auth.daemon.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-cap-pend-1".into(),
                params_json: r#"{"body":{"q":"c1"}}"#.into(),
                max_amount: Some("20000".into()),
                wait_secs: 5,
            },
        );
        assert_eq!(p.exit_code, 2);
        assert_eq!(p.error_code(), Some("approval_pending"));
        let h = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        let hd = h.data.as_ref().unwrap();
        assert_eq!(hd["capacity"]["work_keys"], 0);
        assert_eq!(hd["capacity"]["work_keys_remaining"], 0);
        let blockers: Vec<&str> = hd["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            blockers.contains(&"max_work_keys_reached"),
            "pending approval filling max_work_keys must surface blocker: {blockers:?}"
        );
    }

    // 4. Live serving TwoUid daemon detects missing agent.sock as custody_violation in health.
    {
        let merchant = BlindWireMerchant::start(false, 15_000);
        let auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            Some(10_000),
            Some(100_000),
            Some(10),
        );
        let d_srv = std::sync::Arc::clone(&auth.daemon);
        let srv_handle = thread::spawn(move || d_srv.serve());
        let agent_sock = auth.root_dir.join("agent").join("agent.sock");
        let admin_sock = auth.root_dir.join("admin").join("admin.sock");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while (!agent_sock.exists() || !admin_sock.exists()) && std::time::Instant::now() < deadline
        {
            thread::sleep(std::time::Duration::from_millis(15));
        }
        assert!(agent_sock.exists() && admin_sock.exists());

        let h_ok = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        let blockers_ok: Vec<&str> = h_ok.data.as_ref().unwrap()["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!blockers_ok.contains(&"custody_violation"));

        fs::remove_file(&agent_sock).unwrap();
        let h_bad = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        let blockers_bad: Vec<&str> = h_bad.data.as_ref().unwrap()["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            blockers_bad.contains(&"custody_violation"),
            "removing live agent.sock in TwoUid mode must surface custody_violation: {blockers_bad:?}"
        );
        auth.daemon.request_shutdown();
        let _ = srv_handle.join();
    }
}

#[test]
fn concurrent_probe_work_key_reservation_clock_sync_monotonic_capacity_and_prewire_spacing() {
    use base64::Engine as _;
    use std::io::Write as _;
    use std::net::TcpListener;

    let now = now_unix_secs() as u64;
    let uid = euid();
    let rpc1 = MockRpcServer::start(100, now - 100, "bpall");
    let rpc2 = MockRpcServer::start(100, now - 100, "bpall");

    // 1. Concurrent unseen-probe race on final max_work_keys = 1 slot (credential-free non-GET route):
    // while caller 1 is held mid-probe, health reports remaining == 0 + max_work_keys_reached,
    // caller 2 is refused with max_work_keys_reached before hitting wire, and caller 1 quarantines cleanly.
    {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (tx_in_probe, rx_in_probe) = std::sync::mpsc::channel::<()>();
        let (tx_release, rx_release) = std::sync::mpsc::channel::<()>();
        let observed = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed_c = std::sync::Arc::clone(&observed);
        let srv = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = common::read_http_request(&mut s);
            observed_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = tx_in_probe.send(());
            let _ = rx_release.recv();
            let body = r#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
            let _ = s.shutdown(std::net::Shutdown::Write);
        });
        let auth = TestAuthority::create_with_all_limits(
            false,
            &format!("http://{addr}"),
            &rpc1.url(),
            &rpc2.url(),
            None,
            None,
            Some(100_000),
            Some(10),
            None,
            Some(1),
        );
        let d1 = std::sync::Arc::clone(&auth.daemon);
        let t1 = thread::spawn(move || {
            d1.handle_agent_request(
                uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: "wk-probe-race-1".into(),
                    params_json: r#"{"body":{"q":"1"}}"#.into(),
                    max_amount: None,
                    wait_secs: 5,
                },
            )
        });
        rx_in_probe
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();

        let h_mid = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        let hd_mid = h_mid.data.as_ref().unwrap();
        assert_eq!(hd_mid["capacity"]["work_keys"], 0);
        assert_eq!(hd_mid["capacity"]["work_keys_remaining"], 0);
        let blockers_mid: Vec<&str> = hd_mid["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            blockers_mid.contains(&"max_work_keys_reached"),
            "in-flight unseen probe must reserve work_key capacity in health: {blockers_mid:?}"
        );

        let r2 = auth.daemon.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-probe-race-2".into(),
                params_json: r#"{"body":{"q":"2"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(r2.exit_code, 2);
        assert_eq!(
            r2.error_code(),
            Some("max_work_keys_reached"),
            "second unseen caller must be refused before probe dispatch: {r2:?}"
        );

        let _ = tx_release.send(());
        let r1 = t1.join().unwrap();
        srv.join().unwrap();
        assert_eq!(r1.exit_code, 4);
        assert_eq!(r1.error_code(), Some("unexpected_unpaid_success"));
        assert_eq!(
            observed.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "merchant must observe strictly 1 unpaid probe"
        );
        let h_after = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
        assert_eq!(h_after.data.as_ref().unwrap()["capacity"]["work_keys"], 1);
        assert_eq!(
            h_after.data.as_ref().unwrap()["capacity"]["work_keys_remaining"],
            0
        );
    }

    // 2. Unified clock discontinuity across durable authority, TrafficGate, health, capabilities, and resume recovery.
    {
        let merchant = BlindWireMerchant::start(false, 2_000);
        let mut auth = TestAuthority::create(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            None,
            None,
            Some(100_000),
            Some(10),
        );
        auth.keep_on_drop = true;
        let base_dir = auth.base_dir.clone();
        let root_dir = auth.root_dir.clone();
        let anchor_dir = auth.anchor_dir.clone();
        drop(auth);

        let canon = spent_pay::os::canonicalize_root_and_check_sockets(&root_dir).unwrap();
        let rfd = spent_pay::os::open_dir_nofollow(&canon.path).unwrap();
        let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
        let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
        {
            let (mut store, _) = spent_pay::storage::AuthorityStore::open(
                &canon.path,
                &cfg,
                &signer,
                Some(&anchor_dir),
            )
            .unwrap();
            let future_floor = now_unix_secs() + 3_600;
            assert!(
                store
                    .check_and_latch_clock_discontinuity(future_floor)
                    .is_err()
            );
        }

        let d = spent_pay::daemon::TargetDaemon::open(canon, Some(&anchor_dir)).unwrap();
        let caps_latched = d.handle_agent_request(uid, AgentRequest::Capabilities);
        assert_eq!(caps_latched.data.as_ref().unwrap()["ready"], false);
        let h_latched = d.handle_admin_request(uid, AdminRequest::Health);
        assert!(
            h_latched.data.as_ref().unwrap()["clock_discontinuity"].is_string(),
            "health must expose clock_discontinuity: {h_latched:?}"
        );
        let call_blocked = d.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-clk-blocked".into(),
                params_json: r#"{"body":{"q":"c"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(call_blocked.error_code(), Some("clock_discontinuity"));

        let resumed = d.handle_admin_request(uid, AdminRequest::Resume);
        assert_eq!(
            resumed.exit_code, 0,
            "resume must clear clock latch: {resumed:?}"
        );
        let caps_ok = d.handle_agent_request(uid, AgentRequest::Capabilities);
        assert_eq!(caps_ok.data.as_ref().unwrap()["ready"], true);
        let call_ok = d.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-clk-after-resume".into(),
                params_json: r#"{"body":{"q":"ok"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(
            call_ok.exit_code, 0,
            "dispatch must succeed cleanly after resume clears both durable and traffic clock latches: {call_ok:?}"
        );
        let _ = fs::remove_dir_all(&base_dir);
    }

    // 3. Monotonic effective_now in record_probe_sent & admit_attempt aligns with health under small NTP slew (<= 5s).
    {
        let merchant = BlindWireMerchant::start(false, 15_000);
        let mut auth = TestAuthority::create_with_all_limits(
            false,
            &merchant.base_url(),
            &rpc1.url(),
            &rpc2.url(),
            Some("secret-slew-key-123456"),
            Some(10_000),
            Some(100_000),
            Some(10),
            None,
            Some(1),
        );
        auth.keep_on_drop = true;
        let base_dir = auth.base_dir.clone();
        let root_dir = auth.root_dir.clone();
        let anchor_dir = auth.anchor_dir.clone();
        let policy_digest = auth.daemon.policy_digest.clone();
        let key_fp = auth.daemon.signer.key_fingerprint.clone();
        let payer_addr = auth.daemon.signer.payer_address;
        drop(auth);

        let canon = spent_pay::os::canonicalize_root_and_check_sockets(&root_dir).unwrap();
        let rfd = spent_pay::os::open_dir_nofollow(&canon.path).unwrap();
        let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
        let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
        let (mut store, _) =
            spent_pay::storage::AuthorityStore::open(&canon.path, &cfg, &signer, Some(&anchor_dir))
                .unwrap();
        let route = cfg.routes.get("pay").unwrap();
        let req1 = spent_pay::config::resolve_call_request(
            route,
            r#"{"body":{"q":"a"}}"#,
            test_agent_uid(),
        )
        .unwrap();
        let req2 =
            spent_pay::config::resolve_call_request(route, r#"{"body":{"q":"b"}}"#, uid).unwrap();
        let q = spent_pay::rail::ChallengeQuote {
            rail: spent_pay::rail::RailKind::X402EvmEip3009,
            chain: cfg.authority.chain.clone(),
            asset: cfg.authority.asset_bytes,
            recipient: route.recipient_bytes[0],
            amount: 15_000,
            fee_bound: 0,
            realm: None,
            fee_payer: None,
            detail: spent_pay::rail::ChallengeDetail::BaseX402(
                spent_pay::rail::x402_base::X402Challenge {
                    accepted_raw_json: "{}".into(),
                    resource_raw_json: None,
                    amount: 15_000,
                    pay_to: route.recipient_bytes[0],
                    asset: cfg.authority.asset_bytes,
                    max_timeout_secs: 60,
                    eip712_name: "USD Coin".into(),
                    eip712_version: "2".into(),
                },
            ),
        };
        let frozen = spent_pay::storage::FrozenPaymentRequest {
            route: req1.route_name.clone(),
            method: req1.method.clone(),
            resolved_path: req1.resolved_path.clone(),
            body_b64: None,
            idempotency_header: None,
            canonical_request_json: req1.canonical_request_json.clone(),
            params_digest: req1.params_digest.clone(),
            intent_digest: req1.intent_digest.clone(),
        };
        let w = now_unix_secs();
        let _ap = store
            .create_or_replay_approval(
                "wk-slew-exp",
                &req1,
                test_agent_uid(),
                &cfg,
                &policy_digest,
                &q,
                2,
                &frozen,
                w,
            )
            .unwrap();

        let mono_floor = w + 4;
        let snap = store
            .verify_continuity_for_health(mono_floor, &cfg.authority.limits)
            .unwrap();
        assert_eq!(snap.reserved_work_keys, 0);

        let (pwid, paref) = store
            .record_probe_sent(
                "wk-slew-new",
                &req2,
                uid,
                &cfg,
                &key_fp,
                &policy_digest,
                mono_floor,
            )
            .expect("record_probe_sent must use monotonic effective_now under <=5s NTP slew");
        let draft = spent_pay::rail::build_auth_draft(
            &q,
            payer_addr,
            cfg.authority.chain_id,
            mono_floor as u64,
            route.max_auth_ttl_secs,
            cfg.authority.tempo_gas_limit,
            cfg.authority.tempo_max_fee_per_gas,
        )
        .unwrap();
        let _att = store
            .admit_attempt(
                "wk-slew-new",
                &req2,
                uid,
                &cfg,
                &key_fp,
                &policy_digest,
                &q,
                &draft,
                None,
                None,
                false,
                Some((&pwid, &paref)),
                mono_floor,
            )
            .expect("admit_attempt must use monotonic effective_now under <=5s NTP slew");
        let _ = fs::remove_dir_all(&base_dir);
    }

    // 4. Pre-wire connect abort on unpaid probe clears matching reservation WITHOUT charging min_spacing_ms.
    {
        let probe_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = probe_l.local_addr().unwrap();
        drop(probe_l);

        let id = spent_pay::os::random_uuid_v4().unwrap();
        let base_dir = std::path::PathBuf::from(format!("/tmp/spay-prewire-sp-{}", &id[..8]));
        let root = base_dir.join("r");
        let anchor = base_dir.join("a");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&anchor).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            root.join("signing_key"),
            format!("{}\n", common::TEST_KEY_HEX),
        )
        .unwrap();
        fs::set_permissions(root.join("signing_key"), fs::Permissions::from_mode(0o400)).unwrap();
        let cfg_s = format!(
            "[authority]\norigin = \"http://{closed_addr}\"\nrail = \"x402_evm_eip3009\"\nchain = \"eip155:8453\"\nasset = \"{}\"\nsigning_key_file = \"signing_key\"\nrpc_urls = [\"{}\", \"{}\"]\nloopback_relay = \"http://{closed_addr}\"\n[authority.limits]\nmin_spacing_ms = 5000\n[routes.pay]\nmethod = \"POST\"\npath = \"/v1/query\"\nunpaid_challenge_safe = true\nmax_amount = \"20000\"\nrecipients = [\"{TEST_RECIPIENT}\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            spent_pay::rail::crypto::BASE_USDC_ADDRESS,
            rpc1.url(),
            rpc2.url(),
        );
        fs::write(root.join("target.toml"), cfg_s).unwrap();
        fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
        let canon = spent_pay::os::canonicalize_root_and_check_sockets(&root).unwrap();
        let rfd = spent_pay::os::open_dir_nofollow(&canon.path).unwrap();
        let cfg = spent_pay::config::read_target_config_from_dir(&rfd).unwrap();
        let signer = spent_pay::config::load_signer(&rfd, &cfg).unwrap();
        let pd = cfg.policy_digest().unwrap();
        spent_pay::storage::AuthorityStore::init(&canon.path, &cfg, &signer, &pd, Some(&anchor))
            .unwrap();
        let d = spent_pay::daemon::TargetDaemon::open(canon, Some(&anchor)).unwrap();

        let r_conn_refused = d.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-prewire-conn-1".into(),
                params_json: r#"{"body":{"q":"1"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        assert_eq!(r_conn_refused.error_code(), Some("daemon_unavailable"));

        let l2 = TcpListener::bind(closed_addr).unwrap();
        let x402_b64 = base64::engine::general_purpose::STANDARD.encode(
            serde_json::json!({
                "x402Version": 2,
                "accepts": [{
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": spent_pay::rail::crypto::BASE_USDC_ADDRESS,
                    "payTo": TEST_RECIPIENT,
                    "amount": "2000",
                    "maxTimeoutSeconds": 60,
                    "extra": { "name": "USD Coin", "version": "2" }
                }]
            })
            .to_string()
            .as_bytes(),
        );
        let srv = thread::spawn(move || {
            {
                let (mut s, _) = l2.accept().unwrap();
                let _ = common::read_http_request(&mut s);
                let resp = format!(
                    "HTTP/1.1 402 Payment Required\r\nPAYMENT-REQUIRED: {x402_b64}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
            {
                let (mut s, _) = l2.accept().unwrap();
                let _ = common::read_http_request(&mut s);
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        });
        let started = std::time::Instant::now();
        let r_ok = d.handle_agent_request(
            uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: "wk-prewire-conn-2".into(),
                params_json: r#"{"body":{"q":"2"}}"#.into(),
                max_amount: None,
                wait_secs: 5,
            },
        );
        srv.join().unwrap();
        assert_eq!(
            r_ok.exit_code, 0,
            "pre-wire connect abort must not charge 5s min_spacing_ms against next call: {r_ok:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        let _ = fs::remove_dir_all(&base_dir);
    }
}

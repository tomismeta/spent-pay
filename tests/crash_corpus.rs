mod common;

use common::{
    BlindWireMerchant, MerchantMode, MockRpcServer, SettledWireTx, TEST_KEY_HEX, TEST_RECIPIENT,
};
use serde_json::Value;
use spent_pay::os::{now_unix_secs, random_uuid_v4};
use spent_pay::rail::crypto::{BASE_USDC_ADDRESS, TEMPO_USDCE_ADDRESS};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_spent-pay"))
}

fn run_cli_json(root: &Path, anchor: &Path, args: &[&str]) -> (i32, Value) {
    let out = Command::new(bin_path())
        .env("SPENT_PAY_ANCHOR_DIR", anchor)
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .expect("spawn spent-pay cli");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let val: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "bad cli json (code={code}): {e}\nstdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, val)
}

fn spawn_daemon(root: &Path, anchor: &Path) -> Child {
    let mut child = Command::new(bin_path())
        .env("SPENT_PAY_ANCHOR_DIR", anchor)
        .arg("--root")
        .arg(root)
        .arg("run")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if root.join("admin/admin.sock").exists() && root.join("agent/agent.sock").exists() {
            let (code, val) = run_cli_json(root, anchor, &["health"]);
            if code == 0 && val["data"]["continuity_verified"] == true {
                return child;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("daemon failed to become healthy within 5s");
}

fn setup_temp_tempo_root(
    merchant_url: &str,
    rpc1_url: &str,
    rpc2_url: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spay-crash-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&anchor).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root.join("signing_key"), format!("{TEST_KEY_HEX}\n")).unwrap();
    fs::set_permissions(root.join("signing_key"), fs::Permissions::from_mode(0o400)).unwrap();

    let cfg = format!(
        "[authority]\n\
origin = \"{merchant_url}\"\n\
rail = \"mpp_tempo_charge\"\n\
chain = \"eip155:4217\"\n\
asset = \"{TEMPO_USDCE_ADDRESS}\"\n\
signing_key_file = \"signing_key\"\n\
rpc_urls = [\"{rpc1_url}\", \"{rpc2_url}\"]\n\
loopback_relay = \"{merchant_url}\"\n\
\n\
[allowance.admissions]\n\
limit = 100\n\
\n\
[allowance.sum]\n\
limit = \"100000\"\n\
\n\
[routes.pay]\n\
method = \"POST\"\n\
path = \"/v1/query\"\n\
unpaid_challenge_safe = true\n\
max_amount = \"50000\"\n\
recipients = [\"{TEST_RECIPIENT}\"]\n\
max_auth_ttl_secs = 25\n\
success_statuses = [200]\n\
response = \"json\"\n"
    );
    fs::write(root.join("target.toml"), cfg).unwrap();
    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();

    let (init_code, init_val) = run_cli_json(&root, &anchor, &["init"]);
    assert_eq!(init_code, 0, "init failed: {init_val}");
    (base, root, anchor)
}

#[test]
fn real_process_sigkill_mid_paid_dispatch_prevents_double_payment_and_reconciles() {
    let merchant = BlindWireMerchant::start(true, 4000);
    merchant.set_mode(MerchantMode::DelayPaidMs(1500));
    let now = now_unix_secs() as u64;
    let base_ts = now - 500;
    let rpc1 = MockRpcServer::start(500, base_ts, "crash");
    let rpc2 = MockRpcServer::start(500, base_ts, "crash");
    rpc1.set_chain_id(4217);
    rpc2.set_chain_id(4217);
    let (base, root, anchor) =
        setup_temp_tempo_root(&merchant.base_url(), &rpc1.url(), &rpc2.url());

    let mut daemon = spawn_daemon(&root, &anchor);
    let root_c = root.clone();
    let anchor_c = anchor.clone();
    let call_handle = thread::spawn(move || {
        run_cli_json(
            &root_c,
            &anchor_c,
            &[
                "call",
                "pay",
                "--work-key",
                "wk-sigkill-1",
                "--json",
                r#"{"body":{"q":"crash"}}"#,
                "--wait",
                "5",
            ],
        )
    });

    // Wait until the paid request ACTUALLY hits the blind wire, then SIGKILL the daemon!
    let deadline = Instant::now() + Duration::from_secs(4);
    while merchant.paid_count() == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        merchant.paid_count(),
        1,
        "paid request must have reached wire before SIGKILL"
    );

    daemon.kill().unwrap();
    let _ = daemon.wait();

    let (call_code, call_val) = call_handle.join().unwrap();
    assert_eq!(
        call_code, 4,
        "caller must receive exit 4 on mid-dispatch crash: {call_val}"
    );

    // Restart daemon: orphan `admitted` attempt must recover to `outcome_unknown`!
    merchant.set_mode(MerchantMode::Normal200);
    let mut daemon2 = spawn_daemon(&root, &anchor);

    // Retry same work_key 3 times -> MUST NOT send a second paid request!
    for _ in 0..3 {
        let (rc, rv) = run_cli_json(
            &root,
            &anchor,
            &[
                "call",
                "pay",
                "--work-key",
                "wk-sigkill-1",
                "--json",
                r#"{"body":{"q":"crash"}}"#,
            ],
        );
        assert_eq!(rc, 4, "retry after SIGKILL must stay exit 4: {rv}");
        assert_eq!(rv["data"]["replayed"], true);
    }
    assert_eq!(
        merchant.paid_count(),
        1,
        "ZERO duplicate payment allowed after SIGKILL!"
    );

    // Inspect attempt to get its auth_id (memo) and simulate 2-RPC finalized settlement
    let (ic, iv) = run_cli_json(&root, &anchor, &["inspect", "--admin", "wk-sigkill-1"]);
    assert_eq!(ic, 0);
    let att = &iv["data"]["work"]["attempts"][0];
    let att_ref = att["attempt_ref"].as_str().unwrap().to_owned();
    let memo = att["payment"]["auth_id"].as_str().unwrap().to_owned();
    let (hc, hv) = run_cli_json(&root, &anchor, &["health"]);
    assert_eq!(hc, 0);
    let payer = hv["data"]["authority"]["payer_address"]
        .as_str()
        .unwrap()
        .to_owned();

    let bn = 510;
    let tx = SettledWireTx {
        tx_hash: "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
        block_number: bn,
        block_hash: rpc1.block_hash(bn),
        from: payer,
        to: TEST_RECIPIENT.into(),
        amount: 4000,
        nonce_or_memo: memo,
        canceled_only: false,
    };
    rpc1.add_tx(tx.clone());
    rpc2.add_tx(tx);
    rpc1.set_finalized(515);
    rpc2.set_finalized(515);

    let (lc, lv) = run_cli_json(&root, &anchor, &["resolve", &att_ref, "--lookup"]);
    assert_eq!(lc, 4);
    assert_eq!(lv["error"]["code"], "payment_settled_unfulfilled");

    // Graceful SIGTERM shutdown
    let pid = daemon2.id() as libc::pid_t;
    // SAFETY: `pid` is the live child daemon spawned by this test and not yet reaped.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let st = daemon2.wait().unwrap();
    assert!(st.success(), "graceful SIGTERM should exit 0, got {st:?}");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn crash_between_sqlite_commit_and_witness_rename_recovers_cleanly() {
    let merchant = BlindWireMerchant::start(true, 1000);
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "wrec");
    let rpc2 = MockRpcServer::start(100, now - 100, "wrec");
    let (base, root, anchor) =
        setup_temp_tempo_root(&merchant.base_url(), &rpc1.url(), &rpc2.url());

    // Capture witness BEFORE a pause commit (continuity_seq = 0)
    let witness_path = fs::read_dir(&anchor)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("witness"))
        .unwrap();
    let old_witness = fs::read(&witness_path).unwrap();

    // Perform 1 witnessed commit (pause -> continuity_seq = 1, prev_witness_digest = digest(old_witness))
    let mut d1 = spawn_daemon(&root, &anchor);
    let (pc, _) = run_cli_json(&root, &anchor, &["pause", "--reason", "sim_crash"]);
    assert_eq!(pc, 0);
    let pid1 = d1.id() as libc::pid_t;
    // SAFETY: `pid1` is the live child daemon spawned by this test and not yet reaped.
    unsafe {
        libc::kill(pid1, libc::SIGTERM);
    }
    let _ = d1.wait();

    // Roll ONLY the witness file back by 1 step to simulate crash right after SQLite commit and before rename
    fs::write(&witness_path, &old_witness).unwrap();

    // Restart must detect recoverable 1-step lag via prev_witness_digest and advance witness cleanly
    let mut d2 = spawn_daemon(&root, &anchor);
    let (hc, hv) = run_cli_json(&root, &anchor, &["health"]);
    assert_eq!(hc, 0);
    assert_eq!(hv["data"]["continuity_verified"], true);
    assert_eq!(hv["data"]["lifecycle"], "paused");
    assert_eq!(hv["data"]["authority"]["continuity_seq"], 1);
    assert!(hv["data"]["authority"].get("continuity_verified").is_none());
    assert!(hv["data"]["authority"].get("lifecycle").is_none());

    let pid2 = d2.id() as libc::pid_t;
    // SAFETY: `pid2` is the live child daemon spawned by this test and not yet reaped.
    unsafe {
        libc::kill(pid2, libc::SIGTERM);
    }
    let _ = d2.wait();
    let _ = fs::remove_dir_all(&base);
}

fn setup_temp_base_root(
    merchant_url: &str,
    rpc1_url: &str,
    rpc2_url: &str,
    static_cred: Option<&str>,
) -> (PathBuf, PathBuf, PathBuf) {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spay-crash-b-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&anchor).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root.join("signing_key"), format!("{TEST_KEY_HEX}\n")).unwrap();
    fs::set_permissions(root.join("signing_key"), fs::Permissions::from_mode(0o400)).unwrap();
    let cred_line = if let Some(secret) = static_cred {
        fs::write(root.join("api_cred"), format!("{secret}\n")).unwrap();
        fs::set_permissions(root.join("api_cred"), fs::Permissions::from_mode(0o400)).unwrap();
        "credential_file = \"api_cred\"\ncredential_header = \"x_api_key\"\n"
    } else {
        ""
    };

    let cfg = format!(
        "[authority]\n\
origin = \"{merchant_url}\"\n\
rail = \"x402_evm_eip3009\"\n\
chain = \"eip155:8453\"\n\
asset = \"{BASE_USDC_ADDRESS}\"\n\
signing_key_file = \"signing_key\"\n\
{cred_line}\
rpc_urls = [\"{rpc1_url}\", \"{rpc2_url}\"]\n\
loopback_relay = \"{merchant_url}\"\n\
\n\
[allowance.admissions]\n\
limit = 100\n\
\n\
[allowance.sum]\n\
limit = \"100000\"\n\
\n\
[routes.pay]\n\
method = \"POST\"\n\
path = \"/v1/query\"\n\
unpaid_challenge_safe = true\n\
max_amount = \"50000\"\n\
recipients = [\"{TEST_RECIPIENT}\"]\n\
max_auth_ttl_secs = 60\n\
success_statuses = [200]\n\
response = \"json\"\n"
    );
    fs::write(root.join("target.toml"), cfg).unwrap();
    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
    let (init_code, init_val) = run_cli_json(&root, &anchor, &["init"]);
    assert_eq!(init_code, 0, "init failed: {init_val}");
    (base, root, anchor)
}

#[test]
fn real_process_base_sigkill_and_post_admission_witness_lag_recover_cleanly() {
    let merchant = BlindWireMerchant::start(false, 4000);
    merchant.set_mode(MerchantMode::DelayPaidMs(1500));
    let now = now_unix_secs() as u64;
    let base_ts = now - 500;
    let rpc1 = MockRpcServer::start(500, base_ts, "basecrash");
    let rpc2 = MockRpcServer::start(500, base_ts, "basecrash");
    let (base, root, anchor) =
        setup_temp_base_root(&merchant.base_url(), &rpc1.url(), &rpc2.url(), None);

    let mut daemon = spawn_daemon(&root, &anchor);
    let root_c = root.clone();
    let anchor_c = anchor.clone();
    let call_handle = thread::spawn(move || {
        run_cli_json(
            &root_c,
            &anchor_c,
            &[
                "call",
                "pay",
                "--work-key",
                "wk-base-sigkill",
                "--json",
                r#"{"body":{"q":"base"}}"#,
                "--wait",
                "5",
            ],
        )
    });

    let deadline = Instant::now() + Duration::from_secs(4);
    while merchant.paid_count() == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(merchant.paid_count(), 1);
    daemon.kill().unwrap();
    let _ = daemon.wait();
    let (call_code, _) = call_handle.join().unwrap();
    assert_eq!(call_code, 4);

    // Restart, verify orphan recovery & 2-RPC Base settlement, then test post-admission witness lag (admission_seq > 0).
    merchant.set_mode(MerchantMode::Normal200);
    let mut daemon2 = spawn_daemon(&root, &anchor);
    let (rc, rv) = run_cli_json(
        &root,
        &anchor,
        &[
            "call",
            "pay",
            "--work-key",
            "wk-base-sigkill",
            "--json",
            r#"{"body":{"q":"base"}}"#,
        ],
    );
    assert_eq!(rc, 4);
    assert_eq!(rv["data"]["replayed"], true);
    assert_eq!(merchant.paid_count(), 1);

    let (ic, iv) = run_cli_json(&root, &anchor, &["inspect", "--admin", "wk-base-sigkill"]);
    assert_eq!(ic, 0);
    let att = &iv["data"]["work"]["attempts"][0];
    let att_ref = att["attempt_ref"].as_str().unwrap().to_owned();
    let nonce = att["payment"]["auth_id"].as_str().unwrap().to_owned();
    let (hc, hv) = run_cli_json(&root, &anchor, &["health"]);
    assert_eq!(hc, 0);
    let payer = hv["data"]["authority"]["payer_address"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(hv["data"]["admission_seq"].as_u64().unwrap() > 0);

    let bn = 510;
    let tx = SettledWireTx {
        tx_hash: "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
        block_number: bn,
        block_hash: rpc1.block_hash(bn),
        from: payer,
        to: TEST_RECIPIENT.into(),
        amount: 4000,
        nonce_or_memo: nonce,
        canceled_only: false,
    };
    rpc1.add_tx(tx.clone());
    rpc2.add_tx(tx);
    rpc1.set_finalized(515);
    rpc2.set_finalized(515);
    let (lc, lv) = run_cli_json(&root, &anchor, &["resolve", &att_ref, "--lookup"]);
    assert_eq!(lc, 4);
    assert_eq!(lv["error"]["code"], "payment_settled_unfulfilled");

    let witness_path = fs::read_dir(&anchor)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("witness"))
        .unwrap();
    let witness_before_close = fs::read(&witness_path).unwrap();
    let (cc, _) = run_cli_json(
        &root,
        &anchor,
        &[
            "resolve",
            &att_ref,
            "--close",
            "--reason",
            "done",
            "--confirm",
        ],
    );
    assert_eq!(cc, 0);

    let pid2 = daemon2.id() as libc::pid_t;
    // SAFETY: `pid2` is the live child daemon spawned by this test and not yet reaped.
    unsafe {
        libc::kill(pid2, libc::SIGTERM);
    }
    let _ = daemon2.wait();

    // Simulate 1-step witness lag after post-admission closeout (admission_seq > 0)
    fs::write(&witness_path, &witness_before_close).unwrap();
    let mut daemon3 = spawn_daemon(&root, &anchor);
    let (hc3, hv3) = run_cli_json(&root, &anchor, &["health"]);
    assert_eq!(hc3, 0);
    assert_eq!(hv3["data"]["continuity_verified"], true);
    assert!(hv3["data"]["admission_seq"].as_u64().unwrap() > 0);
    let pid3 = daemon3.id() as libc::pid_t;
    // SAFETY: `pid3` is the live child daemon spawned by this test and not yet reaped.
    unsafe {
        libc::kill(pid3, libc::SIGTERM);
    }
    let _ = daemon3.wait();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn real_process_sigkill_mid_static_probe_quarantines_on_restart() {
    let merchant = BlindWireMerchant::start(false, 4000);
    merchant.set_mode(MerchantMode::DelayUnpaid402Ms(1500));
    let now = now_unix_secs() as u64;
    let rpc1 = MockRpcServer::start(100, now - 100, "pcrash");
    let rpc2 = MockRpcServer::start(100, now - 100, "pcrash");
    let (base, root, anchor) = setup_temp_base_root(
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        Some("STATIC_PROBE_CRASH_SECRET"),
    );

    let mut daemon = spawn_daemon(&root, &anchor);
    let root_c = root.clone();
    let anchor_c = anchor.clone();
    let call_handle = thread::spawn(move || {
        run_cli_json(
            &root_c,
            &anchor_c,
            &[
                "call",
                "pay",
                "--work-key",
                "wk-probe-sigkill",
                "--json",
                r#"{"body":{"q":"probe"}}"#,
                "--wait",
                "5",
            ],
        )
    });

    let deadline = Instant::now() + Duration::from_secs(4);
    while merchant.unpaid_count() == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(merchant.unpaid_count(), 1);
    daemon.kill().unwrap();
    let _ = daemon.wait();
    let _ = call_handle.join().unwrap();

    merchant.set_mode(MerchantMode::Normal200);
    let mut daemon2 = spawn_daemon(&root, &anchor);
    let (rc, rv) = run_cli_json(
        &root,
        &anchor,
        &[
            "call",
            "pay",
            "--work-key",
            "wk-probe-sigkill",
            "--json",
            r#"{"body":{"q":"probe"}}"#,
        ],
    );
    assert_eq!(
        rc, 4,
        "abandoned probe_sent must recover as quarantined: {rv}"
    );
    assert_eq!(rv["error"]["code"], "unexpected_unpaid_success");
    assert_eq!(merchant.paid_count(), 0);

    let pid2 = daemon2.id() as libc::pid_t;
    // SAFETY: `pid2` is the live child daemon spawned by this test and not yet reaped.
    unsafe {
        libc::kill(pid2, libc::SIGTERM);
    }
    let _ = daemon2.wait();
    let _ = fs::remove_dir_all(&base);
}

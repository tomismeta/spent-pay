mod common;

use common::{
    BlindWireMerchant, MerchantMode, MockRpcServer, SettledWireTx, TEST_RECIPIENT, TestAuthority,
};
use spent_pay::ipc::{AdminRequest, AgentRequest};
use spent_pay::os::{euid, now_unix_secs};
use std::collections::HashMap;

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn run_seeded_sim(seed: u64, is_tempo: bool) {
    let mut rng = XorShift64(seed);
    let price = if is_tempo { 2000 } else { 5000 };
    let merchant = BlindWireMerchant::start(is_tempo, price);
    let now = now_unix_secs() as u64;
    let base_ts = now - 500;
    let rpc1 = MockRpcServer::start(500, base_ts, "sim");
    let rpc2 = MockRpcServer::start(500, base_ts, "sim");
    if is_tempo {
        rpc1.set_chain_id(4217);
        rpc2.set_chain_id(4217);
    }
    let auth = TestAuthority::create(
        is_tempo,
        &merchant.base_url(),
        &rpc1.url(),
        &rpc2.url(),
        None,
        None,
        Some(500_000),
        Some(200),
    );
    let uid = euid();

    let mut settled_keys = HashMap::<String, String>::new();
    let mut attempt_by_key = HashMap::<String, (String, String, u64, bool)>::new();
    let mut total_expected_admitted_debits: u64 = 0;
    let mut finalized_bn = 510u64;

    for step in 0..45u64 {
        let key_idx = (rng.next() % 10) as usize;
        let wk = format!("sim-wk-{key_idx}");
        let op = rng.next() % 6;

        match op {
            0..=2 => {
                let mode = match rng.next() % 4 {
                    0 => MerchantMode::Normal200,
                    1 => MerchantMode::DropAfterPaid,
                    2 => MerchantMode::Second402AfterPaid,
                    _ => MerchantMode::Tempo500FreshChallengeAfterPaid,
                };
                merchant.set_mode(mode);
                let paid_before = merchant.paid_count();
                let resp = auth.daemon.handle_agent_request(
                    uid,
                    AgentRequest::Call {
                        route: "pay".into(),
                        work_key: wk.clone(),
                        params_json: format!(r#"{{"body":{{"k":{key_idx}}}}}"#),
                        max_amount: None,
                        wait_secs: 2,
                    },
                );
                let paid_after = merchant.paid_count();
                let delta = paid_after - paid_before;
                assert!(delta <= 1, "step {step}: never >1 paid dispatch per call");

                if delta == 1 {
                    assert!(
                        !attempt_by_key.contains_key(&wk),
                        "step {step}: duplicate paid dispatch on existing work_key {wk}!"
                    );
                    total_expected_admitted_debits += price;
                    let data = resp.data.as_ref().unwrap();
                    let att_ref = data["attempt_ref"].as_str().unwrap().to_owned();
                    let auth_id = data["payment"]["auth_id"].as_str().unwrap().to_owned();
                    let vb = data["payment"]["valid_before_unix"].as_u64().unwrap();
                    let was_uncertain = resp.exit_code == 4;
                    attempt_by_key.insert(wk.clone(), (att_ref, auth_id, vb, was_uncertain));
                }
            }
            3 => {
                if let Some((att_ref, auth_id, vb, was_uncertain)) =
                    attempt_by_key.get(&wk).cloned()
                {
                    let settle_on_chain = rng.next().is_multiple_of(2);
                    if settle_on_chain && !settled_keys.contains_key(&wk) {
                        let settle_bn = vb.saturating_sub(base_ts).saturating_sub(5).max(502);
                        let tx_hash = format!("0x{:064x}", step + seed);
                        let tx = SettledWireTx {
                            tx_hash: tx_hash.clone(),
                            block_number: settle_bn,
                            block_hash: rpc1.block_hash(settle_bn),
                            from: auth.daemon.signer.payer_eip55.clone(),
                            to: TEST_RECIPIENT.into(),
                            amount: price,
                            nonce_or_memo: auth_id,
                            canceled_only: false,
                        };
                        rpc1.add_tx(tx.clone());
                        rpc2.add_tx(tx);
                        finalized_bn = finalized_bn.max(settle_bn + 2);
                        rpc1.set_finalized(finalized_bn);
                        rpc2.set_finalized(finalized_bn);
                        settled_keys.insert(wk.clone(), tx_hash);
                    } else if !settled_keys.contains_key(&wk) {
                        let past_bn = (vb.saturating_sub(base_ts)).saturating_add(15);
                        if past_bn > finalized_bn {
                            finalized_bn = past_bn;
                            rpc1.set_finalized(finalized_bn);
                            rpc2.set_finalized(finalized_bn);
                        }
                    }
                    let lk = auth.daemon.handle_admin_request(
                        uid,
                        AdminRequest::ResolveLookup {
                            attempt_ref: att_ref.clone(),
                        },
                    );
                    if let Some(expected_tx) = settled_keys.get(&wk) {
                        if was_uncertain {
                            assert_eq!(
                                lk.exit_code, 4,
                                "step {step}: settled uncertain lookup must return exit 4: {lk:?}"
                            );
                            assert_eq!(
                                lk.error_code(),
                                Some("payment_settled_unfulfilled"),
                                "step {step}: settled uncertain lookup must classify payment_settled_unfulfilled: {lk:?}"
                            );
                            assert_eq!(
                                lk.data.as_ref().unwrap()["payment"]["settlement_ref"].as_str(),
                                Some(expected_tx.as_str()),
                                "step {step}: settlement_ref must match tx_hash: {lk:?}"
                            );
                        } else {
                            assert_eq!(
                                lk.exit_code, 0,
                                "step {step}: already-validated lookup must stay exit 0: {lk:?}"
                            );
                        }
                        let rep = auth.daemon.handle_admin_request(
                            uid,
                            AdminRequest::ResolveReplace {
                                attempt_ref: att_ref,
                                params_json: format!(r#"{{"body":{{"k":{key_idx}}}}}"#),
                                max_amount: None,
                                confirm: true,
                                wait_secs: 2,
                            },
                        );
                        assert_eq!(
                            rep.exit_code, 3,
                            "step {step}: replacement MUST be forbidden after settlement! lk={lk:?}"
                        );
                    }
                }
            }
            4 => {
                if let Some((att_ref, _, _, _)) = attempt_by_key.get(&wk).cloned() {
                    let ne = auth.daemon.handle_admin_request(
                        uid,
                        AdminRequest::ResolveNotExecuted {
                            attempt_ref: att_ref.clone(),
                            reason: "sim check".into(),
                            close: false,
                            confirm: true,
                        },
                    );
                    if settled_keys.contains_key(&wk) {
                        assert_ne!(
                            ne.exit_code, 0,
                            "step {step}: --not-executed forbidden on settled"
                        );
                    }
                }
            }
            _ => {
                let h = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
                assert_eq!(h.exit_code, 0);
                assert_eq!(h.data.as_ref().unwrap()["continuity_verified"], true);
            }
        }
    }

    let health = auth.daemon.handle_admin_request(uid, AdminRequest::Health);
    let sum_used: u64 = health.data.as_ref().unwrap()["allowance"]["sum_used"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(sum_used, total_expected_admitted_debits);
    assert_eq!(
        merchant.paid_count() as u64 * price,
        total_expected_admitted_debits
    );
}

#[test]
fn seeded_blind_wire_stateful_sim_base_and_tempo() {
    for &seed in &[
        0x5eed_0001u64,
        0x5eed_0002,
        0x5eed_0003,
        0xa11c_e001,
        0x0b0b_0002,
        0xcafe_f00d,
    ] {
        run_seeded_sim(seed, false);
        run_seeded_sim(seed, true);
    }
}

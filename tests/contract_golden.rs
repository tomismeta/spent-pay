use serde_json::Value;
use spent_pay::cli::{
    ParsedInvocation, parse_approve_args, parse_call_args, parse_deny_args, parse_inspect_args,
    parse_list_args, parse_resolve_args, parse_top_level, parse_withdraw_args,
};
use spent_pay::config::TargetConfig;
use spent_pay::ipc::{
    AdmissionCode, CONTRACT_VERSION, IpcResponse, MAX_IPC_REQUEST_BYTES, NextAction, ServerPreface,
    decode_server_preface, encode_reply_bounded, encode_server_preface,
    validate_ipc_response_envelope,
};
use spent_pay::rail::RailKind;
use spent_pay::rail::crypto::{
    TEMPO_EXPIRING_NONCE_MASK, TEMPO_OUSD_ADDRESS, TEMPO_USDCE_ADDRESS, TOPIC_AUTH_CANCELED,
    TOPIC_AUTH_USED, TOPIC_TRANSFER, TOPIC_TRANSFER_WITH_MEMO, TempoChargeTx, b32_from_hex,
    eip712_domain_separator, hex_decode, keccak256, parse_evm_address_strict_eip55,
    recover_addr_65, tempo_worst_case_fee_atomic,
};
use spent_pay::storage::AttemptRecord;
use spent_pay::storage::witness::WITNESS_HEADER;
use spent_pay::transport::MAX_RESPONSE_HEADER_BYTES;
use spent_pay::work::{
    AttemptStateKind, ExecutionSource, FulfillmentOutcome, PaymentOutcome, WorkDisposition,
};
use std::collections::BTreeSet;
use std::path::Path;

fn parse_cli_case(argv: &[String]) -> Result<(), String> {
    let parsed = parse_top_level(argv)?;
    let ParsedInvocation::Command { cmd, args, .. } = parsed else {
        return Err("expected command".into());
    };
    match cmd.as_str() {
        "call" => parse_call_args(&args).map(|_| ()),
        "withdraw" => parse_withdraw_args(&args).map(|_| ()),
        "approve" => parse_approve_args(&args).map(|_| ()),
        "deny" => parse_deny_args(&args).map(|_| ()),
        "resolve" => parse_resolve_args(&args).map(|_| ()),
        "list" => parse_list_args(&args).map(|_| ()),
        "inspect" => parse_inspect_args(&args).map(|_| ()),
        other => Err(format!("unhandled cli case cmd '{other}'")),
    }
}

#[test]
fn contract_core_v1_tier1_parity() {
    let raw = include_str!("fixtures/contract_core_v1.json");
    let doc: Value = serde_json::from_str(raw).unwrap();
    assert_eq!(
        doc["contract_version"].as_u64(),
        Some(u64::from(CONTRACT_VERSION))
    );

    let forbidden: Vec<&str> = doc["envelope_rules"]["forbidden_top_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for sample in [
        IpcResponse::ok(serde_json::json!({ "ok_payload": 1 })),
        IpcResponse::local_error("invalid_arguments", "bad arg"),
        IpcResponse::pending("approval_pending", 1, "waiting", None),
        IpcResponse::deferred(
            "min_spacing",
            NextAction::RetrySameRequest,
            Some(2),
            "wait",
            None,
        ),
        IpcResponse::refused("price_limit_exceeded", "too high", None),
        IpcResponse::uncertain("outcome_unknown", "unknown", None),
    ] {
        validate_ipc_response_envelope(&sample).unwrap();
        let val = serde_json::to_value(&sample).unwrap();
        let obj = val.as_object().unwrap();
        assert!(obj.contains_key("contract_version"));
        assert!(obj.contains_key("exit_code"));
        assert!(obj.contains_key("next"));
        for fk in &forbidden {
            assert!(!obj.contains_key(*fk), "forbidden top-level key {fk}");
        }
    }

    let huge = IpcResponse::ok(serde_json::json!({
        "work_key": "wk-1",
        "attempt_ref": "att-1",
        "revision": 0,
        "disposition": "http_success_validated",
        "replayed": false,
        "receipt": { "blob": "x".repeat(20_000) }
    }));
    let bounded = encode_reply_bounded(&huge, 1024);
    assert!(bounded.len() <= 1024);
    let fb: IpcResponse = serde_json::from_slice(&bounded).unwrap();
    validate_ipc_response_envelope(&fb).unwrap();
    assert_eq!(fb.data.as_ref().unwrap()["work_key"], "wk-1");

    let health_keys: Vec<&str> = doc["health_required_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(health_keys.contains(&"health"));
    assert!(!health_keys.contains(&"state"));
    let list_keys: Vec<&str> = doc["list_required_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(list_keys, vec!["items", "next_cursor", "has_more"]);

    for case in doc["shared_cli_grammar_cases"]["accepted"]
        .as_array()
        .unwrap()
    {
        let argv: Vec<String> = case
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        parse_cli_case(&argv).unwrap_or_else(|e| panic!("expected accepted {argv:?}: {e}"));
    }
    for case in doc["shared_cli_grammar_cases"]["rejected"]
        .as_array()
        .unwrap()
    {
        let argv: Vec<String> = case["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert!(
            parse_cli_case(&argv).is_err(),
            "expected rejected {argv:?} ({})",
            case["reason"]
        );
    }
}

#[test]
fn contract_v1_boundaries_vocabularies_and_pay_cli() {
    let raw = include_str!("fixtures/contract_v1.json");
    let doc: Value = serde_json::from_str(raw).unwrap();

    assert_eq!(
        doc["version_boundaries"]["rust"]["witness_header"].as_str(),
        Some(std::str::from_utf8(WITNESS_HEADER).unwrap())
    );
    let preface = encode_server_preface(AdmissionCode::Ready, 65_536);
    assert_eq!(&preface[0..4], b"SPYP");
    assert_eq!(preface[4], 1);
    assert_eq!(
        decode_server_preface(preface).unwrap(),
        ServerPreface::Ready {
            max_request_bytes: 65_536
        }
    );
    const { assert!(MAX_IPC_REQUEST_BYTES >= 65_536) };
    assert_eq!(
        MAX_RESPONSE_HEADER_BYTES as u64,
        doc["config_limit_bounds"]["max_http_response_head_bytes"]
            .as_u64()
            .unwrap()
    );

    for po in doc["vocabularies"]["payment_outcomes"].as_array().unwrap() {
        PaymentOutcome::parse(po.as_str().unwrap()).unwrap();
    }
    for fo in doc["vocabularies"]["fulfillment_outcomes"]
        .as_array()
        .unwrap()
    {
        FulfillmentOutcome::parse(fo.as_str().unwrap()).unwrap();
    }
    for st in doc["vocabularies"]["attempt_states"].as_array().unwrap() {
        AttemptStateKind::parse(st.as_str().unwrap()).unwrap();
    }
    for es in doc["vocabularies"]["execution_sources"].as_array().unwrap() {
        ExecutionSource::parse(es.as_str().unwrap()).unwrap();
    }
    let mut disp_set = BTreeSet::new();
    for wd in doc["vocabularies"]["work_dispositions"].as_array().unwrap() {
        let s = wd.as_str().unwrap();
        let parsed = WorkDisposition::parse(s).unwrap();
        assert_eq!(parsed.as_str(), s);
        disp_set.insert(s);
    }
    assert!(disp_set.contains("closed"));
    assert!(disp_set.contains("not_executed_closed"));
    assert!(!disp_set.contains("unseen"));
    assert!(WorkDisposition::parse("unseen").is_err());

    let expected_payment_fields: BTreeSet<&str> = doc["vocabularies"]["payment_object_fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(expected_payment_fields.contains("valid_before_unix"));
    assert!(expected_payment_fields.contains("settlement_ref"));
    assert!(!expected_payment_fields.contains("expiry"));
    let sample_attempt = AttemptRecord {
        attempt_ref: "att-1".into(),
        work_id: "wrk-1".into(),
        work_key: "wk-1".into(),
        route: "pay".into(),
        revision: 0,
        admission_seq: 1,
        state: AttemptStateKind::OutcomeUnknown,
        payment_outcome: PaymentOutcome::Unknown,
        fulfillment_outcome: FulfillmentOutcome::Unknown,
        rail: RailKind::X402EvmEip3009,
        chain: "eip155:8453".into(),
        asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".into(),
        recipient: "0x1111111111111111111111111111111111111111".into(),
        amount_atomic: 1000,
        fee_bound_atomic: 0,
        total_debit_atomic: 1000,
        auth_id: "0x".to_owned() + &"11".repeat(32),
        valid_after_unix: Some(1_700_000_000),
        valid_before_unix: Some(1_700_000_060),
        auth_draft_json: "{}".into(),
        request_canonical_json: "{}".into(),
        resolved_path: "/pay".into(),
        method: "POST".into(),
        policy_digest: "pd".into(),
        approval_ref: None,
        approved_by_uid: None,
        http_status: None,
        receipt_json: None,
        merchant_receipt_json: None,
        settlement_ref: None,
        finalized_anchor_json: None,
        execution_id: None,
        execution_source: None,
        nonexec_id: None,
        lookup_count: 0,
        created_at_unix: 1_700_000_000,
        updated_at_unix: 1_700_000_000,
    };
    let pj = sample_attempt.payment_json();
    let actual_payment_fields: BTreeSet<&str> =
        pj.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(actual_payment_fields, expected_payment_fields);

    for case in doc["pay_cli_grammar_cases"]["accepted"].as_array().unwrap() {
        let argv: Vec<String> = case
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        parse_cli_case(&argv).unwrap_or_else(|e| panic!("expected accepted {argv:?}: {e}"));
    }
    for case in doc["pay_cli_grammar_cases"]["rejected"].as_array().unwrap() {
        let argv: Vec<String> = case["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert!(
            parse_cli_case(&argv).is_err(),
            "expected rejected {argv:?} ({})",
            case["reason"]
        );
    }
}

#[test]
fn wire_vectors_v1_and_examples_validate() {
    let raw = include_str!("fixtures/wire_vectors_v1.json");
    let doc: Value = serde_json::from_str(raw).unwrap();

    let base_usdc =
        parse_evm_address_strict_eip55(doc["base_x402_eip3009"]["asset"].as_str().unwrap())
            .unwrap();
    let dom = eip712_domain_separator("USD Coin", "2", 8453, base_usdc);
    assert_eq!(
        dom,
        b32_from_hex(
            doc["base_x402_eip3009"]["expected_domain_separator"]
                .as_str()
                .unwrap()
        )
        .unwrap()
    );
    assert_eq!(
        keccak256(b"Transfer(address,address,uint256)"),
        b32_from_hex(TOPIC_TRANSFER).unwrap()
    );
    assert_eq!(
        keccak256(b"AuthorizationUsed(address,bytes32)"),
        b32_from_hex(TOPIC_AUTH_USED).unwrap()
    );
    assert_eq!(
        keccak256(b"AuthorizationCanceled(address,bytes32)"),
        b32_from_hex(TOPIC_AUTH_CANCELED).unwrap()
    );
    assert_eq!(
        keccak256(b"TransferWithMemo(address,address,uint256,bytes32)"),
        b32_from_hex(TOPIC_TRANSFER_WITH_MEMO).unwrap()
    );

    let tv = &doc["tempo_mpp_charge"]["sponsored_mainnet_vector"];
    let tx = TempoChargeTx {
        chain_id: tv["chain_id"].as_u64().unwrap(),
        max_priority_fee_per_gas: u128::from(tv["max_priority_fee_per_gas"].as_u64().unwrap()),
        max_fee_per_gas: u128::from(tv["max_fee_per_gas"].as_u64().unwrap()),
        gas_limit: tv["gas_limit"].as_u64().unwrap(),
        token: parse_evm_address_strict_eip55(tv["token"].as_str().unwrap()).unwrap(),
        to: parse_evm_address_strict_eip55(tv["to"].as_str().unwrap()).unwrap(),
        amount: u128::from(tv["amount"].as_u64().unwrap()),
        memo: b32_from_hex(tv["memo"].as_str().unwrap()).unwrap(),
        nonce_key: b32_from_hex(tv["nonce_key"].as_str().unwrap()).unwrap(),
        nonce: tv["nonce"].as_u64().unwrap() & TEMPO_EXPIRING_NONCE_MASK,
        valid_before: Some(tv["valid_before"].as_u64().unwrap()),
        valid_after: None,
        fee_token: Some(parse_evm_address_strict_eip55(TEMPO_USDCE_ADDRESS).unwrap()),
    };
    let expected_from =
        parse_evm_address_strict_eip55(tv["expected_from"].as_str().unwrap()).unwrap();
    let sender_sig: [u8; 65] = hex_decode(tv["sender_sig_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let fp_r = b32_from_hex(tv["fee_payer_r"].as_str().unwrap()).unwrap();
    let fp_s = b32_from_hex(tv["fee_payer_s"].as_str().unwrap()).unwrap();
    let fp_yp = tv["fee_payer_y_parity"].as_u64().unwrap() as u8;
    assert_eq!(
        recover_addr_65(&tx.sender_signature_hash(true), &sender_sig).unwrap(),
        expected_from
    );
    let raw_tx = tx.encode_signed_76(Some((fp_yp, &fp_r, &fp_s)), &sender_sig);
    assert_eq!(
        keccak256(&raw_tx),
        b32_from_hex(tv["expected_tx_hash"].as_str().unwrap()).unwrap()
    );

    let exp_before = tx.expiring_nonce_hash(true, expected_from);
    let mut alt_ft = tx.clone();
    alt_ft.fee_token = Some(parse_evm_address_strict_eip55(TEMPO_OUSD_ADDRESS).unwrap());
    assert_eq!(exp_before, alt_ft.expiring_nonce_hash(true, expected_from));

    assert_eq!(tempo_worst_case_fee_atomic(58_203, 600_000_000), Some(35));
    assert_eq!(tempo_worst_case_fee_atomic(120_000, 0x55d4_a800), Some(173));

    for ex in ["examples/base_x402.toml", "examples/tempo_mpp.toml"] {
        let content =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(ex)).unwrap();
        TargetConfig::parse_str(&content).unwrap_or_else(|e| panic!("example {ex} invalid: {e}"));
    }
}

#[test]
fn source_hygiene_forbids_comments_inline_tests_and_unsafe_outside_os() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src_dir];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if p.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&p).unwrap();
            let rel = p.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap();
            if rel != Path::new("src/os.rs") && rel != Path::new("src/lib.rs") {
                assert!(
                    text.starts_with("#![forbid(unsafe_code)]"),
                    "{} missing #![forbid(unsafe_code)]",
                    rel.display()
                );
            }
            for (idx, line) in text.lines().enumerate() {
                let s = line.trim();
                assert!(
                    !s.contains("#[cfg(test)]") && !s.contains("#[cfg(all(test"),
                    "{}:{} has inline test module",
                    rel.display(),
                    idx + 1
                );
                if line.contains("//") && !s.starts_with("// SAFETY:") && !line.contains("://") {
                    panic!("{}:{} has disallowed comment: {s}", rel.display(), idx + 1);
                }
            }
        }
    }
}

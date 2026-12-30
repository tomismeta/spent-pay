#![forbid(unsafe_code)]

use crate::json_strict::decode_strict_object;
use crate::rail::crypto::{
    RECEIVE_POLICY_GUARD_ADDRESS, TOPIC_AUTH_CANCELED, TOPIC_AUTH_USED, TOPIC_TRANSFER,
    TOPIC_TRANSFER_WITH_MEMO, abi_transfer_with_memo, hex_decode, hex_encode, keccak256,
    parse_evm_address_lenient,
};
use crate::rail::mpp_tempo::TEMPO_MAX_EXPIRY_SECS;
use crate::transport::{HttpRequestSpec, SharedHttpTransport, TransportResult};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use ureq::http::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue};

const LOG_CHUNK_MAX: u64 = 100;
const MAX_LOG_SCAN_BLOCKS: u64 = 5_000;
const MAX_BOUND_DRIFT_BLOCKS: u64 = 500;
const MAX_RETAINED_LOGS: usize = 4_096;
const RPC_TIMEOUT_MS: u64 = 15_000;
const RECONCILE_WALL_BUDGET: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedAnchor {
    pub block_number: u64,
    pub block_hash: String,
    pub timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Settled {
        tx_hash: String,
        block_number: u64,
        common_anchor: FinalizedAnchor,
    },
    ExpiredUnsettled {
        common_anchor: FinalizedAnchor,
    },
    StillPendingFinality {
        common_anchor: FinalizedAnchor,
        valid_before: u64,
    },
}

fn parse_hex_u64(v: &Value, label: &str) -> Result<u64, String> {
    let s = v
        .as_str()
        .ok_or_else(|| format!("{label}: missing hex string"))?;
    let Some(clean) = s.strip_prefix("0x") else {
        return Err(format!("{label}: hex u64 must start with 0x: '{s}'"));
    };
    if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label}: bad hex u64 '{s}'"));
    }
    u64::from_str_radix(clean, 16).map_err(|e| format!("{label}: bad hex u64 '{s}': {e}"))
}

fn parse_hex_u128(v: &Value, label: &str) -> Result<u128, String> {
    let s = v
        .as_str()
        .ok_or_else(|| format!("{label}: missing hex string"))?;
    let Some(clean) = s.strip_prefix("0x") else {
        return Err(format!("{label}: hex u128 must start with 0x: '{s}'"));
    };
    if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label}: bad hex u128 '{s}'"));
    }
    u128::from_str_radix(clean, 16).map_err(|e| format!("{label}: bad hex u128 '{s}': {e}"))
}

fn parse_hex_hash32(v: &Value, label: &str) -> Result<String, String> {
    let s = v
        .as_str()
        .ok_or_else(|| format!("{label}: missing 32-byte hex hash"))?;
    let Some(clean) = s.strip_prefix("0x") else {
        return Err(format!("{label}: hash must start with 0x: '{s}'"));
    };
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label}: expected 32-byte hex hash, got '{s}'"));
    }
    Ok(s.to_ascii_lowercase())
}

fn parse_exact_abi_u128_word_hex(v: &Value, label: &str) -> Result<u128, String> {
    let s = v
        .as_str()
        .ok_or_else(|| format!("{label}: missing ABI word hex string"))?;
    let Some(clean) = s.strip_prefix("0x") else {
        return Err(format!("{label}: ABI word must start with 0x: '{s}'"));
    };
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label}: expected 32-byte ABI word, got '{s}'"));
    }
    let bytes = hex_decode(s)?;
    parse_abi_u128_word(&bytes, label)
}

fn parse_abi_u128_word(bytes: &[u8], label: &str) -> Result<u128, String> {
    if bytes.len() < 32 {
        return Err(format!(
            "{label}: expected >= 32 bytes, got {}",
            bytes.len()
        ));
    }
    if bytes[..16].iter().any(|&b| b != 0) {
        return Err(format!("{label}: uint256 overflows u128"));
    }
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&bytes[16..32]);
    Ok(u128::from_be_bytes(lo))
}

fn topic_addr(a: [u8; 20]) -> String {
    let mut b = [0u8; 32];
    b[12..32].copy_from_slice(&a);
    hex_encode(&b)
}

fn split_rpc_url(url: &str) -> Result<(String, String), String> {
    let uri: ureq::http::Uri = url.parse().map_err(|_| "invalid RPC URL".to_owned())?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| "invalid RPC URL scheme".to_owned())?;
    let authority = uri
        .authority()
        .ok_or_else(|| "invalid RPC URL authority".to_owned())?;
    let base = format!("{scheme}://{authority}");
    let path_and_query = match uri.path_and_query() {
        Some(pq) => {
            let s = pq.as_str();
            if s.starts_with('/') {
                s.to_owned()
            } else {
                format!("/{s}")
            }
        }
        None => "/".to_owned(),
    };
    Ok((base, path_and_query))
}

pub fn rpc_call(
    transport: &SharedHttpTransport,
    url: &str,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    rpc_call_bounded(transport, url, method, params, None)
}

fn rpc_call_bounded(
    transport: &SharedHttpTransport,
    url: &str,
    method: &str,
    params: Value,
    deadline: Option<Instant>,
) -> Result<Value, String> {
    let timeout_ms = match deadline {
        Some(dl) => {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem < Duration::from_millis(100) {
                return Err("reconciliation wall-clock budget exceeded".into());
            }
            rem.as_millis().min(u128::from(RPC_TIMEOUT_MS)) as u64
        }
        None => RPC_TIMEOUT_MS,
    };
    let (base_url, path) = split_rpc_url(url)?;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    })
    .to_string();
    let req = HttpRequestSpec {
        method: "POST",
        base_url: &base_url,
        resolved_path: &path,
        headers: vec![
            (CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (ACCEPT, HeaderValue::from_static("application/json")),
            (
                HeaderName::from_static("user-agent"),
                HeaderValue::from_static("spent-pay/0.1"),
            ),
        ],
        body: Some(body.as_bytes()),
        static_auth: None,
        timeout_ms,
    };
    let resp = match transport.execute_single_send(&req) {
        TransportResult::Response(r) => r,
        TransportResult::PartialResponse { status, fault, .. } => {
            return Err(format!(
                "RPC {method} partial response HTTP {status}: {fault}"
            ));
        }
        TransportResult::LocalAbort(fault) => {
            return Err(format!("RPC {method} local abort: {fault}"));
        }
        TransportResult::Uncertain(fault) => {
            return Err(format!("RPC {method} transport error: {fault}"));
        }
    };
    if let Some(dl) = deadline
        && Instant::now() >= dl
    {
        return Err("reconciliation wall-clock budget exceeded".into());
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("RPC {method} HTTP {}", resp.status));
    }
    let val = decode_strict_object(&resp.body, None)
        .map_err(|e| format!("RPC {method} invalid JSON: {e}"))?;
    if let Some(err) = val.get("error").filter(|e| !e.is_null()) {
        return Err(format!("RPC {method} JSON-RPC error: {err}"));
    }
    val.get("result")
        .cloned()
        .ok_or_else(|| format!("RPC {method} missing result"))
}

pub fn verify_rpc_chain_id(
    transport: &SharedHttpTransport,
    rpc: &str,
    rpc_label: &str,
    expected_chain_id: u64,
    deadline: Option<Instant>,
) -> Result<(), String> {
    let raw = rpc_call_bounded(transport, rpc, "eth_chainId", json!([]), deadline)?;
    let got = parse_hex_u64(&raw, "eth_chainId")?;
    if got != expected_chain_id {
        return Err(format!(
            "RPC chainId mismatch on {rpc_label}: expected {expected_chain_id}, got {got}"
        ));
    }
    Ok(())
}

fn get_block_meta(
    transport: &SharedHttpTransport,
    rpc: &str,
    tag: &str,
    expected_num: Option<u64>,
    deadline: Option<Instant>,
) -> Result<FinalizedAnchor, String> {
    let blk = rpc_call_bounded(
        transport,
        rpc,
        "eth_getBlockByNumber",
        json!([tag, false]),
        deadline,
    )?;
    if blk.is_null() {
        return Err(format!("block {tag} is null"));
    }
    let block_number = parse_hex_u64(&blk["number"], "number")?;
    if let Some(exp) = expected_num
        && block_number != exp
    {
        return Err(format!(
            "RPC returned block {block_number} for requested height {exp}"
        ));
    }
    let timestamp = parse_hex_u64(&blk["timestamp"], "timestamp")?;
    let block_hash = blk["hash"]
        .as_str()
        .ok_or_else(|| "missing block hash".to_owned())?
        .to_ascii_lowercase();
    Ok(FinalizedAnchor {
        block_number,
        block_hash,
        timestamp,
    })
}

pub fn common_finalized_anchor(
    transport: &SharedHttpTransport,
    rpc1: &str,
    rpc2: &str,
) -> Result<FinalizedAnchor, String> {
    common_finalized_anchor_bounded(transport, rpc1, rpc2, None)
}

fn common_finalized_anchor_bounded(
    transport: &SharedHttpTransport,
    rpc1: &str,
    rpc2: &str,
    deadline: Option<Instant>,
) -> Result<FinalizedAnchor, String> {
    let f1 = get_block_meta(transport, rpc1, "finalized", None, deadline)?;
    let f2 = get_block_meta(transport, rpc2, "finalized", None, deadline)?;
    let common_num = f1.block_number.min(f2.block_number);
    let tag = format!("0x{common_num:x}");
    let b1 = if f1.block_number == common_num {
        f1
    } else {
        get_block_meta(transport, rpc1, &tag, Some(common_num), deadline)?
    };
    let b2 = if f2.block_number == common_num {
        f2
    } else {
        get_block_meta(transport, rpc2, &tag, Some(common_num), deadline)?
    };
    if b1.block_number != common_num
        || b2.block_number != common_num
        || b1.block_hash != b2.block_hash
        || b1.timestamp != b2.timestamp
    {
        return Err(format!(
            "2-RPC finalized block divergence at {common_num}: {} vs {}",
            b1.block_hash, b2.block_hash
        ));
    }
    Ok(b1)
}

fn find_lower_bound_block(
    transport: &SharedHttpTransport,
    rpc: &str,
    target_ts: u64,
    high_block: u64,
    deadline: Instant,
) -> Result<u64, String> {
    let mut step = 250_000u64;
    let mut hi = high_block;
    let mut lo = high_block.saturating_sub(step).max(1);
    while lo > 1 {
        let m = get_block_meta(
            transport,
            rpc,
            &format!("0x{lo:x}"),
            Some(lo),
            Some(deadline),
        )?;
        if m.timestamp < target_ts {
            break;
        }
        hi = lo;
        step = step.saturating_mul(2);
        lo = lo.saturating_sub(step).max(1);
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let m = get_block_meta(
            transport,
            rpc,
            &format!("0x{mid:x}"),
            Some(mid),
            Some(deadline),
        )?;
        if m.timestamp < target_ts {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok(lo.saturating_sub(2).max(1))
}

fn find_upper_bound_block(
    transport: &SharedHttpTransport,
    rpc: &str,
    target_ts: u64,
    high_block: u64,
    deadline: Instant,
) -> Result<u64, String> {
    let mut step = 250_000u64;
    let mut hi = high_block;
    let mut lo = high_block.saturating_sub(step).max(1);
    while lo > 1 {
        let m = get_block_meta(
            transport,
            rpc,
            &format!("0x{lo:x}"),
            Some(lo),
            Some(deadline),
        )?;
        if m.timestamp <= target_ts {
            break;
        }
        hi = lo;
        step = step.saturating_mul(2);
        lo = lo.saturating_sub(step).max(1);
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let m = get_block_meta(
            transport,
            rpc,
            &format!("0x{mid:x}"),
            Some(mid),
            Some(deadline),
        )?;
        if m.timestamp <= target_ts {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok(lo.saturating_add(2).min(high_block))
}

fn get_logs_chunked_contiguous(
    transport: &SharedHttpTransport,
    rpc: &str,
    address: &str,
    topics: Value,
    from_block: u64,
    to_block: u64,
    deadline: Instant,
) -> Result<Vec<Value>, String> {
    if from_block > to_block {
        return Err(format!("invalid log scan range {from_block}..={to_block}"));
    }
    if to_block.saturating_sub(from_block) > MAX_LOG_SCAN_BLOCKS {
        return Err(format!(
            "log scan span {} exceeds maximum {} blocks",
            to_block.saturating_sub(from_block),
            MAX_LOG_SCAN_BLOCKS
        ));
    }
    let mut all = Vec::new();
    let mut cur = from_block;
    let mut last_covered = None;
    while cur <= to_block {
        if Instant::now() >= deadline {
            return Err("reconciliation wall-clock budget exceeded".into());
        }
        let end = (cur + LOG_CHUNK_MAX - 1).min(to_block);
        let filter = json!({
            "fromBlock": format!("0x{cur:x}"),
            "toBlock": format!("0x{end:x}"),
            "address": address,
            "topics": topics,
        });
        let res = rpc_call_bounded(
            transport,
            rpc,
            "eth_getLogs",
            json!([filter]),
            Some(deadline),
        )?;
        let arr = res
            .as_array()
            .ok_or_else(|| "eth_getLogs returned non-array".to_owned())?;
        if all.len().saturating_add(arr.len()) > MAX_RETAINED_LOGS {
            return Err(format!("RPC returned more than {MAX_RETAINED_LOGS} logs"));
        }
        all.extend(arr.iter().cloned());
        last_covered = Some(end);
        cur = end + 1;
    }
    if last_covered != Some(to_block) {
        return Err("incomplete contiguous eth_getLogs scan".into());
    }
    Ok(all)
}

fn consensus_scan_bounds(
    transport: &SharedHttpTransport,
    rpc1: &str,
    rpc2: &str,
    min_ts: u64,
    max_ts: u64,
    anchor_block: u64,
    deadline: Instant,
) -> Result<(u64, u64), String> {
    let lo1 = find_lower_bound_block(transport, rpc1, min_ts, anchor_block, deadline)?;
    let lo2 = find_lower_bound_block(transport, rpc2, min_ts, anchor_block, deadline)?;
    if lo1.abs_diff(lo2) > MAX_BOUND_DRIFT_BLOCKS {
        return Err(format!(
            "2-RPC lower-bound block drift {lo1} vs {lo2} exceeds {MAX_BOUND_DRIFT_BLOCKS}"
        ));
    }
    let hi1 = find_upper_bound_block(transport, rpc1, max_ts, anchor_block, deadline)?;
    let hi2 = find_upper_bound_block(transport, rpc2, max_ts, anchor_block, deadline)?;
    if hi1.abs_diff(hi2) > MAX_BOUND_DRIFT_BLOCKS {
        return Err(format!(
            "2-RPC upper-bound block drift {hi1} vs {hi2} exceeds {MAX_BOUND_DRIFT_BLOCKS}"
        ));
    }
    let from_b = lo1.min(lo2);
    let to_b = hi1.max(hi2).min(anchor_block);
    if from_b > to_b {
        return Err(format!("inverted scan bounds {from_b}..={to_b}"));
    }
    if to_b.saturating_sub(from_b) > MAX_LOG_SCAN_BLOCKS {
        return Err(format!(
            "consensus scan window {} exceeds maximum {} blocks",
            to_b.saturating_sub(from_b),
            MAX_LOG_SCAN_BLOCKS
        ));
    }
    Ok((from_b, to_b))
}

fn eth_call_auth_state_at_hash(
    transport: &SharedHttpTransport,
    rpc: &str,
    usdc: &str,
    authorizer: [u8; 20],
    nonce: [u8; 32],
    block_hash: &str,
    deadline: Instant,
) -> Result<bool, String> {
    let sel = &keccak256(b"authorizationState(address,bytes32)")[..4];
    let mut data = Vec::with_capacity(68);
    data.extend_from_slice(sel);
    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(&authorizer);
    data.extend_from_slice(&nonce);
    let res = rpc_call_bounded(
        transport,
        rpc,
        "eth_call",
        json!([
            {"to": usdc, "data": hex_encode(&data)},
            {"blockHash": block_hash}
        ]),
        Some(deadline),
    )?;
    let raw_str = res.as_str().ok_or("eth_call non-string")?;
    if !raw_str.starts_with("0x") {
        return Err("authorizationState result must start with 0x".into());
    }
    let bytes = hex_decode(raw_str)?;
    if bytes.len() != 32 {
        return Err(format!("authorizationState returned {} bytes", bytes.len()));
    }
    if bytes[..31].iter().any(|&b| b != 0) || bytes[31] > 1 {
        return Err("authorizationState returned non-canonical ABI bool".into());
    }
    Ok(bytes[31] == 1)
}

#[allow(clippy::too_many_arguments)]
fn verify_base_tx_logs(
    transport: &SharedHttpTransport,
    rpc: &str,
    usdc_lower: &str,
    authorizer: [u8; 20],
    recipient: [u8; 20],
    amount: u64,
    nonce: [u8; 32],
    from_block: u64,
    to_block: u64,
    deadline: Instant,
) -> Result<Option<(String, u64, String)>, String> {
    let from_t = topic_addr(authorizer);
    let to_t = topic_addr(recipient);
    let nonce_t = hex_encode(&nonce);
    let topics = json!([TOPIC_AUTH_USED, from_t, nonce_t]);
    let auth_logs = get_logs_chunked_contiguous(
        transport, rpc, usdc_lower, topics, from_block, to_block, deadline,
    )?;
    for log in auth_logs {
        if log.get("removed").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        if log["address"]
            .as_str()
            .map(str::to_ascii_lowercase)
            .as_deref()
            != Some(usdc_lower)
        {
            return Err("RPC returned Base AuthorizationUsed log for unexpected contract".into());
        }
        let Some(lts) = log["topics"].as_array() else {
            return Err("RPC returned Base AuthorizationUsed log missing topics".into());
        };
        if lts.len() != 3
            || lts[0].as_str().map(str::to_ascii_lowercase).as_deref() != Some(TOPIC_AUTH_USED)
            || lts[1].as_str().map(str::to_ascii_lowercase).as_deref() != Some(from_t.as_str())
            || lts[2].as_str().map(str::to_ascii_lowercase).as_deref() != Some(nonce_t.as_str())
        {
            return Err("RPC returned Base AuthorizationUsed log with unexpected topics".into());
        }
        let tx_hash = parse_hex_hash32(&log["transactionHash"], "log.transactionHash")?;
        let block_num = parse_hex_u64(&log["blockNumber"], "log.blockNumber")?;
        if block_num < from_block || block_num > to_block {
            return Err(format!(
                "RPC returned out-of-range Base log block {block_num} outside {from_block}..={to_block}"
            ));
        }
        let log_block_hash = parse_hex_hash32(&log["blockHash"], "log.blockHash")?;
        let rcpt = rpc_call_bounded(
            transport,
            rpc,
            "eth_getTransactionReceipt",
            json!([tx_hash]),
            Some(deadline),
        )?;
        if rcpt.is_null() {
            return Err(format!("missing receipt for tx {tx_hash}"));
        }
        let rcpt_status = parse_hex_u64(&rcpt["status"], "rcpt.status")?;
        if rcpt_status != 1 {
            continue;
        }
        let rtx = parse_hex_hash32(&rcpt["transactionHash"], "rcpt.transactionHash")?;
        if rtx != tx_hash {
            return Err("receipt transactionHash disagrees with log transactionHash".into());
        }
        let rbn = parse_hex_u64(&rcpt["blockNumber"], "rcpt.blockNumber")?;
        if rbn != block_num {
            return Err("receipt blockNumber disagrees with log blockNumber".into());
        }
        let rcpt_block_hash = parse_hex_hash32(&rcpt["blockHash"], "rcpt.blockHash")?;
        if rcpt_block_hash != log_block_hash {
            return Err("receipt blockHash disagrees with log blockHash".into());
        }
        let Some(logs) = rcpt["logs"].as_array() else {
            continue;
        };
        let mut saw_auth = false;
        let mut saw_transfer = false;
        for rl in logs {
            if rl["address"]
                .as_str()
                .map(str::to_ascii_lowercase)
                .as_deref()
                != Some(usdc_lower)
            {
                continue;
            }
            let Some(ts) = rl["topics"].as_array() else {
                continue;
            };
            if ts.len() == 3
                && ts[0].as_str().map(str::to_ascii_lowercase).as_deref() == Some(TOPIC_AUTH_USED)
                && ts[1].as_str().map(str::to_ascii_lowercase).as_deref() == Some(from_t.as_str())
                && ts[2].as_str().map(str::to_ascii_lowercase).as_deref() == Some(nonce_t.as_str())
            {
                saw_auth = true;
            }
            if ts.len() == 3
                && ts[0].as_str().map(str::to_ascii_lowercase).as_deref() == Some(TOPIC_TRANSFER)
                && ts[1].as_str().map(str::to_ascii_lowercase).as_deref() == Some(from_t.as_str())
                && ts[2].as_str().map(str::to_ascii_lowercase).as_deref() == Some(to_t.as_str())
            {
                let val = parse_exact_abi_u128_word_hex(&rl["data"], "transfer.data")?;
                if val == u128::from(amount) {
                    saw_transfer = true;
                }
            }
        }
        if saw_auth && saw_transfer {
            return Ok(Some((tx_hash, block_num, log_block_hash)));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn verify_base_canceled_log(
    transport: &SharedHttpTransport,
    rpc: &str,
    usdc_lower: &str,
    authorizer: [u8; 20],
    nonce: [u8; 32],
    from_block: u64,
    to_block: u64,
    deadline: Instant,
) -> Result<Option<(String, u64, String)>, String> {
    let from_t = topic_addr(authorizer);
    let nonce_t = hex_encode(&nonce);
    let topics = json!([TOPIC_AUTH_CANCELED, from_t, nonce_t]);
    let logs = get_logs_chunked_contiguous(
        transport, rpc, usdc_lower, topics, from_block, to_block, deadline,
    )?;
    for log in logs {
        if log.get("removed").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        if log["address"]
            .as_str()
            .map(str::to_ascii_lowercase)
            .as_deref()
            != Some(usdc_lower)
        {
            return Err("RPC returned AuthorizationCanceled log for unexpected contract".into());
        }
        let Some(lts) = log["topics"].as_array() else {
            return Err("RPC returned AuthorizationCanceled log missing topics".into());
        };
        if lts.len() != 3
            || lts[0].as_str().map(str::to_ascii_lowercase).as_deref() != Some(TOPIC_AUTH_CANCELED)
            || lts[1].as_str().map(str::to_ascii_lowercase).as_deref() != Some(from_t.as_str())
            || lts[2].as_str().map(str::to_ascii_lowercase).as_deref() != Some(nonce_t.as_str())
        {
            return Err("RPC returned AuthorizationCanceled log with unexpected topics".into());
        }
        let tx_hash = parse_hex_hash32(&log["transactionHash"], "cancel.transactionHash")?;
        let block_num = parse_hex_u64(&log["blockNumber"], "cancel.blockNumber")?;
        if block_num < from_block || block_num > to_block {
            return Err(format!(
                "RPC returned out-of-range cancel log block {block_num} outside {from_block}..={to_block}"
            ));
        }
        let bh = parse_hex_hash32(&log["blockHash"], "cancel.blockHash")?;
        let rcpt = rpc_call_bounded(
            transport,
            rpc,
            "eth_getTransactionReceipt",
            json!([tx_hash]),
            Some(deadline),
        )?;
        if rcpt.is_null() {
            return Err(format!("missing receipt for cancel tx {tx_hash}"));
        }
        if parse_hex_u64(&rcpt["status"], "cancel.rcpt.status")? != 1 {
            return Err("cancel transaction receipt status is not 1".into());
        }
        let rtx = parse_hex_hash32(&rcpt["transactionHash"], "cancel.rcpt.transactionHash")?;
        if rtx != tx_hash {
            return Err("cancel receipt transactionHash disagrees with log".into());
        }
        if parse_hex_u64(&rcpt["blockNumber"], "cancel.rcpt.blockNumber")? != block_num {
            return Err("cancel receipt blockNumber disagrees with log".into());
        }
        let rcpt_bh = parse_hex_hash32(&rcpt["blockHash"], "cancel.rcpt.blockHash")?;
        if rcpt_bh != bh {
            return Err("cancel receipt blockHash disagrees with log".into());
        }
        let rlogs = rcpt["logs"]
            .as_array()
            .ok_or("cancel receipt missing logs")?;
        let saw_cancel = rlogs.iter().any(|rl| {
            rl["address"]
                .as_str()
                .map(str::to_ascii_lowercase)
                .as_deref()
                == Some(usdc_lower)
                && rl["topics"].as_array().is_some_and(|ts| {
                    ts.len() == 3
                        && ts[0].as_str().map(str::to_ascii_lowercase).as_deref()
                            == Some(TOPIC_AUTH_CANCELED)
                        && ts[1].as_str().map(str::to_ascii_lowercase).as_deref()
                            == Some(from_t.as_str())
                        && ts[2].as_str().map(str::to_ascii_lowercase).as_deref()
                            == Some(nonce_t.as_str())
                })
        });
        if !saw_cancel {
            return Err(
                "cancel receipt does not contain matching AuthorizationCanceled log".into(),
            );
        }
        return Ok(Some((tx_hash, block_num, bh)));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
pub fn reconcile_base_eip3009(
    transport: &SharedHttpTransport,
    rpc1: &str,
    rpc2: &str,
    expected_chain_id: u64,
    usdc: &str,
    authorizer: [u8; 20],
    recipient: [u8; 20],
    amount: u64,
    nonce: [u8; 32],
    valid_after: u64,
    valid_before: u64,
) -> Result<ReconcileOutcome, String> {
    let deadline = Instant::now() + RECONCILE_WALL_BUDGET;
    verify_rpc_chain_id(transport, rpc1, "rpc1", expected_chain_id, Some(deadline))?;
    verify_rpc_chain_id(transport, rpc2, "rpc2", expected_chain_id, Some(deadline))?;
    let anchor = common_finalized_anchor_bounded(transport, rpc1, rpc2, Some(deadline))?;
    let s1 = eth_call_auth_state_at_hash(
        transport,
        rpc1,
        usdc,
        authorizer,
        nonce,
        &anchor.block_hash,
        deadline,
    )?;
    let s2 = eth_call_auth_state_at_hash(
        transport,
        rpc2,
        usdc,
        authorizer,
        nonce,
        &anchor.block_hash,
        deadline,
    )?;
    if s1 != s2 {
        return Err(format!(
            "2-RPC authorizationState disagreement: {s1} vs {s2}"
        ));
    }

    if s1 {
        let (from_b, to_b) = consensus_scan_bounds(
            transport,
            rpc1,
            rpc2,
            valid_after,
            valid_before,
            anchor.block_number,
            deadline,
        )?;
        let usdc_lower = usdc.to_ascii_lowercase();
        let r1 = verify_base_tx_logs(
            transport,
            rpc1,
            &usdc_lower,
            authorizer,
            recipient,
            amount,
            nonce,
            from_b,
            to_b,
            deadline,
        )?;
        let r2 = verify_base_tx_logs(
            transport,
            rpc2,
            &usdc_lower,
            authorizer,
            recipient,
            amount,
            nonce,
            from_b,
            to_b,
            deadline,
        )?;
        match (r1, r2) {
            (Some((tx1, bn1, bh1)), Some((tx2, bn2, bh2)))
                if tx1 == tx2 && bn1 == bn2 && bh1 == bh2 =>
            {
                return Ok(ReconcileOutcome::Settled {
                    tx_hash: tx1,
                    block_number: bn1,
                    common_anchor: anchor,
                });
            }
            (None, None) => {
                let c_to = anchor
                    .block_number
                    .min(from_b.saturating_add(MAX_LOG_SCAN_BLOCKS));
                let c1 = verify_base_canceled_log(
                    transport,
                    rpc1,
                    &usdc_lower,
                    authorizer,
                    nonce,
                    from_b,
                    c_to,
                    deadline,
                )?;
                let c2 = verify_base_canceled_log(
                    transport,
                    rpc2,
                    &usdc_lower,
                    authorizer,
                    nonce,
                    from_b,
                    c_to,
                    deadline,
                )?;
                match (c1, c2) {
                    (Some((tx1, bn1, bh1)), Some((tx2, bn2, bh2)))
                        if tx1 == tx2 && bn1 == bn2 && bh1 == bh2 =>
                    {
                        if anchor.timestamp > valid_before {
                            return Ok(ReconcileOutcome::ExpiredUnsettled {
                                common_anchor: anchor,
                            });
                        }
                        return Ok(ReconcileOutcome::StillPendingFinality {
                            common_anchor: anchor,
                            valid_before,
                        });
                    }
                    _ => {
                        return Err(
                            "authorizationState is true at finalized anchor without paired Transfer or AuthorizationCanceled logs"
                                .into(),
                        );
                    }
                }
            }
            _ => {
                return Err("2-RPC finalized Base Transfer+AuthorizationUsed mismatch".into());
            }
        }
    }

    if anchor.timestamp > valid_before {
        Ok(ReconcileOutcome::ExpiredUnsettled {
            common_anchor: anchor,
        })
    } else {
        Ok(ReconcileOutcome::StillPendingFinality {
            common_anchor: anchor,
            valid_before,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn find_tempo_memo_log(
    transport: &SharedHttpTransport,
    rpc: &str,
    currency_lower: &str,
    from: [u8; 20],
    to: [u8; 20],
    amount: u64,
    memo: [u8; 32],
    from_block: u64,
    to_block: u64,
    deadline: Instant,
) -> Result<Option<(String, u64, String)>, String> {
    let from_t = topic_addr(from);
    let to_t = topic_addr(to);
    let memo_t = hex_encode(&memo);
    let topics = json!([TOPIC_TRANSFER_WITH_MEMO, from_t, Value::Null, memo_t]);
    let logs = get_logs_chunked_contiguous(
        transport,
        rpc,
        currency_lower,
        topics,
        from_block,
        to_block,
        deadline,
    )?;
    let mut matched: Option<(String, u64, String)> = None;
    for log in logs {
        if log.get("removed").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        if log["address"]
            .as_str()
            .map(str::to_ascii_lowercase)
            .as_deref()
            != Some(currency_lower)
        {
            return Err("RPC returned Tempo TransferWithMemo log for unexpected contract".into());
        }
        let Some(lts) = log["topics"].as_array() else {
            return Err("RPC returned Tempo TransferWithMemo log missing topics".into());
        };
        if lts.len() != 4
            || lts[0].as_str().map(str::to_ascii_lowercase).as_deref()
                != Some(TOPIC_TRANSFER_WITH_MEMO)
            || lts[1].as_str().map(str::to_ascii_lowercase).as_deref() != Some(from_t.as_str())
            || lts[3].as_str().map(str::to_ascii_lowercase).as_deref() != Some(memo_t.as_str())
        {
            return Err("RPC returned Tempo TransferWithMemo log with unexpected topics".into());
        }
        if lts[2].as_str().map(str::to_ascii_lowercase).as_deref() != Some(to_t.as_str()) {
            return Err("contradictory Tempo TransferWithMemo recipient for attempt memo".into());
        }
        let val = parse_exact_abi_u128_word_hex(&log["data"], "transferWithMemo.data")?;
        if val != u128::from(amount) {
            return Err("contradictory Tempo TransferWithMemo amount for attempt memo".into());
        }
        let tx_hash = parse_hex_hash32(&log["transactionHash"], "tempo.log.transactionHash")?;
        let bn = parse_hex_u64(&log["blockNumber"], "log.blockNumber")?;
        if bn < from_block || bn > to_block {
            return Err(format!(
                "RPC returned out-of-range Tempo log block {bn} outside {from_block}..={to_block}"
            ));
        }
        let bh = parse_hex_hash32(&log["blockHash"], "tempo.log.blockHash")?;
        let rcpt = rpc_call_bounded(
            transport,
            rpc,
            "eth_getTransactionReceipt",
            json!([tx_hash]),
            Some(deadline),
        )?;
        if rcpt.is_null() {
            return Err(format!("missing receipt for Tempo tx {tx_hash}"));
        }
        if parse_hex_u64(&rcpt["status"], "tempo.rcpt.status")? != 1 {
            return Err("Tempo transaction receipt status is not 1".into());
        }
        let rtx = parse_hex_hash32(&rcpt["transactionHash"], "tempo.rcpt.transactionHash")?;
        if rtx != tx_hash {
            return Err("Tempo receipt transactionHash disagrees with log".into());
        }
        if parse_hex_u64(&rcpt["blockNumber"], "tempo.rcpt.blockNumber")? != bn {
            return Err("Tempo receipt blockNumber disagrees with log".into());
        }
        let rcpt_bh = parse_hex_hash32(&rcpt["blockHash"], "tempo.rcpt.blockHash")?;
        if rcpt_bh != bh {
            return Err("Tempo receipt blockHash disagrees with log".into());
        }
        let rlogs = rcpt["logs"]
            .as_array()
            .ok_or("Tempo receipt missing logs")?;
        let saw_memo = rlogs.iter().any(|rl| {
            rl["address"]
                .as_str()
                .map(str::to_ascii_lowercase)
                .as_deref()
                == Some(currency_lower)
                && rl["topics"].as_array().is_some_and(|ts| {
                    ts.len() == 4
                        && ts[0].as_str().map(str::to_ascii_lowercase).as_deref()
                            == Some(TOPIC_TRANSFER_WITH_MEMO)
                        && ts[1].as_str().map(str::to_ascii_lowercase).as_deref()
                            == Some(from_t.as_str())
                        && ts[2].as_str().map(str::to_ascii_lowercase).as_deref()
                            == Some(to_t.as_str())
                        && ts[3].as_str().map(str::to_ascii_lowercase).as_deref()
                            == Some(memo_t.as_str())
                })
                && parse_exact_abi_u128_word_hex(&rl["data"], "tempo.rcpt.memo.data")
                    .is_ok_and(|v| v == u128::from(amount))
        });
        if !saw_memo {
            return Err("Tempo receipt does not contain matching TransferWithMemo log".into());
        }
        let entry = (tx_hash, bn, bh);
        if let Some(ref prev) = matched {
            if prev != &entry {
                return Err(
                    "multiple distinct Tempo TransferWithMemo transactions matched memo".into(),
                );
            }
        } else {
            matched = Some(entry);
        }
    }
    Ok(matched)
}

#[allow(clippy::too_many_arguments)]
fn find_tempo_guard_diversion(
    transport: &SharedHttpTransport,
    rpc: &str,
    currency_lower: &str,
    currency_bytes: [u8; 20],
    from: [u8; 20],
    to: [u8; 20],
    amount: u64,
    memo: [u8; 32],
    from_block: u64,
    to_block: u64,
    deadline: Instant,
) -> Result<Option<(String, u64, String)>, String> {
    let guard_bytes = parse_evm_address_lenient(RECEIVE_POLICY_GUARD_ADDRESS)?;
    let guard_lower = RECEIVE_POLICY_GUARD_ADDRESS.to_ascii_lowercase();
    let from_lower = hex_encode(&from);
    let from_t = topic_addr(from);
    let to_t = topic_addr(to);
    let guard_t = topic_addr(guard_bytes);
    let token_t = topic_addr(currency_bytes);
    let topic_blocked = hex_encode(&keccak256(
        b"TransferBlocked(address,address,uint64,uint256,uint8,bytes)",
    ));
    let expected_calldata = abi_transfer_with_memo(to, u128::from(amount), memo);
    let topics = json!([TOPIC_TRANSFER, from_t, guard_t]);
    let logs = get_logs_chunked_contiguous(
        transport,
        rpc,
        currency_lower,
        topics,
        from_block,
        to_block,
        deadline,
    )?;

    let mut candidates: Vec<(String, u64, String, u128)> = Vec::new();
    for log in logs {
        if log.get("removed").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        if log["address"]
            .as_str()
            .map(str::to_ascii_lowercase)
            .as_deref()
            != Some(currency_lower)
        {
            return Err("RPC returned guard Transfer log for unexpected contract".into());
        }
        let Some(lts) = log["topics"].as_array() else {
            return Err("RPC returned guard Transfer log missing topics".into());
        };
        if lts.len() != 3
            || lts[0].as_str().map(str::to_ascii_lowercase).as_deref() != Some(TOPIC_TRANSFER)
            || lts[1].as_str().map(str::to_ascii_lowercase).as_deref() != Some(from_t.as_str())
            || lts[2].as_str().map(str::to_ascii_lowercase).as_deref() != Some(guard_t.as_str())
        {
            return Err("RPC returned guard Transfer log with unexpected topics".into());
        }
        let disc_amount = parse_exact_abi_u128_word_hex(&log["data"], "guard.log.data")?;
        let tx_hash = parse_hex_hash32(&log["transactionHash"], "guard.log.transactionHash")?;
        let bn = parse_hex_u64(&log["blockNumber"], "guard.log.blockNumber")?;
        if bn < from_block || bn > to_block {
            return Err(format!(
                "RPC returned out-of-range guard Transfer block {bn} outside {from_block}..={to_block}"
            ));
        }
        let bh = parse_hex_hash32(&log["blockHash"], "guard.log.blockHash")?;
        if let Some((_, prev_bn, prev_bh, prev_amt)) =
            candidates.iter().find(|(h, _, _, _)| h == &tx_hash)
        {
            if *prev_bn != bn || prev_bh != &bh || *prev_amt != disc_amount {
                return Err(
                    "contradictory duplicate guard Transfer logs for same transaction".into(),
                );
            }
            continue;
        }
        candidates.push((tx_hash, bn, bh, disc_amount));
    }

    let mut matched: Option<(String, u64, String)> = None;
    for (tx_hash, bn, bh, disc_amount) in candidates {
        let rcpt = rpc_call_bounded(
            transport,
            rpc,
            "eth_getTransactionReceipt",
            json!([tx_hash]),
            Some(deadline),
        )?;
        if rcpt.is_null() {
            return Err(format!("missing receipt for guard transfer tx {tx_hash}"));
        }
        if parse_hex_u64(&rcpt["status"], "guard.rcpt.status")? != 1 {
            return Err("guard transfer receipt status is not 1".into());
        }
        let rtx = parse_hex_hash32(&rcpt["transactionHash"], "guard.rcpt.transactionHash")?;
        if rtx != tx_hash {
            return Err("guard receipt transactionHash disagrees with log".into());
        }
        if parse_hex_u64(&rcpt["blockNumber"], "guard.rcpt.blockNumber")? != bn {
            return Err("guard receipt blockNumber disagrees with log".into());
        }
        let rcpt_bh = parse_hex_hash32(&rcpt["blockHash"], "guard.rcpt.blockHash")?;
        if rcpt_bh != bh {
            return Err("guard receipt blockHash disagrees with log".into());
        }
        let rlogs = rcpt["logs"]
            .as_array()
            .ok_or("guard receipt missing logs")?;

        let tx = rpc_call_bounded(
            transport,
            rpc,
            "eth_getTransactionByHash",
            json!([tx_hash]),
            Some(deadline),
        )?;
        if tx.is_null() {
            return Err(format!("missing Tempo tx {tx_hash} for guard transfer"));
        }
        let tx_h = parse_hex_hash32(&tx["hash"], "guard.tx.hash")?;
        if tx_h != tx_hash {
            return Err("guard tx hash disagrees with log".into());
        }
        let tx_from = tx["from"]
            .as_str()
            .ok_or("guard tx missing from")?
            .to_ascii_lowercase();
        let tx_bh = parse_hex_hash32(&tx["blockHash"], "guard.tx.blockHash")?;
        let tx_bn = parse_hex_u64(&tx["blockNumber"], "guard.tx.blockNumber")?;
        if tx_from != from_lower || tx_bh != bh || tx_bn != bn {
            return Err("guard tx metadata disagrees with finalized receipt".into());
        }
        let Some(calls) = tx.get("calls").and_then(Value::as_array) else {
            return Err(
                "unexplained Tempo ReceivePolicyGuard transfer missing Tempo calls list".into(),
            );
        };
        if calls.len() != 1 {
            return Err(
                "unexplained multi-call Tempo ReceivePolicyGuard transfer in attempt window".into(),
            );
        }
        let call = &calls[0];
        let call_to = call["to"]
            .as_str()
            .ok_or("guard tx call missing to")?
            .to_ascii_lowercase();
        let call_val = parse_hex_u128(&call["value"], "guard.call.value")?;
        let call_input_str = call
            .get("input")
            .and_then(Value::as_str)
            .or_else(|| call.get("data").and_then(Value::as_str))
            .ok_or("guard tx call missing input")?;
        if !call_input_str.starts_with("0x") {
            return Err("guard tx call input must start with 0x".into());
        }
        let call_input = hex_decode(call_input_str)?;
        if call_to != currency_lower
            || call_val != 0
            || call_input.len() != 100
            || call_input[..4] != expected_calldata[..4]
        {
            return Err(
                "unexplained non-transferWithMemo ReceivePolicyGuard transfer in attempt window"
                    .into(),
            );
        }
        if call_input[4..16].iter().any(|&b| b != 0) || call_input[36..52].iter().any(|&b| b != 0) {
            return Err("non-canonical ABI arguments in Tempo ReceivePolicyGuard calldata".into());
        }
        let mut cand_to = [0u8; 20];
        cand_to.copy_from_slice(&call_input[16..36]);
        let mut cand_amt_bytes = [0u8; 16];
        cand_amt_bytes.copy_from_slice(&call_input[52..68]);
        let cand_amount = u128::from_be_bytes(cand_amt_bytes);
        if cand_amount != disc_amount {
            return Err(
                "Tempo ReceivePolicyGuard discovery Transfer amount disagrees with calldata".into(),
            );
        }
        let cand_to_t = topic_addr(cand_to);
        let saw_guard_transfer = rlogs.iter().any(|rl| {
            rl["address"]
                .as_str()
                .map(str::to_ascii_lowercase)
                .as_deref()
                == Some(currency_lower)
                && rl["topics"].as_array().is_some_and(|ts| {
                    ts.len() == 3
                        && ts[0].as_str().map(str::to_ascii_lowercase).as_deref()
                            == Some(TOPIC_TRANSFER)
                        && ts[1].as_str().map(str::to_ascii_lowercase).as_deref()
                            == Some(from_t.as_str())
                        && ts[2].as_str().map(str::to_ascii_lowercase).as_deref()
                            == Some(guard_t.as_str())
                })
                && parse_exact_abi_u128_word_hex(&rl["data"], "guard.rcpt.transfer.data")
                    .is_ok_and(|v| v == cand_amount)
        });
        let saw_transfer_blocked = rlogs.iter().any(|rl| {
            if rl["address"]
                .as_str()
                .map(str::to_ascii_lowercase)
                .as_deref()
                != Some(guard_lower.as_str())
            {
                return false;
            }
            let Some(ts) = rl["topics"].as_array() else {
                return false;
            };
            if ts.len() != 4
                || ts[0].as_str().map(str::to_ascii_lowercase).as_deref()
                    != Some(topic_blocked.as_str())
                || ts[1].as_str().map(str::to_ascii_lowercase).as_deref() != Some(token_t.as_str())
                || ts[2].as_str().map(str::to_ascii_lowercase).as_deref()
                    != Some(cand_to_t.as_str())
            {
                return false;
            }
            let Some(data_hex) = rl["data"].as_str().filter(|s| s.starts_with("0x")) else {
                return false;
            };
            let Ok(data_bytes) = hex_decode(data_hex) else {
                return false;
            };
            parse_abi_u128_word(&data_bytes, "guard.blocked.amount").is_ok_and(|v| v == cand_amount)
        });
        if !saw_guard_transfer || !saw_transfer_blocked {
            return Err(
                "Tempo ReceivePolicyGuard transfer lacked corroborating Transfer and TransferBlocked receipt logs"
                    .into(),
            );
        }
        if call_input[68..100] != memo {
            continue;
        }
        if call_input != expected_calldata || cand_to_t != to_t {
            return Err(
                "Tempo ReceivePolicyGuard transfer memo matched with contradictory recipient or amount"
                    .into(),
            );
        }
        let entry = (tx_hash, bn, bh);
        if let Some(ref prev) = matched {
            if prev != &entry {
                return Err(
                    "multiple distinct Tempo ReceivePolicyGuard transactions matched attempt"
                        .into(),
                );
            }
        } else {
            matched = Some(entry);
        }
    }
    Ok(matched)
}

#[allow(clippy::too_many_arguments)]
pub fn reconcile_tempo_memo(
    transport: &SharedHttpTransport,
    rpc1: &str,
    rpc2: &str,
    expected_chain_id: u64,
    currency: &str,
    from: [u8; 20],
    to: [u8; 20],
    amount: u64,
    memo: [u8; 32],
    valid_before: u64,
) -> Result<ReconcileOutcome, String> {
    let deadline = Instant::now() + RECONCILE_WALL_BUDGET;
    let currency_bytes = parse_evm_address_lenient(currency)?;
    let currency_lower = hex_encode(&currency_bytes);
    verify_rpc_chain_id(transport, rpc1, "rpc1", expected_chain_id, Some(deadline))?;
    verify_rpc_chain_id(transport, rpc2, "rpc2", expected_chain_id, Some(deadline))?;
    let anchor = common_finalized_anchor_bounded(transport, rpc1, rpc2, Some(deadline))?;
    let earliest_ts = valid_before.saturating_sub(TEMPO_MAX_EXPIRY_SECS);
    let (from_b, to_b) = consensus_scan_bounds(
        transport,
        rpc1,
        rpc2,
        earliest_ts,
        valid_before,
        anchor.block_number,
        deadline,
    )?;

    let r1 = find_tempo_memo_log(
        transport,
        rpc1,
        &currency_lower,
        from,
        to,
        amount,
        memo,
        from_b,
        to_b,
        deadline,
    )?;
    let r2 = find_tempo_memo_log(
        transport,
        rpc2,
        &currency_lower,
        from,
        to,
        amount,
        memo,
        from_b,
        to_b,
        deadline,
    )?;

    match (r1, r2) {
        (Some((tx1, bn1, bh1)), Some((tx2, bn2, bh2)))
            if tx1 == tx2 && bn1 == bn2 && bh1 == bh2 =>
        {
            Ok(ReconcileOutcome::Settled {
                tx_hash: tx1,
                block_number: bn1,
                common_anchor: anchor,
            })
        }
        (None, None) => {
            let g1 = find_tempo_guard_diversion(
                transport,
                rpc1,
                &currency_lower,
                currency_bytes,
                from,
                to,
                amount,
                memo,
                from_b,
                to_b,
                deadline,
            )?;
            let g2 = find_tempo_guard_diversion(
                transport,
                rpc2,
                &currency_lower,
                currency_bytes,
                from,
                to,
                amount,
                memo,
                from_b,
                to_b,
                deadline,
            )?;
            match (g1, g2) {
                (Some((tx1, bn1, bh1)), Some((tx2, bn2, bh2)))
                    if tx1 == tx2 && bn1 == bn2 && bh1 == bh2 =>
                {
                    Ok(ReconcileOutcome::Settled {
                        tx_hash: tx1,
                        block_number: bn1,
                        common_anchor: anchor,
                    })
                }
                (None, None) => {
                    if anchor.timestamp > valid_before {
                        Ok(ReconcileOutcome::ExpiredUnsettled {
                            common_anchor: anchor,
                        })
                    } else {
                        Ok(ReconcileOutcome::StillPendingFinality {
                            common_anchor: anchor,
                            valid_before,
                        })
                    }
                }
                _ => Err("2-RPC finalized Tempo ReceivePolicyGuard mismatch".into()),
            }
        }
        _ => Err("2-RPC finalized Tempo TransferWithMemo mismatch".into()),
    }
}

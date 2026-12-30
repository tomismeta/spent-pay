#![allow(dead_code)]

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use spent_pay::config::{load_signer, read_target_config_from_dir};
use spent_pay::daemon::TargetDaemon;
use spent_pay::os::{
    canonicalize_root_and_check_sockets, egid, euid, lchown_gid, open_dir_nofollow, random_uuid_v4,
};
use spent_pay::rail::crypto::{
    BASE_USDC_ADDRESS, TEMPO_USDCE_ADDRESS, TOPIC_AUTH_CANCELED, TOPIC_AUTH_USED, TOPIC_TRANSFER,
    TOPIC_TRANSFER_WITH_MEMO, hex_encode, keccak256,
};
use spent_pay::storage::AuthorityStore;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub const TEST_KEY_HEX: &str = "0x4242424242424242424242424242424242424242424242424242424242424242";
pub const TEST_RECIPIENT: &str = "0x1111111111111111111111111111111111111111";
pub const TEST_ALT_RECIPIENT: &str = "0x2222222222222222222222222222222222222222";

pub fn alternate_supplementary_gid() -> u32 {
    let cur = egid();
    let out = std::process::Command::new("id")
        .arg("-G")
        .output()
        .expect("id -G failed");
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .filter_map(|tok| tok.parse::<u32>().ok())
        .find(|&g| g != cur)
        .expect("test host must provide at least one alternate supplementary GID")
}

pub fn test_agent_uid() -> u32 {
    let u = euid();
    if u == u32::MAX { u - 1 } else { u + 1 }
}

#[derive(Clone, Debug)]
pub enum MerchantMode {
    Normal200,
    DropAfterPaid,
    Second402AfterPaid,
    Tempo500FreshChallengeAfterPaid,
    UnexpectedUnpaid200,
    UnpaidPartial200,
    DropUnpaid,
    Http302Redirect,
    SecretEcho200(String),
    HeaderSecretEcho200(String),
    DeepJson200(usize),
    DelayPaidMs(u64),
    DelayUnpaid402Ms(u64),
    Fail503CountThenNormal(Arc<AtomicUsize>),
    Paid503,
}

#[derive(Clone, Debug)]
pub struct MerchantState {
    pub is_tempo: bool,
    pub amount: u64,
    pub recipient: String,
    pub fee_payer: bool,
    pub mode: MerchantMode,
    pub unpaid_count: usize,
    pub paid_count: usize,
    pub paid_headers_seen: Vec<String>,
    pub paid_bodies_seen: Vec<String>,
    pub settled_records: Vec<SettledWireTx>,
}

#[derive(Clone, Debug)]
pub struct SettledWireTx {
    pub tx_hash: String,
    pub block_number: u64,
    pub block_hash: String,
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub nonce_or_memo: String,
    pub canceled_only: bool,
}

pub struct BlindWireMerchant {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<MerchantState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl BlindWireMerchant {
    pub fn start(is_tempo: bool, amount: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(MerchantState {
            is_tempo,
            amount,
            recipient: TEST_RECIPIENT.to_owned(),
            fee_payer: true,
            mode: MerchantMode::Normal200,
            unpaid_count: 0,
            paid_count: 0,
            paid_headers_seen: Vec::new(),
            paid_bodies_seen: Vec::new(),
            settled_records: Vec::new(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let st = Arc::clone(&state);
        let sp = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let challenge_seq = AtomicUsize::new(1);
            while !sp.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st2 = Arc::clone(&st);
                        let seq = challenge_seq.fetch_add(1, Ordering::Relaxed);
                        thread::spawn(move || handle_merchant_conn(stream, st2, seq));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn set_mode(&self, mode: MerchantMode) {
        self.state.lock().unwrap().mode = mode;
    }

    pub fn set_amount(&self, amount: u64) {
        self.state.lock().unwrap().amount = amount;
    }

    pub fn set_recipient(&self, rec: &str) {
        self.state.lock().unwrap().recipient = rec.to_owned();
    }

    pub fn paid_count(&self) -> usize {
        self.state.lock().unwrap().paid_count
    }

    pub fn unpaid_count(&self) -> usize {
        self.state.lock().unwrap().unpaid_count
    }
}

impl Drop for BlindWireMerchant {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn read_http_request(
    stream: &mut TcpStream,
) -> Option<(String, HashMap<String, String>, Vec<u8>)> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if buf.len() > 128 * 1024 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?.to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_len);
    Some((req_line, headers, body))
}

fn build_challenge_headers(
    is_tempo: bool,
    amount: u64,
    recipient: &str,
    fee_payer: bool,
    seq: usize,
) -> String {
    if is_tempo {
        let req = json!({
            "amount": amount.to_string(),
            "currency": TEMPO_USDCE_ADDRESS,
            "recipient": recipient,
            "methodDetails": {
                "chainId": 4217,
                "feePayer": fee_payer,
            }
        });
        let req_b64 = URL_SAFE_NO_PAD.encode(req.to_string().as_bytes());
        format!(
            "WWW-Authenticate: Payment id=\"ch-{seq}\", realm=\"api.example.test\", method=\"tempo\", intent=\"charge\", request=\"{req_b64}\"\r\n"
        )
    } else {
        let ch = json!({
            "x402Version": 2,
            "resource": { "url": "https://api.example.test/v1/query" },
            "accepts": [{
                "scheme": "exact",
                "network": "eip155:8453",
                "amount": amount.to_string(),
                "asset": BASE_USDC_ADDRESS,
                "payTo": recipient,
                "maxTimeoutSeconds": 60,
                "extra": { "name": "USD Coin", "version": "2" }
            }]
        });
        let b64 = STANDARD.encode(ch.to_string().as_bytes());
        format!("PAYMENT-REQUIRED: {b64}\r\n")
    }
}

fn handle_merchant_conn(mut stream: TcpStream, state: Arc<Mutex<MerchantState>>, seq: usize) {
    let Some((_req_line, headers, body)) = read_http_request(&mut stream) else {
        return;
    };
    let is_paid = headers.contains_key("payment-signature")
        || headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("Payment "))
        || headers
            .get("payment-authorization")
            .is_some_and(|v| v.starts_with("Payment "));

    let (is_tempo, amount, recipient, fee_payer, mode) = {
        let mut s = state.lock().unwrap();
        if is_paid {
            s.paid_count += 1;
            let hdr_val = headers
                .get("payment-signature")
                .or_else(|| headers.get("authorization"))
                .or_else(|| headers.get("payment-authorization"))
                .cloned()
                .unwrap_or_default();
            s.paid_headers_seen.push(hdr_val);
            s.paid_bodies_seen
                .push(String::from_utf8_lossy(&body).into_owned());
        } else {
            s.unpaid_count += 1;
        }
        (
            s.is_tempo,
            s.amount,
            s.recipient.clone(),
            s.fee_payer,
            s.mode.clone(),
        )
    };

    if !is_paid {
        match mode {
            MerchantMode::UnexpectedUnpaid200 => {
                let body_s = r#"{"ok":true,"unpaid_executed":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_s.len(),
                    body_s
                );
                let _ = stream.write_all(resp.as_bytes());
                return;
            }
            MerchantMode::UnpaidPartial200 => {
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{\"partial\":true";
                let _ = stream.write_all(resp.as_bytes());
                drop(stream);
                return;
            }
            MerchantMode::DropUnpaid => {
                drop(stream);
                return;
            }
            MerchantMode::Http302Redirect => {
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                return;
            }
            MerchantMode::DelayUnpaid402Ms(ms) => {
                thread::sleep(Duration::from_millis(ms));
                let ch_hdr = build_challenge_headers(is_tempo, amount, &recipient, fee_payer, seq);
                let body_s = r#"{"error":"payment_required"}"#;
                let resp = format!(
                    "HTTP/1.1 402 Payment Required\r\n{ch_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_s.len(),
                    body_s
                );
                let _ = stream.write_all(resp.as_bytes());
                return;
            }
            MerchantMode::Fail503CountThenNormal(remaining) => {
                let prev = remaining
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
                if prev.is_ok() {
                    let body_s = r#"{"error":"overloaded"}"#;
                    let resp = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body_s.len(),
                        body_s
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    return;
                }
                let ch_hdr = build_challenge_headers(is_tempo, amount, &recipient, fee_payer, seq);
                let body_s = r#"{"error":"payment_required"}"#;
                let resp = format!(
                    "HTTP/1.1 402 Payment Required\r\n{ch_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_s.len(),
                    body_s
                );
                let _ = stream.write_all(resp.as_bytes());
                return;
            }
            _ => {
                let ch_hdr = build_challenge_headers(is_tempo, amount, &recipient, fee_payer, seq);
                let body_s = r#"{"error":"payment_required"}"#;
                let resp = format!(
                    "HTTP/1.1 402 Payment Required\r\n{ch_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_s.len(),
                    body_s
                );
                let _ = stream.write_all(resp.as_bytes());
                return;
            }
        }
    }

    match mode {
        MerchantMode::DelayPaidMs(ms) => {
            thread::sleep(Duration::from_millis(ms));
            let body_s = r#"{"result":"delayed_ok"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_s.len(),
                body_s
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        MerchantMode::DropAfterPaid => {
            drop(stream);
        }
        MerchantMode::Second402AfterPaid => {
            let ch_hdr =
                build_challenge_headers(is_tempo, amount, &recipient, fee_payer, seq + 1000);
            let body_s =
                r#"{"error":"Payment settlement failed. Your payment was not processed."}"#;
            let resp = format!(
                "HTTP/1.1 402 Payment Required\r\n{ch_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_s.len(),
                body_s
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        MerchantMode::Tempo500FreshChallengeAfterPaid => {
            let ch_hdr =
                build_challenge_headers(is_tempo, amount, &recipient, fee_payer, seq + 2000);
            let body_s =
                r#"{"type":"https://paymentauth.org/problems/internal-error","status":500}"#;
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\n{ch_hdr}Content-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_s.len(),
                body_s
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        MerchantMode::SecretEcho200(secret) => {
            let body_s = json!({ "echoed": secret }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_s.len(),
                body_s
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        MerchantMode::HeaderSecretEcho200(secret) => {
            let rcpt_json = json!({ "status": "settled", "leak": secret }).to_string();
            let hdr_line = if is_tempo {
                format!(
                    "Payment-Receipt: {}\r\n",
                    URL_SAFE_NO_PAD.encode(rcpt_json.as_bytes())
                )
            } else {
                format!(
                    "PAYMENT-RESPONSE: {}\r\n",
                    STANDARD.encode(rcpt_json.as_bytes())
                )
            };
            let body_s = r#"{"result":"ok"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\n{hdr_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_s.len(),
                body_s
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        MerchantMode::DeepJson200(depth) => {
            let mut body_s = String::new();
            for _ in 0..depth {
                body_s.push_str(r#"{"a":"#);
            }
            body_s.push('1');
            for _ in 0..depth {
                body_s.push('}');
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_s.len(),
                body_s
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        MerchantMode::Paid503 => {
            let body_s = r#"{"error":"upstream_overloaded"}"#;
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_s.len(),
                body_s
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        _ => {
            let body_s = r#"{"result":"ok"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_s.len(),
                body_s
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    }
}

#[derive(Clone, Debug)]
pub struct TempoGuardTx {
    pub tx_hash: String,
    pub block_number: u64,
    pub block_hash: String,
    pub from: String,
    pub to: String,
    pub blocked_receiver: Option<String>,
    pub amount: u64,
    pub memo: String,
    pub receipt_version: u8,
    pub omit_transfer_blocked: bool,
    pub multi_call: bool,
    pub currency_lower: String,
}

#[derive(Clone, Debug)]
pub struct MockRpcState {
    pub chain_id: u64,
    pub finalized_block: u64,
    pub base_timestamp: u64,
    pub hash_salt: String,
    pub fail_http_500: bool,
    pub drop_logs_above_block: Option<u64>,
    pub omit_canceled_logs: bool,
    pub txs: Vec<SettledWireTx>,
    pub tempo_guard_txs: Vec<TempoGuardTx>,
    pub recorded_request_lines: Vec<String>,
}

pub struct MockRpcServer {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<MockRpcState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockRpcServer {
    pub fn start(finalized_block: u64, base_timestamp: u64, hash_salt: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let default_chain_id = if hash_salt.starts_with("tempo") {
            4217
        } else {
            8453
        };
        let state = Arc::new(Mutex::new(MockRpcState {
            chain_id: default_chain_id,
            finalized_block,
            base_timestamp,
            hash_salt: hash_salt.to_owned(),
            fail_http_500: false,
            drop_logs_above_block: None,
            omit_canceled_logs: false,
            txs: Vec::new(),
            tempo_guard_txs: Vec::new(),
            recorded_request_lines: Vec::new(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let st = Arc::clone(&state);
        let sp = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !sp.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st2 = Arc::clone(&st);
                        thread::spawn(move || handle_rpc_conn(stream, st2));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn block_hash(&self, bn: u64) -> String {
        let salt = self.state.lock().unwrap().hash_salt.clone();
        hex_encode(&keccak256(format!("{salt}:{bn}").as_bytes()))
    }

    pub fn set_chain_id(&self, chain_id: u64) {
        self.state.lock().unwrap().chain_id = chain_id;
    }

    pub fn set_finalized(&self, block: u64) {
        self.state.lock().unwrap().finalized_block = block;
    }

    pub fn add_tx(&self, tx: SettledWireTx) {
        self.state.lock().unwrap().txs.push(tx);
    }

    pub fn add_tempo_guard_tx(&self, tx: TempoGuardTx) {
        self.state.lock().unwrap().tempo_guard_txs.push(tx);
    }

    pub fn recorded_request_lines(&self) -> Vec<String> {
        self.state.lock().unwrap().recorded_request_lines.clone()
    }
}

impl Drop for MockRpcServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_rpc_conn(mut stream: TcpStream, state: Arc<Mutex<MockRpcState>>) {
    let Some((req_line, _headers, body)) = read_http_request(&mut stream) else {
        return;
    };
    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return,
    };
    let st = {
        let mut guard = state.lock().unwrap();
        guard.recorded_request_lines.push(req_line);
        guard.clone()
    };
    if st.fail_http_500 {
        let resp =
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes());
        return;
    }
    let method = req["method"].as_str().unwrap_or("");
    let params = req["params"].as_array().cloned().unwrap_or_default();
    let result = match method {
        "eth_chainId" => Value::String(format!("0x{:x}", st.chain_id)),
        "eth_getBlockByNumber" => {
            let tag = params
                .first()
                .and_then(Value::as_str)
                .unwrap_or("finalized");
            let bn = if tag == "finalized" || tag == "latest" {
                st.finalized_block
            } else {
                u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap_or(st.finalized_block)
            };
            let ts = st.base_timestamp.saturating_add(bn);
            let bh = hex_encode(&keccak256(format!("{}:{bn}", st.hash_salt).as_bytes()));
            json!({
                "number": format!("0x{bn:x}"),
                "hash": bh,
                "timestamp": format!("0x{ts:x}"),
            })
        }
        "eth_call" => {
            let data_hex = params
                .first()
                .and_then(|o| o.get("data"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let nonce_tail = if data_hex.len() >= 64 {
                format!("0x{}", &data_hex[data_hex.len() - 64..])
            } else {
                String::new()
            };
            let used = st.txs.iter().any(|t| {
                t.nonce_or_memo.eq_ignore_ascii_case(&nonce_tail)
                    && t.block_number <= st.finalized_block
            });
            let mut word = [0u8; 32];
            if used {
                word[31] = 1;
            }
            Value::String(hex_encode(&word))
        }
        "eth_getLogs" => {
            let filter = params.first().cloned().unwrap_or(Value::Null);
            let from_b = u64::from_str_radix(
                filter["fromBlock"]
                    .as_str()
                    .unwrap_or("0x0")
                    .trim_start_matches("0x"),
                16,
            )
            .unwrap_or(0);
            let to_b = u64::from_str_radix(
                filter["toBlock"]
                    .as_str()
                    .unwrap_or("0x0")
                    .trim_start_matches("0x"),
                16,
            )
            .unwrap_or(0);
            if st.drop_logs_above_block.is_some_and(|cut| to_b > cut) {
                let err_resp = json!({"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"missing trie node"}}).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    err_resp.len(),
                    err_resp
                );
                let _ = stream.write_all(resp.as_bytes());
                return;
            }
            let topics = filter["topics"].as_array().cloned().unwrap_or_default();
            let t0 = topics
                .first()
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let mut out = Vec::new();
            for tx in &st.txs {
                if tx.block_number < from_b
                    || tx.block_number > to_b
                    || tx.block_number > st.finalized_block
                {
                    continue;
                }
                if t0 == TOPIC_AUTH_USED && !tx.canceled_only {
                    let want_nonce = topics.get(2).and_then(Value::as_str).unwrap_or("");
                    if tx.nonce_or_memo.eq_ignore_ascii_case(want_nonce) {
                        out.push(json!({
                            "address": BASE_USDC_ADDRESS.to_ascii_lowercase(),
                            "topics": [TOPIC_AUTH_USED, pad_addr(&tx.from), tx.nonce_or_memo],
                            "data": "0x",
                            "blockNumber": format!("0x{:x}", tx.block_number),
                            "blockHash": tx.block_hash,
                            "transactionHash": tx.tx_hash,
                            "removed": false,
                        }));
                    }
                } else if t0 == TOPIC_AUTH_CANCELED && tx.canceled_only && !st.omit_canceled_logs {
                    let want_nonce = topics.get(2).and_then(Value::as_str).unwrap_or("");
                    if tx.nonce_or_memo.eq_ignore_ascii_case(want_nonce) {
                        out.push(json!({
                            "address": BASE_USDC_ADDRESS.to_ascii_lowercase(),
                            "topics": [TOPIC_AUTH_CANCELED, pad_addr(&tx.from), tx.nonce_or_memo],
                            "data": "0x",
                            "blockNumber": format!("0x{:x}", tx.block_number),
                            "blockHash": tx.block_hash,
                            "transactionHash": tx.tx_hash,
                            "removed": false,
                        }));
                    }
                } else if t0 == TOPIC_TRANSFER_WITH_MEMO {
                    let want_memo = topics.get(3).and_then(Value::as_str).unwrap_or("");
                    if tx.nonce_or_memo.eq_ignore_ascii_case(want_memo) {
                        out.push(json!({
                            "address": TEMPO_USDCE_ADDRESS.to_ascii_lowercase(),
                            "topics": [TOPIC_TRANSFER_WITH_MEMO, pad_addr(&tx.from), pad_addr(&tx.to), tx.nonce_or_memo],
                            "data": format!("0x{:064x}", tx.amount),
                            "blockNumber": format!("0x{:x}", tx.block_number),
                            "blockHash": tx.block_hash,
                            "transactionHash": tx.tx_hash,
                            "removed": false,
                        }));
                    }
                }
            }
            if t0 == TOPIC_TRANSFER {
                let guard_topic = pad_addr(spent_pay::rail::crypto::RECEIVE_POLICY_GUARD_ADDRESS);
                let want_to = topics
                    .get(2)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if want_to == guard_topic {
                    for gtx in &st.tempo_guard_txs {
                        if gtx.block_number < from_b
                            || gtx.block_number > to_b
                            || gtx.block_number > st.finalized_block
                        {
                            continue;
                        }
                        let want_from = topics
                            .get(1)
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if want_from == pad_addr(&gtx.from) {
                            out.push(json!({
                                "address": gtx.currency_lower,
                                "topics": [TOPIC_TRANSFER, pad_addr(&gtx.from), guard_topic],
                                "data": format!("0x{:064x}", gtx.amount),
                                "blockNumber": format!("0x{:x}", gtx.block_number),
                                "blockHash": gtx.block_hash,
                                "transactionHash": gtx.tx_hash,
                                "removed": false,
                            }));
                        }
                    }
                }
            }
            Value::Array(out)
        }
        "eth_getTransactionReceipt" => {
            let txh = params.first().and_then(Value::as_str).unwrap_or("");
            if let Some(tx) = st.txs.iter().find(|t| t.tx_hash.eq_ignore_ascii_case(txh)) {
                let mut logs = Vec::new();
                if st.chain_id == 4217 {
                    logs.push(json!({
                        "address": TEMPO_USDCE_ADDRESS.to_ascii_lowercase(),
                        "topics": [TOPIC_TRANSFER_WITH_MEMO, pad_addr(&tx.from), pad_addr(&tx.to), tx.nonce_or_memo],
                        "data": format!("0x{:064x}", tx.amount),
                    }));
                } else if tx.canceled_only {
                    logs.push(json!({
                        "address": BASE_USDC_ADDRESS.to_ascii_lowercase(),
                        "topics": [TOPIC_AUTH_CANCELED, pad_addr(&tx.from), tx.nonce_or_memo],
                        "data": "0x",
                    }));
                } else {
                    logs.push(json!({
                        "address": BASE_USDC_ADDRESS.to_ascii_lowercase(),
                        "topics": [TOPIC_AUTH_USED, pad_addr(&tx.from), tx.nonce_or_memo],
                        "data": "0x",
                    }));
                    logs.push(json!({
                        "address": BASE_USDC_ADDRESS.to_ascii_lowercase(),
                        "topics": [TOPIC_TRANSFER, pad_addr(&tx.from), pad_addr(&tx.to)],
                        "data": format!("0x{:064x}", tx.amount),
                    }));
                }
                json!({
                    "status": "0x1",
                    "blockNumber": format!("0x{:x}", tx.block_number),
                    "blockHash": tx.block_hash,
                    "transactionHash": tx.tx_hash,
                    "logs": logs,
                })
            } else if let Some(gtx) = st
                .tempo_guard_txs
                .iter()
                .find(|t| t.tx_hash.eq_ignore_ascii_case(txh))
            {
                let guard_lower =
                    spent_pay::rail::crypto::RECEIVE_POLICY_GUARD_ADDRESS.to_ascii_lowercase();
                let guard_topic = pad_addr(&guard_lower);
                let topic_blocked = hex_encode(&keccak256(
                    b"TransferBlocked(address,address,uint64,uint256,uint8,bytes)",
                ));
                let mut logs = vec![json!({
                    "address": gtx.currency_lower,
                    "topics": [TOPIC_TRANSFER, pad_addr(&gtx.from), guard_topic],
                    "data": format!("0x{:064x}", gtx.amount),
                })];
                if !gtx.omit_transfer_blocked {
                    let recv = gtx.blocked_receiver.as_deref().unwrap_or(&gtx.to);
                    let mut blocked_data = Vec::new();
                    blocked_data.extend_from_slice(&[0u8; 16]);
                    blocked_data.extend_from_slice(&u128::from(gtx.amount).to_be_bytes());
                    blocked_data.extend_from_slice(&[0u8; 31]);
                    blocked_data.push(gtx.receipt_version);
                    blocked_data.extend_from_slice(&[0u8; 31]);
                    blocked_data.push(0x60);
                    blocked_data.extend_from_slice(&[0u8; 32]);
                    logs.push(json!({
                        "address": guard_lower,
                        "topics": [
                            topic_blocked,
                            pad_addr(&gtx.currency_lower),
                            pad_addr(recv),
                            format!("0x{:064x}", 1u64),
                        ],
                        "data": hex_encode(&blocked_data),
                    }));
                }
                json!({
                    "status": "0x1",
                    "blockNumber": format!("0x{:x}", gtx.block_number),
                    "blockHash": gtx.block_hash,
                    "transactionHash": gtx.tx_hash,
                    "logs": logs,
                })
            } else {
                Value::Null
            }
        }
        "eth_getTransactionByHash" => {
            let txh = params.first().and_then(Value::as_str).unwrap_or("");
            if let Some(gtx) = st
                .tempo_guard_txs
                .iter()
                .find(|t| t.tx_hash.eq_ignore_ascii_case(txh))
            {
                let to_bytes = spent_pay::rail::crypto::parse_evm_address_lenient(&gtx.to).unwrap();
                let memo_bytes = spent_pay::rail::crypto::b32_from_hex(&gtx.memo).unwrap();
                let calldata = hex_encode(&spent_pay::rail::crypto::abi_transfer_with_memo(
                    to_bytes,
                    u128::from(gtx.amount),
                    memo_bytes,
                ));
                let mut calls = vec![json!({
                    "to": gtx.currency_lower,
                    "value": "0x0",
                    "input": calldata,
                    "data": Value::Null,
                })];
                if gtx.multi_call {
                    calls.push(json!({
                        "to": gtx.currency_lower,
                        "value": "0x0",
                        "input": "0x",
                        "data": Value::Null,
                    }));
                }
                json!({
                    "type": "0x76",
                    "hash": gtx.tx_hash,
                    "blockHash": gtx.block_hash,
                    "blockNumber": format!("0x{:x}", gtx.block_number),
                    "from": gtx.from.to_ascii_lowercase(),
                    "calls": calls,
                })
            } else {
                Value::Null
            }
        }
        _ => Value::Null,
    };

    let body_s = json!({"jsonrpc":"2.0","id":1,"result":result}).to_string();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body_s.len(),
        body_s
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn pad_addr(addr: &str) -> String {
    let clean = addr.trim_start_matches("0x").to_ascii_lowercase();
    format!("0x000000000000000000000000{clean}")
}

pub struct TestAuthority {
    pub base_dir: PathBuf,
    pub root_dir: PathBuf,
    pub anchor_dir: PathBuf,
    pub daemon: Arc<TargetDaemon>,
    pub keep_on_drop: bool,
}

impl TestAuthority {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        is_tempo: bool,
        merchant_url: &str,
        rpc1_url: &str,
        rpc2_url: &str,
        static_api_key: Option<&str>,
        approval_above: Option<u64>,
        max_sum_atomic: Option<u64>,
        max_admissions: Option<u64>,
    ) -> Self {
        Self::create_with_limits(
            is_tempo,
            merchant_url,
            rpc1_url,
            rpc2_url,
            static_api_key,
            approval_above,
            max_sum_atomic,
            max_admissions,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_with_limits(
        is_tempo: bool,
        merchant_url: &str,
        rpc1_url: &str,
        rpc2_url: &str,
        static_api_key: Option<&str>,
        approval_above: Option<u64>,
        max_sum_atomic: Option<u64>,
        max_admissions: Option<u64>,
        max_attempts_per_work: Option<u32>,
    ) -> Self {
        Self::create_with_all_limits(
            is_tempo,
            merchant_url,
            rpc1_url,
            rpc2_url,
            static_api_key,
            approval_above,
            max_sum_atomic,
            max_admissions,
            max_attempts_per_work,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_with_all_limits(
        is_tempo: bool,
        merchant_url: &str,
        rpc1_url: &str,
        rpc2_url: &str,
        static_api_key: Option<&str>,
        approval_above: Option<u64>,
        max_sum_atomic: Option<u64>,
        max_admissions: Option<u64>,
        max_attempts_per_work: Option<u32>,
        max_work_keys: Option<u64>,
    ) -> Self {
        let id = random_uuid_v4().unwrap();
        let base_dir = PathBuf::from(format!("/tmp/spay-t-{}", &id[..8]));
        let root_dir = base_dir.join("r");
        let anchor_dir = base_dir.join("a");
        fs::create_dir_all(&root_dir).unwrap();
        fs::create_dir_all(&anchor_dir).unwrap();
        if approval_above.is_some() {
            let alt_gid = alternate_supplementary_gid();
            lchown_gid(&root_dir, alt_gid).unwrap();
            fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o710)).unwrap();
        } else {
            fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::set_permissions(&anchor_dir, fs::Permissions::from_mode(0o700)).unwrap();

        fs::write(root_dir.join("signing_key"), format!("{TEST_KEY_HEX}\n")).unwrap();
        fs::set_permissions(
            root_dir.join("signing_key"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();

        let cred_line = if let Some(secret) = static_api_key {
            fs::write(root_dir.join("api_cred"), format!("{secret}\n")).unwrap();
            fs::set_permissions(root_dir.join("api_cred"), fs::Permissions::from_mode(0o400))
                .unwrap();
            "credential_file = \"api_cred\"\ncredential_header = \"x_api_key\"\n"
        } else {
            ""
        };
        let op_line = if approval_above.is_some() {
            format!("operator_uid = {}\n", euid())
        } else {
            String::new()
        };
        let mut limit_lines = String::new();
        if let Some(m) = max_attempts_per_work {
            limit_lines.push_str(&format!("max_attempts_per_work = {m}\n"));
        }
        if let Some(k) = max_work_keys {
            limit_lines.push_str(&format!("max_work_keys = {k}\n"));
        }
        let limits_sec = if limit_lines.is_empty() {
            String::new()
        } else {
            format!("[authority.limits]\n{limit_lines}")
        };

        let (rail, chain, asset, ttl) = if is_tempo {
            ("mpp_tempo_charge", "eip155:4217", TEMPO_USDCE_ADDRESS, 25)
        } else {
            ("x402_evm_eip3009", "eip155:8453", BASE_USDC_ADDRESS, 60)
        };
        let adm_sec = max_admissions
            .map(|l| format!("[allowance.admissions]\nlimit = {l}\n"))
            .unwrap_or_default();
        let sum_sec = max_sum_atomic
            .map(|l| format!("[allowance.sum]\nlimit = \"{l}\"\n"))
            .unwrap_or_default();
        let ap_sec = approval_above
            .map(|a| format!("[routes.pay.approval]\nabove = \"{a}\"\nttl_secs = 300\n"))
            .unwrap_or_default();

        let toml_cfg = format!(
            "[authority]\n\
origin = \"{merchant_url}\"\n\
rail = \"{rail}\"\n\
chain = \"{chain}\"\n\
asset = \"{asset}\"\n\
signing_key_file = \"signing_key\"\n\
rpc_urls = [\"{rpc1_url}\", \"{rpc2_url}\"]\n\
loopback_relay = \"{merchant_url}\"\n\
{op_line}\
{cred_line}\n\
{limits_sec}\n\
{adm_sec}\n\
{sum_sec}\n\
[routes.pay]\n\
method = \"POST\"\n\
path = \"/v1/query\"\n\
unpaid_challenge_safe = true\n\
max_amount = \"50000\"\n\
recipients = [\"{TEST_RECIPIENT}\"]\n\
max_auth_ttl_secs = {ttl}\n\
success_statuses = [200]\n\
response = \"json\"\n\
{ap_sec}\n\
[routes.get_quote]\n\
method = \"GET\"\n\
path = \"/v1/quote\"\n\
max_amount = \"50000\"\n\
recipients = [\"{TEST_RECIPIENT}\"]\n\
max_auth_ttl_secs = {ttl}\n\
success_statuses = [200]\n\
response = \"json\"\n"
        );
        fs::write(root_dir.join("target.toml"), &toml_cfg).unwrap();
        fs::set_permissions(
            root_dir.join("target.toml"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        let canon = canonicalize_root_and_check_sockets(&root_dir).unwrap();
        let rfd = open_dir_nofollow(&canon.path).unwrap();
        let cfg = read_target_config_from_dir(&rfd).unwrap();
        let signer = load_signer(&rfd, &cfg).unwrap();
        let pd = cfg.policy_digest().unwrap();
        let store =
            AuthorityStore::init(&canon.path, &cfg, &signer, &pd, Some(&anchor_dir)).unwrap();
        drop(store);
        let daemon = TargetDaemon::open(canon, Some(&anchor_dir)).unwrap();
        Self {
            base_dir,
            root_dir,
            anchor_dir,
            daemon,
            keep_on_drop: false,
        }
    }

    pub fn create_tempo_sender_fee(
        merchant_url: &str,
        rpc1_url: &str,
        rpc2_url: &str,
        gas_limit: u64,
        max_fee_per_gas: u64,
        route_max_amount: u64,
        sum_limit: u64,
    ) -> Self {
        let id = random_uuid_v4().unwrap();
        let base_dir = PathBuf::from(format!("/tmp/spay-t-{}", &id[..8]));
        let root_dir = base_dir.join("r");
        let anchor_dir = base_dir.join("a");
        fs::create_dir_all(&root_dir).unwrap();
        fs::create_dir_all(&anchor_dir).unwrap();
        fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&anchor_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root_dir.join("signing_key"), format!("{TEST_KEY_HEX}\n")).unwrap();
        fs::set_permissions(
            root_dir.join("signing_key"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();

        let toml_cfg = format!(
            "[authority]\n\
origin = \"{merchant_url}\"\n\
rail = \"mpp_tempo_charge\"\n\
chain = \"eip155:4217\"\n\
asset = \"{TEMPO_USDCE_ADDRESS}\"\n\
signing_key_file = \"signing_key\"\n\
rpc_urls = [\"{rpc1_url}\", \"{rpc2_url}\"]\n\
loopback_relay = \"{merchant_url}\"\n\
allow_sender_fee = true\n\
tempo_gas_limit = {gas_limit}\n\
tempo_max_fee_per_gas = {max_fee_per_gas}\n\
\n\
[allowance.admissions]\n\
limit = 100\n\
\n\
[allowance.sum]\n\
limit = \"{sum_limit}\"\n\
\n\
[routes.pay]\n\
method = \"POST\"\n\
path = \"/v1/query\"\n\
unpaid_challenge_safe = true\n\
max_amount = \"{route_max_amount}\"\n\
recipients = [\"{TEST_RECIPIENT}\"]\n\
max_auth_ttl_secs = 25\n\
success_statuses = [200]\n\
response = \"json\"\n"
        );
        fs::write(root_dir.join("target.toml"), &toml_cfg).unwrap();
        fs::set_permissions(
            root_dir.join("target.toml"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        let canon = canonicalize_root_and_check_sockets(&root_dir).unwrap();
        let rfd = open_dir_nofollow(&canon.path).unwrap();
        let cfg = read_target_config_from_dir(&rfd).unwrap();
        let signer = load_signer(&rfd, &cfg).unwrap();
        let pd = cfg.policy_digest().unwrap();
        let store =
            AuthorityStore::init(&canon.path, &cfg, &signer, &pd, Some(&anchor_dir)).unwrap();
        drop(store);
        let daemon = TargetDaemon::open(canon, Some(&anchor_dir)).unwrap();
        Self {
            base_dir,
            root_dir,
            anchor_dir,
            daemon,
            keep_on_drop: false,
        }
    }
}

impl Drop for TestAuthority {
    fn drop(&mut self) {
        if !self.keep_on_drop {
            let _ = fs::remove_dir_all(&self.base_dir);
        }
    }
}

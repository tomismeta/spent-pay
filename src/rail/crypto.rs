#![forbid(unsafe_code)]

use crate::rail::RailKind;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use tiny_keccak::{Hasher, Keccak};

pub const BASE_USDC_ADDRESS: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
pub const TEMPO_USDCE_ADDRESS: &str = "0x20C000000000000000000000b9537d11c60E8b50";
pub const TEMPO_OUSD_ADDRESS: &str = "0x20c0000000000000000000006a37DA5C996874BE";
pub const RECEIVE_POLICY_GUARD_ADDRESS: &str = "0xB10C000000000000000000000000000000000000";

pub const TOPIC_TRANSFER: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
pub const TOPIC_AUTH_USED: &str =
    "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5";
pub const TOPIC_AUTH_CANCELED: &str =
    "0x1cdd46ff242716cdaa72d159d339a485b3438398348d68f09d7c8c0a59353d81";
pub const TOPIC_TRANSFER_WITH_MEMO: &str =
    "0x57bc7354aa85aed339e000bccffabbc529466af35f0772c8f8ee1145927de7f0";

pub use crate::rail::fee::{
    TEMPO_ATTODOLLARS_PER_ATOMIC_UNIT, TEMPO_EXPIRING_NONCE_MASK, mask_tempo_expiring_nonce,
    tempo_worst_case_fee_atomic,
};

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 + bytes.len() * 2);
    s.push_str("0x");
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for &[hi_b, lo_b] in pairs {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character".into()),
    }
}

pub fn to_eip55(addr: [u8; 20]) -> String {
    let mut lower = String::with_capacity(40);
    for b in addr {
        use std::fmt::Write as _;
        let _ = write!(&mut lower, "{b:02x}");
    }
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (idx, ch) in lower.chars().enumerate() {
        let nibble = if idx % 2 == 0 {
            hash[idx / 2] >> 4
        } else {
            hash[idx / 2] & 0x0f
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn parse_evm_address_lenient(s: &str) -> Result<[u8; 20], String> {
    let Some(body) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) else {
        return Err("EVM address must start with 0x".into());
    };
    if body.len() != 40 {
        return Err(format!(
            "EVM address must be 20 bytes, got {} hex chars",
            body.len()
        ));
    }
    let raw = hex_decode(body)?;
    raw.try_into()
        .map_err(|_| "EVM address must be 20 bytes".into())
}

pub fn parse_evm_address_strict_eip55(s: &str) -> Result<[u8; 20], String> {
    let Some(body) = s.strip_prefix("0x") else {
        return Err("EVM address must start with lowercase 0x".into());
    };
    if body.len() != 40 {
        return Err("EVM address must be 20 bytes".into());
    }
    let addr = parse_evm_address_lenient(s)?;
    if body.bytes().any(|b| b.is_ascii_uppercase()) {
        let expected = to_eip55(addr);
        if s != expected {
            return Err(format!("invalid EIP-55 checksum for address {s}"));
        }
    }
    Ok(addr)
}

pub fn b32_from_hex(s: &str) -> Result<[u8; 32], String> {
    let raw = hex_decode(s)?;
    if raw.len() != 32 {
        return Err(format!("expected 32-byte hex, got {} bytes", raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn parse_atomic_amount(s: &str) -> Result<u64, String> {
    if s.is_empty() {
        return Err("amount must not be empty".into());
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(format!("amount '{s}' must not have leading zeros"));
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("amount '{s}' must be an unsigned decimal integer"));
    }
    let v = s
        .parse::<u64>()
        .map_err(|_| format!("amount '{s}' exceeds u64 atomic range"))?;
    if v > i64::MAX as u64 {
        return Err(format!("amount '{s}' exceeds signed 64-bit ledger range"));
    }
    Ok(v)
}

pub fn pubkey_to_eth_addr(vk: &VerifyingKey) -> [u8; 20] {
    let encoded = vk.to_sec1_point(false);
    let h = keccak256(&encoded.as_bytes()[1..65]);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..32]);
    out
}

pub fn sign_prehash_65(sk: &SigningKey, digest32: &[u8; 32]) -> ([u8; 65], u8) {
    let (sig, rec_id) = sk.sign_prehash_recoverable(digest32);
    assert_eq!(sig.normalize_s(), sig, "EIP-2 low-s required");
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&sig.to_bytes());
    let y_parity = rec_id.to_byte() & 1;
    out[64] = 27 + y_parity;
    (out, y_parity)
}

pub fn recover_addr_65(digest32: &[u8; 32], sig65: &[u8; 65]) -> Result<[u8; 20], String> {
    let sig = Signature::from_slice(&sig65[..64]).map_err(|e| format!("bad sig: {e}"))?;
    if sig.normalize_s() != sig {
        return Err("high-s signature rejected".into());
    }
    let v = sig65[64];
    let y_parity = match v {
        0 | 1 => v,
        27 | 28 => v - 27,
        _ => return Err(format!("bad recovery v={v}")),
    };
    let rec_id = RecoveryId::from_byte(y_parity).ok_or_else(|| "bad recovery id".to_owned())?;
    let vk = VerifyingKey::recover_from_prehash(digest32, &sig, rec_id)
        .map_err(|e| format!("ecrecover failed: {e}"))?;
    Ok(pubkey_to_eth_addr(&vk))
}

fn abi_u256_u64(v: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..32].copy_from_slice(&v.to_be_bytes());
    b
}

fn abi_u256_u128(v: u128) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[16..32].copy_from_slice(&v.to_be_bytes());
    b
}

fn abi_addr(a: [u8; 20]) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[12..32].copy_from_slice(&a);
    b
}

pub fn eip712_domain_separator(
    name: &str,
    version: &str,
    chain_id: u64,
    verifying_contract: [u8; 20],
) -> [u8; 32] {
    let type_hash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let mut buf = Vec::with_capacity(32 * 5);
    buf.extend_from_slice(&type_hash);
    buf.extend_from_slice(&keccak256(name.as_bytes()));
    buf.extend_from_slice(&keccak256(version.as_bytes()));
    buf.extend_from_slice(&abi_u256_u64(chain_id));
    buf.extend_from_slice(&abi_addr(verifying_contract));
    keccak256(&buf)
}

pub fn eip3009_transfer_digest(
    domain_separator: [u8; 32],
    from: [u8; 20],
    to: [u8; 20],
    value: u128,
    valid_after: u64,
    valid_before: u64,
    nonce: [u8; 32],
) -> [u8; 32] {
    let type_hash = keccak256(
        b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
    );
    let mut struct_buf = Vec::with_capacity(32 * 7);
    struct_buf.extend_from_slice(&type_hash);
    struct_buf.extend_from_slice(&abi_addr(from));
    struct_buf.extend_from_slice(&abi_addr(to));
    struct_buf.extend_from_slice(&abi_u256_u128(value));
    struct_buf.extend_from_slice(&abi_u256_u64(valid_after));
    struct_buf.extend_from_slice(&abi_u256_u64(valid_before));
    struct_buf.extend_from_slice(&nonce);
    let struct_hash = keccak256(&struct_buf);

    let mut msg = [0u8; 66];
    msg[0] = 0x19;
    msg[1] = 0x01;
    msg[2..34].copy_from_slice(&domain_separator);
    msg[34..66].copy_from_slice(&struct_hash);
    keccak256(&msg)
}

fn rlp_be_trimmed(bytes: &[u8]) -> &[u8] {
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nz..]
}

fn rlp_be_u128(v: u128) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let be = v.to_be_bytes();
    rlp_be_trimmed(&be).to_vec()
}

fn rlp_len_prefix(len: usize, short_base: u8, long_base: u8, out: &mut Vec<u8>) {
    if len <= 55 {
        out.push(short_base + len as u8);
    } else {
        let len_bytes = rlp_be_u128(len as u128);
        out.push(long_base + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
}

fn rlp_bytes(data: &[u8], out: &mut Vec<u8>) {
    if data.len() == 1 && data[0] < 0x80 {
        out.push(data[0]);
    } else {
        rlp_len_prefix(data.len(), 0x80, 0xb7, out);
        out.extend_from_slice(data);
    }
}

fn rlp_u64(v: u64, out: &mut Vec<u8>) {
    rlp_bytes(&rlp_be_u128(v as u128), out);
}

fn rlp_u128(v: u128, out: &mut Vec<u8>) {
    rlp_bytes(&rlp_be_u128(v), out);
}

fn rlp_u256_be(v: &[u8; 32], out: &mut Vec<u8>) {
    rlp_bytes(rlp_be_trimmed(v), out);
}

fn rlp_list(items: &[u8], out: &mut Vec<u8>) {
    rlp_len_prefix(items.len(), 0xc0, 0xf7, out);
    out.extend_from_slice(items);
}

pub fn abi_transfer_with_memo(to: [u8; 20], amount: u128, memo: [u8; 32]) -> Vec<u8> {
    let sel = &keccak256(b"transferWithMemo(address,uint256,bytes32)")[..4];
    let mut out = Vec::with_capacity(100);
    out.extend_from_slice(sel);
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(&to);
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&amount.to_be_bytes());
    out.extend_from_slice(&memo);
    out
}

pub fn encode_mpp_memo(realm: &str, attempt_tag: [u8; 10], challenge_id: &str) -> [u8; 32] {
    let mut memo = [0u8; 32];
    memo[0..4].copy_from_slice(&keccak256(b"mpp")[..4]);
    memo[4] = 0x01;
    memo[5..15].copy_from_slice(&keccak256(realm.as_bytes())[..10]);
    memo[15..25].copy_from_slice(&attempt_tag);
    memo[25..32].copy_from_slice(&keccak256(challenge_id.as_bytes())[..7]);
    memo
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TempoChargeTx {
    pub chain_id: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub token: [u8; 20],
    pub to: [u8; 20],
    pub amount: u128,
    pub memo: [u8; 32],
    pub nonce_key: [u8; 32],
    pub nonce: u64,
    pub valid_before: Option<u64>,
    pub valid_after: Option<u64>,
    pub fee_token: Option<[u8; 20]>,
}

enum FeePayerSlot<'a> {
    Empty,
    PlaceholderZero,
    Sender([u8; 20]),
    Signature {
        y_parity: u8,
        r: &'a [u8; 32],
        s: &'a [u8; 32],
    },
}

impl TempoChargeTx {
    fn encode_fields(&self, skip_fee_token: bool, fp_slot: FeePayerSlot<'_>, out: &mut Vec<u8>) {
        rlp_u64(self.chain_id, out);
        rlp_u128(self.max_priority_fee_per_gas, out);
        rlp_u128(self.max_fee_per_gas, out);
        rlp_u64(self.gas_limit, out);

        let calldata = abi_transfer_with_memo(self.to, self.amount, self.memo);
        let mut call_inner = Vec::new();
        rlp_bytes(&self.token, &mut call_inner);
        rlp_u64(0, &mut call_inner);
        rlp_bytes(&calldata, &mut call_inner);
        let mut calls_inner = Vec::new();
        rlp_list(&call_inner, &mut calls_inner);
        rlp_list(&calls_inner, out);

        rlp_list(&[], out);
        rlp_u256_be(&self.nonce_key, out);
        rlp_u64(self.nonce, out);

        match self.valid_before {
            Some(v) => rlp_u64(v, out),
            None => out.push(0x80),
        }
        match self.valid_after {
            Some(v) => rlp_u64(v, out),
            None => out.push(0x80),
        }
        if !skip_fee_token {
            if let Some(ft) = self.fee_token {
                rlp_bytes(&ft, out);
            } else {
                out.push(0x80);
            }
        } else {
            out.push(0x80);
        }

        match fp_slot {
            FeePayerSlot::Empty => out.push(0x80),
            FeePayerSlot::PlaceholderZero => out.push(0x00),
            FeePayerSlot::Sender(sender) => rlp_bytes(&sender, out),
            FeePayerSlot::Signature { y_parity, r, s } => {
                let mut sig_inner = Vec::new();
                rlp_u64(u64::from(y_parity), &mut sig_inner);
                rlp_u256_be(r, &mut sig_inner);
                rlp_u256_be(s, &mut sig_inner);
                rlp_list(&sig_inner, out);
            }
        }

        rlp_list(&[], out);
    }

    pub fn encode_for_signing(&self, sponsored: bool) -> Vec<u8> {
        let mut fields = Vec::new();
        let slot = if sponsored {
            FeePayerSlot::PlaceholderZero
        } else {
            FeePayerSlot::Empty
        };
        self.encode_fields(sponsored, slot, &mut fields);
        let mut out = Vec::with_capacity(1 + 4 + fields.len());
        out.push(0x76);
        rlp_list(&fields, &mut out);
        out
    }

    pub fn sender_signature_hash(&self, sponsored: bool) -> [u8; 32] {
        keccak256(&self.encode_for_signing(sponsored))
    }

    pub fn expiring_nonce_hash(&self, sponsored: bool, sender: [u8; 20]) -> [u8; 32] {
        let mut pre = self.encode_for_signing(sponsored);
        pre.extend_from_slice(&sender);
        keccak256(&pre)
    }

    pub fn fee_payer_signature_hash(&self, sender: [u8; 20]) -> [u8; 32] {
        let mut fields = Vec::new();
        self.encode_fields(false, FeePayerSlot::Sender(sender), &mut fields);
        let mut out = Vec::with_capacity(1 + 4 + fields.len());
        out.push(0x78);
        rlp_list(&fields, &mut out);
        keccak256(&out)
    }

    pub fn encode_fee_payer_envelope_78(
        &self,
        sender: [u8; 20],
        sender_sig65: &[u8; 65],
    ) -> Vec<u8> {
        let mut fields = Vec::new();
        self.encode_fields(true, FeePayerSlot::Sender(sender), &mut fields);
        rlp_bytes(sender_sig65, &mut fields);
        let mut out = Vec::with_capacity(1 + 4 + fields.len());
        out.push(0x78);
        rlp_list(&fields, &mut out);
        out
    }

    pub fn encode_signed_76(
        &self,
        fp_sig: Option<(u8, &[u8; 32], &[u8; 32])>,
        sender_sig65: &[u8; 65],
    ) -> Vec<u8> {
        let mut fields = Vec::new();
        let slot = match fp_sig {
            Some((yp, r, s)) => FeePayerSlot::Signature { y_parity: yp, r, s },
            None => FeePayerSlot::Empty,
        };
        self.encode_fields(false, slot, &mut fields);
        rlp_bytes(sender_sig65, &mut fields);
        let mut out = Vec::with_capacity(1 + 4 + fields.len());
        out.push(0x76);
        rlp_list(&fields, &mut out);
        out
    }
}

pub fn csprng_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    aws_lc_rs::rand::fill(&mut buf).map_err(|_| "aws-lc-rs CSPRNG failed".to_owned())?;
    Ok(buf)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetDisplaySpec {
    pub symbol: &'static str,
    pub decimals: u8,
}

pub fn asset_display_spec(rail: RailKind, asset_eip55: &str) -> AssetDisplaySpec {
    match (rail, asset_eip55) {
        (RailKind::X402EvmEip3009, BASE_USDC_ADDRESS) => AssetDisplaySpec {
            symbol: "USDC",
            decimals: 6,
        },
        (RailKind::MppTempoCharge, TEMPO_USDCE_ADDRESS) => AssetDisplaySpec {
            symbol: "USDC.e",
            decimals: 6,
        },
        (RailKind::MppTempoCharge, TEMPO_OUSD_ADDRESS) => AssetDisplaySpec {
            symbol: "OUSD",
            decimals: 6,
        },
        _ => AssetDisplaySpec {
            symbol: "ATOMIC",
            decimals: 0,
        },
    }
}

pub fn format_atomic_decimal(amount: u64, decimals: u8) -> String {
    if decimals == 0 {
        return amount.to_string();
    }
    let Some(scale) = 10u64.checked_pow(u32::from(decimals)) else {
        return amount.to_string();
    };
    let whole = amount / scale;
    let frac = amount % scale;
    let width = usize::from(decimals);
    format!("{whole}.{frac:0width$}")
}

pub fn format_atomic_display(amount: u64, spec: AssetDisplaySpec) -> String {
    let dec = format_atomic_decimal(amount, spec.decimals);
    format!("{dec} {}", spec.symbol)
}

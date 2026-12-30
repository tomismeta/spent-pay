#![forbid(unsafe_code)]

use crate::json_strict::{
    MAX_MERCHANT_JSON_DEPTH, SecretGuard, decode_strict_object, decode_strict_object_with_max_depth,
};
use crate::rail::crypto::{
    TempoChargeTx, hex_encode, parse_atomic_amount, parse_evm_address_strict_eip55,
    sign_prehash_65, to_eip55,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use k256::ecdsa::SigningKey;
use serde_json::{Value, json};

pub const TEMPO_MIN_REMAINING_VALIDITY_SECS: u64 = 15;
pub const TEMPO_MAX_EXPIRY_SECS: u64 = 300;

#[derive(Clone, Debug)]
pub struct MppTempoChallenge {
    pub id: String,
    pub realm: String,
    pub method: String,
    pub intent: String,
    pub request_b64: String,
    pub opaque_b64: Option<String>,
    pub expires: Option<String>,
    pub expires_unix: Option<u64>,
    pub header: Option<String>,
    pub digest: Option<String>,
    pub description: Option<String>,
    pub amount: u64,
    pub currency: [u8; 20],
    pub recipient: [u8; 20],
    pub chain_id: u64,
    pub fee_payer: bool,
}

#[derive(Debug)]
pub enum MppParseError {
    ChallengeInvalid(String),
    RailMismatch(String),
    RecipientNotAllowed(String),
    FeeLimitExceeded(String),
    UnsupportedSplitPayment(String),
}

impl MppParseError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::ChallengeInvalid(_) => "challenge_invalid",
            Self::RailMismatch(_) => "rail_mismatch",
            Self::RecipientNotAllowed(_) => "recipient_not_allowed",
            Self::FeeLimitExceeded(_) => "fee_limit_exceeded",
            Self::UnsupportedSplitPayment(_) => "unsupported_split_payment",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::ChallengeInvalid(m)
            | Self::RailMismatch(m)
            | Self::RecipientNotAllowed(m)
            | Self::FeeLimitExceeded(m)
            | Self::UnsupportedSplitPayment(m) => m,
        }
    }
}

pub fn parse_rfc3339_utc_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let s = s.strip_suffix('Z').or_else(|| s.strip_suffix('z'))?;
    let (date, time_full) = s.split_once('T').or_else(|| s.split_once('t'))?;
    let (time, frac) = match time_full.split_once('.') {
        Some((t, f)) => (t, Some(f)),
        None => (time_full, None),
    };
    if let Some(f) = frac
        && (f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let date_parts: Vec<&str> = date.split('-').collect();
    if date_parts.len() != 3 {
        return None;
    }
    let year: i64 = date_parts[0].parse().ok()?;
    let month: u32 = date_parts[1].parse().ok()?;
    let day: u32 = date_parts[2].parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let time_parts: Vec<&str> = time.split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let hour: u32 = time_parts[0].parse().ok()?;
    let min: u32 = time_parts[1].parse().ok()?;
    let sec: u32 = time_parts[2].parse().ok()?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    let total = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(min) * 60)?
        .checked_add(i64::from(sec.min(59)))?;
    u64::try_from(total).ok()
}

fn parse_auth_challenges(header_val: &str) -> Result<Vec<Vec<(String, String)>>, String> {
    let bytes = header_val.as_bytes();
    if bytes.iter().any(|&b| (b < 0x20 && b != b'\t') || b >= 0x7f) {
        return Err("non-ASCII or control byte in WWW-Authenticate".into());
    }
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let scheme_start = i;
        while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        let scheme = &header_val[scheme_start..i];
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        let mut params = Vec::new();
        let mut seen_keys = std::collections::BTreeSet::new();
        while i < bytes.len() {
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let save = i;
            let k_start = i;
            while i < bytes.len() && !matches!(bytes[i], b'=' | b' ' | b'\t' | b',') {
                i += 1;
            }
            let k_end = i;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'=' && k_end == k_start {
                return Err("empty auth-param key in WWW-Authenticate".into());
            }
            if i >= bytes.len() || bytes[i] != b'=' {
                i = save;
                break;
            }
            let key = header_val[k_start..k_end].to_ascii_lowercase();
            if !seen_keys.insert(key.clone()) {
                return Err(format!("duplicate auth-param '{key}' in WWW-Authenticate"));
            }
            i += 1;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            let val = if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if bytes[i] == b'\\' {
                        if i + 1 >= bytes.len() {
                            return Err("unterminated escape in WWW-Authenticate".into());
                        }
                        i += 1;
                    }
                    s.push(bytes[i] as char);
                    i += 1;
                }
                if !closed {
                    return Err("unterminated quoted string in WWW-Authenticate".into());
                }
                if i < bytes.len() && !matches!(bytes[i], b',' | b' ' | b'\t') {
                    return Err(
                        "missing delimiter after quoted auth-param in WWW-Authenticate".into(),
                    );
                }
                s
            } else {
                let v_start = i;
                while i < bytes.len() && !matches!(bytes[i], b',' | b' ' | b'\t') {
                    i += 1;
                }
                header_val[v_start..i].to_owned()
            };
            params.push((key, val));
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i < bytes.len() {
                if bytes[i] != b',' {
                    return Err(
                        "missing comma delimiter between auth-params in WWW-Authenticate".into(),
                    );
                }
                i += 1;
            }
        }
        if scheme.eq_ignore_ascii_case("Payment") {
            out.push(params);
        }
    }
    Ok(out)
}

pub fn parse_mpp_tempo_challenge(
    headers: &[(String, String)],
    pinned_chain_id: u64,
    pinned_currency: [u8; 20],
    pinned_recipients: &[[u8; 20]],
    allow_sender_fee: bool,
) -> Result<MppTempoChallenge, MppParseError> {
    let www_headers: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k == "www-authenticate")
        .map(|(_, v)| v.as_str())
        .collect();
    if www_headers.is_empty() {
        return Err(MppParseError::ChallengeInvalid(
            "missing WWW-Authenticate header on 402 response".into(),
        ));
    }

    let mut matched = Vec::new();
    let mut saw_matching_rail = false;
    let mut saw_unpinned_recipient = false;

    for hdr in www_headers {
        let parsed = parse_auth_challenges(hdr).map_err(MppParseError::ChallengeInvalid)?;
        for params in parsed {
            let get = |k: &str| -> Option<String> {
                params
                    .iter()
                    .find(|(pk, _)| pk == k)
                    .map(|(_, v)| v.clone())
            };
            if get("method").as_deref() != Some("tempo")
                || get("intent").as_deref() != Some("charge")
            {
                continue;
            }
            let Some(id) = get("id").filter(|s| !s.is_empty()) else {
                return Err(MppParseError::ChallengeInvalid(
                    "MPP challenge missing id".into(),
                ));
            };
            let Some(realm) = get("realm").filter(|s| !s.is_empty()) else {
                return Err(MppParseError::ChallengeInvalid(
                    "MPP challenge missing realm".into(),
                ));
            };
            let Some(request_b64) = get("request").filter(|s| !s.is_empty()) else {
                return Err(MppParseError::ChallengeInvalid(
                    "MPP challenge missing request".into(),
                ));
            };
            let req_bytes = URL_SAFE_NO_PAD
                .decode(request_b64.trim_end_matches('='))
                .map_err(|e| {
                    MppParseError::ChallengeInvalid(format!("MPP request base64url decode: {e}"))
                })?;
            let req_val = decode_strict_object(&req_bytes, None).map_err(|e| {
                MppParseError::ChallengeInvalid(format!("MPP request JSON invalid: {e}"))
            })?;
            let md = req_val.get("methodDetails").and_then(Value::as_object);
            let chain_id = md
                .and_then(|m| m.get("chainId"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if chain_id != pinned_chain_id {
                continue;
            }
            if md
                .and_then(|m| m.get("splits"))
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
                || req_val
                    .get("splits")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
            {
                return Err(MppParseError::UnsupportedSplitPayment(
                    "split payments are not supported".into(),
                ));
            }
            if md.and_then(|m| m.get("memo")).is_some_and(|v| !v.is_null()) {
                return Err(MppParseError::ChallengeInvalid(
                    "merchant-mandated static memo is not supported".into(),
                ));
            }
            if let Some(modes_val) = md.and_then(|m| m.get("supportedModes"))
                && !modes_val.is_null()
            {
                let supports_pull = modes_val
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("pull")));
                if !supports_pull {
                    return Err(MppParseError::ChallengeInvalid(
                        "Tempo MPP challenge supportedModes does not include pull".into(),
                    ));
                }
            }
            let cur_str = req_val
                .get("currency")
                .and_then(Value::as_str)
                .ok_or_else(|| MppParseError::ChallengeInvalid("missing currency".into()))?;
            let currency =
                parse_evm_address_strict_eip55(cur_str).map_err(MppParseError::ChallengeInvalid)?;
            if currency != pinned_currency {
                continue;
            }
            saw_matching_rail = true;
            let rec_str = req_val
                .get("recipient")
                .and_then(Value::as_str)
                .ok_or_else(|| MppParseError::ChallengeInvalid("missing recipient".into()))?;
            let recipient =
                parse_evm_address_strict_eip55(rec_str).map_err(MppParseError::ChallengeInvalid)?;
            if !pinned_recipients.contains(&recipient) {
                saw_unpinned_recipient = true;
                continue;
            }
            let fee_payer = match md.and_then(|m| m.get("feePayer")) {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(MppParseError::ChallengeInvalid(
                        "methodDetails.feePayer must be a boolean".into(),
                    ));
                }
            };
            if !fee_payer && !allow_sender_fee {
                return Err(MppParseError::FeeLimitExceeded(
                    "challenge has feePayer=false and authority allow_sender_fee is false".into(),
                ));
            }
            let amt_str = req_val
                .get("amount")
                .and_then(Value::as_str)
                .ok_or_else(|| MppParseError::ChallengeInvalid("missing amount".into()))?;
            let amount = parse_atomic_amount(amt_str).map_err(MppParseError::ChallengeInvalid)?;
            if amount == 0 {
                return Err(MppParseError::ChallengeInvalid(
                    "challenge amount must be positive".into(),
                ));
            }
            let expires = get("expires");
            let expires_unix = match expires.as_deref() {
                Some(raw) => Some(parse_rfc3339_utc_secs(raw).ok_or_else(|| {
                    MppParseError::ChallengeInvalid(format!(
                        "invalid RFC 3339 challenge expires '{raw}'"
                    ))
                })?),
                None => None,
            };
            matched.push(MppTempoChallenge {
                id,
                realm,
                method: "tempo".to_owned(),
                intent: "charge".to_owned(),
                request_b64,
                opaque_b64: get("opaque"),
                expires,
                expires_unix,
                header: get("header"),
                digest: get("digest"),
                description: get("description"),
                amount,
                currency,
                recipient,
                chain_id,
                fee_payer,
            });
        }
    }

    match matched.len() {
        1 => Ok(matched.remove(0)),
        0 if saw_unpinned_recipient => Err(MppParseError::RecipientNotAllowed(
            "MPP Tempo challenge recipient is not in configured recipients allowlist".into(),
        )),
        0 if !saw_matching_rail => Err(MppParseError::RailMismatch(
            "no matching pinned Tempo MPP charge challenge found".into(),
        )),
        0 => Err(MppParseError::ChallengeInvalid(
            "no valid Tempo MPP charge challenge matched".into(),
        )),
        n => Err(MppParseError::ChallengeInvalid(format!(
            "ambiguous Tempo MPP challenge: {n} matching options"
        ))),
    }
}

pub fn compute_tempo_valid_before(
    now_unix: u64,
    max_auth_ttl_secs: u64,
    _fee_payer: bool,
    challenge_expires_unix: Option<u64>,
) -> Result<u64, String> {
    let default_vb = now_unix.saturating_add(max_auth_ttl_secs.min(TEMPO_MAX_EXPIRY_SECS));
    let vb = match challenge_expires_unix {
        Some(exp) => default_vb.min(exp.saturating_add(1)),
        None => default_vb,
    };
    if vb <= now_unix {
        return Err("Tempo MPP challenge is already expired".into());
    }
    if vb.saturating_sub(now_unix) < TEMPO_MIN_REMAINING_VALIDITY_SECS {
        return Err(format!(
            "Tempo challenge expires too soon (< {TEMPO_MIN_REMAINING_VALIDITY_SECS}s remaining)"
        ));
    }
    Ok(vb)
}

#[allow(clippy::too_many_arguments)]
pub fn build_mpp_authorization_header(
    sk: &SigningKey,
    sender: [u8; 20],
    ch: &MppTempoChallenge,
    memo: [u8; 32],
    nonce_48: u64,
    valid_before: u64,
    gas_limit: u64,
    max_fee_per_gas: u64,
) -> String {
    let tx = TempoChargeTx {
        chain_id: ch.chain_id,
        max_priority_fee_per_gas: 0,
        max_fee_per_gas: u128::from(max_fee_per_gas),
        gas_limit,
        token: ch.currency,
        to: ch.recipient,
        amount: u128::from(ch.amount),
        memo,
        nonce_key: [0xff; 32],
        nonce: crate::rail::crypto::mask_tempo_expiring_nonce(nonce_48),
        valid_before: Some(valid_before),
        valid_after: None,
        fee_token: if ch.fee_payer {
            None
        } else {
            Some(ch.currency)
        },
    };
    let (sig65, _) = sign_prehash_65(sk, &tx.sender_signature_hash(ch.fee_payer));
    let wire = if ch.fee_payer {
        tx.encode_fee_payer_envelope_78(sender, &sig65)
    } else {
        tx.encode_signed_76(None, &sig65)
    };

    let mut ch_obj = serde_json::Map::new();
    if let Some(ref d) = ch.description {
        ch_obj.insert("description".into(), Value::String(d.clone()));
    }
    if let Some(ref dig) = ch.digest {
        ch_obj.insert("digest".into(), Value::String(dig.clone()));
    }
    if let Some(ref exp) = ch.expires {
        ch_obj.insert("expires".into(), Value::String(exp.clone()));
    }
    if let Some(ref h) = ch.header {
        ch_obj.insert("header".into(), Value::String(h.clone()));
    }
    ch_obj.insert("id".into(), Value::String(ch.id.clone()));
    ch_obj.insert("intent".into(), Value::String(ch.intent.clone()));
    ch_obj.insert("method".into(), Value::String(ch.method.clone()));
    if let Some(ref op) = ch.opaque_b64 {
        ch_obj.insert("opaque".into(), Value::String(op.clone()));
    }
    ch_obj.insert("realm".into(), Value::String(ch.realm.clone()));
    ch_obj.insert("request".into(), Value::String(ch.request_b64.clone()));

    let cred = json!({
        "challenge": Value::Object(ch_obj),
        "payload": {
            "type": "transaction",
            "signature": hex_encode(&wire),
        },
        "source": format!("did:pkh:eip155:{}:{}", ch.chain_id, hex_encode(&sender)),
    });
    format!(
        "Payment {}",
        URL_SAFE_NO_PAD.encode(cred.to_string().as_bytes())
    )
}

pub fn parse_mpp_merchant_receipt(
    headers: &[(String, String)],
    guard: Option<SecretGuard<'_>>,
) -> Option<Value> {
    let raw_hdr = headers
        .iter()
        .find(|(k, _)| k == "payment-receipt")
        .map(|(_, v)| v.as_str())?;
    if guard.is_some_and(|g| g.matches_str(raw_hdr)) {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(raw_hdr.trim().trim_end_matches('='))
        .or_else(|_| STANDARD.decode(raw_hdr.trim()))
        .ok()?;
    decode_strict_object_with_max_depth(&decoded, guard, MAX_MERCHANT_JSON_DEPTH).ok()
}

fn strict_mpp_probe_ascii(s: &str) -> Option<String> {
    if !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        Some(s.to_owned())
    } else {
        None
    }
}

fn strict_mpp_probe_addr(s: &str) -> Option<String> {
    parse_evm_address_strict_eip55(s).ok().map(to_eip55)
}

fn strict_mpp_probe_amount(s: &str) -> Option<String> {
    parse_atomic_amount(s).ok().map(|v| v.to_string())
}

pub fn inspect_mpp_unverified_challenges(headers: &[(String, String)]) -> Vec<Value> {
    let mut out = Vec::new();
    for (k, hdr) in headers {
        if k != "www-authenticate" {
            continue;
        }
        let Ok(parsed) = parse_auth_challenges(hdr) else {
            continue;
        };
        for params in parsed {
            if out.len() >= 8 {
                return out;
            }
            let get = |name: &str| -> Option<String> {
                params
                    .iter()
                    .find(|(pk, _)| pk == name)
                    .map(|(_, v)| v.clone())
            };
            let req_val = get("request")
                .and_then(|b64| URL_SAFE_NO_PAD.decode(b64.trim_end_matches('=')).ok())
                .and_then(|raw| {
                    decode_strict_object_with_max_depth(&raw, None, MAX_MERCHANT_JSON_DEPTH).ok()
                });
            let md = req_val
                .as_ref()
                .and_then(|v| v.get("methodDetails"))
                .and_then(Value::as_object);
            let has_splits = md
                .and_then(|m| m.get("splits"))
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
                || req_val
                    .as_ref()
                    .and_then(|v| v.get("splits"))
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
            out.push(json!({
                "rail": "mpp_tempo_charge",
                "realm": get("realm").as_deref().and_then(strict_mpp_probe_ascii),
                "method": get("method").as_deref().and_then(strict_mpp_probe_ascii),
                "intent": get("intent").as_deref().and_then(strict_mpp_probe_ascii),
                "chain_id": md.and_then(|m| m.get("chainId")).and_then(Value::as_u64),
                "asset": req_val.as_ref().and_then(|v| v.get("currency")).and_then(Value::as_str).and_then(strict_mpp_probe_addr),
                "recipient": req_val.as_ref().and_then(|v| v.get("recipient")).and_then(Value::as_str).and_then(strict_mpp_probe_addr),
                "quoted_amount": req_val.as_ref().and_then(|v| v.get("amount")).and_then(Value::as_str).and_then(strict_mpp_probe_amount),
                "fee_payer": md.and_then(|m| m.get("feePayer")).and_then(Value::as_bool).unwrap_or(false),
                "has_splits": has_splits,
            }));
        }
    }
    out
}

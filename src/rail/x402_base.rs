#![forbid(unsafe_code)]

use crate::json_strict::{
    MAX_MERCHANT_JSON_DEPTH, SecretGuard, decode_strict_object, decode_strict_object_with_max_depth,
};
use crate::rail::crypto::{
    eip712_domain_separator, eip3009_transfer_digest, hex_encode, parse_atomic_amount,
    parse_evm_address_strict_eip55, sign_prehash_65, to_eip55,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use k256::ecdsa::SigningKey;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct X402Challenge {
    pub accepted_raw_json: String,
    pub resource_raw_json: Option<String>,
    pub amount: u64,
    pub pay_to: [u8; 20],
    pub asset: [u8; 20],
    pub max_timeout_secs: u64,
    pub eip712_name: String,
    pub eip712_version: String,
}

#[derive(Debug)]
pub enum X402ParseError {
    ChallengeInvalid(String),
    RailMismatch(String),
    RecipientNotAllowed(String),
    UnsupportedSplitPayment(String),
}

impl X402ParseError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::ChallengeInvalid(_) => "challenge_invalid",
            Self::RailMismatch(_) => "rail_mismatch",
            Self::RecipientNotAllowed(_) => "recipient_not_allowed",
            Self::UnsupportedSplitPayment(_) => "unsupported_split_payment",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::ChallengeInvalid(m)
            | Self::RailMismatch(m)
            | Self::RecipientNotAllowed(m)
            | Self::UnsupportedSplitPayment(m) => m,
        }
    }
}

#[derive(Deserialize)]
struct RawChallengeEnvelope {
    #[serde(rename = "x402Version")]
    x402_version: u64,
    resource: Option<Box<RawValue>>,
    accepts: Vec<Box<RawValue>>,
}

pub fn parse_x402_base_challenge(
    headers: &[(String, String)],
    pinned_chain: &str,
    pinned_asset: [u8; 20],
    pinned_recipients: &[[u8; 20]],
    pinned_eip712_name: &str,
    pinned_eip712_version: &str,
) -> Result<X402Challenge, X402ParseError> {
    let mut pr_vals = headers
        .iter()
        .filter(|(k, _)| k == "payment-required")
        .map(|(_, v)| v.as_str());
    let Some(header_b64) = pr_vals.next() else {
        return Err(X402ParseError::ChallengeInvalid(
            "missing payment-required header on 402 response".into(),
        ));
    };
    if pr_vals.next().is_some() {
        return Err(X402ParseError::ChallengeInvalid(
            "duplicate payment-required headers on 402 response".into(),
        ));
    }
    let raw = STANDARD
        .decode(header_b64.trim())
        .or_else(|_| URL_SAFE_NO_PAD.decode(header_b64.trim().trim_end_matches('=')))
        .map_err(|e| {
            X402ParseError::ChallengeInvalid(format!("invalid payment-required base64: {e}"))
        })?;
    let _strict_check = decode_strict_object(&raw, None).map_err(|e| {
        X402ParseError::ChallengeInvalid(format!("invalid payment-required JSON: {e}"))
    })?;
    let env: RawChallengeEnvelope = serde_json::from_slice(&raw).map_err(|e| {
        X402ParseError::ChallengeInvalid(format!("invalid x402 v2 challenge structure: {e}"))
    })?;
    if env.x402_version != 2 {
        return Err(X402ParseError::RailMismatch(format!(
            "expected x402Version 2, got {}",
            env.x402_version
        )));
    }
    if env.accepts.is_empty() {
        return Err(X402ParseError::ChallengeInvalid(
            "x402 challenge has empty accepts array".into(),
        ));
    }

    let resource_raw_json = env.resource.map(|r| r.get().to_owned());
    let mut matched = Vec::new();
    let mut saw_matching_rail_unpinned_recipient = false;
    let mut saw_any_matching_rail = false;

    for item_raw in env.accepts {
        let item_val: Value = serde_json::from_str(item_raw.get()).map_err(|e| {
            X402ParseError::ChallengeInvalid(format!("invalid accepts entry JSON: {e}"))
        })?;
        let Some(obj) = item_val.as_object() else {
            continue;
        };
        let scheme = obj.get("scheme").and_then(Value::as_str).unwrap_or("");
        let network = obj.get("network").and_then(Value::as_str).unwrap_or("");
        if scheme != "exact" || network != pinned_chain {
            continue;
        }
        let Some(asset_str) = obj.get("asset").and_then(Value::as_str) else {
            continue;
        };
        let Ok(asset) = parse_evm_address_strict_eip55(asset_str) else {
            continue;
        };
        if asset != pinned_asset {
            continue;
        }
        let Some(extra) = obj.get("extra").and_then(Value::as_object) else {
            continue;
        };
        if extra.contains_key("verifyingContract") {
            continue;
        }
        if let Some(method_val) = extra.get("assetTransferMethod")
            && method_val.as_str() != Some("eip3009")
        {
            continue;
        }
        let name = extra.get("name").and_then(Value::as_str).unwrap_or("");
        let version = extra.get("version").and_then(Value::as_str).unwrap_or("");
        if name != pinned_eip712_name || version != pinned_eip712_version {
            continue;
        }
        if obj
            .get("splits")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
            || extra
                .get("splits")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
        {
            return Err(X402ParseError::UnsupportedSplitPayment(
                "split payments are not supported".into(),
            ));
        }

        saw_any_matching_rail = true;
        let pay_to_str = obj
            .get("payTo")
            .and_then(Value::as_str)
            .ok_or_else(|| X402ParseError::ChallengeInvalid("missing payTo".into()))?;
        let pay_to =
            parse_evm_address_strict_eip55(pay_to_str).map_err(X402ParseError::ChallengeInvalid)?;
        if !pinned_recipients.contains(&pay_to) {
            saw_matching_rail_unpinned_recipient = true;
            continue;
        }
        let amt_str = obj
            .get("amount")
            .and_then(Value::as_str)
            .ok_or_else(|| X402ParseError::ChallengeInvalid("missing amount string".into()))?;
        let amount = parse_atomic_amount(amt_str).map_err(X402ParseError::ChallengeInvalid)?;
        if amount == 0 {
            return Err(X402ParseError::ChallengeInvalid(
                "challenge amount must be positive".into(),
            ));
        }
        let max_timeout_secs = obj
            .get("maxTimeoutSeconds")
            .and_then(Value::as_u64)
            .ok_or_else(|| X402ParseError::ChallengeInvalid("missing maxTimeoutSeconds".into()))?;
        if max_timeout_secs == 0 {
            return Err(X402ParseError::ChallengeInvalid(
                "maxTimeoutSeconds must be positive".into(),
            ));
        }
        matched.push(X402Challenge {
            accepted_raw_json: item_raw.get().to_owned(),
            resource_raw_json: resource_raw_json.clone(),
            amount,
            pay_to,
            asset,
            max_timeout_secs,
            eip712_name: name.to_owned(),
            eip712_version: version.to_owned(),
        });
    }

    match matched.len() {
        1 => Ok(matched.remove(0)),
        0 if saw_matching_rail_unpinned_recipient => Err(X402ParseError::RecipientNotAllowed(
            "x402 challenge recipient is not in configured recipients allowlist".into(),
        )),
        0 if !saw_any_matching_rail => Err(X402ParseError::RailMismatch(
            "no matching pinned Base x402 EIP-3009 option in accepts[]".into(),
        )),
        0 => Err(X402ParseError::ChallengeInvalid(
            "no valid Base x402 option matched".into(),
        )),
        n => Err(X402ParseError::ChallengeInvalid(format!(
            "ambiguous x402 challenge: {n} matching options in accepts[]"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_x402_payment_signature(
    sk: &SigningKey,
    chain_id: u64,
    asset: [u8; 20],
    eip712_name: &str,
    eip712_version: &str,
    accepted_raw_json: &str,
    resource_raw_json: Option<&str>,
    from: [u8; 20],
    to: [u8; 20],
    amount: u64,
    valid_after: u64,
    valid_before: u64,
    nonce: [u8; 32],
) -> Result<String, String> {
    let domain = eip712_domain_separator(eip712_name, eip712_version, chain_id, asset);
    let digest = eip3009_transfer_digest(
        domain,
        from,
        to,
        u128::from(amount),
        valid_after,
        valid_before,
        nonce,
    );
    let (sig65, _) = sign_prehash_65(sk, &digest);

    let accepted_raw = RawValue::from_string(accepted_raw_json.to_owned())
        .map_err(|e| format!("invalid accepted raw json: {e}"))?;
    let resource_raw = match resource_raw_json {
        Some(r) => Some(
            RawValue::from_string(r.to_owned())
                .map_err(|e| format!("invalid resource raw json: {e}"))?,
        ),
        None => None,
    };

    let mut body = String::from("{\"x402Version\":2,");
    if let Some(res) = resource_raw {
        body.push_str("\"resource\":");
        body.push_str(res.get());
        body.push(',');
    }
    body.push_str("\"accepted\":");
    body.push_str(accepted_raw.get());
    let payload_val = json!({
        "signature": hex_encode(&sig65),
        "authorization": {
            "from": to_eip55(from),
            "to": to_eip55(to),
            "value": amount.to_string(),
            "validAfter": valid_after.to_string(),
            "validBefore": valid_before.to_string(),
            "nonce": hex_encode(&nonce),
        }
    });
    body.push_str(",\"payload\":");
    body.push_str(&payload_val.to_string());
    body.push('}');
    Ok(STANDARD.encode(body.as_bytes()))
}

pub fn parse_x402_merchant_receipt(
    headers: &[(String, String)],
    guard: Option<SecretGuard<'_>>,
) -> Option<Value> {
    let raw_hdr = headers
        .iter()
        .find(|(k, _)| k == "payment-response")
        .map(|(_, v)| v.as_str())?;
    if guard.is_some_and(|g| g.matches_str(raw_hdr)) {
        return None;
    }
    let decoded = STANDARD
        .decode(raw_hdr.trim())
        .or_else(|_| URL_SAFE_NO_PAD.decode(raw_hdr.trim().trim_end_matches('=')))
        .ok()?;
    decode_strict_object_with_max_depth(&decoded, guard, MAX_MERCHANT_JSON_DEPTH).ok()
}

fn strict_probe_ascii(s: &str) -> Option<String> {
    if !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        Some(s.to_owned())
    } else {
        None
    }
}

fn strict_probe_addr(s: &str) -> Option<String> {
    parse_evm_address_strict_eip55(s).ok().map(to_eip55)
}

fn strict_probe_amount(s: &str) -> Option<String> {
    parse_atomic_amount(s).ok().map(|v| v.to_string())
}

pub fn inspect_x402_unverified_challenges(headers: &[(String, String)]) -> Vec<Value> {
    let mut out = Vec::new();
    for (k, raw_hdr) in headers {
        if k != "payment-required" {
            continue;
        }
        let Ok(raw) = STANDARD
            .decode(raw_hdr.trim())
            .or_else(|_| URL_SAFE_NO_PAD.decode(raw_hdr.trim().trim_end_matches('=')))
        else {
            continue;
        };
        let Ok(doc) = decode_strict_object_with_max_depth(&raw, None, MAX_MERCHANT_JSON_DEPTH)
        else {
            continue;
        };
        let x402_version = doc.get("x402Version").and_then(Value::as_u64);
        let Some(accepts) = doc.get("accepts").and_then(Value::as_array) else {
            continue;
        };
        for item in accepts.iter().take(8) {
            if out.len() >= 8 {
                return out;
            }
            let Some(obj) = item.as_object() else {
                continue;
            };
            let extra = obj.get("extra").and_then(Value::as_object);
            let has_splits = obj
                .get("splits")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
                || extra
                    .and_then(|e| e.get("splits"))
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
            let amount = obj
                .get("amount")
                .or_else(|| obj.get("maxAmountRequired"))
                .and_then(Value::as_str)
                .and_then(strict_probe_amount);
            out.push(json!({
                "rail": "x402_evm_eip3009",
                "x402_version": x402_version,
                "scheme": obj.get("scheme").and_then(Value::as_str).and_then(strict_probe_ascii),
                "network": obj.get("network").and_then(Value::as_str).and_then(strict_probe_ascii),
                "asset": obj.get("asset").and_then(Value::as_str).and_then(strict_probe_addr),
                "recipient": obj.get("payTo").and_then(Value::as_str).and_then(strict_probe_addr),
                "quoted_amount": amount,
                "max_timeout_secs": obj.get("maxTimeoutSeconds").and_then(Value::as_u64),
                "has_splits": has_splits,
            }));
        }
    }
    out
}

#![forbid(unsafe_code)]

pub mod crypto;
pub mod fee;
pub mod mpp_tempo;
pub mod rpc;
pub mod x402_base;

use crate::json_strict::SecretGuard;
use crate::rail::crypto::{
    b32_from_hex, csprng_bytes, encode_mpp_memo, hex_encode, parse_evm_address_strict_eip55,
    tempo_worst_case_fee_atomic, to_eip55,
};
use crate::rail::mpp_tempo::{
    MppTempoChallenge, build_mpp_authorization_header, compute_tempo_valid_before,
    inspect_mpp_unverified_challenges, parse_mpp_merchant_receipt, parse_mpp_tempo_challenge,
};
use crate::rail::rpc::{ReconcileOutcome, reconcile_base_eip3009, reconcile_tempo_memo};
use crate::rail::x402_base::{
    X402Challenge, build_x402_payment_signature, inspect_x402_unverified_challenges,
    parse_x402_base_challenge, parse_x402_merchant_receipt,
};
use crate::transport::SharedHttpTransport;
use k256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RailKind {
    #[serde(rename = "x402_evm_eip3009")]
    X402EvmEip3009,
    #[serde(rename = "mpp_tempo_charge")]
    MppTempoCharge,
}

impl RailKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X402EvmEip3009 => "x402_evm_eip3009",
            Self::MppTempoCharge => "mpp_tempo_charge",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "x402_evm_eip3009" => Ok(Self::X402EvmEip3009),
            "mpp_tempo_charge" => Ok(Self::MppTempoCharge),
            other => Err(format!("unsupported rail: {other}")),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ChallengeQuote {
    pub rail: RailKind,
    pub chain: String,
    pub asset: [u8; 20],
    pub recipient: [u8; 20],
    pub amount: u64,
    pub fee_bound: u64,
    pub realm: Option<String>,
    pub fee_payer: Option<bool>,
    pub detail: ChallengeDetail,
}

#[derive(Clone, Debug)]
pub enum ChallengeDetail {
    BaseX402(X402Challenge),
    TempoMpp(MppTempoChallenge),
}

#[derive(Clone, Debug)]
pub struct ChallengeParseError {
    pub code: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "rail", rename_all = "snake_case")]
pub enum AuthDraft {
    #[serde(rename = "x402_evm_eip3009")]
    BaseX402 {
        chain_id: u64,
        asset: String,
        eip712_name: String,
        eip712_version: String,
        accepted_raw_json: String,
        resource_raw_json: Option<String>,
        from: String,
        to: String,
        amount: u64,
        valid_after: u64,
        valid_before: u64,
        nonce_hex: String,
    },
    #[serde(rename = "mpp_tempo_charge")]
    TempoMpp {
        chain_id: u64,
        currency: String,
        from: String,
        to: String,
        amount: u64,
        fee_bound: u64,
        fee_payer: bool,
        gas_limit: u64,
        max_fee_per_gas: u64,
        nonce_48: u64,
        valid_before: u64,
        memo_hex: String,
        attempt_tag_hex: String,
        challenge_id: String,
        realm: String,
        request_b64: String,
        opaque_b64: Option<String>,
        expires: Option<String>,
        header: Option<String>,
        digest: Option<String>,
        description: Option<String>,
    },
}

impl AuthDraft {
    pub fn auth_id(&self) -> &str {
        match self {
            Self::BaseX402 { nonce_hex, .. } => nonce_hex,
            Self::TempoMpp { memo_hex, .. } => memo_hex,
        }
    }

    pub fn valid_after_unix(&self) -> Option<u64> {
        match self {
            Self::BaseX402 { valid_after, .. } => Some(*valid_after),
            Self::TempoMpp { .. } => None,
        }
    }

    pub fn valid_before_unix(&self) -> u64 {
        match self {
            Self::BaseX402 { valid_before, .. } => *valid_before,
            Self::TempoMpp { valid_before, .. } => *valid_before,
        }
    }

    pub fn total_debit(&self) -> Result<u64, String> {
        match self {
            Self::BaseX402 { amount, .. } => crate::work::checked_total_debit(*amount, 0),
            Self::TempoMpp {
                amount, fee_bound, ..
            } => crate::work::checked_total_debit(*amount, *fee_bound),
        }
    }

    pub fn sign_header(
        &self,
        sk: &SigningKey,
        payment_header_override: Option<&str>,
    ) -> Result<(String, String), String> {
        match self {
            Self::BaseX402 {
                chain_id,
                asset,
                eip712_name,
                eip712_version,
                accepted_raw_json,
                resource_raw_json,
                from,
                to,
                amount,
                valid_after,
                valid_before,
                nonce_hex,
            } => {
                let asset_b = parse_evm_address_strict_eip55(asset)?;
                let from_b = parse_evm_address_strict_eip55(from)?;
                let to_b = parse_evm_address_strict_eip55(to)?;
                let nonce_b = b32_from_hex(nonce_hex)?;
                let val = build_x402_payment_signature(
                    sk,
                    *chain_id,
                    asset_b,
                    eip712_name,
                    eip712_version,
                    accepted_raw_json,
                    resource_raw_json.as_deref(),
                    from_b,
                    to_b,
                    *amount,
                    *valid_after,
                    *valid_before,
                    nonce_b,
                )?;
                Ok(("payment-signature".to_owned(), val))
            }
            Self::TempoMpp {
                chain_id,
                currency,
                from,
                to,
                amount,
                fee_payer,
                gas_limit,
                max_fee_per_gas,
                nonce_48,
                valid_before,
                memo_hex,
                challenge_id,
                realm,
                request_b64,
                opaque_b64,
                expires,
                header,
                digest,
                description,
                ..
            } => {
                let cur_b = parse_evm_address_strict_eip55(currency)?;
                let from_b = parse_evm_address_strict_eip55(from)?;
                let to_b = parse_evm_address_strict_eip55(to)?;
                let memo_b = b32_from_hex(memo_hex)?;
                let ch = MppTempoChallenge {
                    id: challenge_id.clone(),
                    realm: realm.clone(),
                    method: "tempo".to_owned(),
                    intent: "charge".to_owned(),
                    request_b64: request_b64.clone(),
                    opaque_b64: opaque_b64.clone(),
                    expires: expires.clone(),
                    expires_unix: None,
                    header: header.clone(),
                    digest: digest.clone(),
                    description: description.clone(),
                    amount: *amount,
                    currency: cur_b,
                    recipient: to_b,
                    chain_id: *chain_id,
                    fee_payer: *fee_payer,
                };
                let val = build_mpp_authorization_header(
                    sk,
                    from_b,
                    &ch,
                    memo_b,
                    *nonce_48,
                    *valid_before,
                    *gas_limit,
                    *max_fee_per_gas,
                );
                let hdr_name = match payment_header_override {
                    Some("payment_authorization") => "payment-authorization",
                    _ => "authorization",
                };
                Ok((hdr_name.to_owned(), val))
            }
        }
    }

    pub fn reconcile(
        &self,
        transport: &SharedHttpTransport,
        rpc1: &str,
        rpc2: &str,
    ) -> Result<ReconcileOutcome, String> {
        match self {
            Self::BaseX402 {
                chain_id,
                asset,
                from,
                to,
                amount,
                valid_after,
                valid_before,
                nonce_hex,
                ..
            } => {
                let from_b = parse_evm_address_strict_eip55(from)?;
                let to_b = parse_evm_address_strict_eip55(to)?;
                let nonce_b = b32_from_hex(nonce_hex)?;
                reconcile_base_eip3009(
                    transport,
                    rpc1,
                    rpc2,
                    *chain_id,
                    asset,
                    from_b,
                    to_b,
                    *amount,
                    nonce_b,
                    *valid_after,
                    *valid_before,
                )
            }
            Self::TempoMpp {
                chain_id,
                currency,
                from,
                to,
                amount,
                memo_hex,
                valid_before,
                ..
            } => {
                let from_b = parse_evm_address_strict_eip55(from)?;
                let to_b = parse_evm_address_strict_eip55(to)?;
                let memo_b = b32_from_hex(memo_hex)?;
                reconcile_tempo_memo(
                    transport,
                    rpc1,
                    rpc2,
                    *chain_id,
                    currency,
                    from_b,
                    to_b,
                    *amount,
                    memo_b,
                    *valid_before,
                )
            }
        }
    }
}

pub struct ParseChallengeParams<'a> {
    pub rail: RailKind,
    pub chain: &'a str,
    pub chain_id: u64,
    pub asset: [u8; 20],
    pub recipients: &'a [[u8; 20]],
    pub eip712_name: &'a str,
    pub eip712_version: &'a str,
    pub allow_sender_fee: bool,
    pub tempo_gas_limit: u64,
    pub tempo_max_fee_per_gas: u64,
}

pub fn parse_challenge(
    headers: &[(String, String)],
    p: &ParseChallengeParams<'_>,
) -> Result<ChallengeQuote, ChallengeParseError> {
    match p.rail {
        RailKind::X402EvmEip3009 => {
            let ch = parse_x402_base_challenge(
                headers,
                p.chain,
                p.asset,
                p.recipients,
                p.eip712_name,
                p.eip712_version,
            )
            .map_err(|e| ChallengeParseError {
                code: e.error_code(),
                message: e.message().to_owned(),
            })?;
            Ok(ChallengeQuote {
                rail: RailKind::X402EvmEip3009,
                chain: p.chain.to_owned(),
                asset: ch.asset,
                recipient: ch.pay_to,
                amount: ch.amount,
                fee_bound: 0,
                realm: None,
                fee_payer: None,
                detail: ChallengeDetail::BaseX402(ch),
            })
        }
        RailKind::MppTempoCharge => {
            let ch = parse_mpp_tempo_challenge(
                headers,
                p.chain_id,
                p.asset,
                p.recipients,
                p.allow_sender_fee,
            )
            .map_err(|e| ChallengeParseError {
                code: e.error_code(),
                message: e.message().to_owned(),
            })?;
            let fee_bound = if ch.fee_payer {
                0
            } else {
                tempo_worst_case_fee_atomic(p.tempo_gas_limit, p.tempo_max_fee_per_gas).ok_or_else(
                    || ChallengeParseError {
                        code: "fee_limit_exceeded",
                        message: "Tempo worst-case sender fee overflows ledger bounds".into(),
                    },
                )?
            };
            Ok(ChallengeQuote {
                rail: RailKind::MppTempoCharge,
                chain: p.chain.to_owned(),
                asset: ch.currency,
                recipient: ch.recipient,
                amount: ch.amount,
                fee_bound,
                realm: Some(ch.realm.clone()),
                fee_payer: Some(ch.fee_payer),
                detail: ChallengeDetail::TempoMpp(ch),
            })
        }
    }
}

pub fn validate_challenge_timing(
    quote: &ChallengeQuote,
    now_unix: u64,
    max_auth_ttl_secs: u64,
) -> Result<u64, ChallengeParseError> {
    match &quote.detail {
        ChallengeDetail::BaseX402(ch) => {
            let ttl = ch.max_timeout_secs.min(max_auth_ttl_secs);
            if ttl == 0 {
                return Err(ChallengeParseError {
                    code: "challenge_invalid",
                    message: "effective authorization TTL is zero".into(),
                });
            }
            Ok(now_unix.saturating_add(ttl))
        }
        ChallengeDetail::TempoMpp(ch) => {
            compute_tempo_valid_before(now_unix, max_auth_ttl_secs, ch.fee_payer, ch.expires_unix)
                .map_err(|m| ChallengeParseError {
                    code: "challenge_invalid",
                    message: m,
                })
        }
    }
}

pub fn build_auth_draft(
    quote: &ChallengeQuote,
    payer: [u8; 20],
    chain_id: u64,
    now_unix: u64,
    max_auth_ttl_secs: u64,
    tempo_gas_limit: u64,
    tempo_max_fee_per_gas: u64,
) -> Result<AuthDraft, ChallengeParseError> {
    let valid_before = validate_challenge_timing(quote, now_unix, max_auth_ttl_secs)?;
    match &quote.detail {
        ChallengeDetail::BaseX402(ch) => {
            let valid_after = now_unix.saturating_sub(30);
            let nonce = csprng_bytes::<32>().map_err(|m| ChallengeParseError {
                code: "challenge_invalid",
                message: m,
            })?;
            Ok(AuthDraft::BaseX402 {
                chain_id,
                asset: to_eip55(ch.asset),
                eip712_name: ch.eip712_name.clone(),
                eip712_version: ch.eip712_version.clone(),
                accepted_raw_json: ch.accepted_raw_json.clone(),
                resource_raw_json: ch.resource_raw_json.clone(),
                from: to_eip55(payer),
                to: to_eip55(ch.pay_to),
                amount: ch.amount,
                valid_after,
                valid_before,
                nonce_hex: hex_encode(&nonce),
            })
        }
        ChallengeDetail::TempoMpp(ch) => {
            let attempt_tag = csprng_bytes::<10>().map_err(|m| ChallengeParseError {
                code: "challenge_invalid",
                message: m,
            })?;
            let nonce_bytes = csprng_bytes::<8>().map_err(|m| ChallengeParseError {
                code: "challenge_invalid",
                message: m,
            })?;
            let nonce_48 =
                crate::rail::crypto::mask_tempo_expiring_nonce(u64::from_be_bytes(nonce_bytes));
            let memo = encode_mpp_memo(&ch.realm, attempt_tag, &ch.id);
            Ok(AuthDraft::TempoMpp {
                chain_id,
                currency: to_eip55(ch.currency),
                from: to_eip55(payer),
                to: to_eip55(ch.recipient),
                amount: ch.amount,
                fee_bound: quote.fee_bound,
                fee_payer: ch.fee_payer,
                gas_limit: tempo_gas_limit,
                max_fee_per_gas: tempo_max_fee_per_gas,
                nonce_48,
                valid_before,
                memo_hex: hex_encode(&memo),
                attempt_tag_hex: hex_encode(&attempt_tag),
                challenge_id: ch.id.clone(),
                realm: ch.realm.clone(),
                request_b64: ch.request_b64.clone(),
                opaque_b64: ch.opaque_b64.clone(),
                expires: ch.expires.clone(),
                header: ch.header.clone(),
                digest: ch.digest.clone(),
                description: ch.description.clone(),
            })
        }
    }
}

pub fn parse_merchant_receipt(
    rail: RailKind,
    headers: &[(String, String)],
    guard: Option<SecretGuard<'_>>,
) -> Option<Value> {
    match rail {
        RailKind::X402EvmEip3009 => parse_x402_merchant_receipt(headers, guard),
        RailKind::MppTempoCharge => parse_mpp_merchant_receipt(headers, guard),
    }
}

pub fn inspect_unverified_402_challenges(headers: &[(String, String)]) -> Vec<Value> {
    let mut out = inspect_x402_unverified_challenges(headers);
    out.extend(inspect_mpp_unverified_challenges(headers));
    out.truncate(8);
    out
}

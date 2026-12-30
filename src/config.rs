#![forbid(unsafe_code)]

use crate::ip_guard::{DestinationPolicy, parse_destination_policy, parse_loopback_socket_addr};
use crate::json_strict::{canonical_json, decode_strict_object, sha256_hex_parts};
use crate::os::{
    euid, fchmod_fd, fill_entropy, open_dir_nofollow, openat_create_new,
    openat_nofollow_rdonly_nonblock, unlink_in_dir,
};
use crate::rail::RailKind;
use crate::rail::crypto::{
    BASE_USDC_ADDRESS, TEMPO_OUSD_ADDRESS, TEMPO_USDCE_ADDRESS, hex_decode, parse_atomic_amount,
    parse_evm_address_strict_eip55, pubkey_to_eth_addr, to_eip55,
};
use crate::selector::{
    is_credential_shaped_header_name, parse_structured_param_name, validate_path_placeholder_name,
};
use crate::transport::StaticHeaderSecret;
use k256::ecdsa::SigningKey;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use ureq::http::header::HeaderName;
use zeroize::Zeroizing;

pub const MAX_WORK_KEY_BYTES: usize = 256;
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
pub const MAX_KEY_FILE_BYTES: usize = 4096;
pub const MIN_SECRET_LEN: usize = 4;
pub const MAX_REASON_BYTES: usize = 512;
pub const MAX_EXECUTION_ID_BYTES: usize = 512;

pub const DEFAULT_MAX_UNRESOLVED_ATTEMPTS: u32 = 5;
pub const DEFAULT_MAX_ATTEMPTS_PER_WORK: u32 = 8;
pub const DEFAULT_MAX_REVISIONS_PER_WORK: u32 = 3;
pub const DEFAULT_MAX_LOCAL_ABORTS_PER_REVISION: u32 = 3;
pub const DEFAULT_MAX_WORK_KEYS: u64 = 100_000;
pub const DEFAULT_MAX_CONNECTIONS: usize = 32;
pub const DEFAULT_MIN_SPACING_MS: u64 = 0;
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_FRAME_BYTES: usize = 262_144;
pub const DEFAULT_LOOKUP_MAX_LOOKUPS: u32 = 3;
pub const DEFAULT_FREE_DISK_RESERVE_MB: u64 = 32;
pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 3600;
pub const DEFAULT_BASE_MAX_AUTH_TTL_SECS: u64 = 60;
pub const DEFAULT_TEMPO_MAX_AUTH_TTL_SECS: u64 = 25;
pub const DEFAULT_TEMPO_GAS_LIMIT: u64 = 120_000;
pub const DEFAULT_TEMPO_MAX_FEE_PER_GAS: u64 = 0x55d4_a800;

pub const RFC3986_UNRESERVED_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub field: String,
    pub reason: String,
    pub message: String,
}

impl ConfigError {
    pub fn new(
        field: impl Into<String>,
        reason: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            field: field.into(),
            reason: reason.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTargetConfig {
    authority: RawAuthoritySection,
    #[serde(default)]
    allowance: RawAllowanceSection,
    routes: BTreeMap<String, RawRouteSection>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuthoritySection {
    origin: String,
    rail: String,
    chain: String,
    asset: String,
    signing_key_file: Option<String>,
    systemd_credential: Option<String>,
    rpc_urls: Vec<String>,
    operator_uid: Option<u32>,
    credential_file: Option<String>,
    credential_header: Option<String>,
    payment_header: Option<String>,
    #[serde(default)]
    allow_sender_fee: bool,
    tempo_gas_limit: Option<u64>,
    tempo_max_fee_per_gas: Option<u64>,
    eip712_name: Option<String>,
    eip712_version: Option<String>,
    loopback_relay: Option<String>,
    #[serde(default)]
    limits: RawLimitsSection,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimitsSection {
    max_unresolved_attempts: Option<u32>,
    max_attempts_per_work: Option<u32>,
    max_revisions_per_work: Option<u32>,
    max_local_aborts_per_revision: Option<u32>,
    max_work_keys: Option<u64>,
    max_connections: Option<usize>,
    min_spacing_ms: Option<u64>,
    request_timeout_ms: Option<u64>,
    max_frame_bytes: Option<usize>,
    lookup_max_lookups: Option<u32>,
    free_disk_reserve_mb: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllowanceSection {
    admissions: Option<RawAdmissionsAllowance>,
    sum: Option<RawSumAllowance>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAdmissionsAllowance {
    limit: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSumAllowance {
    limit: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRouteSection {
    method: String,
    path: String,
    #[serde(default)]
    unpaid_challenge_safe: bool,
    max_amount: String,
    recipients: Vec<String>,
    max_auth_ttl_secs: Option<u64>,
    success_statuses: Option<Vec<u16>>,
    response: Option<String>,
    #[serde(default)]
    query_allowed: Vec<String>,
    body_allowed: Option<Vec<String>>,
    static_body: Option<BTreeMap<String, toml::Value>>,
    idempotency_header: Option<String>,
    approval: Option<RawApprovalSection>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApprovalSection {
    above: Option<String>,
    ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LimitsConfig {
    pub max_unresolved_attempts: u32,
    pub max_attempts_per_work: u32,
    pub max_revisions_per_work: u32,
    pub max_local_aborts_per_revision: u32,
    pub max_work_keys: u64,
    pub max_connections: usize,
    pub min_spacing_ms: u64,
    pub request_timeout_ms: u64,
    pub max_frame_bytes: usize,
    pub lookup_max_lookups: u32,
    pub free_disk_reserve_mb: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AllowanceConfig {
    pub max_admissions: Option<u64>,
    pub max_sum_atomic: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalConfig {
    pub above_atomic: u64,
    pub ttl_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseFormat {
    Json,
    Raw,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteConfig {
    pub name: String,
    pub method: String,
    pub path: String,
    pub path_placeholders: Vec<String>,
    pub unpaid_challenge_safe: bool,
    pub max_amount: u64,
    pub recipients: Vec<String>,
    #[serde(skip)]
    pub recipient_bytes: Vec<[u8; 20]>,
    pub max_auth_ttl_secs: u64,
    pub success_statuses: Vec<u16>,
    pub response: ResponseFormat,
    pub query_allowed: Vec<String>,
    pub body_allowed: Option<Vec<String>>,
    pub static_body: Option<Map<String, Value>>,
    pub idempotency_header: Option<String>,
    pub approval: Option<ApprovalConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorityConfig {
    pub origin: String,
    pub rail: RailKind,
    pub chain: String,
    pub chain_id: u64,
    pub asset: String,
    #[serde(skip)]
    pub asset_bytes: [u8; 20],
    pub signing_key_file: Option<String>,
    pub systemd_credential: Option<String>,
    pub rpc_urls: Vec<String>,
    pub operator_uid: Option<u32>,
    pub credential_file: Option<String>,
    pub credential_header: Option<String>,
    pub payment_header: Option<String>,
    pub allow_sender_fee: bool,
    pub tempo_gas_limit: u64,
    pub tempo_max_fee_per_gas: u64,
    pub eip712_name: String,
    pub eip712_version: String,
    pub loopback_relay: Option<String>,
    pub limits: LimitsConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TargetConfig {
    pub authority: AuthorityConfig,
    pub allowance: AllowanceConfig,
    pub routes: BTreeMap<String, RouteConfig>,
}

fn validate_relative_filename(field: &str, raw: &str) -> Result<String, ConfigError> {
    if raw.is_empty()
        || raw.len() > 128
        || raw.contains('/')
        || raw.contains('\\')
        || raw == "."
        || raw == ".."
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ConfigError::new(
            field,
            "invalid_filename",
            "must be a simple relative filename inside the authority root",
        ));
    }
    Ok(raw.to_owned())
}

fn validate_uri_host_and_port(
    auth: &ureq::http::uri::Authority,
    field: &'static str,
    code: &'static str,
) -> Result<String, ConfigError> {
    if auth.as_str().contains('@') {
        return Err(ConfigError::new(
            field,
            code,
            "URI authority must not contain userinfo",
        ));
    }
    let raw = auth.as_str();
    let (host_lower, tail) = if let Some(rest) = raw.strip_prefix('[') {
        let Some((v6_inner, after_bracket)) = rest.split_once(']') else {
            return Err(ConfigError::new(
                field,
                code,
                "malformed IPv6 host authority",
            ));
        };
        let Ok(v6) = v6_inner.parse::<std::net::Ipv6Addr>() else {
            return Err(ConfigError::new(
                field,
                code,
                "malformed bracketed IPv6 literal in URI host",
            ));
        };
        (format!("[{v6}]"), after_bracket)
    } else {
        let host = auth.host();
        if host.is_empty() || host.ends_with('.') {
            return Err(ConfigError::new(
                field,
                code,
                "URI host must be non-empty and must not have a trailing dot",
            ));
        }
        let tail = raw.find(':').map_or("", |idx| &raw[idx..]);
        (host.to_ascii_lowercase(), tail)
    };
    if let Some(port_s) = tail.strip_prefix(':') {
        if port_s.is_empty()
            || !port_s.bytes().all(|b| b.is_ascii_digit())
            || auth.port_u16().is_none_or(|p| p == 0)
        {
            return Err(ConfigError::new(
                field,
                code,
                "URI port must be a valid integer in 1..=65535",
            ));
        }
    } else if !tail.is_empty() {
        return Err(ConfigError::new(field, code, "malformed URI authority"));
    }
    Ok(host_lower)
}

fn validate_origin(raw: &str, has_loopback_relay: bool) -> Result<String, ConfigError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.contains('#')
        || trimmed.contains('?')
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ConfigError::new(
            "authority.origin",
            "invalid_origin",
            "origin must be scheme://host[:port] with no path, query, fragment, or control characters",
        ));
    }
    let uri: ureq::http::Uri = trimmed.parse().map_err(|_| {
        ConfigError::new("authority.origin", "invalid_origin", "malformed origin URI")
    })?;
    let ok_scheme = match uri.scheme_str() {
        Some(s) if s.eq_ignore_ascii_case("https") => true,
        Some(s) if s.eq_ignore_ascii_case("http") => has_loopback_relay,
        _ => false,
    };
    if !ok_scheme {
        return Err(ConfigError::new(
            "authority.origin",
            "invalid_origin",
            "origin must use https:// (http:// permitted only with loopback_relay)",
        ));
    }
    let auth = uri.authority().ok_or_else(|| {
        ConfigError::new("authority.origin", "invalid_origin", "origin missing host")
    })?;
    let _ = validate_uri_host_and_port(auth, "authority.origin", "invalid_origin")?;
    if uri.path_and_query().is_some_and(|pq| pq.as_str() != "/") {
        return Err(ConfigError::new(
            "authority.origin",
            "invalid_origin",
            "origin must be scheme://host[:port] with no path, query, or fragment",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_and_extract_rpc_host(
    url: &str,
    has_loopback_relay: bool,
) -> Result<String, ConfigError> {
    if url.contains('#') || url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(ConfigError::new(
            "authority.rpc_urls",
            "invalid_rpc_url",
            "RPC URL must not contain fragments, whitespace, or control characters",
        ));
    }
    let uri: ureq::http::Uri = url.parse().map_err(|_| {
        ConfigError::new("authority.rpc_urls", "invalid_rpc_url", "malformed RPC URL")
    })?;
    match uri.scheme_str() {
        Some(s) if s.eq_ignore_ascii_case("https") => {}
        Some(s) if s.eq_ignore_ascii_case("http") && has_loopback_relay => {
            parse_loopback_socket_addr(url)
                .map_err(|m| ConfigError::new("authority.rpc_urls", "invalid_rpc_url", m))?;
        }
        _ => {
            return Err(ConfigError::new(
                "authority.rpc_urls",
                "invalid_rpc_url",
                if has_loopback_relay {
                    "RPC URL must use https:// (or loopback http:// under loopback_relay)"
                } else {
                    "RPC URLs must use https://"
                },
            ));
        }
    }
    let auth = uri.authority().ok_or_else(|| {
        ConfigError::new("authority.rpc_urls", "invalid_rpc_url", "missing RPC host")
    })?;
    validate_uri_host_and_port(auth, "authority.rpc_urls", "invalid_rpc_url")
}

fn parse_path_template(field: &str, path: &str) -> Result<Vec<String>, ConfigError> {
    if !path.starts_with('/') || path.contains('?') || path.contains('#') {
        return Err(ConfigError::new(
            field,
            "invalid_path",
            "route path must start with '/' and omit query/fragment",
        ));
    }
    if path.contains("..") || path.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(ConfigError::new(
            field,
            "invalid_path",
            "route path contains forbidden traversal or control characters",
        ));
    }
    let mut placeholders = Vec::new();
    let mut seen = BTreeSet::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            return Err(ConfigError::new(
                field,
                "invalid_path",
                "unclosed '{' placeholder in route path",
            ));
        };
        let name = &after_open[..close];
        validate_path_placeholder_name(name)
            .map_err(|m| ConfigError::new(field, "invalid_path_placeholder", m))?;
        if !seen.insert(name.to_owned()) {
            return Err(ConfigError::new(
                field,
                "duplicate_path_placeholder",
                format!("duplicate path placeholder '{name}'"),
            ));
        }
        placeholders.push(name.to_owned());
        rest = &after_open[close + 1..];
    }
    if rest.contains('}') {
        return Err(ConfigError::new(
            field,
            "invalid_path",
            "unmatched '}' in route path",
        ));
    }
    Ok(placeholders)
}

fn toml_to_json_value(field: &str, v: &toml::Value) -> Result<Value, ConfigError> {
    match v {
        toml::Value::String(s) => Ok(Value::String(s.clone())),
        toml::Value::Integer(i) => Ok(Value::from(*i)),
        toml::Value::Boolean(b) => Ok(Value::Bool(*b)),
        toml::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(toml_to_json_value(field, item)?);
            }
            Ok(Value::Array(out))
        }
        toml::Value::Table(tbl) => {
            let mut out = Map::new();
            for (k, val) in tbl {
                out.insert(k.clone(), toml_to_json_value(field, val)?);
            }
            Ok(Value::Object(out))
        }
        toml::Value::Float(_) | toml::Value::Datetime(_) => Err(ConfigError::new(
            field,
            "unsupported_static_body_type",
            "static_body forbids floating-point and TOML datetime values",
        )),
    }
}

fn parse_chain_for_rail(rail: RailKind, chain: &str) -> Result<u64, ConfigError> {
    match (rail, chain) {
        (RailKind::X402EvmEip3009, "eip155:8453") => Ok(8453),
        (RailKind::MppTempoCharge, "eip155:4217") => Ok(4217),
        _ => Err(ConfigError::new(
            "authority.chain",
            "rail_chain_mismatch",
            format!(
                "rail '{}' does not support chain '{}' in v0.1.0",
                rail.as_str(),
                chain
            ),
        )),
    }
}

fn validate_asset_for_rail(rail: RailKind, asset: &str) -> Result<[u8; 20], ConfigError> {
    let bytes = parse_evm_address_strict_eip55(asset)
        .map_err(|m| ConfigError::new("authority.asset", "invalid_asset", m))?;
    match rail {
        RailKind::X402EvmEip3009 => {
            let base_usdc = parse_evm_address_strict_eip55(BASE_USDC_ADDRESS).unwrap();
            if bytes != base_usdc {
                return Err(ConfigError::new(
                    "authority.asset",
                    "unsupported_asset",
                    format!("Base x402 v0.1.0 requires native Base USDC ({BASE_USDC_ADDRESS})"),
                ));
            }
        }
        RailKind::MppTempoCharge => {
            let usdce = parse_evm_address_strict_eip55(TEMPO_USDCE_ADDRESS).unwrap();
            let ousd = parse_evm_address_strict_eip55(TEMPO_OUSD_ADDRESS).unwrap();
            if bytes != usdce && bytes != ousd {
                return Err(ConfigError::new(
                    "authority.asset",
                    "unsupported_asset",
                    format!(
                        "Tempo MPP v0.1.0 requires USDC.e ({TEMPO_USDCE_ADDRESS}) or OUSD ({TEMPO_OUSD_ADDRESS})"
                    ),
                ));
            }
        }
    }
    Ok(bytes)
}

impl TargetConfig {
    pub fn parse_str(raw: &str) -> Result<Self, ConfigError> {
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::new(
                "target.toml",
                "config_too_large",
                format!("target.toml exceeds {MAX_CONFIG_BYTES} bytes"),
            ));
        }
        let parsed: RawTargetConfig = toml::from_str(raw)
            .map_err(|e| ConfigError::new("target.toml", "toml_parse_error", e.to_string()))?;
        let auth = parsed.authority;
        let rail = RailKind::parse(&auth.rail)
            .map_err(|m| ConfigError::new("authority.rail", "unsupported_rail", m))?;
        let chain_id = parse_chain_for_rail(rail, &auth.chain)?;
        let asset_bytes = validate_asset_for_rail(rail, &auth.asset)?;
        let asset = to_eip55(asset_bytes);

        if let Some(ref relay) = auth.loopback_relay {
            parse_destination_policy(Some(relay)).map_err(|m| {
                ConfigError::new("authority.loopback_relay", "invalid_loopback_relay", m)
            })?;
        }
        let origin = validate_origin(&auth.origin, auth.loopback_relay.is_some())?;

        if auth.signing_key_file.is_some() == auth.systemd_credential.is_some() {
            return Err(ConfigError::new(
                "authority.signing_key_file",
                "signing_key_source_invalid",
                "declare exactly one of authority.signing_key_file or authority.systemd_credential",
            ));
        }
        let signing_key_file = match auth.signing_key_file {
            Some(f) => Some(validate_relative_filename(
                "authority.signing_key_file",
                &f,
            )?),
            None => None,
        };
        let systemd_credential = match auth.systemd_credential {
            Some(s) => Some(validate_relative_filename(
                "authority.systemd_credential",
                &s,
            )?),
            None => None,
        };

        if auth.rpc_urls.len() != 2 {
            return Err(ConfigError::new(
                "authority.rpc_urls",
                "invalid_rpc_url_count",
                "authority.rpc_urls must declare exactly 2 distinct RPC URLs for 2-RPC finalized quorum",
            ));
        }
        let mut seen_urls = BTreeSet::new();
        let mut seen_hosts = BTreeSet::new();
        let mut clean_rpcs = Vec::with_capacity(2);
        for url in &auth.rpc_urls {
            let u = url.trim().to_owned();
            let host = validate_and_extract_rpc_host(&u, auth.loopback_relay.is_some())?;
            if !seen_urls.insert(u.clone()) {
                return Err(ConfigError::new(
                    "authority.rpc_urls",
                    "duplicate_rpc_url",
                    "duplicate URL in authority.rpc_urls",
                ));
            }
            if auth.loopback_relay.is_none() && !seen_hosts.insert(host) {
                return Err(ConfigError::new(
                    "authority.rpc_urls",
                    "duplicate_rpc_host",
                    "production authority.rpc_urls must use distinct hostnames",
                ));
            }
            clean_rpcs.push(u);
        }

        let credential_file = match auth.credential_file {
            Some(f) => Some(validate_relative_filename("authority.credential_file", &f)?),
            None => None,
        };
        if let (Some(skf), Some(cf)) = (&signing_key_file, &credential_file)
            && skf == cf
        {
            return Err(ConfigError::new(
                "authority.credential_file",
                "coincident_key_and_credential",
                "authority.credential_file must not reference the same file as authority.signing_key_file",
            ));
        }
        let credential_header = match (&credential_file, auth.credential_header) {
            (Some(_), Some(h)) => {
                if h != "x_api_key" {
                    return Err(ConfigError::new(
                        "authority.credential_header",
                        "unsupported_credential_header",
                        "v0.1.0 only supports credential_header = \"x_api_key\"",
                    ));
                }
                Some(h)
            }
            (Some(_), None) => Some("x_api_key".to_owned()),
            (None, Some(_)) => {
                return Err(ConfigError::new(
                    "authority.credential_header",
                    "credential_header_without_file",
                    "credential_header requires authority.credential_file",
                ));
            }
            (None, None) => None,
        };
        let payment_header = match auth.payment_header {
            None => None,
            Some(h) if matches!(h.as_str(), "authorization" | "payment_authorization") => {
                if rail != RailKind::MppTempoCharge {
                    return Err(ConfigError::new(
                        "authority.payment_header",
                        "invalid_payment_header",
                        "payment_header override is only valid for mpp_tempo_charge",
                    ));
                }
                Some(h)
            }
            Some(_) => {
                return Err(ConfigError::new(
                    "authority.payment_header",
                    "invalid_payment_header",
                    "payment_header must be \"authorization\" or \"payment_authorization\"",
                ));
            }
        };

        if auth.allow_sender_fee && rail != RailKind::MppTempoCharge {
            return Err(ConfigError::new(
                "authority.allow_sender_fee",
                "invalid_rail_option",
                "allow_sender_fee is only valid for mpp_tempo_charge",
            ));
        }
        let tempo_gas_limit = auth.tempo_gas_limit.unwrap_or(DEFAULT_TEMPO_GAS_LIMIT);
        if !(50_000..=2_000_000).contains(&tempo_gas_limit) {
            return Err(ConfigError::new(
                "authority.tempo_gas_limit",
                "limit_out_of_bounds",
                "tempo_gas_limit must be in 50000..=2000000",
            ));
        }
        let tempo_max_fee_per_gas = auth
            .tempo_max_fee_per_gas
            .unwrap_or(DEFAULT_TEMPO_MAX_FEE_PER_GAS);
        if !(1..=100_000_000_000).contains(&tempo_max_fee_per_gas) {
            return Err(ConfigError::new(
                "authority.tempo_max_fee_per_gas",
                "limit_out_of_bounds",
                "tempo_max_fee_per_gas must be in 1..=100000000000",
            ));
        }

        let eip712_name = auth.eip712_name.unwrap_or_else(|| "USD Coin".to_owned());
        let eip712_version = auth.eip712_version.unwrap_or_else(|| "2".to_owned());
        if rail == RailKind::X402EvmEip3009 && (eip712_name != "USD Coin" || eip712_version != "2")
        {
            return Err(ConfigError::new(
                "authority.eip712_name",
                "unpinned_eip712_domain",
                "Base USDC x402 pins eip712_name = \"USD Coin\" and eip712_version = \"2\"",
            ));
        }

        let limits = parse_limits(auth.limits)?;

        let max_admissions = match parsed.allowance.admissions {
            Some(a) => {
                if a.limit == 0 {
                    return Err(ConfigError::new(
                        "allowance.admissions.limit",
                        "invalid_allowance",
                        "allowance.admissions.limit must be >= 1",
                    ));
                }
                Some(a.limit)
            }
            None => None,
        };
        let max_sum_atomic = match parsed.allowance.sum {
            Some(s) => {
                let v = parse_atomic_amount(&s.limit)
                    .map_err(|m| ConfigError::new("allowance.sum.limit", "invalid_allowance", m))?;
                if v == 0 {
                    return Err(ConfigError::new(
                        "allowance.sum.limit",
                        "invalid_allowance",
                        "allowance.sum.limit must be >= 1",
                    ));
                }
                Some(v)
            }
            None => None,
        };

        if parsed.routes.is_empty() {
            return Err(ConfigError::new(
                "routes",
                "empty_routes",
                "at least one route must be configured",
            ));
        }

        let mut routes = BTreeMap::new();
        for (name, r) in parsed.routes {
            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return Err(ConfigError::new(
                    format!("routes.{name}"),
                    "invalid_route_name",
                    "route name must be 1..=64 ASCII alphanumeric, '_', or '-'",
                ));
            }
            let method = r.method.to_ascii_uppercase();
            if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
                return Err(ConfigError::new(
                    format!("routes.{name}.method"),
                    "unsupported_method",
                    "method must be GET, POST, PUT, PATCH, or DELETE",
                ));
            }
            if method != "GET" && !r.unpaid_challenge_safe {
                return Err(ConfigError::new(
                    format!("routes.{name}.unpaid_challenge_safe"),
                    "unpaid_challenge_attestation_required",
                    "non-GET routes must explicitly declare unpaid_challenge_safe = true",
                ));
            }
            let path_placeholders = parse_path_template(&format!("routes.{name}.path"), &r.path)?;
            let max_amount = parse_atomic_amount(&r.max_amount).map_err(|m| {
                ConfigError::new(format!("routes.{name}.max_amount"), "invalid_max_amount", m)
            })?;
            if max_amount == 0 {
                return Err(ConfigError::new(
                    format!("routes.{name}.max_amount"),
                    "invalid_max_amount",
                    "route max_amount must be > 0",
                ));
            }
            if r.recipients.is_empty() {
                return Err(ConfigError::new(
                    format!("routes.{name}.recipients"),
                    "empty_recipients",
                    "routes must pin at least one recipient address",
                ));
            }
            let mut rec_bytes = Vec::with_capacity(r.recipients.len());
            let mut rec_canon = Vec::with_capacity(r.recipients.len());
            let mut rec_seen = BTreeSet::new();
            for rec in &r.recipients {
                let b = parse_evm_address_strict_eip55(rec).map_err(|m| {
                    ConfigError::new(format!("routes.{name}.recipients"), "invalid_recipient", m)
                })?;
                if b == [0u8; 20] {
                    return Err(ConfigError::new(
                        format!("routes.{name}.recipients"),
                        "zero_recipient",
                        "route recipient must not be the zero address",
                    ));
                }
                if !rec_seen.insert(b) {
                    return Err(ConfigError::new(
                        format!("routes.{name}.recipients"),
                        "duplicate_recipient",
                        "duplicate recipient address in route recipients",
                    ));
                }
                rec_bytes.push(b);
                rec_canon.push(to_eip55(b));
            }

            let max_auth_ttl_secs = match rail {
                RailKind::X402EvmEip3009 => {
                    let v = r
                        .max_auth_ttl_secs
                        .unwrap_or(DEFAULT_BASE_MAX_AUTH_TTL_SECS);
                    if !(15..=300).contains(&v) {
                        return Err(ConfigError::new(
                            format!("routes.{name}.max_auth_ttl_secs"),
                            "ttl_out_of_bounds",
                            "Base x402 max_auth_ttl_secs must be in 15..=300",
                        ));
                    }
                    v
                }
                RailKind::MppTempoCharge => {
                    let v = r
                        .max_auth_ttl_secs
                        .unwrap_or(DEFAULT_TEMPO_MAX_AUTH_TTL_SECS);
                    if !(20..=300).contains(&v) {
                        return Err(ConfigError::new(
                            format!("routes.{name}.max_auth_ttl_secs"),
                            "ttl_out_of_bounds",
                            "Tempo MPP max_auth_ttl_secs must be in 20..=300",
                        ));
                    }
                    v
                }
            };

            let success_statuses = r.success_statuses.unwrap_or_else(|| vec![200]);
            if success_statuses.is_empty()
                || success_statuses.iter().any(|&s| !(200..=299).contains(&s))
            {
                return Err(ConfigError::new(
                    format!("routes.{name}.success_statuses"),
                    "invalid_success_statuses",
                    "success_statuses must be a non-empty list of 2xx status codes",
                ));
            }

            let response = match r.response.as_deref().unwrap_or("json") {
                "json" => ResponseFormat::Json,
                "raw" => ResponseFormat::Raw,
                other => {
                    return Err(ConfigError::new(
                        format!("routes.{name}.response"),
                        "invalid_response_format",
                        format!("unsupported response format '{other}' (expected json or raw)"),
                    ));
                }
            };

            let mut query_allowed = Vec::new();
            let mut q_seen = BTreeSet::new();
            for q in &r.query_allowed {
                parse_structured_param_name(q).map_err(|m| {
                    ConfigError::new(format!("routes.{name}.query_allowed"), "invalid_query", m)
                })?;
                if !q_seen.insert(q.clone()) {
                    return Err(ConfigError::new(
                        format!("routes.{name}.query_allowed"),
                        "duplicate_query",
                        format!("duplicate query_allowed entry '{q}'"),
                    ));
                }
                query_allowed.push(q.clone());
            }

            let static_body = match r.static_body {
                Some(tbl) => {
                    let mut m = Map::new();
                    for (k, v) in &tbl {
                        m.insert(
                            k.clone(),
                            toml_to_json_value(&format!("routes.{name}.static_body.{k}"), v)?,
                        );
                    }
                    Some(m)
                }
                None => None,
            };

            if let (Some(sb), Some(ba)) = (&static_body, &r.body_allowed) {
                for key in ba {
                    if sb.contains_key(key) {
                        return Err(ConfigError::new(
                            format!("routes.{name}.body_allowed"),
                            "static_body_overlap",
                            format!("body_allowed overlaps protected static_body key '{key}'"),
                        ));
                    }
                }
            }

            let idempotency_header = match r.idempotency_header {
                Some(h) => {
                    let lower = h.to_ascii_lowercase();
                    if lower.is_empty()
                        || HeaderName::from_bytes(lower.as_bytes()).is_err()
                        || is_credential_shaped_header_name(&lower)
                        || matches!(
                            lower.as_str(),
                            "payment-signature"
                                | "payment-authorization"
                                | "payment-required"
                                | "content-type"
                                | "content-length"
                                | "host"
                                | "connection"
                        )
                    {
                        return Err(ConfigError::new(
                            format!("routes.{name}.idempotency_header"),
                            "invalid_idempotency_header",
                            "idempotency_header is invalid or collides with reserved/auth headers",
                        ));
                    }
                    Some(lower)
                }
                None => None,
            };

            let approval = match r.approval {
                Some(ap) => {
                    let above_atomic = match ap.above {
                        Some(s) => parse_atomic_amount(&s).map_err(|m| {
                            ConfigError::new(
                                format!("routes.{name}.approval.above"),
                                "invalid_approval_above",
                                m,
                            )
                        })?,
                        None => 0,
                    };
                    if above_atomic >= max_amount {
                        return Err(ConfigError::new(
                            format!("routes.{name}.approval.above"),
                            "invalid_approval_above",
                            "approval.above must be strictly less than route max_amount",
                        ));
                    }
                    let ttl_secs = ap.ttl_secs.unwrap_or(DEFAULT_APPROVAL_TTL_SECS);
                    if !(60..=86_400).contains(&ttl_secs) {
                        return Err(ConfigError::new(
                            format!("routes.{name}.approval.ttl_secs"),
                            "invalid_approval_ttl",
                            "approval.ttl_secs must be in 60..=86400",
                        ));
                    }
                    Some(ApprovalConfig {
                        above_atomic,
                        ttl_secs,
                    })
                }
                None => None,
            };

            routes.insert(
                name.clone(),
                RouteConfig {
                    name,
                    method,
                    path: r.path,
                    path_placeholders,
                    unpaid_challenge_safe: r.unpaid_challenge_safe,
                    max_amount,
                    recipients: rec_canon,
                    recipient_bytes: rec_bytes,
                    max_auth_ttl_secs,
                    success_statuses,
                    response,
                    query_allowed,
                    body_allowed: r.body_allowed,
                    static_body,
                    idempotency_header,
                    approval,
                },
            );
        }

        Ok(Self {
            authority: AuthorityConfig {
                origin,
                rail,
                chain: auth.chain,
                chain_id,
                asset,
                asset_bytes,
                signing_key_file,
                systemd_credential,
                rpc_urls: clean_rpcs,
                operator_uid: auth.operator_uid,
                credential_file,
                credential_header,
                payment_header,
                allow_sender_fee: auth.allow_sender_fee,
                tempo_gas_limit,
                tempo_max_fee_per_gas,
                eip712_name,
                eip712_version,
                loopback_relay: auth.loopback_relay,
                limits,
            },
            allowance: AllowanceConfig {
                max_admissions,
                max_sum_atomic,
            },
            routes,
        })
    }

    pub fn has_approval_routes(&self) -> bool {
        self.routes.values().any(|r| r.approval.is_some())
    }

    pub fn policy_digest(&self) -> Result<String, String> {
        let val = serde_json::to_value(self).map_err(|e| format!("policy serialize: {e}"))?;
        let canon = canonical_json(&val);
        Ok(sha256_hex_parts(&[
            b"spent-pay.policy.v1\0",
            canon.as_bytes(),
        ]))
    }

    pub fn merchant_destination_policy(&self) -> Result<DestinationPolicy, String> {
        parse_destination_policy(self.authority.loopback_relay.as_deref())
    }

    pub fn rpc_destination_policy(&self) -> Result<DestinationPolicy, String> {
        if self.authority.loopback_relay.is_none() {
            return Ok(DestinationPolicy::DirectPublicHttps);
        }
        let mut addrs = Vec::new();
        for u in &self.authority.rpc_urls {
            let uri: ureq::http::Uri = u.parse().map_err(|_| format!("invalid RPC URL: {u}"))?;
            if uri
                .scheme_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("http"))
            {
                addrs.push(parse_loopback_socket_addr(u)?);
            }
        }
        if addrs.is_empty() {
            Ok(DestinationPolicy::DirectPublicHttps)
        } else {
            Ok(DestinationPolicy::LoopbackAllowlist(addrs))
        }
    }
}

fn parse_limits(raw: RawLimitsSection) -> Result<LimitsConfig, ConfigError> {
    let max_unresolved_attempts = raw
        .max_unresolved_attempts
        .unwrap_or(DEFAULT_MAX_UNRESOLVED_ATTEMPTS);
    if !(1..=100_000).contains(&max_unresolved_attempts) {
        return Err(ConfigError::new(
            "authority.limits.max_unresolved_attempts",
            "limit_out_of_bounds",
            "max_unresolved_attempts must be in 1..=100000",
        ));
    }
    let max_attempts_per_work = raw
        .max_attempts_per_work
        .unwrap_or(DEFAULT_MAX_ATTEMPTS_PER_WORK);
    if !(1..=1_000).contains(&max_attempts_per_work) {
        return Err(ConfigError::new(
            "authority.limits.max_attempts_per_work",
            "limit_out_of_bounds",
            "max_attempts_per_work must be in 1..=1000",
        ));
    }
    let max_revisions_per_work = raw
        .max_revisions_per_work
        .unwrap_or(DEFAULT_MAX_REVISIONS_PER_WORK);
    if !(1..=100).contains(&max_revisions_per_work) {
        return Err(ConfigError::new(
            "authority.limits.max_revisions_per_work",
            "limit_out_of_bounds",
            "max_revisions_per_work must be in 1..=100",
        ));
    }
    let max_local_aborts_per_revision = raw
        .max_local_aborts_per_revision
        .unwrap_or(DEFAULT_MAX_LOCAL_ABORTS_PER_REVISION);
    if !(1..=100).contains(&max_local_aborts_per_revision) {
        return Err(ConfigError::new(
            "authority.limits.max_local_aborts_per_revision",
            "limit_out_of_bounds",
            "max_local_aborts_per_revision must be in 1..=100",
        ));
    }
    let max_work_keys = raw.max_work_keys.unwrap_or(DEFAULT_MAX_WORK_KEYS);
    if max_work_keys < 1 {
        return Err(ConfigError::new(
            "authority.limits.max_work_keys",
            "limit_out_of_bounds",
            "max_work_keys must be >= 1",
        ));
    }
    let max_connections = raw.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS);
    if !(1..=1024).contains(&max_connections) {
        return Err(ConfigError::new(
            "authority.limits.max_connections",
            "limit_out_of_bounds",
            "max_connections must be in 1..=1024",
        ));
    }
    let min_spacing_ms = raw.min_spacing_ms.unwrap_or(DEFAULT_MIN_SPACING_MS);
    if min_spacing_ms > 60_000 {
        return Err(ConfigError::new(
            "authority.limits.min_spacing_ms",
            "limit_out_of_bounds",
            "min_spacing_ms must be in 0..=60000",
        ));
    }
    let request_timeout_ms = raw.request_timeout_ms.unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS);
    if !(1..=120_000).contains(&request_timeout_ms) {
        return Err(ConfigError::new(
            "authority.limits.request_timeout_ms",
            "limit_out_of_bounds",
            "request_timeout_ms must be in 1..=120000",
        ));
    }
    let max_frame_bytes = raw.max_frame_bytes.unwrap_or(DEFAULT_MAX_FRAME_BYTES);
    if !(4096..=1_048_576).contains(&max_frame_bytes) {
        return Err(ConfigError::new(
            "authority.limits.max_frame_bytes",
            "limit_out_of_bounds",
            "max_frame_bytes must be in 4096..=1048576",
        ));
    }
    let lookup_max_lookups = raw.lookup_max_lookups.unwrap_or(DEFAULT_LOOKUP_MAX_LOOKUPS);
    if !(1..=10).contains(&lookup_max_lookups) {
        return Err(ConfigError::new(
            "authority.limits.lookup_max_lookups",
            "limit_out_of_bounds",
            "lookup_max_lookups must be in 1..=10",
        ));
    }
    let free_disk_reserve_mb = raw
        .free_disk_reserve_mb
        .unwrap_or(DEFAULT_FREE_DISK_RESERVE_MB);

    Ok(LimitsConfig {
        max_unresolved_attempts,
        max_attempts_per_work,
        max_revisions_per_work,
        max_local_aborts_per_revision,
        max_work_keys,
        max_connections,
        min_spacing_ms,
        request_timeout_ms,
        max_frame_bytes,
        lookup_max_lookups,
        free_disk_reserve_mb,
    })
}

pub fn read_target_config_from_dir(root_dir: &File) -> Result<TargetConfig, ConfigError> {
    let file = openat_nofollow_rdonly_nonblock(root_dir, OsStr::new("target.toml"))
        .map_err(|e| ConfigError::new("target.toml", "config_unreadable", e.to_string()))?;
    let meta = file
        .metadata()
        .map_err(|e| ConfigError::new("target.toml", "config_unreadable", e.to_string()))?;
    let perm = meta.mode() & 0o7777;
    if !meta.is_file()
        || meta.uid() != euid()
        || meta.nlink() != 1
        || !matches!(perm, 0o400 | 0o600)
    {
        return Err(ConfigError::new(
            "target.toml",
            "insecure_config_permissions",
            "target.toml must be a regular controller-owned file (nlink=1) with mode 0600 or 0400",
        ));
    }
    let mut raw = Vec::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| ConfigError::new("target.toml", "config_unreadable", e.to_string()))?;
    if raw.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::new(
            "target.toml",
            "config_too_large",
            format!("target.toml exceeds {MAX_CONFIG_BYTES} bytes"),
        ));
    }
    let text = String::from_utf8(raw).map_err(|_| {
        ConfigError::new("target.toml", "invalid_utf8", "target.toml must be UTF-8")
    })?;
    TargetConfig::parse_str(&text)
}

pub struct LoadedSigner {
    signing_key: SigningKey,
    pub payer_address: [u8; 20],
    pub payer_eip55: String,
    pub key_fingerprint: String,
}

impl std::fmt::Debug for LoadedSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedSigner")
            .field("payer_eip55", &self.payer_eip55)
            .field("key_fingerprint", &self.key_fingerprint)
            .finish()
    }
}

impl LoadedSigner {
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }
}

fn read_bounded_secret(file: File, label: &str) -> Result<Zeroizing<String>, String> {
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES + 1));
    file.take((MAX_KEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {label}: {e}"))?;
    if buf.len() > MAX_KEY_FILE_BYTES {
        return Err(format!("{label} exceeds {MAX_KEY_FILE_BYTES} bytes"));
    }
    let s = Zeroizing::new(String::from_utf8(std::mem::take(&mut *buf)).map_err(|err| {
        let _ = Zeroizing::new(err.into_bytes());
        format!("{label} must be UTF-8")
    })?);
    Ok(Zeroizing::new(s.trim().to_owned()))
}

fn read_private_secret_file(
    dir: &File,
    name: &str,
    label: &str,
) -> Result<Zeroizing<String>, String> {
    let file = openat_nofollow_rdonly_nonblock(dir, OsStr::new(name))
        .map_err(|e| format!("cannot open {label} '{name}': {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {label} '{name}': {e}"))?;
    let perm = meta.mode() & 0o7777;
    if !meta.is_file()
        || meta.uid() != euid()
        || (perm != 0o400 && perm != 0o600)
        || meta.nlink() != 1
    {
        return Err(format!(
            "{label} '{name}' must be regular, controller-owned, mode 0400/0600, nlink=1"
        ));
    }
    read_bounded_secret(file, label)
}

fn read_systemd_credential_file(cred_name: &str) -> Result<Zeroizing<String>, String> {
    let cred_dir = std::env::var_os("CREDENTIALS_DIRECTORY")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "CREDENTIALS_DIRECTORY not set for systemd_credential".to_owned())?;
    let cred_dir_path = Path::new(&cred_dir);
    if !cred_dir_path.is_absolute() {
        return Err("CREDENTIALS_DIRECTORY must be an absolute path".into());
    }
    let dir_fd = crate::os::open_dir_nofollow(cred_dir_path)
        .map_err(|e| format!("cannot open CREDENTIALS_DIRECTORY: {e}"))?;
    let dir_meta = dir_fd
        .metadata()
        .map_err(|e| format!("cannot stat CREDENTIALS_DIRECTORY: {e}"))?;
    if !dir_meta.is_dir() {
        return Err("CREDENTIALS_DIRECTORY must be a directory".into());
    }
    let dir_perm = dir_meta.mode() & 0o7777;
    let file = openat_nofollow_rdonly_nonblock(&dir_fd, OsStr::new(cred_name))
        .map_err(|e| format!("cannot open systemd_credential '{cred_name}': {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat systemd_credential '{cred_name}': {e}"))?;
    let perm = meta.mode() & 0o7777;
    let cur_uid = euid();
    let custody_ok = if meta.uid() == 0 {
        let dir_ok = dir_meta.uid() == 0
            && dir_meta.gid() == 0
            && (dir_perm == 0o500 || dir_perm == 0o550 || dir_perm == 0o700);
        let file_ok = meta.gid() == 0 && (perm == 0o400 || perm == 0o440);
        dir_ok && file_ok
    } else if meta.uid() == cur_uid {
        let dir_ok = dir_meta.uid() == cur_uid && (dir_perm & 0o7077) == 0;
        let file_ok = perm == 0o400 || perm == 0o600;
        dir_ok && file_ok
    } else {
        false
    };
    if !meta.is_file() || !custody_ok || meta.nlink() != 1 {
        return Err(format!(
            "systemd_credential '{cred_name}' failed regular-file, ownership, or permission checks"
        ));
    }
    read_bounded_secret(file, "systemd_credential")
}

#[derive(Debug, PartialEq, Eq)]
pub struct GeneratedKeyInfo {
    pub path: PathBuf,
    pub payer_address: String,
    pub key_fingerprint: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeygenError {
    InvalidInput(String),
    Operational(String),
}

fn derive_signer_identity(signing_key: &SigningKey) -> ([u8; 20], String, String) {
    let payer_address = pubkey_to_eth_addr(signing_key.verifying_key());
    let payer_eip55 = to_eip55(payer_address);
    let key_fingerprint = sha256_hex_parts(&[b"spent-pay.keyfp.v1\0", &payer_address]);
    (payer_address, payer_eip55, key_fingerprint)
}

fn push_hex_lower(dst: &mut Zeroizing<String>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        dst.push(HEX[(b >> 4) as usize] as char);
        dst.push(HEX[(b & 0x0f) as usize] as char);
    }
}

pub fn generate_signing_key_file(out_path: &Path) -> Result<GeneratedKeyInfo, KeygenError> {
    let raw_os = out_path.as_os_str().as_bytes();
    if raw_os.is_empty() || raw_os.ends_with(b"/") {
        return Err(KeygenError::InvalidInput(
            "--out must specify a file path, not a directory".into(),
        ));
    }
    let raw_tail = match raw_os.iter().rposition(|&b| b == b'/') {
        Some(idx) => &raw_os[idx + 1..],
        None => raw_os,
    };
    if raw_tail.is_empty() || raw_tail == b"." || raw_tail == b".." {
        return Err(KeygenError::InvalidInput(
            "--out must end with a normal file name".into(),
        ));
    }
    let file_name = match out_path.components().next_back() {
        Some(Component::Normal(name)) if name.as_bytes() == raw_tail => name,
        _ => {
            return Err(KeygenError::InvalidInput(
                "--out must end with a normal file name".into(),
            ));
        }
    };
    let parent_raw = match out_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_lstat = std::fs::symlink_metadata(parent_raw).map_err(|e| {
        KeygenError::InvalidInput(format!(
            "cannot stat parent directory '{}': {e}",
            parent_raw.display()
        ))
    })?;
    if parent_lstat.file_type().is_symlink() || !parent_lstat.is_dir() {
        return Err(KeygenError::InvalidInput(format!(
            "parent '{}' must be a real directory, not a symlink",
            parent_raw.display()
        )));
    }
    let canonical_parent = std::fs::canonicalize(parent_raw).map_err(|e| {
        KeygenError::InvalidInput(format!(
            "cannot resolve parent directory '{}': {e}",
            parent_raw.display()
        ))
    })?;
    let parent_fd = open_dir_nofollow(&canonical_parent).map_err(|e| {
        KeygenError::InvalidInput(format!(
            "cannot open parent directory '{}': {e}",
            canonical_parent.display()
        ))
    })?;
    let parent_meta = parent_fd.metadata().map_err(|e| {
        KeygenError::InvalidInput(format!(
            "cannot stat parent directory '{}': {e}",
            canonical_parent.display()
        ))
    })?;
    let parent_mode = parent_meta.mode() & 0o7777;
    if !parent_meta.is_dir()
        || parent_meta.dev() != parent_lstat.dev()
        || parent_meta.ino() != parent_lstat.ino()
        || parent_meta.uid() != euid()
        || !matches!(parent_mode, 0o700 | 0o710 | 0o711)
    {
        return Err(KeygenError::InvalidInput(format!(
            "destination directory '{}' must be owned by current UID with mode 0700, 0710, or 0711",
            canonical_parent.display()
        )));
    }

    let mut raw_key = Zeroizing::new([0u8; 32]);
    let signing_key = {
        let mut found = None;
        for _ in 0..16 {
            fill_entropy(&mut *raw_key)
                .map_err(|e| KeygenError::Operational(format!("failed reading OS entropy: {e}")))?;
            if let Ok(sk) = SigningKey::from_slice(&*raw_key) {
                found = Some(sk);
                break;
            }
        }
        found.ok_or_else(|| {
            KeygenError::Operational("failed generating valid secp256k1 scalar".to_owned())
        })?
    };
    let (_, payer_eip55, key_fingerprint) = derive_signer_identity(&signing_key);

    let mut hex_line = Zeroizing::new(String::with_capacity(67));
    hex_line.push_str("0x");
    push_hex_lower(&mut hex_line, &*raw_key);
    hex_line.push('\n');

    let target_display = canonical_parent.join(file_name);
    let mut file = openat_create_new(&parent_fd, file_name, 0o400).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            KeygenError::InvalidInput(format!(
                "refusing to overwrite existing path '{}'",
                target_display.display()
            ))
        } else {
            KeygenError::Operational(format!(
                "cannot create signing key file '{}': {e}",
                target_display.display()
            ))
        }
    })?;

    let write_res: Result<(), String> = (|| {
        fchmod_fd(&file, 0o400)
            .map_err(|e| format!("cannot set mode 0400 on signing key file: {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat signing key file: {e}"))?;
        if !meta.is_file()
            || meta.uid() != euid()
            || (meta.mode() & 0o7777) != 0o400
            || meta.nlink() != 1
        {
            return Err("created signing key file failed custody checks".into());
        }
        file.write_all(hex_line.as_bytes())
            .map_err(|e| format!("cannot write signing key file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("cannot fsync signing key file: {e}"))?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        return match unlink_in_dir(&parent_fd, file_name) {
            Ok(()) => Err(KeygenError::Operational(err)),
            Err(cleanup_err) => Err(KeygenError::Operational(format!(
                "{err}; additionally failed removing incomplete file '{}': {cleanup_err}",
                target_display.display()
            ))),
        };
    }
    if let Err(e) = parent_fd.sync_all() {
        return Err(KeygenError::Operational(format!(
            "signing key written to '{}', but parent directory durability could not be confirmed ({e}); inspect and back up the key before funding",
            target_display.display()
        )));
    }

    Ok(GeneratedKeyInfo {
        path: target_display,
        payer_address: payer_eip55,
        key_fingerprint,
    })
}

pub fn load_signer(root_dir: &File, cfg: &TargetConfig) -> Result<LoadedSigner, String> {
    let raw_hex = if let Some(ref fname) = cfg.authority.signing_key_file {
        read_private_secret_file(root_dir, fname, "signing_key_file")?
    } else if let Some(ref cred_name) = cfg.authority.systemd_credential {
        read_systemd_credential_file(cred_name)?
    } else {
        return Err("no signing key configured".into());
    };
    let raw_bytes = Zeroizing::new(
        hex_decode(&raw_hex).map_err(|_| "signing key must be 32-byte hex".to_owned())?,
    );
    if raw_bytes.len() != 32 {
        return Err("signing key must be exactly 32 bytes".into());
    }
    let signing_key = SigningKey::from_slice(&raw_bytes)
        .map_err(|_| "signing key is not a valid secp256k1 scalar".to_owned())?;
    let (payer_address, payer_eip55, key_fingerprint) = derive_signer_identity(&signing_key);
    Ok(LoadedSigner {
        signing_key,
        payer_address,
        payer_eip55,
        key_fingerprint,
    })
}

pub fn validate_static_credential_file(
    root_dir: &File,
    cfg: &TargetConfig,
    signer: Option<&LoadedSigner>,
) -> Result<Option<StaticHeaderSecret>, String> {
    let Some(ref fname) = cfg.authority.credential_file else {
        return Ok(None);
    };
    if let Some(ref sk_fname) = cfg.authority.signing_key_file {
        let sk_f = openat_nofollow_rdonly_nonblock(root_dir, OsStr::new(sk_fname))
            .map_err(|e| format!("cannot stat signing_key_file: {e}"))?;
        let cred_f = openat_nofollow_rdonly_nonblock(root_dir, OsStr::new(fname))
            .map_err(|e| format!("cannot stat credential_file: {e}"))?;
        let sk_id = crate::os::fstat_identity(std::os::fd::AsFd::as_fd(&sk_f))
            .map_err(|e| format!("cannot fstat signing_key_file: {e}"))?;
        let cred_id = crate::os::fstat_identity(std::os::fd::AsFd::as_fd(&cred_f))
            .map_err(|e| format!("cannot fstat credential_file: {e}"))?;
        if sk_id == cred_id {
            return Err(
                "credential_file resolves to the same file identity as signing_key_file".into(),
            );
        }
    }
    let secret = read_private_secret_file(root_dir, fname, "credential_file")?;
    if secret.len() < MIN_SECRET_LEN
        || secret
            .bytes()
            .any(|b| !(b == b'\t' || (0x20..=0x7e).contains(&b)))
    {
        return Err(format!(
            "credential_file secret must be at least {MIN_SECRET_LEN} bytes of visible ASCII/HTAB with no control or non-ASCII bytes"
        ));
    }
    if let Some(signer) = signer {
        let sk_bytes = Zeroizing::new(signer.signing_key().to_bytes());
        if let Ok(decoded) = hex_decode(&secret).map(Zeroizing::new)
            && decoded.len() == 32
            && decoded.as_slice() == sk_bytes.as_slice()
        {
            return Err("credential_file must not contain the authority signing key".into());
        }
    }
    let hdr_name = match cfg.authority.credential_header.as_deref() {
        Some("x_api_key") | None => HeaderName::from_static("x-api-key"),
        Some(other) => return Err(format!("unsupported credential_header '{other}'")),
    };
    Ok(Some(StaticHeaderSecret {
        name: hdr_name,
        value: secret,
    }))
}

pub fn load_static_credential(
    root_dir: &File,
    cfg: &TargetConfig,
    signer: &LoadedSigner,
) -> Result<Option<StaticHeaderSecret>, String> {
    validate_static_credential_file(root_dir, cfg, Some(signer))
}

pub fn validate_work_key(work_key: &str) -> Result<(), String> {
    if work_key.is_empty() || work_key.len() > MAX_WORK_KEY_BYTES {
        return Err(format!("work_key must be 1..={MAX_WORK_KEY_BYTES} bytes"));
    }
    if work_key.bytes().any(|b| !(0x21..0x7f).contains(&b)) {
        return Err("work_key must contain only printable non-whitespace ASCII".into());
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ResolvedCallRequest {
    pub route_name: String,
    pub method: String,
    pub resolved_path: String,
    pub raw_body: Option<Vec<u8>>,
    pub idempotency_header: Option<(String, String)>,
    pub canonical_request_json: String,
    pub params_digest: String,
    pub intent_digest: String,
}

pub fn resolve_call_request(
    route: &RouteConfig,
    params_json: &str,
    caller_uid: u32,
) -> Result<ResolvedCallRequest, String> {
    let root_val = decode_strict_object(params_json.as_bytes(), None)
        .map_err(|e| format!("invalid params JSON: {e}"))?;
    let root_obj = root_val
        .as_object()
        .ok_or_else(|| "params JSON must be an object".to_owned())?;

    let mut path_vals = BTreeMap::<String, String>::new();
    if let Some(p_val) = root_obj.get("path") {
        let p_obj = p_val
            .as_object()
            .ok_or_else(|| "params.path must be an object".to_owned())?;
        for (k, v) in p_obj {
            if !route.path_placeholders.contains(k) {
                return Err(format!("undeclared path parameter '{k}'"));
            }
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) if !n.is_f64() => n.to_string(),
                _ => return Err(format!("path parameter '{k}' must be a string or integer")),
            };
            if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains("..") {
                return Err(format!("invalid path parameter value for '{k}'"));
            }
            path_vals.insert(k.clone(), s);
        }
    }
    let mut resolved_path = route.path.clone();
    for ph in &route.path_placeholders {
        let val = path_vals
            .get(ph)
            .ok_or_else(|| format!("missing required path parameter '{ph}'"))?;
        let enc = utf8_percent_encode(val, RFC3986_UNRESERVED_ENCODE_SET).to_string();
        resolved_path = resolved_path.replace(&format!("{{{ph}}}"), &enc);
    }

    let mut query_pairs = Vec::<(String, String)>::new();
    if let Some(q_val) = root_obj.get("query") {
        let q_obj = q_val
            .as_object()
            .ok_or_else(|| "params.query must be an object".to_owned())?;
        for (k, v) in q_obj {
            if !route.query_allowed.contains(k) {
                return Err(format!("undeclared query parameter '{k}'"));
            }
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                _ => return Err(format!("query parameter '{k}' must be a scalar")),
            };
            query_pairs.push((k.clone(), s));
        }
        query_pairs.sort();
    }
    if !query_pairs.is_empty() {
        resolved_path.push('?');
        for (idx, (k, v)) in query_pairs.iter().enumerate() {
            if idx > 0 {
                resolved_path.push('&');
            }
            resolved_path
                .push_str(&utf8_percent_encode(k, RFC3986_UNRESERVED_ENCODE_SET).to_string());
            resolved_path.push('=');
            resolved_path
                .push_str(&utf8_percent_encode(v, RFC3986_UNRESERVED_ENCODE_SET).to_string());
        }
    }

    let idempotency_header = match (&route.idempotency_header, root_obj.get("idempotency_key")) {
        (Some(hdr_name), Some(Value::String(v))) => {
            if v.is_empty() || v.len() > 256 || v.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
                return Err("invalid idempotency_key header value".into());
            }
            Some((hdr_name.clone(), v.clone()))
        }
        (Some(_), Some(_)) => return Err("params.idempotency_key must be a string".into()),
        (None, Some(_)) => {
            return Err("route does not declare idempotency_header".into());
        }
        (_, None) => None,
    };

    for key in root_obj.keys() {
        if !matches!(key.as_str(), "path" | "query" | "body" | "idempotency_key") {
            return Err(format!(
                "unknown top-level params key '{key}' (allowed: path, query, body, idempotency_key)"
            ));
        }
    }

    let raw_body = if route.method == "GET" {
        if root_obj.get("body").is_some_and(|v| !v.is_null()) {
            return Err("GET route forbids request body".into());
        }
        None
    } else {
        let mut merged = Map::new();
        if let Some(body_val) = root_obj.get("body") {
            let body_obj = body_val
                .as_object()
                .ok_or_else(|| "params.body must be a JSON object".to_owned())?;
            if let Some(ref allowed) = route.body_allowed {
                for k in body_obj.keys() {
                    if !allowed.contains(k) {
                        return Err(format!("undeclared body field '{k}'"));
                    }
                }
            }
            for (k, v) in body_obj {
                if route
                    .static_body
                    .as_ref()
                    .is_some_and(|sb| sb.contains_key(k))
                {
                    return Err(format!("cannot override protected static_body field '{k}'"));
                }
                merged.insert(k.clone(), v.clone());
            }
        }
        if let Some(ref sb) = route.static_body {
            for (k, v) in sb {
                merged.insert(k.clone(), v.clone());
            }
        }
        if merged.is_empty() && root_obj.get("body").is_none() && route.static_body.is_none() {
            None
        } else {
            Some(canonical_json(&Value::Object(merged)).into_bytes())
        }
    };

    let body_str = raw_body
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");
    let canon_req = canonical_json(&json!({
        "route": route.name,
        "method": route.method,
        "resolved_path": resolved_path,
        "body": body_str,
        "idempotency_header": idempotency_header,
    }));
    let params_digest = sha256_hex_parts(&[b"spent-pay.params.v1\0", canon_req.as_bytes()]);
    let intent_digest = sha256_hex_parts(&[
        b"spent-pay.intent.v1\0",
        &caller_uid.to_be_bytes(),
        b"\0",
        params_digest.as_bytes(),
    ]);

    Ok(ResolvedCallRequest {
        route_name: route.name.clone(),
        method: route.method.clone(),
        resolved_path,
        raw_body,
        idempotency_header,
        canonical_request_json: canon_req,
        params_digest,
        intent_digest,
    })
}

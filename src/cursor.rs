#![forbid(unsafe_code)]

use crate::json_strict::decode_strict_object;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

pub const CURSOR_VERSION: u8 = 1;
pub const MAX_CURSOR_BYTES: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListCursorKey {
    pub kind_rank: u8,
    pub updated_at_unix: i64,
    pub item_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListCursorPayload {
    pub v: u8,
    pub authority_uuid: String,
    pub mode: String,
    pub viewer_is_admin: bool,
    pub viewer_uid: u32,
    pub route_filter: Option<String>,
    pub since_unix: Option<i64>,
    pub last_key: ListCursorKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListCursorExpected<'a> {
    pub authority_uuid: &'a str,
    pub mode: &'a str,
    pub viewer_is_admin: bool,
    pub viewer_uid: u32,
    pub route_filter: Option<&'a str>,
    pub since_unix: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectCursorPayload {
    pub v: u8,
    pub authority_uuid: String,
    pub viewer_uid: u32,
    pub work_key: String,
    pub work_id: String,
    pub last_evidence_id: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectCursorExpected<'a> {
    pub authority_uuid: &'a str,
    pub viewer_uid: u32,
    pub work_key: &'a str,
    pub work_id: &'a str,
}

pub fn encode_list_cursor(payload: &ListCursorPayload) -> Result<String, String> {
    let raw = serde_json::to_vec(payload).map_err(|e| format!("cursor encode: {e}"))?;
    let encoded = URL_SAFE_NO_PAD.encode(raw);
    if encoded.len() > MAX_CURSOR_BYTES {
        return Err("encoded cursor exceeds maximum size".into());
    }
    Ok(encoded)
}

pub fn decode_list_cursor(
    raw_cursor: &str,
    expected: &ListCursorExpected<'_>,
) -> Result<ListCursorKey, String> {
    if raw_cursor.is_empty() || raw_cursor.len() > MAX_CURSOR_BYTES {
        return Err("invalid cursor length".into());
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(raw_cursor.as_bytes())
        .map_err(|_| "invalid cursor encoding".to_owned())?;
    let val =
        decode_strict_object(&decoded, None).map_err(|_| "invalid cursor payload".to_owned())?;
    let payload: ListCursorPayload =
        serde_json::from_value(val).map_err(|_| "invalid cursor structure".to_owned())?;
    if payload.v != CURSOR_VERSION
        || payload.authority_uuid != expected.authority_uuid
        || payload.mode != expected.mode
        || payload.viewer_is_admin != expected.viewer_is_admin
        || payload.viewer_uid != expected.viewer_uid
        || payload.route_filter.as_deref() != expected.route_filter
        || payload.since_unix != expected.since_unix
        || payload.last_key.kind_rank > 1
        || payload.last_key.item_id.is_empty()
    {
        return Err("cursor does not match active authority, viewer, or filters".into());
    }
    Ok(payload.last_key)
}

pub fn encode_inspect_cursor(payload: &InspectCursorPayload) -> Result<String, String> {
    let raw = serde_json::to_vec(payload).map_err(|e| format!("inspect cursor encode: {e}"))?;
    let encoded = URL_SAFE_NO_PAD.encode(raw);
    if encoded.len() > MAX_CURSOR_BYTES {
        return Err("encoded inspect cursor exceeds maximum size".into());
    }
    Ok(encoded)
}

pub fn decode_inspect_cursor(
    raw_cursor: &str,
    expected: &InspectCursorExpected<'_>,
) -> Result<i64, String> {
    if raw_cursor.is_empty() || raw_cursor.len() > MAX_CURSOR_BYTES {
        return Err("invalid cursor length".into());
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(raw_cursor.as_bytes())
        .map_err(|_| "invalid cursor encoding".to_owned())?;
    let val =
        decode_strict_object(&decoded, None).map_err(|_| "invalid cursor payload".to_owned())?;
    let payload: InspectCursorPayload =
        serde_json::from_value(val).map_err(|_| "invalid cursor structure".to_owned())?;
    if payload.v != CURSOR_VERSION
        || payload.authority_uuid != expected.authority_uuid
        || payload.viewer_uid != expected.viewer_uid
        || payload.work_key != expected.work_key
        || payload.work_id != expected.work_id
        || payload.last_evidence_id < 0
    {
        return Err("cursor does not match active authority, viewer, or work".into());
    }
    Ok(payload.last_evidence_id)
}

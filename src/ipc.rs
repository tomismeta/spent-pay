#![forbid(unsafe_code)]

use crate::json_strict::decode_strict_object;
use crate::os::{peer_credentials, poll_fd_ready};
use crate::work::WorkDisposition;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

const PROTOCOL_MAGIC: &[u8; 4] = b"SPYP";
const PROTOCOL_VERSION: u8 = 1;
pub const CONTRACT_VERSION: u8 = 1;

pub const DEFAULT_IPC_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_WAIT_SECS: u64 = 30;
pub const MAX_WAIT_SECS: u64 = 120;
pub const MIN_LIST_LIMIT: usize = 1;
pub const MAX_LIST_LIMIT: usize = 200;
pub const MAX_IPC_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_PROTOCOL_FRAME_BYTES: usize = MAX_IPC_REQUEST_BYTES;
pub const MAX_IPC_REPLY_BYTES: usize = 1536 * 1024;
pub const REQUEST_MAGIC: [u8; 4] = *b"PYRQ";
pub const REPLY_MAGIC: [u8; 4] = *b"PYRP";
pub const PREFACE_BYTES: usize = 10;
pub const REQUEST_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
pub const UNCERTAIN_DIRECTIVE: &str = "Payment or execution may have occurred. Do not resend, change keys, or switch routes/providers.";

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionCode {
    Ready = 0,
    ConnectionLimit = 1,
    ShuttingDown = 2,
    Unauthorized = 3,
    PeerAuthFailed = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerPreface {
    Ready { max_request_bytes: usize },
    Rejected(AdmissionCode),
}

#[derive(Debug)]
pub enum FrameError {
    Timeout,
    Closed,
    InvalidLength { length: usize, limit: usize },
    ProtocolMismatch,
    UnsupportedProtocolVersion { found: u8, expected: u8 },
    Io(io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("ipc frame deadline exceeded"),
            Self::Closed => f.write_str("ipc connection closed"),
            Self::InvalidLength { length, limit } => {
                write!(f, "ipc frame size {length} out of bounds (1..={limit})")
            }
            Self::ProtocolMismatch => f.write_str("invalid protocol magic"),
            Self::UnsupportedProtocolVersion { found, expected } => {
                write!(
                    f,
                    "unsupported protocol version: expected {expected}, found {found}"
                )
            }
            Self::Io(e) => write!(f, "ipc io error: {e}"),
        }
    }
}

pub fn encode_server_preface(code: AdmissionCode, max_request_bytes: u32) -> [u8; PREFACE_BYTES] {
    let mut out = [0u8; PREFACE_BYTES];
    out[0..4].copy_from_slice(PROTOCOL_MAGIC);
    out[4] = PROTOCOL_VERSION;
    out[5] = code as u8;
    let limit = if code == AdmissionCode::Ready {
        max_request_bytes
    } else {
        0
    };
    out[6..10].copy_from_slice(&limit.to_be_bytes());
    out
}

pub fn decode_server_preface(raw: [u8; PREFACE_BYTES]) -> Result<ServerPreface, FrameError> {
    if raw[0..4] != *PROTOCOL_MAGIC {
        return Err(FrameError::ProtocolMismatch);
    }
    if raw[4] != PROTOCOL_VERSION {
        return Err(FrameError::UnsupportedProtocolVersion {
            found: raw[4],
            expected: PROTOCOL_VERSION,
        });
    }
    let limit = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]) as usize;
    let code = match raw[5] {
        0 => AdmissionCode::Ready,
        1 => AdmissionCode::ConnectionLimit,
        2 => AdmissionCode::ShuttingDown,
        3 => AdmissionCode::Unauthorized,
        4 => AdmissionCode::PeerAuthFailed,
        _ => return Err(FrameError::ProtocolMismatch),
    };
    match code {
        AdmissionCode::Ready => {
            if limit == 0 || limit > MAX_IPC_REQUEST_BYTES {
                return Err(FrameError::ProtocolMismatch);
            }
            Ok(ServerPreface::Ready {
                max_request_bytes: limit,
            })
        }
        other => {
            if limit != 0 {
                return Err(FrameError::ProtocolMismatch);
            }
            Ok(ServerPreface::Rejected(other))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NextAction {
    Done,
    Inspect,
    RetrySameRequest,
    FixInput,
    OperatorRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentListScope {
    Works,
    UnresolvedWorks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminListScope {
    Works,
    UnresolvedWorks,
    PendingApprovals,
    NeedsAction,
}

#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentRequest {
    Capabilities,
    Call {
        route: String,
        work_key: String,
        params_json: String,
        max_amount: Option<String>,
        wait_secs: u64,
    },
    Withdraw {
        work_key: String,
        approval_ref: String,
    },
    InspectWork {
        work_key: String,
    },
    List {
        route: Option<String>,
        since_unix: Option<i64>,
        limit: Option<usize>,
        cursor: Option<String>,
        scope: AgentListScope,
    },
}

#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminRequest {
    Health,
    InspectWork {
        work_key: String,
        cursor: Option<String>,
    },
    InspectApproval {
        approval_ref: String,
    },
    List {
        route: Option<String>,
        since_unix: Option<i64>,
        limit: Option<usize>,
        cursor: Option<String>,
        scope: AdminListScope,
    },
    Approve {
        approval_ref: String,
        confirm: bool,
        wait_secs: u64,
    },
    Deny {
        approval_ref: String,
        reason: String,
    },
    Pause {
        reason: Option<String>,
    },
    Resume,
    ResolveLookup {
        attempt_ref: String,
    },
    ResolveExecuted {
        attempt_ref: String,
        reason: String,
        execution_id: Option<String>,
        confirm: bool,
    },
    ResolveNotExecuted {
        attempt_ref: String,
        reason: String,
        close: bool,
        confirm: bool,
    },
    ResolveClose {
        attempt_ref: String,
        reason: String,
        confirm: bool,
    },
    ResolveReplace {
        attempt_ref: String,
        params_json: String,
        max_amount: Option<String>,
        confirm: bool,
        wait_secs: u64,
    },
}

pub const fn exit_code_for_disposition(disposition: WorkDisposition) -> u8 {
    match disposition {
        WorkDisposition::ExecutionConfirmed
        | WorkDisposition::HttpSuccessValidated
        | WorkDisposition::Eligible => 0,
        WorkDisposition::InFlight => 2,
        WorkDisposition::Closed
        | WorkDisposition::NotExecutedClosed
        | WorkDisposition::BlockedCapacity
        | WorkDisposition::ReplacementRequired
        | WorkDisposition::LocalAbortLimit => 3,
        WorkDisposition::OutcomeUnknown
        | WorkDisposition::PaymentSettledUnfulfilled
        | WorkDisposition::PaymentExpiredUnexecuted
        | WorkDisposition::QuarantinedUnpaidSuccess
        | WorkDisposition::Disputed => 4,
    }
}

pub const fn next_action_for_disposition(disposition: WorkDisposition) -> NextAction {
    match disposition {
        WorkDisposition::ExecutionConfirmed
        | WorkDisposition::HttpSuccessValidated
        | WorkDisposition::Closed
        | WorkDisposition::NotExecutedClosed => NextAction::Done,
        WorkDisposition::InFlight => NextAction::Inspect,
        WorkDisposition::BlockedCapacity
        | WorkDisposition::ReplacementRequired
        | WorkDisposition::LocalAbortLimit
        | WorkDisposition::OutcomeUnknown
        | WorkDisposition::PaymentSettledUnfulfilled
        | WorkDisposition::PaymentExpiredUnexecuted
        | WorkDisposition::QuarantinedUnpaidSuccess
        | WorkDisposition::Disputed => NextAction::OperatorRequired,
        WorkDisposition::Eligible => NextAction::RetrySameRequest,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcError {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcResponse {
    pub contract_version: u8,
    pub exit_code: u8,
    pub next: NextAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

pub fn normalize_traffic_error_code(code: &str) -> &str {
    match code {
        "http_429"
        | "github_primary_rate_limit"
        | "github_secondary_rate_limit"
        | "http_502_retry_after"
        | "http_503_retry_after"
        | "http_504_retry_after"
        | "server_restriction"
        | "traffic_restricted" => "traffic_restricted",
        "circuit_breaker_open"
        | "circuit_breaker_half_open_probe_in_flight"
        | "circuit_breaker_probe_busy" => "circuit_breaker_open",
        "clock_discontinuity_invalid_wall_clock" => "clock_discontinuity",
        other => other,
    }
}

fn append_uncertain_directive(raw_msg: String) -> String {
    if raw_msg.contains(UNCERTAIN_DIRECTIVE) {
        raw_msg
    } else {
        let trimmed = raw_msg.trim_end();
        if trimmed.is_empty() {
            UNCERTAIN_DIRECTIVE.to_owned()
        } else if trimmed.ends_with(['.', '!', '?']) {
            format!("{trimmed} {UNCERTAIN_DIRECTIVE}")
        } else {
            format!("{trimmed}. {UNCERTAIN_DIRECTIVE}")
        }
    }
}

impl IpcResponse {
    pub fn error_code(&self) -> Option<&str> {
        self.error.as_ref().map(|e| e.code.as_str())
    }

    pub fn error_message(&self) -> Option<&str> {
        self.error.as_ref().map(|e| e.message.as_str())
    }

    pub fn ok(data: Value) -> Self {
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 0,
            next: NextAction::Done,
            error: None,
            retry_after: None,
            data: Some(data),
        }
    }

    pub fn ok_with_next(next: NextAction, data: Value) -> Self {
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 0,
            next,
            error: None,
            retry_after: None,
            data: Some(data),
        }
    }

    pub fn local_error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::local_error_with_data(code, message, None)
    }

    pub fn local_error_with_data(
        code: impl Into<String>,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 1,
            next: NextAction::FixInput,
            error: Some(IpcError {
                code: code.into(),
                message: message.into(),
            }),
            retry_after: None,
            data,
        }
    }

    pub fn deferred(
        code: impl Into<String>,
        next: NextAction,
        retry_after: Option<u64>,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        let raw_code = code.into();
        let norm_code = normalize_traffic_error_code(&raw_code).to_owned();
        if norm_code == "clock_discontinuity" {
            return Self::refused(norm_code, message, data);
        }
        let effective_next = match norm_code.as_str() {
            "paused"
            | "unbound"
            | "max_work_keys_reached"
            | "max_unresolved_attempts_reached"
            | "insufficient_free_disk_reserve" => NextAction::OperatorRequired,
            _ => next,
        };
        let effective_ra = if effective_next == NextAction::RetrySameRequest {
            Some(retry_after.unwrap_or(1).max(1))
        } else {
            None
        };
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 2,
            next: effective_next,
            error: Some(IpcError {
                code: norm_code,
                message: message.into(),
            }),
            retry_after: effective_ra,
            data,
        }
    }

    pub fn pending(
        code: impl Into<String>,
        retry_after: u64,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        let raw_code = code.into();
        let norm_code = normalize_traffic_error_code(&raw_code).to_owned();
        if norm_code == "clock_discontinuity" {
            return Self::refused(norm_code, message, data);
        }
        let (next, ra) = match norm_code.as_str() {
            "in_flight" | "reconciliation_in_progress" | "approval_pending" | "aborted_local" => {
                (NextAction::Inspect, None)
            }
            "paused"
            | "unbound"
            | "max_work_keys_reached"
            | "max_unresolved_attempts_reached"
            | "insufficient_free_disk_reserve" => (NextAction::OperatorRequired, None),
            _ => (NextAction::RetrySameRequest, Some(retry_after.max(1))),
        };
        Self::deferred(norm_code, next, ra, message, data)
    }

    pub fn refused(
        code: impl Into<String>,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        let code_s = code.into();
        let next = match code_s.as_str() {
            "approval_denied" | "approval_withdrawn" | "upstream_refused" | "work_closed" => {
                NextAction::Done
            }
            "invalid_request"
            | "unknown_route"
            | "frame_too_large"
            | "response_too_large"
            | "not_found"
            | "work_binding_conflict"
            | "approval_not_found"
            | "price_limit_exceeded"
            | "challenge_invalid"
            | "recipient_not_allowed"
            | "rail_mismatch"
            | "fee_limit_exceeded"
            | "approval_refresh_mismatch"
            | "unsupported_split_payment" => NextAction::FixInput,
            "live_sender_active"
            | "reconciliation_in_progress"
            | "approval_expired"
            | "approval_invalidated"
            | "approval_consumed"
            | "withdraw_refused" => NextAction::Inspect,
            _ => NextAction::OperatorRequired,
        };
        Self::refused_with_next(code_s, next, message, data)
    }

    pub fn refused_with_next(
        code: impl Into<String>,
        next: NextAction,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 3,
            next,
            error: Some(IpcError {
                code: code.into(),
                message: message.into(),
            }),
            retry_after: None,
            data,
        }
    }

    pub fn uncertain(
        code: impl Into<String>,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        let code_s = code.into();
        let full_msg = append_uncertain_directive(message.into());
        let next = if matches!(
            code_s.as_str(),
            "uncertain_after_submission" | "admin_reply_lost"
        ) {
            NextAction::Inspect
        } else {
            NextAction::OperatorRequired
        };
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 4,
            next,
            error: Some(IpcError {
                code: code_s,
                message: full_msg,
            }),
            retry_after: None,
            data,
        }
    }
}

struct NonBlockingGuard<'a>(&'a mut UnixStream);

impl<'a> NonBlockingGuard<'a> {
    fn enter(stream: &'a mut UnixStream) -> Result<Self, FrameError> {
        stream.set_nonblocking(true).map_err(FrameError::Io)?;
        Ok(Self(stream))
    }
}

impl Drop for NonBlockingGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.set_nonblocking(false);
    }
}

pub(crate) fn read_exact_nb(
    stream: &mut UnixStream,
    dst: &mut [u8],
    deadline: Instant,
) -> Result<(), FrameError> {
    let mut offset = 0;
    while offset < dst.len() {
        match stream.read(&mut dst[offset..]) {
            Ok(0) => return Err(FrameError::Closed),
            Ok(n) => {
                offset += n;
                if offset < dst.len() && Instant::now() >= deadline {
                    return Err(FrameError::Timeout);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(FrameError::Timeout);
                };
                if rem.is_zero() {
                    return Err(FrameError::Timeout);
                }
                let rem_ms = rem.as_millis().clamp(1, i32::MAX as u128) as i32;
                if !poll_fd_ready(stream.as_fd(), false, rem_ms).map_err(FrameError::Io)?
                    && Instant::now() >= deadline
                {
                    return Err(FrameError::Timeout);
                }
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(())
}

pub(crate) fn write_all_nb(
    stream: &mut UnixStream,
    src: &[u8],
    deadline: Instant,
) -> Result<(), FrameError> {
    let mut offset = 0;
    while offset < src.len() {
        match stream.write(&src[offset..]) {
            Ok(0) => return Err(FrameError::Closed),
            Ok(n) => {
                offset += n;
                if offset < src.len() && Instant::now() >= deadline {
                    return Err(FrameError::Timeout);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(FrameError::Timeout);
                };
                if rem.is_zero() {
                    return Err(FrameError::Timeout);
                }
                let rem_ms = rem.as_millis().clamp(1, i32::MAX as u128) as i32;
                if !poll_fd_ready(stream.as_fd(), true, rem_ms).map_err(FrameError::Io)?
                    && Instant::now() >= deadline
                {
                    return Err(FrameError::Timeout);
                }
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(())
}

pub fn read_exact_until(
    stream: &mut UnixStream,
    dst: &mut [u8],
    deadline: Instant,
) -> Result<(), FrameError> {
    if Instant::now() >= deadline {
        return Err(FrameError::Timeout);
    }
    let nb = NonBlockingGuard::enter(stream)?;
    read_exact_nb(nb.0, dst, deadline)
}

pub(crate) fn read_preface_nb(
    stream: &mut UnixStream,
    deadline: Instant,
) -> Result<ServerPreface, FrameError> {
    let mut raw = [0u8; PREFACE_BYTES];
    read_exact_nb(stream, &mut raw, deadline)?;
    decode_server_preface(raw)
}

pub fn read_preface(
    stream: &mut UnixStream,
    deadline: Instant,
) -> Result<ServerPreface, FrameError> {
    let mut raw = [0u8; PREFACE_BYTES];
    read_exact_until(stream, &mut raw, deadline)?;
    decode_server_preface(raw)
}

fn read_tagged_frame_nb(
    stream: &mut UnixStream,
    expected_magic: [u8; 4],
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FrameError> {
    let mut stack = [0u8; 4096];
    let first_n = loop {
        match stream.read(&mut stack) {
            Ok(0) => return Err(FrameError::Closed),
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(FrameError::Timeout);
                };
                if rem.is_zero() {
                    return Err(FrameError::Timeout);
                }
                let rem_ms = rem.as_millis().clamp(1, i32::MAX as u128) as i32;
                if !poll_fd_ready(stream.as_fd(), false, rem_ms).map_err(FrameError::Io)?
                    && Instant::now() >= deadline
                {
                    return Err(FrameError::Timeout);
                }
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    };

    let mut head = [0u8; 8];
    let have_body = if first_n >= 8 {
        head.copy_from_slice(&stack[..8]);
        first_n - 8
    } else {
        head[..first_n].copy_from_slice(&stack[..first_n]);
        read_exact_nb(stream, &mut head[first_n..], deadline)?;
        0
    };

    if head[0..4] != expected_magic {
        return Err(FrameError::ProtocolMismatch);
    }
    let len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
    if len == 0 || len > max_bytes {
        return Err(FrameError::InvalidLength {
            length: len,
            limit: max_bytes,
        });
    }
    if have_body >= len {
        return Ok(stack[8..8 + len].to_vec());
    }
    let mut buf = Vec::with_capacity(len.min(16 * 1024));
    if have_body > 0 {
        buf.extend_from_slice(&stack[8..8 + have_body]);
    }
    let mut chunk = [0u8; 16 * 1024];
    while buf.len() < len {
        let want = (len - buf.len()).min(chunk.len());
        read_exact_nb(stream, &mut chunk[..want], deadline)?;
        buf.extend_from_slice(&chunk[..want]);
    }
    Ok(buf)
}

fn write_tagged_frame_nb(
    stream: &mut UnixStream,
    magic: [u8; 4],
    payload: &[u8],
    max_bytes: usize,
    deadline: Instant,
) -> Result<(), FrameError> {
    if payload.is_empty() || payload.len() > max_bytes {
        return Err(FrameError::InvalidLength {
            length: payload.len(),
            limit: max_bytes,
        });
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| FrameError::InvalidLength {
            length: payload.len(),
            limit: max_bytes,
        })?
        .to_be_bytes();
    let mut framed = Vec::with_capacity(8 + payload.len());
    framed.extend_from_slice(&magic);
    framed.extend_from_slice(&len);
    framed.extend_from_slice(payload);
    write_all_nb(stream, &framed, deadline)
}

pub(crate) fn read_request_frame_nb(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FrameError> {
    read_tagged_frame_nb(stream, REQUEST_MAGIC, max_bytes, deadline)
}

pub(crate) fn write_request_frame_nb(
    stream: &mut UnixStream,
    payload: &[u8],
    max_bytes: usize,
    deadline: Instant,
) -> Result<(), FrameError> {
    write_tagged_frame_nb(stream, REQUEST_MAGIC, payload, max_bytes, deadline)
}

pub(crate) fn read_reply_frame_nb(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FrameError> {
    read_tagged_frame_nb(stream, REPLY_MAGIC, max_bytes, deadline)
}

pub fn write_request_frame(
    stream: &mut UnixStream,
    payload: &[u8],
    max_bytes: usize,
    deadline: Instant,
) -> Result<(), FrameError> {
    if Instant::now() >= deadline {
        return Err(FrameError::Timeout);
    }
    let nb = NonBlockingGuard::enter(stream)?;
    write_request_frame_nb(nb.0, payload, max_bytes, deadline)
}

pub fn read_frame_until(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FrameError> {
    if Instant::now() >= deadline {
        return Err(FrameError::Timeout);
    }
    let nb = NonBlockingGuard::enter(stream)?;
    read_reply_frame_nb(nb.0, max_bytes, deadline)
}

struct CappedWriter {
    buf: Vec<u8>,
    cap: usize,
}

impl Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.cap {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "ipc reply exceeded ceiling",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_bounded_with_prefix(
    resp: &IpcResponse,
    cap: usize,
    prefix_len: usize,
) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(prefix_len + cap.min(4096));
    buf.resize(prefix_len, 0);
    let mut writer = CappedWriter {
        buf,
        cap: prefix_len.saturating_add(cap),
    };
    serde_json::to_writer(&mut writer, resp).ok()?;
    Some(writer.buf)
}

fn serialize_bounded(resp: &IpcResponse, cap: usize) -> Option<Vec<u8>> {
    serialize_bounded_with_prefix(resp, cap, 0)
}

pub(crate) fn encode_reply_framed_bounded(resp: &IpcResponse, max_reply_bytes: usize) -> Vec<u8> {
    let mut framed = if let Some(buf) = serialize_bounded_with_prefix(resp, max_reply_bytes, 8) {
        buf
    } else {
        let fallback = build_overflow_fallback(resp);
        if let Some(buf) = serialize_bounded_with_prefix(&fallback, max_reply_bytes, 8) {
            buf
        } else {
            let payload = encode_reply_bounded(resp, max_reply_bytes);
            let mut out = Vec::with_capacity(8 + payload.len());
            out.extend_from_slice(&REPLY_MAGIC);
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(&payload);
            return out;
        }
    };
    let payload_len = (framed.len() - 8) as u32;
    framed[0..4].copy_from_slice(&REPLY_MAGIC);
    framed[4..8].copy_from_slice(&payload_len.to_be_bytes());
    framed
}

pub fn encode_reply_bounded(resp: &IpcResponse, max_reply_bytes: usize) -> Vec<u8> {
    if let Some(bytes) = serialize_bounded(resp, max_reply_bytes) {
        return bytes;
    }

    let fallback = build_overflow_fallback(resp);
    if let Some(bytes) = serialize_bounded(&fallback, max_reply_bytes) {
        return bytes;
    }

    let mut recovery = serde_json::Map::new();
    if let Some(Value::Object(map)) = &resp.data {
        for k in [
            "work_key",
            "approval_ref",
            "attempt_ref",
            "revision",
            "disposition",
            "replayed",
            "next_cursor",
        ] {
            if let Some(v) = map.get(k) {
                recovery.insert(k.into(), v.clone());
            }
        }
    }
    recovery.insert("data_omitted".into(), Value::Bool(true));
    recovery.insert("omission_reason".into(), json!("ipc_reply_limit"));
    let minimal = IpcResponse {
        contract_version: CONTRACT_VERSION,
        exit_code: resp.exit_code,
        next: resp.next,
        error: resp.error.as_ref().map(|e| {
            let truncated: String = e.message.chars().take(128).collect();
            let message = if resp.exit_code == 4 {
                append_uncertain_directive(truncated)
            } else {
                truncated
            };
            IpcError {
                code: e.code.clone(),
                message,
            }
        }),
        retry_after: resp.retry_after,
        data: Some(Value::Object(recovery)),
    };
    serialize_bounded(&minimal, max_reply_bytes).unwrap_or_else(|| {
        let next_s = match resp.next {
            NextAction::Done => "done",
            NextAction::Inspect => "inspect",
            NextAction::RetrySameRequest => "retry_same_request",
            NextAction::FixInput => "fix_input",
            NextAction::OperatorRequired => "operator_required",
        };
        let retry_field = if resp.next == NextAction::RetrySameRequest {
            format!(",\"retry_after\":{}", resp.retry_after.unwrap_or(1).max(1))
        } else {
            String::new()
        };
        if resp.exit_code == 0 {
            format!(
                "{{\"contract_version\":1,\"exit_code\":0,\"next\":\"{next_s}\"{retry_field},\"data\":{{\"data_omitted\":true,\"omission_reason\":\"ipc_reply_limit\"}}}}"
            )
            .into_bytes()
        } else {
            let code = resp
                .error_code()
                .filter(|c| c.len() <= 48 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                .unwrap_or("response_too_large");
            let msg = if resp.exit_code == 4 {
                format!("reply exceeded IPC limit. {UNCERTAIN_DIRECTIVE}")
            } else {
                "reply exceeded IPC limit".to_owned()
            };
            format!(
                "{{\"contract_version\":1,\"exit_code\":{},\"next\":\"{next_s}\"{retry_field},\"error\":{{\"code\":\"{code}\",\"message\":\"{msg}\"}},\"data\":{{\"data_omitted\":true,\"omission_reason\":\"ipc_reply_limit\"}}}}",
                resp.exit_code.min(4)
            )
            .into_bytes()
        }
    })
}

fn build_overflow_fallback(resp: &IpcResponse) -> IpcResponse {
    if resp.exit_code == 0
        && let Some(data) = &resp.data
    {
        if data.get("work_key").is_some() && data.get("attempt_ref").is_some() {
            let mut out = serde_json::Map::new();
            for key in [
                "work_key",
                "attempt_ref",
                "revision",
                "disposition",
                "execution_id",
                "execution_source",
                "replayed",
                "approval_ref",
                "payment",
            ] {
                if let Some(v) = data.get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
            out.insert("receipt_omitted".into(), Value::Bool(true));
            out.insert("omission_reason".into(), json!("ipc_reply_limit"));
            return IpcResponse {
                contract_version: CONTRACT_VERSION,
                exit_code: 0,
                next: resp.next,
                error: None,
                retry_after: None,
                data: Some(Value::Object(out)),
            };
        }
        if data.get("work_key").is_some()
            && let Some(work_obj) = data.get("work").and_then(Value::as_object)
            && work_obj.get("attempts").and_then(Value::as_array).is_some()
        {
            let mut trimmed_data = data.as_object().cloned().unwrap_or_default();
            let mut trimmed_work = work_obj.clone();
            if let Some(atts) = trimmed_work
                .get_mut("attempts")
                .and_then(Value::as_array_mut)
            {
                for att in atts.iter_mut() {
                    if let Some(obj) = att.as_object_mut()
                        && obj.get("receipt").is_some_and(|r| !r.is_null())
                    {
                        obj.insert("receipt".into(), Value::Null);
                        obj.insert("receipt_omitted".into(), Value::Bool(true));
                        obj.insert("omission_reason".into(), json!("ipc_reply_limit"));
                    }
                }
            }
            trimmed_data.insert("work".into(), Value::Object(trimmed_work));
            trimmed_data.insert("receipts_omitted".into(), Value::Bool(true));
            trimmed_data.insert("omission_reason".into(), json!("ipc_reply_limit"));
            return IpcResponse {
                contract_version: CONTRACT_VERSION,
                exit_code: 0,
                next: resp.next,
                error: None,
                retry_after: None,
                data: Some(Value::Object(trimmed_data)),
            };
        }
        if data.get("items").is_some() {
            let mut outer = serde_json::Map::new();
            outer.insert("items_omitted".into(), Value::Bool(true));
            outer.insert("omission_reason".into(), json!("ipc_reply_limit"));
            if let Some(nc) = data.get("next_cursor") {
                outer.insert("next_cursor".into(), nc.clone());
            }
            return IpcResponse::refused(
                "response_too_large",
                "list response exceeded IPC reply limit; retry with a smaller --limit",
                Some(Value::Object(outer)),
            );
        }
    }

    let mut recovery = serde_json::Map::new();
    if let Some(Value::Object(map)) = &resp.data {
        for k in [
            "work_key",
            "approval_ref",
            "attempt_ref",
            "revision",
            "disposition",
            "replayed",
            "next_cursor",
        ] {
            if let Some(v) = map.get(k) {
                recovery.insert(k.into(), v.clone());
            }
        }
    }
    recovery.insert("data_omitted".into(), Value::Bool(true));
    recovery.insert("omission_reason".into(), json!("ipc_reply_limit"));
    IpcResponse {
        contract_version: CONTRACT_VERSION,
        exit_code: resp.exit_code,
        next: resp.next,
        error: resp.error.clone(),
        retry_after: resp.retry_after,
        data: Some(Value::Object(recovery)),
    }
}

fn check_exact_keys(
    obj: &serde_json::Map<String, Value>,
    required: &[&str],
    allowed: &[&str],
) -> Result<(), String> {
    for &req in required {
        if !obj.contains_key(req) {
            return Err(format!("missing required IPC request field '{req}'"));
        }
    }
    for key in obj.keys() {
        if key != "op" && !allowed.contains(&key.as_str()) {
            return Err(format!("unknown IPC request field '{key}'"));
        }
    }
    Ok(())
}

pub fn decode_agent_request(raw: &[u8]) -> Result<AgentRequest, String> {
    let val = decode_strict_object(raw, None).map_err(|e| format!("bad agent JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "bad agent JSON: expected object".to_owned())?;
    let op = obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| "bad agent JSON: missing string 'op'".to_owned())?;
    match op {
        "capabilities" => check_exact_keys(obj, &[], &[])?,
        "call" => check_exact_keys(
            obj,
            &[
                "route",
                "work_key",
                "params_json",
                "max_amount",
                "wait_secs",
            ],
            &[
                "route",
                "work_key",
                "params_json",
                "max_amount",
                "wait_secs",
            ],
        )?,
        "withdraw" => check_exact_keys(
            obj,
            &["work_key", "approval_ref"],
            &["work_key", "approval_ref"],
        )?,
        "inspect_work" => check_exact_keys(obj, &["work_key"], &["work_key"])?,
        "list" => check_exact_keys(
            obj,
            &["route", "since_unix", "limit", "cursor", "scope"],
            &["route", "since_unix", "limit", "cursor", "scope"],
        )?,
        other => return Err(format!("unknown agent op '{other}'")),
    }
    let req: AgentRequest =
        serde_json::from_value(val).map_err(|e| format!("bad agent JSON: {e}"))?;
    if let AgentRequest::Call { wait_secs, .. } = &req
        && *wait_secs > MAX_WAIT_SECS
    {
        return Err(format!(
            "wait_secs {wait_secs} exceeds maximum {MAX_WAIT_SECS}"
        ));
    }
    Ok(req)
}

pub fn decode_admin_request(raw: &[u8]) -> Result<AdminRequest, String> {
    let val = decode_strict_object(raw, None).map_err(|e| format!("bad admin JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "bad admin JSON: expected object".to_owned())?;
    let op = obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| "bad admin JSON: missing string 'op'".to_owned())?;
    match op {
        "health" | "resume" => check_exact_keys(obj, &[], &[])?,
        "inspect_work" => check_exact_keys(obj, &["work_key", "cursor"], &["work_key", "cursor"])?,
        "inspect_approval" => check_exact_keys(obj, &["approval_ref"], &["approval_ref"])?,
        "list" => check_exact_keys(
            obj,
            &["route", "since_unix", "limit", "cursor", "scope"],
            &["route", "since_unix", "limit", "cursor", "scope"],
        )?,
        "approve" => check_exact_keys(
            obj,
            &["approval_ref", "confirm", "wait_secs"],
            &["approval_ref", "confirm", "wait_secs"],
        )?,
        "deny" => check_exact_keys(
            obj,
            &["approval_ref", "reason"],
            &["approval_ref", "reason"],
        )?,
        "pause" => check_exact_keys(obj, &["reason"], &["reason"])?,
        "resolve_lookup" => check_exact_keys(obj, &["attempt_ref"], &["attempt_ref"])?,
        "resolve_executed" => check_exact_keys(
            obj,
            &["attempt_ref", "reason", "execution_id", "confirm"],
            &["attempt_ref", "reason", "execution_id", "confirm"],
        )?,
        "resolve_not_executed" => check_exact_keys(
            obj,
            &["attempt_ref", "reason", "close", "confirm"],
            &["attempt_ref", "reason", "close", "confirm"],
        )?,
        "resolve_close" => check_exact_keys(
            obj,
            &["attempt_ref", "reason", "confirm"],
            &["attempt_ref", "reason", "confirm"],
        )?,
        "resolve_replace" => check_exact_keys(
            obj,
            &[
                "attempt_ref",
                "params_json",
                "max_amount",
                "confirm",
                "wait_secs",
            ],
            &[
                "attempt_ref",
                "params_json",
                "max_amount",
                "confirm",
                "wait_secs",
            ],
        )?,
        other => return Err(format!("unknown admin op '{other}'")),
    }
    let req: AdminRequest =
        serde_json::from_value(val).map_err(|e| format!("bad admin JSON: {e}"))?;
    match &req {
        AdminRequest::Approve { wait_secs, .. }
        | AdminRequest::ResolveReplace { wait_secs, .. }
            if *wait_secs > MAX_WAIT_SECS =>
        {
            return Err(format!(
                "wait_secs {wait_secs} exceeds maximum {MAX_WAIT_SECS}"
            ));
        }
        _ => {}
    }
    Ok(req)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcCallKind {
    ReadOnly,
    AdminStateChange,
    WriteSubmission,
}

#[derive(Debug)]
pub enum ClientCallError {
    DaemonUnavailable(String),
    PermissionDenied(String),
    InvalidAuthorityPath(String),
    PreSubmission(String),
    ProtocolError(String),
    AdminReplyLost(String),
    PostSubmissionUncertain(String),
}

fn classify_connect_error(e: io::Error, socket_path: &Path) -> ClientCallError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => ClientCallError::PermissionDenied(format!(
            "permission denied connecting to {}: {e}",
            socket_path.display()
        )),
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::NotFound
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::TimedOut
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::Interrupted
        | io::ErrorKind::OutOfMemory => ClientCallError::DaemonUnavailable(format!(
            "daemon unavailable at {}: {e}",
            socket_path.display()
        )),
        _ => match e.raw_os_error() {
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM | libc::EAGAIN) => {
                ClientCallError::DaemonUnavailable(format!(
                    "transient OS resource error connecting to {}: {e}",
                    socket_path.display()
                ))
            }
            _ => ClientCallError::InvalidAuthorityPath(format!(
                "invalid authority socket {}: {e}",
                socket_path.display()
            )),
        },
    }
}

pub fn send_ipc_request<Req: Serialize>(
    socket_path: &Path,
    req: &Req,
    max_request_bytes: usize,
    read_timeout: Duration,
    call_kind: IpcCallKind,
) -> Result<IpcResponse, ClientCallError> {
    let client_limit = max_request_bytes.min(MAX_IPC_REQUEST_BYTES);
    let payload = serde_json::to_vec(req)
        .map_err(|e| ClientCallError::PreSubmission(format!("encode request: {e}")))?;
    if payload.len() > client_limit {
        return Err(ClientCallError::PreSubmission(format!(
            "request exceeds max frame size {client_limit}"
        )));
    }

    let sock_meta = std::fs::symlink_metadata(socket_path).map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => ClientCallError::PermissionDenied(format!(
            "permission denied accessing {}: {e}",
            socket_path.display()
        )),
        io::ErrorKind::NotFound => ClientCallError::DaemonUnavailable(format!(
            "daemon unavailable at {}: {e}",
            socket_path.display()
        )),
        _ => ClientCallError::InvalidAuthorityPath(format!(
            "invalid socket path {}: {e}",
            socket_path.display()
        )),
    })?;
    if !sock_meta.file_type().is_socket() {
        return Err(ClientCallError::InvalidAuthorityPath(format!(
            "path {} is not a Unix domain socket",
            socket_path.display()
        )));
    }
    let sock_owner_uid = sock_meta.uid();
    let Some(sock_dir) = socket_path.parent() else {
        return Err(ClientCallError::InvalidAuthorityPath(
            "socket path missing parent directory".into(),
        ));
    };
    let Some(root_dir) = sock_dir.parent() else {
        return Err(ClientCallError::InvalidAuthorityPath(
            "socket path missing authority root directory".into(),
        ));
    };
    for (label, dir_path) in [("socket directory", sock_dir), ("authority root", root_dir)] {
        let meta = std::fs::symlink_metadata(dir_path).map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => ClientCallError::PermissionDenied(format!(
                "permission denied accessing {label} {}: {e}",
                dir_path.display()
            )),
            io::ErrorKind::NotFound => ClientCallError::DaemonUnavailable(format!(
                "daemon unavailable ({label} missing at {}): {e}",
                dir_path.display()
            )),
            _ => ClientCallError::InvalidAuthorityPath(format!(
                "invalid {label} {}: {e}",
                dir_path.display()
            )),
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(ClientCallError::InvalidAuthorityPath(format!(
                "{label} {} must be a real directory",
                dir_path.display()
            )));
        }
        if meta.uid() != sock_owner_uid {
            return Err(ClientCallError::InvalidAuthorityPath(format!(
                "{label} owner UID does not match socket owner UID"
            )));
        }
    }

    let mut stream =
        UnixStream::connect(socket_path).map_err(|e| classify_connect_error(e, socket_path))?;
    let (peer_uid, _) = peer_credentials(&stream).map_err(|e| {
        ClientCallError::InvalidAuthorityPath(format!("cannot verify daemon peer credentials: {e}"))
    })?;
    if peer_uid != sock_owner_uid {
        return Err(ClientCallError::InvalidAuthorityPath(
            "daemon peer UID does not match socket owner UID".into(),
        ));
    }
    stream.set_nonblocking(true).map_err(|e| {
        ClientCallError::PreSubmission(format!("failed to configure IPC socket: {e}"))
    })?;

    let preface_deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;
    let advertised_limit = match read_preface_nb(&mut stream, preface_deadline) {
        Ok(ServerPreface::Ready { max_request_bytes }) => max_request_bytes,
        Ok(ServerPreface::Rejected(AdmissionCode::ConnectionLimit)) => {
            return Ok(IpcResponse::deferred(
                "connection_limit",
                NextAction::RetrySameRequest,
                Some(1),
                "No request submitted. Daemon connection limit reached; retry the same request.",
                None,
            ));
        }
        Ok(ServerPreface::Rejected(AdmissionCode::ShuttingDown)) => {
            return Ok(IpcResponse::deferred(
                "shutting_down",
                NextAction::RetrySameRequest,
                Some(1),
                "No request submitted. Daemon is shutting down; retry after restart.",
                None,
            ));
        }
        Ok(ServerPreface::Rejected(AdmissionCode::Unauthorized)) => {
            return Ok(IpcResponse::refused(
                "unauthorized",
                "peer UID/GID not authorized",
                None,
            ));
        }
        Ok(ServerPreface::Rejected(AdmissionCode::PeerAuthFailed)) => {
            return Ok(IpcResponse::refused(
                "peer_auth_failed",
                "daemon could not verify peer credentials",
                None,
            ));
        }
        Ok(ServerPreface::Rejected(AdmissionCode::Ready)) => {
            return Err(ClientCallError::ProtocolError(
                "invalid protocol preface".into(),
            ));
        }
        Err(FrameError::ProtocolMismatch) | Err(FrameError::UnsupportedProtocolVersion { .. }) => {
            return Err(ClientCallError::ProtocolError(
                "protocol mismatch or unsupported version".into(),
            ));
        }
        Err(e) => {
            return Err(ClientCallError::DaemonUnavailable(format!(
                "daemon closed connection before admission preface: {e}"
            )));
        }
    };

    let effective_limit = advertised_limit.min(client_limit);
    if payload.len() > effective_limit {
        return Ok(IpcResponse::refused(
            "frame_too_large",
            format!(
                "request size {} exceeds daemon limit {}",
                payload.len(),
                effective_limit
            ),
            None,
        ));
    }

    let classify_post_send = |detail: String| match call_kind {
        IpcCallKind::ReadOnly => ClientCallError::DaemonUnavailable(detail),
        IpcCallKind::AdminStateChange => ClientCallError::AdminReplyLost(detail),
        IpcCallKind::WriteSubmission => ClientCallError::PostSubmissionUncertain(detail),
    };

    let write_deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;
    if let Err(e) = write_request_frame_nb(&mut stream, &payload, effective_limit, write_deadline) {
        return Err(classify_post_send(format!(
            "connection lost while submitting request: {e}"
        )));
    }

    let reply_deadline = Instant::now() + read_timeout;
    let raw_resp = read_reply_frame_nb(&mut stream, MAX_IPC_REPLY_BYTES, reply_deadline)
        .map_err(|e| classify_post_send(format!("lost daemon reply after submission: {e}")))?;

    let val = decode_strict_object(&raw_resp, None)
        .map_err(|e| classify_post_send(format!("corrupt daemon reply after submission: {e}")))?;
    let resp: IpcResponse = serde_json::from_value(val)
        .map_err(|e| classify_post_send(format!("corrupt daemon reply after submission: {e}")))?;
    if let Err(reason) = validate_ipc_response_envelope(&resp) {
        return Err(classify_post_send(reason));
    }
    Ok(resp)
}

pub fn validate_ipc_response_envelope(resp: &IpcResponse) -> Result<(), String> {
    if resp.contract_version != CONTRACT_VERSION {
        return Err(format!(
            "unsupported daemon contract_version {}",
            resp.contract_version
        ));
    }
    if resp.exit_code > 4 {
        return Err(format!("invalid daemon exit_code {}", resp.exit_code));
    }
    if resp.exit_code == 0 {
        if resp.error.is_some() {
            return Err("invalid daemon reply: exit_code 0 must omit error".into());
        }
    } else {
        let Some(ref err) = resp.error else {
            return Err(format!(
                "invalid daemon reply: exit_code {} requires error",
                resp.exit_code
            ));
        };
        if err.code.is_empty() {
            return Err("invalid daemon reply: empty error.code".into());
        }
    }
    if resp.retry_after == Some(0) {
        return Err("invalid daemon reply: retry_after must be >= 1 when present".into());
    }
    if resp.next != NextAction::RetrySameRequest && resp.retry_after.is_some() {
        return Err(
            "invalid daemon reply: retry_after only allowed with retry_same_request".into(),
        );
    }
    match resp.exit_code {
        0 => {
            if resp.next == NextAction::FixInput {
                return Err("invalid daemon reply: exit_code 0 cannot return fix_input".into());
            }
        }
        1 => {
            if resp.next != NextAction::FixInput || resp.retry_after.is_some() {
                return Err("invalid daemon reply: exit_code 1 contract mismatch".into());
            }
        }
        2 => {
            if resp.next == NextAction::RetrySameRequest {
                if resp.retry_after.is_none_or(|s| s < 1) {
                    return Err(
                        "invalid daemon reply: retry_same_request requires retry_after >= 1".into(),
                    );
                }
            } else if resp.retry_after.is_some() {
                return Err(
                    "invalid daemon reply: non-retry exit_code 2 must omit retry_after".into(),
                );
            }
        }
        3 => {
            if resp.next == NextAction::RetrySameRequest || resp.retry_after.is_some() {
                return Err("invalid daemon reply: exit_code 3 contract mismatch".into());
            }
        }
        4 if !matches!(
            resp.next,
            NextAction::Inspect | NextAction::OperatorRequired
        ) || resp.retry_after.is_some() =>
        {
            return Err("invalid daemon reply: exit_code 4 contract mismatch".into());
        }
        _ => {}
    }
    Ok(())
}

#![forbid(unsafe_code)]

mod admission;
mod approval;
mod evidence;
mod query;
pub mod witness;

pub use approval::ApprovalDenialResult;
pub use witness::{
    ApprovalHealthStats, WitnessCheckpoint, default_anchor_dir_path, witness_digest,
};

use crate::config::{LimitsConfig, LoadedSigner, TargetConfig};
use crate::os::{
    euid, fchmod_fd, fchmod_regular_fd_pre_open, fchmodat_regular_if_needed, fstat_identity,
    now_unix_secs, open_dir_nofollow, openat_create_new, openat_nofollow_rdonly_nonblock,
    random_uuid_v4, unlink_in_dir, verify_regular_if_present,
};
use crate::rail::crypto::{asset_display_spec, format_atomic_display};
use crate::rail::{AuthDraft, RailKind};
use crate::traffic::{Breaker, RestrictionObservation, deserialize_breaker, serialize_breaker};
use crate::work::{
    ActionBasis, AttemptStateKind, ExecutionSource, FulfillmentOutcome, OrthogonalState,
    PaymentOutcome, WorkActionCounts, derive_action_basis, empty_work_summary,
    fold_attempt_into_summary,
};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use witness::{
    AuthorityLockGuard, acquire_lock_file, anchor_prefix, compute_checkpoint_conn,
    compute_checkpoint_with_health_conn, open_verified_anchor_dir, read_witness,
    seal_genesis_digest, verify_file_identity_paths, verify_seal_chain_conn, write_witness_atomic,
};

const APPLICATION_ID: i32 = i32::from_be_bytes(*b"SPYP");
const EFFECTS_VERSION: i32 = 1;
const SCHEMA_SQL: &str = include_str!("schema.sql");
const CLOCK_BACKWARD_TOLERANCE_SECS: i64 = 5;

pub const MAX_PENDING_APPROVALS: usize = 64;
pub const MAX_RETAINED_APPROVALS: usize = 128;
pub const MAX_APPROVAL_ROW_BYTES: usize = 262_144;
pub const MAX_APPROVAL_FROZEN_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    Paused,
    Running,
}

impl LifecycleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Paused => "paused",
            Self::Running => "running",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "paused" => Ok(Self::Paused),
            "running" => Ok(Self::Running),
            other => Err(format!("invalid lifecycle_state: {other}")),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuthorityRow {
    pub authority_uuid: String,
    pub root_path: String,
    pub target_origin: String,
    pub rail: RailKind,
    pub chain: String,
    pub asset: String,
    pub payer_address: String,
    pub key_fingerprint: String,
    pub lifecycle: LifecycleState,
    pub pause_reason: Option<String>,
    pub admission_seq: u64,
    pub continuity_seq: u64,
    pub prev_witness_digest: Option<String>,
    pub seal_seq: u64,
    pub seal_commitment: String,
    pub policy_digest: String,
    pub clock_high_water_unix: i64,
    pub clock_discontinuity: Option<String>,
    pub server_not_before_unix: i64,
    pub restriction_reason: Option<String>,
    pub breaker: Breaker,
}

#[derive(Clone, Debug)]
pub struct WorkRecord {
    pub work_id: String,
    pub work_key: String,
    pub route: String,
    pub key_fingerprint: String,
    pub intent_digest: String,
    pub params_digest: String,
    pub current_revision: u32,
    pub caller_uid: u32,
    pub close_seal_seq: Option<u64>,
    pub closed_at_unix: Option<i64>,
    pub closed_by_uid: Option<u32>,
    pub close_reason: Option<String>,
    pub close_attempt_ref: Option<String>,
    pub action_basis: ActionBasis,
    pub attempt_count: u32,
    pub local_abort_count: u32,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

#[derive(Clone, Debug)]
pub struct AttemptRecord {
    pub attempt_ref: String,
    pub work_id: String,
    pub work_key: String,
    pub route: String,
    pub revision: u32,
    pub admission_seq: u64,
    pub state: AttemptStateKind,
    pub payment_outcome: PaymentOutcome,
    pub fulfillment_outcome: FulfillmentOutcome,
    pub rail: RailKind,
    pub chain: String,
    pub asset: String,
    pub recipient: String,
    pub amount_atomic: u64,
    pub fee_bound_atomic: u64,
    pub total_debit_atomic: u64,
    pub auth_id: String,
    pub valid_after_unix: Option<u64>,
    pub valid_before_unix: Option<u64>,
    pub auth_draft_json: String,
    pub request_canonical_json: String,
    pub resolved_path: String,
    pub method: String,
    pub policy_digest: String,
    pub approval_ref: Option<String>,
    pub approved_by_uid: Option<u32>,
    pub http_status: Option<u16>,
    pub receipt_json: Option<String>,
    pub merchant_receipt_json: Option<String>,
    pub settlement_ref: Option<String>,
    pub finalized_anchor_json: Option<String>,
    pub execution_id: Option<String>,
    pub execution_source: Option<ExecutionSource>,
    pub nonexec_id: Option<String>,
    pub lookup_count: u32,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

impl AttemptRecord {
    pub fn parsed_draft(&self) -> Result<AuthDraft, String> {
        serde_json::from_str(&self.auth_draft_json)
            .map_err(|e| format!("corrupt auth_draft_json: {e}"))
    }

    pub fn orthogonal(&self, closed: bool) -> OrthogonalState {
        OrthogonalState {
            state: self.state,
            payment: self.payment_outcome,
            fulfillment: self.fulfillment_outcome,
            closed,
        }
    }

    pub fn payment_json(&self) -> Value {
        let finalized_anchor: Value = self
            .finalized_anchor_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null);
        let merchant_receipt: Value = self
            .merchant_receipt_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null);
        let spec = asset_display_spec(self.rail, &self.asset);
        json!({
            "rail": self.rail.as_str(),
            "chain": self.chain,
            "asset": self.asset,
            "asset_symbol": spec.symbol,
            "asset_decimals": spec.decimals,
            "amount": self.amount_atomic.to_string(),
            "amount_display": format_atomic_display(self.amount_atomic, spec),
            "fee_bound": self.fee_bound_atomic.to_string(),
            "fee_bound_display": format_atomic_display(self.fee_bound_atomic, spec),
            "recipient": self.recipient,
            "auth_id": self.auth_id,
            "payment_outcome": self.payment_outcome.as_str(),
            "fulfillment_outcome": self.fulfillment_outcome.as_str(),
            "valid_before_unix": self.valid_before_unix,
            "finalized_anchor": finalized_anchor,
            "settlement_ref": self.settlement_ref,
            "merchant_receipt": merchant_receipt,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ApprovalRecord {
    pub approval_ref: String,
    pub work_key: String,
    pub route: String,
    pub caller_uid: u32,
    pub params_digest: String,
    pub policy_digest: String,
    pub rail: RailKind,
    pub chain: String,
    pub asset: String,
    pub recipient: String,
    pub original_quoted_amount: u64,
    pub approved_max_amount: u64,
    pub realm: Option<String>,
    pub fee_payer: Option<bool>,
    pub frozen_request_digest: Option<String>,
    pub frozen_request_json: Option<String>,
    pub state: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub decided_at_unix: Option<i64>,
    pub invalidation_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrozenPaymentRequest {
    pub route: String,
    pub method: String,
    pub resolved_path: String,
    pub body_b64: Option<String>,
    pub idempotency_header: Option<(String, String)>,
    pub canonical_request_json: String,
    pub params_digest: String,
    pub intent_digest: String,
}

#[derive(Clone, Debug)]
pub struct TombstoneRecord {
    pub work_key: String,
    pub seal_seq: u64,
    pub route: String,
    pub caller_uid: u32,
    pub approval_ref: String,
    pub params_digest: String,
    pub policy_digest: String,
    pub state: String,
    pub decided_at_unix: i64,
    pub operator_uid: Option<u32>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct EvidenceRow {
    pub id: i64,
    pub work_id: String,
    pub attempt_ref: String,
    pub kind: String,
    pub value_id: Option<String>,
    pub source: String,
    pub provenance: String,
    pub operator_uid: Option<u32>,
    pub reason: Option<String>,
    pub observed_at_unix: i64,
    pub metadata_json: String,
}

#[derive(Clone, Debug)]
pub struct HealthContinuitySnapshot {
    pub auth: AuthorityRow,
    pub admissions_used: u64,
    pub sum_used: u64,
    pub approval_stats: ApprovalHealthStats,
    pub committed_works: u64,
    pub committed_work_keys: u64,
    pub reserved_work_keys: u64,
    pub committed_unresolved: u32,
    pub action_counts: WorkActionCounts,
    pub continuity_verified: bool,
    pub continuity_error: Option<String>,
}

#[derive(Debug)]
pub enum StoreWriteError {
    PreCommit {
        code: &'static str,
        message: String,
    },
    Continuity(String),
    PostCommitWitnessFailed {
        attempt_ref: Option<String>,
        message: String,
    },
}

pub struct AuthorityStore {
    root_path: PathBuf,
    root_dir: Arc<File>,
    root_dev_ino: (u64, u64),
    anchor_dir: File,
    witness_filename: String,
    witness_tmp_filename: String,
    pub(super) conn: Connection,
    _lock_file: AuthorityLockGuard,
}

pub(crate) fn load_authority_conn(conn: &Connection) -> Result<AuthorityRow, String> {
    conn.query_row(
        "SELECT a.authority_uuid, a.root_path, a.target_origin, a.rail, a.chain, a.asset,
                a.payer_address, a.key_fingerprint, a.lifecycle_state, a.pause_reason,
                a.admission_seq, a.continuity_seq, a.prev_witness_digest, a.seal_seq,
                a.seal_commitment, a.policy_digest, a.clock_high_water_unix, a.clock_discontinuity,
                t.server_not_before_unix, t.restriction_reason, t.breaker_json
         FROM authority a JOIN traffic_state t ON t.id = a.id WHERE a.id = 1",
        [],
        |r| {
            let rail_s: String = r.get(3)?;
            let lc_s: String = r.get(8)?;
            let breaker_s: String = r.get(20)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                rail_s,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                lc_s,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, i64>(10)? as u64,
                r.get::<_, i64>(11)? as u64,
                r.get::<_, Option<String>>(12)?,
                r.get::<_, i64>(13)? as u64,
                r.get::<_, String>(14)?,
                r.get::<_, String>(15)?,
                r.get::<_, i64>(16)?,
                r.get::<_, Option<String>>(17)?,
                r.get::<_, i64>(18)?,
                r.get::<_, Option<String>>(19)?,
                breaker_s,
            ))
        },
    )
    .map_err(|e| format!("failed to load authority row: {e}"))
    .and_then(|row| {
        Ok(AuthorityRow {
            authority_uuid: row.0,
            root_path: row.1,
            target_origin: row.2,
            rail: RailKind::parse(&row.3)?,
            chain: row.4,
            asset: row.5,
            payer_address: row.6,
            key_fingerprint: row.7,
            lifecycle: LifecycleState::parse(&row.8)?,
            pause_reason: row.9,
            admission_seq: row.10,
            continuity_seq: row.11,
            prev_witness_digest: row.12,
            seal_seq: row.13,
            seal_commitment: row.14,
            policy_digest: row.15,
            clock_high_water_unix: row.16,
            clock_discontinuity: row.17,
            server_not_before_unix: row.18,
            restriction_reason: row.19,
            breaker: deserialize_breaker(&row.20)?,
        })
    })
}

type SchemaRow = (String, String, String, Option<String>);

fn query_schema_rows(conn: &Connection) -> Result<Vec<SchemaRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT type, name, tbl_name, sql
             FROM sqlite_schema
             WHERE name NOT GLOB 'sqlite_*'
             ORDER BY type, name",
        )
        .map_err(|e| format!("sqlite_schema prepare failed: {e}"))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map_err(|e| format!("sqlite_schema query failed: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("sqlite_schema collect failed: {e}"))?;
    Ok(rows)
}

fn verify_format_and_schema_non_mutating(conn: &Connection) -> Result<(), String> {
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF;")
        .map_err(|e| format!("sqlite session pragma setup failed: {e}"))?;

    let app_id: i32 = conn
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(|_| "not a spent-pay effects database".to_owned())?;
    if app_id != APPLICATION_ID {
        return Err(
            "not a spent-pay effects database (application_id mismatch; inspect existing durable state without deleting it)"
                .into(),
        );
    }
    let user_ver: i32 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|e| format!("failed reading user_version: {e}"))?;
    if user_ver != EFFECTS_VERSION {
        return Err(format!(
            "unsupported spent-pay effects format: expected {EFFECTS_VERSION}, found {user_ver}"
        ));
    }

    let expected_conn = Connection::open_in_memory()
        .map_err(|e| format!("cannot open reference in-memory sqlite: {e}"))?;
    expected_conn
        .execute_batch(SCHEMA_SQL)
        .map_err(|e| format!("reference schema init failed: {e}"))?;
    let expected = query_schema_rows(&expected_conn)?;
    let actual = query_schema_rows(conn)?;
    if actual != expected {
        return Err("spent-pay effects schema mismatch".into());
    }
    Ok(())
}

fn verify_sqlite_sidecars_regular(root_dir: &File) -> Result<(), String> {
    for name in [
        "effects.sqlite3",
        "effects.sqlite3-wal",
        "effects.sqlite3-shm",
        "effects.sqlite3-journal",
    ] {
        match verify_regular_if_present(root_dir, OsStr::new(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("invalid sqlite sidecar '{name}': {e}")),
        }
    }
    Ok(())
}

fn tighten_sqlite_sidecars_pre_open(root_dir: &File) -> Result<(), String> {
    for name in [
        "effects.sqlite3-wal",
        "effects.sqlite3-shm",
        "effects.sqlite3-journal",
    ] {
        match fchmod_regular_fd_pre_open(root_dir, OsStr::new(name), 0o600) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "pre-open tighten sqlite sidecar '{name}' failed: {e}"
                ));
            }
        }
    }
    Ok(())
}

fn tighten_sqlite_sidecar_modes(root_dir: &File) -> Result<(), String> {
    for name in [
        "effects.sqlite3",
        "effects.sqlite3-wal",
        "effects.sqlite3-shm",
        "effects.sqlite3-journal",
    ] {
        match fchmodat_regular_if_needed(root_dir, OsStr::new(name), 0o600) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("tighten sqlite sidecar '{name}' failed: {e}")),
        }
    }
    Ok(())
}

fn activate_wal_and_durability(conn: &Connection) -> Result<(), String> {
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .map_err(|e| format!("sqlite WAL activation failed: {e}"))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(format!("sqlite WAL activation returned '{mode}'"));
    }
    conn.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA fullfsync = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA trusted_schema = OFF;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -1000;",
    )
    .map_err(|e| format!("sqlite durability pragma setup failed: {e}"))?;
    let sync_mode: i32 = conn
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .map_err(|e| format!("sqlite synchronous readback failed: {e}"))?;
    if sync_mode != 2 {
        return Err(format!("sqlite synchronous expected 2, found {sync_mode}"));
    }
    let fullfsync: i32 = conn
        .query_row("PRAGMA fullfsync", [], |r| r.get(0))
        .map_err(|e| format!("sqlite fullfsync readback failed: {e}"))?;
    if fullfsync != 1 {
        return Err(format!("sqlite fullfsync expected 1, found {fullfsync}"));
    }
    Ok(())
}

pub(super) fn recompute_work_projection_tx(
    tx: &Transaction<'_>,
    work_id: &str,
    updated_at_unix: i64,
) -> Result<(ActionBasis, u32, u32), String> {
    let (current_revision, close_seal_seq): (u32, Option<i64>) = tx
        .query_row(
            "SELECT current_revision, close_seal_seq FROM works WHERE work_id = ?1",
            params![work_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| format!("projection load work '{work_id}': {e}"))?;
    let mut stmt = tx
        .prepare("SELECT revision, state FROM attempts WHERE work_id = ?1")
        .map_err(|e| format!("projection prepare: {e}"))?;
    let mut rows = stmt
        .query(params![work_id])
        .map_err(|e| format!("projection query: {e}"))?;
    let mut summary = empty_work_summary(
        close_seal_seq.is_some(),
        current_revision.saturating_add(1),
        u32::MAX,
        u32::MAX,
        u32::MAX,
    );
    while let Some(r) = rows.next().map_err(|e| format!("projection next: {e}"))? {
        let rev: u32 = r.get(0).map_err(|e| format!("proj rev: {e}"))?;
        let state_s: String = r.get(1).map_err(|e| format!("proj state: {e}"))?;
        let kind = AttemptStateKind::parse(&state_s)?;
        summary = fold_attempt_into_summary(summary, current_revision, rev, kind);
    }
    drop(rows);
    drop(stmt);

    let basis = derive_action_basis(summary);
    tx.execute(
        "UPDATE works SET action_basis = ?1, attempt_count = ?2, local_abort_count = ?3, updated_at_unix = ?4 WHERE work_id = ?5",
        params![
            basis.as_str(),
            summary.total_attempts,
            summary.current_rev_local_aborts,
            updated_at_unix,
            work_id
        ],
    )
    .map_err(|e| format!("projection update: {e}"))?;
    Ok((
        basis,
        summary.total_attempts,
        summary.current_rev_local_aborts,
    ))
}

pub(super) fn map_attempt_row(r: &rusqlite::Row<'_>) -> Result<AttemptRecord, String> {
    let state_s: String = r.get(6).map_err(|e| format!("att state: {e}"))?;
    let po_s: String = r.get(7).map_err(|e| format!("att po: {e}"))?;
    let fo_s: String = r.get(8).map_err(|e| format!("att fo: {e}"))?;
    let rail_s: String = r.get(9).map_err(|e| format!("att rail: {e}"))?;
    let exec_src_s: Option<String> = r.get(31).map_err(|e| format!("att exec_src: {e}"))?;
    Ok(AttemptRecord {
        attempt_ref: r.get(0).map_err(|e| format!("att col 0: {e}"))?,
        work_id: r.get(1).map_err(|e| format!("att col 1: {e}"))?,
        work_key: r.get(2).map_err(|e| format!("att col 2: {e}"))?,
        route: r.get(3).map_err(|e| format!("att col 3: {e}"))?,
        revision: r.get(4).map_err(|e| format!("att col 4: {e}"))?,
        admission_seq: r.get::<_, i64>(5).map_err(|e| format!("att col 5: {e}"))? as u64,
        state: AttemptStateKind::parse(&state_s)?,
        payment_outcome: PaymentOutcome::parse(&po_s)?,
        fulfillment_outcome: FulfillmentOutcome::parse(&fo_s)?,
        rail: RailKind::parse(&rail_s)?,
        chain: r.get(10).map_err(|e| format!("att col 10: {e}"))?,
        asset: r.get(11).map_err(|e| format!("att col 11: {e}"))?,
        recipient: r.get(12).map_err(|e| format!("att col 12: {e}"))?,
        amount_atomic: r
            .get::<_, i64>(13)
            .map_err(|e| format!("att col 13: {e}"))? as u64,
        fee_bound_atomic: r
            .get::<_, i64>(14)
            .map_err(|e| format!("att col 14: {e}"))? as u64,
        total_debit_atomic: r
            .get::<_, i64>(15)
            .map_err(|e| format!("att col 15: {e}"))? as u64,
        auth_id: r.get(16).map_err(|e| format!("att col 16: {e}"))?,
        valid_after_unix: r
            .get::<_, Option<i64>>(17)
            .map_err(|e| format!("att col 17: {e}"))?
            .map(|v| v as u64),
        valid_before_unix: r
            .get::<_, Option<i64>>(18)
            .map_err(|e| format!("att col 18: {e}"))?
            .map(|v| v as u64),
        auth_draft_json: r.get(19).map_err(|e| format!("att col 19: {e}"))?,
        request_canonical_json: r.get(20).map_err(|e| format!("att col 20: {e}"))?,
        resolved_path: r.get(21).map_err(|e| format!("att col 21: {e}"))?,
        method: r.get(22).map_err(|e| format!("att col 22: {e}"))?,
        policy_digest: r.get(23).map_err(|e| format!("att col 23: {e}"))?,
        approval_ref: r.get(24).map_err(|e| format!("att col 24: {e}"))?,
        approved_by_uid: r.get(25).map_err(|e| format!("att col 25: {e}"))?,
        http_status: r
            .get::<_, Option<i64>>(26)
            .map_err(|e| format!("att col 26: {e}"))?
            .map(|v| v as u16),
        receipt_json: r.get(27).map_err(|e| format!("att col 27: {e}"))?,
        merchant_receipt_json: r.get(28).map_err(|e| format!("att col 28: {e}"))?,
        settlement_ref: r.get(29).map_err(|e| format!("att col 29: {e}"))?,
        finalized_anchor_json: r.get(30).map_err(|e| format!("att col 30: {e}"))?,
        execution_id: r.get(32).map_err(|e| format!("att col 32: {e}"))?,
        execution_source: match exec_src_s {
            Some(s) => Some(ExecutionSource::parse(&s)?),
            None => None,
        },
        nonexec_id: r.get(33).map_err(|e| format!("att col 33: {e}"))?,
        lookup_count: r.get(34).map_err(|e| format!("att col 34: {e}"))?,
        created_at_unix: r.get(35).map_err(|e| format!("att col 35: {e}"))?,
        updated_at_unix: r.get(36).map_err(|e| format!("att col 36: {e}"))?,
    })
}

pub(super) const ATTEMPT_SELECT_COLS: &str =
    "a.attempt_ref, a.work_id, w.work_key, w.route, a.revision,
    a.admission_seq, a.state, a.payment_outcome, a.fulfillment_outcome, a.rail, a.chain, a.asset,
    a.recipient, a.amount_atomic, a.fee_bound_atomic, a.total_debit_atomic, a.auth_id,
    a.valid_after_unix, a.valid_before_unix, a.auth_draft_json, a.request_canonical_json,
    a.resolved_path, a.method, a.policy_digest, a.approval_ref, a.approved_by_uid,
    a.http_status, a.receipt_json, a.merchant_receipt_json, a.settlement_ref,
    a.finalized_anchor_json, a.execution_source, a.execution_id, a.nonexec_id, a.lookup_count,
    a.created_at_unix, a.updated_at_unix";

pub(super) fn map_work_row(r: &rusqlite::Row<'_>) -> Result<WorkRecord, String> {
    let basis_s: String = r.get(13).map_err(|e| format!("work basis: {e}"))?;
    Ok(WorkRecord {
        work_id: r.get(0).map_err(|e| format!("w col 0: {e}"))?,
        work_key: r.get(1).map_err(|e| format!("w col 1: {e}"))?,
        route: r.get(2).map_err(|e| format!("w col 2: {e}"))?,
        key_fingerprint: r.get(3).map_err(|e| format!("w col 3: {e}"))?,
        intent_digest: r.get(4).map_err(|e| format!("w col 4: {e}"))?,
        params_digest: r.get(5).map_err(|e| format!("w col 5: {e}"))?,
        current_revision: r.get(6).map_err(|e| format!("w col 6: {e}"))?,
        caller_uid: r.get(7).map_err(|e| format!("w col 7: {e}"))?,
        close_seal_seq: r
            .get::<_, Option<i64>>(8)
            .map_err(|e| format!("w col 8: {e}"))?
            .map(|v| v as u64),
        closed_at_unix: r.get(9).map_err(|e| format!("w col 9: {e}"))?,
        closed_by_uid: r.get(10).map_err(|e| format!("w col 10: {e}"))?,
        close_reason: r.get(11).map_err(|e| format!("w col 11: {e}"))?,
        close_attempt_ref: r.get(12).map_err(|e| format!("w col 12: {e}"))?,
        action_basis: ActionBasis::parse(&basis_s)?,
        attempt_count: r.get(14).map_err(|e| format!("w col 14: {e}"))?,
        local_abort_count: r.get(15).map_err(|e| format!("w col 15: {e}"))?,
        created_at_unix: r.get(16).map_err(|e| format!("w col 16: {e}"))?,
        updated_at_unix: r.get(17).map_err(|e| format!("w col 17: {e}"))?,
    })
}

pub(super) fn map_approval_row(r: &rusqlite::Row<'_>) -> Result<ApprovalRecord, String> {
    let rail_s: String = r.get(6).map_err(|e| format!("ap rail: {e}"))?;
    Ok(ApprovalRecord {
        approval_ref: r.get(0).map_err(|e| format!("ap 0: {e}"))?,
        work_key: r.get(1).map_err(|e| format!("ap 1: {e}"))?,
        route: r.get(2).map_err(|e| format!("ap 2: {e}"))?,
        caller_uid: r.get(3).map_err(|e| format!("ap 3: {e}"))?,
        params_digest: r.get(4).map_err(|e| format!("ap 4: {e}"))?,
        policy_digest: r.get(5).map_err(|e| format!("ap 5: {e}"))?,
        rail: RailKind::parse(&rail_s)?,
        chain: r.get(7).map_err(|e| format!("ap 7: {e}"))?,
        asset: r.get(8).map_err(|e| format!("ap 8: {e}"))?,
        recipient: r.get(9).map_err(|e| format!("ap 9: {e}"))?,
        original_quoted_amount: r.get::<_, i64>(10).map_err(|e| format!("ap 10: {e}"))? as u64,
        approved_max_amount: r.get::<_, i64>(11).map_err(|e| format!("ap 11: {e}"))? as u64,
        realm: r.get(12).map_err(|e| format!("ap 12: {e}"))?,
        fee_payer: r
            .get::<_, Option<i64>>(13)
            .map_err(|e| format!("ap 13: {e}"))?
            .map(|v| v != 0),
        frozen_request_digest: r.get(14).map_err(|e| format!("ap 14: {e}"))?,
        frozen_request_json: r.get(15).map_err(|e| format!("ap 15: {e}"))?,
        state: r.get(16).map_err(|e| format!("ap 16: {e}"))?,
        created_at_unix: r.get(17).map_err(|e| format!("ap 17: {e}"))?,
        expires_at_unix: r.get(18).map_err(|e| format!("ap 18: {e}"))?,
        decided_at_unix: r.get(19).map_err(|e| format!("ap 19: {e}"))?,
        invalidation_reason: r.get(20).map_err(|e| format!("ap 20: {e}"))?,
    })
}

fn is_valid_authority_root_mode(mode: u32) -> bool {
    matches!(mode & 0o7777, 0o700 | 0o710 | 0o711)
}

impl AuthorityStore {
    pub fn init(
        canonical_root: &Path,
        cfg: &TargetConfig,
        signer: &LoadedSigner,
        policy_digest: &str,
        anchor_base: Option<&Path>,
    ) -> Result<Self, String> {
        let root_dir =
            open_dir_nofollow(canonical_root).map_err(|e| format!("cannot open root dir: {e}"))?;
        let root_meta = root_dir
            .metadata()
            .map_err(|e| format!("cannot stat root dir: {e}"))?;
        if !root_meta.is_dir()
            || root_meta.uid() != euid()
            || !is_valid_authority_root_mode(root_meta.mode())
        {
            return Err(
                "authority root must be a controller-owned directory with mode 0700, 0710, or 0711"
                    .into(),
            );
        }
        let root_dev_ino =
            fstat_identity(root_dir.as_fd()).map_err(|e| format!("cannot fstat root dir: {e}"))?;

        let anchor_path = match anchor_base {
            Some(p) => p.to_path_buf(),
            None => default_anchor_dir_path()?,
        };
        let anchor_dir = open_verified_anchor_dir(&anchor_path)?;
        let prefix = anchor_prefix(canonical_root);
        let lock_name = format!("{prefix}.lock");
        let witness_filename = format!("{prefix}.witness");
        let witness_tmp_filename = format!("{prefix}.witness.tmp");
        let lock_guard = acquire_lock_file(&anchor_dir, &lock_name)?;

        if read_witness(&anchor_dir, &witness_filename)?.is_some() {
            return Err(
                "external continuity witness already exists for this root; refusing to reinitialize"
                    .into(),
            );
        }

        let db_file = openat_create_new(&root_dir, OsStr::new("effects.sqlite3"), 0o600)
            .map_err(|e| format!("effects.sqlite3 already exists or cannot be created: {e}"))?;
        fchmod_fd(&db_file, 0o600).map_err(|e| format!("chmod effects.sqlite3: {e}"))?;
        drop(db_file);

        let db_path = canonical_root.join("effects.sqlite3");
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| {
            let _ = unlink_in_dir(&root_dir, OsStr::new("effects.sqlite3"));
            format!("sqlite open failed: {e}")
        })?;

        let init_res = (|| -> Result<(), String> {
            activate_wal_and_durability(&conn)?;
            conn.execute_batch(SCHEMA_SQL)
                .map_err(|e| format!("schema init failed: {e}"))?;
            conn.execute_batch(&format!(
                "PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = {EFFECTS_VERSION};"
            ))
            .map_err(|e| format!("sqlite header pragma init failed: {e}"))?;

            let authority_uuid = random_uuid_v4().map_err(|e| format!("uuid: {e}"))?;
            let genesis = seal_genesis_digest(&authority_uuid);
            let now = now_unix_secs();
            let breaker_json = serialize_breaker(&Breaker::new())?;
            let root_str = canonical_root
                .to_str()
                .ok_or_else(|| "root path must be valid UTF-8".to_owned())?;

            let tx = conn
                .unchecked_transaction()
                .map_err(|e| format!("init tx: {e}"))?;
            tx.execute(
                "INSERT INTO authority (
                    id, authority_uuid, root_path, target_origin, rail, chain, asset,
                    payer_address, key_fingerprint, lifecycle_state, pause_reason,
                    admission_seq, continuity_seq, prev_witness_digest, seal_seq,
                    seal_commitment, policy_digest, clock_high_water_unix, clock_discontinuity
                 ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'running', NULL, 0, 0, NULL, 0, ?9, ?10, ?11, NULL)",
                params![
                    authority_uuid,
                    root_str,
                    cfg.authority.origin,
                    cfg.authority.rail.as_str(),
                    cfg.authority.chain,
                    cfg.authority.asset,
                    signer.payer_eip55,
                    signer.key_fingerprint,
                    genesis,
                    policy_digest,
                    now
                ],
            )
            .map_err(|e| format!("insert authority: {e}"))?;
            tx.execute(
                "INSERT INTO traffic_state (id, server_not_before_unix, restriction_reason, breaker_json)
                 VALUES (1, 0, NULL, ?1)",
                params![breaker_json],
            )
            .map_err(|e| format!("insert traffic_state: {e}"))?;
            tx.execute(
                "INSERT INTO allowance (id, asset, admissions_used, sum_used) VALUES (1, ?1, 0, 0)",
                params![cfg.authority.asset],
            )
            .map_err(|e| format!("insert allowance: {e}"))?;
            tx.commit().map_err(|e| format!("init commit: {e}"))?;

            tighten_sqlite_sidecar_modes(&root_dir)?;
            let cp = compute_checkpoint_conn(&conn)?;
            write_witness_atomic(&anchor_dir, &witness_filename, &witness_tmp_filename, &cp)?;
            root_dir
                .sync_all()
                .map_err(|e| format!("fsync root dir: {e}"))?;
            Ok(())
        })();

        if let Err(e) = init_res {
            drop(conn);
            let _ = unlink_in_dir(&root_dir, OsStr::new("effects.sqlite3"));
            let _ = unlink_in_dir(&root_dir, OsStr::new("effects.sqlite3-wal"));
            let _ = unlink_in_dir(&root_dir, OsStr::new("effects.sqlite3-shm"));
            return Err(e);
        }

        Ok(Self {
            root_path: canonical_root.to_path_buf(),
            root_dir: Arc::new(root_dir),
            root_dev_ino,
            anchor_dir,
            witness_filename,
            witness_tmp_filename,
            conn,
            _lock_file: lock_guard,
        })
    }

    pub fn open(
        canonical_root: &Path,
        cfg: &TargetConfig,
        signer: &LoadedSigner,
        anchor_base: Option<&Path>,
    ) -> Result<(Self, u64), String> {
        let root_dir =
            open_dir_nofollow(canonical_root).map_err(|e| format!("cannot open root dir: {e}"))?;
        let root_meta = root_dir
            .metadata()
            .map_err(|e| format!("cannot stat root dir: {e}"))?;
        if !root_meta.is_dir()
            || root_meta.uid() != euid()
            || !is_valid_authority_root_mode(root_meta.mode())
        {
            return Err(
                "authority root must be a controller-owned directory with mode 0700, 0710, or 0711"
                    .into(),
            );
        }
        let root_dev_ino =
            fstat_identity(root_dir.as_fd()).map_err(|e| format!("cannot fstat root dir: {e}"))?;
        verify_sqlite_sidecars_regular(&root_dir)?;
        tighten_sqlite_sidecars_pre_open(&root_dir)?;

        let db_check = openat_nofollow_rdonly_nonblock(&root_dir, OsStr::new("effects.sqlite3"))
            .map_err(|e| format!("cannot open effects.sqlite3: {e}"))?;
        let db_meta = db_check
            .metadata()
            .map_err(|e| format!("cannot stat effects.sqlite3: {e}"))?;
        if !db_meta.is_file()
            || db_meta.uid() != euid()
            || db_meta.nlink() != 1
            || (db_meta.mode() & 0o7777) != 0o600
        {
            return Err(
                "effects.sqlite3 must be regular, controller-owned, nlink=1, mode 0600".into(),
            );
        }
        drop(db_check);

        let anchor_path = match anchor_base {
            Some(p) => p.to_path_buf(),
            None => default_anchor_dir_path()?,
        };
        let anchor_dir = open_verified_anchor_dir(&anchor_path)?;
        let prefix = anchor_prefix(canonical_root);
        let lock_name = format!("{prefix}.lock");
        let witness_filename = format!("{prefix}.witness");
        let witness_tmp_filename = format!("{prefix}.witness.tmp");
        let lock_guard = acquire_lock_file(&anchor_dir, &lock_name)?;

        let db_path = canonical_root.join("effects.sqlite3");
        let ro_conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("sqlite read-only verification open failed: {e}"))?;
        verify_format_and_schema_non_mutating(&ro_conn)?;
        drop(ro_conn);

        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("sqlite open failed: {e}"))?;
        verify_format_and_schema_non_mutating(&conn)?;
        activate_wal_and_durability(&conn)?;
        tighten_sqlite_sidecar_modes(&root_dir)?;

        let (db_cp, auth, _, _, _) = compute_checkpoint_with_health_conn(&conn, now_unix_secs())?;
        verify_seal_chain_conn(&conn, &auth)?;

        let root_str = canonical_root
            .to_str()
            .ok_or_else(|| "root path must be valid UTF-8".to_owned())?;
        if auth.root_path != root_str {
            return Err("authority root_path mismatch against effects.sqlite3".into());
        }
        if auth.target_origin != cfg.authority.origin
            || auth.rail != cfg.authority.rail
            || auth.chain != cfg.authority.chain
            || auth.asset != cfg.authority.asset
            || auth.key_fingerprint != signer.key_fingerprint
        {
            return Err(
                "immutable authority binding mismatch (origin/rail/chain/asset/signing_key cannot change in-place)"
                    .into(),
            );
        }

        let Some(witness_cp) = read_witness(&anchor_dir, &witness_filename)? else {
            return Err("continuity_failed: missing external witness for existing database".into());
        };
        if witness_cp != db_cp {
            let expected_prev = witness_digest(&witness_cp)?;
            let recoverable = witness_cp.authority_uuid == db_cp.authority_uuid
                && db_cp.continuity_seq == witness_cp.continuity_seq.saturating_add(1)
                && auth.prev_witness_digest.as_deref() == Some(expected_prev.as_str());
            if recoverable {
                write_witness_atomic(
                    &anchor_dir,
                    &witness_filename,
                    &witness_tmp_filename,
                    &db_cp,
                )?;
            } else {
                return Err(format!(
                    "continuity_failed: witness mismatch (db c{}/a{} vs witness c{}/a{})",
                    db_cp.continuity_seq,
                    db_cp.admission_seq,
                    witness_cp.continuity_seq,
                    witness_cp.admission_seq
                ));
            }
        }

        let mut store = Self {
            root_path: canonical_root.to_path_buf(),
            root_dir: Arc::new(root_dir),
            root_dev_ino,
            anchor_dir,
            witness_filename,
            witness_tmp_filename,
            conn,
            _lock_file: lock_guard,
        };

        let policy_digest = cfg.policy_digest()?;
        if auth.policy_digest != policy_digest {
            store.update_policy_digest(&policy_digest)?;
        }
        let startup_wall = now_unix_secs();
        if auth.clock_discontinuity.is_none()
            && (startup_wall <= 0
                || auth.clock_high_water_unix.saturating_sub(startup_wall)
                    > CLOCK_BACKWARD_TOLERANCE_SECS)
        {
            store
                .latch_clock_discontinuity("startup_wall_clock_stepped_backward")
                .map_err(|e| format!("clock discontinuity latch failed: {e:?}"))?;
        }
        let recovered = store.recover_orphans()?;
        Ok((store, recovered))
    }

    pub fn root_dir(&self) -> &File {
        &self.root_dir
    }

    pub fn verify_live_root_identity(&self) -> Result<(), String> {
        verify_file_identity_paths(&self.root_path, self.root_dev_ino, &self.conn)
    }

    pub fn shrink_memory(&self) {
        let _ = self.conn.execute_batch("PRAGMA shrink_memory;");
    }

    pub fn periodic_maintenance(&self) -> Result<(), String> {
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        tighten_sqlite_sidecar_modes(&self.root_dir)
    }

    pub fn load_authority(&self) -> Result<AuthorityRow, String> {
        load_authority_conn(&self.conn)
    }

    fn verify_live_continuity(&self) -> Result<WitnessCheckpoint, String> {
        verify_file_identity_paths(&self.root_path, self.root_dev_ino, &self.conn)?;
        verify_sqlite_sidecars_regular(&self.root_dir)?;
        let Some(w) = read_witness(&self.anchor_dir, &self.witness_filename)? else {
            return Err("external witness disappeared during operation".into());
        };
        let db = compute_checkpoint_conn(&self.conn)?;
        if w != db {
            return Err(format!(
                "witness mismatch during operation (db c{}/a{} vs witness c{}/a{})",
                db.continuity_seq, db.admission_seq, w.continuity_seq, w.admission_seq
            ));
        }
        Ok(db)
    }

    pub(super) fn run_witnessed<T>(
        &mut self,
        f: impl FnOnce(&Transaction<'_>, i64) -> Result<(T, Option<String>), StoreWriteError>,
    ) -> Result<T, StoreWriteError> {
        let before_cp = self
            .verify_live_continuity()
            .map_err(StoreWriteError::Continuity)?;
        let prev_digest = witness_digest(&before_cp).map_err(StoreWriteError::Continuity)?;
        let now = now_unix_secs();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("sqlite begin immediate failed: {e}"),
            })?;

        let (result, attempt_ref) = f(&tx, now)?;

        tx.execute(
            "UPDATE authority
             SET continuity_seq = continuity_seq + 1,
                 prev_witness_digest = ?1,
                 clock_high_water_unix = MAX(clock_high_water_unix, ?2)
             WHERE id = 1",
            params![prev_digest, now],
        )
        .map_err(|e| StoreWriteError::PreCommit {
            code: "storage_fault",
            message: format!("bump continuity_seq failed: {e}"),
        })?;

        tx.commit().map_err(|e| StoreWriteError::PreCommit {
            code: "storage_fault",
            message: format!("sqlite commit failed: {e}"),
        })?;

        tighten_sqlite_sidecar_modes(&self.root_dir).map_err(|e| {
            StoreWriteError::PostCommitWitnessFailed {
                attempt_ref: attempt_ref.clone(),
                message: format!("post-commit sidecar tightening failed: {e}"),
            }
        })?;
        let after_cp = compute_checkpoint_conn(&self.conn).map_err(|e| {
            StoreWriteError::PostCommitWitnessFailed {
                attempt_ref: attempt_ref.clone(),
                message: format!("post-commit checkpoint compute failed: {e}"),
            }
        })?;
        write_witness_atomic(
            &self.anchor_dir,
            &self.witness_filename,
            &self.witness_tmp_filename,
            &after_cp,
        )
        .map_err(|e| StoreWriteError::PostCommitWitnessFailed {
            attempt_ref,
            message: format!("post-commit witness sync failed: {e}"),
        })?;
        Ok(result)
    }

    fn update_policy_digest(&mut self, new_digest: &str) -> Result<(), String> {
        self.run_witnessed(|tx, now| {
            tx.execute(
                "UPDATE authority SET policy_digest = ?1 WHERE id = 1",
                params![new_digest],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("update policy_digest: {e}"),
            })?;
            tx.execute(
                "UPDATE approvals
                 SET state = 'invalidated',
                     frozen_request_digest = NULL,
                     frozen_request_json = NULL,
                     decided_at_unix = ?1,
                     invalidation_reason = 'policy_changed'
                 WHERE state = 'pending' AND policy_digest <> ?2",
                params![now, new_digest],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("invalidate stale approvals: {e}"),
            })?;
            Ok(((), None))
        })
        .map_err(|e| format!("{e:?}"))
    }

    fn recover_orphans(&mut self) -> Result<u64, String> {
        let orphans: Vec<(String, String, String)> = {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT attempt_ref, work_id, state FROM attempts WHERE state IN ('admitted', 'probe_sent')",
                )
                .map_err(|e| format!("orphan query prepare: {e}"))?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| format!("orphan query: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("orphan collect: {e}"))?
        };
        if orphans.is_empty() {
            return Ok(0);
        }
        let count = orphans.len() as u64;
        self.run_witnessed(|tx, now| {
            for (attempt_ref, work_id, st) in orphans {
                let kind = AttemptStateKind::parse(&st).map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?;
                let next = OrthogonalState {
                    state: kind,
                    payment: PaymentOutcome::Unknown,
                    fulfillment: FulfillmentOutcome::Unknown,
                    closed: false,
                }
                .apply_orphan_recovery();
                let reason = if kind == AttemptStateKind::ProbeSent {
                    "abandoned_static_cred_probe_on_restart"
                } else {
                    "abandoned_admitted_attempt_on_restart"
                };
                tx.execute(
                    "UPDATE attempts
                     SET state = ?1, payment_outcome = ?2, fulfillment_outcome = ?3, updated_at_unix = ?4
                     WHERE attempt_ref = ?5",
                    params![
                        next.state.as_str(),
                        next.payment.as_str(),
                        next.fulfillment.as_str(),
                        now,
                        attempt_ref
                    ],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("orphan update: {e}"),
                })?;
                tx.execute(
                    "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                     VALUES (?1, ?2, 'uncertain', NULL, 'startup_orphan_recovery', 'system', NULL, ?3, ?4, '{}')",
                    params![work_id, attempt_ref, reason, now],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("orphan evidence: {e}"),
                })?;
                let wk: String = tx
                    .query_row(
                        "SELECT work_key FROM works WHERE work_id = ?1",
                        params![work_id],
                        |r| r.get(0),
                    )
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("read work_key during orphan recovery: {e}"),
                    })?;
                approval::invalidate_pending_approvals_tx(tx, &wk, now, "orphan_recovered")?;
                recompute_work_projection_tx(tx, &work_id, now).map_err(|m| {
                    StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: m,
                    }
                })?;
            }
            Ok(((), None))
        })
        .map_err(|e| format!("orphan recovery failed: {e:?}"))?;
        Ok(count)
    }

    pub fn latch_clock_discontinuity(&mut self, reason: &str) -> Result<(), StoreWriteError> {
        let reason_owned = reason.to_owned();
        self.run_witnessed(|tx, _now| {
            tx.execute(
                "UPDATE authority SET clock_discontinuity = COALESCE(clock_discontinuity, ?1) WHERE id = 1",
                params![reason_owned],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("latch clock discontinuity: {e}"),
            })?;
            Ok(((), None))
        })
    }

    pub fn check_and_latch_clock_discontinuity(
        &mut self,
        effective_now_floor: i64,
    ) -> Result<i64, StoreWriteError> {
        let auth = self
            .load_authority()
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?;
        let wall = now_unix_secs();
        let reference = auth.clock_high_water_unix.max(effective_now_floor);
        if wall <= 0 || reference.saturating_sub(wall) > CLOCK_BACKWARD_TOLERANCE_SECS {
            if auth.clock_discontinuity.is_none() {
                let reason = if wall <= 0 {
                    "invalid_non_positive_wall_clock"
                } else {
                    "wall_clock_stepped_backward"
                };
                self.latch_clock_discontinuity(reason)?;
            }
            return Err(StoreWriteError::PreCommit {
                code: "clock_discontinuity",
                message: "wall clock stepped backward or invalid; run `spent-pay resume` after fixing host clock".into(),
            });
        }
        if let Some(disc) = auth.clock_discontinuity {
            return Err(StoreWriteError::PreCommit {
                code: "clock_discontinuity",
                message: format!("clock discontinuity latched ({disc}); run `spent-pay resume`"),
            });
        }
        Ok(wall
            .max(auth.clock_high_water_unix)
            .max(effective_now_floor))
    }

    pub fn verify_continuity_for_health(
        &self,
        effective_now_floor: i64,
        limits: &LimitsConfig,
    ) -> Result<HealthContinuitySnapshot, String> {
        let pre = verify_file_identity_paths(&self.root_path, self.root_dev_ino, &self.conn)
            .and_then(|()| verify_sqlite_sidecars_regular(&self.root_dir))
            .and_then(|()| {
                read_witness(&self.anchor_dir, &self.witness_filename)?
                    .ok_or_else(|| "external witness disappeared during operation".to_owned())
            });
        let auth_hw = load_authority_conn(&self.conn)?.clock_high_water_unix;
        let effective_now = now_unix_secs().max(auth_hw).max(effective_now_floor);
        let (db_cp, auth, admissions_used, sum_used, approval_stats) =
            compute_checkpoint_with_health_conn(&self.conn, effective_now)?;
        let (continuity_verified, continuity_error) = match pre {
            Ok(w) if w == db_cp => (true, None),
            Ok(w) => (
                false,
                Some(format!(
                    "witness mismatch during operation (db c{}/a{} vs witness c{}/a{})",
                    db_cp.continuity_seq, db_cp.admission_seq, w.continuity_seq, w.admission_seq
                )),
            ),
            Err(e) => (false, Some(e)),
        };
        let committed_works = self.count_works()?;
        let committed_tombstones = self.count_tombstones()?;
        let committed_work_keys = committed_works.saturating_add(committed_tombstones);
        let disjoint_pending = self.count_disjoint_pending_approvals(effective_now, None)?;
        let reserved_work_keys = committed_work_keys.saturating_add(disjoint_pending);
        let committed_unresolved = self.count_unresolved_attempts()?;
        let action_counts = self.compute_work_action_counts(limits)?;
        Ok(HealthContinuitySnapshot {
            auth,
            admissions_used,
            sum_used,
            approval_stats,
            committed_works,
            committed_work_keys,
            reserved_work_keys,
            committed_unresolved,
            action_counts,
            continuity_verified,
            continuity_error,
        })
    }

    pub fn set_lifecycle(
        &mut self,
        state: LifecycleState,
        reason: Option<&str>,
        live_effective_floor: i64,
    ) -> Result<bool, StoreWriteError> {
        let wall = now_unix_secs();
        if state == LifecycleState::Running && wall <= 0 {
            return Err(StoreWriteError::PreCommit {
                code: "clock_discontinuity",
                message: "cannot resume while wall clock is non-positive".into(),
            });
        }
        let auth = self
            .load_authority()
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?;
        let combined_floor = live_effective_floor.max(auth.clock_high_water_unix);
        let rollback_recovery = state == LifecycleState::Running
            && (auth.clock_discontinuity.is_some()
                || combined_floor.saturating_sub(wall) > CLOCK_BACKWARD_TOLERANCE_SECS);
        self.run_witnessed(|tx, now| {
            if rollback_recovery {
                tx.execute(
                    "UPDATE approvals
                     SET state = 'invalidated',
                         frozen_request_digest = NULL,
                         frozen_request_json = NULL,
                         decided_at_unix = ?1,
                         invalidation_reason = 'clock_discontinuity_recovery'
                     WHERE state = 'pending'",
                    params![now],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("invalidate pending approvals on clock recovery: {e}"),
                })?;
                tx.execute(
                    "UPDATE authority
                     SET lifecycle_state = 'running',
                         pause_reason = NULL,
                         clock_discontinuity = NULL,
                         clock_high_water_unix = ?1
                     WHERE id = 1",
                    params![now],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("resume clock recovery update failed: {e}"),
                })?;
            } else {
                let eff_hw = now.max(combined_floor);
                tx.execute(
                    "UPDATE authority
                     SET lifecycle_state = ?1,
                         pause_reason = ?2,
                         clock_high_water_unix = MAX(clock_high_water_unix, ?3)
                     WHERE id = 1",
                    params![state.as_str(), reason, eff_hw],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("lifecycle update failed: {e}"),
                })?;
            }
            Ok((rollback_recovery, None))
        })
    }

    pub fn persist_traffic_state(
        &mut self,
        breaker: &Breaker,
        restriction: Option<&RestrictionObservation>,
    ) -> Result<(), String> {
        let bjson = serialize_breaker(breaker)?;
        if let Some(obs) = restriction {
            self.conn
                .execute(
                    "UPDATE traffic_state
                     SET breaker_json = ?1,
                         server_not_before_unix = MAX(server_not_before_unix, ?2),
                         restriction_reason = CASE WHEN ?2 > server_not_before_unix THEN ?3 ELSE restriction_reason END
                     WHERE id = 1",
                    params![bjson, obs.not_before_unix, obs.reason],
                )
                .map_err(|e| format!("traffic_state update: {e}"))?;
        } else {
            self.conn
                .execute(
                    "UPDATE traffic_state SET breaker_json = ?1 WHERE id = 1",
                    params![bjson],
                )
                .map_err(|e| format!("traffic_state update: {e}"))?;
        }
        Ok(())
    }
}

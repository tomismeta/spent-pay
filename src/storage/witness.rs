#![forbid(unsafe_code)]

use crate::json_strict::{
    Sha256Hasher, canonical_json, decode_strict_object, sha256_hex, sha256_hex_parts,
};
use crate::os::{
    account_home_for_uid, db_has_moved, euid, mkdirat_mode, open_dir_nofollow, openat_create_new,
    openat_nofollow_rdonly_nonblock, openat_rdwr_nofollow, rename_in_dir, stat_path_identity,
    try_lock_exclusive, unlink_in_dir, unlock_file,
};
use crate::storage::{AuthorityRow, load_authority_conn};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const WITNESS_HEADER: &[u8] = b"SPENT-PAY-WITNESS-1\n";
const MAX_WITNESS_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessCheckpoint {
    pub authority_uuid: String,
    pub continuity_seq: u64,
    pub admission_seq: u64,
    pub authority_digest: String,
    pub allowance_digest: String,
    pub approvals_digest: String,
}

#[derive(Clone, Debug, Default)]
pub struct ApprovalHealthStats {
    pub pending_count: usize,
    pub disjoint_pending_count: usize,
    pub oldest_pending_age_secs: Option<u64>,
    pub retained_count: usize,
    pub frozen_bytes_used: usize,
}

pub fn witness_digest(cp: &WitnessCheckpoint) -> Result<String, String> {
    let val = serde_json::to_value(cp).map_err(|e| format!("witness serialize: {e}"))?;
    let canon = canonical_json(&val);
    Ok(sha256_hex_parts(&[
        b"spent-pay.witness.v1\0",
        canon.as_bytes(),
    ]))
}

pub(crate) fn seal_genesis_digest(authority_uuid: &str) -> String {
    sha256_hex_parts(&[b"spent-pay.seal.genesis.v1\0", authority_uuid.as_bytes()])
}

pub(crate) struct TombstoneSealInput<'a> {
    pub seal_seq: u64,
    pub work_key: &'a str,
    pub route: &'a str,
    pub caller_uid: u32,
    pub approval_ref: &'a str,
    pub params_digest: &'a str,
    pub policy_digest: &'a str,
    pub state: &'a str,
    pub decided_at_unix: i64,
    pub operator_uid: Option<u32>,
    pub reason: Option<&'a str>,
}

pub(crate) fn tombstone_seal_step_digest(
    prev_commitment: &str,
    entry: &TombstoneSealInput<'_>,
) -> String {
    let canon = canonical_json(&json!({
        "kind": "tombstone",
        "seal_seq": entry.seal_seq,
        "work_key": entry.work_key,
        "route": entry.route,
        "caller_uid": entry.caller_uid,
        "approval_ref": entry.approval_ref,
        "params_digest": entry.params_digest,
        "policy_digest": entry.policy_digest,
        "state": entry.state,
        "decided_at_unix": entry.decided_at_unix,
        "operator_uid": entry.operator_uid,
        "reason": entry.reason,
    }));
    sha256_hex_parts(&[
        b"spent-pay.seal.step.v1\0",
        prev_commitment.as_bytes(),
        b"\0",
        canon.as_bytes(),
    ])
}

pub(crate) struct CloseoutSealInput<'a> {
    pub seal_seq: u64,
    pub work_id: &'a str,
    pub work_key: &'a str,
    pub closed_at_unix: i64,
    pub closed_by_uid: u32,
    pub close_reason: &'a str,
    pub close_attempt_ref: &'a str,
}

pub(crate) fn closeout_seal_step_digest(
    prev_commitment: &str,
    entry: &CloseoutSealInput<'_>,
) -> String {
    let canon = canonical_json(&json!({
        "kind": "work_closeout",
        "seal_seq": entry.seal_seq,
        "work_id": entry.work_id,
        "work_key": entry.work_key,
        "closed_at_unix": entry.closed_at_unix,
        "closed_by_uid": entry.closed_by_uid,
        "close_reason": entry.close_reason,
        "close_attempt_ref": entry.close_attempt_ref,
    }));
    sha256_hex_parts(&[
        b"spent-pay.seal.step.v1\0",
        prev_commitment.as_bytes(),
        b"\0",
        canon.as_bytes(),
    ])
}

pub(super) fn verify_seal_chain_conn(conn: &Connection, auth: &AuthorityRow) -> Result<(), String> {
    let mut tomb_stmt = conn
        .prepare(
            "SELECT seal_seq, work_key, route, caller_uid, approval_ref, params_digest,
                    policy_digest, state, decided_at_unix, operator_uid, reason
             FROM work_tombstones ORDER BY seal_seq ASC",
        )
        .map_err(|e| format!("seal replay prepare tombstones: {e}"))?;
    let mut close_stmt = conn
        .prepare(
            "SELECT close_seal_seq, work_id, work_key, closed_at_unix, closed_by_uid,
                    close_reason, close_attempt_ref
             FROM works WHERE close_seal_seq IS NOT NULL ORDER BY close_seal_seq ASC",
        )
        .map_err(|e| format!("seal replay prepare closeouts: {e}"))?;

    struct TombItem {
        seal_seq: u64,
        work_key: String,
        route: String,
        caller_uid: u32,
        approval_ref: String,
        params_digest: String,
        policy_digest: String,
        state: String,
        decided_at_unix: i64,
        operator_uid: Option<u32>,
        reason: Option<String>,
    }

    struct CloseItem {
        seal_seq: u64,
        work_id: String,
        work_key: String,
        closed_at_unix: i64,
        closed_by_uid: u32,
        close_reason: String,
        close_attempt_ref: String,
    }

    let tombs: Vec<TombItem> = tomb_stmt
        .query_map([], |r| {
            Ok(TombItem {
                seal_seq: r.get::<_, i64>(0)? as u64,
                work_key: r.get(1)?,
                route: r.get(2)?,
                caller_uid: r.get(3)?,
                approval_ref: r.get(4)?,
                params_digest: r.get(5)?,
                policy_digest: r.get(6)?,
                state: r.get(7)?,
                decided_at_unix: r.get(8)?,
                operator_uid: r.get(9)?,
                reason: r.get(10)?,
            })
        })
        .map_err(|e| format!("seal replay tomb query: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("seal replay tomb collect: {e}"))?;

    let closes: Vec<CloseItem> = close_stmt
        .query_map([], |r| {
            Ok(CloseItem {
                seal_seq: r.get::<_, i64>(0)? as u64,
                work_id: r.get(1)?,
                work_key: r.get(2)?,
                closed_at_unix: r.get(3)?,
                closed_by_uid: r.get(4)?,
                close_reason: r.get(5)?,
                close_attempt_ref: r.get(6)?,
            })
        })
        .map_err(|e| format!("seal replay close query: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("seal replay close collect: {e}"))?;

    let mut ti = 0usize;
    let mut ci = 0usize;
    let mut commitment = seal_genesis_digest(&auth.authority_uuid);
    let mut expected_seq = 1u64;

    loop {
        match (tombs.get(ti), closes.get(ci)) {
            (None, None) => break,
            (Some(t), Some(c)) if t.seal_seq == c.seal_seq => {
                return Err(format!("duplicate seal_seq {}", t.seal_seq));
            }
            (Some(t), Some(c)) if t.seal_seq < c.seal_seq => {
                if t.seal_seq != expected_seq {
                    return Err(format!(
                        "seal chain gap: expected {expected_seq}, got {}",
                        t.seal_seq
                    ));
                }
                commitment = tombstone_seal_step_digest(
                    &commitment,
                    &TombstoneSealInput {
                        seal_seq: t.seal_seq,
                        work_key: &t.work_key,
                        route: &t.route,
                        caller_uid: t.caller_uid,
                        approval_ref: &t.approval_ref,
                        params_digest: &t.params_digest,
                        policy_digest: &t.policy_digest,
                        state: &t.state,
                        decided_at_unix: t.decided_at_unix,
                        operator_uid: t.operator_uid,
                        reason: t.reason.as_deref(),
                    },
                );
                expected_seq += 1;
                ti += 1;
            }
            (Some(_), Some(c)) | (None, Some(c)) => {
                if c.seal_seq != expected_seq {
                    return Err(format!(
                        "seal chain gap: expected {expected_seq}, got {}",
                        c.seal_seq
                    ));
                }
                commitment = closeout_seal_step_digest(
                    &commitment,
                    &CloseoutSealInput {
                        seal_seq: c.seal_seq,
                        work_id: &c.work_id,
                        work_key: &c.work_key,
                        closed_at_unix: c.closed_at_unix,
                        closed_by_uid: c.closed_by_uid,
                        close_reason: &c.close_reason,
                        close_attempt_ref: &c.close_attempt_ref,
                    },
                );
                expected_seq += 1;
                ci += 1;
            }
            (Some(t), None) => {
                if t.seal_seq != expected_seq {
                    return Err(format!(
                        "seal chain gap: expected {expected_seq}, got {}",
                        t.seal_seq
                    ));
                }
                commitment = tombstone_seal_step_digest(
                    &commitment,
                    &TombstoneSealInput {
                        seal_seq: t.seal_seq,
                        work_key: &t.work_key,
                        route: &t.route,
                        caller_uid: t.caller_uid,
                        approval_ref: &t.approval_ref,
                        params_digest: &t.params_digest,
                        policy_digest: &t.policy_digest,
                        state: &t.state,
                        decided_at_unix: t.decided_at_unix,
                        operator_uid: t.operator_uid,
                        reason: t.reason.as_deref(),
                    },
                );
                expected_seq += 1;
                ti += 1;
            }
        }
    }

    if expected_seq - 1 != auth.seal_seq {
        return Err(format!(
            "seal chain count mismatch: replayed {}, authority.seal_seq={}",
            expected_seq - 1,
            auth.seal_seq
        ));
    }
    if commitment != auth.seal_commitment {
        return Err("seal chain commitment mismatch against authority.seal_commitment".into());
    }
    Ok(())
}

pub fn default_anchor_dir_path() -> Result<PathBuf, String> {
    let home = account_home_for_uid(euid())
        .map_err(|e| format!("cannot resolve controller passwd home: {e}"))?;
    Ok(home.join(".spent-pay-targets"))
}

pub(super) fn open_verified_anchor_dir(anchor_path: &Path) -> Result<File, String> {
    match std::fs::symlink_metadata(anchor_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let parent = anchor_path
                .parent()
                .ok_or_else(|| "anchor directory missing parent".to_owned())?;
            let name = anchor_path
                .file_name()
                .ok_or_else(|| "anchor directory missing name".to_owned())?;
            let parent_fd = open_dir_nofollow(parent)
                .map_err(|e| format!("cannot open anchor parent {}: {e}", parent.display()))?;
            match mkdirat_mode(&parent_fd, name, 0o700) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("cannot create anchor dir: {e}")),
            }
        }
        Err(e) => {
            return Err(format!(
                "cannot stat anchor dir {}: {e}",
                anchor_path.display()
            ));
        }
    }
    let dir = open_dir_nofollow(anchor_path)
        .map_err(|e| format!("cannot open anchor dir {}: {e}", anchor_path.display()))?;
    let meta = dir
        .metadata()
        .map_err(|e| format!("cannot stat anchor dir: {e}"))?;
    if !meta.is_dir() || meta.uid() != euid() || (meta.mode() & 0o7777) != 0o700 {
        return Err(format!(
            "anchor directory {} must be controller-owned mode 0700",
            anchor_path.display()
        ));
    }
    Ok(dir)
}

pub(super) fn anchor_prefix(canonical_root: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let hex = sha256_hex(canonical_root.as_os_str().as_bytes());
    hex[..32].to_owned()
}

pub(super) struct AuthorityLockGuard(File);

impl Drop for AuthorityLockGuard {
    fn drop(&mut self) {
        let _ = unlock_file(&self.0);
    }
}

pub(super) fn acquire_lock_file(
    anchor_dir: &File,
    lock_name: &str,
) -> Result<AuthorityLockGuard, String> {
    let lock_file = openat_rdwr_nofollow(anchor_dir, OsStr::new(lock_name), Some(0o600))
        .map_err(|e| format!("cannot open lock file {lock_name}: {e}"))?;
    let meta = lock_file
        .metadata()
        .map_err(|e| format!("cannot stat lock file {lock_name}: {e}"))?;
    if !meta.is_file()
        || meta.uid() != euid()
        || (meta.mode() & 0o7777) != 0o600
        || meta.nlink() != 1
    {
        return Err(format!(
            "lock file {lock_name} must be regular, controller-owned, mode 0600, nlink=1"
        ));
    }
    if !try_lock_exclusive(&lock_file).map_err(|e| format!("flock failed: {e}"))? {
        return Err("another spent-pay daemon already holds the exclusive authority lock".into());
    }
    Ok(AuthorityLockGuard(lock_file))
}

pub(super) fn read_witness(
    anchor_dir: &File,
    witness_name: &str,
) -> Result<Option<WitnessCheckpoint>, String> {
    let mut file = match openat_nofollow_rdonly_nonblock(anchor_dir, OsStr::new(witness_name)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open witness {witness_name}: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat witness {witness_name}: {e}"))?;
    if !meta.is_file()
        || meta.uid() != euid()
        || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
        || meta.nlink() != 1
    {
        return Err(format!(
            "witness file {witness_name} has invalid ownership, permissions, or hardlinks"
        ));
    }
    let mut raw = Vec::new();
    Read::by_ref(&mut file)
        .take((MAX_WITNESS_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read witness: {e}"))?;
    if raw.len() > MAX_WITNESS_BYTES {
        return Err(format!("witness file exceeds {MAX_WITNESS_BYTES} bytes"));
    }
    if !raw.starts_with(WITNESS_HEADER) {
        return Err("invalid or unsupported spent-pay witness header".into());
    }
    let body = &raw[WITNESS_HEADER.len()..];
    let val = decode_strict_object(body, None).map_err(|e| format!("corrupt witness JSON: {e}"))?;
    let cp: WitnessCheckpoint =
        serde_json::from_value(val).map_err(|e| format!("corrupt witness JSON: {e}"))?;
    Ok(Some(cp))
}

pub(super) fn write_witness_atomic(
    anchor_dir: &File,
    witness_name: &str,
    tmp_name: &str,
    cp: &WitnessCheckpoint,
) -> Result<(), String> {
    let val = serde_json::to_value(cp).map_err(|e| format!("witness serialize: {e}"))?;
    let canon = canonical_json(&val);
    let mut payload = Vec::with_capacity(WITNESS_HEADER.len() + canon.len() + 1);
    payload.extend_from_slice(WITNESS_HEADER);
    payload.extend_from_slice(canon.as_bytes());
    payload.push(b'\n');

    let _ = unlink_in_dir(anchor_dir, OsStr::new(tmp_name));
    let mut tmp = openat_create_new(anchor_dir, OsStr::new(tmp_name), 0o600)
        .map_err(|e| format!("cannot create witness temp file: {e}"))?;
    if let Err(e) = tmp.write_all(&payload).and_then(|()| tmp.sync_all()) {
        let _ = unlink_in_dir(anchor_dir, OsStr::new(tmp_name));
        return Err(format!("cannot write/sync witness temp file: {e}"));
    }
    drop(tmp);
    if let Err(e) = rename_in_dir(anchor_dir, OsStr::new(tmp_name), OsStr::new(witness_name)) {
        let _ = unlink_in_dir(anchor_dir, OsStr::new(tmp_name));
        return Err(format!("cannot atomically replace witness: {e}"));
    }
    anchor_dir
        .sync_all()
        .map_err(|e| format!("cannot fsync anchor dir after witness replace: {e}"))?;
    Ok(())
}

pub(super) fn compute_checkpoint_with_health_conn(
    conn: &Connection,
    effective_now: i64,
) -> Result<
    (
        WitnessCheckpoint,
        AuthorityRow,
        u64,
        u64,
        ApprovalHealthStats,
    ),
    String,
> {
    let auth = load_authority_conn(conn)?;
    let authority_canon = canonical_json(&json!({
        "authority_uuid": auth.authority_uuid,
        "root_path": auth.root_path,
        "target_origin": auth.target_origin,
        "rail": auth.rail.as_str(),
        "chain": auth.chain,
        "asset": auth.asset,
        "payer_address": auth.payer_address,
        "key_fingerprint": auth.key_fingerprint,
        "lifecycle_state": auth.lifecycle.as_str(),
        "pause_reason": auth.pause_reason,
        "admission_seq": auth.admission_seq,
        "continuity_seq": auth.continuity_seq,
        "prev_witness_digest": auth.prev_witness_digest,
        "seal_seq": auth.seal_seq,
        "seal_commitment": auth.seal_commitment,
        "policy_digest": auth.policy_digest,
        "clock_high_water_unix": auth.clock_high_water_unix,
        "clock_discontinuity": auth.clock_discontinuity,
    }));
    let authority_digest =
        sha256_hex_parts(&[b"spent-pay.authority.v1\0", authority_canon.as_bytes()]);

    let (asset_col, admissions_used, sum_used): (String, i64, i64) = conn
        .query_row(
            "SELECT asset, admissions_used, sum_used FROM allowance WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| format!("failed to load allowance row: {e}"))?;
    let allowance_canon = canonical_json(&json!({
        "asset": asset_col,
        "admissions_used": admissions_used,
        "sum_used": sum_used,
    }));
    let allowance_digest =
        sha256_hex_parts(&[b"spent-pay.allowance.v1\0", allowance_canon.as_bytes()]);

    let mut stmt = conn
        .prepare(
            "SELECT a.approval_ref, a.work_key, a.route, a.caller_uid, a.params_digest, a.policy_digest,
                    a.rail, a.chain, a.asset, a.recipient, a.original_quoted_amount, a.approved_max_amount,
                    a.realm, a.fee_payer, a.frozen_request_digest, a.state, a.created_at_unix,
                    a.expires_at_unix, a.decided_at_unix, a.invalidation_reason,
                    COALESCE(octet_length(a.frozen_request_json), 0),
                    EXISTS(SELECT 1 FROM works w WHERE w.work_key = a.work_key)
             FROM approvals a ORDER BY a.approval_ref ASC",
        )
        .map_err(|e| format!("failed to prepare approvals digest query: {e}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| format!("failed to query approvals for digest: {e}"))?;
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"spent-pay.approvals.v1\0");
    let mut stats = ApprovalHealthStats::default();
    let mut oldest_pending: Option<i64> = None;

    while let Some(r) = rows
        .next()
        .map_err(|e| format!("failed to read approval row: {e}"))?
    {
        let approval_ref: String = r.get(0).map_err(|e| format!("col 0: {e}"))?;
        let work_key: String = r.get(1).map_err(|e| format!("col 1: {e}"))?;
        let route: String = r.get(2).map_err(|e| format!("col 2: {e}"))?;
        let caller_uid: u32 = r.get(3).map_err(|e| format!("col 3: {e}"))?;
        let params_digest: String = r.get(4).map_err(|e| format!("col 4: {e}"))?;
        let policy_digest: String = r.get(5).map_err(|e| format!("col 5: {e}"))?;
        let rail: String = r.get(6).map_err(|e| format!("col 6: {e}"))?;
        let chain: String = r.get(7).map_err(|e| format!("col 7: {e}"))?;
        let asset: String = r.get(8).map_err(|e| format!("col 8: {e}"))?;
        let recipient: String = r.get(9).map_err(|e| format!("col 9: {e}"))?;
        let orig_amt: i64 = r.get(10).map_err(|e| format!("col 10: {e}"))?;
        let max_amt: i64 = r.get(11).map_err(|e| format!("col 11: {e}"))?;
        let realm: Option<String> = r.get(12).map_err(|e| format!("col 12: {e}"))?;
        let fee_payer: Option<i64> = r.get(13).map_err(|e| format!("col 13: {e}"))?;
        let frozen_digest: Option<String> = r.get(14).map_err(|e| format!("col 14: {e}"))?;
        let state: String = r.get(15).map_err(|e| format!("col 15: {e}"))?;
        let created_at: i64 = r.get(16).map_err(|e| format!("col 16: {e}"))?;
        let expires_at: i64 = r.get(17).map_err(|e| format!("col 17: {e}"))?;
        let decided_at: Option<i64> = r.get(18).map_err(|e| format!("col 18: {e}"))?;
        let inv_reason: Option<String> = r.get(19).map_err(|e| format!("col 19: {e}"))?;
        let frozen_bytes = usize::try_from(r.get::<_, i64>(20).unwrap_or(0)).unwrap_or(0);
        let has_work = r.get::<_, i64>(21).unwrap_or(0) != 0;

        stats.retained_count += 1;
        stats.frozen_bytes_used = stats.frozen_bytes_used.saturating_add(frozen_bytes);
        if state == "pending" && expires_at > effective_now {
            stats.pending_count += 1;
            if !has_work {
                stats.disjoint_pending_count += 1;
            }
            oldest_pending = Some(oldest_pending.map_or(created_at, |o| o.min(created_at)));
        }

        let row_canon = canonical_json(&json!({
            "approval_ref": approval_ref,
            "work_key": work_key,
            "route": route,
            "caller_uid": caller_uid,
            "params_digest": params_digest,
            "policy_digest": policy_digest,
            "rail": rail,
            "chain": chain,
            "asset": asset,
            "recipient": recipient,
            "original_quoted_amount": orig_amt,
            "approved_max_amount": max_amt,
            "realm": realm,
            "fee_payer": fee_payer,
            "frozen_request_digest": frozen_digest,
            "state": state,
            "created_at_unix": created_at,
            "expires_at_unix": expires_at,
            "decided_at_unix": decided_at,
            "invalidation_reason": inv_reason,
        }));
        hasher.update(row_canon.as_bytes());
        hasher.update(b"\n");
    }
    stats.oldest_pending_age_secs =
        oldest_pending.map(|c| u64::try_from(effective_now.saturating_sub(c).max(0)).unwrap_or(0));

    let cp = WitnessCheckpoint {
        authority_uuid: auth.authority_uuid.clone(),
        continuity_seq: auth.continuity_seq,
        admission_seq: auth.admission_seq,
        authority_digest,
        allowance_digest,
        approvals_digest: hasher.finish_hex(),
    };
    Ok((cp, auth, admissions_used as u64, sum_used as u64, stats))
}

pub(super) fn compute_checkpoint_conn(conn: &Connection) -> Result<WitnessCheckpoint, String> {
    Ok(compute_checkpoint_with_health_conn(conn, 0)?.0)
}

pub(super) fn verify_file_identity_paths(
    root_path: &Path,
    expected_dev_ino: (u64, u64),
    conn: &Connection,
) -> Result<(), String> {
    let cur = stat_path_identity(root_path)
        .map_err(|e| format!("root path disappeared or unstatable: {e}"))?;
    if cur != expected_dev_ino {
        return Err("root directory was replaced during operation; failing closed".into());
    }
    if db_has_moved(conn).map_err(|e| format!("sqlite continuity check failed: {e}"))? {
        return Err("effects.sqlite3 moved or unlinked during operation; failing closed".into());
    }
    Ok(())
}

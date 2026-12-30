#![forbid(unsafe_code)]

use super::{
    ATTEMPT_SELECT_COLS, ApprovalRecord, AttemptRecord, AuthorityStore, EvidenceRow,
    TombstoneRecord, WorkRecord, map_approval_row, map_attempt_row, map_work_row,
};
use crate::config::{LimitsConfig, TargetConfig};
use crate::work::{
    ActionBasis, AttemptStateKind, WorkActionCounts, WorkDisposition,
    classify_health_action_bucket, derive_work_disposition, empty_work_summary,
    fold_attempt_into_summary,
};
use rusqlite::{OptionalExtension, params};
use std::collections::HashMap;

pub(super) const UNRESOLVED_ATTEMPT_COUNT_SQL: &str =
    "SELECT COUNT(*) FROM attempts a JOIN works w ON w.work_id = a.work_id
     WHERE a.state IN ('probe_sent', 'admitted', 'outcome_unknown', 'payment_settled_unfulfilled', 'payment_expired_unexecuted', 'quarantined_unpaid_success', 'disputed')
       AND (w.close_seal_seq IS NULL OR a.state = 'disputed')";

pub(super) const DISJOINT_PENDING_APPROVAL_COUNT_SQL: &str = "SELECT COUNT(*) FROM approvals a
     WHERE a.state = 'pending'
       AND a.expires_at_unix > ?1
       AND a.work_key <> ?2
       AND NOT EXISTS (SELECT 1 FROM works w WHERE w.work_key = a.work_key)
       AND NOT EXISTS (SELECT 1 FROM work_tombstones t WHERE t.work_key = a.work_key)";

impl AuthorityStore {
    pub fn sum_used(&self) -> Result<u64, String> {
        let v: i64 = self
            .conn
            .query_row("SELECT sum_used FROM allowance WHERE id = 1", [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("allowance read: {e}"))?;
        Ok(v as u64)
    }

    pub fn count_works(&self) -> Result<u64, String> {
        let c: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM works", [], |r| r.get(0))
            .map_err(|e| format!("count works: {e}"))?;
        Ok(c as u64)
    }

    pub fn count_tombstones(&self) -> Result<u64, String> {
        let c: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM work_tombstones", [], |r| r.get(0))
            .map_err(|e| format!("count tombstones: {e}"))?;
        Ok(c as u64)
    }

    pub fn count_work_keys(&self) -> Result<u64, String> {
        let c: i64 = self
            .conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM works) + (SELECT COUNT(*) FROM work_tombstones)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("count work keys: {e}"))?;
        Ok(c as u64)
    }

    pub fn count_disjoint_pending_approvals(
        &self,
        effective_now: i64,
        exclude_work_key: Option<&str>,
    ) -> Result<u64, String> {
        let excl = exclude_work_key.unwrap_or("");
        let c: i64 = self
            .conn
            .query_row(
                DISJOINT_PENDING_APPROVAL_COUNT_SQL,
                params![effective_now, excl],
                |r| r.get(0),
            )
            .map_err(|e| format!("count disjoint pending approvals: {e}"))?;
        Ok(c as u64)
    }

    pub fn count_reserved_work_keys(
        &self,
        effective_now: i64,
        exclude_work_key: Option<&str>,
    ) -> Result<u64, String> {
        let works = self.count_works()?;
        let tombstones = self.count_tombstones()?;
        let pending = self.count_disjoint_pending_approvals(effective_now, exclude_work_key)?;
        Ok(works.saturating_add(tombstones).saturating_add(pending))
    }

    pub fn count_unresolved_works(&self) -> Result<u64, String> {
        let c: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM works WHERE action_basis IN ('unresolved', 'admitted', 'after_not_executed')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("count unresolved works: {e}"))?;
        Ok(c as u64)
    }

    pub fn count_unresolved_attempts(&self) -> Result<u32, String> {
        let c: i64 = self
            .conn
            .query_row(UNRESOLVED_ATTEMPT_COUNT_SQL, [], |r| r.get(0))
            .map_err(|e| format!("count unresolved: {e}"))?;
        Ok(c as u32)
    }

    pub fn compute_work_action_counts(
        &self,
        limits: &LimitsConfig,
    ) -> Result<WorkActionCounts, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT action_basis, current_revision, attempt_count, local_abort_count
                 FROM works
                 WHERE action_basis IN ('unresolved', 'admitted', 'after_local_abort', 'after_not_executed')",
            )
            .map_err(|e| format!("action counts prepare: {e}"))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("action counts query: {e}"))?;
        let mut counts = WorkActionCounts::default();
        while let Some(r) = rows
            .next()
            .map_err(|e| format!("action counts next: {e}"))?
        {
            let basis_s: String = r.get(0).map_err(|e| format!("action basis col: {e}"))?;
            let cur_rev: u32 = r.get(1).map_err(|e| format!("cur_rev col: {e}"))?;
            let att_cnt: u32 = r.get(2).map_err(|e| format!("att_cnt col: {e}"))?;
            let abort_cnt: u32 = r.get(3).map_err(|e| format!("abort_cnt col: {e}"))?;
            let basis = ActionBasis::parse(&basis_s)?;
            counts.record(classify_health_action_bucket(
                basis,
                cur_rev,
                att_cnt,
                abort_cnt,
                limits.max_attempts_per_work,
                limits.max_revisions_per_work,
                limits.max_local_aborts_per_revision,
            ));
        }
        Ok(counts)
    }

    pub fn find_tombstone(&self, work_key: &str) -> Result<Option<TombstoneRecord>, String> {
        self.conn
            .query_row(
                "SELECT work_key, seal_seq, route, caller_uid, approval_ref, params_digest,
                        policy_digest, state, decided_at_unix, operator_uid, reason
                 FROM work_tombstones WHERE work_key = ?1",
                params![work_key],
                |r| {
                    Ok(TombstoneRecord {
                        work_key: r.get(0)?,
                        seal_seq: r.get::<_, i64>(1)? as u64,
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
                },
            )
            .optional()
            .map_err(|e| format!("tombstone lookup: {e}"))
    }

    pub fn find_work_by_key(&self, work_key: &str) -> Result<Option<WorkRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT work_id, work_key, route, key_fingerprint, intent_digest, params_digest,
                        current_revision, caller_uid, close_seal_seq, closed_at_unix,
                        closed_by_uid, close_reason, close_attempt_ref, action_basis,
                        attempt_count, local_abort_count, created_at_unix, updated_at_unix
                 FROM works WHERE work_key = ?1",
            )
            .map_err(|e| format!("work lookup prepare: {e}"))?;
        let mut rows = stmt
            .query(params![work_key])
            .map_err(|e| format!("work lookup query: {e}"))?;
        match rows.next().map_err(|e| format!("work lookup next: {e}"))? {
            Some(r) => Ok(Some(map_work_row(r)?)),
            None => Ok(None),
        }
    }

    pub fn find_work_by_id(&self, work_id: &str) -> Result<Option<WorkRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT work_id, work_key, route, key_fingerprint, intent_digest, params_digest,
                        current_revision, caller_uid, close_seal_seq, closed_at_unix,
                        closed_by_uid, close_reason, close_attempt_ref, action_basis,
                        attempt_count, local_abort_count, created_at_unix, updated_at_unix
                 FROM works WHERE work_id = ?1",
            )
            .map_err(|e| format!("work by id prepare: {e}"))?;
        let mut rows = stmt
            .query(params![work_id])
            .map_err(|e| format!("work by id query: {e}"))?;
        match rows.next().map_err(|e| format!("work by id next: {e}"))? {
            Some(r) => Ok(Some(map_work_row(r)?)),
            None => Ok(None),
        }
    }

    pub fn list_attempts_for_work(&self, work_id: &str) -> Result<Vec<AttemptRecord>, String> {
        let sql = format!(
            "SELECT {ATTEMPT_SELECT_COLS}
             FROM attempts a JOIN works w ON w.work_id = a.work_id
             WHERE a.work_id = ?1 ORDER BY a.admission_seq ASC"
        );
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| format!("list attempts prepare: {e}"))?;
        let mut rows = stmt
            .query(params![work_id])
            .map_err(|e| format!("list attempts query: {e}"))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| format!("list attempts next: {e}"))?
        {
            out.push(map_attempt_row(r)?);
        }
        Ok(out)
    }

    pub fn find_attempt(&self, attempt_ref: &str) -> Result<Option<AttemptRecord>, String> {
        let sql = format!(
            "SELECT {ATTEMPT_SELECT_COLS}
             FROM attempts a JOIN works w ON w.work_id = a.work_id
             WHERE a.attempt_ref = ?1"
        );
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| format!("find attempt prepare: {e}"))?;
        let mut rows = stmt
            .query(params![attempt_ref])
            .map_err(|e| format!("find attempt query: {e}"))?;
        match rows.next().map_err(|e| format!("find attempt next: {e}"))? {
            Some(r) => Ok(Some(map_attempt_row(r)?)),
            None => Ok(None),
        }
    }

    pub fn list_evidence_for_work(
        &self,
        work_id: &str,
        after_id: i64,
        limit: usize,
    ) -> Result<(Vec<EvidenceRow>, bool), String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, work_id, attempt_ref, kind, value_id, source, provenance,
                        operator_uid, reason, observed_at_unix, metadata_json
                 FROM evidence WHERE work_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3",
            )
            .map_err(|e| format!("evidence prepare: {e}"))?;
        let rows: Vec<EvidenceRow> = stmt
            .query_map(params![work_id, after_id, (limit + 1) as i64], |r| {
                Ok(EvidenceRow {
                    id: r.get(0)?,
                    work_id: r.get(1)?,
                    attempt_ref: r.get(2)?,
                    kind: r.get(3)?,
                    value_id: r.get(4)?,
                    source: r.get(5)?,
                    provenance: r.get(6)?,
                    operator_uid: r.get(7)?,
                    reason: r.get(8)?,
                    observed_at_unix: r.get(9)?,
                    metadata_json: r.get(10)?,
                })
            })
            .map_err(|e| format!("evidence query: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("evidence collect: {e}"))?;
        let has_more = rows.len() > limit;
        let items = rows.into_iter().take(limit).collect();
        Ok((items, has_more))
    }

    pub fn find_approval_by_work_key(
        &self,
        work_key: &str,
    ) -> Result<Option<ApprovalRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT approval_ref, work_key, route, caller_uid, params_digest, policy_digest,
                        rail, chain, asset, recipient, original_quoted_amount, approved_max_amount,
                        realm, fee_payer, frozen_request_digest, frozen_request_json, state,
                        created_at_unix, expires_at_unix, decided_at_unix, invalidation_reason
                 FROM approvals WHERE work_key = ?1",
            )
            .map_err(|e| format!("approval by wk prepare: {e}"))?;
        let mut rows = stmt
            .query(params![work_key])
            .map_err(|e| format!("approval by wk query: {e}"))?;
        match rows
            .next()
            .map_err(|e| format!("approval by wk next: {e}"))?
        {
            Some(r) => Ok(Some(map_approval_row(r)?)),
            None => Ok(None),
        }
    }

    pub fn find_approval_by_ref(
        &self,
        approval_ref: &str,
    ) -> Result<Option<ApprovalRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT approval_ref, work_key, route, caller_uid, params_digest, policy_digest,
                        rail, chain, asset, recipient, original_quoted_amount, approved_max_amount,
                        realm, fee_payer, frozen_request_digest, frozen_request_json, state,
                        created_at_unix, expires_at_unix, decided_at_unix, invalidation_reason
                 FROM approvals WHERE approval_ref = ?1",
            )
            .map_err(|e| format!("approval by ref prepare: {e}"))?;
        let mut rows = stmt
            .query(params![approval_ref])
            .map_err(|e| format!("approval by ref query: {e}"))?;
        match rows
            .next()
            .map_err(|e| format!("approval by ref next: {e}"))?
        {
            Some(r) => Ok(Some(map_approval_row(r)?)),
            None => Ok(None),
        }
    }

    pub fn list_attempt_states_for_works(
        &self,
        work_ids: &[&str],
    ) -> Result<HashMap<String, Vec<(u32, AttemptStateKind)>>, String> {
        let mut out: HashMap<String, Vec<(u32, AttemptStateKind)>> =
            HashMap::with_capacity(work_ids.len());
        if work_ids.is_empty() {
            return Ok(out);
        }
        let placeholders = std::iter::repeat_n("?", work_ids.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT work_id, revision, state FROM attempts WHERE work_id IN ({placeholders})"
        );
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| format!("list attempt states prepare: {e}"))?;
        let mut rows = stmt
            .query(rusqlite::params_from_iter(work_ids.iter().copied()))
            .map_err(|e| format!("list attempt states query: {e}"))?;
        while let Some(r) = rows
            .next()
            .map_err(|e| format!("list attempt states next: {e}"))?
        {
            let wid: String = r.get(0).map_err(|e| format!("att state wid: {e}"))?;
            let rev: u32 = r.get(1).map_err(|e| format!("att state rev: {e}"))?;
            let state_s: String = r.get(2).map_err(|e| format!("att state col: {e}"))?;
            let kind = AttemptStateKind::parse(&state_s)?;
            out.entry(wid).or_default().push((rev, kind));
        }
        Ok(out)
    }

    pub fn disposition_for_work(
        &self,
        work: &WorkRecord,
        attempts: &[AttemptRecord],
        cfg: &TargetConfig,
    ) -> WorkDisposition {
        let mut summary = empty_work_summary(
            work.close_seal_seq.is_some(),
            work.current_revision.saturating_add(1),
            cfg.authority.limits.max_attempts_per_work,
            cfg.authority.limits.max_revisions_per_work,
            cfg.authority.limits.max_local_aborts_per_revision,
        );
        for att in attempts {
            summary =
                fold_attempt_into_summary(summary, work.current_revision, att.revision, att.state);
        }
        derive_work_disposition(summary)
    }

    pub fn disposition_for_work_states(
        &self,
        work: &WorkRecord,
        attempt_states: &[(u32, AttemptStateKind)],
        cfg: &TargetConfig,
    ) -> WorkDisposition {
        let mut summary = empty_work_summary(
            work.close_seal_seq.is_some(),
            work.current_revision.saturating_add(1),
            cfg.authority.limits.max_attempts_per_work,
            cfg.authority.limits.max_revisions_per_work,
            cfg.authority.limits.max_local_aborts_per_revision,
        );
        for &(rev, state) in attempt_states {
            summary = fold_attempt_into_summary(summary, work.current_revision, rev, state);
        }
        derive_work_disposition(summary)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_works(
        &self,
        caller_uid_filter: Option<u32>,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        unresolved_only: bool,
        limits: &LimitsConfig,
        limit: usize,
        after: Option<(i64, &str)>,
    ) -> Result<(Vec<WorkRecord>, bool), String> {
        let mut sql = String::from(
            "SELECT work_id, work_key, route, key_fingerprint, intent_digest, params_digest,
                    current_revision, caller_uid, close_seal_seq, closed_at_unix,
                    closed_by_uid, close_reason, close_attempt_ref, action_basis,
                    attempt_count, local_abort_count, created_at_unix, updated_at_unix
             FROM works WHERE 1=1",
        );
        let mut dyn_params: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(uid) = caller_uid_filter {
            sql.push_str(" AND caller_uid = ?");
            dyn_params.push(rusqlite::types::Value::Integer(i64::from(uid)));
        }
        if let Some(route) = route_filter {
            sql.push_str(" AND route = ?");
            dyn_params.push(rusqlite::types::Value::Text(route.to_owned()));
        }
        if let Some(since) = since_unix {
            sql.push_str(" AND updated_at_unix >= ?");
            dyn_params.push(rusqlite::types::Value::Integer(since));
        }
        if unresolved_only {
            sql.push_str(
                " AND action_basis IN ('unresolved', 'admitted', 'after_not_executed', 'after_local_abort') AND (action_basis <> 'after_local_abort' OR local_abort_count >= ? OR attempt_count >= ?)",
            );
            dyn_params.push(rusqlite::types::Value::Integer(i64::from(
                limits.max_local_aborts_per_revision,
            )));
            dyn_params.push(rusqlite::types::Value::Integer(i64::from(
                limits.max_attempts_per_work,
            )));
        }
        if let Some((u_ts, wid)) = after {
            sql.push_str(" AND updated_at_unix <= ? AND (updated_at_unix < ? OR work_id > ?)");
            dyn_params.push(rusqlite::types::Value::Integer(u_ts));
            dyn_params.push(rusqlite::types::Value::Integer(u_ts));
            dyn_params.push(rusqlite::types::Value::Text(wid.to_owned()));
        }
        sql.push_str(" ORDER BY updated_at_unix DESC, work_id ASC LIMIT ?");
        dyn_params.push(rusqlite::types::Value::Integer((limit + 1) as i64));

        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| format!("list works prepare: {e}"))?;
        let mut rows = stmt
            .query(rusqlite::params_from_iter(dyn_params))
            .map_err(|e| format!("list works query: {e}"))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(|e| format!("list works next: {e}"))? {
            out.push(map_work_row(r)?);
        }
        let has_more = out.len() > limit;
        out.truncate(limit);
        Ok((out, has_more))
    }

    pub fn list_pending_approvals(
        &self,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        limit: usize,
        after: Option<(i64, &str)>,
        effective_now: i64,
    ) -> Result<(Vec<ApprovalRecord>, bool), String> {
        let mut sql = String::from(
            "SELECT approval_ref, work_key, route, caller_uid, params_digest, policy_digest,
                    rail, chain, asset, recipient, original_quoted_amount, approved_max_amount,
                    realm, fee_payer, frozen_request_digest, frozen_request_json, state,
                    created_at_unix, expires_at_unix, decided_at_unix, invalidation_reason
             FROM approvals WHERE state = 'pending' AND expires_at_unix > ?",
        );
        let mut dyn_params: Vec<rusqlite::types::Value> =
            vec![rusqlite::types::Value::Integer(effective_now)];
        if let Some(route) = route_filter {
            sql.push_str(" AND route = ?");
            dyn_params.push(rusqlite::types::Value::Text(route.to_owned()));
        }
        if let Some(since) = since_unix {
            sql.push_str(" AND created_at_unix >= ?");
            dyn_params.push(rusqlite::types::Value::Integer(since));
        }
        if let Some((c_ts, aref)) = after {
            sql.push_str(" AND created_at_unix <= ? AND (created_at_unix < ? OR approval_ref > ?)");
            dyn_params.push(rusqlite::types::Value::Integer(c_ts));
            dyn_params.push(rusqlite::types::Value::Integer(c_ts));
            dyn_params.push(rusqlite::types::Value::Text(aref.to_owned()));
        }
        sql.push_str(" ORDER BY created_at_unix DESC, approval_ref ASC LIMIT ?");
        dyn_params.push(rusqlite::types::Value::Integer((limit + 1) as i64));

        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| format!("list approvals prepare: {e}"))?;
        let mut rows = stmt
            .query(rusqlite::params_from_iter(dyn_params))
            .map_err(|e| format!("list approvals query: {e}"))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| format!("list approvals next: {e}"))?
        {
            out.push(map_approval_row(r)?);
        }
        let has_more = out.len() > limit;
        out.truncate(limit);
        Ok((out, has_more))
    }
}

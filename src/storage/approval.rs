#![forbid(unsafe_code)]

use super::evidence::close_work_sealed_tx;
use super::witness::{TombstoneSealInput, tombstone_seal_step_digest};
use super::{
    ApprovalRecord, AuthorityStore, FrozenPaymentRequest, MAX_APPROVAL_FROZEN_BYTES,
    MAX_APPROVAL_ROW_BYTES, MAX_PENDING_APPROVALS, MAX_RETAINED_APPROVALS, StoreWriteError,
    TombstoneRecord, recompute_work_projection_tx,
};
use crate::config::{ResolvedCallRequest, TargetConfig};
use crate::json_strict::sha256_hex_parts;
use crate::os::random_uuid_v4;
use crate::rail::ChallengeQuote;
use crate::rail::crypto::to_eip55;
use rusqlite::{OptionalExtension, Transaction, params};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalDenialResult {
    pub approval_ref: String,
    pub work_key: String,
    pub state: String,
}

pub(super) fn invalidate_pending_approvals_tx(
    tx: &Transaction<'_>,
    work_key: &str,
    now: i64,
    reason: &str,
) -> Result<(), StoreWriteError> {
    tx.execute(
        "UPDATE approvals
         SET state = 'invalidated',
             frozen_request_digest = NULL,
             frozen_request_json = NULL,
             decided_at_unix = ?1,
             invalidation_reason = ?2
         WHERE work_key = ?3 AND state = 'pending'",
        params![now, reason, work_key],
    )
    .map_err(|e| StoreWriteError::PreCommit {
        code: "storage_fault",
        message: format!("invalidate pending approvals: {e}"),
    })?;
    Ok(())
}

pub(super) fn count_disjoint_pending_approvals_tx(
    tx: &Transaction<'_>,
    effective_now: i64,
    exclude_work_key: Option<&str>,
) -> Result<u64, StoreWriteError> {
    let excl = exclude_work_key.unwrap_or("");
    let c: i64 = tx
        .query_row(
            super::query::DISJOINT_PENDING_APPROVAL_COUNT_SQL,
            params![effective_now, excl],
            |r| r.get(0),
        )
        .map_err(|e| StoreWriteError::PreCommit {
            code: "storage_fault",
            message: format!("count disjoint pending approvals: {e}"),
        })?;
    Ok(c as u64)
}

pub(super) fn count_reserved_work_keys_tx(
    tx: &Transaction<'_>,
    effective_now: i64,
    exclude_work_key: Option<&str>,
) -> Result<u64, StoreWriteError> {
    let committed: i64 = tx
        .query_row(
            "SELECT (SELECT COUNT(*) FROM works) + (SELECT COUNT(*) FROM work_tombstones)",
            [],
            |r| r.get(0),
        )
        .map_err(|e| StoreWriteError::PreCommit {
            code: "storage_fault",
            message: format!("count committed work keys: {e}"),
        })?;
    let pending = count_disjoint_pending_approvals_tx(tx, effective_now, exclude_work_key)?;
    Ok((committed as u64).saturating_add(pending))
}

impl AuthorityStore {
    pub fn invalidate_pending_approval(
        &mut self,
        approval_ref: &str,
        reason: &str,
        effective_now_floor: i64,
    ) -> Result<(), StoreWriteError> {
        let aref = approval_ref.to_owned();
        let rsn = reason.to_owned();
        self.run_witnessed(|tx, now| {
            let eff = now.max(effective_now_floor);
            tx.execute(
                "UPDATE authority SET clock_high_water_unix = MAX(clock_high_water_unix, ?1) WHERE id = 1",
                params![eff],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("bump high water on invalidate: {e}"),
            })?;
            tx.execute(
                "UPDATE approvals
                 SET state = 'invalidated',
                     frozen_request_digest = NULL,
                     frozen_request_json = NULL,
                     decided_at_unix = ?1,
                     invalidation_reason = ?2
                 WHERE approval_ref = ?3 AND state = 'pending'",
                params![eff, rsn, aref],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("invalidate pending approval: {e}"),
            })?;
            Ok(((), None))
        })
    }

    pub fn mark_approval_expired(
        &mut self,
        approval_ref: &str,
        effective_now: i64,
    ) -> Result<(), StoreWriteError> {
        let aref = approval_ref.to_owned();
        self.run_witnessed(|tx, now| {
            let eff = now.max(effective_now);
            tx.execute(
                "UPDATE authority SET clock_high_water_unix = MAX(clock_high_water_unix, ?1) WHERE id = 1",
                params![eff],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("bump high water on expiry: {e}"),
            })?;
            tx.execute(
                "UPDATE approvals
                 SET state = 'expired',
                     frozen_request_digest = NULL,
                     frozen_request_json = NULL,
                     decided_at_unix = ?1
                 WHERE approval_ref = ?2 AND state = 'pending' AND expires_at_unix <= ?1",
                params![eff, aref],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("mark approval expired: {e}"),
            })?;
            Ok(((), None))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_or_replay_approval(
        &mut self,
        work_key: &str,
        req: &ResolvedCallRequest,
        caller_uid: u32,
        cfg: &TargetConfig,
        policy_digest: &str,
        quote: &ChallengeQuote,
        ttl_secs: u64,
        frozen: &FrozenPaymentRequest,
        effective_now_floor: i64,
    ) -> Result<ApprovalRecord, StoreWriteError> {
        let effective_now = self.check_and_latch_clock_discontinuity(effective_now_floor)?;
        let frozen_json =
            serde_json::to_string(frozen).map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("serialize frozen request: {e}"),
            })?;
        if frozen_json.len() > MAX_APPROVAL_ROW_BYTES {
            return Err(StoreWriteError::PreCommit {
                code: "frame_too_large",
                message: format!("frozen approval exceeds {MAX_APPROVAL_ROW_BYTES} bytes"),
            });
        }
        let frozen_digest = sha256_hex_parts(&[b"spent-pay.frozen.v1\0", frozen_json.as_bytes()]);
        let approval_ref = format!(
            "apr-{}",
            random_uuid_v4().map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: e.to_string(),
            })?
        );
        let asset_eip55 = to_eip55(quote.asset);
        let rec_eip55 = to_eip55(quote.recipient);

        let ref_out = self.run_witnessed(|tx, now| {
            let eff = now.max(effective_now);
            tx.execute(
                "UPDATE authority SET clock_high_water_unix = MAX(clock_high_water_unix, ?1) WHERE id = 1",
                params![eff],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("bump high water on approval create: {e}"),
            })?;
            let tomb_row: Option<(String, u32)> = tx
                .query_row(
                    "SELECT state, caller_uid FROM work_tombstones WHERE work_key = ?1",
                    params![work_key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("tombstone check during approval create: {e}"),
                })?;
            if let Some((ts, tuid)) = tomb_row {
                if tuid != caller_uid {
                    return Err(StoreWriteError::PreCommit {
                        code: "work_binding_conflict",
                        message: "work_key is already bound to a different caller".into(),
                    });
                }
                return Err(StoreWriteError::PreCommit {
                    code: if ts == "denied" {
                        "approval_denied"
                    } else {
                        "approval_withdrawn"
                    },
                    message: format!("work_key is permanently tombstoned ({ts})"),
                });
            }
            tx.execute(
                "UPDATE approvals
                 SET state = 'expired',
                     frozen_request_digest = NULL,
                     frozen_request_json = NULL,
                     decided_at_unix = ?1
                 WHERE state = 'pending' AND expires_at_unix <= ?1",
                params![eff],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("expire stale approvals: {e}"),
            })?;

            let existing: Option<(String, String, u32, String)> = tx
                .query_row(
                    "SELECT approval_ref, state, caller_uid, params_digest FROM approvals WHERE work_key = ?1",
                    params![work_key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("approval existing check: {e}"),
                })?;

            if let Some((eref, est, euid_row, epd)) = existing {
                if est == "pending" {
                    if euid_row != caller_uid || epd != req.params_digest {
                        return Err(StoreWriteError::PreCommit {
                            code: "work_binding_conflict",
                            message: "pending approval exists for work_key with different caller or request parameters".into(),
                        });
                    }
                    return Ok((eref, None));
                }
                tx.execute("DELETE FROM approvals WHERE approval_ref = ?1", params![eref])
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("prune terminal approval: {e}"),
                    })?;
            }

            let work_already_exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM works WHERE work_key = ?1)",
                    params![work_key],
                    |r| r.get(0),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("check existing work for approval: {e}"),
                })?;
            if !work_already_exists {
                let reserved = count_reserved_work_keys_tx(tx, eff, Some(work_key))?;
                if reserved >= cfg.authority.limits.max_work_keys {
                    return Err(StoreWriteError::PreCommit {
                        code: "max_work_keys_reached",
                        message: "max_work_keys capacity reached".into(),
                    });
                }
            }

            let pending_cnt: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM approvals WHERE state = 'pending'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("pending count: {e}"),
                })?;
            if pending_cnt as usize >= MAX_PENDING_APPROVALS {
                return Err(StoreWriteError::PreCommit {
                    code: "approval_capacity_exceeded",
                    message: "pending approval queue is full".into(),
                });
            }
            let total_frozen: i64 = tx
                .query_row(
                    "SELECT COALESCE(SUM(octet_length(frozen_request_json)), 0) FROM approvals WHERE state = 'pending'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("frozen bytes count: {e}"),
                })?;
            if (total_frozen as usize).saturating_add(frozen_json.len()) > MAX_APPROVAL_FROZEN_BYTES
            {
                return Err(StoreWriteError::PreCommit {
                    code: "approval_capacity_exceeded",
                    message: "pending approval frozen storage cap reached".into(),
                });
            }

            let retained_cnt: i64 = tx
                .query_row("SELECT COUNT(*) FROM approvals", [], |r| r.get(0))
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("retained count: {e}"),
                })?;
            if retained_cnt as usize >= MAX_RETAINED_APPROVALS {
                tx.execute(
                    "DELETE FROM approvals WHERE approval_ref IN (
                        SELECT approval_ref FROM approvals WHERE state <> 'pending' ORDER BY decided_at_unix ASC LIMIT 1
                    )",
                    [],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("evict old approval: {e}"),
                })?;
            }

            let expires_at = eff.saturating_add(ttl_secs as i64);
            tx.execute(
                "INSERT INTO approvals (
                    approval_ref, work_key, route, caller_uid, params_digest, policy_digest,
                    rail, chain, asset, recipient, original_quoted_amount, approved_max_amount,
                    realm, fee_payer, frozen_request_digest, frozen_request_json, state,
                    created_at_unix, expires_at_unix
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?12, ?13, ?14, ?15, 'pending', ?16, ?17)",
                params![
                    approval_ref,
                    work_key,
                    req.route_name,
                    caller_uid,
                    req.params_digest,
                    policy_digest,
                    quote.rail.as_str(),
                    quote.chain,
                    asset_eip55,
                    rec_eip55,
                    quote.amount as i64,
                    quote.realm,
                    quote.fee_payer.map(i64::from),
                    frozen_digest,
                    frozen_json,
                    eff,
                    expires_at
                ],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("insert approval: {e}"),
            })?;
            Ok((approval_ref.clone(), None))
        })?;

        self.find_approval_by_ref(&ref_out)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: "approval missing after commit".into(),
            })
    }

    pub fn deny_approval(
        &mut self,
        approval_ref: &str,
        operator_uid: u32,
        reason: &str,
        effective_now_floor: i64,
        limits: &crate::config::LimitsConfig,
    ) -> Result<ApprovalDenialResult, StoreWriteError> {
        let effective_now = self.check_and_latch_clock_discontinuity(effective_now_floor)?;
        let ap = self
            .find_approval_by_ref(approval_ref)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "approval_not_found",
                message: "approval not found".into(),
            })?;
        if ap.state != "pending" {
            return Err(StoreWriteError::PreCommit {
                code: if ap.state == "expired" {
                    "approval_expired"
                } else {
                    "approval_invalidated"
                },
                message: format!("approval is '{}'", ap.state),
            });
        }
        if ap.expires_at_unix <= effective_now {
            self.mark_approval_expired(&ap.approval_ref, effective_now)?;
            return Err(StoreWriteError::PreCommit {
                code: "approval_expired",
                message: "approval already expired".into(),
            });
        }
        if operator_uid == ap.caller_uid {
            return Err(StoreWriteError::PreCommit {
                code: "unauthorized",
                message: "operator_uid cannot match caller_uid for denial".into(),
            });
        }
        let outcome = self.run_witnessed(|tx, now| {
            let eff = now.max(effective_now);
            tx.execute(
                "UPDATE authority SET clock_high_water_unix = MAX(clock_high_water_unix, ?1) WHERE id = 1",
                params![eff],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("bump high water on deny: {e}"),
            })?;
            let live_row: Option<(String, i64)> = tx
                .query_row(
                    "SELECT state, expires_at_unix FROM approvals WHERE approval_ref = ?1",
                    params![ap.approval_ref],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("recheck approval during deny: {e}"),
                })?;
            let Some((live_state, live_exp)) = live_row else {
                return Err(StoreWriteError::PreCommit {
                    code: "approval_consumed",
                    message: "approval was already consumed".into(),
                });
            };
            if live_state != "pending" {
                return Err(StoreWriteError::PreCommit {
                    code: if live_state == "expired" {
                        "approval_expired"
                    } else {
                        "approval_invalidated"
                    },
                    message: format!("approval is '{live_state}'"),
                });
            }
            if live_exp <= eff {
                return Err(StoreWriteError::PreCommit {
                    code: "approval_expired",
                    message: "approval already expired".into(),
                });
            }
            let existing_work: Option<(String, u32, bool)> = tx
                .query_row(
                    "SELECT work_id, current_revision, close_seal_seq IS NOT NULL FROM works WHERE work_key = ?1",
                    params![ap.work_key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("check existing work during deny: {e}"),
                })?;
            if let Some((wid, current_rev, is_closed)) = existing_work {
                let mut summary = crate::work::empty_work_summary(
                    is_closed,
                    current_rev.saturating_add(1),
                    limits.max_attempts_per_work,
                    limits.max_revisions_per_work,
                    limits.max_local_aborts_per_revision,
                );
                {
                    let mut stmt = tx
                        .prepare("SELECT revision, state FROM attempts WHERE work_id = ?1")
                        .map_err(|e| StoreWriteError::PreCommit {
                            code: "storage_fault",
                            message: format!("prepare work attempts during deny: {e}"),
                        })?;
                    let rows = stmt
                        .query_map(params![wid], |r| {
                            Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?))
                        })
                        .map_err(|e| StoreWriteError::PreCommit {
                            code: "storage_fault",
                            message: format!("query work attempts during deny: {e}"),
                        })?;
                    for row in rows {
                        let (att_rev, state_s) = row.map_err(|e| StoreWriteError::PreCommit {
                            code: "storage_fault",
                            message: format!("read work attempt during deny: {e}"),
                        })?;
                        let st = crate::work::AttemptStateKind::parse(&state_s).map_err(|m| {
                            StoreWriteError::PreCommit {
                                code: "storage_fault",
                                message: m,
                            }
                        })?;
                        summary = crate::work::fold_attempt_into_summary(
                            summary,
                            current_rev,
                            att_rev,
                            st,
                        );
                    }
                }
                let disp = crate::work::derive_work_disposition(summary);
                let latest_aref: Option<String> = tx
                    .query_row(
                        "SELECT attempt_ref FROM attempts
                         WHERE work_id = ?1 AND revision = ?2
                         ORDER BY admission_seq DESC LIMIT 1",
                        params![wid, current_rev],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("read latest attempt during deny: {e}"),
                    })?;
                if disp != crate::work::WorkDisposition::Eligible || latest_aref.is_none() {
                    invalidate_pending_approvals_tx(tx, &ap.work_key, eff, "work_already_admitted")?;
                    return Ok((None, None));
                }
                let deleted = tx
                    .execute(
                        "DELETE FROM approvals WHERE approval_ref = ?1 AND state = 'pending'",
                        params![ap.approval_ref],
                    )
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("delete denied approval for work: {e}"),
                    })?;
                if deleted != 1 {
                    return Err(StoreWriteError::PreCommit {
                        code: "approval_consumed",
                        message: "approval was already consumed".into(),
                    });
                }
                let aref = latest_aref.unwrap();
                close_work_sealed_tx(tx, &wid, &ap.work_key, &aref, operator_uid, reason, eff)?;
                recompute_work_projection_tx(tx, &wid, eff).map_err(|m| {
                    StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: m,
                    }
                })?;
                return Ok((
                    Some(ApprovalDenialResult {
                        approval_ref: ap.approval_ref.clone(),
                        work_key: ap.work_key.clone(),
                        state: "denied".into(),
                    }),
                    Some(aref),
                ));
            }
            let (seal_seq, prev_comm): (i64, String) = tx
                .query_row(
                    "SELECT seal_seq, seal_commitment FROM authority WHERE id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("seal load: {e}"),
                })?;
            let next_seal = (seal_seq as u64) + 1;
            let next_comm = tombstone_seal_step_digest(
                &prev_comm,
                &TombstoneSealInput {
                    seal_seq: next_seal,
                    work_key: &ap.work_key,
                    route: &ap.route,
                    caller_uid: ap.caller_uid,
                    approval_ref: &ap.approval_ref,
                    params_digest: &ap.params_digest,
                    policy_digest: &ap.policy_digest,
                    state: "denied",
                    decided_at_unix: eff,
                    operator_uid: Some(operator_uid),
                    reason: Some(reason),
                },
            );
            let deleted = tx
                .execute(
                    "DELETE FROM approvals WHERE approval_ref = ?1 AND state = 'pending'",
                    params![ap.approval_ref],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("delete denied approval: {e}"),
                })?;
            if deleted != 1 {
                return Err(StoreWriteError::PreCommit {
                    code: "approval_consumed",
                    message: "approval was already consumed".into(),
                });
            }
            tx.execute(
                "INSERT INTO work_tombstones (
                    work_key, seal_seq, route, caller_uid, approval_ref, params_digest,
                    policy_digest, state, decided_at_unix, operator_uid, reason
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'denied', ?8, ?9, ?10)",
                params![
                    ap.work_key,
                    next_seal as i64,
                    ap.route,
                    ap.caller_uid,
                    ap.approval_ref,
                    ap.params_digest,
                    ap.policy_digest,
                    eff,
                    operator_uid,
                    reason
                ],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("insert denied tombstone: {e}"),
            })?;
            tx.execute(
                "UPDATE authority SET seal_seq = ?1, seal_commitment = ?2 WHERE id = 1",
                params![next_seal as i64, next_comm],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("update seal_commitment: {e}"),
            })?;
            Ok((
                Some(ApprovalDenialResult {
                    approval_ref: ap.approval_ref.clone(),
                    work_key: ap.work_key.clone(),
                    state: "denied".into(),
                }),
                None,
            ))
        })?;
        match outcome {
            Some(res) => Ok(res),
            None => Err(StoreWriteError::PreCommit {
                code: "approval_invalidated",
                message: "stale approval invalidated because work_key already has non-retryable admitted work"
                    .into(),
            }),
        }
    }

    pub fn withdraw_approval(
        &mut self,
        work_key: &str,
        approval_ref: &str,
        caller_uid: u32,
        effective_now_floor: i64,
    ) -> Result<TombstoneRecord, StoreWriteError> {
        let effective_now = self.check_and_latch_clock_discontinuity(effective_now_floor)?;
        if let Some(tomb) =
            self.find_tombstone(work_key)
                .map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?
        {
            if tomb.state == "withdrawn"
                && tomb.approval_ref == approval_ref
                && tomb.caller_uid == caller_uid
            {
                return Ok(tomb);
            }
            return Err(StoreWriteError::PreCommit {
                code: "withdraw_refused",
                message: "work_key already tombstoned".into(),
            });
        }
        if self
            .find_work_by_key(work_key)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .is_some()
        {
            return Err(StoreWriteError::PreCommit {
                code: "withdraw_refused",
                message: "cannot withdraw work that has already been admitted".into(),
            });
        }
        let ap = self
            .find_approval_by_ref(approval_ref)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "approval_not_found",
                message: "approval not found".into(),
            })?;
        if ap.work_key != work_key || ap.caller_uid != caller_uid {
            return Err(StoreWriteError::PreCommit {
                code: "withdraw_refused",
                message: "approval_ref does not belong to this work_key and caller".into(),
            });
        }
        if ap.state != "pending" {
            return Err(StoreWriteError::PreCommit {
                code: "withdraw_refused",
                message: format!("approval is '{}'", ap.state),
            });
        }
        if ap.expires_at_unix <= effective_now {
            self.mark_approval_expired(&ap.approval_ref, effective_now)?;
            return Err(StoreWriteError::PreCommit {
                code: "withdraw_refused",
                message: "approval has already expired".into(),
            });
        }
        self.run_witnessed(|tx, now| {
            let eff = now.max(effective_now);
            tx.execute(
                "UPDATE authority SET clock_high_water_unix = MAX(clock_high_water_unix, ?1) WHERE id = 1",
                params![eff],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("bump high water on withdraw: {e}"),
            })?;
            let work_exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM works WHERE work_key = ?1)",
                    params![work_key],
                    |r| r.get(0),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("recheck work during withdraw: {e}"),
                })?;
            if work_exists {
                return Err(StoreWriteError::PreCommit {
                    code: "withdraw_refused",
                    message: "cannot withdraw work that has already been admitted".into(),
                });
            }
            let live_row: Option<(String, i64)> = tx
                .query_row(
                    "SELECT state, expires_at_unix FROM approvals WHERE approval_ref = ?1",
                    params![ap.approval_ref],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("recheck approval during withdraw: {e}"),
                })?;
            let Some((live_state, live_exp)) = live_row else {
                return Err(StoreWriteError::PreCommit {
                    code: "withdraw_refused",
                    message: "approval was already consumed".into(),
                });
            };
            if live_state != "pending" || live_exp <= eff {
                return Err(StoreWriteError::PreCommit {
                    code: "withdraw_refused",
                    message: "approval is no longer pending".into(),
                });
            }
            let (seal_seq, prev_comm): (i64, String) = tx
                .query_row(
                    "SELECT seal_seq, seal_commitment FROM authority WHERE id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("seal load: {e}"),
                })?;
            let next_seal = (seal_seq as u64) + 1;
            let next_comm = tombstone_seal_step_digest(
                &prev_comm,
                &TombstoneSealInput {
                    seal_seq: next_seal,
                    work_key: &ap.work_key,
                    route: &ap.route,
                    caller_uid: ap.caller_uid,
                    approval_ref: &ap.approval_ref,
                    params_digest: &ap.params_digest,
                    policy_digest: &ap.policy_digest,
                    state: "withdrawn",
                    decided_at_unix: eff,
                    operator_uid: None,
                    reason: None,
                },
            );
            let deleted = tx
                .execute(
                    "DELETE FROM approvals WHERE approval_ref = ?1 AND state = 'pending'",
                    params![ap.approval_ref],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("delete withdrawn approval: {e}"),
                })?;
            if deleted != 1 {
                return Err(StoreWriteError::PreCommit {
                    code: "withdraw_refused",
                    message: "approval was already consumed".into(),
                });
            }
            tx.execute(
                "INSERT INTO work_tombstones (
                    work_key, seal_seq, route, caller_uid, approval_ref, params_digest,
                    policy_digest, state, decided_at_unix, operator_uid, reason
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'withdrawn', ?8, NULL, NULL)",
                params![
                    ap.work_key,
                    next_seal as i64,
                    ap.route,
                    ap.caller_uid,
                    ap.approval_ref,
                    ap.params_digest,
                    ap.policy_digest,
                    eff
                ],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("insert withdrawn tombstone: {e}"),
            })?;
            tx.execute(
                "UPDATE authority SET seal_seq = ?1, seal_commitment = ?2 WHERE id = 1",
                params![next_seal as i64, next_comm],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("update seal_commitment: {e}"),
            })?;
            Ok(((), None))
        })?;
        self.find_tombstone(work_key)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: "withdrawn tombstone missing after commit".into(),
            })
    }
}

#![forbid(unsafe_code)]

use super::{AttemptRecord, AuthorityStore, StoreWriteError, recompute_work_projection_tx};
use crate::config::{ResolvedCallRequest, TargetConfig};
use crate::os::random_uuid_v4;
use crate::rail::crypto::to_eip55;
use crate::rail::{AuthDraft, ChallengeQuote};
use crate::work::{
    AttemptStateKind, FulfillmentOutcome, PaymentOutcome, WorkDisposition, derive_work_disposition,
    empty_work_summary, fold_attempt_into_summary,
};
use rusqlite::{OptionalExtension, params};
use serde_json::json;

impl AuthorityStore {
    #[allow(clippy::too_many_arguments)]
    pub fn record_probe_sent(
        &mut self,
        work_key: &str,
        req: &ResolvedCallRequest,
        caller_uid: u32,
        cfg: &TargetConfig,
        key_fingerprint: &str,
        policy_digest: &str,
        effective_now_floor: i64,
    ) -> Result<(String, String), StoreWriteError> {
        let attempt_ref = format!(
            "att-{}",
            random_uuid_v4().map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: e.to_string(),
            })?
        );
        let new_work_id = format!(
            "wrk-{}",
            random_uuid_v4().map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: e.to_string(),
            })?
        );
        let att_ret = attempt_ref.clone();
        self.run_witnessed(|tx, now| {
            let tomb_row: Option<(String, u32)> = tx
                .query_row(
                    "SELECT state, caller_uid FROM work_tombstones WHERE work_key = ?1",
                    params![work_key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("probe tombstone check: {e}"),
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
            let existing: Option<(String, u32, Option<i64>)> = tx
                .query_row(
                    "SELECT work_id, current_revision, close_seal_seq FROM works WHERE work_key = ?1",
                    params![work_key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("probe work check: {e}"),
                })?;
            let (work_id, rev) = match existing {
                Some((_, _, Some(_))) => {
                    return Err(StoreWriteError::PreCommit {
                        code: "work_closed",
                        message: "cannot probe closed work".into(),
                    });
                }
                Some((wid, rev, None)) => (wid, rev),
                None => {
                    let clock_hw: i64 = tx
                        .query_row(
                            "SELECT clock_high_water_unix FROM authority WHERE id = 1",
                            [],
                            |r| r.get(0),
                        )
                        .map_err(|e| StoreWriteError::PreCommit {
                            code: "storage_fault",
                            message: format!("probe clock high water read: {e}"),
                        })?;
                    let eff = now.max(clock_hw).max(effective_now_floor);
                    let reserved = super::approval::count_reserved_work_keys_tx(
                        tx,
                        eff,
                        Some(work_key),
                    )?;
                    if reserved >= cfg.authority.limits.max_work_keys {
                        return Err(StoreWriteError::PreCommit {
                            code: "max_work_keys_reached",
                            message: "max_work_keys capacity reached".into(),
                        });
                    }
                    tx.execute(
                        "INSERT INTO works (
                            work_id, work_key, route, key_fingerprint, intent_digest, params_digest,
                            current_revision, caller_uid, action_basis, attempt_count, local_abort_count,
                            created_at_unix, updated_at_unix
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, 'admitted', 1, 0, ?8, ?8)",
                        params![
                            new_work_id,
                            work_key,
                            req.route_name,
                            key_fingerprint,
                            req.intent_digest,
                            req.params_digest,
                            caller_uid,
                            now
                        ],
                    )
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("probe work insert: {e}"),
                    })?;
                    (new_work_id.clone(), 0)
                }
            };
            let next_seq: i64 = tx
                .query_row("SELECT admission_seq + 1 FROM authority WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("next seq: {e}"),
                })?;
            tx.execute(
                "UPDATE authority SET admission_seq = ?1 WHERE id = 1",
                params![next_seq],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("bump seq for probe: {e}"),
            })?;
            tx.execute(
                "INSERT INTO attempts (
                    attempt_ref, work_id, revision, admission_seq, state, payment_outcome,
                    fulfillment_outcome, rail, chain, asset, recipient, amount_atomic,
                    fee_bound_atomic, total_debit_atomic, auth_id, valid_after_unix,
                    valid_before_unix, auth_draft_json, request_canonical_json, resolved_path,
                    method, policy_digest, lookup_count, created_at_unix, updated_at_unix
                 ) VALUES (?1, ?2, ?3, ?4, 'probe_sent', 'unknown', 'unknown', ?5, ?6, ?7, '', 0, 0, 0, 'probe_sent', NULL, 0, '{}', ?8, ?9, ?10, ?11, 0, ?12, ?12)",
                params![
                    attempt_ref,
                    work_id,
                    rev,
                    next_seq,
                    cfg.authority.rail.as_str(),
                    cfg.authority.chain,
                    cfg.authority.asset,
                    req.canonical_request_json,
                    req.resolved_path,
                    req.method,
                    policy_digest,
                    now
                ],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("insert probe attempt: {e}"),
            })?;
            recompute_work_projection_tx(tx, &work_id, now).map_err(|m| {
                StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                }
            })?;
            Ok(((work_id, att_ret), Some(attempt_ref)))
        })
    }

    pub fn clear_probe_sent(
        &mut self,
        work_id: &str,
        attempt_ref: &str,
    ) -> Result<(), StoreWriteError> {
        self.run_witnessed(|tx, now| {
            tx.execute(
                "DELETE FROM attempts WHERE attempt_ref = ?1 AND state = 'probe_sent'",
                params![attempt_ref],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("delete probe_sent attempt: {e}"),
            })?;
            let remaining: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM attempts WHERE work_id = ?1",
                    params![work_id],
                    |r| r.get(0),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("count remaining attempts: {e}"),
                })?;
            if remaining == 0 {
                tx.execute("DELETE FROM works WHERE work_id = ?1", params![work_id])
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("delete empty probe work: {e}"),
                    })?;
            } else {
                recompute_work_projection_tx(tx, work_id, now).map_err(|m| {
                    StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: m,
                    }
                })?;
            }
            Ok(((), None))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_quarantined_unpaid_success(
        &mut self,
        work_key: &str,
        req: &ResolvedCallRequest,
        caller_uid: u32,
        cfg: &TargetConfig,
        key_fingerprint: &str,
        policy_digest: &str,
        existing_probe: Option<(&str, &str)>,
        http_status: Option<u16>,
        reason: &str,
    ) -> Result<AttemptRecord, StoreWriteError> {
        let new_att_ref = format!(
            "att-{}",
            random_uuid_v4().map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: e.to_string(),
            })?
        );
        let new_work_id = format!(
            "wrk-{}",
            random_uuid_v4().map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: e.to_string(),
            })?
        );
        let att_ref_final = self.run_witnessed(|tx, now| {
            let (work_id, att_ref) = if let Some((wid, aref)) = existing_probe {
                let updated = tx
                    .execute(
                        "UPDATE attempts
                         SET state = 'quarantined_unpaid_success',
                             payment_outcome = 'expired_unsettled',
                             fulfillment_outcome = 'unknown',
                             http_status = ?1,
                             updated_at_unix = ?2
                         WHERE attempt_ref = ?3 AND state = 'probe_sent'",
                        params![http_status.map(i64::from), now, aref],
                    )
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("upgrade probe to quarantine: {e}"),
                    })?;
                if updated != 1 {
                    return Err(StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("probe '{aref}' no longer in probe_sent state"),
                    });
                }
                (wid.to_owned(), aref.to_owned())
            } else {
                let tomb_row: Option<(String, u32)> = tx
                    .query_row(
                        "SELECT state, caller_uid FROM work_tombstones WHERE work_key = ?1",
                        params![work_key],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("quarantine tombstone check: {e}"),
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
                let existing: Option<(String, u32)> = tx
                    .query_row(
                        "SELECT work_id, current_revision FROM works WHERE work_key = ?1",
                        params![work_key],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("quarantine work lookup: {e}"),
                    })?;
                let (wid, rev) = match existing {
                    Some((wid, rev)) => (wid, rev),
                    None => {
                        tx.execute(
                            "INSERT INTO works (
                                work_id, work_key, route, key_fingerprint, intent_digest, params_digest,
                                current_revision, caller_uid, action_basis, attempt_count, local_abort_count,
                                created_at_unix, updated_at_unix
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, 'unresolved', 1, 0, ?8, ?8)",
                            params![
                                new_work_id,
                                work_key,
                                req.route_name,
                                key_fingerprint,
                                req.intent_digest,
                                req.params_digest,
                                caller_uid,
                                now
                            ],
                        )
                        .map_err(|e| StoreWriteError::PreCommit {
                            code: "storage_fault",
                            message: format!("quarantine work insert: {e}"),
                        })?;
                        (new_work_id.clone(), 0)
                    }
                };
                let next_seq: i64 = tx
                    .query_row("SELECT admission_seq + 1 FROM authority WHERE id = 1", [], |r| {
                        r.get(0)
                    })
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("quarantine seq: {e}"),
                    })?;
                tx.execute(
                    "UPDATE authority SET admission_seq = ?1 WHERE id = 1",
                    params![next_seq],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("quarantine bump seq: {e}"),
                })?;
                tx.execute(
                    "INSERT INTO attempts (
                        attempt_ref, work_id, revision, admission_seq, state, payment_outcome,
                        fulfillment_outcome, rail, chain, asset, recipient, amount_atomic,
                        fee_bound_atomic, total_debit_atomic, auth_id, valid_after_unix,
                        valid_before_unix, auth_draft_json, request_canonical_json, resolved_path,
                        method, policy_digest, http_status, lookup_count, created_at_unix, updated_at_unix
                     ) VALUES (?1, ?2, ?3, ?4, 'quarantined_unpaid_success', 'expired_unsettled', 'unknown', ?5, ?6, ?7, '', 0, 0, 0, 'unpaid_quarantine', NULL, 0, '{}', ?8, ?9, ?10, ?11, ?12, 0, ?13, ?13)",
                    params![
                        new_att_ref,
                        wid,
                        rev,
                        next_seq,
                        cfg.authority.rail.as_str(),
                        cfg.authority.chain,
                        cfg.authority.asset,
                        req.canonical_request_json,
                        req.resolved_path,
                        req.method,
                        policy_digest,
                        http_status.map(i64::from),
                        now
                    ],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("quarantine attempt insert: {e}"),
                })?;
                (wid, new_att_ref.clone())
            };
            tx.execute(
                "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                 VALUES (?1, ?2, 'quarantined_unpaid_success', NULL, 'unpaid_probe', 'system', NULL, ?3, ?4, ?5)",
                params![
                    work_id,
                    att_ref,
                    reason,
                    now,
                    json!({"http_status": http_status}).to_string()
                ],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("quarantine evidence: {e}"),
            })?;
            super::approval::invalidate_pending_approvals_tx(
                tx,
                work_key,
                now,
                "work_quarantined",
            )?;
            recompute_work_projection_tx(tx, &work_id, now).map_err(|m| {
                StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                }
            })?;
            Ok((att_ref.clone(), Some(att_ref)))
        })?;
        self.find_attempt(&att_ref_final)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: "quarantined attempt missing after commit".into(),
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn admit_attempt(
        &mut self,
        work_key: &str,
        req: &ResolvedCallRequest,
        caller_uid: u32,
        cfg: &TargetConfig,
        key_fingerprint: &str,
        policy_digest: &str,
        quote: &ChallengeQuote,
        draft: &AuthDraft,
        approval: Option<(&str, u32)>,
        actor_uid: Option<u32>,
        bump_revision: bool,
        clear_probe: Option<(&str, &str)>,
        effective_now_floor: i64,
    ) -> Result<AttemptRecord, StoreWriteError> {
        let effective_now = self.check_and_latch_clock_discontinuity(effective_now_floor)?;
        let total_debit = draft
            .total_debit()
            .map_err(|m| StoreWriteError::PreCommit {
                code: "fee_limit_exceeded",
                message: m,
            })?;
        let route_max = cfg
            .routes
            .get(&req.route_name)
            .map(|r| r.max_amount)
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "unknown_route",
                message: format!("unknown route '{}'", req.route_name),
            })?;
        if total_debit > route_max {
            return Err(StoreWriteError::PreCommit {
                code: "price_limit_exceeded",
                message: format!("total debit {total_debit} exceeds route max_amount {route_max}"),
            });
        }
        let draft_json = serde_json::to_string(draft).map_err(|e| StoreWriteError::PreCommit {
            code: "storage_fault",
            message: format!("serialize auth_draft: {e}"),
        })?;
        let attempt_ref = format!(
            "att-{}",
            random_uuid_v4().map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: e.to_string(),
            })?
        );
        let new_work_id = format!(
            "wrk-{}",
            random_uuid_v4().map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: e.to_string(),
            })?
        );
        let recipient_eip55 = to_eip55(quote.recipient);
        let asset_eip55 = to_eip55(quote.asset);
        let auth_id = draft.auth_id().to_owned();
        let valid_after = draft.valid_after_unix().map(|v| v as i64);
        let valid_before = Some(draft.valid_before_unix() as i64);
        let evidence_operator_uid = approval.map(|(_, u)| u).or(actor_uid);

        let committed_ref = self.run_witnessed(|tx, now| {
            let (lifecycle, pause_reason, clock_hw): (String, Option<String>, i64) = tx
                .query_row(
                    "SELECT lifecycle_state, pause_reason, clock_high_water_unix FROM authority WHERE id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("lifecycle check during admit: {e}"),
                })?;
            let eff_now = now.max(clock_hw).max(effective_now);
            if lifecycle != "running" {
                return Err(StoreWriteError::PreCommit {
                    code: "paused",
                    message: pause_reason.unwrap_or_else(|| "authority is paused".into()),
                });
            }
            let tomb_row: Option<(String, u32)> = tx
                .query_row(
                    "SELECT state, caller_uid FROM work_tombstones WHERE work_key = ?1",
                    params![work_key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("tombstone check during admit: {e}"),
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
            if let Some((pwid, paref)) = clear_probe {
                let deleted_probe = tx
                    .execute(
                        "DELETE FROM attempts WHERE attempt_ref = ?1 AND state = 'probe_sent'",
                        params![paref],
                    )
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("clear probe during admit: {e}"),
                    })?;
                if deleted_probe != 1 {
                    return Err(StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("probe '{paref}' missing or no longer probe_sent"),
                    });
                }
                let remaining_probe_atts: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM attempts WHERE work_id = ?1",
                        params![pwid],
                        |r| r.get(0),
                    )
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("count probe work attempts during admit: {e}"),
                    })?;
                if remaining_probe_atts == 0 {
                    tx.execute("DELETE FROM works WHERE work_id = ?1", params![pwid])
                        .map_err(|e| StoreWriteError::PreCommit {
                            code: "storage_fault",
                            message: format!("delete empty probe work during admit: {e}"),
                        })?;
                }
            }

            if let Some((aref, _op_uid)) = approval {
                struct ApprovalConsumeRow {
                    work_key: String,
                    route: String,
                    caller_uid: u32,
                    params_digest: String,
                    policy_digest: String,
                    rail: String,
                    chain: String,
                    asset: String,
                    recipient: String,
                    approved_max_amount: i64,
                    realm: Option<String>,
                    fee_payer: Option<i64>,
                    state: String,
                    expires_at_unix: i64,
                }
                let row: Option<ApprovalConsumeRow> = tx
                    .query_row(
                        "SELECT work_key, route, caller_uid, params_digest, policy_digest,
                                rail, chain, asset, recipient, approved_max_amount,
                                realm, fee_payer, state, expires_at_unix
                         FROM approvals WHERE approval_ref = ?1",
                        params![aref],
                        |r| {
                            Ok(ApprovalConsumeRow {
                                work_key: r.get(0)?,
                                route: r.get(1)?,
                                caller_uid: r.get(2)?,
                                params_digest: r.get(3)?,
                                policy_digest: r.get(4)?,
                                rail: r.get(5)?,
                                chain: r.get(6)?,
                                asset: r.get(7)?,
                                recipient: r.get(8)?,
                                approved_max_amount: r.get(9)?,
                                realm: r.get(10)?,
                                fee_payer: r.get(11)?,
                                state: r.get(12)?,
                                expires_at_unix: r.get(13)?,
                            })
                        },
                    )
                    .optional()
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("approval consume lookup: {e}"),
                    })?;
                let Some(ap) = row else {
                    return Err(StoreWriteError::PreCommit {
                        code: "approval_not_found",
                        message: "approval no longer exists".into(),
                    });
                };
                if ap.state != "pending" {
                    return Err(StoreWriteError::PreCommit {
                        code: if ap.state == "expired" {
                            "approval_expired"
                        } else {
                            "approval_invalidated"
                        },
                        message: format!("approval is in state '{}'", ap.state),
                    });
                }
                if ap.expires_at_unix <= eff_now {
                    return Err(StoreWriteError::PreCommit {
                        code: "approval_expired",
                        message: "approval expired before consumption".into(),
                    });
                }
                if ap.policy_digest != policy_digest
                    || ap.work_key != work_key
                    || ap.route != req.route_name
                    || ap.caller_uid != caller_uid
                    || ap.params_digest != req.params_digest
                {
                    return Err(StoreWriteError::PreCommit {
                        code: "approval_invalidated",
                        message: "approval binding or policy changed before consumption".into(),
                    });
                }
                if ap.rail != quote.rail.as_str()
                    || ap.chain != quote.chain
                    || ap.asset != asset_eip55
                    || ap.recipient != recipient_eip55
                    || ap.realm != quote.realm
                    || ap.fee_payer != quote.fee_payer.map(i64::from)
                    || ap.approved_max_amount < 0
                    || quote.amount > (ap.approved_max_amount as u64)
                {
                    return Err(StoreWriteError::PreCommit {
                        code: "approval_refresh_mismatch",
                        message: "quote violated frozen economic intent at admission".into(),
                    });
                }
                let deleted = tx
                    .execute(
                        "DELETE FROM approvals WHERE approval_ref = ?1 AND state = 'pending'",
                        params![aref],
                    )
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("consume approval delete: {e}"),
                    })?;
                if deleted != 1 {
                    return Err(StoreWriteError::PreCommit {
                        code: "approval_consumed",
                        message: "approval was already consumed or invalidated".into(),
                    });
                }
            }

            let cur_adm: i64 = tx
                .query_row("SELECT admission_seq FROM authority WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("read admission_seq: {e}"),
                })?;
            let (cur_admissions_used, cur_sum): (i64, i64) = tx
                .query_row(
                    "SELECT admissions_used, sum_used FROM allowance WHERE id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("read allowance: {e}"),
                })?;
            if let Some(lim) = cfg.allowance.max_admissions
                && (cur_admissions_used as u64) >= lim
            {
                return Err(StoreWriteError::PreCommit {
                    code: "admission_limit_exceeded",
                    message: format!("allowance admissions limit {lim} exhausted"),
                });
            }
            let next_sum = (cur_sum as u64)
                .checked_add(total_debit)
                .filter(|&v| v <= i64::MAX as u64)
                .ok_or_else(|| StoreWriteError::PreCommit {
                    code: "sum_limit_exceeded",
                    message: "allowance sum overflow".into(),
                })?;
            if let Some(lim) = cfg.allowance.max_sum_atomic
                && next_sum > lim
            {
                return Err(StoreWriteError::PreCommit {
                    code: "sum_limit_exceeded",
                    message: format!(
                        "allowance sum limit {lim} exceeded (used={cur_sum}, debit={total_debit})"
                    ),
                });
            }

            let unresolved: i64 = tx
                .query_row(super::query::UNRESOLVED_ATTEMPT_COUNT_SQL, [], |r| r.get(0))
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("unresolved count: {e}"),
                })?;
            if (unresolved as u32) >= cfg.authority.limits.max_unresolved_attempts {
                return Err(StoreWriteError::PreCommit {
                    code: "max_unresolved_attempts_reached",
                    message: "max_unresolved_attempts capacity reached".into(),
                });
            }

            let existing_work: Option<(String, String, u32, String, u32, Option<i64>)> = tx
                .query_row(
                    "SELECT work_id, route, caller_uid, params_digest, current_revision, close_seal_seq
                     FROM works WHERE work_key = ?1",
                    params![work_key],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("work check: {e}"),
                })?;

            let (work_id, revision) = match existing_work {
                Some((wid, w_route, w_caller_uid, w_params_digest, rev, close_seal)) => {
                    if approval.is_some() && bump_revision {
                        return Err(StoreWriteError::PreCommit {
                            code: "approval_invalidated",
                            message: "work_key already has an admitted work".into(),
                        });
                    }
                    if close_seal.is_some() {
                        return Err(StoreWriteError::PreCommit {
                            code: "work_closed",
                            message: "closed work cannot admit further attempts".into(),
                        });
                    }
                    if w_route != req.route_name || w_caller_uid != caller_uid {
                        return Err(StoreWriteError::PreCommit {
                            code: "work_binding_conflict",
                            message: "work_key already bound to different route or caller".into(),
                        });
                    }
                    let live_attempts: Vec<(u32, AttemptStateKind, PaymentOutcome)> = {
                        let mut stmt = tx
                            .prepare(
                                "SELECT revision, state, payment_outcome
                                 FROM attempts WHERE work_id = ?1 ORDER BY admission_seq ASC",
                            )
                            .map_err(|e| StoreWriteError::PreCommit {
                                code: "storage_fault",
                                message: format!("admit live attempts prepare: {e}"),
                            })?;
                        let mut rows = stmt.query(params![wid]).map_err(|e| {
                            StoreWriteError::PreCommit {
                                code: "storage_fault",
                                message: format!("admit live attempts query: {e}"),
                            }
                        })?;
                        let mut acc = Vec::new();
                        while let Some(r) = rows.next().map_err(|e| StoreWriteError::PreCommit {
                            code: "storage_fault",
                            message: format!("admit live attempts next: {e}"),
                        })? {
                            let a_rev: u32 = r.get(0).map_err(|e| StoreWriteError::PreCommit {
                                code: "storage_fault",
                                message: format!("admit attempt rev: {e}"),
                            })?;
                            let a_st: String = r.get(1).map_err(|e| StoreWriteError::PreCommit {
                                code: "storage_fault",
                                message: format!("admit attempt state: {e}"),
                            })?;
                            let a_pay: String = r.get(2).map_err(|e| StoreWriteError::PreCommit {
                                code: "storage_fault",
                                message: format!("admit attempt payment: {e}"),
                            })?;
                            let kind = AttemptStateKind::parse(&a_st).map_err(|m| {
                                StoreWriteError::PreCommit {
                                    code: "storage_fault",
                                    message: m,
                                }
                            })?;
                            let pay = PaymentOutcome::parse(&a_pay).map_err(|m| {
                                StoreWriteError::PreCommit {
                                    code: "storage_fault",
                                    message: m,
                                }
                            })?;
                            acc.push((a_rev, kind, pay));
                        }
                        acc
                    };
                    let mut summary = empty_work_summary(
                        false,
                        rev.saturating_add(1),
                        cfg.authority.limits.max_attempts_per_work,
                        cfg.authority.limits.max_revisions_per_work,
                        cfg.authority.limits.max_local_aborts_per_revision,
                    );
                    let mut has_settled_payment = false;
                    for (a_rev, a_kind, a_pay) in &live_attempts {
                        if *a_pay == PaymentOutcome::Settled {
                            has_settled_payment = true;
                        }
                        summary = fold_attempt_into_summary(summary, rev, *a_rev, *a_kind);
                    }
                    let disp = derive_work_disposition(summary);

                    let next_rev = if bump_revision {
                        if disp == WorkDisposition::BlockedCapacity {
                            return Err(StoreWriteError::PreCommit {
                                code: "blocked_capacity",
                                message: "work capacity limit reached for replacement".into(),
                            });
                        }
                        if disp != WorkDisposition::ReplacementRequired || has_settled_payment {
                            return Err(StoreWriteError::PreCommit {
                                code: "replace_refused",
                                message: format!(
                                    "work disposition '{}' does not permit replacement",
                                    disp.as_str()
                                ),
                            });
                        }
                        let nr = rev.saturating_add(1);
                        if summary.total_attempts >= cfg.authority.limits.max_attempts_per_work
                            || nr >= cfg.authority.limits.max_revisions_per_work
                        {
                            return Err(StoreWriteError::PreCommit {
                                code: "blocked_capacity",
                                message: "max_revisions_per_work or max_attempts_per_work reached"
                                    .into(),
                            });
                        }
                        tx.execute(
                            "UPDATE approvals
                             SET state = 'invalidated',
                                 frozen_request_digest = NULL,
                                 frozen_request_json = NULL,
                                 decided_at_unix = ?1,
                                 invalidation_reason = 'work_replaced'
                             WHERE work_key = ?2 AND state = 'pending'",
                            params![now, work_key],
                        )
                        .map_err(|e| StoreWriteError::PreCommit {
                            code: "storage_fault",
                            message: format!("invalidate pending approvals on replace: {e}"),
                        })?;
                        tx.execute(
                            "UPDATE works SET current_revision = ?1, params_digest = ?2, intent_digest = ?3, updated_at_unix = ?4 WHERE work_id = ?5",
                            params![nr, req.params_digest, req.intent_digest, now, wid],
                        )
                        .map_err(|e| StoreWriteError::PreCommit {
                            code: "storage_fault",
                            message: format!("bump work revision: {e}"),
                        })?;
                        nr
                    } else {
                        if w_params_digest != req.params_digest {
                            return Err(StoreWriteError::PreCommit {
                                code: "work_binding_conflict",
                                message: "work_key already bound to different request parameters"
                                    .into(),
                            });
                        }
                        match disp {
                            WorkDisposition::Eligible => rev,
                            WorkDisposition::BlockedCapacity => {
                                return Err(StoreWriteError::PreCommit {
                                    code: "blocked_capacity",
                                    message: "max_attempts_per_work reached".into(),
                                });
                            }
                            WorkDisposition::LocalAbortLimit => {
                                return Err(StoreWriteError::PreCommit {
                                    code: "local_abort_limit",
                                    message: "max_local_aborts_per_revision reached".into(),
                                });
                            }
                            other => {
                                return Err(StoreWriteError::PreCommit {
                                    code: "work_not_eligible",
                                    message: format!(
                                        "work is in disposition '{}'",
                                        other.as_str()
                                    ),
                                });
                            }
                        }
                    };
                    (wid, next_rev)
                }
                None => {
                    if bump_revision {
                        return Err(StoreWriteError::PreCommit {
                            code: "replace_refused",
                            message: "cannot replace unseen work".into(),
                        });
                    }
                    let reserved = super::approval::count_reserved_work_keys_tx(
                        tx,
                        eff_now,
                        Some(work_key),
                    )?;
                    if reserved >= cfg.authority.limits.max_work_keys {
                        return Err(StoreWriteError::PreCommit {
                            code: "max_work_keys_reached",
                            message: "max_work_keys capacity reached".into(),
                        });
                    }
                    tx.execute(
                        "INSERT INTO works (
                            work_id, work_key, route, key_fingerprint, intent_digest, params_digest,
                            current_revision, caller_uid, action_basis, attempt_count, local_abort_count,
                            created_at_unix, updated_at_unix
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, 'admitted', 1, 0, ?8, ?8)",
                        params![
                            new_work_id,
                            work_key,
                            req.route_name,
                            key_fingerprint,
                            req.intent_digest,
                            req.params_digest,
                            caller_uid,
                            now
                        ],
                    )
                    .map_err(|e| StoreWriteError::PreCommit {
                        code: "storage_fault",
                        message: format!("insert work: {e}"),
                    })?;
                    (new_work_id.clone(), 0)
                }
            };

            let next_adm = cur_adm + 1;
            tx.execute(
                "UPDATE authority SET admission_seq = ?1 WHERE id = 1",
                params![next_adm],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("update admission_seq: {e}"),
            })?;
            tx.execute(
                "UPDATE allowance SET admissions_used = admissions_used + 1, sum_used = ?1 WHERE id = 1",
                params![next_sum as i64],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("update allowance: {e}"),
            })?;

            tx.execute(
                "INSERT INTO attempts (
                    attempt_ref, work_id, revision, admission_seq, state, payment_outcome,
                    fulfillment_outcome, rail, chain, asset, recipient, amount_atomic,
                    fee_bound_atomic, total_debit_atomic, auth_id, valid_after_unix,
                    valid_before_unix, auth_draft_json, request_canonical_json, resolved_path,
                    method, policy_digest, approval_ref, approved_by_uid, lookup_count,
                    created_at_unix, updated_at_unix
                 ) VALUES (?1, ?2, ?3, ?4, 'admitted', 'unknown', 'unknown', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, 0, ?22, ?22)",
                params![
                    attempt_ref,
                    work_id,
                    revision,
                    next_adm,
                    quote.rail.as_str(),
                    quote.chain,
                    asset_eip55,
                    recipient_eip55,
                    quote.amount as i64,
                    quote.fee_bound as i64,
                    total_debit as i64,
                    auth_id,
                    valid_after,
                    valid_before,
                    draft_json,
                    req.canonical_request_json,
                    req.resolved_path,
                    req.method,
                    policy_digest,
                    approval.map(|(r, _)| r),
                    approval.map(|(_, u)| u),
                    now
                ],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("insert attempt: {e}"),
            })?;
            tx.execute(
                "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                 VALUES (?1, ?2, 'admitted', ?3, 'admission', 'system', ?4, NULL, ?5, ?6)",
                params![
                    work_id,
                    attempt_ref,
                    auth_id,
                    evidence_operator_uid,
                    now,
                    json!({
                        "rail": quote.rail.as_str(),
                        "amount": quote.amount.to_string(),
                        "fee_bound": quote.fee_bound.to_string(),
                        "recipient": recipient_eip55,
                    }).to_string()
                ],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("insert admission evidence: {e}"),
            })?;
            recompute_work_projection_tx(tx, &work_id, now).map_err(|m| {
                StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                }
            })?;
            Ok((attempt_ref.clone(), Some(attempt_ref)))
        })?;

        self.find_attempt(&committed_ref)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: "admitted attempt missing after commit".into(),
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_dispatch_result(
        &mut self,
        work_id: &str,
        attempt_ref: &str,
        next_state: AttemptStateKind,
        fulfillment: FulfillmentOutcome,
        http_status: Option<u16>,
        receipt_json: Option<&str>,
        merchant_receipt_json: Option<&str>,
        reason: &str,
    ) -> Result<AttemptRecord, StoreWriteError> {
        let aref_owned = attempt_ref.to_owned();
        self.run_witnessed(|tx, now| {
            let updated = tx
                .execute(
                    "UPDATE attempts
                     SET state = ?1,
                         fulfillment_outcome = ?2,
                         http_status = ?3,
                         receipt_json = ?4,
                         merchant_receipt_json = ?5,
                         updated_at_unix = ?6
                     WHERE attempt_ref = ?7 AND state = 'admitted'",
                    params![
                        next_state.as_str(),
                        fulfillment.as_str(),
                        http_status.map(i64::from),
                        receipt_json,
                        merchant_receipt_json,
                        now,
                        attempt_ref
                    ],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("record dispatch outcome: {e}"),
                })?;
            if updated != 1 {
                return Err(StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!(
                        "dispatch outcome update expected 1 admitted row for '{attempt_ref}', affected {updated}"
                    ),
                });
            }
            tx.execute(
                "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                 VALUES (?1, ?2, ?3, NULL, 'http_dispatch', 'system', NULL, ?4, ?5, ?6)",
                params![
                    work_id,
                    attempt_ref,
                    next_state.as_str(),
                    reason,
                    now,
                    json!({"http_status": http_status}).to_string()
                ],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("dispatch evidence: {e}"),
            })?;
            recompute_work_projection_tx(tx, work_id, now).map_err(|m| {
                StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                }
            })?;
            Ok(((), Some(aref_owned)))
        })?;
        self.find_attempt(attempt_ref)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: "attempt missing after dispatch update".into(),
            })
    }
}

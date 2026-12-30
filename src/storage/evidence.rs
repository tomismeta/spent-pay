#![forbid(unsafe_code)]

use super::witness::{CloseoutSealInput, closeout_seal_step_digest};
use super::{
    AttemptRecord, AuthorityStore, StoreWriteError, WorkRecord, recompute_work_projection_tx,
};
use crate::os::random_uuid_v4;
use crate::rail::rpc::FinalizedAnchor;
use crate::work::{AttemptStateKind, FulfillmentOutcome, OrthogonalState, PaymentOutcome};
use rusqlite::{OptionalExtension, Transaction, params};

impl AuthorityStore {
    pub fn record_chain_reconciliation(
        &mut self,
        attempt: &AttemptRecord,
        closed: bool,
        settled_tx: Option<&str>,
        anchor: &FinalizedAnchor,
    ) -> Result<AttemptRecord, StoreWriteError> {
        let anchor_json =
            serde_json::to_string(anchor).map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("anchor json: {e}"),
            })?;
        let aref = attempt.attempt_ref.clone();
        let wid = attempt.work_id.clone();
        let expected_state = attempt.state;
        let expected_payment = attempt.payment_outcome;
        let expected_fulfillment = attempt.fulfillment_outcome;

        self.run_witnessed(|tx, now| {
            let live_att: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT state, payment_outcome, fulfillment_outcome
                     FROM attempts WHERE attempt_ref = ?1 AND work_id = ?2",
                    params![aref, wid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("reconcile live attempt read: {e}"),
                })?;
            let Some((st_s, pay_s, ful_s)) = live_att else {
                return Err(StoreWriteError::PreCommit {
                    code: "not_found",
                    message: format!("attempt '{aref}' not found"),
                });
            };
            let live_closed: bool = tx
                .query_row(
                    "SELECT close_seal_seq IS NOT NULL FROM works WHERE work_id = ?1",
                    params![wid],
                    |r| r.get(0),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("reconcile live work read: {e}"),
                })?;
            let live_state = AttemptStateKind::parse(&st_s).map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?;
            let live_payment =
                PaymentOutcome::parse(&pay_s).map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?;
            let live_fulfillment =
                FulfillmentOutcome::parse(&ful_s).map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?;
            if live_state != expected_state
                || live_payment != expected_payment
                || live_fulfillment != expected_fulfillment
                || live_closed != closed
            {
                return Err(StoreWriteError::PreCommit {
                    code: "resolve_refused",
                    message: "attempt or work state changed concurrently before reconciliation"
                        .into(),
                });
            }
            let orth = OrthogonalState {
                state: live_state,
                payment: live_payment,
                fulfillment: live_fulfillment,
                closed: live_closed,
            };
            let next = match settled_tx {
                Some(_) => orth.apply_chain_settled(),
                None => orth.apply_chain_expired_unsettled(),
            }
            .map_err(|m| StoreWriteError::PreCommit {
                code: "resolve_refused",
                message: m.to_owned(),
            })?;
            let kind = if settled_tx.is_some() {
                "chain_settled"
            } else {
                "chain_expired_unsettled"
            };
            let updated = tx
                .execute(
                    "UPDATE attempts
                     SET state = ?1,
                         payment_outcome = ?2,
                         fulfillment_outcome = ?3,
                         settlement_ref = COALESCE(?4, settlement_ref),
                         finalized_anchor_json = ?5,
                         lookup_count = lookup_count + 1,
                         updated_at_unix = ?6
                     WHERE attempt_ref = ?7
                       AND state = ?8
                       AND payment_outcome = ?9
                       AND fulfillment_outcome = ?10",
                    params![
                        next.state.as_str(),
                        next.payment.as_str(),
                        next.fulfillment.as_str(),
                        settled_tx,
                        anchor_json,
                        now,
                        aref,
                        live_state.as_str(),
                        live_payment.as_str(),
                        live_fulfillment.as_str()
                    ],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("chain reconcile update: {e}"),
                })?;
            if updated != 1 {
                return Err(StoreWriteError::PreCommit {
                    code: "resolve_refused",
                    message: format!(
                        "chain reconciliation expected 1 row for '{aref}', affected {updated}"
                    ),
                });
            }
            tx.execute(
                "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                 VALUES (?1, ?2, ?3, ?4, 'chain_finality', 'chain_quorum', NULL, NULL, ?5, ?6)",
                params![wid, aref, kind, settled_tx, now, anchor_json],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("chain reconcile evidence: {e}"),
            })?;
            recompute_work_projection_tx(tx, &wid, now).map_err(|m| {
                StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                }
            })?;
            Ok(((), Some(aref.clone())))
        })?;
        self.find_attempt(&attempt.attempt_ref)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: "attempt missing after chain reconciliation".into(),
            })
    }

    pub fn resolve_executed(
        &mut self,
        attempt: &AttemptRecord,
        closed: bool,
        operator_uid: u32,
        reason: &str,
        execution_id: Option<&str>,
    ) -> Result<AttemptRecord, StoreWriteError> {
        let aref = attempt.attempt_ref.clone();
        let wid = attempt.work_id.clone();
        let expected_state = attempt.state;
        let expected_payment = attempt.payment_outcome;
        let expected_fulfillment = attempt.fulfillment_outcome;
        self.run_witnessed(|tx, now| {
            let live_att: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT state, payment_outcome, fulfillment_outcome
                     FROM attempts WHERE attempt_ref = ?1 AND work_id = ?2",
                    params![aref, wid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("resolve_executed live attempt read: {e}"),
                })?;
            let Some((st_s, pay_s, ful_s)) = live_att else {
                return Err(StoreWriteError::PreCommit {
                    code: "not_found",
                    message: format!("attempt '{aref}' not found"),
                });
            };
            let live_closed: bool = tx
                .query_row(
                    "SELECT close_seal_seq IS NOT NULL FROM works WHERE work_id = ?1",
                    params![wid],
                    |r| r.get(0),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("resolve_executed live work read: {e}"),
                })?;
            let live_state = AttemptStateKind::parse(&st_s).map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?;
            let live_payment =
                PaymentOutcome::parse(&pay_s).map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?;
            let live_fulfillment =
                FulfillmentOutcome::parse(&ful_s).map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?;
            if live_state != expected_state
                || live_payment != expected_payment
                || live_fulfillment != expected_fulfillment
                || live_closed != closed
            {
                return Err(StoreWriteError::PreCommit {
                    code: "resolve_refused",
                    message: "attempt or work state changed concurrently".into(),
                });
            }
            let next = OrthogonalState {
                state: live_state,
                payment: live_payment,
                fulfillment: live_fulfillment,
                closed: live_closed,
            }
            .apply_operator_executed()
            .map_err(|m| StoreWriteError::PreCommit {
                code: "resolve_refused",
                message: m.to_owned(),
            })?;
            let updated = tx
                .execute(
                    "UPDATE attempts
                     SET state = ?1,
                         fulfillment_outcome = ?2,
                         execution_id = COALESCE(?3, execution_id),
                         execution_source = 'operator_attestation',
                         updated_at_unix = ?4
                     WHERE attempt_ref = ?5
                       AND state = ?6
                       AND payment_outcome = ?7
                       AND fulfillment_outcome = ?8",
                    params![
                        next.state.as_str(),
                        next.fulfillment.as_str(),
                        execution_id,
                        now,
                        aref,
                        live_state.as_str(),
                        live_payment.as_str(),
                        live_fulfillment.as_str()
                    ],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("resolve_executed update: {e}"),
                })?;
            if updated != 1 {
                return Err(StoreWriteError::PreCommit {
                    code: "resolve_refused",
                    message: format!("resolve_executed expected 1 row for '{aref}', affected {updated}"),
                });
            }
            tx.execute(
                "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                 VALUES (?1, ?2, 'execution_confirmed', ?3, 'operator_attestation', 'operator', ?4, ?5, ?6, '{}')",
                params![wid, aref, execution_id, operator_uid, reason, now],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("resolve_executed evidence: {e}"),
            })?;
            recompute_work_projection_tx(tx, &wid, now).map_err(|m| {
                StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                }
            })?;
            Ok(((), Some(aref.clone())))
        })?;
        self.find_attempt(&attempt.attempt_ref)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: "attempt missing after resolve_executed".into(),
            })
    }

    pub fn resolve_not_executed(
        &mut self,
        work: &WorkRecord,
        attempt: &AttemptRecord,
        operator_uid: u32,
        reason: &str,
        close: bool,
        effective_now_floor: i64,
    ) -> Result<AttemptRecord, StoreWriteError> {
        if close {
            let _ = self.check_and_latch_clock_discontinuity(effective_now_floor)?;
        }
        let closed = work.close_seal_seq.is_some();
        let nonexec_id = format!(
            "nex-{}",
            random_uuid_v4().map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: e.to_string(),
            })?
        );
        let aref = attempt.attempt_ref.clone();
        let wid = work.work_id.clone();
        let wkey = work.work_key.clone();
        let expected_state = attempt.state;
        let expected_payment = attempt.payment_outcome;
        let expected_fulfillment = attempt.fulfillment_outcome;
        self.run_witnessed(|tx, now| {
            let live_att: Option<(u32, String, String, String)> = tx
                .query_row(
                    "SELECT revision, state, payment_outcome, fulfillment_outcome
                     FROM attempts WHERE attempt_ref = ?1 AND work_id = ?2",
                    params![aref, wid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("resolve_not_executed live attempt read: {e}"),
                })?;
            let Some((live_rev, st_s, pay_s, ful_s)) = live_att else {
                return Err(StoreWriteError::PreCommit {
                    code: "not_found",
                    message: format!("attempt '{aref}' not found"),
                });
            };
            let live_closed: bool = tx
                .query_row(
                    "SELECT close_seal_seq IS NOT NULL FROM works WHERE work_id = ?1",
                    params![wid],
                    |r| r.get(0),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("resolve_not_executed live work read: {e}"),
                })?;
            let live_state = AttemptStateKind::parse(&st_s).map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?;
            let live_payment =
                PaymentOutcome::parse(&pay_s).map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?;
            let live_fulfillment =
                FulfillmentOutcome::parse(&ful_s).map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?;
            if live_state != expected_state
                || live_payment != expected_payment
                || live_fulfillment != expected_fulfillment
                || live_closed != closed
            {
                return Err(StoreWriteError::PreCommit {
                    code: "resolve_refused",
                    message: "attempt or work state changed concurrently".into(),
                });
            }
            if close {
                validate_work_close_tx(tx, &wid, live_rev)?;
            }
            let next = OrthogonalState {
                state: live_state,
                payment: live_payment,
                fulfillment: live_fulfillment,
                closed: live_closed,
            }
            .apply_operator_not_executed()
            .map_err(|m| StoreWriteError::PreCommit {
                code: "resolve_refused",
                message: m.to_owned(),
            })?;
            let updated = tx
                .execute(
                    "UPDATE attempts
                     SET state = ?1,
                         fulfillment_outcome = ?2,
                         nonexec_id = COALESCE(nonexec_id, ?3),
                         updated_at_unix = ?4
                     WHERE attempt_ref = ?5
                       AND state = ?6
                       AND payment_outcome = ?7
                       AND fulfillment_outcome = ?8",
                    params![
                        next.state.as_str(),
                        next.fulfillment.as_str(),
                        nonexec_id,
                        now,
                        aref,
                        live_state.as_str(),
                        live_payment.as_str(),
                        live_fulfillment.as_str()
                    ],
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("resolve_not_executed update: {e}"),
                })?;
            if updated != 1 {
                return Err(StoreWriteError::PreCommit {
                    code: "resolve_refused",
                    message: format!(
                        "resolve_not_executed expected 1 row for '{aref}', affected {updated}"
                    ),
                });
            }
            tx.execute(
                "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                 VALUES (?1, ?2, 'not_executed', ?3, 'operator_attestation', 'operator', ?4, ?5, ?6, '{}')",
                params![wid, aref, nonexec_id, operator_uid, reason, now],
            )
            .map_err(|e| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: format!("resolve_not_executed evidence: {e}"),
            })?;
            if close {
                close_work_sealed_tx(tx, &wid, &wkey, &aref, operator_uid, reason, now)?;
            }
            recompute_work_projection_tx(tx, &wid, now).map_err(|m| {
                StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                }
            })?;
            Ok(((), Some(aref.clone())))
        })?;
        self.find_attempt(&attempt.attempt_ref)
            .map_err(|m| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: m,
            })?
            .ok_or_else(|| StoreWriteError::PreCommit {
                code: "storage_fault",
                message: "attempt missing after resolve_not_executed".into(),
            })
    }

    pub fn resolve_close(
        &mut self,
        work: &WorkRecord,
        attempt: &AttemptRecord,
        operator_uid: u32,
        reason: &str,
        effective_now_floor: i64,
    ) -> Result<(), StoreWriteError> {
        let _ = self.check_and_latch_clock_discontinuity(effective_now_floor)?;
        let wid = work.work_id.clone();
        let wkey = work.work_key.clone();
        let aref = attempt.attempt_ref.clone();
        let expected_state = attempt.state;
        let expected_payment = attempt.payment_outcome;
        let expected_fulfillment = attempt.fulfillment_outcome;
        let expected_closed = work.close_seal_seq.is_some();
        self.run_witnessed(|tx, now| {
            let live_att: Option<(u32, String, String, String)> = tx
                .query_row(
                    "SELECT revision, state, payment_outcome, fulfillment_outcome
                     FROM attempts WHERE attempt_ref = ?1 AND work_id = ?2",
                    params![aref, wid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("resolve_close live attempt read: {e}"),
                })?;
            let Some((live_rev, st_s, pay_s, ful_s)) = live_att else {
                return Err(StoreWriteError::PreCommit {
                    code: "not_found",
                    message: format!("attempt '{aref}' not found"),
                });
            };
            let live_closed: bool = tx
                .query_row(
                    "SELECT close_seal_seq IS NOT NULL FROM works WHERE work_id = ?1",
                    params![wid],
                    |r| r.get(0),
                )
                .map_err(|e| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: format!("resolve_close live work read: {e}"),
                })?;
            let live_state =
                AttemptStateKind::parse(&st_s).map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?;
            let live_payment =
                PaymentOutcome::parse(&pay_s).map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?;
            let live_fulfillment =
                FulfillmentOutcome::parse(&ful_s).map_err(|m| StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                })?;
            if live_state != expected_state
                || live_payment != expected_payment
                || live_fulfillment != expected_fulfillment
                || live_closed != expected_closed
            {
                return Err(StoreWriteError::PreCommit {
                    code: "close_refused",
                    message: "attempt or work state changed concurrently".into(),
                });
            }
            OrthogonalState {
                state: live_state,
                payment: live_payment,
                fulfillment: live_fulfillment,
                closed: live_closed,
            }
            .can_close()
            .map_err(|m| StoreWriteError::PreCommit {
                code: "close_refused",
                message: m.to_owned(),
            })?;
            validate_work_close_tx(tx, &wid, live_rev)?;
            close_work_sealed_tx(tx, &wid, &wkey, &aref, operator_uid, reason, now)?;
            recompute_work_projection_tx(tx, &wid, now).map_err(|m| {
                StoreWriteError::PreCommit {
                    code: "storage_fault",
                    message: m,
                }
            })?;
            Ok(((), Some(aref)))
        })
    }
}

fn validate_work_close_tx(
    tx: &Transaction<'_>,
    work_id: &str,
    attempt_revision: u32,
) -> Result<(), StoreWriteError> {
    let (current_rev, closed): (u32, bool) = tx
        .query_row(
            "SELECT current_revision, close_seal_seq IS NOT NULL FROM works WHERE work_id = ?1",
            params![work_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| StoreWriteError::PreCommit {
            code: "storage_fault",
            message: format!("validate close work read: {e}"),
        })?;
    if closed {
        return Err(StoreWriteError::PreCommit {
            code: "close_refused",
            message: "work is already closed".into(),
        });
    }
    if attempt_revision != current_rev {
        return Err(StoreWriteError::PreCommit {
            code: "close_refused",
            message: format!(
                "cannot close work via prior revision {attempt_revision} (current revision is {current_rev})"
            ),
        });
    }
    let blocking_count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM attempts
             WHERE work_id = ?1
               AND state IN ('admitted', 'probe_sent', 'http_success_validated', 'execution_confirmed')",
            params![work_id],
            |r| r.get(0),
        )
        .map_err(|e| StoreWriteError::PreCommit {
            code: "storage_fault",
            message: format!("validate close sibling attempts: {e}"),
        })?;
    if blocking_count > 0 {
        return Err(StoreWriteError::PreCommit {
            code: "close_refused",
            message: "cannot close work with an in-flight or fulfilled attempt".into(),
        });
    }
    Ok(())
}

pub(super) fn close_work_sealed_tx(
    tx: &Transaction<'_>,
    work_id: &str,
    work_key: &str,
    attempt_ref: &str,
    operator_uid: u32,
    reason: &str,
    now: i64,
) -> Result<(), StoreWriteError> {
    super::approval::invalidate_pending_approvals_tx(tx, work_key, now, "work_closed")?;
    let (seal_seq, prev_comm): (i64, String) = tx
        .query_row(
            "SELECT seal_seq, seal_commitment FROM authority WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| StoreWriteError::PreCommit {
            code: "storage_fault",
            message: format!("close seal load: {e}"),
        })?;
    let next_seal = (seal_seq as u64) + 1;
    let next_comm = closeout_seal_step_digest(
        &prev_comm,
        &CloseoutSealInput {
            seal_seq: next_seal,
            work_id,
            work_key,
            closed_at_unix: now,
            closed_by_uid: operator_uid,
            close_reason: reason,
            close_attempt_ref: attempt_ref,
        },
    );
    let closed_rows = tx
        .execute(
            "UPDATE works
             SET close_seal_seq = ?1,
                 closed_at_unix = ?2,
                 closed_by_uid = ?3,
                 close_reason = ?4,
                 close_attempt_ref = ?5,
                 updated_at_unix = ?2
             WHERE work_id = ?6 AND close_seal_seq IS NULL",
            params![
                next_seal as i64,
                now,
                operator_uid,
                reason,
                attempt_ref,
                work_id
            ],
        )
        .map_err(|e| StoreWriteError::PreCommit {
            code: "storage_fault",
            message: format!("close work update: {e}"),
        })?;
    if closed_rows != 1 {
        return Err(StoreWriteError::PreCommit {
            code: "close_refused",
            message: "work is already closed".into(),
        });
    }
    tx.execute(
        "UPDATE authority SET seal_seq = ?1, seal_commitment = ?2 WHERE id = 1",
        params![next_seal as i64, next_comm],
    )
    .map_err(|e| StoreWriteError::PreCommit {
        code: "storage_fault",
        message: format!("close seal update: {e}"),
    })?;
    tx.execute(
        "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
         VALUES (?1, ?2, 'work_closed', NULL, 'operator_attestation', 'operator', ?3, ?4, ?5, '{}')",
        params![work_id, attempt_ref, operator_uid, reason, now],
    )
    .map_err(|e| StoreWriteError::PreCommit {
        code: "storage_fault",
        message: format!("close evidence: {e}"),
    })?;
    Ok(())
}

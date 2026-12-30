#![forbid(unsafe_code)]

use crate::config::{MAX_EXECUTION_ID_BYTES, MAX_REASON_BYTES, resolve_call_request};
use crate::daemon::TargetDaemon;
use crate::daemon::outbound::ProbeOutcome;
use crate::ipc::IpcResponse;
use crate::rail::crypto::parse_atomic_amount;
use crate::rail::rpc::ReconcileOutcome;
use crate::work::{AttemptStateKind, PaymentOutcome, WorkDisposition};
use serde_json::{Value, json};
use std::sync::Arc;

impl TargetDaemon {
    pub fn op_resolve_lookup(self: &Arc<Self>, attempt_ref: &str) -> IpcResponse {
        let work_key = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.fault_latched {
                return IpcResponse::uncertain("continuity_failed", fault.clone(), None);
            }
            let att = match inner.store.find_attempt(attempt_ref) {
                Ok(Some(a)) => a,
                Ok(None) => {
                    return IpcResponse::refused(
                        "not_found",
                        format!("attempt '{attempt_ref}' not found"),
                        None,
                    );
                }
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            };
            att.work_key
        };
        let _sf = match self.acquire_single_flight(&work_key, 0) {
            Ok(g) => g,
            Err(resp) => return resp,
        };
        let (work, att) = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let att = match inner.store.find_attempt(attempt_ref) {
                Ok(Some(a)) => a,
                Ok(None) => {
                    return IpcResponse::refused(
                        "not_found",
                        format!("attempt '{attempt_ref}' not found"),
                        None,
                    );
                }
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            };
            let work = match inner.store.find_work_by_id(&att.work_id) {
                Ok(Some(w)) => w,
                Ok(None) => {
                    return IpcResponse::uncertain(
                        "storage_fault",
                        "work missing for attempt",
                        None,
                    );
                }
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            };
            (work, att)
        };

        if matches!(
            att.state,
            AttemptStateKind::Admitted | AttemptStateKind::ProbeSent
        ) {
            return IpcResponse::pending(
                "in_flight",
                1,
                "cannot reconcile an attempt still in flight",
                Some(json!({ "attempt_ref": attempt_ref, "disposition": "in_flight" })),
            );
        }
        if matches!(att.state, AttemptStateKind::QuarantinedUnpaidSuccess) {
            return IpcResponse::refused(
                "resolve_refused",
                "unpaid 2xx quarantine has no on-chain payment to reconcile",
                Some(json!({ "attempt_ref": attempt_ref, "disposition": att.state.as_str() })),
            );
        }
        if matches!(att.state, AttemptStateKind::AbortedLocal) {
            return IpcResponse::refused(
                "resolve_refused",
                "pre-wire local abort has no dispatched payment to reconcile",
                Some(json!({ "attempt_ref": attempt_ref, "disposition": att.state.as_str() })),
            );
        }
        if att.state == AttemptStateKind::PaymentSettledUnfulfilled {
            return IpcResponse::uncertain(
                "payment_settled_unfulfilled",
                "finalized payment settlement already proved; business fulfillment remains unknown",
                Some(json!({
                    "work_key": work.work_key,
                    "attempt_ref": att.attempt_ref,
                    "disposition": "payment_settled_unfulfilled",
                    "payment": att.payment_json(),
                })),
            );
        }
        if att.lookup_count >= self.config.authority.limits.lookup_max_lookups {
            return IpcResponse::refused(
                "lookup_limit_reached",
                format!(
                    "lookup budget {} exhausted for attempt '{}'",
                    self.config.authority.limits.lookup_max_lookups, attempt_ref
                ),
                Some(json!({ "attempt_ref": attempt_ref })),
            );
        }

        let draft = match att.parsed_draft() {
            Ok(d) => d,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let rpc1 = &self.config.authority.rpc_urls[0];
        let rpc2 = &self.config.authority.rpc_urls[1];

        let outcome = match draft.reconcile(&self.rpc_transport, rpc1, rpc2) {
            Ok(o) => o,
            Err(msg) => {
                return IpcResponse::uncertain(
                    "rpc_quorum_failed",
                    msg,
                    Some(json!({
                        "work_key": work.work_key,
                        "attempt_ref": att.attempt_ref,
                        "disposition": att.state.as_str(),
                    })),
                );
            }
        };

        match outcome {
            ReconcileOutcome::StillPendingFinality {
                common_anchor,
                valid_before,
            } => IpcResponse::uncertain(
                "outcome_unknown",
                format!(
                    "finalized chain time {} has not yet passed valid_before {}; retry resolve --lookup after finality",
                    common_anchor.timestamp, valid_before
                ),
                Some(json!({
                    "work_key": work.work_key,
                    "attempt_ref": att.attempt_ref,
                    "disposition": att.state.as_str(),
                    "finalized_block_timestamp": common_anchor.timestamp,
                    "finalized_anchor": common_anchor,
                    "valid_before_unix": valid_before,
                })),
            ),
            ReconcileOutcome::Settled {
                tx_hash,
                common_anchor,
                ..
            } => {
                let updated = {
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    inner.store.record_chain_reconciliation(
                        &att,
                        work.close_seal_seq.is_some(),
                        Some(&tx_hash),
                        &common_anchor,
                    )
                };
                match updated {
                    Ok(new_att) => {
                        let data = json!({
                            "work_key": work.work_key,
                            "attempt_ref": new_att.attempt_ref,
                            "disposition": new_att.state.as_str(),
                            "finalized_block_timestamp": common_anchor.timestamp,
                            "payment": new_att.payment_json(),
                        });
                        match new_att.state {
                            AttemptStateKind::HttpSuccessValidated
                            | AttemptStateKind::ExecutionConfirmed => IpcResponse::ok(data),
                            AttemptStateKind::Disputed => IpcResponse::uncertain(
                                "disputed",
                                "contradictory finalized settlement evidence detected",
                                Some(data),
                            ),
                            _ => IpcResponse::uncertain(
                                "payment_settled_unfulfilled",
                                "2-RPC finalized chain proof confirmed payment settlement; fulfillment remains unknown",
                                Some(data),
                            ),
                        }
                    }
                    Err(e) => self.map_store_write_error(e),
                }
            }
            ReconcileOutcome::ExpiredUnsettled { common_anchor } => {
                let updated = {
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    inner.store.record_chain_reconciliation(
                        &att,
                        work.close_seal_seq.is_some(),
                        None,
                        &common_anchor,
                    )
                };
                match updated {
                    Ok(new_att) => {
                        let data = json!({
                            "work_key": work.work_key,
                            "attempt_ref": new_att.attempt_ref,
                            "disposition": new_att.state.as_str(),
                            "finalized_block_timestamp": common_anchor.timestamp,
                            "payment": new_att.payment_json(),
                        });
                        match new_att.state {
                            AttemptStateKind::HttpSuccessValidated
                            | AttemptStateKind::ExecutionConfirmed
                            | AttemptStateKind::NotExecuted => IpcResponse::ok(data),
                            AttemptStateKind::Disputed => IpcResponse::uncertain(
                                "disputed",
                                "contradictory finalized expiry evidence detected",
                                Some(data),
                            ),
                            _ => IpcResponse::uncertain(
                                "payment_expired_unexecuted",
                                "2-RPC finalized chain proof confirmed payment expired unsettled; verify business non-execution before --not-executed",
                                Some(data),
                            ),
                        }
                    }
                    Err(e) => self.map_store_write_error(e),
                }
            }
        }
    }

    pub fn op_resolve_executed(
        self: &Arc<Self>,
        operator_uid: u32,
        attempt_ref: &str,
        reason: &str,
        execution_id: Option<&str>,
        confirm: bool,
    ) -> IpcResponse {
        if !confirm {
            return IpcResponse::local_error(
                "invalid_arguments",
                "resolve --executed requires --confirm",
            );
        }
        if reason.trim().is_empty() || reason.len() > MAX_REASON_BYTES {
            return IpcResponse::local_error(
                "invalid_input",
                format!("--reason must be 1..={MAX_REASON_BYTES} bytes"),
            );
        }
        if let Some(eid) = execution_id
            && (eid.trim().is_empty() || eid.len() > MAX_EXECUTION_ID_BYTES)
        {
            return IpcResponse::local_error(
                "invalid_input",
                format!("--execution-id must be 1..={MAX_EXECUTION_ID_BYTES} bytes"),
            );
        }
        let work_key = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.fault_latched {
                return IpcResponse::uncertain("continuity_failed", fault.clone(), None);
            }
            match inner.store.find_attempt(attempt_ref) {
                Ok(Some(a)) => a.work_key,
                Ok(None) => {
                    return IpcResponse::refused(
                        "not_found",
                        format!("attempt '{attempt_ref}' not found"),
                        None,
                    );
                }
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            }
        };
        let _sf = match self.acquire_single_flight(&work_key, 0) {
            Ok(g) => g,
            Err(resp) => return resp,
        };
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let att = match inner.store.find_attempt(attempt_ref) {
            Ok(Some(a)) => a,
            Ok(None) => {
                return IpcResponse::refused(
                    "not_found",
                    format!("attempt '{attempt_ref}' not found"),
                    None,
                );
            }
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        if matches!(
            att.state,
            AttemptStateKind::Admitted | AttemptStateKind::ProbeSent
        ) {
            return IpcResponse::pending(
                "in_flight",
                1,
                "cannot resolve an attempt still in flight",
                Some(json!({ "attempt_ref": attempt_ref, "disposition": "in_flight" })),
            );
        }
        let work = match inner.store.find_work_by_id(&att.work_id) {
            Ok(Some(w)) => w,
            _ => return IpcResponse::uncertain("storage_fault", "work missing for attempt", None),
        };
        let res = inner.store.resolve_executed(
            &att,
            work.close_seal_seq.is_some(),
            operator_uid,
            reason,
            execution_id,
        );
        drop(inner);
        match res {
            Ok(new_att) => {
                let data = json!({
                    "work_key": work.work_key,
                    "attempt_ref": new_att.attempt_ref,
                    "disposition": new_att.state.as_str(),
                    "execution_id": new_att.execution_id,
                    "execution_source": new_att.execution_source.map(|s| s.as_str()),
                    "payment": new_att.payment_json(),
                });
                if new_att.state == AttemptStateKind::Disputed {
                    IpcResponse::uncertain(
                        "disputed",
                        "contradictory execution evidence recorded",
                        Some(data),
                    )
                } else {
                    IpcResponse::ok(data)
                }
            }
            Err(e) => self.map_store_write_error(e),
        }
    }

    pub fn op_resolve_not_executed(
        self: &Arc<Self>,
        operator_uid: u32,
        attempt_ref: &str,
        reason: &str,
        close: bool,
        confirm: bool,
    ) -> IpcResponse {
        if !confirm {
            return IpcResponse::local_error(
                "invalid_arguments",
                "resolve --not-executed requires --confirm",
            );
        }
        if reason.trim().is_empty() || reason.len() > MAX_REASON_BYTES {
            return IpcResponse::local_error(
                "invalid_input",
                format!("--reason must be 1..={MAX_REASON_BYTES} bytes"),
            );
        }
        let work_key = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.fault_latched {
                return IpcResponse::uncertain("continuity_failed", fault.clone(), None);
            }
            match inner.store.find_attempt(attempt_ref) {
                Ok(Some(a)) => a.work_key,
                Ok(None) => {
                    return IpcResponse::refused(
                        "not_found",
                        format!("attempt '{attempt_ref}' not found"),
                        None,
                    );
                }
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            }
        };
        let _sf = match self.acquire_single_flight(&work_key, 0) {
            Ok(g) => g,
            Err(resp) => return resp,
        };
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let att = match inner.store.find_attempt(attempt_ref) {
            Ok(Some(a)) => a,
            Ok(None) => {
                return IpcResponse::refused(
                    "not_found",
                    format!("attempt '{attempt_ref}' not found"),
                    None,
                );
            }
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        if matches!(
            att.state,
            AttemptStateKind::Admitted | AttemptStateKind::ProbeSent
        ) {
            return IpcResponse::pending(
                "in_flight",
                1,
                "cannot resolve an attempt still in flight",
                Some(json!({ "attempt_ref": attempt_ref, "disposition": "in_flight" })),
            );
        }
        let work = match inner.store.find_work_by_id(&att.work_id) {
            Ok(Some(w)) => w,
            _ => return IpcResponse::uncertain("storage_fault", "work missing for attempt", None),
        };
        let eff_floor = inner.effective_now_floor();
        let res =
            inner
                .store
                .resolve_not_executed(&work, &att, operator_uid, reason, close, eff_floor);
        let derived_disp: Result<Option<WorkDisposition>, String> = if res.is_ok() {
            match (
                inner.store.find_work_by_id(&att.work_id),
                inner.store.list_attempts_for_work(&att.work_id),
            ) {
                (Ok(Some(w)), Ok(atts)) => Ok(Some(inner.store.disposition_for_work(
                    &w,
                    &atts,
                    &self.config,
                ))),
                (Ok(None), _) => Err("work missing after resolve_not_executed".to_owned()),
                (Err(e), _) | (_, Err(e)) => {
                    Err(format!("post-resolve projection read failed: {e}"))
                }
            }
        } else {
            Ok(None)
        };
        drop(inner);
        match res {
            Ok(new_att) => {
                let disp = match derived_disp {
                    Ok(Some(d)) => d,
                    Ok(None) => {
                        return IpcResponse::uncertain(
                            "storage_fault",
                            "post-resolve projection unavailable; inspect work state",
                            Some(json!({
                                "work_key": work.work_key,
                                "attempt_ref": new_att.attempt_ref,
                                "payment": new_att.payment_json(),
                            })),
                        );
                    }
                    Err(e) => {
                        return IpcResponse::uncertain(
                            "storage_fault",
                            e,
                            Some(json!({
                                "work_key": work.work_key,
                                "attempt_ref": new_att.attempt_ref,
                                "payment": new_att.payment_json(),
                            })),
                        );
                    }
                };
                let data = json!({
                    "work_key": work.work_key,
                    "attempt_ref": new_att.attempt_ref,
                    "disposition": disp.as_str(),
                    "closed": close,
                    "payment": new_att.payment_json(),
                });
                if disp == WorkDisposition::Disputed {
                    IpcResponse::uncertain(
                        "disputed",
                        "contradictory non-execution evidence recorded",
                        Some(data),
                    )
                } else {
                    IpcResponse::ok(data)
                }
            }
            Err(e) => self.map_store_write_error(e),
        }
    }

    pub fn op_resolve_close(
        self: &Arc<Self>,
        operator_uid: u32,
        attempt_ref: &str,
        reason: &str,
        confirm: bool,
    ) -> IpcResponse {
        if !confirm {
            return IpcResponse::local_error(
                "invalid_arguments",
                "resolve --close requires --confirm",
            );
        }
        if reason.trim().is_empty() || reason.len() > MAX_REASON_BYTES {
            return IpcResponse::local_error(
                "invalid_input",
                format!("--reason must be 1..={MAX_REASON_BYTES} bytes"),
            );
        }
        let work_key = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.fault_latched {
                return IpcResponse::uncertain("continuity_failed", fault.clone(), None);
            }
            match inner.store.find_attempt(attempt_ref) {
                Ok(Some(a)) => a.work_key,
                Ok(None) => {
                    return IpcResponse::refused(
                        "not_found",
                        format!("attempt '{attempt_ref}' not found"),
                        None,
                    );
                }
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            }
        };
        let _sf = match self.acquire_single_flight(&work_key, 0) {
            Ok(g) => g,
            Err(resp) => return resp,
        };
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let att = match inner.store.find_attempt(attempt_ref) {
            Ok(Some(a)) => a,
            Ok(None) => {
                return IpcResponse::refused(
                    "not_found",
                    format!("attempt '{attempt_ref}' not found"),
                    None,
                );
            }
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        if matches!(
            att.state,
            AttemptStateKind::Admitted | AttemptStateKind::ProbeSent
        ) {
            return IpcResponse::pending(
                "in_flight",
                1,
                "cannot close an attempt still in flight",
                Some(json!({ "attempt_ref": attempt_ref, "disposition": "in_flight" })),
            );
        }
        let work = match inner.store.find_work_by_id(&att.work_id) {
            Ok(Some(w)) => w,
            _ => return IpcResponse::uncertain("storage_fault", "work missing for attempt", None),
        };
        let eff_floor = inner.effective_now_floor();
        let res = inner
            .store
            .resolve_close(&work, &att, operator_uid, reason, eff_floor);
        let derived: Result<Option<(WorkDisposition, Option<Value>)>, String> = if res.is_ok() {
            match (
                inner.store.find_work_by_id(&att.work_id),
                inner.store.list_attempts_for_work(&att.work_id),
            ) {
                (Ok(Some(w)), Ok(atts)) => Ok(Some((
                    inner.store.disposition_for_work(&w, &atts, &self.config),
                    atts.into_iter()
                        .find(|a| a.attempt_ref == attempt_ref)
                        .map(|a| a.payment_json()),
                ))),
                (Ok(None), _) => Err("work missing after resolve_close".to_owned()),
                (Err(e), _) | (_, Err(e)) => Err(format!("post-close projection read failed: {e}")),
            }
        } else {
            Ok(None)
        };
        drop(inner);
        match res {
            Ok(()) => {
                let (disp, payment_val) = match derived {
                    Ok(Some(pair)) => pair,
                    Ok(None) => {
                        return IpcResponse::uncertain(
                            "storage_fault",
                            "post-close projection unavailable; inspect work state",
                            Some(json!({
                                "work_key": work.work_key,
                                "attempt_ref": attempt_ref,
                            })),
                        );
                    }
                    Err(e) => {
                        return IpcResponse::uncertain(
                            "storage_fault",
                            e,
                            Some(json!({
                                "work_key": work.work_key,
                                "attempt_ref": attempt_ref,
                            })),
                        );
                    }
                };
                let data = json!({
                    "work_key": work.work_key,
                    "attempt_ref": attempt_ref,
                    "disposition": disp.as_str(),
                    "closed": true,
                    "payment": payment_val.unwrap_or(Value::Null),
                });
                if disp == WorkDisposition::Disputed {
                    IpcResponse::uncertain(
                        "disputed",
                        "work closed while disputed evidence remains present",
                        Some(data),
                    )
                } else {
                    IpcResponse::ok(data)
                }
            }
            Err(e) => self.map_store_write_error(e),
        }
    }

    pub fn op_resolve_replace(
        self: &Arc<Self>,
        operator_uid: u32,
        attempt_ref: &str,
        params_json: &str,
        max_amount_str: Option<&str>,
        confirm: bool,
        wait_secs: u64,
    ) -> IpcResponse {
        if !confirm {
            return IpcResponse::local_error(
                "invalid_arguments",
                "resolve --replace requires --confirm",
            );
        }
        let caller_max = match max_amount_str {
            Some(s) => match parse_atomic_amount(s) {
                Ok(v) if v > 0 => Some(v),
                Ok(_) => {
                    return IpcResponse::local_error(
                        "invalid_input",
                        "--max-amount must be positive",
                    );
                }
                Err(m) => return IpcResponse::local_error("invalid_input", m),
            },
            None => None,
        };
        let (work, att) = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.fault_latched {
                return IpcResponse::uncertain("continuity_failed", fault.clone(), None);
            }
            let att = match inner.store.find_attempt(attempt_ref) {
                Ok(Some(a)) => a,
                Ok(None) => {
                    return IpcResponse::refused(
                        "not_found",
                        format!("attempt '{attempt_ref}' not found"),
                        None,
                    );
                }
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            };
            let work = match inner.store.find_work_by_id(&att.work_id) {
                Ok(Some(w)) => w,
                _ => return IpcResponse::uncertain("storage_fault", "work missing", None),
            };
            (work, att)
        };

        let _sf = match self.acquire_single_flight(&work.work_key, wait_secs) {
            Ok(g) => g,
            Err(resp) => return resp,
        };

        let (work, attempts, disp) = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let w = match inner.store.find_work_by_id(&work.work_id) {
                Ok(Some(w)) => w,
                _ => return IpcResponse::uncertain("storage_fault", "work missing", None),
            };
            let atts = match inner.store.list_attempts_for_work(&w.work_id) {
                Ok(a) => a,
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            };
            let d = inner.store.disposition_for_work(&w, &atts, &self.config);
            (w, atts, d)
        };
        if work.close_seal_seq.is_some() {
            return IpcResponse::refused("replace_refused", "closed work cannot be replaced", None);
        }
        if disp != WorkDisposition::ReplacementRequired {
            let code = if disp == WorkDisposition::BlockedCapacity {
                "blocked_capacity"
            } else {
                "replace_refused"
            };
            return IpcResponse::refused(
                code,
                format!(
                    "work disposition '{}' does not permit replacement",
                    disp.as_str()
                ),
                None,
            );
        }
        if att.revision != work.current_revision {
            return IpcResponse::refused(
                "replace_refused",
                "attempt is not on the current revision",
                None,
            );
        }
        for a in &attempts {
            if matches!(a.payment_outcome, PaymentOutcome::Settled) {
                return IpcResponse::refused(
                    "replace_refused",
                    "finalized payment settlement permanently forbids replacement",
                    None,
                );
            }
        }
        let latest_att = attempts.iter().find(|a| a.attempt_ref == attempt_ref);
        if let Some(la) = latest_att {
            if let Err(msg) = la.orthogonal(false).can_replace() {
                return IpcResponse::refused("replace_refused", msg, None);
            }
        } else {
            return IpcResponse::refused("not_found", "attempt missing", None);
        }

        let Some(route) = self.config.routes.get(&work.route) else {
            return IpcResponse::refused("unknown_route", "route missing from config", None);
        };
        if route.approval.is_some() {
            if let Some(expected_op) = self.config.authority.operator_uid
                && operator_uid != expected_op
            {
                return IpcResponse::refused(
                    "unauthorized",
                    "only configured authority.operator_uid may replace approval-bearing routes",
                    None,
                );
            }
            if self.custody.is_isolated_multi_account() && operator_uid == work.caller_uid {
                return IpcResponse::refused(
                    "unauthorized",
                    "operator_uid cannot equal caller_uid for approval-bearing replacement",
                    None,
                );
            }
        }
        let resolved = match resolve_call_request(route, params_json, work.caller_uid) {
            Ok(r) => r,
            Err(m) => return IpcResponse::local_error("invalid_input", m),
        };
        let mut breaker_probe = match self.check_authority_ready(true) {
            Ok(g) => g,
            Err(resp) => return resp,
        };

        let mut probe_slot = None;
        let mut no_pending_probe = None;
        let (quote, cont_ticket) = match self.fetch_unpaid_challenge(
            &work.work_key,
            route,
            &resolved,
            work.caller_uid,
            &mut probe_slot,
            &mut breaker_probe,
            &mut no_pending_probe,
        ) {
            ProbeOutcome::Challenge(q, ticket) => (q, ticket),
            ProbeOutcome::ImmediateResponse(r) => return r,
        };
        drop(breaker_probe);
        let effective_max = match caller_max {
            Some(cm) => route.max_amount.min(cm),
            None => route.max_amount,
        };
        let total_cost = quote.amount.saturating_add(quote.fee_bound);
        if total_cost > effective_max {
            self.clear_unpaid_reservation(cont_ticket, true);
            self.clear_probe_if_present(&mut probe_slot);
            return IpcResponse::refused(
                "price_limit_exceeded",
                format!(
                    "replacement quote total {} (amount={} + fee_bound={}) exceeds effective max_amount {}",
                    total_cost, quote.amount, quote.fee_bound, effective_max
                ),
                None,
            );
        }
        self.admit_sign_and_dispatch(
            &work.work_key,
            route,
            &resolved,
            work.caller_uid,
            &quote,
            None,
            Some(operator_uid),
            true,
            &mut probe_slot,
            Some(cont_ticket),
            &mut no_pending_probe,
        )
    }
}

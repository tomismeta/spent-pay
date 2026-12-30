#![forbid(unsafe_code)]

use crate::config::{
    MAX_REASON_BYTES, ResolvedCallRequest, resolve_call_request, validate_work_key,
};
use crate::daemon::outbound::ProbeOutcome;
use crate::daemon::{PendingProbeGuard, TargetDaemon};
use crate::ipc::{
    IpcResponse, MAX_WAIT_SECS, NextAction, exit_code_for_disposition, next_action_for_disposition,
};
use crate::json_strict::sha256_hex_parts;
use crate::os::now_unix_secs;
use crate::rail::crypto::{
    asset_display_spec, format_atomic_display, parse_atomic_amount, to_eip55,
};
use crate::storage::{
    ApprovalRecord, AttemptRecord, FrozenPaymentRequest, LifecycleState, StoreWriteError,
    WorkRecord,
};
use crate::work::WorkDisposition;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) struct SingleFlightGuard {
    daemon: Arc<TargetDaemon>,
    work_key: String,
}

impl Drop for SingleFlightGuard {
    fn drop(&mut self) {
        let mut inner = self.daemon.state.lock().unwrap_or_else(|e| e.into_inner());
        inner.in_flight_work_keys.remove(&self.work_key);
        self.daemon.attempt_condvar.notify_all();
    }
}

impl TargetDaemon {
    pub(super) fn acquire_single_flight(
        self: &Arc<Self>,
        work_key: &str,
        wait_secs: u64,
    ) -> Result<SingleFlightGuard, IpcResponse> {
        let clamped_wait = wait_secs.min(MAX_WAIT_SECS);
        let deadline = Instant::now() + Duration::from_secs(clamped_wait);
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while inner.in_flight_work_keys.contains(work_key) {
            if self.is_draining() {
                return Err(IpcResponse::deferred(
                    "shutting_down",
                    NextAction::RetrySameRequest,
                    Some(1),
                    "daemon is shutting down",
                    None,
                ));
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                let has_work = inner
                    .store
                    .find_work_by_key(work_key)
                    .ok()
                    .flatten()
                    .is_some();
                let data = json!({
                    "work_key": work_key,
                    "disposition": "in_flight",
                    "replayed": if has_work { Value::Bool(true) } else { Value::Null },
                });
                return Err(IpcResponse::pending(
                    "in_flight",
                    1,
                    "operation for work_key is currently in flight",
                    Some(data),
                ));
            }
            let (guard, _) = self
                .attempt_condvar
                .wait_timeout(inner, rem.min(Duration::from_millis(50)))
                .unwrap_or_else(|e| e.into_inner());
            inner = guard;
        }
        inner.in_flight_work_keys.insert(work_key.to_owned());
        Ok(SingleFlightGuard {
            daemon: Arc::clone(self),
            work_key: work_key.to_owned(),
        })
    }

    pub(super) fn map_store_write_error(&self, err: StoreWriteError) -> IpcResponse {
        match err {
            StoreWriteError::PreCommit { code, message } => match code {
                "paused"
                | "max_work_keys_reached"
                | "max_unresolved_attempts_reached"
                | "insufficient_free_disk_reserve" => {
                    IpcResponse::deferred(code, NextAction::OperatorRequired, None, message, None)
                }
                "storage_fault" => {
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    self.latch_fault(&mut inner, message.clone());
                    IpcResponse::uncertain("storage_fault", message, None)
                }
                other => IpcResponse::refused(other, message, None),
            },
            StoreWriteError::Continuity(msg) => {
                let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                self.latch_fault(&mut inner, msg.clone());
                IpcResponse::uncertain("continuity_failed", msg, None)
            }
            StoreWriteError::PostCommitWitnessFailed {
                attempt_ref,
                message,
            } => {
                let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                self.latch_fault(&mut inner, message.clone());
                IpcResponse::uncertain(
                    "continuity_failed",
                    message,
                    attempt_ref.map(|r| json!({ "attempt_ref": r })),
                )
            }
        }
    }

    pub(super) fn replay_work_response(
        &self,
        work: &WorkRecord,
        attempts: &[AttemptRecord],
        replayed: bool,
    ) -> IpcResponse {
        let disp = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            inner
                .store
                .disposition_for_work(work, attempts, &self.config)
        };
        let latest = attempts.last();
        let exit = exit_code_for_disposition(disp);
        let next = next_action_for_disposition(disp);
        let receipt_val: Value = latest
            .and_then(|a| a.receipt_json.as_deref())
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null);
        let payment_val = latest
            .map(AttemptRecord::payment_json)
            .unwrap_or(Value::Null);
        let data = json!({
            "work_key": work.work_key,
            "route": work.route,
            "revision": work.current_revision,
            "disposition": disp.as_str(),
            "attempt_ref": latest.map(|a| a.attempt_ref.as_str()),
            "http_status": latest.and_then(|a| a.http_status),
            "execution_id": latest.and_then(|a| a.execution_id.as_deref()),
            "execution_source": latest.and_then(|a| a.execution_source.map(|s| s.as_str())),
            "receipt": receipt_val,
            "payment": payment_val,
            "replayed": replayed,
        });
        match exit {
            0 => IpcResponse::ok_with_next(next, data),
            2 => IpcResponse::deferred("in_flight", next, None, "work is in flight", Some(data)),
            3 => {
                let code = match disp {
                    WorkDisposition::Closed | WorkDisposition::NotExecutedClosed => "work_closed",
                    WorkDisposition::ReplacementRequired => "replacement_required",
                    WorkDisposition::BlockedCapacity => "blocked_capacity",
                    WorkDisposition::LocalAbortLimit => "local_abort_limit",
                    _ => "refused",
                };
                IpcResponse::refused_with_next(
                    code,
                    next,
                    format!("work is in disposition '{}'", disp.as_str()),
                    Some(data),
                )
            }
            _ => {
                let code = match disp {
                    WorkDisposition::PaymentSettledUnfulfilled => "payment_settled_unfulfilled",
                    WorkDisposition::PaymentExpiredUnexecuted => "payment_expired_unexecuted",
                    WorkDisposition::QuarantinedUnpaidSuccess => "unexpected_unpaid_success",
                    WorkDisposition::Disputed => "disputed",
                    _ => "outcome_unknown",
                };
                IpcResponse::uncertain(
                    code,
                    format!("work is in disposition '{}'", disp.as_str()),
                    Some(data),
                )
            }
        }
    }

    pub fn op_call(
        self: &Arc<Self>,
        peer_uid: u32,
        route_name: &str,
        work_key: &str,
        params_json: &str,
        max_amount_str: Option<&str>,
        wait_secs: u64,
    ) -> IpcResponse {
        if let Err(e) = validate_work_key(work_key) {
            return IpcResponse::local_error("invalid_input", e);
        }
        let Some(route) = self.config.routes.get(route_name) else {
            return IpcResponse::refused(
                "unknown_route",
                format!("unknown route '{route_name}'"),
                None,
            );
        };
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
        let resolved = match resolve_call_request(route, params_json, peer_uid) {
            Ok(r) => r,
            Err(m) => return IpcResponse::local_error("invalid_input", m),
        };

        let _sf = match self.acquire_single_flight(work_key, wait_secs) {
            Ok(g) => g,
            Err(resp) => return resp,
        };

        let mut pending_probe_guard = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.fault_latched {
                return IpcResponse::uncertain("continuity_failed", fault.clone(), None);
            }
            let work_exists = match inner.store.find_work_by_key(work_key) {
                Ok(Some(work)) => {
                    if work.route != resolved.route_name
                        || work.caller_uid != peer_uid
                        || work.params_digest != resolved.params_digest
                    {
                        return IpcResponse::refused(
                            "work_binding_conflict",
                            "work_key already bound to different route, caller, or request parameters",
                            Some(json!({ "work_key": work_key, "replayed": Value::Null })),
                        );
                    }
                    let attempts = match inner.store.list_attempts_for_work(&work.work_id) {
                        Ok(a) => a,
                        Err(e) => {
                            self.latch_fault(&mut inner, e.clone());
                            return IpcResponse::uncertain("storage_fault", e, None);
                        }
                    };
                    let disp = inner
                        .store
                        .disposition_for_work(&work, &attempts, &self.config);
                    if disp != WorkDisposition::Eligible {
                        drop(inner);
                        return self.replay_work_response(&work, &attempts, true);
                    }
                    true
                }
                Ok(None) => false,
                Err(e) => {
                    self.latch_fault(&mut inner, e.clone());
                    return IpcResponse::uncertain("storage_fault", e, None);
                }
            };
            if !work_exists {
                match inner.store.find_tombstone(work_key) {
                    Ok(Some(tomb)) => {
                        if tomb.caller_uid != peer_uid {
                            return IpcResponse::refused(
                                "work_binding_conflict",
                                "work_key is already bound to a different caller",
                                Some(json!({ "work_key": work_key, "replayed": Value::Null })),
                            );
                        }
                        let code = if tomb.state == "denied" {
                            "approval_denied"
                        } else {
                            "approval_withdrawn"
                        };
                        return IpcResponse::refused(
                            code,
                            format!("work_key is permanently tombstoned ({})", tomb.state),
                            Some(json!({
                                "work_key": work_key,
                                "approval_ref": tomb.approval_ref,
                                "state": tomb.state,
                                "replayed": Value::Null,
                            })),
                        );
                    }
                    Ok(None) => {}
                    Err(e) => {
                        self.latch_fault(&mut inner, e.clone());
                        return IpcResponse::uncertain("storage_fault", e, None);
                    }
                }
            }
            let auth_hw = match inner.store.load_authority() {
                Ok(a) => a.clock_high_water_unix,
                Err(e) => {
                    self.latch_fault(&mut inner, e.clone());
                    return IpcResponse::uncertain("storage_fault", e, None);
                }
            };
            let eff_now = inner.combined_clock_floor().max(auth_hw);
            match inner.store.find_approval_by_work_key(work_key) {
                Ok(Some(ap)) if ap.state == "pending" && ap.expires_at_unix > eff_now => {
                    if ap.caller_uid != peer_uid
                        || ap.route != resolved.route_name
                        || ap.params_digest != resolved.params_digest
                    {
                        return IpcResponse::refused(
                            "work_binding_conflict",
                            "pending approval exists for work_key with different caller or parameters",
                            Some(json!({ "work_key": work_key, "replayed": Value::Null })),
                        );
                    }
                    return approval_pending_response(
                        work_key,
                        &ap,
                        "payment awaiting operator approval",
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    self.latch_fault(&mut inner, e.clone());
                    return IpcResponse::uncertain("storage_fault", e, None);
                }
            }
            if !work_exists {
                let total_keys = match inner
                    .store
                    .count_reserved_work_keys(eff_now, Some(work_key))
                {
                    Ok(c) => c,
                    Err(e) => {
                        self.latch_fault(&mut inner, e.clone());
                        return IpcResponse::uncertain("storage_fault", e, None);
                    }
                };
                let pending_other = inner
                    .pending_probe_work_keys
                    .iter()
                    .filter(|k| k.as_str() != work_key)
                    .count() as u64;
                if total_keys.saturating_add(pending_other)
                    >= self.config.authority.limits.max_work_keys
                {
                    return IpcResponse::deferred(
                        "max_work_keys_reached",
                        NextAction::OperatorRequired,
                        None,
                        "max_work_keys capacity reached",
                        None,
                    );
                }
                inner.pending_probe_work_keys.insert(work_key.to_owned());
                Some(PendingProbeGuard::new(
                    Arc::clone(self),
                    work_key.to_owned(),
                ))
            } else {
                None
            }
        };

        let mut breaker_probe = match self.check_authority_ready(true) {
            Ok(g) => g,
            Err(resp) => return resp,
        };

        let mut probe_slot = None;
        let (quote, cont_ticket) = match self.fetch_unpaid_challenge(
            work_key,
            route,
            &resolved,
            peer_uid,
            &mut probe_slot,
            &mut breaker_probe,
            &mut pending_probe_guard,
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
                    "quoted total {} (amount={} + fee_bound={}) exceeds effective max_amount {}",
                    total_cost, quote.amount, quote.fee_bound, effective_max
                ),
                Some(json!({
                    "work_key": work_key,
                    "quoted_amount": quote.amount.to_string(),
                    "worst_case_fee_bound": quote.fee_bound.to_string(),
                    "effective_max_amount": effective_max.to_string(),
                    "replayed": Value::Null,
                })),
            );
        }

        if let Some(ref ap_cfg) = route.approval
            && (ap_cfg.above_atomic == 0 || total_cost > ap_cfg.above_atomic)
        {
            let frozen = FrozenPaymentRequest {
                route: resolved.route_name.clone(),
                method: resolved.method.clone(),
                resolved_path: resolved.resolved_path.clone(),
                body_b64: resolved.raw_body.as_ref().map(|b| STANDARD.encode(b)),
                idempotency_header: resolved.idempotency_header.clone(),
                canonical_request_json: resolved.canonical_request_json.clone(),
                params_digest: resolved.params_digest.clone(),
                intent_digest: resolved.intent_digest.clone(),
            };
            let res = {
                let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                inner
                    .traffic_gate
                    .clear_continuation_reservation(cont_ticket, true);
                if let Some((wid, aref)) = probe_slot.take()
                    && let Err(ce) = inner.store.clear_probe_sent(&wid, &aref)
                {
                    let msg = format!("clear_probe_sent_failed:{ce:?}");
                    self.latch_fault(&mut inner, msg.clone());
                    return IpcResponse::uncertain("storage_fault", msg, None);
                }
                let eff_floor = inner.combined_clock_floor();
                let created = inner.store.create_or_replay_approval(
                    work_key,
                    &resolved,
                    peer_uid,
                    &self.config,
                    &self.policy_digest,
                    &quote,
                    ap_cfg.ttl_secs,
                    &frozen,
                    eff_floor,
                );
                if created.is_ok()
                    && let Some(g) = pending_probe_guard.as_mut()
                {
                    g.disarm_locked(&mut inner);
                }
                created
            };
            return match res {
                Ok(ap) => approval_pending_response(
                    work_key,
                    &ap,
                    "quoted payment exceeds approval threshold; awaiting operator approval",
                ),
                Err(e) => self.map_store_write_error(e),
            };
        }

        self.admit_sign_and_dispatch(
            work_key,
            route,
            &resolved,
            peer_uid,
            &quote,
            None,
            None,
            false,
            &mut probe_slot,
            Some(cont_ticket),
            &mut pending_probe_guard,
        )
    }

    pub fn op_approve(
        self: &Arc<Self>,
        operator_uid: u32,
        approval_ref: &str,
        confirm: bool,
        wait_secs: u64,
    ) -> IpcResponse {
        if !confirm {
            return IpcResponse::local_error("invalid_arguments", "approve requires --confirm");
        }
        if let Some(expected_op) = self.config.authority.operator_uid
            && operator_uid != expected_op
        {
            return IpcResponse::refused(
                "unauthorized",
                "only configured authority.operator_uid may approve requests",
                None,
            );
        }
        let ap_initial = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.fault_latched {
                return IpcResponse::uncertain("continuity_failed", fault.clone(), None);
            }
            match inner.store.find_approval_by_ref(approval_ref) {
                Ok(Some(a)) => a,
                Ok(None) => {
                    return IpcResponse::refused(
                        "approval_not_found",
                        format!("approval '{approval_ref}' not found"),
                        None,
                    );
                }
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            }
        };

        let _sf = match self.acquire_single_flight(&ap_initial.work_key, wait_secs) {
            Ok(g) => g,
            Err(resp) => return resp,
        };

        let ap = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match inner.store.find_tombstone(&ap_initial.work_key) {
                Ok(Some(tomb)) => {
                    let code = if tomb.state == "denied" {
                        "approval_denied"
                    } else {
                        "approval_withdrawn"
                    };
                    return IpcResponse::refused(
                        code,
                        format!("approval work_key was tombstoned ({})", tomb.state),
                        Some(
                            json!({ "approval_ref": approval_ref, "work_key": ap_initial.work_key }),
                        ),
                    );
                }
                Ok(None) => {}
                Err(e) => {
                    self.latch_fault(&mut inner, e.clone());
                    return IpcResponse::uncertain("storage_fault", e, None);
                }
            }
            match inner.store.find_approval_by_ref(approval_ref) {
                Ok(Some(a)) => a,
                Ok(None) => {
                    return IpcResponse::refused(
                        "approval_consumed",
                        "approval was already consumed",
                        Some(json!({ "approval_ref": approval_ref })),
                    );
                }
                Err(e) => {
                    self.latch_fault(&mut inner, e.clone());
                    return IpcResponse::uncertain("storage_fault", e, None);
                }
            }
        };

        let eff_now = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let floor = inner.effective_now_floor();
            match inner.store.check_and_latch_clock_discontinuity(floor) {
                Ok(t) => t,
                Err(e) => {
                    drop(inner);
                    return self.map_store_write_error(e);
                }
            }
        };
        if ap.state != "pending" {
            let code = if ap.state == "expired" {
                "approval_expired"
            } else {
                "approval_invalidated"
            };
            return IpcResponse::refused(code, format!("approval is '{}'", ap.state), None);
        }
        if ap.expires_at_unix <= eff_now {
            let exp_res = {
                let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                inner.store.mark_approval_expired(approval_ref, eff_now)
            };
            if let Err(e) = exp_res {
                return self.map_store_write_error(e);
            }
            return IpcResponse::refused("approval_expired", "approval has expired", None);
        }
        if ap.policy_digest != self.policy_digest {
            return IpcResponse::refused(
                "approval_invalidated",
                "authority policy changed since approval creation",
                None,
            );
        }
        if self.custody.is_isolated_multi_account() && operator_uid == ap.caller_uid {
            return IpcResponse::refused(
                "unauthorized",
                "operator_uid cannot equal caller_uid in multi-account custody",
                None,
            );
        }

        {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let eff_floor = inner.combined_clock_floor();
            let mut work_exists = false;
            match inner.store.find_work_by_key(&ap.work_key) {
                Ok(Some(existing)) => {
                    work_exists = true;
                    if existing.close_seal_seq.is_some() {
                        if let Err(e) = inner.store.invalidate_pending_approval(
                            approval_ref,
                            "work_closed",
                            eff_floor,
                        ) {
                            drop(inner);
                            return self.map_store_write_error(e);
                        }
                        return IpcResponse::refused(
                            "approval_invalidated",
                            "work_key is already closed",
                            None,
                        );
                    }
                    if existing.route != ap.route
                        || existing.caller_uid != ap.caller_uid
                        || existing.params_digest != ap.params_digest
                    {
                        return IpcResponse::refused(
                            "work_binding_conflict",
                            "work_key already bound to different route, caller, or parameters",
                            None,
                        );
                    }
                    let atts = match inner.store.list_attempts_for_work(&existing.work_id) {
                        Ok(a) => a,
                        Err(e) => {
                            self.latch_fault(&mut inner, e.clone());
                            return IpcResponse::uncertain("storage_fault", e, None);
                        }
                    };
                    let disp = inner
                        .store
                        .disposition_for_work(&existing, &atts, &self.config);
                    if disp != WorkDisposition::Eligible {
                        if let Err(e) = inner.store.invalidate_pending_approval(
                            approval_ref,
                            "work_already_admitted",
                            eff_floor,
                        ) {
                            drop(inner);
                            return self.map_store_write_error(e);
                        }
                        return IpcResponse::refused(
                            "approval_invalidated",
                            format!(
                                "work_key already has an admitted work in disposition '{}'",
                                disp.as_str()
                            ),
                            None,
                        );
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    self.latch_fault(&mut inner, e.clone());
                    return IpcResponse::uncertain("storage_fault", e, None);
                }
            }
            if !work_exists {
                let total_keys = match inner
                    .store
                    .count_reserved_work_keys(eff_floor, Some(&ap.work_key))
                {
                    Ok(c) => c,
                    Err(e) => {
                        self.latch_fault(&mut inner, e.clone());
                        return IpcResponse::uncertain("storage_fault", e, None);
                    }
                };
                let pending_other = inner
                    .pending_probe_work_keys
                    .iter()
                    .filter(|k| k.as_str() != ap.work_key)
                    .count() as u64;
                if total_keys.saturating_add(pending_other)
                    >= self.config.authority.limits.max_work_keys
                {
                    return IpcResponse::deferred(
                        "max_work_keys_reached",
                        NextAction::OperatorRequired,
                        None,
                        "max_work_keys capacity reached",
                        None,
                    );
                }
            }
        }

        let mut breaker_probe = match self.check_authority_ready(true) {
            Ok(g) => g,
            Err(resp) => return resp,
        };

        let Some(route) = self.config.routes.get(&ap.route) else {
            return IpcResponse::refused(
                "approval_invalidated",
                "route no longer exists in configuration",
                None,
            );
        };
        let frozen_json = match ap.frozen_request_json.as_deref() {
            Some(s) => s,
            None => {
                return IpcResponse::refused(
                    "approval_invalidated",
                    "approval missing frozen request payload",
                    None,
                );
            }
        };
        let computed_frozen_digest =
            sha256_hex_parts(&[b"spent-pay.frozen.v1\0", frozen_json.as_bytes()]);
        if ap.frozen_request_digest.as_deref() != Some(computed_frozen_digest.as_str()) {
            return IpcResponse::uncertain(
                "storage_fault",
                "frozen_request_digest mismatch against stored frozen payload",
                None,
            );
        }
        let frozen: FrozenPaymentRequest = match serde_json::from_str(frozen_json) {
            Ok(f) => f,
            Err(e) => {
                return IpcResponse::uncertain(
                    "storage_fault",
                    format!("corrupt frozen approval JSON: {e}"),
                    None,
                );
            }
        };
        let raw_body = match frozen.body_b64 {
            Some(ref b64) => match STANDARD.decode(b64) {
                Ok(b) => Some(b),
                Err(_) => {
                    return IpcResponse::uncertain(
                        "storage_fault",
                        "corrupt frozen request body base64",
                        None,
                    );
                }
            },
            None => None,
        };
        let resolved = ResolvedCallRequest {
            route_name: frozen.route,
            method: frozen.method,
            resolved_path: frozen.resolved_path,
            raw_body,
            idempotency_header: frozen.idempotency_header,
            canonical_request_json: frozen.canonical_request_json,
            params_digest: frozen.params_digest,
            intent_digest: frozen.intent_digest,
        };

        let mut probe_slot = None;
        let mut no_pending_probe = None;
        let (fresh_quote, cont_ticket) = match self.fetch_unpaid_challenge(
            &ap.work_key,
            route,
            &resolved,
            ap.caller_uid,
            &mut probe_slot,
            &mut breaker_probe,
            &mut no_pending_probe,
        ) {
            ProbeOutcome::Challenge(q, ticket) => (q, ticket),
            ProbeOutcome::ImmediateResponse(r) => return r,
        };
        drop(breaker_probe);

        let fresh_total = fresh_quote.amount.saturating_add(fresh_quote.fee_bound);
        if fresh_total > route.max_amount {
            self.clear_unpaid_reservation(cont_ticket, true);
            self.clear_probe_if_present(&mut probe_slot);
            return IpcResponse::refused(
                "price_limit_exceeded",
                format!(
                    "fresh 402 quote total {} (amount={} + fee_bound={}) exceeds route max_amount {}",
                    fresh_total, fresh_quote.amount, fresh_quote.fee_bound, route.max_amount
                ),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": ap.work_key,
                    "fresh_amount": fresh_quote.amount.to_string(),
                    "worst_case_fee_bound": fresh_quote.fee_bound.to_string(),
                    "route_max_amount": route.max_amount.to_string(),
                    "replayed": Value::Null,
                })),
            );
        }

        let fresh_asset = to_eip55(fresh_quote.asset);
        let fresh_rec = to_eip55(fresh_quote.recipient);
        if fresh_quote.rail != ap.rail
            || fresh_quote.chain != ap.chain
            || fresh_asset != ap.asset
            || fresh_rec != ap.recipient
            || fresh_quote.realm != ap.realm
            || fresh_quote.fee_payer != ap.fee_payer
            || fresh_quote.amount > ap.approved_max_amount
        {
            self.clear_unpaid_reservation(cont_ticket, true);
            self.clear_probe_if_present(&mut probe_slot);
            return IpcResponse::refused(
                "approval_refresh_mismatch",
                format!(
                    "fresh 402 quote violated frozen economic intent (quoted={}, approved_max={}, recipient={})",
                    fresh_quote.amount, ap.approved_max_amount, fresh_rec
                ),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": ap.work_key,
                    "fresh_amount": fresh_quote.amount.to_string(),
                    "approved_max_amount": ap.approved_max_amount.to_string(),
                    "replayed": Value::Null,
                })),
            );
        }

        self.admit_sign_and_dispatch(
            &ap.work_key,
            route,
            &resolved,
            ap.caller_uid,
            &fresh_quote,
            Some((approval_ref, operator_uid)),
            Some(operator_uid),
            false,
            &mut probe_slot,
            Some(cont_ticket),
            &mut no_pending_probe,
        )
    }

    pub fn op_deny(
        self: &Arc<Self>,
        operator_uid: u32,
        approval_ref: &str,
        reason: &str,
    ) -> IpcResponse {
        if reason.trim().is_empty() || reason.len() > MAX_REASON_BYTES {
            return IpcResponse::local_error(
                "invalid_input",
                format!("--reason must be 1..={MAX_REASON_BYTES} bytes"),
            );
        }
        if let Some(expected_op) = self.config.authority.operator_uid
            && operator_uid != expected_op
        {
            return IpcResponse::refused(
                "unauthorized",
                "only configured authority.operator_uid may deny approvals",
                None,
            );
        }
        let work_key = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.fault_latched {
                return IpcResponse::uncertain("continuity_failed", fault.clone(), None);
            }
            match inner.store.find_approval_by_ref(approval_ref) {
                Ok(Some(ap)) => ap.work_key,
                Ok(None) => {
                    return IpcResponse::refused(
                        "approval_not_found",
                        format!("approval '{approval_ref}' not found"),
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
        let eff_floor = inner.effective_now_floor();
        match inner.store.deny_approval(
            approval_ref,
            operator_uid,
            reason,
            eff_floor,
            &self.config.authority.limits,
        ) {
            Ok(tomb) => IpcResponse::ok(json!({
                "approval_ref": tomb.approval_ref,
                "work_key": tomb.work_key,
                "state": tomb.state,
                "replayed": Value::Null,
            })),
            Err(e) => {
                drop(inner);
                self.map_store_write_error(e)
            }
        }
    }

    pub fn op_withdraw(
        self: &Arc<Self>,
        peer_uid: u32,
        work_key: &str,
        approval_ref: &str,
    ) -> IpcResponse {
        if let Err(e) = validate_work_key(work_key) {
            return IpcResponse::local_error("invalid_input", e);
        }
        let _sf = match self.acquire_single_flight(work_key, 0) {
            Ok(g) => g,
            Err(resp) => return resp,
        };
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref fault) = inner.fault_latched {
            return IpcResponse::uncertain("continuity_failed", fault.clone(), None);
        }
        let eff_floor = inner.effective_now_floor();
        match inner
            .store
            .withdraw_approval(work_key, approval_ref, peer_uid, eff_floor)
        {
            Ok(tomb) => IpcResponse::ok(json!({
                "work_key": tomb.work_key,
                "approval_ref": tomb.approval_ref,
                "state": tomb.state,
                "replayed": Value::Null,
            })),
            Err(e) => {
                drop(inner);
                self.map_store_write_error(e)
            }
        }
    }

    pub fn op_resume(&self) -> IpcResponse {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref fault) = inner.fault_latched {
            return IpcResponse::uncertain("continuity_failed", fault.clone(), None);
        }
        let live_floor = inner.effective_now_floor();
        match inner
            .store
            .set_lifecycle(LifecycleState::Running, None, live_floor)
        {
            Ok(rollback_recovery) => {
                let wall = now_unix_secs();
                inner.clock_anchor_unix = if rollback_recovery {
                    wall
                } else {
                    wall.max(live_floor)
                };
                inner.clock_anchor_instant = Instant::now();
                inner.traffic_gate.clock_discontinuity = None;
                inner.traffic_gate.last_wall_unix = wall;
                IpcResponse::ok(json!({ "lifecycle": "running" }))
            }
            Err(e) => {
                drop(inner);
                self.map_store_write_error(e)
            }
        }
    }
}

fn approval_pending_response(work_key: &str, ap: &ApprovalRecord, message: &str) -> IpcResponse {
    let spec = asset_display_spec(ap.rail, &ap.asset);
    IpcResponse::pending(
        "approval_pending",
        1,
        message,
        Some(json!({
            "work_key": work_key,
            "approval_ref": ap.approval_ref,
            "asset": ap.asset,
            "asset_symbol": spec.symbol,
            "asset_decimals": spec.decimals,
            "original_quoted_amount": ap.original_quoted_amount.to_string(),
            "original_quoted_amount_display": format_atomic_display(ap.original_quoted_amount, spec),
            "approved_max_amount": ap.approved_max_amount.to_string(),
            "approved_max_amount_display": format_atomic_display(ap.approved_max_amount, spec),
            "recipient": ap.recipient,
            "expires_at_unix": ap.expires_at_unix,
            "replayed": Value::Null,
        })),
    )
}

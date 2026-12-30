#![forbid(unsafe_code)]

use crate::config::{MAX_WORK_KEY_BYTES, validate_work_key};
use crate::cursor::{
    CURSOR_VERSION, InspectCursorExpected, InspectCursorPayload, ListCursorExpected, ListCursorKey,
    ListCursorPayload, decode_inspect_cursor, decode_list_cursor, encode_inspect_cursor,
    encode_list_cursor,
};
use crate::daemon::TargetDaemon;
use crate::ipc::{
    CONTRACT_VERSION, DEFAULT_WAIT_SECS, IpcResponse, MAX_IPC_REPLY_BYTES, MAX_IPC_REQUEST_BYTES,
    MAX_LIST_LIMIT, MAX_WAIT_SECS, MIN_LIST_LIMIT, next_action_for_disposition,
};
use crate::json_strict::SecretGuard;
use crate::os::available_bytes;
use crate::rail::crypto::{asset_display_spec, format_atomic_display};
use crate::storage::{ApprovalRecord, LifecycleState};
use serde_json::{Value, json};

impl TargetDaemon {
    pub fn op_capabilities(&self) -> IpcResponse {
        let (lifecycle, ready) = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match inner.store.load_authority() {
                Ok(auth) => (
                    auth.lifecycle.as_str(),
                    auth.lifecycle == LifecycleState::Running
                        && inner.fault_latched.is_none()
                        && auth.clock_discontinuity.is_none()
                        && inner.traffic_gate.clock_discontinuity.is_none(),
                ),
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            }
        };
        let spec = asset_display_spec(self.config.authority.rail, &self.config.authority.asset);
        let max_frame = self
            .config
            .authority
            .limits
            .max_frame_bytes
            .min(MAX_IPC_REQUEST_BYTES);
        let routes: Vec<Value> = self
            .config
            .routes
            .values()
            .map(|r| {
                json!({
                    "name": r.name,
                    "method": r.method,
                    "path": r.path,
                    "path_placeholders": r.path_placeholders,
                    "query_allowed": r.query_allowed,
                    "body_allowed": r.body_allowed,
                    "max_amount": r.max_amount.to_string(),
                    "max_amount_display": format_atomic_display(r.max_amount, spec),
                    "recipients": r.recipients,
                    "max_auth_ttl_secs": r.max_auth_ttl_secs,
                    "approval_above": r.approval.as_ref().map(|a| a.above_atomic.to_string()),
                    "approval_above_display": r
                        .approval
                        .as_ref()
                        .map(|a| format_atomic_display(a.above_atomic, spec)),
                })
            })
            .collect();
        IpcResponse::ok(json!({
            "version": crate::VERSION,
            "contract_version": CONTRACT_VERSION,
            "origin": self.config.authority.origin,
            "lifecycle": lifecycle,
            "ready": ready,
            "rail": self.config.authority.rail.as_str(),
            "chain": self.config.authority.chain,
            "asset": self.config.authority.asset,
            "asset_symbol": spec.symbol,
            "asset_decimals": spec.decimals,
            "payer_address": self.signer.payer_eip55,
            "allow_sender_fee": self.config.authority.allow_sender_fee,
            "allowance": {
                "admissions_limit": self.config.allowance.max_admissions,
                "sum_limit": self.config.allowance.max_sum_atomic.map(|v| v.to_string()),
                "sum_limit_display": self
                    .config
                    .allowance
                    .max_sum_atomic
                    .map(|v| format_atomic_display(v, spec)),
            },
            "cli": {
                "default_wait_secs": DEFAULT_WAIT_SECS,
                "max_wait_secs": MAX_WAIT_SECS,
                "max_frame_bytes": max_frame,
                "max_reply_bytes": MAX_IPC_REPLY_BYTES,
                "list_limit_min": MIN_LIST_LIMIT,
                "list_limit_max": MAX_LIST_LIMIT,
                "list_unresolved": true,
                "list_needs_action": true,
                "cursor_pagination": true,
                "withdraw": true,
                "closeout": true,
                "input_modes": ["--json <object>", "--stdin"],
                "nested_json_slots": ["path", "query", "body", "idempotency_key"],
            },
            "work_key_rules": {
                "required": true,
                "min_bytes": 1,
                "max_bytes": MAX_WORK_KEY_BYTES,
                "ascii_printable_no_whitespace": true,
                "reuse_on_retry": true,
            },
            "exit_codes": {
                "0": "done_or_replayed",
                "1": "local_or_input_error",
                "2": "pending_or_deferred",
                "3": "refused",
                "4": "uncertain_do_not_retry",
            },
            "next_actions": [
                "done",
                "inspect",
                "retry_same_request",
                "fix_input",
                "operator_required",
            ],
            "routes": routes,
        }))
    }

    pub fn op_inspect(&self, peer_uid: u32, work_key: &str) -> IpcResponse {
        if let Err(e) = validate_work_key(work_key) {
            return IpcResponse::local_error("invalid_input", e);
        }
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let work = match inner.store.find_work_by_key(work_key) {
            Ok(Some(w)) if self.peer_is_authorized_admin(peer_uid) || w.caller_uid == peer_uid => {
                let atts = match inner.store.list_attempts_for_work(&w.work_id) {
                    Ok(a) => a,
                    Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
                };
                let disp = inner.store.disposition_for_work(&w, &atts, &self.config);
                let att_views: Vec<Value> = atts
                    .iter()
                    .map(|a| {
                        let receipt_val: Value = a
                            .receipt_json
                            .as_deref()
                            .and_then(|s| serde_json::from_str(s).ok())
                            .unwrap_or(Value::Null);
                        json!({
                            "attempt_ref": a.attempt_ref,
                            "revision": a.revision,
                            "state": a.state.as_str(),
                            "payment": a.payment_json(),
                            "http_status": a.http_status,
                            "receipt": receipt_val,
                            "execution_id": a.execution_id,
                            "execution_source": a.execution_source.map(|s| s.as_str()),
                        })
                    })
                    .collect();
                Some(json!({
                    "work_key": w.work_key,
                    "route": w.route,
                    "revision": w.current_revision,
                    "disposition": disp.as_str(),
                    "next": next_action_for_disposition(disp),
                    "closed": w.close_seal_seq.is_some(),
                    "attempts": att_views,
                }))
            }
            Ok(_) => None,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let secret_guard = self
            .static_credential
            .as_ref()
            .map(|c| SecretGuard::raw_str(&c.value));
        let approval = match inner.store.find_approval_by_work_key(work_key) {
            Ok(opt) => opt
                .filter(|a| self.peer_is_authorized_admin(peer_uid) || a.caller_uid == peer_uid)
                .map(|a| approval_summary_json(a, secret_guard)),
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let tombstone = match inner.store.find_tombstone(work_key) {
            Ok(opt) => opt
                .filter(|t| self.peer_is_authorized_admin(peer_uid) || t.caller_uid == peer_uid)
                .map(|t| {
                    json!({
                        "approval_ref": t.approval_ref,
                        "state": t.state,
                        "decided_at_unix": t.decided_at_unix,
                    })
                }),
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        if work.is_none() && approval.is_none() && tombstone.is_none() {
            return IpcResponse::refused("not_found", format!("work '{work_key}' not found"), None);
        }
        IpcResponse::ok(json!({
            "work_key": work_key,
            "work": work,
            "approval": approval,
            "tombstone": tombstone,
            "replayed": Value::Null,
        }))
    }

    pub fn op_admin_inspect(
        &self,
        peer_uid: u32,
        work_key: &str,
        cursor: Option<&str>,
    ) -> IpcResponse {
        if let Err(e) = validate_work_key(work_key) {
            return IpcResponse::local_error("invalid_input", e);
        }
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let auth = match inner.store.load_authority() {
            Ok(a) => a,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let secret_guard = self
            .static_credential
            .as_ref()
            .map(|c| SecretGuard::raw_str(&c.value));
        let approval_val = match inner.store.find_approval_by_work_key(work_key) {
            Ok(opt) => opt.map(|ap| approval_summary_json(ap, secret_guard)),
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let tombstone_val = match inner.store.find_tombstone(work_key) {
            Ok(opt) => opt.map(|tomb| {
                json!({
                    "approval_ref": tomb.approval_ref,
                    "state": tomb.state,
                    "reason": tomb.reason,
                    "decided_at_unix": tomb.decided_at_unix,
                })
            }),
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let work = match inner.store.find_work_by_key(work_key) {
            Ok(Some(w)) => w,
            Ok(None) => {
                if approval_val.is_some() || tombstone_val.is_some() {
                    return IpcResponse::ok(json!({
                        "work_key": work_key,
                        "work": Value::Null,
                        "approval": approval_val,
                        "tombstone": tombstone_val,
                        "replayed": Value::Null,
                    }));
                }
                return IpcResponse::refused(
                    "not_found",
                    format!("work '{work_key}' not found"),
                    None,
                );
            }
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let after_id = match cursor {
            Some(c) => match decode_inspect_cursor(
                c,
                &InspectCursorExpected {
                    authority_uuid: &auth.authority_uuid,
                    viewer_uid: peer_uid,
                    work_key,
                    work_id: &work.work_id,
                },
            ) {
                Ok(id) => id,
                Err(m) => return IpcResponse::local_error("invalid_cursor", m),
            },
            None => 0,
        };
        let atts = match inner.store.list_attempts_for_work(&work.work_id) {
            Ok(a) => a,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let (ev_rows, has_more) =
            match inner
                .store
                .list_evidence_for_work(&work.work_id, after_id, 50)
            {
                Ok(r) => r,
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            };
        let next_cursor = if has_more {
            ev_rows.last().and_then(|last| {
                encode_inspect_cursor(&InspectCursorPayload {
                    v: CURSOR_VERSION,
                    authority_uuid: auth.authority_uuid.clone(),
                    viewer_uid: peer_uid,
                    work_key: work_key.to_owned(),
                    work_id: work.work_id.clone(),
                    last_evidence_id: last.id,
                })
                .ok()
            })
        } else {
            None
        };
        let disp = inner.store.disposition_for_work(&work, &atts, &self.config);
        let att_views: Vec<Value> = atts
            .iter()
            .map(|a| {
                let receipt_val: Value = a
                    .receipt_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(Value::Null);
                json!({
                    "attempt_ref": a.attempt_ref,
                    "revision": a.revision,
                    "state": a.state.as_str(),
                    "payment": a.payment_json(),
                    "http_status": a.http_status,
                    "receipt": receipt_val,
                    "execution_id": a.execution_id,
                    "execution_source": a.execution_source.map(|s| s.as_str()),
                    "lookup_count": a.lookup_count,
                })
            })
            .collect();
        let ev_views: Vec<Value> = ev_rows
            .iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "attempt_ref": e.attempt_ref,
                    "kind": e.kind,
                    "value_id": e.value_id,
                    "source": e.source,
                    "provenance": e.provenance,
                    "operator_uid": e.operator_uid,
                    "reason": e.reason,
                    "observed_at_unix": e.observed_at_unix,
                })
            })
            .collect();
        IpcResponse::ok(json!({
            "work_key": work_key,
            "work": {
                "work_key": work.work_key,
                "route": work.route,
                "revision": work.current_revision,
                "caller_uid": work.caller_uid,
                "disposition": disp.as_str(),
                "next": next_action_for_disposition(disp),
                "closed": work.close_seal_seq.is_some(),
                "attempts": att_views,
                "evidence": ev_views,
                "has_more_evidence": has_more,
            },
            "approval": approval_val,
            "tombstone": tombstone_val,
            "next_cursor": next_cursor,
            "replayed": Value::Null,
        }))
    }

    pub fn op_admin_inspect_approval(&self, approval_ref: &str) -> IpcResponse {
        let secret_guard = self
            .static_credential
            .as_ref()
            .map(|c| SecretGuard::raw_str(&c.value));
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match inner.store.find_approval_by_ref(approval_ref) {
            Ok(Some(ap)) => IpcResponse::ok(approval_summary_json(ap, secret_guard)),
            Ok(None) => IpcResponse::refused(
                "approval_not_found",
                format!("approval '{approval_ref}' not found"),
                None,
            ),
            Err(e) => IpcResponse::uncertain("storage_fault", e, None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn op_list(
        &self,
        peer_uid: u32,
        is_admin: bool,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        limit: usize,
        cursor: Option<&str>,
        unresolved_only: bool,
    ) -> IpcResponse {
        if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&limit) {
            return IpcResponse::local_error(
                "invalid_input",
                format!("--limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}"),
            );
        }
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let auth = match inner.store.load_authority() {
            Ok(a) => a,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let mode = if unresolved_only {
            "unresolved_works"
        } else {
            "works"
        };
        let after_key = match cursor {
            Some(c) => match decode_list_cursor(
                c,
                &ListCursorExpected {
                    authority_uuid: &auth.authority_uuid,
                    mode,
                    viewer_is_admin: is_admin,
                    viewer_uid: peer_uid,
                    route_filter,
                    since_unix,
                },
            ) {
                Ok(k) => Some(k),
                Err(m) => return IpcResponse::local_error("invalid_cursor", m),
            },
            None => None,
        };
        let uid_filter = (!is_admin).then_some(peer_uid);
        let after_tuple = after_key
            .as_ref()
            .map(|k| (k.updated_at_unix, k.item_id.as_str()));
        let (works, has_more) = match inner.store.list_works(
            uid_filter,
            route_filter,
            since_unix,
            unresolved_only,
            &self.config.authority.limits,
            limit,
            after_tuple,
        ) {
            Ok(r) => r,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let work_ids: Vec<&str> = works.iter().map(|w| w.work_id.as_str()).collect();
        let attempt_states = match inner.store.list_attempt_states_for_works(&work_ids) {
            Ok(m) => m,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let items: Vec<Value> = works
            .iter()
            .map(|w| {
                let states = attempt_states
                    .get(&w.work_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let disp = inner
                    .store
                    .disposition_for_work_states(w, states, &self.config);
                json!({
                    "kind": "work",
                    "work_key": w.work_key,
                    "route": w.route,
                    "revision": w.current_revision,
                    "disposition": disp.as_str(),
                    "next": next_action_for_disposition(disp),
                    "updated_at_unix": w.updated_at_unix,
                })
            })
            .collect();
        let next_cursor = if has_more {
            works.last().and_then(|last| {
                encode_list_cursor(&ListCursorPayload {
                    v: CURSOR_VERSION,
                    authority_uuid: auth.authority_uuid.clone(),
                    mode: mode.to_owned(),
                    viewer_is_admin: is_admin,
                    viewer_uid: peer_uid,
                    route_filter: route_filter.map(str::to_owned),
                    since_unix,
                    last_key: ListCursorKey {
                        kind_rank: 0,
                        updated_at_unix: last.updated_at_unix,
                        item_id: last.work_id.clone(),
                    },
                })
                .ok()
            })
        } else {
            None
        };
        IpcResponse::ok(json!({
            "items": items,
            "next_cursor": next_cursor,
            "has_more": has_more,
            "replayed": Value::Null,
        }))
    }

    pub fn op_admin_list_pending_approvals(
        &self,
        peer_uid: u32,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        limit: usize,
        cursor: Option<&str>,
    ) -> IpcResponse {
        if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&limit) {
            return IpcResponse::local_error(
                "invalid_input",
                format!("--limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}"),
            );
        }
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let auth = match inner.store.load_authority() {
            Ok(a) => a,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let after_key = match cursor {
            Some(c) => match decode_list_cursor(
                c,
                &ListCursorExpected {
                    authority_uuid: &auth.authority_uuid,
                    mode: "pending_approvals",
                    viewer_is_admin: true,
                    viewer_uid: peer_uid,
                    route_filter,
                    since_unix,
                },
            ) {
                Ok(k) => Some(k),
                Err(m) => return IpcResponse::local_error("invalid_cursor", m),
            },
            None => None,
        };
        let after_tuple = after_key
            .as_ref()
            .map(|k| (k.updated_at_unix, k.item_id.as_str()));
        let eff_now = inner.effective_now_floor().max(auth.clock_high_water_unix);
        let (aps, has_more) = match inner.store.list_pending_approvals(
            route_filter,
            since_unix,
            limit,
            after_tuple,
            eff_now,
        ) {
            Ok(r) => r,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let next_cursor = if has_more {
            aps.last().and_then(|last| {
                encode_list_cursor(&ListCursorPayload {
                    v: CURSOR_VERSION,
                    authority_uuid: auth.authority_uuid.clone(),
                    mode: "pending_approvals".to_owned(),
                    viewer_is_admin: true,
                    viewer_uid: peer_uid,
                    route_filter: route_filter.map(str::to_owned),
                    since_unix,
                    last_key: ListCursorKey {
                        kind_rank: 0,
                        updated_at_unix: last.created_at_unix,
                        item_id: last.approval_ref.clone(),
                    },
                })
                .ok()
            })
        } else {
            None
        };
        let secret_guard = self
            .static_credential
            .as_ref()
            .map(|c| SecretGuard::raw_str(&c.value));
        let items: Vec<Value> = aps
            .into_iter()
            .map(|ap| approval_summary_json(ap, secret_guard))
            .collect();
        IpcResponse::ok(json!({
            "items": items,
            "next_cursor": next_cursor,
            "has_more": has_more,
            "replayed": Value::Null,
        }))
    }

    pub fn op_admin_list_needs_action(
        &self,
        peer_uid: u32,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        limit: usize,
        cursor: Option<&str>,
    ) -> IpcResponse {
        if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&limit) {
            return IpcResponse::local_error(
                "invalid_input",
                format!("--limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}"),
            );
        }
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let auth = match inner.store.load_authority() {
            Ok(a) => a,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let after_key = match cursor {
            Some(c) => match decode_list_cursor(
                c,
                &ListCursorExpected {
                    authority_uuid: &auth.authority_uuid,
                    mode: "needs_action",
                    viewer_is_admin: true,
                    viewer_uid: peer_uid,
                    route_filter,
                    since_unix,
                },
            ) {
                Ok(k) => Some(k),
                Err(m) => return IpcResponse::local_error("invalid_cursor", m),
            },
            None => None,
        };
        let mut items = Vec::new();
        let mut last_key: Option<ListCursorKey> = None;
        let mut has_more = false;
        let fetch_limit = limit + 1;

        let eff_now = inner.effective_now_floor().max(auth.clock_high_water_unix);
        let include_approvals = after_key.as_ref().is_none_or(|k| k.kind_rank == 0);
        if include_approvals {
            let ap_after = after_key
                .as_ref()
                .filter(|k| k.kind_rank == 0)
                .map(|k| (k.updated_at_unix, k.item_id.as_str()));
            let (aps, ap_more) = match inner.store.list_pending_approvals(
                route_filter,
                since_unix,
                fetch_limit,
                ap_after,
                eff_now,
            ) {
                Ok(r) => r,
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            };
            let secret_guard = self
                .static_credential
                .as_ref()
                .map(|c| SecretGuard::raw_str(&c.value));
            for ap in aps {
                if items.len() == limit {
                    has_more = true;
                    break;
                }
                last_key = Some(ListCursorKey {
                    kind_rank: 0,
                    updated_at_unix: ap.created_at_unix,
                    item_id: ap.approval_ref.clone(),
                });
                items.push(approval_summary_json(ap, secret_guard));
            }
            if ap_more {
                has_more = true;
            }
        }

        if items.len() < limit {
            let rem = limit - items.len();
            let wk_after = after_key
                .as_ref()
                .filter(|k| k.kind_rank == 1)
                .map(|k| (k.updated_at_unix, k.item_id.as_str()));
            let (works, wk_more) = match inner.store.list_works(
                None,
                route_filter,
                since_unix,
                true,
                &self.config.authority.limits,
                rem + 1,
                wk_after,
            ) {
                Ok(r) => r,
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            };
            if works.len() > rem {
                has_more = true;
            }
            let page_works = &works[..works.len().min(rem)];
            let work_ids: Vec<&str> = page_works.iter().map(|w| w.work_id.as_str()).collect();
            let attempt_states = match inner.store.list_attempt_states_for_works(&work_ids) {
                Ok(m) => m,
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            };
            for w in page_works {
                let states = attempt_states
                    .get(&w.work_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let disp = inner
                    .store
                    .disposition_for_work_states(w, states, &self.config);
                last_key = Some(ListCursorKey {
                    kind_rank: 1,
                    updated_at_unix: w.updated_at_unix,
                    item_id: w.work_id.clone(),
                });
                items.push(json!({
                    "kind": "work",
                    "work_key": w.work_key,
                    "route": w.route,
                    "revision": w.current_revision,
                    "disposition": disp.as_str(),
                    "next": next_action_for_disposition(disp),
                    "updated_at_unix": w.updated_at_unix,
                }));
            }
            if wk_more {
                has_more = true;
            }
        } else if !has_more {
            let (probe_works, _) = match inner.store.list_works(
                None,
                route_filter,
                since_unix,
                true,
                &self.config.authority.limits,
                1,
                None,
            ) {
                Ok(r) => r,
                Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
            };
            if !probe_works.is_empty() {
                has_more = true;
            }
        }

        let next_cursor = if has_more {
            last_key.and_then(|lk| {
                encode_list_cursor(&ListCursorPayload {
                    v: CURSOR_VERSION,
                    authority_uuid: auth.authority_uuid.clone(),
                    mode: "needs_action".to_owned(),
                    viewer_is_admin: true,
                    viewer_uid: peer_uid,
                    route_filter: route_filter.map(str::to_owned),
                    since_unix,
                    last_key: lk,
                })
                .ok()
            })
        } else {
            None
        };
        IpcResponse::ok(json!({
            "items": items,
            "next_cursor": next_cursor,
            "has_more": has_more,
            "replayed": Value::Null,
        }))
    }

    pub fn op_health(&self) -> IpcResponse {
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let eff_floor = inner.combined_clock_floor();
        let snap = match inner
            .store
            .verify_continuity_for_health(eff_floor, &self.config.authority.limits)
        {
            Ok(s) => s,
            Err(e) => return IpcResponse::uncertain("storage_fault", e, None),
        };
        let effective_clock_disc = snap
            .auth
            .clock_discontinuity
            .clone()
            .or_else(|| inner.traffic_gate.clock_discontinuity.clone());
        let effective_reserved_work_keys = snap
            .reserved_work_keys
            .saturating_add(inner.pending_probe_work_keys.len() as u64);
        let mut blockers = Vec::<&'static str>::new();
        if snap.auth.lifecycle == LifecycleState::Paused {
            blockers.push("paused");
        }
        if !snap.continuity_verified {
            blockers.push("continuity_failed");
        }
        if inner.fault_latched.is_some() {
            blockers.push("storage_fault");
        }
        if effective_clock_disc.is_some() {
            blockers.push("clock_discontinuity");
        }
        if let Some(lim) = self.config.allowance.max_admissions
            && snap.admissions_used >= lim
        {
            blockers.push("admission_limit_exceeded");
        }
        if let Some(lim) = self.config.allowance.max_sum_atomic
            && snap.sum_used >= lim
        {
            blockers.push("sum_limit_exceeded");
        }
        if snap.committed_unresolved >= self.config.authority.limits.max_unresolved_attempts {
            blockers.push("max_unresolved_attempts_reached");
        }
        if effective_reserved_work_keys >= self.config.authority.limits.max_work_keys {
            blockers.push("max_work_keys_reached");
        }
        if self.custody.is_isolated_multi_account()
            && self.verify_live_multi_account_custody().is_err()
        {
            blockers.push("custody_violation");
        }

        let in_flight_count = snap
            .action_counts
            .in_flight
            .max(inner.in_flight_work_keys.len() as u64);
        let health_state = if !blockers.is_empty()
            || snap.action_counts.unresolved_works > 0
            || snap.action_counts.replacement_required > 0
            || snap.action_counts.blocked_works > 0
            || snap.approval_stats.pending_count > 0
        {
            "needs_operator"
        } else if in_flight_count > 0 {
            "waiting"
        } else {
            "ok"
        };
        let work_keys_remaining = self
            .config
            .authority
            .limits
            .max_work_keys
            .saturating_sub(effective_reserved_work_keys);
        let unresolved_headroom = self
            .config
            .authority
            .limits
            .max_unresolved_attempts
            .saturating_sub(snap.committed_unresolved);
        let free_disk_bytes = available_bytes(&self.canonical.path).ok();
        let asset_spec = asset_display_spec(snap.auth.rail, &snap.auth.asset);

        IpcResponse::ok(json!({
            "health": health_state,
            "version": crate::VERSION,
            "authority_uuid": snap.auth.authority_uuid,
            "lifecycle": snap.auth.lifecycle.as_str(),
            "continuity_verified": snap.continuity_verified,
            "pause_reason": snap.auth.pause_reason,
            "clock_discontinuity": effective_clock_disc,
            "admission_seq": snap.auth.admission_seq,
            "actions": {
                "pending_approvals": snap.approval_stats.pending_count,
                "unresolved_works": snap.action_counts.unresolved_works,
                "replacement_required": snap.action_counts.replacement_required,
                "blocked_works": snap.action_counts.blocked_works,
                "in_flight": in_flight_count,
                "retryable_works": snap.action_counts.retryable_works,
                "authority": blockers,
            },
            "capacity": {
                "max_work_keys": self.config.authority.limits.max_work_keys,
                "work_keys": snap.committed_work_keys,
                "work_keys_remaining": work_keys_remaining,
                "max_unresolved_attempts": self.config.authority.limits.max_unresolved_attempts,
                "unresolved_attempts": snap.committed_unresolved,
                "unresolved_headroom": unresolved_headroom,
                "free_disk_bytes": free_disk_bytes,
            },
            "authority": {
                "origin": snap.auth.target_origin,
                "rail": snap.auth.rail.as_str(),
                "chain": snap.auth.chain,
                "asset": snap.auth.asset,
                "payer_address": snap.auth.payer_address,
                "continuity_error": snap.continuity_error,
                "continuity_seq": snap.auth.continuity_seq,
            },
            "allowance": {
                "admissions_used": snap.admissions_used,
                "admissions_limit": self.config.allowance.max_admissions,
                "asset_symbol": asset_spec.symbol,
                "asset_decimals": asset_spec.decimals,
                "sum_used": snap.sum_used.to_string(),
                "sum_used_display": format_atomic_display(snap.sum_used, asset_spec),
                "sum_limit": self.config.allowance.max_sum_atomic.map(|v| v.to_string()),
                "sum_limit_display": self
                    .config
                    .allowance
                    .max_sum_atomic
                    .map(|v| format_atomic_display(v, asset_spec)),
            },
            "counts": {
                "works": snap.committed_works,
                "unresolved_attempts": snap.committed_unresolved,
                "pending_approvals": snap.approval_stats.pending_count,
                "in_flight": in_flight_count,
            },
            "blockers": blockers,
            "replayed": Value::Null,
        }))
    }
}

fn approval_summary_json(ap: ApprovalRecord, guard: Option<SecretGuard<'_>>) -> Value {
    let spec = asset_display_spec(ap.rail, &ap.asset);
    let safe_realm = ap.realm.map(|r| {
        if guard.is_some_and(|g| g.matches_str(&r)) {
            "[redacted]".to_owned()
        } else {
            r
        }
    });
    json!({
        "kind": "approval",
        "approval_ref": ap.approval_ref,
        "work_key": ap.work_key,
        "route": ap.route,
        "caller_uid": ap.caller_uid,
        "state": ap.state,
        "rail": ap.rail.as_str(),
        "chain": ap.chain,
        "asset": ap.asset,
        "asset_symbol": spec.symbol,
        "asset_decimals": spec.decimals,
        "recipient": ap.recipient,
        "original_quoted_amount": ap.original_quoted_amount.to_string(),
        "original_quoted_amount_display": format_atomic_display(ap.original_quoted_amount, spec),
        "approved_max_amount": ap.approved_max_amount.to_string(),
        "approved_max_amount_display": format_atomic_display(ap.approved_max_amount, spec),
        "realm": safe_realm,
        "fee_payer": ap.fee_payer,
        "created_at_unix": ap.created_at_unix,
        "expires_at_unix": ap.expires_at_unix,
    })
}

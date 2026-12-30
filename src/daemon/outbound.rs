#![forbid(unsafe_code)]

use crate::config::{ResolvedCallRequest, ResponseFormat, RouteConfig};
use crate::daemon::{DaemonInner, PendingProbeGuard, TargetDaemon};
use crate::ipc::{IpcResponse, NextAction};
use crate::json_strict::{MAX_MERCHANT_JSON_DEPTH, SecretGuard, decode_strict_with_max_depth};
use crate::os::{available_bytes, now_unix_secs};
use crate::rail::{
    ChallengeDetail, ChallengeQuote, ParseChallengeParams, build_auth_draft, parse_challenge,
    parse_merchant_receipt,
};
use crate::storage::{LifecycleState, StoreWriteError};
use crate::traffic::{
    ActivityCategory, BreakerEvent, BreakerState, TrafficProfile, apply_breaker_event,
    apply_oversized_response_breaker, claim_probe, classify_http_response, deterministic_stagger,
    release_probe,
};
use crate::transport::{
    HttpRequestSpec, ObservedResponse, PreWireGateFn, TransportFault, TransportResult,
};
use crate::work::{AttemptStateKind, FulfillmentOutcome};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::sync::Arc;
use ureq::http::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue};

pub(super) struct HalfOpenProbeGuard {
    daemon: Arc<TargetDaemon>,
    owner: Option<u64>,
    start_seq: u64,
    sent: bool,
}

impl HalfOpenProbeGuard {
    fn owner(&self) -> Option<u64> {
        self.owner
    }

    fn disarm(&mut self) {
        self.owner = None;
    }
}

impl Drop for HalfOpenProbeGuard {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            let mut inner = self.daemon.state.lock().unwrap_or_else(|e| e.into_inner());
            let now_mono = inner.now_mono_ms();
            let next = release_probe(
                inner.traffic_gate.breaker,
                owner,
                true,
                self.sent,
                self.start_seq,
                now_mono,
            );
            if next != inner.traffic_gate.breaker {
                inner.traffic_gate.breaker = next;
                let _ = inner.store.persist_traffic_state(&next, None);
            }
        }
    }
}

pub(super) enum ProbeOutcome {
    Challenge(Box<ChallengeQuote>, u64),
    ImmediateResponse(IpcResponse),
}

fn quote_echoes_secret(quote: &ChallengeQuote, guard: SecretGuard<'_>) -> bool {
    if quote.realm.as_deref().is_some_and(|s| guard.matches_str(s)) {
        return true;
    }
    match &quote.detail {
        ChallengeDetail::BaseX402(ch) => {
            guard.matches_str(&ch.accepted_raw_json)
                || ch
                    .resource_raw_json
                    .as_deref()
                    .is_some_and(|s| guard.matches_str(s))
                || guard.matches_str(&ch.eip712_name)
                || guard.matches_str(&ch.eip712_version)
        }
        ChallengeDetail::TempoMpp(ch) => {
            guard.matches_str(&ch.id)
                || guard.matches_str(&ch.realm)
                || guard.matches_str(&ch.request_b64)
                || ch
                    .opaque_b64
                    .as_deref()
                    .is_some_and(|s| guard.matches_str(s))
                || ch.expires.as_deref().is_some_and(|s| guard.matches_str(s))
                || ch.header.as_deref().is_some_and(|s| guard.matches_str(s))
                || ch.digest.as_deref().is_some_and(|s| guard.matches_str(s))
                || ch
                    .description
                    .as_deref()
                    .is_some_and(|s| guard.matches_str(s))
        }
    }
}

impl TargetDaemon {
    fn build_request_headers(
        &self,
        req: &ResolvedCallRequest,
        payment_hdr: Option<(String, String)>,
    ) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
        let mut hdrs = vec![
            (
                HeaderName::from_static("user-agent"),
                HeaderValue::from_static("spent-pay/0.1"),
            ),
            (ACCEPT, HeaderValue::from_static("application/json")),
        ];
        if req.raw_body.is_some() {
            hdrs.push((CONTENT_TYPE, HeaderValue::from_static("application/json")));
        }
        if let Some((ref k, ref v)) = req.idempotency_header {
            let hn =
                HeaderName::from_bytes(k.as_bytes()).map_err(|_| "invalid idempotency header")?;
            let hv = HeaderValue::from_str(v).map_err(|_| "invalid idempotency header value")?;
            hdrs.push((hn, hv));
        }
        if let Some((k, v)) = payment_hdr {
            let hn = HeaderName::from_bytes(k.as_bytes()).map_err(|_| "invalid payment header")?;
            let mut hv = HeaderValue::from_str(&v).map_err(|_| "invalid payment header value")?;
            hv.set_sensitive(true);
            hdrs.push((hn, hv));
        }
        Ok(hdrs)
    }

    pub(super) fn clear_unpaid_reservation(&self, ticket: u64, charge_spacing: bool) {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .traffic_gate
            .clear_continuation_reservation(ticket, charge_spacing);
    }

    pub(super) fn check_and_sync_clock_locked(
        &self,
        inner: &mut DaemonInner,
    ) -> Result<i64, StoreWriteError> {
        let combined_floor = inner.combined_clock_floor();
        match inner
            .store
            .check_and_latch_clock_discontinuity(combined_floor)
        {
            Ok(eff) => {
                if let Some(gate_reason) = inner.traffic_gate.clock_discontinuity.clone() {
                    inner.store.latch_clock_discontinuity(&gate_reason)?;
                    return Err(StoreWriteError::PreCommit {
                        code: "clock_discontinuity",
                        message: format!(
                            "clock discontinuity latched ({gate_reason}); run `spent-pay resume`"
                        ),
                    });
                }
                Ok(eff)
            }
            Err(e) => {
                if matches!(
                    e,
                    StoreWriteError::PreCommit {
                        code: "clock_discontinuity",
                        ..
                    }
                ) && inner.traffic_gate.clock_discontinuity.is_none()
                {
                    inner.traffic_gate.clock_discontinuity =
                        Some("wall_clock_discontinuity".to_owned());
                }
                Err(e)
            }
        }
    }

    fn record_http_traffic_observation(
        &self,
        start_seq: u64,
        reservation_ticket: Option<u64>,
        status: u16,
        resp: &ObservedResponse,
        probe_guard: &mut Option<HalfOpenProbeGuard>,
        treat_as_success: bool,
    ) {
        let now_unix = now_unix_secs();
        let mut obs = classify_http_response(
            TrafficProfile::Default,
            status,
            &resp.traffic_headers,
            &resp.body,
            now_unix,
        );
        if treat_as_success {
            obs.breaker_event = crate::traffic_core::classify_http_observation_core(
                crate::traffic_core::HttpObservationKindCore::Complete402HalfOpenRecovery,
            )
            .breaker_event;
        }
        let owner_opt = probe_guard.as_ref().and_then(HalfOpenProbeGuard::owner);
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now_mono = inner.now_mono_ms();
        let auth_uuid = inner
            .store
            .load_authority()
            .map(|a| a.authority_uuid)
            .unwrap_or_default();
        let stagger = deterministic_stagger(&auth_uuid, start_seq, 5);
        inner.traffic_gate.breaker = apply_breaker_event(
            inner.traffic_gate.breaker,
            obs.breaker_event,
            now_mono,
            start_seq,
            owner_opt,
            true,
            false,
            stagger,
        );
        if obs.breaker_event != BreakerEvent::Neutral
            && let Some(g) = probe_guard.as_mut()
        {
            g.disarm();
        }
        let res_ticket = reservation_ticket.unwrap_or(start_seq);
        if let Some(ref r) = obs.restriction {
            inner
                .traffic_gate
                .record_restriction(r, now_unix, now_mono, res_ticket);
        }
        let breaker_copy = inner.traffic_gate.breaker;
        let _ = inner
            .store
            .persist_traffic_state(&breaker_copy, obs.restriction.as_ref());
    }

    fn record_partial_response_traffic(
        &self,
        start_seq: u64,
        reservation_ticket: Option<u64>,
        status: u16,
        traffic_headers: &crate::traffic::TrafficResponseHeaders,
        fault: TransportFault,
        probe_guard: &mut Option<HalfOpenProbeGuard>,
    ) {
        let now_unix = now_unix_secs();
        let obs = classify_http_response(
            TrafficProfile::Default,
            status,
            traffic_headers,
            &[],
            now_unix,
        );
        let owner_opt = probe_guard.as_ref().and_then(HalfOpenProbeGuard::owner);
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now_mono = inner.now_mono_ms();
        let is_oversized_or_encoding = matches!(
            fault,
            TransportFault::ResponseTooLarge | TransportFault::UnsupportedContentEncoding
        );
        inner.traffic_gate.breaker = if is_oversized_or_encoding {
            apply_oversized_response_breaker(
                inner.traffic_gate.breaker,
                owner_opt,
                start_seq,
                now_mono,
            )
        } else {
            let auth_uuid = inner
                .store
                .load_authority()
                .map(|a| a.authority_uuid)
                .unwrap_or_default();
            let stagger = deterministic_stagger(&auth_uuid, start_seq, 5);
            apply_breaker_event(
                inner.traffic_gate.breaker,
                BreakerEvent::Outage,
                now_mono,
                start_seq,
                owner_opt,
                true,
                false,
                stagger,
            )
        };
        if let Some(g) = probe_guard.as_mut() {
            g.disarm();
        }
        let res_ticket = reservation_ticket.unwrap_or(start_seq);
        if let Some(ref r) = obs.restriction {
            inner
                .traffic_gate
                .record_restriction(r, now_unix, now_mono, res_ticket);
        } else {
            inner
                .traffic_gate
                .clear_continuation_reservation(res_ticket, true);
        }
        let breaker_copy = inner.traffic_gate.breaker;
        let _ = inner
            .store
            .persist_traffic_state(&breaker_copy, obs.restriction.as_ref());
    }

    fn record_transport_outage(
        &self,
        start_seq: u64,
        reservation_ticket: Option<u64>,
        reached_wire: bool,
        probe_guard: &mut Option<HalfOpenProbeGuard>,
    ) {
        let owner_opt = probe_guard.as_ref().and_then(HalfOpenProbeGuard::owner);
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now_mono = inner.now_mono_ms();
        let auth_uuid = inner
            .store
            .load_authority()
            .map(|a| a.authority_uuid)
            .unwrap_or_default();
        let stagger = deterministic_stagger(&auth_uuid, start_seq, 5);
        inner.traffic_gate.breaker = apply_breaker_event(
            inner.traffic_gate.breaker,
            BreakerEvent::Outage,
            now_mono,
            start_seq,
            owner_opt,
            true,
            false,
            stagger,
        );
        if let Some(g) = probe_guard.as_mut() {
            g.disarm();
        }
        inner
            .traffic_gate
            .clear_continuation_reservation(reservation_ticket.unwrap_or(start_seq), reached_wire);
        let breaker_copy = inner.traffic_gate.breaker;
        let _ = inner.store.persist_traffic_state(&breaker_copy, None);
    }

    pub(super) fn check_authority_ready(
        self: &Arc<Self>,
        safe_probe_eligible: bool,
    ) -> Result<Option<HalfOpenProbeGuard>, IpcResponse> {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref fault) = inner.fault_latched {
            return Err(IpcResponse::uncertain(
                "continuity_failed",
                fault.clone(),
                None,
            ));
        }
        let auth = inner.store.load_authority().map_err(|e| {
            self.latch_fault(&mut inner, e.clone());
            IpcResponse::uncertain("storage_fault", e, None)
        })?;
        if auth.lifecycle != LifecycleState::Running {
            return Err(IpcResponse::deferred(
                "paused",
                NextAction::OperatorRequired,
                None,
                auth.pause_reason
                    .unwrap_or_else(|| "authority is paused".to_owned()),
                None,
            ));
        }
        if let Err(e) = self.check_and_sync_clock_locked(&mut inner) {
            drop(inner);
            return Err(self.map_store_write_error(e));
        }
        let reserve = self
            .config
            .authority
            .limits
            .free_disk_reserve_mb
            .saturating_mul(1024 * 1024);
        if reserve > 0 {
            match available_bytes(&self.canonical.path) {
                Ok(avail) if avail < reserve => {
                    return Err(IpcResponse::deferred(
                        "insufficient_free_disk_reserve",
                        NextAction::OperatorRequired,
                        None,
                        format!("free disk {avail} bytes below configured reserve {reserve} bytes"),
                        None,
                    ));
                }
                Ok(_) => {}
                Err(e) => {
                    let msg = format!("free disk check failed: {e}");
                    self.latch_fault(&mut inner, msg.clone());
                    return Err(IpcResponse::uncertain("storage_fault", msg, None));
                }
            }
        }
        let now_unix = now_unix_secs();
        let now_mono = inner.now_mono_ms();
        if let Some((retry_after, reason)) =
            inner
                .traffic_gate
                .check_dispatch_deferral(safe_probe_eligible, now_unix, now_mono)
        {
            inner.activity.record_deferred(ActivityCategory::Mutation);
            return Err(IpcResponse::pending(
                reason,
                retry_after,
                "authority traffic gate deferred outbound dispatch",
                None,
            ));
        }
        if safe_probe_eligible && inner.traffic_gate.breaker.state == BreakerState::Open {
            let owner = inner.next_dispatch_seq;
            inner.next_dispatch_seq = owner.saturating_add(1);
            let claim = claim_probe(inner.traffic_gate.breaker, now_mono, owner, true);
            if !claim.won {
                inner.activity.record_deferred(ActivityCategory::Mutation);
                return Err(IpcResponse::pending(
                    "circuit_breaker_open",
                    1,
                    "authority traffic gate deferred outbound dispatch",
                    None,
                ));
            }
            inner.traffic_gate.breaker = claim.breaker;
            let breaker_copy = inner.traffic_gate.breaker;
            let _ = inner.store.persist_traffic_state(&breaker_copy, None);
            return Ok(Some(HalfOpenProbeGuard {
                daemon: Arc::clone(self),
                owner: Some(owner),
                start_seq: owner,
                sent: false,
            }));
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn fetch_unpaid_challenge(
        self: &Arc<Self>,
        work_key: &str,
        route: &RouteConfig,
        req: &ResolvedCallRequest,
        caller_uid: u32,
        probe_out: &mut Option<(String, String)>,
        breaker_probe: &mut Option<HalfOpenProbeGuard>,
        pending_probe: &mut Option<PendingProbeGuard>,
    ) -> ProbeOutcome {
        let headers = match self.build_request_headers(req, None) {
            Ok(h) => h,
            Err(m) => {
                return ProbeOutcome::ImmediateResponse(IpcResponse::local_error(
                    "invalid_input",
                    m,
                ));
            }
        };
        let needs_probe_fence = route.method != "GET" && self.static_credential.is_some();
        let probe_start_seq = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let eff_now = match self.check_and_sync_clock_locked(&mut inner) {
                Ok(v) => v,
                Err(e) => {
                    drop(inner);
                    return ProbeOutcome::ImmediateResponse(self.map_store_write_error(e));
                }
            };
            let now_unix = now_unix_secs();
            let now_m = inner.now_mono_ms();
            if let Some((retry_after, reason)) = inner.traffic_gate.check_unpaid_probe_deferral(
                breaker_probe.is_some(),
                now_unix,
                now_m,
            ) {
                inner.activity.record_deferred(ActivityCategory::Mutation);
                return ProbeOutcome::ImmediateResponse(IpcResponse::pending(
                    reason,
                    retry_after,
                    "authority traffic gate deferred outbound dispatch",
                    None,
                ));
            }
            let seq = match breaker_probe.as_ref() {
                Some(g) => g.start_seq,
                None => {
                    let s = inner.next_dispatch_seq;
                    inner.next_dispatch_seq = s.saturating_add(1);
                    s
                }
            };
            inner.traffic_gate.continuation_reservation = Some((seq, now_m));
            if needs_probe_fence {
                match inner.store.record_probe_sent(
                    work_key,
                    req,
                    caller_uid,
                    &self.config,
                    &self.signer.key_fingerprint,
                    &self.policy_digest,
                    eff_now,
                ) {
                    Ok((wid, aref)) => {
                        *probe_out = Some((wid, aref));
                        if let Some(g) = pending_probe.as_mut() {
                            g.disarm_locked(&mut inner);
                        }
                    }
                    Err(e) => {
                        inner
                            .traffic_gate
                            .clear_continuation_reservation(seq, false);
                        drop(inner);
                        return ProbeOutcome::ImmediateResponse(self.map_store_write_error(e));
                    }
                }
            }
            seq
        };
        if let Some(g) = breaker_probe.as_mut() {
            g.sent = true;
        }
        let spec = HttpRequestSpec {
            method: &req.method,
            base_url: &self.config.authority.origin,
            resolved_path: &req.resolved_path,
            headers,
            body: req.raw_body.as_deref(),
            static_auth: self.static_credential.as_ref(),
            timeout_ms: self.config.authority.limits.request_timeout_ms,
        };
        let (res, gate_abort_reason) = if self.static_credential.is_some() {
            let gate_daemon = Arc::clone(self);
            let post_tls_gate: PreWireGateFn =
                Box::new(move || gate_daemon.evaluate_pre_wire_gate(false, Some(probe_start_seq)));
            self.merchant_transport
                .execute_single_send_gated(&spec, Some(post_tls_gate))
        } else {
            (self.merchant_transport.execute_single_send(&spec), None)
        };
        let secret_guard = self
            .static_credential
            .as_ref()
            .map(|c| SecretGuard::raw_str(&c.value));
        match res {
            TransportResult::Response(resp) => {
                if resp.status == 402 {
                    let params = ParseChallengeParams {
                        rail: self.config.authority.rail,
                        chain: &self.config.authority.chain,
                        chain_id: self.config.authority.chain_id,
                        asset: self.config.authority.asset_bytes,
                        recipients: &route.recipient_bytes,
                        eip712_name: &self.config.authority.eip712_name,
                        eip712_version: &self.config.authority.eip712_version,
                        allow_sender_fee: self.config.authority.allow_sender_fee,
                        tempo_gas_limit: self.config.authority.tempo_gas_limit,
                        tempo_max_fee_per_gas: self.config.authority.tempo_max_fee_per_gas,
                    };
                    match parse_challenge(&resp.headers, &params) {
                        Ok(q) => {
                            if secret_guard.is_some_and(|g| quote_echoes_secret(&q, g)) {
                                self.record_http_traffic_observation(
                                    probe_start_seq,
                                    Some(probe_start_seq),
                                    resp.status,
                                    &resp,
                                    breaker_probe,
                                    false,
                                );
                                self.clear_unpaid_reservation(probe_start_seq, true);
                                self.clear_probe_if_present(probe_out);
                                return ProbeOutcome::ImmediateResponse(IpcResponse::refused(
                                    "challenge_invalid",
                                    "payment challenge rejected (redacted upstream error)",
                                    Some(json!({ "work_key": work_key, "replayed": Value::Null })),
                                ));
                            }
                            let is_half_open_probe = breaker_probe.is_some();
                            self.record_http_traffic_observation(
                                probe_start_seq,
                                Some(probe_start_seq),
                                resp.status,
                                &resp,
                                breaker_probe,
                                is_half_open_probe,
                            );
                            ProbeOutcome::Challenge(Box::new(q), probe_start_seq)
                        }
                        Err(e) => {
                            self.record_http_traffic_observation(
                                probe_start_seq,
                                Some(probe_start_seq),
                                resp.status,
                                &resp,
                                breaker_probe,
                                false,
                            );
                            self.clear_unpaid_reservation(probe_start_seq, true);
                            self.clear_probe_if_present(probe_out);
                            let safe_msg = if secret_guard
                                .is_some_and(|g| g.matches_str(&e.message))
                            {
                                "payment challenge rejected (redacted upstream error)".to_owned()
                            } else {
                                e.message
                            };
                            ProbeOutcome::ImmediateResponse(IpcResponse::refused(
                                e.code,
                                safe_msg,
                                Some(json!({ "work_key": work_key, "replayed": Value::Null })),
                            ))
                        }
                    }
                } else {
                    self.record_http_traffic_observation(
                        probe_start_seq,
                        Some(probe_start_seq),
                        resp.status,
                        &resp,
                        breaker_probe,
                        false,
                    );
                    self.clear_unpaid_reservation(probe_start_seq, true);
                    if (200..300).contains(&resp.status) {
                        if route.method != "GET" {
                            let existing_probe = probe_out.take();
                            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                            let qres = inner.store.record_quarantined_unpaid_success(
                                work_key,
                                req,
                                caller_uid,
                                &self.config,
                                &self.signer.key_fingerprint,
                                &self.policy_digest,
                                existing_probe
                                    .as_ref()
                                    .map(|(w, a)| (w.as_str(), a.as_str())),
                                Some(resp.status),
                                "unexpected_2xx_on_unpaid_non_get_probe",
                            );
                            if qres.is_ok()
                                && let Some(g) = pending_probe.as_mut()
                            {
                                g.disarm_locked(&mut inner);
                            }
                            drop(inner);
                            return match qres {
                                Ok(att) => ProbeOutcome::ImmediateResponse(IpcResponse::uncertain(
                                    "unexpected_unpaid_success",
                                    format!(
                                        "unpaid {} probe returned unexpected HTTP {}; work quarantined",
                                        route.method, resp.status
                                    ),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": att.attempt_ref,
                                        "disposition": "quarantined_unpaid_success",
                                        "http_status": resp.status,
                                        "replayed": false,
                                    })),
                                )),
                                Err(e) => {
                                    ProbeOutcome::ImmediateResponse(self.map_store_write_error(e))
                                }
                            };
                        }
                        self.clear_probe_if_present(probe_out);
                        ProbeOutcome::ImmediateResponse(IpcResponse::refused(
                            "challenge_invalid",
                            format!(
                                "unpaid GET probe returned HTTP {} instead of 402 payment challenge",
                                resp.status
                            ),
                            Some(json!({
                                "work_key": work_key,
                                "http_status": resp.status,
                                "replayed": Value::Null,
                            })),
                        ))
                    } else {
                        self.clear_probe_if_present(probe_out);
                        if resp.status == 429 || matches!(resp.status, 502..=504) {
                            ProbeOutcome::ImmediateResponse(IpcResponse::deferred(
                                "traffic_restricted",
                                NextAction::RetrySameRequest,
                                Some(5),
                                format!("unpaid challenge probe returned HTTP {}", resp.status),
                                Some(
                                    json!({ "http_status": resp.status, "replayed": Value::Null }),
                                ),
                            ))
                        } else {
                            ProbeOutcome::ImmediateResponse(IpcResponse::refused(
                                "challenge_invalid",
                                format!("unpaid challenge probe returned HTTP {}", resp.status),
                                Some(
                                    json!({ "http_status": resp.status, "replayed": Value::Null }),
                                ),
                            ))
                        }
                    }
                }
            }
            TransportResult::LocalAbort(fault) => {
                if gate_abort_reason.is_none() && fault.is_pre_wire_network_outage() {
                    self.record_transport_outage(
                        probe_start_seq,
                        Some(probe_start_seq),
                        false,
                        breaker_probe,
                    );
                } else {
                    self.clear_unpaid_reservation(probe_start_seq, false);
                    if let Some(g) = breaker_probe.as_mut() {
                        g.sent = false;
                    }
                }
                self.clear_probe_if_present(probe_out);
                if let Some(reason) = gate_abort_reason {
                    let data = json!({ "work_key": work_key, "replayed": Value::Null });
                    let resp = match reason.as_str() {
                        "paused" => IpcResponse::deferred(
                            "paused",
                            NextAction::OperatorRequired,
                            None,
                            "authority paused before static-credential probe entered wire",
                            Some(data),
                        ),
                        "shutting_down" => IpcResponse::deferred(
                            "shutting_down",
                            NextAction::RetrySameRequest,
                            Some(1),
                            "daemon shutting down before static-credential probe entered wire",
                            Some(data),
                        ),
                        "clock_discontinuity" => IpcResponse::refused(
                            "clock_discontinuity",
                            "clock discontinuity latched before static-credential probe entered wire",
                            Some(data),
                        ),
                        "custody_violation" => IpcResponse::refused(
                            "unauthorized",
                            "live multi-account custody validation failed before static-credential probe entered wire",
                            Some(data),
                        ),
                        "continuity_failed" => IpcResponse::uncertain(
                            "continuity_failed",
                            "continuity fault latched before static-credential probe entered wire",
                            Some(data),
                        ),
                        "storage_fault" => IpcResponse::uncertain(
                            "storage_fault",
                            "storage fault before static-credential probe entered wire",
                            Some(data),
                        ),
                        _ => IpcResponse::deferred(
                            "daemon_unavailable",
                            NextAction::RetrySameRequest,
                            Some(2),
                            format!("unpaid static-credential probe aborted pre-wire: {reason}"),
                            Some(data),
                        ),
                    };
                    return ProbeOutcome::ImmediateResponse(resp);
                }
                ProbeOutcome::ImmediateResponse(IpcResponse::deferred(
                    "daemon_unavailable",
                    NextAction::RetrySameRequest,
                    Some(2),
                    format!("unpaid challenge probe aborted pre-dispatch: {fault}"),
                    None,
                ))
            }
            TransportResult::PartialResponse {
                status,
                traffic_headers,
                fault,
            } => {
                self.record_partial_response_traffic(
                    probe_start_seq,
                    Some(probe_start_seq),
                    status,
                    &traffic_headers,
                    fault,
                    breaker_probe,
                );
                if probe_out.is_some() || (route.method != "GET" && (200..300).contains(&status)) {
                    let existing = probe_out.take();
                    let reason = if existing.is_some() {
                        "interrupted_static_cred_probe"
                    } else {
                        "interrupted_unpaid_2xx_non_get_probe"
                    };
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    let qres = inner.store.record_quarantined_unpaid_success(
                        work_key,
                        req,
                        caller_uid,
                        &self.config,
                        &self.signer.key_fingerprint,
                        &self.policy_digest,
                        existing.as_ref().map(|(w, a)| (w.as_str(), a.as_str())),
                        Some(status),
                        reason,
                    );
                    if qres.is_ok()
                        && let Some(g) = pending_probe.as_mut()
                    {
                        g.disarm_locked(&mut inner);
                    }
                    drop(inner);
                    return match qres {
                        Ok(att) => ProbeOutcome::ImmediateResponse(IpcResponse::uncertain(
                            "unexpected_unpaid_success",
                            format!(
                                "unpaid {} probe interrupted after HTTP {status} ({fault}); quarantined",
                                route.method
                            ),
                            Some(json!({
                                "work_key": work_key,
                                "attempt_ref": att.attempt_ref,
                                "disposition": "quarantined_unpaid_success",
                                "http_status": status,
                                "replayed": false,
                            })),
                        )),
                        Err(e) => ProbeOutcome::ImmediateResponse(self.map_store_write_error(e)),
                    };
                }
                ProbeOutcome::ImmediateResponse(IpcResponse::deferred(
                    "daemon_unavailable",
                    NextAction::RetrySameRequest,
                    Some(2),
                    format!("unpaid challenge probe interrupted: {fault}"),
                    None,
                ))
            }
            TransportResult::Uncertain(fault) => {
                self.record_transport_outage(
                    probe_start_seq,
                    Some(probe_start_seq),
                    true,
                    breaker_probe,
                );
                if probe_out.is_some() {
                    let existing = probe_out.take();
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    let qres = inner.store.record_quarantined_unpaid_success(
                        work_key,
                        req,
                        caller_uid,
                        &self.config,
                        &self.signer.key_fingerprint,
                        &self.policy_digest,
                        existing.as_ref().map(|(w, a)| (w.as_str(), a.as_str())),
                        None,
                        "uncertain_static_cred_probe",
                    );
                    if qres.is_ok()
                        && let Some(g) = pending_probe.as_mut()
                    {
                        g.disarm_locked(&mut inner);
                    }
                    drop(inner);
                    return match qres {
                        Ok(att) => ProbeOutcome::ImmediateResponse(IpcResponse::uncertain(
                            "unexpected_unpaid_success",
                            format!(
                                "static-credential unpaid probe lost after dispatch ({fault}); quarantined"
                            ),
                            Some(json!({
                                "work_key": work_key,
                                "attempt_ref": att.attempt_ref,
                                "disposition": "quarantined_unpaid_success",
                                "replayed": false,
                            })),
                        )),
                        Err(e) => ProbeOutcome::ImmediateResponse(self.map_store_write_error(e)),
                    };
                }
                ProbeOutcome::ImmediateResponse(IpcResponse::deferred(
                    "daemon_unavailable",
                    NextAction::RetrySameRequest,
                    Some(2),
                    format!("unpaid challenge probe transport error: {fault}"),
                    None,
                ))
            }
        }
    }

    pub(super) fn clear_probe_if_present(&self, probe: &mut Option<(String, String)>) {
        if let Some((wid, aref)) = probe.take() {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = inner.store.clear_probe_sent(&wid, &aref) {
                self.latch_fault(&mut inner, format!("clear_probe_sent_failed:{e:?}"));
            }
        }
    }

    pub fn evaluate_pre_wire_paid_gate(&self) -> Result<(), String> {
        self.evaluate_pre_wire_gate(true, None)
    }

    pub(super) fn evaluate_pre_wire_gate(
        &self,
        record_mutation_dispatch: bool,
        continuation_ticket: Option<u64>,
    ) -> Result<(), String> {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_draining() {
            inner.activity.record_deferred(ActivityCategory::Mutation);
            return Err("shutting_down".to_owned());
        }
        if inner.fault_latched.is_some() {
            inner.activity.record_deferred(ActivityCategory::Mutation);
            return Err("continuity_failed".to_owned());
        }
        if let Err(m) = inner.store.verify_live_root_identity() {
            self.latch_fault(&mut inner, m);
            inner.activity.record_deferred(ActivityCategory::Mutation);
            return Err("continuity_failed".to_owned());
        }
        if self.custody.is_isolated_multi_account()
            && self.verify_live_multi_account_custody().is_err()
        {
            inner.activity.record_deferred(ActivityCategory::Mutation);
            return Err("custody_violation".to_owned());
        }
        let auth = match inner.store.load_authority() {
            Ok(a) => a,
            Err(_) => {
                inner.activity.record_deferred(ActivityCategory::Mutation);
                return Err("storage_fault".to_owned());
            }
        };
        if auth.lifecycle != LifecycleState::Running {
            inner.activity.record_deferred(ActivityCategory::Mutation);
            return Err("paused".to_owned());
        }
        match self.check_and_sync_clock_locked(&mut inner) {
            Ok(_) => {}
            Err(StoreWriteError::PreCommit {
                code: "clock_discontinuity",
                ..
            }) => {
                inner.activity.record_deferred(ActivityCategory::Mutation);
                return Err("clock_discontinuity".to_owned());
            }
            Err(StoreWriteError::Continuity(m)) => {
                self.latch_fault(&mut inner, m);
                inner.activity.record_deferred(ActivityCategory::Mutation);
                return Err("continuity_failed".to_owned());
            }
            Err(e) => {
                self.latch_fault(&mut inner, format!("pre_wire_clock_check:{e:?}"));
                inner.activity.record_deferred(ActivityCategory::Mutation);
                return Err("storage_fault".to_owned());
            }
        }
        if record_mutation_dispatch {
            let now_unix = now_unix_secs();
            let now_m = inner.now_mono_ms();
            if let Some((retry_after, reason)) = inner
                .traffic_gate
                .check_dispatch_deferral_with_ticket(false, now_unix, now_m, continuation_ticket)
            {
                inner.activity.record_deferred(ActivityCategory::Mutation);
                return Err(format!("traffic_deferred:{reason}:{retry_after}"));
            }
            inner.traffic_gate.last_dispatch_mono_ms = Some(
                inner
                    .traffic_gate
                    .last_dispatch_mono_ms
                    .map_or(now_m, |prev| prev.max(now_m)),
            );
            if let Some(t) = continuation_ticket {
                inner.traffic_gate.clear_continuation_reservation(t, false);
            }
            inner
                .activity
                .record_wire_attempt(ActivityCategory::Mutation);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn admit_sign_and_dispatch(
        self: &Arc<Self>,
        work_key: &str,
        route: &RouteConfig,
        req: &ResolvedCallRequest,
        caller_uid: u32,
        quote: &ChallengeQuote,
        approval: Option<(&str, u32)>,
        actor_uid: Option<u32>,
        bump_revision: bool,
        probe: &mut Option<(String, String)>,
        continuation_ticket: Option<u64>,
        pending_probe: &mut Option<PendingProbeGuard>,
    ) -> IpcResponse {
        let now_unix = now_unix_secs() as u64;
        let draft = match build_auth_draft(
            quote,
            self.signer.payer_address,
            self.config.authority.chain_id,
            now_unix,
            route.max_auth_ttl_secs,
            self.config.authority.tempo_gas_limit,
            self.config.authority.tempo_max_fee_per_gas,
        ) {
            Ok(d) => d,
            Err(e) => {
                if let Some(t) = continuation_ticket {
                    self.clear_unpaid_reservation(t, true);
                }
                self.clear_probe_if_present(probe);
                return IpcResponse::refused(
                    e.code,
                    e.message,
                    Some(json!({ "work_key": work_key, "replayed": Value::Null })),
                );
            }
        };

        let clear_p = probe.take();
        let admitted = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(fault) = inner.fault_latched.clone() {
                if let Some(t) = continuation_ticket {
                    inner.traffic_gate.clear_continuation_reservation(t, true);
                }
                return IpcResponse::uncertain("continuity_failed", fault, None);
            }
            if self.is_draining() {
                if let Some(t) = continuation_ticket {
                    inner.traffic_gate.clear_continuation_reservation(t, true);
                }
                if let Some((wid, aref)) = clear_p
                    && let Err(ce) = inner.store.clear_probe_sent(&wid, &aref)
                {
                    self.latch_fault(&mut inner, format!("clear_probe_sent_failed:{ce:?}"));
                }
                return IpcResponse::deferred(
                    "shutting_down",
                    NextAction::RetrySameRequest,
                    Some(1),
                    "daemon is shutting down",
                    None,
                );
            }
            let eff_floor = match self.check_and_sync_clock_locked(&mut inner) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(t) = continuation_ticket {
                        inner.traffic_gate.clear_continuation_reservation(t, true);
                    }
                    if matches!(e, StoreWriteError::PreCommit { .. })
                        && let Some((wid, aref)) = clear_p
                        && let Err(ce) = inner.store.clear_probe_sent(&wid, &aref)
                    {
                        self.latch_fault(&mut inner, format!("clear_probe_sent_failed:{ce:?}"));
                    }
                    drop(inner);
                    return self.map_store_write_error(e);
                }
            };
            let now_unix_fresh = now_unix_secs();
            let now_m = inner.now_mono_ms();
            if let Some((retry_after, reason)) =
                inner.traffic_gate.check_dispatch_deferral_with_ticket(
                    false,
                    now_unix_fresh,
                    now_m,
                    continuation_ticket,
                )
            {
                if let Some(t) = continuation_ticket {
                    inner.traffic_gate.clear_continuation_reservation(t, true);
                }
                if let Some((wid, aref)) = clear_p
                    && let Err(ce) = inner.store.clear_probe_sent(&wid, &aref)
                {
                    self.latch_fault(&mut inner, format!("clear_probe_sent_failed:{ce:?}"));
                }
                inner.activity.record_deferred(ActivityCategory::Mutation);
                return IpcResponse::pending(
                    reason,
                    retry_after,
                    "authority traffic gate deferred outbound dispatch before admission",
                    None,
                );
            }
            let res = inner.store.admit_attempt(
                work_key,
                req,
                caller_uid,
                &self.config,
                &self.signer.key_fingerprint,
                &self.policy_digest,
                quote,
                &draft,
                approval,
                actor_uid,
                bump_revision,
                clear_p.as_ref().map(|(w, a)| (w.as_str(), a.as_str())),
                eff_floor,
            );
            if res.is_ok() {
                if let Some(g) = pending_probe.as_mut() {
                    g.disarm_locked(&mut inner);
                }
            } else {
                if let Some(t) = continuation_ticket {
                    inner.traffic_gate.clear_continuation_reservation(t, true);
                }
                if matches!(res, Err(StoreWriteError::PreCommit { .. }))
                    && let Some((wid, aref)) = clear_p
                    && let Err(ce) = inner.store.clear_probe_sent(&wid, &aref)
                {
                    self.latch_fault(&mut inner, format!("clear_probe_sent_failed:{ce:?}"));
                }
            }
            res
        };
        let att = match admitted {
            Ok(a) => a,
            Err(e) => return self.map_store_write_error(e),
        };

        let (pay_hdr_name, pay_hdr_val) = match draft.sign_header(
            self.signer.signing_key(),
            self.config.authority.payment_header.as_deref(),
        ) {
            Ok(pair) => pair,
            Err(m) => {
                let rec = {
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    inner.store.record_dispatch_result(
                        &att.work_id,
                        &att.attempt_ref,
                        AttemptStateKind::AbortedLocal,
                        FulfillmentOutcome::Unknown,
                        None,
                        None,
                        None,
                        &format!("sign_failed:{m}"),
                    )
                };
                if let Err(e) = rec {
                    return self.map_store_write_error(e);
                }
                return IpcResponse::pending(
                    "aborted_local",
                    1,
                    format!("local signing error before dispatch: {m}"),
                    Some(json!({
                        "work_key": work_key,
                        "attempt_ref": att.attempt_ref,
                        "revision": att.revision,
                        "disposition": "aborted_local",
                        "replayed": false,
                    })),
                );
            }
        };

        let headers = match self.build_request_headers(req, Some((pay_hdr_name, pay_hdr_val))) {
            Ok(h) => h,
            Err(m) => {
                let rec = {
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    inner.store.record_dispatch_result(
                        &att.work_id,
                        &att.attempt_ref,
                        AttemptStateKind::AbortedLocal,
                        FulfillmentOutcome::Unknown,
                        None,
                        None,
                        None,
                        &format!("header_build_failed:{m}"),
                    )
                };
                if let Err(e) = rec {
                    return self.map_store_write_error(e);
                }
                return IpcResponse::pending(
                    "aborted_local",
                    1,
                    m,
                    Some(json!({
                        "work_key": work_key,
                        "attempt_ref": att.attempt_ref,
                        "revision": att.revision,
                        "disposition": "aborted_local",
                        "replayed": false,
                    })),
                );
            }
        };

        let spec = HttpRequestSpec {
            method: &req.method,
            base_url: &self.config.authority.origin,
            resolved_path: &req.resolved_path,
            headers,
            body: req.raw_body.as_deref(),
            static_auth: self.static_credential.as_ref(),
            timeout_ms: self.config.authority.limits.request_timeout_ms,
        };
        let paid_start_seq = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let s = inner.next_dispatch_seq;
            inner.next_dispatch_seq = s.saturating_add(1);
            s
        };
        let gate_daemon = Arc::clone(self);
        let post_tls_gate: PreWireGateFn =
            Box::new(move || gate_daemon.evaluate_pre_wire_gate(true, continuation_ticket));
        let (send_res, gate_abort_reason) = self
            .merchant_transport
            .execute_single_send_gated(&spec, Some(post_tls_gate));

        match send_res {
            TransportResult::Response(resp) => {
                self.record_http_traffic_observation(
                    paid_start_seq,
                    continuation_ticket,
                    resp.status,
                    &resp,
                    &mut None,
                    false,
                );
                let guard = self
                    .static_credential
                    .as_ref()
                    .map(|c| SecretGuard::raw_str(&c.value));
                let merchant_rcpt =
                    parse_merchant_receipt(self.config.authority.rail, &resp.headers, guard)
                        .map(|v| v.to_string());
                if route.success_statuses.contains(&resp.status) {
                    let receipt_parsed = match route.response {
                        ResponseFormat::Json => {
                            decode_strict_with_max_depth(&resp.body, guard, MAX_MERCHANT_JSON_DEPTH)
                                .map(|v| v.to_string())
                                .map_err(|e| format!("response JSON validation failed: {e}"))
                        }
                        ResponseFormat::Raw => {
                            if guard.is_some_and(|g| g.matches(&resp.body)) {
                                Err("upstream raw response echoed credential secret".into())
                            } else {
                                let body_val = match std::str::from_utf8(&resp.body) {
                                    Ok(s) => json!({ "raw_utf8": s }),
                                    Err(_) => json!({ "raw_b64": STANDARD.encode(&resp.body) }),
                                };
                                Ok(body_val.to_string())
                            }
                        }
                    };
                    match receipt_parsed {
                        Ok(rcpt_json) => {
                            let updated = {
                                let mut inner =
                                    self.state.lock().unwrap_or_else(|e| e.into_inner());
                                inner.activity.record_usable(ActivityCategory::Mutation);
                                inner.store.record_dispatch_result(
                                    &att.work_id,
                                    &att.attempt_ref,
                                    AttemptStateKind::HttpSuccessValidated,
                                    FulfillmentOutcome::Confirmed,
                                    Some(resp.status),
                                    Some(&rcpt_json),
                                    merchant_rcpt.as_deref(),
                                    "http_success_validated",
                                )
                            };
                            match updated {
                                Ok(final_att) => {
                                    let rcpt_val: Value =
                                        serde_json::from_str(&rcpt_json).unwrap_or(Value::Null);
                                    IpcResponse::ok(json!({
                                        "work_key": work_key,
                                        "route": route.name,
                                        "revision": final_att.revision,
                                        "disposition": "http_success_validated",
                                        "attempt_ref": final_att.attempt_ref,
                                        "http_status": resp.status,
                                        "receipt": rcpt_val,
                                        "payment": final_att.payment_json(),
                                        "replayed": false,
                                    }))
                                }
                                Err(e) => self.map_store_write_error(e),
                            }
                        }
                        Err(reason) => {
                            let updated = {
                                let mut inner =
                                    self.state.lock().unwrap_or_else(|e| e.into_inner());
                                inner.store.record_dispatch_result(
                                    &att.work_id,
                                    &att.attempt_ref,
                                    AttemptStateKind::OutcomeUnknown,
                                    FulfillmentOutcome::Unknown,
                                    Some(resp.status),
                                    None,
                                    merchant_rcpt.as_deref(),
                                    &reason,
                                )
                            };
                            match updated {
                                Ok(final_att) => IpcResponse::uncertain(
                                    "outcome_unknown",
                                    reason,
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": final_att.attempt_ref,
                                        "revision": final_att.revision,
                                        "disposition": "outcome_unknown",
                                        "http_status": resp.status,
                                        "payment": final_att.payment_json(),
                                        "replayed": false,
                                    })),
                                ),
                                Err(e) => self.map_store_write_error(e),
                            }
                        }
                    }
                } else {
                    let reason = format!("paid_dispatch_non_success_http_{}", resp.status);
                    let updated = {
                        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        inner.store.record_dispatch_result(
                            &att.work_id,
                            &att.attempt_ref,
                            AttemptStateKind::OutcomeUnknown,
                            FulfillmentOutcome::Unknown,
                            Some(resp.status),
                            None,
                            merchant_rcpt.as_deref(),
                            &reason,
                        )
                    };
                    match updated {
                        Ok(final_att) => IpcResponse::uncertain(
                            "outcome_unknown",
                            format!(
                                "paid dispatch received HTTP {}; never retrying automatically; reconcile with resolve --lookup",
                                resp.status
                            ),
                            Some(json!({
                                "work_key": work_key,
                                "attempt_ref": final_att.attempt_ref,
                                "revision": final_att.revision,
                                "disposition": "outcome_unknown",
                                "http_status": resp.status,
                                "payment": final_att.payment_json(),
                                "replayed": false,
                            })),
                        ),
                        Err(e) => self.map_store_write_error(e),
                    }
                }
            }
            TransportResult::LocalAbort(fault) => {
                if gate_abort_reason.is_none() && fault.is_pre_wire_network_outage() {
                    self.record_transport_outage(
                        paid_start_seq,
                        continuation_ticket,
                        continuation_ticket.is_some(),
                        &mut None,
                    );
                } else if let Some(t) = continuation_ticket {
                    self.clear_unpaid_reservation(t, true);
                }
                let abort_reason = match gate_abort_reason.as_deref() {
                    Some(why) => format!("pre_wire_gate:{why}"),
                    None => format!("local_abort:{fault}"),
                };
                let updated = {
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    inner.store.record_dispatch_result(
                        &att.work_id,
                        &att.attempt_ref,
                        AttemptStateKind::AbortedLocal,
                        FulfillmentOutcome::Unknown,
                        None,
                        None,
                        None,
                        &abort_reason,
                    )
                };
                match updated {
                    Ok(final_att) => {
                        let data = json!({
                            "work_key": work_key,
                            "attempt_ref": final_att.attempt_ref,
                            "revision": final_att.revision,
                            "disposition": "aborted_local",
                            "payment": final_att.payment_json(),
                            "replayed": false,
                        });
                        match gate_abort_reason.as_deref() {
                            Some("paused") => IpcResponse::deferred(
                                "paused",
                                NextAction::OperatorRequired,
                                None,
                                "paid dispatch aborted pre-wire: authority paused",
                                Some(data),
                            ),
                            Some("shutting_down") => IpcResponse::deferred(
                                "shutting_down",
                                NextAction::RetrySameRequest,
                                Some(1),
                                "paid dispatch aborted pre-wire: daemon shutting down",
                                Some(data),
                            ),
                            Some("clock_discontinuity") => IpcResponse::refused(
                                "clock_discontinuity",
                                "paid dispatch aborted pre-wire: clock discontinuity latched",
                                Some(data),
                            ),
                            Some("custody_violation") => IpcResponse::refused(
                                "unauthorized",
                                "paid dispatch aborted pre-wire: live multi-account custody validation failed",
                                Some(data),
                            ),
                            Some("continuity_failed") => IpcResponse::uncertain(
                                "continuity_failed",
                                "paid dispatch aborted pre-wire: continuity fault latched",
                                Some(data),
                            ),
                            Some("storage_fault") => IpcResponse::uncertain(
                                "storage_fault",
                                "paid dispatch aborted pre-wire: storage fault",
                                Some(data),
                            ),
                            Some(why) if why.starts_with("traffic_deferred:") => {
                                let mut parts = why.split(':');
                                let _ = parts.next();
                                let code = parts.next().unwrap_or("min_spacing");
                                let ra = parts
                                    .next()
                                    .and_then(|s| s.parse::<u64>().ok())
                                    .unwrap_or(1)
                                    .max(1);
                                IpcResponse::deferred(
                                    code,
                                    NextAction::RetrySameRequest,
                                    Some(ra),
                                    "paid dispatch aborted pre-wire: traffic gate deferred",
                                    Some(data),
                                )
                            }
                            _ => IpcResponse::pending(
                                "aborted_local",
                                1,
                                format!("paid dispatch aborted pre-wire: {fault}"),
                                Some(data),
                            ),
                        }
                    }
                    Err(e) => self.map_store_write_error(e),
                }
            }
            TransportResult::PartialResponse {
                status,
                traffic_headers,
                fault,
            } => {
                self.record_partial_response_traffic(
                    paid_start_seq,
                    continuation_ticket,
                    status,
                    &traffic_headers,
                    fault,
                    &mut None,
                );
                let updated = {
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    inner.store.record_dispatch_result(
                        &att.work_id,
                        &att.attempt_ref,
                        AttemptStateKind::OutcomeUnknown,
                        FulfillmentOutcome::Unknown,
                        Some(status),
                        None,
                        None,
                        &format!("partial_response:{fault}"),
                    )
                };
                match updated {
                    Ok(final_att) => IpcResponse::uncertain(
                        "outcome_unknown",
                        format!("paid dispatch response interrupted after HTTP {status} ({fault})"),
                        Some(json!({
                            "work_key": work_key,
                            "attempt_ref": final_att.attempt_ref,
                            "revision": final_att.revision,
                            "disposition": "outcome_unknown",
                            "http_status": status,
                            "payment": final_att.payment_json(),
                            "replayed": false,
                        })),
                    ),
                    Err(e) => self.map_store_write_error(e),
                }
            }
            TransportResult::Uncertain(fault) => {
                self.record_transport_outage(paid_start_seq, continuation_ticket, true, &mut None);
                let updated = {
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    inner.store.record_dispatch_result(
                        &att.work_id,
                        &att.attempt_ref,
                        AttemptStateKind::OutcomeUnknown,
                        FulfillmentOutcome::Unknown,
                        None,
                        None,
                        None,
                        &format!("transport_uncertain:{fault}"),
                    )
                };
                match updated {
                    Ok(final_att) => IpcResponse::uncertain(
                        "outcome_unknown",
                        format!("paid dispatch outcome unknown after transport fault: {fault}"),
                        Some(json!({
                            "work_key": work_key,
                            "attempt_ref": final_att.attempt_ref,
                            "revision": final_att.revision,
                            "disposition": "outcome_unknown",
                            "payment": final_att.payment_json(),
                            "replayed": false,
                        })),
                    ),
                    Err(e) => self.map_store_write_error(e),
                }
            }
        }
    }
}

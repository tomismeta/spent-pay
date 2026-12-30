#![forbid(unsafe_code)]

pub mod dispatch;
mod outbound;
mod query;
mod reconcile;
pub mod server;

pub use server::{ReadyNotifier, inspect_custody_mode, verify_approval_custody};

use crate::config::{
    LoadedSigner, TargetConfig, load_signer, load_static_credential, read_target_config_from_dir,
};
use crate::os::{
    CanonicalRoot, WakePipe, euid, now_unix_secs, open_dir_nofollow, write_stderr_event_nonblocking,
};
use crate::storage::{AuthorityStore, LifecycleState};
use crate::traffic::{RequestActivity, TrafficGateState};
use crate::transport::{SharedHttpTransport, StaticHeaderSecret};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const SHUTDOWN_DRAIN_GRACE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyMode {
    SingleUid,
    TwoUid { agent_gid: u32 },
    ThreeAccount { operator_gid: u32, agent_gid: u32 },
}

impl CustodyMode {
    pub const fn is_isolated_multi_account(self) -> bool {
        matches!(self, Self::TwoUid { .. } | Self::ThreeAccount { .. })
    }
}

#[derive(Clone, Debug)]
pub struct CustodyReport {
    pub mode: CustodyMode,
    pub isolation_mode: &'static str,
    pub duplicate_fence: bool,
    pub credential_custody: bool,
    pub credential_custody_status: &'static str,
    pub operator_separation: bool,
    pub operator_separation_status: &'static str,
    pub controller_uid: u32,
    pub operator_uid: Option<u32>,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainOutcome {
    Complete,
    GraceExpired,
}

pub(crate) struct DaemonInner {
    pub store: AuthorityStore,
    pub traffic_gate: TrafficGateState,
    pub activity: RequestActivity,
    pub in_flight_work_keys: HashSet<String>,
    pub pending_probe_work_keys: HashSet<String>,
    pub fault_latched: Option<String>,
    pub traffic_epoch_instant: Instant,
    pub clock_anchor_instant: Instant,
    pub clock_anchor_unix: i64,
    pub next_dispatch_seq: u64,
}

impl DaemonInner {
    pub fn now_mono_ms(&self) -> u64 {
        self.traffic_epoch_instant
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64
    }

    pub fn effective_now_floor(&self) -> i64 {
        let elapsed_secs =
            i64::try_from(self.clock_anchor_instant.elapsed().as_secs()).unwrap_or(i64::MAX);
        now_unix_secs().max(self.clock_anchor_unix.saturating_add(elapsed_secs))
    }

    pub fn combined_clock_floor(&self) -> i64 {
        self.effective_now_floor()
            .max(self.traffic_gate.last_wall_unix)
    }
}

pub(super) struct PendingProbeGuard {
    daemon: Arc<TargetDaemon>,
    work_key: Option<String>,
}

impl PendingProbeGuard {
    pub(super) fn new(daemon: Arc<TargetDaemon>, work_key: String) -> Self {
        Self {
            daemon,
            work_key: Some(work_key),
        }
    }

    pub(super) fn disarm_locked(&mut self, inner: &mut DaemonInner) {
        if let Some(wk) = self.work_key.take() {
            inner.pending_probe_work_keys.remove(&wk);
        }
    }
}

impl Drop for PendingProbeGuard {
    fn drop(&mut self) {
        if let Some(wk) = self.work_key.take() {
            let mut inner = self.daemon.state.lock().unwrap_or_else(|e| e.into_inner());
            inner.pending_probe_work_keys.remove(&wk);
        }
    }
}

pub struct TargetDaemon {
    pub canonical: CanonicalRoot,
    pub config: TargetConfig,
    pub policy_digest: String,
    pub signer: LoadedSigner,
    pub static_credential: Option<StaticHeaderSecret>,
    pub merchant_transport: SharedHttpTransport,
    pub rpc_transport: SharedHttpTransport,
    pub custody: CustodyMode,
    pub controller_uid: u32,
    pub(crate) state: Mutex<DaemonInner>,
    pub(crate) attempt_condvar: Condvar,
    pub(crate) draining: AtomicBool,
    pub(crate) sockets_bound: AtomicBool,
    pub(crate) shutdown_wake: WakePipe,
    pub(crate) notify_shutdown_lock: Mutex<()>,
    pub(crate) drain_deadline_slot: Mutex<Option<Instant>>,
    pub(crate) active_agent_connections: AtomicUsize,
    pub(crate) active_admin_connections: AtomicUsize,
}

impl TargetDaemon {
    pub fn open(canonical: CanonicalRoot, anchor_base: Option<&Path>) -> Result<Arc<Self>, String> {
        let root_dir = open_dir_nofollow(&canonical.path)
            .map_err(|e| format!("cannot open authority root: {e}"))?;
        let config = read_target_config_from_dir(&root_dir).map_err(|e| e.to_string())?;
        verify_approval_custody(&canonical.path, &config, anchor_base)
            .map_err(|e| e.to_string())?;
        let policy_digest = config.policy_digest()?;
        let signer = load_signer(&root_dir, &config)?;
        let static_credential = load_static_credential(&root_dir, &config, &signer)?;
        drop(root_dir);

        let merchant_policy = config.merchant_destination_policy()?;
        let rpc_policy = config.rpc_destination_policy()?;
        let merchant_transport =
            SharedHttpTransport::new(&merchant_policy, config.authority.limits.request_timeout_ms);
        let rpc_transport = SharedHttpTransport::new(&rpc_policy, 15_000);

        let (store, recovered_orphans) =
            AuthorityStore::open(&canonical.path, &config, &signer, anchor_base)?;
        let auth = store.load_authority()?;
        let now_unix = now_unix_secs();
        let traffic_gate = TrafficGateState::from_persisted(
            auth.breaker,
            auth.server_not_before_unix,
            auth.restriction_reason,
            config.authority.limits.min_spacing_ms,
            now_unix,
            0,
        );
        let custody_report = inspect_custody_mode(
            &canonical.path,
            config.authority.operator_uid,
            config.authority.signing_key_file.as_deref(),
            config.authority.credential_file.as_deref(),
        );
        let shutdown_wake = WakePipe::new().map_err(|e| format!("wake pipe: {e}"))?;

        if recovered_orphans > 0 {
            write_stderr_event_nonblocking(&format!(
                "spent-pay event=orphan_recovery count={recovered_orphans}\n"
            ));
        }

        let next_dispatch_seq = traffic_gate
            .breaker
            .last_applied_start_seq
            .saturating_add(1)
            .max(1);
        Ok(Arc::new(Self {
            canonical,
            config,
            policy_digest,
            signer,
            static_credential,
            merchant_transport,
            rpc_transport,
            custody: custody_report.mode,
            controller_uid: euid(),
            state: Mutex::new(DaemonInner {
                store,
                traffic_gate,
                activity: RequestActivity::new(now_unix),
                in_flight_work_keys: HashSet::new(),
                pending_probe_work_keys: HashSet::new(),
                fault_latched: None,
                traffic_epoch_instant: Instant::now(),
                clock_anchor_instant: Instant::now(),
                clock_anchor_unix: now_unix.max(auth.clock_high_water_unix),
                next_dispatch_seq,
            }),
            attempt_condvar: Condvar::new(),
            draining: AtomicBool::new(false),
            sockets_bound: AtomicBool::new(false),
            shutdown_wake,
            notify_shutdown_lock: Mutex::new(()),
            drain_deadline_slot: Mutex::new(None),
            active_agent_connections: AtomicUsize::new(0),
            active_admin_connections: AtomicUsize::new(0),
        }))
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub fn request_shutdown(&self) {
        self.begin_shutdown_with_signal("SHUTDOWN");
    }

    pub fn begin_shutdown_with_signal(&self, sig: &str) {
        let _guard = self
            .notify_shutdown_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !self.draining.swap(true, Ordering::AcqRel) {
            *self
                .drain_deadline_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + SHUTDOWN_DRAIN_GRACE);
            write_stderr_event_nonblocking(&format!("spent-pay event=draining signal={sig}\n"));
        }
        self.shutdown_wake.wake();
        self.attempt_condvar.notify_all();
    }

    pub(crate) fn drain_deadline(&self) -> Option<Instant> {
        *self
            .drain_deadline_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn wait_for_drain(&self, deadline: Instant) -> DrainOutcome {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let active_conns = self.active_agent_connections.load(Ordering::Acquire)
                + self.active_admin_connections.load(Ordering::Acquire);
            if active_conns == 0 && inner.in_flight_work_keys.is_empty() {
                return DrainOutcome::Complete;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return DrainOutcome::GraceExpired;
            }
            let (guard, _) = self
                .attempt_condvar
                .wait_timeout(inner, rem.min(Duration::from_millis(50)))
                .unwrap_or_else(|e| e.into_inner());
            inner = guard;
        }
    }

    pub(crate) fn announce_listening(&self) {
        write_stderr_event_nonblocking(&format!(
            "spent-pay event=listening rail={} chain={} payer={}\n",
            self.config.authority.rail.as_str(),
            self.config.authority.chain,
            self.signer.payer_eip55
        ));
    }

    pub(crate) fn emit_stopped_event(&self, drain_label: &str) {
        write_stderr_event_nonblocking(&format!("spent-pay event=stopped drain={drain_label}\n"));
    }

    pub(crate) fn latch_fault(&self, inner: &mut DaemonInner, reason: String) {
        if inner.fault_latched.is_none() {
            inner.fault_latched = Some(reason);
        }
    }

    pub(crate) fn set_lifecycle_committed(
        &self,
        inner: &mut DaemonInner,
        state: LifecycleState,
        reason: Option<&str>,
    ) -> Result<bool, String> {
        let floor = inner.effective_now_floor();
        inner
            .store
            .set_lifecycle(state, reason, floor)
            .map_err(|e| format!("{e:?}"))
    }
}

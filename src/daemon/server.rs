#![forbid(unsafe_code)]

use crate::config::{ConfigError, TargetConfig};
use crate::daemon::{CustodyMode, CustodyReport, DrainOutcome, TargetDaemon};
use crate::ipc::{
    AdminListScope, AdminRequest, AdmissionCode, AgentListScope, AgentRequest,
    DEFAULT_IPC_TIMEOUT_SECS, FrameError, IpcResponse, MAX_IPC_REPLY_BYTES, MAX_IPC_REQUEST_BYTES,
    REQUEST_FRAME_TIMEOUT, decode_admin_request, decode_agent_request, encode_reply_framed_bounded,
    encode_server_preface, read_request_frame_nb, write_all_nb,
};
use crate::os::{
    egid, euid, fchmod_fd, fchown_gid, harden_process, lchown_gid, mkdirat_mode,
    openat_dir_nofollow, peer_credentials, poll_readable_or_wake, unlink_in_dir,
};
use crate::storage::{LifecycleState, default_anchor_dir_path};
use serde_json::json;
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::fd::AsFd;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixDatagram};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub struct ReadyNotifier {
    #[cfg(target_os = "linux")]
    target: Option<UnixSocketAddr>,
}

impl ReadyNotifier {
    pub fn from_env() -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        return Self::parse(std::env::var_os("NOTIFY_SOCKET").as_deref());
        #[cfg(not(target_os = "linux"))]
        Ok(Self {})
    }

    #[cfg(target_os = "linux")]
    fn parse(raw: Option<&OsStr>) -> Result<Self, String> {
        let Some(raw) = raw else {
            return Ok(Self { target: None });
        };
        let bytes = raw.as_bytes();
        let addr = match bytes {
            [] => return Err("invalid NOTIFY_SOCKET: empty".into()),
            _ if bytes.contains(&0) => return Err("invalid NOTIFY_SOCKET: contains NUL".into()),
            [b'/', ..] => UnixSocketAddr::from_pathname(Path::new(raw))
                .map_err(|e| format!("invalid NOTIFY_SOCKET path: {e}"))?,
            [b'@'] => return Err("invalid NOTIFY_SOCKET: empty abstract socket name".into()),
            [b'@', rest @ ..] => UnixSocketAddr::from_abstract_name(rest)
                .map_err(|e| format!("invalid NOTIFY_SOCKET abstract address: {e}"))?,
            _ => return Err("invalid NOTIFY_SOCKET: must start with '/' or '@'".into()),
        };
        Ok(Self { target: Some(addr) })
    }

    #[cfg(target_os = "linux")]
    fn send_dgram(&self, msg: &[u8]) -> Result<bool, String> {
        let Some(ref addr) = self.target else {
            return Ok(false);
        };
        let sock = UnixDatagram::unbound().map_err(|e| format!("notify socket: {e}"))?;
        sock.set_nonblocking(true)
            .map_err(|e| format!("notify nonblocking: {e}"))?;
        sock.send_to_addr(msg, addr)
            .map_err(|e| format!("notify send failed: {e}"))?;
        Ok(true)
    }

    fn notify_ready(&self) -> Result<bool, String> {
        #[cfg(target_os = "linux")]
        return self.send_dgram(b"READY=1\n");
        #[cfg(not(target_os = "linux"))]
        Ok(false)
    }

    fn notify_stopping(&self) {
        #[cfg(target_os = "linux")]
        let _ = self.send_dgram(b"STOPPING=1\n");
    }
}

pub const ADMIN_MAX_CONNECTIONS: usize = 8;
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(3);
const WORKER_STACK_BYTES: usize = 512 * 1024;

struct PoolJob {
    stream: UnixStream,
    lease: ConnSlotGuard,
    peer_uid: u32,
    is_admin: bool,
}

struct IdleWaiter<J> {
    job: Option<J>,
    woken: bool,
}

type WaiterHandle<J> = Arc<(Mutex<IdleWaiter<J>>, Condvar)>;

struct PoolInner<J> {
    queue: VecDeque<J>,
    idle_stack: Vec<WaiterHandle<J>>,
    live_workers: usize,
    starting_workers: usize,
    closed: bool,
}

struct WorkerPool<J, F, E> {
    name: &'static str,
    max_workers: usize,
    idle_timeout: Duration,
    handler: F,
    on_empty: E,
    inner: Mutex<PoolInner<J>>,
}

struct WorkerExitGuard<'a, J, F, E> {
    pool: &'a WorkerPool<J, F, E>,
    counted_down: bool,
}

impl<J, F, E> Drop for WorkerExitGuard<'_, J, F, E> {
    fn drop(&mut self) {
        if !self.counted_down {
            let mut state = self.pool.inner.lock().unwrap_or_else(|e| e.into_inner());
            state.live_workers = state.live_workers.saturating_sub(1);
            if state.live_workers == 0 && state.closed {
                state.queue.clear();
            }
        }
    }
}

impl<J, F, E> WorkerPool<J, F, E>
where
    J: Send + 'static,
    F: Fn(J) + Send + Sync + 'static,
    E: Fn() + Send + Sync + 'static,
{
    fn new(
        name: &'static str,
        max_workers: usize,
        idle_timeout: Duration,
        handler: F,
        on_empty: E,
    ) -> Arc<Self> {
        Arc::new(Self {
            name,
            max_workers: max_workers.max(1),
            idle_timeout,
            handler,
            on_empty,
            inner: Mutex::new(PoolInner {
                queue: VecDeque::new(),
                idle_stack: Vec::new(),
                live_workers: 0,
                starting_workers: 0,
                closed: false,
            }),
        })
    }

    fn dispatch(self: &Arc<Self>, job: J, active_demand: usize) -> Result<(), J> {
        let target_cap = active_demand.max(1).min(self.max_workers);
        let need_spawn = {
            let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return Err(job);
            }
            let mut pending_job = Some(job);
            while let Some(waiter) = state.idle_stack.pop() {
                let mut w = waiter.0.lock().unwrap_or_else(|e| e.into_inner());
                if !w.woken {
                    w.job = pending_job.take();
                    w.woken = true;
                    waiter.1.notify_one();
                    return Ok(());
                }
            }
            if let Some(job) = pending_job {
                state.queue.push_back(job);
            }
            if state.queue.len() > state.starting_workers && state.live_workers < target_cap {
                state.live_workers += 1;
                state.starting_workers += 1;
                true
            } else {
                false
            }
        };

        if need_spawn {
            let pool = Arc::clone(self);
            let res = thread::Builder::new()
                .name(self.name.into())
                .stack_size(WORKER_STACK_BYTES)
                .spawn(move || pool.worker_loop());
            if res.is_err() {
                let stranded = {
                    let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    state.live_workers = state.live_workers.saturating_sub(1);
                    state.starting_workers = state.starting_workers.saturating_sub(1);
                    let mut handed = false;
                    if !state.queue.is_empty() {
                        while let Some(waiter) = state.idle_stack.pop() {
                            let mut w = waiter.0.lock().unwrap_or_else(|e| e.into_inner());
                            if !w.woken {
                                w.job = state.queue.pop_front();
                                w.woken = true;
                                waiter.1.notify_one();
                                handed = true;
                                break;
                            }
                        }
                    }
                    if !handed && state.idle_stack.is_empty() && state.starting_workers == 0 {
                        state.queue.pop_back()
                    } else {
                        None
                    }
                };
                if let Some(job) = stranded {
                    return Err(job);
                }
            }
        }
        Ok(())
    }

    fn worker_loop(self: Arc<Self>) {
        let mut exit_guard = WorkerExitGuard {
            pool: &self,
            counted_down: false,
        };
        let waiter: WaiterHandle<J> = Arc::new((
            Mutex::new(IdleWaiter {
                job: None,
                woken: false,
            }),
            Condvar::new(),
        ));
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.starting_workers = state.starting_workers.saturating_sub(1);
        loop {
            if let Some(job) = state.queue.pop_front() {
                drop(state);
                (self.handler)(job);
                state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                continue;
            }
            if state.closed {
                state.live_workers = state.live_workers.saturating_sub(1);
                exit_guard.counted_down = true;
                let became_empty = state.live_workers == 0;
                drop(state);
                if became_empty {
                    (self.on_empty)();
                }
                return;
            }
            {
                let mut w = waiter.0.lock().unwrap_or_else(|e| e.into_inner());
                w.job = None;
                w.woken = false;
            }
            state.idle_stack.push(Arc::clone(&waiter));
            drop(state);

            let idle_deadline = Instant::now() + self.idle_timeout;
            let handed_job = {
                let mut w = waiter.0.lock().unwrap_or_else(|e| e.into_inner());
                while !w.woken {
                    let remaining = idle_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        w.woken = true;
                        break;
                    }
                    let (guard, wait_res) = waiter
                        .1
                        .wait_timeout(w, remaining)
                        .unwrap_or_else(|e| e.into_inner());
                    w = guard;
                    if !w.woken && wait_res.timed_out() {
                        w.woken = true;
                        break;
                    }
                }
                w.job.take()
            };

            if let Some(job) = handed_job {
                (self.handler)(job);
                state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                continue;
            }

            state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            state.idle_stack.retain(|x| !Arc::ptr_eq(x, &waiter));
            if !state.queue.is_empty() {
                continue;
            }
            state.live_workers = state.live_workers.saturating_sub(1);
            exit_guard.counted_down = true;
            let became_empty = state.live_workers == 0;
            drop(state);
            if became_empty {
                (self.on_empty)();
            }
            return;
        }
    }

    fn close(&self) {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        for waiter in state.idle_stack.drain(..) {
            let mut w = waiter.0.lock().unwrap_or_else(|e| e.into_inner());
            w.woken = true;
            waiter.1.notify_one();
        }
    }
}

struct ConnSlotGuard {
    daemon: Arc<TargetDaemon>,
    is_admin: bool,
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        if self.is_admin {
            self.daemon
                .active_admin_connections
                .fetch_sub(1, Ordering::AcqRel);
        } else {
            self.daemon
                .active_agent_connections
                .fetch_sub(1, Ordering::AcqRel);
        }
        if self.daemon.is_draining() {
            let _guard = self.daemon.state.lock().unwrap_or_else(|e| e.into_inner());
            self.daemon.attempt_condvar.notify_all();
        }
    }
}

fn reject_connection(mut stream: UnixStream, code: AdmissionCode) {
    let _ = stream.set_nonblocking(true);
    let preface = encode_server_preface(code, 0);
    let _ = stream.write(&preface);
}

fn file_is_private_to_uid(path: &Path, owner_uid: u32) -> Option<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Some(
            meta.is_file()
                && meta.uid() == owner_uid
                && meta.nlink() == 1
                && matches!(meta.mode() & 0o7777, 0o600 | 0o400),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(false),
    }
}

fn check_sensitive_files_private(
    canonical_root: &Path,
    uid: u32,
    signing_key_file: Option<&str>,
    credential_file: Option<&str>,
    notes: &mut Vec<String>,
) -> bool {
    let mut sensitive_private = true;
    match file_is_private_to_uid(&canonical_root.join("target.toml"), uid) {
        Some(true) => {}
        _ => {
            sensitive_private = false;
            notes.push(format!(
                "target.toml must exist and be strictly private to controller uid {uid} (nlink=1, 0600/0400)"
            ));
        }
    }
    for rel in [
        "effects.sqlite3",
        "effects.sqlite3-wal",
        "effects.sqlite3-shm",
        "effects.sqlite3-journal",
    ] {
        if let Some(ok) = file_is_private_to_uid(&canonical_root.join(rel), uid)
            && !ok
        {
            sensitive_private = false;
            notes.push(format!(
                "{rel} is not strictly private to controller uid {uid} (expected nlink=1, 0600/0400)"
            ));
        }
    }
    for (label, opt) in [
        ("signing_key_file", signing_key_file),
        ("credential_file", credential_file),
    ] {
        if let Some(f) = opt {
            match file_is_private_to_uid(&canonical_root.join(f), uid) {
                Some(true) => {}
                _ => {
                    sensitive_private = false;
                    notes.push(format!(
                        "{label} '{f}' must exist and be strictly private to controller uid {uid} (nlink=1, 0600/0400)"
                    ));
                }
            }
        }
    }
    sensitive_private
}

fn check_optional_subdir_custody(
    dir_path: &Path,
    sock_name: &str,
    owner_uid: u32,
    expected_gid: Option<u32>,
    expected_modes: (u32, u32),
    require_present: bool,
    notes: &mut Vec<String>,
) -> bool {
    let (expected_dir_mode, expected_sock_mode) = expected_modes;
    let meta = match fs::symlink_metadata(dir_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if require_present {
                notes.push(format!(
                    "missing live socket directory {}",
                    dir_path.display()
                ));
                return false;
            }
            return true;
        }
        Err(e) => {
            notes.push(format!("cannot stat {}: {e}", dir_path.display()));
            return false;
        }
    };
    if !meta.file_type().is_dir()
        || meta.uid() != owner_uid
        || (meta.mode() & 0o7777) != expected_dir_mode
        || expected_gid.is_some_and(|g| meta.gid() != g)
    {
        notes.push(format!(
            "{} does not match expected directory custody (mode {:04o})",
            dir_path.display(),
            expected_dir_mode
        ));
        return false;
    }
    let sock_path = dir_path.join(sock_name);
    match fs::symlink_metadata(&sock_path) {
        Ok(sm) => {
            if !sm.file_type().is_socket()
                || sm.uid() != owner_uid
                || (sm.mode() & 0o7777) != expected_sock_mode
                || expected_gid.is_some_and(|g| sm.gid() != g)
            {
                notes.push(format!(
                    "{sock_name} does not match expected socket custody (mode {:04o})",
                    expected_sock_mode
                ));
                return false;
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if require_present {
                notes.push(format!("missing live socket {sock_name}"));
                return false;
            }
            true
        }
        Err(e) => {
            notes.push(format!("cannot stat {sock_name}: {e}"));
            false
        }
    }
}

fn check_three_account_subdir(
    dir_path: &Path,
    sock_name: &str,
    owner_uid: u32,
    require_socket: bool,
    notes: &mut Vec<String>,
) -> Option<(u32, bool)> {
    let meta = match fs::symlink_metadata(dir_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            notes.push(format!("cannot stat {}: {e}", dir_path.display()));
            return None;
        }
    };
    if !meta.file_type().is_dir() || meta.uid() != owner_uid || (meta.mode() & 0o7777) != 0o710 {
        return None;
    }
    let dir_gid = meta.gid();
    let mut sock_ok = true;
    let sock_path = dir_path.join(sock_name);
    match fs::symlink_metadata(&sock_path) {
        Ok(sm) => {
            if !sm.file_type().is_socket()
                || sm.uid() != owner_uid
                || sm.gid() != dir_gid
                || (sm.mode() & 0o7777) != 0o660
            {
                sock_ok = false;
                notes.push(format!(
                    "{sock_name} does not match expected three-account socket custody"
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if require_socket {
                sock_ok = false;
                notes.push(format!("missing live three-account socket {sock_name}"));
            }
        }
        Err(e) => {
            sock_ok = false;
            notes.push(format!("cannot stat {sock_name}: {e}"));
        }
    }
    Some((dir_gid, sock_ok))
}

pub fn inspect_custody_mode(
    canonical_root: &Path,
    operator_uid: Option<u32>,
    signing_key_file: Option<&str>,
    credential_file: Option<&str>,
) -> CustodyReport {
    inspect_custody_mode_ex(
        canonical_root,
        operator_uid,
        signing_key_file,
        credential_file,
        false,
    )
}

pub fn inspect_custody_mode_ex(
    canonical_root: &Path,
    operator_uid: Option<u32>,
    signing_key_file: Option<&str>,
    credential_file: Option<&str>,
    require_live_sockets: bool,
) -> CustodyReport {
    let mut notes = Vec::new();
    let uid = euid();
    let gid = egid();
    let Ok(root_meta) = fs::symlink_metadata(canonical_root) else {
        return CustodyReport {
            mode: CustodyMode::SingleUid,
            isolation_mode: "single_uid",
            duplicate_fence: false,
            credential_custody: false,
            credential_custody_status: "unverified",
            operator_separation: false,
            operator_separation_status: "unverified",
            controller_uid: uid,
            operator_uid,
            notes: vec!["cannot stat canonical root".into()],
        };
    };
    let mode = root_meta.mode() & 0o7777;

    if root_meta.uid() == uid && mode == 0o711 {
        let admin_dir = check_three_account_subdir(
            &canonical_root.join("admin"),
            "admin.sock",
            uid,
            require_live_sockets,
            &mut notes,
        );
        let agent_dir = check_three_account_subdir(
            &canonical_root.join("agent"),
            "agent.sock",
            uid,
            require_live_sockets,
            &mut notes,
        );
        if let (Some((operator_gid, admin_sock_ok)), Some((agent_gid, agent_sock_ok))) =
            (admin_dir, agent_dir)
            && operator_gid != agent_gid
        {
            let sensitive_private = check_sensitive_files_private(
                canonical_root,
                uid,
                signing_key_file,
                credential_file,
                &mut notes,
            ) && admin_sock_ok
                && agent_sock_ok;
            let status = if sensitive_private {
                "isolated"
            } else {
                "unverified"
            };
            return CustodyReport {
                mode: CustodyMode::ThreeAccount {
                    operator_gid,
                    agent_gid,
                },
                isolation_mode: "three_account",
                duplicate_fence: true,
                credential_custody: sensitive_private,
                credential_custody_status: status,
                operator_separation: sensitive_private,
                operator_separation_status: status,
                controller_uid: uid,
                operator_uid,
                notes,
            };
        }
    }

    if (mode & 0o007) != 0 {
        notes.push(format!(
            "root is world-accessible ({mode:o}); tighten to 0711, 0710, or 0700"
        ));
    }

    let is_two_uid = root_meta.uid() == uid && mode == 0o710 && root_meta.gid() != gid;
    if is_two_uid {
        let delegated_operator = operator_uid.is_some_and(|op| op != uid);
        let agent_dir_ok = check_optional_subdir_custody(
            &canonical_root.join("agent"),
            "agent.sock",
            uid,
            Some(root_meta.gid()),
            (0o750, 0o660),
            require_live_sockets,
            &mut notes,
        );
        let admin_dir_ok = check_optional_subdir_custody(
            &canonical_root.join("admin"),
            "admin.sock",
            uid,
            delegated_operator.then_some(gid),
            if delegated_operator {
                (0o710, 0o660)
            } else {
                (0o700, 0o600)
            },
            require_live_sockets,
            &mut notes,
        );
        let sensitive_private = check_sensitive_files_private(
            canonical_root,
            uid,
            signing_key_file,
            credential_file,
            &mut notes,
        ) && agent_dir_ok
            && admin_dir_ok;
        let (cred_custody, cred_status) = if sensitive_private {
            (true, "isolated")
        } else {
            (false, "unverified")
        };
        let (op_sep, op_status) = match operator_uid {
            Some(op) if op != uid => (false, "operator_uid_delegated"),
            _ => (cred_custody, cred_status),
        };
        CustodyReport {
            mode: CustodyMode::TwoUid {
                agent_gid: root_meta.gid(),
            },
            isolation_mode: "two_uid",
            duplicate_fence: true,
            credential_custody: cred_custody,
            credential_custody_status: cred_status,
            operator_separation: op_sep,
            operator_separation_status: op_status,
            controller_uid: uid,
            operator_uid,
            notes,
        }
    } else {
        notes.push(
            "single-UID mode: signing key and operator access are not isolated from same-UID processes"
                .into(),
        );
        CustodyReport {
            mode: CustodyMode::SingleUid,
            isolation_mode: "single_uid",
            duplicate_fence: root_meta.uid() == uid && mode == 0o700,
            credential_custody: false,
            credential_custody_status: "not_isolated",
            operator_separation: false,
            operator_separation_status: "not_isolated",
            controller_uid: uid,
            operator_uid,
            notes,
        }
    }
}

pub fn verify_approval_custody(
    canonical_root: &Path,
    config: &TargetConfig,
    anchor_base: Option<&Path>,
) -> Result<(), ConfigError> {
    if !config.has_approval_routes() {
        return Ok(());
    }
    if config.authority.operator_uid.is_none_or(|u| u == 0) {
        return Err(ConfigError::new(
            "authority.operator_uid",
            "approval_requires_operator_uid",
            "routes declaring [approval] require a non-zero authority.operator_uid",
        ));
    }
    let custody = inspect_custody_mode(
        canonical_root,
        config.authority.operator_uid,
        config.authority.signing_key_file.as_deref(),
        config.authority.credential_file.as_deref(),
    );
    if !custody.mode.is_isolated_multi_account() || !custody.credential_custody {
        return Err(ConfigError::new(
            "authority",
            "approval_requires_distinct_agent_uid",
            "routes declaring [approval] require multi-account custody (0711 or 0710 root with 0600/0400 config, database, and key files)",
        ));
    }
    let anchor_dir = match anchor_base {
        Some(p) => p.to_path_buf(),
        None => default_anchor_dir_path().map_err(|e| {
            ConfigError::new("authority", "approval_requires_distinct_agent_uid", e)
        })?,
    };
    match fs::symlink_metadata(&anchor_dir) {
        Ok(meta) => {
            if !meta.is_dir() || meta.uid() != euid() || (meta.mode() & 0o7777) != 0o700 {
                return Err(ConfigError::new(
                    "authority",
                    "approval_requires_distinct_agent_uid",
                    format!(
                        "witness anchor directory {} must be controller-owned mode 0700",
                        anchor_dir.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(ConfigError::new(
                "authority",
                "approval_requires_distinct_agent_uid",
                format!(
                    "cannot stat witness anchor directory {}: {e}",
                    anchor_dir.display()
                ),
            ));
        }
    }
    Ok(())
}

impl TargetDaemon {
    pub(super) fn verify_live_multi_account_custody(&self) -> Result<(), &'static str> {
        let custody = inspect_custody_mode_ex(
            &self.canonical.path,
            self.config.authority.operator_uid,
            self.config.authority.signing_key_file.as_deref(),
            self.config.authority.credential_file.as_deref(),
            self.sockets_bound.load(Ordering::Acquire),
        );
        if !self.custody.is_isolated_multi_account()
            || custody.mode != self.custody
            || !custody.credential_custody
        {
            return Err("multi-account custody validation failed");
        }
        Ok(())
    }

    pub(super) fn peer_is_authorized_admin(&self, peer_uid: u32) -> bool {
        peer_uid == self.controller_uid || self.config.authority.operator_uid == Some(peer_uid)
    }

    pub(super) fn peer_is_authorized_agent(&self, peer_uid: u32, peer_gid: u32) -> bool {
        if self.peer_is_authorized_admin(peer_uid) {
            return true;
        }
        match self.custody {
            CustodyMode::SingleUid => false,
            CustodyMode::TwoUid { agent_gid } | CustodyMode::ThreeAccount { agent_gid, .. } => {
                peer_gid == agent_gid
            }
        }
    }

    pub fn serve(self: Arc<Self>) -> Result<(), String> {
        self.serve_with_notifier(ReadyNotifier::default())
    }

    pub fn serve_with_notifier(self: Arc<Self>, notifier: ReadyNotifier) -> Result<(), String> {
        harden_process().map_err(|e| format!("process hardening failed: {e}"))?;

        let delegated_operator = self
            .config
            .authority
            .operator_uid
            .is_some_and(|op| op != self.controller_uid);
        let ops_gid = egid();
        let (
            agent_dir_mode,
            agent_sock_mode,
            agent_gid,
            admin_dir_mode,
            admin_sock_mode,
            admin_gid,
        ) = match self.custody {
            CustodyMode::ThreeAccount {
                operator_gid,
                agent_gid,
            } => (
                0o710,
                0o660,
                Some(agent_gid),
                0o710,
                0o660,
                Some(operator_gid),
            ),
            CustodyMode::TwoUid { agent_gid } => (
                0o750,
                0o660,
                Some(agent_gid),
                if delegated_operator { 0o710 } else { 0o700 },
                if delegated_operator { 0o660 } else { 0o600 },
                delegated_operator.then_some(ops_gid),
            ),
            CustodyMode::SingleUid => (
                0o700,
                0o600,
                None,
                if delegated_operator { 0o710 } else { 0o700 },
                if delegated_operator { 0o660 } else { 0o600 },
                delegated_operator.then_some(ops_gid),
            ),
        };

        let (agent_dir_fd, admin_dir_fd) = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let root_fd = inner.store.root_dir();
            let ensure_subdir =
                |name: &str, mode: u32, chgrp: Option<u32>| -> Result<fs::File, String> {
                    match mkdirat_mode(root_fd, OsStr::new(name), mode) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(format!("mkdir {name}: {e}")),
                    }
                    let fd = openat_dir_nofollow(root_fd, OsStr::new(name))
                        .map_err(|e| format!("open {name} dir (no symlink allowed): {e}"))?;
                    let meta = fd.metadata().map_err(|e| format!("stat {name} dir: {e}"))?;
                    if meta.uid() != self.controller_uid {
                        return Err(format!("{name} dir must be owned by controller UID"));
                    }
                    if let Some(gid) = chgrp
                        && meta.gid() != gid
                    {
                        fchown_gid(&fd, gid)
                            .map_err(|e| format!("chgrp {name} dir to gid {gid}: {e}"))?;
                    }
                    fchmod_fd(&fd, mode).map_err(|e| format!("chmod {name} dir: {e}"))?;
                    Ok(fd)
                };
            let agent_fd = ensure_subdir("agent", agent_dir_mode, agent_gid)?;
            let admin_fd = ensure_subdir("admin", admin_dir_mode, admin_gid)?;
            (agent_fd, admin_fd)
        };

        let _ = unlink_in_dir(&agent_dir_fd, OsStr::new("agent.sock"));
        let _ = unlink_in_dir(&admin_dir_fd, OsStr::new("admin.sock"));

        let agent_listener = UnixListener::bind(&self.canonical.agent_socket)
            .map_err(|e| format!("bind agent.sock: {e}"))?;
        let admin_listener = UnixListener::bind(&self.canonical.admin_socket)
            .map_err(|e| format!("bind admin.sock: {e}"))?;

        if let Some(gid) = agent_gid {
            let sm = fs::symlink_metadata(&self.canonical.agent_socket)
                .map_err(|e| format!("stat agent.sock: {e}"))?;
            if sm.gid() != gid {
                lchown_gid(&self.canonical.agent_socket, gid)
                    .map_err(|e| format!("chgrp agent.sock: {e}"))?;
            }
        }
        if let Some(gid) = admin_gid {
            let sm = fs::symlink_metadata(&self.canonical.admin_socket)
                .map_err(|e| format!("stat admin.sock: {e}"))?;
            if sm.gid() != gid {
                lchown_gid(&self.canonical.admin_socket, gid)
                    .map_err(|e| format!("chgrp admin.sock: {e}"))?;
            }
        }
        fs::set_permissions(
            &self.canonical.agent_socket,
            fs::Permissions::from_mode(agent_sock_mode),
        )
        .map_err(|e| format!("chmod agent.sock: {e}"))?;
        fs::set_permissions(
            &self.canonical.admin_socket,
            fs::Permissions::from_mode(admin_sock_mode),
        )
        .map_err(|e| format!("chmod admin.sock: {e}"))?;
        self.sockets_bound.store(true, Ordering::Release);

        agent_listener
            .set_nonblocking(true)
            .map_err(|e| format!("agent listener nonblocking: {e}"))?;
        admin_listener
            .set_nonblocking(true)
            .map_err(|e| format!("admin listener nonblocking: {e}"))?;

        let gate = Arc::new((Mutex::new(0u8), Condvar::new()));
        let set_gate = |v: u8| {
            *gate.0.lock().unwrap_or_else(|e| e.into_inner()) = v;
            gate.1.notify_all();
        };
        let d_agent = Arc::clone(&self);
        let gate_agent = Arc::clone(&gate);
        let t_agent = thread::Builder::new()
            .name("spent-pay-agent-accept".into())
            .spawn(move || {
                let mut state = gate_agent.0.lock().unwrap_or_else(|e| e.into_inner());
                while *state == 0 {
                    state = gate_agent.1.wait(state).unwrap_or_else(|e| e.into_inner());
                }
                if *state == 1 {
                    drop(state);
                    d_agent.accept_loop(agent_listener, false);
                }
            })
            .map_err(|e| format!("spawn agent accept thread: {e}"))?;

        let ready_outcome = {
            let _guard = self
                .notify_shutdown_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.is_draining() {
                None
            } else {
                Some(notifier.notify_ready())
            }
        };
        let mut startup_err = None;
        match ready_outcome {
            None => set_gate(2),
            Some(Ok(sent)) => {
                set_gate(1);
                self.announce_listening();
                self.accept_loop(admin_listener, true);
                if sent {
                    notifier.notify_stopping();
                }
            }
            Some(Err(e)) => {
                set_gate(2);
                self.begin_shutdown_with_signal("NOTIFY_FAILED");
                startup_err = Some(e);
            }
        }
        let _ = t_agent.join();

        let _ = unlink_in_dir(&agent_dir_fd, OsStr::new("agent.sock"));
        let _ = unlink_in_dir(&admin_dir_fd, OsStr::new("admin.sock"));

        let drain_outcome = self
            .drain_deadline()
            .map_or(DrainOutcome::Complete, |d| self.wait_for_drain(d));
        if let Some(err) = startup_err {
            return Err(err);
        }
        let drain_label = match drain_outcome {
            DrainOutcome::Complete => "complete",
            DrainOutcome::GraceExpired => "grace_expired",
        };
        self.emit_stopped_event(drain_label);
        Ok(())
    }

    fn accept_loop(self: &Arc<Self>, listener: UnixListener, is_admin: bool) {
        let (counter, max_conns, pool_name) = if is_admin {
            (
                &self.active_admin_connections,
                ADMIN_MAX_CONNECTIONS,
                "spent-pay-admin-conn",
            )
        } else {
            (
                &self.active_agent_connections,
                self.config.authority.limits.max_connections,
                "spent-pay-agent-conn",
            )
        };
        let idle_daemon = Arc::downgrade(self);
        let pool = WorkerPool::new(
            pool_name,
            max_conns,
            WORKER_IDLE_TIMEOUT,
            |job: PoolJob| {
                let daemon = Arc::clone(&job.lease.daemon);
                daemon.handle_authenticated_connection(job.stream, job.peer_uid, job.is_admin);
                drop(job.lease);
            },
            move || {
                if !is_admin
                    && let Some(daemon) = idle_daemon.upgrade()
                    && !daemon.is_draining()
                {
                    let inner = daemon.state.lock().unwrap_or_else(|e| e.into_inner());
                    inner.store.shrink_memory();
                }
            },
        );
        while !self.is_draining() {
            match listener.accept() {
                Ok((stream, _)) => {
                    if self.is_draining() {
                        reject_connection(stream, AdmissionCode::ShuttingDown);
                        continue;
                    }
                    let (peer_uid, peer_gid) = match peer_credentials(&stream) {
                        Ok(c) => c,
                        Err(_) => {
                            reject_connection(stream, AdmissionCode::PeerAuthFailed);
                            continue;
                        }
                    };
                    if (is_admin && !self.peer_is_authorized_admin(peer_uid))
                        || (!is_admin && !self.peer_is_authorized_agent(peer_uid, peer_gid))
                    {
                        reject_connection(stream, AdmissionCode::Unauthorized);
                        continue;
                    }
                    let mut reserved_slots = 0usize;
                    let mut cur = counter.load(Ordering::Acquire);
                    while cur < max_conns {
                        match counter.compare_exchange_weak(
                            cur,
                            cur + 1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => {
                                reserved_slots = cur + 1;
                                break;
                            }
                            Err(actual) => cur = actual,
                        }
                    }
                    if reserved_slots == 0 {
                        reject_connection(stream, AdmissionCode::ConnectionLimit);
                        continue;
                    }
                    let lease = ConnSlotGuard {
                        daemon: Arc::clone(self),
                        is_admin,
                    };
                    if let Err(rejected) = pool.dispatch(
                        PoolJob {
                            stream,
                            lease,
                            peer_uid,
                            is_admin,
                        },
                        reserved_slots,
                    ) {
                        let code = if self.is_draining() {
                            AdmissionCode::ShuttingDown
                        } else {
                            AdmissionCode::ConnectionLimit
                        };
                        reject_connection(rejected.stream, code);
                        drop(rejected.lease);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    poll_readable_or_wake(listener.as_fd(), self.shutdown_wake.read_fd());
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
        pool.close();
    }

    fn handle_authenticated_connection(
        self: &Arc<Self>,
        mut stream: UnixStream,
        peer_uid: u32,
        is_admin: bool,
    ) {
        if stream.set_nonblocking(true).is_err() {
            return;
        }
        let max_req = self
            .config
            .authority
            .limits
            .max_frame_bytes
            .min(MAX_IPC_REQUEST_BYTES);
        let preface_deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;

        if self.is_draining() {
            let preface = encode_server_preface(AdmissionCode::ShuttingDown, 0);
            let _ = write_all_nb(&mut stream, &preface, preface_deadline);
            return;
        }

        let ready_preface = encode_server_preface(AdmissionCode::Ready, max_req as u32);
        if write_all_nb(&mut stream, &ready_preface, preface_deadline).is_err() {
            return;
        }

        let req_deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;
        let raw = match read_request_frame_nb(&mut stream, max_req, req_deadline) {
            Ok(b) => b,
            Err(FrameError::InvalidLength { length, limit }) => {
                let resp = IpcResponse::refused(
                    "frame_too_large",
                    format!("ipc frame size {length} out of bounds (1..={limit})"),
                    None,
                );
                let framed = encode_reply_framed_bounded(&resp, MAX_IPC_REPLY_BYTES);
                let _ = write_all_nb(&mut stream, &framed, Instant::now() + REQUEST_FRAME_TIMEOUT);
                return;
            }
            Err(_) => return,
        };

        let resp = if is_admin {
            match decode_admin_request(&raw) {
                Ok(req) => self.handle_admin_request(peer_uid, req),
                Err(e) => IpcResponse::refused("invalid_request", e, None),
            }
        } else {
            match decode_agent_request(&raw) {
                Ok(req) => self.handle_agent_request(peer_uid, req),
                Err(e) => IpcResponse::refused("invalid_request", e, None),
            }
        };

        let framed = encode_reply_framed_bounded(&resp, MAX_IPC_REPLY_BYTES);
        let reply_deadline = Instant::now() + Duration::from_secs(DEFAULT_IPC_TIMEOUT_SECS);
        let _ = write_all_nb(&mut stream, &framed, reply_deadline);
    }

    pub fn handle_agent_request(self: &Arc<Self>, peer_uid: u32, req: AgentRequest) -> IpcResponse {
        let mutates_authority = matches!(
            req,
            AgentRequest::Call { .. } | AgentRequest::Withdraw { .. }
        );
        if mutates_authority
            && self.custody.is_isolated_multi_account()
            && self.verify_live_multi_account_custody().is_err()
        {
            return IpcResponse::refused(
                "unauthorized",
                "agent mutation rejected: live multi-account custody validation failed",
                None,
            );
        }
        match req {
            AgentRequest::Capabilities => self.op_capabilities(),
            AgentRequest::Call {
                route,
                work_key,
                params_json,
                max_amount,
                wait_secs,
            } => {
                if self.config.has_approval_routes()
                    && self.custody.is_isolated_multi_account()
                    && self.peer_is_authorized_admin(peer_uid)
                {
                    return IpcResponse::refused(
                        "unauthorized",
                        "controller and operator UIDs cannot submit agent mutations on approval-bearing authorities",
                        None,
                    );
                }
                self.op_call(
                    peer_uid,
                    &route,
                    &work_key,
                    &params_json,
                    max_amount.as_deref(),
                    wait_secs,
                )
            }
            AgentRequest::Withdraw {
                work_key,
                approval_ref,
            } => self.op_withdraw(peer_uid, &work_key, &approval_ref),
            AgentRequest::InspectWork { work_key } => self.op_inspect(peer_uid, &work_key),
            AgentRequest::List {
                route,
                since_unix,
                limit,
                cursor,
                scope,
            } => self.op_list(
                peer_uid,
                false,
                route.as_deref(),
                since_unix,
                limit.unwrap_or(50),
                cursor.as_deref(),
                scope == AgentListScope::UnresolvedWorks,
            ),
        }
    }

    pub fn handle_admin_request(self: &Arc<Self>, peer_uid: u32, req: AdminRequest) -> IpcResponse {
        let mutates_authority = matches!(
            req,
            AdminRequest::Approve { .. }
                | AdminRequest::Deny { .. }
                | AdminRequest::Resume
                | AdminRequest::ResolveLookup { .. }
                | AdminRequest::ResolveExecuted { .. }
                | AdminRequest::ResolveNotExecuted { .. }
                | AdminRequest::ResolveClose { .. }
                | AdminRequest::ResolveReplace { .. }
        );
        if mutates_authority
            && self.custody.is_isolated_multi_account()
            && self.verify_live_multi_account_custody().is_err()
        {
            return IpcResponse::refused(
                "unauthorized",
                "authority-changing command rejected: live multi-account custody validation failed",
                None,
            );
        }
        match req {
            AdminRequest::Health => self.op_health(),
            AdminRequest::InspectWork { work_key, cursor } => {
                self.op_admin_inspect(peer_uid, &work_key, cursor.as_deref())
            }
            AdminRequest::InspectApproval { approval_ref } => {
                self.op_admin_inspect_approval(&approval_ref)
            }
            AdminRequest::List {
                route,
                since_unix,
                limit,
                cursor,
                scope,
            } => match scope {
                AdminListScope::PendingApprovals => self.op_admin_list_pending_approvals(
                    peer_uid,
                    route.as_deref(),
                    since_unix,
                    limit.unwrap_or(50),
                    cursor.as_deref(),
                ),
                AdminListScope::NeedsAction => self.op_admin_list_needs_action(
                    peer_uid,
                    route.as_deref(),
                    since_unix,
                    limit.unwrap_or(50),
                    cursor.as_deref(),
                ),
                AdminListScope::Works | AdminListScope::UnresolvedWorks => self.op_list(
                    peer_uid,
                    true,
                    route.as_deref(),
                    since_unix,
                    limit.unwrap_or(50),
                    cursor.as_deref(),
                    scope == AdminListScope::UnresolvedWorks,
                ),
            },
            AdminRequest::Approve {
                approval_ref,
                confirm,
                wait_secs,
            } => self.op_approve(peer_uid, &approval_ref, confirm, wait_secs),
            AdminRequest::Deny {
                approval_ref,
                reason,
            } => self.op_deny(peer_uid, &approval_ref, &reason),
            AdminRequest::Pause { reason } => {
                if let Some(ref r) = reason
                    && (r.trim().is_empty() || r.len() > crate::config::MAX_REASON_BYTES)
                {
                    return IpcResponse::local_error(
                        "invalid_input",
                        format!(
                            "--reason must be 1..={} bytes",
                            crate::config::MAX_REASON_BYTES
                        ),
                    );
                }
                let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let why = reason.as_deref().unwrap_or("operator_paused");
                let res = match self.set_lifecycle_committed(
                    &mut inner,
                    LifecycleState::Paused,
                    Some(why),
                ) {
                    Ok(_) => IpcResponse::ok(json!({ "lifecycle": "paused", "reason": why })),
                    Err(e) => {
                        self.latch_fault(&mut inner, format!("pause_persist_failed:{e}"));
                        IpcResponse::uncertain("storage_fault", e, None)
                    }
                };
                self.attempt_condvar.notify_all();
                res
            }
            AdminRequest::Resume => self.op_resume(),
            AdminRequest::ResolveLookup { attempt_ref } => self.op_resolve_lookup(&attempt_ref),
            AdminRequest::ResolveExecuted {
                attempt_ref,
                reason,
                execution_id,
                confirm,
            } => self.op_resolve_executed(
                peer_uid,
                &attempt_ref,
                &reason,
                execution_id.as_deref(),
                confirm,
            ),
            AdminRequest::ResolveNotExecuted {
                attempt_ref,
                reason,
                close,
                confirm,
            } => self.op_resolve_not_executed(peer_uid, &attempt_ref, &reason, close, confirm),
            AdminRequest::ResolveClose {
                attempt_ref,
                reason,
                confirm,
            } => self.op_resolve_close(peer_uid, &attempt_ref, &reason, confirm),
            AdminRequest::ResolveReplace {
                attempt_ref,
                params_json,
                max_amount,
                confirm,
                wait_secs,
            } => self.op_resolve_replace(
                peer_uid,
                &attempt_ref,
                &params_json,
                max_amount.as_deref(),
                confirm,
                wait_secs,
            ),
        }
    }
}

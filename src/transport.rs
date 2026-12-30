#![forbid(unsafe_code)]

pub use crate::ip_guard::{
    DestinationPolicy, addr_allowed, parse_destination_policy, parse_loopback_socket_addr,
};
use crate::traffic::TrafficResponseHeaders;
use bytes::Bytes;
use std::cell::{Cell, RefCell};
use std::fmt;
use std::io::{Read, Write};
use std::mem;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};
use ureq::config::Config;
use ureq::http::header::{CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, HeaderName, HeaderValue};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::time::Duration as UreqDuration;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, NextTimeout, RustlsConnector, ShutdownHandle,
    Transport,
};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

const STAGE_PRE_HTTP: u8 = 0;
const STAGE_HTTP_DISPATCH: u8 = 1;
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 32;
const TRANSPORT_INITIAL_INPUT_BYTES: usize = 4 * 1024;
const TRANSPORT_INITIAL_OUTPUT_BYTES: usize = 4 * 1024;
const TRANSPORT_INPUT_BUFFER_BYTES: usize = MAX_RESPONSE_HEADER_BYTES + 4096;
const TRANSPORT_OUTPUT_BUFFER_BYTES: usize = 68 * 1024;
const MAX_REQUEST_LINE_BYTES: usize = TRANSPORT_OUTPUT_BUFFER_BYTES - 256;
const MAX_REUSABLE_BUF_BYTES: usize = 16 * 1024;
const MIN_TMP_BUFFER_BYTES: usize = 10 * 1024;

pub type PreWireGateFn = Box<dyn FnOnce() -> Result<(), String>>;

struct ActiveSendState {
    stage: Cell<u8>,
    deadline: Cell<Option<Instant>>,
    min_output_bytes: Cell<usize>,
    pre_wire_gate: RefCell<Option<PreWireGateFn>>,
    pre_wire_abort_reason: RefCell<Option<String>>,
}

thread_local! {
    static ACTIVE_SEND: ActiveSendState = const {
        ActiveSendState {
            stage: Cell::new(STAGE_PRE_HTTP),
            deadline: Cell::new(None),
            min_output_bytes: Cell::new(TRANSPORT_INITIAL_OUTPUT_BYTES),
            pre_wire_gate: RefCell::new(None),
            pre_wire_abort_reason: RefCell::new(None),
        }
    };
    static TRANSPORT_BUF_CACHE: RefCell<Option<(Vec<u8>, Vec<u8>)>> = const { RefCell::new(None) };
}

struct SendScopeGuard {
    prev_stage: u8,
    prev_deadline: Option<Instant>,
    prev_min_output_bytes: usize,
    prev_pre_wire_gate: Option<PreWireGateFn>,
    prev_pre_wire_abort_reason: Option<String>,
}

impl SendScopeGuard {
    fn enter(
        deadline: Instant,
        min_output_bytes: usize,
        pre_wire_gate: Option<PreWireGateFn>,
    ) -> Self {
        ACTIVE_SEND.with(|s| {
            let prev_stage = s.stage.replace(STAGE_PRE_HTTP);
            let prev_deadline = s.deadline.replace(Some(deadline));
            let prev_min_output_bytes = s.min_output_bytes.replace(min_output_bytes);
            let prev_pre_wire_gate =
                mem::replace(&mut *s.pre_wire_gate.borrow_mut(), pre_wire_gate);
            let prev_pre_wire_abort_reason = s.pre_wire_abort_reason.borrow_mut().take();
            Self {
                prev_stage,
                prev_deadline,
                prev_min_output_bytes,
                prev_pre_wire_gate,
                prev_pre_wire_abort_reason,
            }
        })
    }

    fn stage(&self) -> u8 {
        ACTIVE_SEND.with(|s| s.stage.get())
    }

    fn take_pre_wire_abort_reason(&self) -> Option<String> {
        ACTIVE_SEND.with(|s| s.pre_wire_abort_reason.borrow_mut().take())
    }
}

impl Drop for SendScopeGuard {
    fn drop(&mut self) {
        let _ = ACTIVE_SEND.try_with(|s| {
            s.stage.set(self.prev_stage);
            s.deadline.set(self.prev_deadline);
            s.min_output_bytes.set(self.prev_min_output_bytes);
            *s.pre_wire_gate.borrow_mut() = self.prev_pre_wire_gate.take();
            *s.pre_wire_abort_reason.borrow_mut() = self.prev_pre_wire_abort_reason.take();
        });
    }
}

fn current_send_deadline(fallback: Option<Instant>) -> Instant {
    ACTIVE_SEND
        .with(|s| s.deadline.get())
        .or(fallback)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(10))
}

fn current_send_min_output_bytes() -> usize {
    ACTIVE_SEND.with(|s| s.min_output_bytes.get())
}

struct ReusableBuffers {
    input: Vec<u8>,
    output: Vec<u8>,
    max_input_size: usize,
    filled: usize,
    consumed: usize,
    progress: bool,
    input_dirty: usize,
    input_append_pending: bool,
    output_dirty: bool,
    tmp_dirty: bool,
}

impl ReusableBuffers {
    fn checkout(max_input_size: usize, output_size: usize) -> Self {
        let init_input = max_input_size.clamp(1, TRANSPORT_INITIAL_INPUT_BYTES);
        let output_size = output_size.max(TRANSPORT_INITIAL_OUTPUT_BYTES);
        let (mut input, mut output) = TRANSPORT_BUF_CACHE
            .try_with(|cell| cell.try_borrow_mut().ok().and_then(|mut slot| slot.take()))
            .ok()
            .flatten()
            .unwrap_or_default();
        if input.len() < init_input {
            input.resize(init_input, 0);
        }
        if output.len() < output_size {
            output = vec![0u8; output_size];
        }
        Self {
            input,
            output,
            max_input_size: max_input_size.max(init_input),
            filled: 0,
            consumed: 0,
            progress: false,
            input_dirty: 0,
            input_append_pending: false,
            output_dirty: false,
            tmp_dirty: false,
        }
    }

    fn maybe_shift(&mut self) {
        if self.consumed == 0 {
            return;
        }
        if self.consumed == self.filled {
            self.consumed = 0;
            self.filled = 0;
        } else if self.filled > self.input.len() / 2 {
            self.input.copy_within(self.consumed..self.filled, 0);
            self.filled -= self.consumed;
            self.consumed = 0;
        }
    }

    fn grow_input_zeroizing(&mut self, new_len: usize) {
        let live = self.filled.saturating_sub(self.consumed);
        let mut next = vec![0u8; new_len];
        next[..live].copy_from_slice(&self.input[self.consumed..self.filled]);
        if self.tmp_dirty || self.input_append_pending {
            self.input.zeroize();
        } else if self.input_dirty > 0 {
            let end = self.input_dirty.min(self.input.len());
            self.input[..end].zeroize();
        }
        self.input = next;
        self.consumed = 0;
        self.filled = live;
        self.input_dirty = live;
        self.tmp_dirty = false;
        self.input_append_pending = false;
    }
}

impl Drop for ReusableBuffers {
    fn drop(&mut self) {
        if self.output_dirty {
            self.output.zeroize();
        }
        if self.tmp_dirty || self.input_append_pending {
            self.input.zeroize();
        } else if self.input_dirty > 0 {
            let end = self.input_dirty.min(self.input.len());
            self.input[..end].zeroize();
        }
        if self.input.capacity() <= MAX_REUSABLE_BUF_BYTES
            && self.output.capacity() <= MAX_REUSABLE_BUF_BYTES
        {
            let input = mem::take(&mut self.input);
            let output = mem::take(&mut self.output);
            let _ = TRANSPORT_BUF_CACHE.try_with(|cell| {
                if let Ok(mut slot) = cell.try_borrow_mut()
                    && slot.is_none()
                {
                    *slot = Some((input, output));
                }
            });
        }
    }
}

impl Buffers for ReusableBuffers {
    fn output(&mut self) -> &mut [u8] {
        self.output_dirty = true;
        &mut self.output
    }

    fn input(&self) -> &[u8] {
        &self.input[self.consumed..self.filled]
    }

    fn input_append_buf(&mut self) -> &mut [u8] {
        self.maybe_shift();
        if self.filled == self.input.len() && self.input.len() < self.max_input_size {
            let next_len = self
                .input
                .len()
                .saturating_mul(2)
                .clamp(TRANSPORT_INITIAL_INPUT_BYTES, self.max_input_size);
            self.grow_input_zeroizing(next_len);
        }
        self.input_append_pending = true;
        &mut self.input[self.filled..]
    }

    fn input_appended(&mut self, amount: usize) {
        self.filled += amount;
        assert!(self.filled <= self.input.len());
        self.input_dirty = self.input_dirty.max(self.filled);
        self.input_append_pending = false;
    }

    fn input_consume(&mut self, amount: usize) {
        self.progress = amount > 0;
        self.consumed += amount;
        assert!(self.consumed <= self.filled);
    }

    fn tmp_and_output(&mut self) -> (&mut [u8], &mut [u8]) {
        self.maybe_shift();
        let avail = self.input.len().saturating_sub(self.filled);
        if avail < MIN_TMP_BUFFER_BYTES {
            let needed = MIN_TMP_BUFFER_BYTES - avail;
            let new_len = self.input.len().saturating_add(needed);
            assert!(new_len <= 100 * 1024 * 1024);
            self.grow_input_zeroizing(new_len);
        }
        self.tmp_dirty = true;
        self.output_dirty = true;
        (&mut self.input[self.filled..], &mut self.output)
    }

    fn can_use_input(&self) -> bool {
        self.consumed < self.filled && self.progress
    }
}

static ACTIVE_DNS_LOOKUPS: AtomicUsize = AtomicUsize::new(0);

struct DnsSlotGuard(&'static AtomicUsize);

impl DnsSlotGuard {
    fn try_acquire(counter: &'static AtomicUsize, limit: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(counter)),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for DnsSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Debug)]
struct GuardedResolver {
    policy: DestinationPolicy,
    fallback_deadline: Option<Instant>,
}

impl GuardedResolver {
    fn resolve_with_budget(
        &self,
        raw_host: &str,
        port: u16,
        cap: Option<Duration>,
    ) -> Result<Vec<SocketAddr>, ureq::Error> {
        let deadline = current_send_deadline(self.fallback_deadline);
        let rem = deadline.saturating_duration_since(Instant::now());
        let rem = match cap {
            Some(t) => rem.min(t),
            None => rem,
        };
        if rem.is_zero() {
            return Err(ureq::Error::Timeout(ureq::Timeout::Resolve));
        }

        if let Ok(ip) = raw_host.parse::<IpAddr>() {
            Ok(vec![SocketAddr::new(ip, port)])
        } else {
            let permit = DnsSlotGuard::try_acquire(&ACTIVE_DNS_LOOKUPS, MAX_CONCURRENT_DNS_LOOKUPS)
                .ok_or_else(|| {
                    ureq::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "dns_resolver_saturated",
                    ))
                })?;
            let host_owned = raw_host.to_owned();
            let (tx, rx) = mpsc::sync_channel(1);
            std::thread::Builder::new()
                .name("spent-pay-dns".into())
                .spawn(move || {
                    let _permit = permit;
                    let res = (host_owned.as_str(), port)
                        .to_socket_addrs()
                        .map(|it| it.take(16).collect::<Vec<_>>());
                    drop(_permit);
                    let _ = tx.send(res);
                })
                .map_err(ureq::Error::Io)?;
            let recv_rem = deadline.saturating_duration_since(Instant::now());
            let recv_rem = match cap {
                Some(t) => recv_rem.min(t),
                None => recv_rem,
            };
            if recv_rem.is_zero() {
                return Err(ureq::Error::Timeout(ureq::Timeout::Resolve));
            }
            match rx.recv_timeout(recv_rem) {
                Ok(Ok(addrs)) => Ok(addrs),
                Ok(Err(_)) => Err(ureq::Error::HostNotFound),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    Err(ureq::Error::Timeout(ureq::Timeout::Resolve))
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => Err(ureq::Error::HostNotFound),
            }
        }
    }
}

impl Resolver for GuardedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().ok_or(ureq::Error::HostNotFound)?;
        let port = uri.port_u16().unwrap_or_else(|| {
            if uri.scheme_str() == Some("http") {
                80
            } else {
                443
            }
        });
        let raw_host = host.trim_start_matches('[').trim_end_matches(']');
        let resolved = self.resolve_with_budget(raw_host, port, timeout_std(timeout))?;

        let mut out = self.empty();
        for addr in resolved {
            if !addr_allowed(&self.policy, addr) {
                return Err(ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "destination_blocked",
                )));
            }
            if out.len() < 16 {
                out.push(addr);
            }
        }
        if out.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(out)
    }
}

struct GuardedTcpConnector {
    policy: DestinationPolicy,
}

impl fmt::Debug for GuardedTcpConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedTcpConnector")
            .field("policy", &self.policy)
            .finish()
    }
}

struct StreamShutdown(Arc<TcpStream>);

impl ShutdownHandle for StreamShutdown {
    fn shutdown(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

struct GuardedTcpTransport {
    stream: Arc<TcpStream>,
    buffers: ReusableBuffers,
    _shutdown: Arc<StreamShutdown>,
}

impl fmt::Debug for GuardedTcpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedTcpTransport").finish()
    }
}

fn timeout_std(timeout: NextTimeout) -> Option<Duration> {
    match timeout.after {
        UreqDuration::Exact(d) => Some(d.max(Duration::from_millis(1))),
        UreqDuration::NotHappening => None,
    }
}

impl Transport for GuardedTcpTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let total = timeout_std(timeout);
        let deadline = total.map(|d| std::time::Instant::now() + d);
        let out = &self.buffers.output()[..amount];
        let mut s = &*self.stream;
        let mut written = 0usize;
        while written < out.len() {
            let rem = match deadline {
                Some(dl) => match dl.checked_duration_since(std::time::Instant::now()) {
                    Some(r) if !r.is_zero() => Some(r),
                    _ => return Err(ureq::Error::Timeout(timeout.reason)),
                },
                None => None,
            };
            self.stream
                .set_write_timeout(rem)
                .map_err(ureq::Error::Io)?;
            match s.write(&out[written..]) {
                Ok(0) => {
                    return Err(ureq::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "write zero on guarded TCP transport",
                    )));
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
                Err(e) => return Err(ureq::Error::Io(e)),
            }
        }
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let dur = timeout_std(timeout);
        self.stream.set_read_timeout(dur).map_err(ureq::Error::Io)?;
        let buf = self.buffers.input_append_buf();
        let mut s = &*self.stream;
        loop {
            match s.read(buf) {
                Ok(n) => {
                    self.buffers.input_appended(n);
                    return Ok(n > 0);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
                Err(e) => return Err(ureq::Error::Io(e)),
            }
        }
    }

    fn is_open(&mut self) -> bool {
        self.stream.peer_addr().is_ok()
    }
}

impl<In: Transport> Connector<In> for GuardedTcpConnector {
    type Out = Either<In, GuardedTcpTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if let Some(t) = chained {
            return Ok(Some(Either::A(t)));
        }
        let deadline = current_send_deadline(None);
        let mut last_err = None;
        for &addr in details.addrs.iter() {
            let rem = deadline.saturating_duration_since(Instant::now());
            let connect_timeout = match details.timeout.after {
                UreqDuration::Exact(d) => rem.min(d),
                UreqDuration::NotHappening => rem.min(Duration::from_secs(10)),
            };
            if connect_timeout.is_zero() {
                return Err(ureq::Error::Timeout(ureq::Timeout::Connect));
            }
            if !addr_allowed(&self.policy, addr) {
                return Err(ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "destination_blocked",
                )));
            }
            match TcpStream::connect_timeout(&addr, connect_timeout) {
                Ok(stream) => {
                    let peer = stream.peer_addr().map_err(ureq::Error::Io)?;
                    if !addr_allowed(&self.policy, peer) {
                        return Err(ureq::Error::Io(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "destination_blocked",
                        )));
                    }
                    let _ = stream.set_nodelay(true);
                    let stream = Arc::new(stream);
                    let shutdown = Arc::new(StreamShutdown(Arc::clone(&stream)));
                    let weak: std::sync::Weak<dyn ShutdownHandle> = Arc::downgrade(&shutdown) as _;
                    (details.register_shutdown)(weak)?;
                    let buffers = ReusableBuffers::checkout(
                        details.config.input_buffer_size(),
                        current_send_min_output_bytes().min(details.config.output_buffer_size()),
                    );
                    return Ok(Some(Either::B(GuardedTcpTransport {
                        stream,
                        buffers,
                        _shutdown: shutdown,
                    })));
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err
            .map(ureq::Error::Io)
            .unwrap_or(ureq::Error::ConnectionFailed))
    }
}

struct StageMarkConnector;

impl fmt::Debug for StageMarkConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StageMarkConnector").finish()
    }
}

impl<In: Transport> Connector<In> for StageMarkConnector {
    type Out = In;

    fn connect(
        &self,
        _details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if let Some(t) = chained {
            let gate = ACTIVE_SEND.with(|s| s.pre_wire_gate.borrow_mut().take());
            if let Some(gate_fn) = gate
                && let Err(reason) = gate_fn()
            {
                ACTIVE_SEND.with(|s| {
                    *s.pre_wire_abort_reason.borrow_mut() = Some(reason);
                });
                drop(t);
                return Err(ureq::Error::Io(std::io::Error::other(
                    "pre_wire_gate_aborted",
                )));
            }
            ACTIVE_SEND.with(|s| s.stage.set(STAGE_HTTP_DISPATCH));
            Ok(Some(t))
        } else {
            Ok(None)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportFault {
    DnsFailure,
    DestinationBlocked,
    ConnectTimeout,
    TlsFailure,
    InvalidHeader,
    UnsupportedMethod,
    PreDispatchIo,
    ResponseInterrupted,
    ResponseTooLarge,
    UnsupportedContentEncoding,
    ConnectionLost,
}

impl TransportFault {
    pub const fn is_pre_wire_network_outage(self) -> bool {
        matches!(
            self,
            Self::DnsFailure | Self::ConnectTimeout | Self::TlsFailure | Self::PreDispatchIo
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsFailure => "dns_failure",
            Self::DestinationBlocked => "destination_blocked",
            Self::ConnectTimeout => "connect_timeout",
            Self::TlsFailure => "tls_failure",
            Self::InvalidHeader => "invalid_header",
            Self::UnsupportedMethod => "unsupported_method",
            Self::PreDispatchIo => "pre_dispatch_io",
            Self::ResponseInterrupted => "response_interrupted",
            Self::ResponseTooLarge => "response_too_large",
            Self::UnsupportedContentEncoding => "unsupported_content_encoding",
            Self::ConnectionLost => "connection_lost",
        }
    }
}

impl fmt::Display for TransportFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone)]
pub struct StaticHeaderSecret {
    pub name: HeaderName,
    pub value: Zeroizing<String>,
}

impl fmt::Debug for StaticHeaderSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticHeaderSecret")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl StaticHeaderSecret {
    pub fn to_header(&self) -> Result<(HeaderName, HeaderValue), TransportFault> {
        let mut hv =
            HeaderValue::from_str(&self.value).map_err(|_| TransportFault::InvalidHeader)?;
        hv.set_sensitive(true);
        Ok((self.name.clone(), hv))
    }
}

pub struct HttpRequestSpec<'a> {
    pub method: &'a str,
    pub base_url: &'a str,
    pub resolved_path: &'a str,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Option<&'a [u8]>,
    pub static_auth: Option<&'a StaticHeaderSecret>,
    pub timeout_ms: u64,
}

impl fmt::Debug for HttpRequestSpec<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequestSpec")
            .field("method", &self.method)
            .field("body_bytes", &self.body.map_or(0, |b| b.len()))
            .field("authenticated", &self.static_auth.is_some())
            .finish()
    }
}

pub struct ObservedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub traffic_headers: TrafficResponseHeaders,
    pub body: Vec<u8>,
}

impl fmt::Debug for ObservedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

pub enum TransportResult {
    Response(ObservedResponse),
    PartialResponse {
        status: u16,
        traffic_headers: TrafficResponseHeaders,
        fault: TransportFault,
    },
    LocalAbort(TransportFault),
    Uncertain(TransportFault),
}

impl fmt::Debug for TransportResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Response(r) => f.debug_tuple("Response").field(r).finish(),
            Self::PartialResponse { status, fault, .. } => f
                .debug_struct("PartialResponse")
                .field("status", status)
                .field("fault", fault)
                .finish(),
            Self::LocalAbort(fault) => f.debug_tuple("LocalAbort").field(fault).finish(),
            Self::Uncertain(fault) => f.debug_tuple("Uncertain").field(fault).finish(),
        }
    }
}

pub fn shared_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
}

fn extract_traffic_headers(headers: &ureq::http::HeaderMap) -> TrafficResponseHeaders {
    let first_str = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    TrafficResponseHeaders {
        retry_after: first_str("retry-after"),
        ratelimit_remaining: first_str("x-ratelimit-remaining"),
        ratelimit_reset: first_str("x-ratelimit-reset"),
    }
}

fn extract_all_headers(headers: &ureq::http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_ascii_lowercase(), val.to_owned()))
        })
        .collect()
}

fn has_unsupported_content_encoding(headers: &ureq::http::HeaderMap) -> bool {
    headers.get_all(CONTENT_ENCODING).iter().any(|val| {
        let Ok(raw) = val.to_str() else {
            return true;
        };
        raw.split(',').any(|part| {
            let token = part.trim();
            !token.is_empty() && !token.eq_ignore_ascii_case("identity")
        })
    })
}

fn classify_ureq_fault(err: &ureq::Error, pre_dispatch: bool) -> TransportFault {
    match err {
        ureq::Error::HostNotFound => TransportFault::DnsFailure,
        ureq::Error::Timeout(_) => {
            if pre_dispatch {
                TransportFault::ConnectTimeout
            } else {
                TransportFault::ConnectionLost
            }
        }
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => TransportFault::TlsFailure,
        ureq::Error::LargeResponseHeader(_, _) => TransportFault::ResponseTooLarge,
        ureq::Error::BadUri(_) | ureq::Error::Http(_) => {
            if pre_dispatch {
                TransportFault::InvalidHeader
            } else {
                TransportFault::ConnectionLost
            }
        }
        ureq::Error::Io(io_err) => {
            if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                TransportFault::DestinationBlocked
            } else if io_err.get_ref().is_some_and(|e| e.is::<rustls::Error>()) {
                TransportFault::TlsFailure
            } else if pre_dispatch {
                TransportFault::PreDispatchIo
            } else {
                TransportFault::ConnectionLost
            }
        }
        _ => {
            if pre_dispatch {
                TransportFault::PreDispatchIo
            } else {
                TransportFault::ConnectionLost
            }
        }
    }
}

pub struct SharedHttpTransport {
    agent: ureq::Agent,
    default_timeout_ms: u64,
}

fn apply_request_options<B>(
    mut builder: ureq::RequestBuilder<B>,
    headers: &[(HeaderName, HeaderValue)],
    auth_header: Option<(HeaderName, HeaderValue)>,
    custom_timeout: Option<Duration>,
) -> ureq::RequestBuilder<B> {
    if let Some(timeout) = custom_timeout {
        builder = builder
            .config()
            .timeout_global(Some(timeout))
            .timeout_connect(Some(timeout.min(Duration::from_secs(10))))
            .timeout_send_request(Some(timeout))
            .timeout_recv_response(Some(timeout))
            .timeout_recv_body(Some(timeout))
            .build();
    }
    let mut has_connection = false;
    for (k, v) in headers {
        if k == CONNECTION {
            has_connection = true;
        }
        builder = builder.header(k.clone(), v.clone());
    }
    if !has_connection {
        builder = builder.header(CONNECTION, HeaderValue::from_static("close"));
    }
    if let Some((k, v)) = auth_header {
        builder = builder.header(k, v);
    }
    builder
}

impl SharedHttpTransport {
    pub fn new(policy: &DestinationPolicy, default_timeout_ms: u64) -> Self {
        let default_timeout_ms = default_timeout_ms.max(100);
        let timeout = Duration::from_millis(default_timeout_ms);
        let provider = shared_crypto_provider();
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::WebPki)
            .unversioned_rustls_crypto_provider(provider)
            .build();

        let config = Config::builder()
            .https_only(matches!(policy, DestinationPolicy::DirectPublicHttps))
            .http_status_as_error(false)
            .accept_encoding("identity")
            .proxy(None)
            .max_redirects(0)
            .max_response_header_size(MAX_RESPONSE_HEADER_BYTES)
            .input_buffer_size(TRANSPORT_INPUT_BUFFER_BYTES)
            .output_buffer_size(TRANSPORT_OUTPUT_BUFFER_BYTES)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .tls_config(tls)
            .timeout_global(Some(timeout))
            .timeout_connect(Some(timeout.min(Duration::from_secs(10))))
            .timeout_send_request(Some(timeout))
            .timeout_recv_response(Some(timeout))
            .timeout_recv_body(Some(timeout))
            .build();

        let connector = GuardedTcpConnector {
            policy: policy.clone(),
        }
        .chain(RustlsConnector::default())
        .chain(StageMarkConnector);
        let resolver = GuardedResolver {
            policy: policy.clone(),
            fallback_deadline: None,
        };
        let agent = ureq::Agent::with_parts(config, connector, resolver);
        Self {
            agent,
            default_timeout_ms,
        }
    }

    pub fn execute_single_send(&self, req: &HttpRequestSpec<'_>) -> TransportResult {
        self.execute_single_send_gated(req, None).0
    }

    pub fn execute_single_send_gated(
        &self,
        req: &HttpRequestSpec<'_>,
        pre_wire_gate: Option<PreWireGateFn>,
    ) -> (TransportResult, Option<String>) {
        let mut uri_buf = Vec::with_capacity(req.base_url.len() + req.resolved_path.len());
        uri_buf.extend_from_slice(req.base_url.as_bytes());
        uri_buf.extend_from_slice(req.resolved_path.as_bytes());
        let wire_uri = match ureq::http::Uri::from_maybe_shared(Bytes::from(uri_buf)) {
            Ok(u) => u,
            Err(_) => {
                return (
                    TransportResult::LocalAbort(TransportFault::InvalidHeader),
                    None,
                );
            }
        };
        let auth_header = match req.static_auth {
            Some(sec) => match sec.to_header() {
                Ok(h) => Some(h),
                Err(fault) => return (TransportResult::LocalAbort(fault), None),
            },
            None => None,
        };
        let mut max_line_len = req
            .method
            .len()
            .saturating_add(wire_uri.path_and_query().map_or(1, |pq| pq.as_str().len()))
            .saturating_add(12);
        for (k, v) in &req.headers {
            max_line_len = max_line_len.max(
                k.as_str()
                    .len()
                    .saturating_add(v.as_bytes().len())
                    .saturating_add(4),
            );
        }
        if let Some((k, v)) = &auth_header {
            max_line_len = max_line_len.max(
                k.as_str()
                    .len()
                    .saturating_add(v.as_bytes().len())
                    .saturating_add(4),
            );
        }
        if max_line_len > MAX_REQUEST_LINE_BYTES {
            return (
                TransportResult::LocalAbort(TransportFault::InvalidHeader),
                None,
            );
        }
        let min_output_bytes = if max_line_len > TRANSPORT_INITIAL_OUTPUT_BYTES - 512 {
            TRANSPORT_OUTPUT_BUFFER_BYTES
        } else {
            TRANSPORT_INITIAL_OUTPUT_BYTES
        };

        let timeout_ms = req.timeout_ms.max(100);
        let timeout = Duration::from_millis(timeout_ms);
        let custom_timeout = (timeout_ms != self.default_timeout_ms).then_some(timeout);
        let scope =
            SendScopeGuard::enter(Instant::now() + timeout, min_output_bytes, pre_wire_gate);

        let result = match req.method {
            "GET" => apply_request_options(
                self.agent.get(wire_uri),
                &req.headers,
                auth_header,
                custom_timeout,
            )
            .call(),
            "HEAD" => apply_request_options(
                self.agent.head(wire_uri),
                &req.headers,
                auth_header,
                custom_timeout,
            )
            .call(),
            "POST" => {
                let r = apply_request_options(
                    self.agent.post(wire_uri),
                    &req.headers,
                    auth_header,
                    custom_timeout,
                );
                match req.body {
                    Some(body) => r.send(body),
                    None => r.send_empty(),
                }
            }
            "PUT" => {
                let r = apply_request_options(
                    self.agent.put(wire_uri),
                    &req.headers,
                    auth_header,
                    custom_timeout,
                );
                match req.body {
                    Some(body) => r.send(body),
                    None => r.send_empty(),
                }
            }
            "PATCH" => {
                let r = apply_request_options(
                    self.agent.patch(wire_uri),
                    &req.headers,
                    auth_header,
                    custom_timeout,
                );
                match req.body {
                    Some(body) => r.send(body),
                    None => r.send_empty(),
                }
            }
            "DELETE" => {
                let r = apply_request_options(
                    self.agent.delete(wire_uri),
                    &req.headers,
                    auth_header,
                    custom_timeout,
                );
                if let Some(body) = req.body.filter(|b| !b.is_empty()) {
                    r.force_send_body().send(body)
                } else {
                    r.call()
                }
            }
            _ => {
                return (
                    TransportResult::LocalAbort(TransportFault::UnsupportedMethod),
                    None,
                );
            }
        };

        match result {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let headers = extract_all_headers(resp.headers());
                let traffic_headers = extract_traffic_headers(resp.headers());
                if has_unsupported_content_encoding(resp.headers()) {
                    return (
                        TransportResult::PartialResponse {
                            status,
                            traffic_headers,
                            fault: TransportFault::UnsupportedContentEncoding,
                        },
                        None,
                    );
                }
                let hint = resp
                    .headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    .map_or(0, |n| n.min(64 * 1024));
                let mut body = Vec::with_capacity(hint);
                let mut reader = resp
                    .into_body()
                    .into_reader()
                    .take((MAX_RESPONSE_BODY_BYTES + 1) as u64);
                let tr = match reader.read_to_end(&mut body) {
                    Ok(_) if body.len() > MAX_RESPONSE_BODY_BYTES => {
                        TransportResult::PartialResponse {
                            status,
                            traffic_headers,
                            fault: TransportFault::ResponseTooLarge,
                        }
                    }
                    Ok(_) => TransportResult::Response(ObservedResponse {
                        status,
                        headers,
                        traffic_headers,
                        body,
                    }),
                    Err(_) => TransportResult::PartialResponse {
                        status,
                        traffic_headers,
                        fault: TransportFault::ResponseInterrupted,
                    },
                };
                (tr, None)
            }
            Err(err) => {
                let pre_dispatch = scope.stage() == STAGE_PRE_HTTP;
                if pre_dispatch && let Some(reason) = scope.take_pre_wire_abort_reason() {
                    return (
                        TransportResult::LocalAbort(TransportFault::PreDispatchIo),
                        Some(reason),
                    );
                }
                let fault = classify_ureq_fault(&err, pre_dispatch);
                if pre_dispatch {
                    (TransportResult::LocalAbort(fault), None)
                } else {
                    (TransportResult::Uncertain(fault), None)
                }
            }
        }
    }
}

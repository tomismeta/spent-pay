#![forbid(unsafe_code)]

use crate::config::{
    ConfigError, KeygenError, LoadedSigner, MAX_REASON_BYTES, TargetConfig,
    generate_signing_key_file, load_signer, load_static_credential, read_target_config_from_dir,
    resolve_call_request, validate_static_credential_file, validate_work_key,
};
use crate::daemon::{ReadyNotifier, TargetDaemon, inspect_custody_mode, verify_approval_custody};
use crate::ipc::{
    AdminListScope, AdminRequest, AgentListScope, AgentRequest, ClientCallError,
    DEFAULT_IPC_TIMEOUT_SECS, DEFAULT_WAIT_SECS, IpcCallKind, IpcResponse, MAX_LIST_LIMIT,
    MAX_PROTOCOL_FRAME_BYTES, MAX_WAIT_SECS, MIN_LIST_LIMIT, NextAction, send_ipc_request,
};
use crate::os::{
    StopSignals, canonicalize_root_and_check_sockets, euid, harden_process, now_unix_secs,
    open_dir_nofollow, signal_name, write_stderr_event_nonblocking,
};
use crate::rail::crypto::{
    asset_display_spec, format_atomic_display, parse_atomic_amount, to_eip55,
};
use crate::rail::{
    ParseChallengeParams, inspect_unverified_402_challenges, parse_challenge,
    validate_challenge_timing,
};
use crate::service::{
    DEFAULT_SYSTEMD_WITNESS_DIR, render_launchd_plist, render_systemd_unit,
    render_systemd_user_unit,
};
use crate::storage::AuthorityStore;
use crate::transport::{HttpRequestSpec, SharedHttpTransport, TransportResult};
use serde_json::json;
use std::env;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use ureq::http::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue};

fn emit_json(resp: &IpcResponse) -> u8 {
    println!("{}", serde_json::to_string(resp).unwrap_or_default());
    resp.exit_code
}

fn emit_local_error(code: &str, message: impl Into<String>) -> u8 {
    emit_json(&IpcResponse::local_error(code, message))
}

fn emit_config_error(err: ConfigError) -> u8 {
    emit_json(&IpcResponse::local_error_with_data(
        "config_error",
        err.message,
        Some(json!({ "field": err.field, "reason": err.reason })),
    ))
}

fn sanitize_option_label(opt: &str) -> String {
    let head = opt.split('=').next().unwrap_or(opt);
    head.chars().take(48).collect()
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParsedInvocation {
    Help(Option<String>),
    Version,
    Command {
        root: Option<PathBuf>,
        cmd: String,
        args: Vec<String>,
    },
}

fn is_value_taking_flag(s: &str) -> bool {
    matches!(
        s,
        "--work-key"
            | "--wait"
            | "--json"
            | "--max-amount"
            | "--route"
            | "--since"
            | "--limit"
            | "--cursor"
            | "--reason"
            | "--execution-id"
            | "--approval-ref"
            | "--label"
            | "--anchor-dir"
            | "--out"
    )
}

pub fn parse_top_level(args: &[String]) -> Result<ParsedInvocation, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return Ok(ParsedInvocation::Help(None));
    }
    if args[0] == "help" {
        if args.len() > 2 {
            return Err("usage: spent-pay help [command]".into());
        }
        return Ok(ParsedInvocation::Help(args.get(1).cloned()));
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        if args.len() > 1 {
            return Err("version takes no extra arguments".into());
        }
        return Ok(ParsedInvocation::Version);
    }

    let mut root: Option<PathBuf> = None;
    let mut cmd: Option<String> = None;
    let mut cmd_args: Vec<String> = Vec::new();
    let mut i = 0;
    let mut prev_was_value_flag = false;
    let mut after_double_dash = false;

    while i < args.len() {
        let a = args[i].as_str();
        if cmd.is_some() && !after_double_dash && !prev_was_value_flag && a == "--" {
            after_double_dash = true;
            cmd_args.push(a.to_owned());
            i += 1;
            continue;
        }
        if !after_double_dash && !prev_was_value_flag && a == "--root" {
            if root.is_some() {
                return Err("duplicate --root flag".into());
            }
            let Some(val) = args.get(i + 1) else {
                return Err("--root requires a directory path".into());
            };
            if val.is_empty() || val.starts_with('-') {
                return Err("--root requires a directory path".into());
            }
            root = Some(PathBuf::from(val));
            i += 2;
            continue;
        }
        if !after_double_dash
            && !prev_was_value_flag
            && let Some(val) = a.strip_prefix("--root=")
        {
            if root.is_some() {
                return Err("duplicate --root flag".into());
            }
            if val.is_empty() {
                return Err("--root requires a directory path".into());
            }
            root = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if cmd.is_none() {
            if a.starts_with('-') {
                return Err(format!(
                    "unknown global option '{}'",
                    sanitize_option_label(a)
                ));
            }
            cmd = Some(a.to_owned());
            i += 1;
            continue;
        }
        prev_was_value_flag = !after_double_dash && !prev_was_value_flag && is_value_taking_flag(a);
        cmd_args.push(a.to_owned());
        i += 1;
    }

    let Some(cmd) = cmd else {
        return Err("missing command; run `spent-pay --help`".into());
    };
    let mut help_requested = false;
    let mut skip_next = false;
    for a in &cmd_args {
        if a == "--" {
            break;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "-h" || a == "--help" {
            help_requested = true;
            break;
        }
        if is_value_taking_flag(a) {
            skip_next = true;
        }
    }
    if help_requested {
        return Ok(ParsedInvocation::Help(Some(cmd)));
    }
    Ok(ParsedInvocation::Command {
        root,
        cmd,
        args: cmd_args,
    })
}

pub fn run_cli(args: &[String]) -> u8 {
    let parsed = match parse_top_level(args) {
        Ok(p) => p,
        Err(msg) => return emit_local_error("invalid_arguments", msg),
    };

    match parsed {
        ParsedInvocation::Help(sub) => match sub.as_deref() {
            None => {
                print_help();
                0
            }
            Some(name) => match command_help(name) {
                Some(text) => {
                    print!("{text}");
                    0
                }
                None => emit_local_error(
                    "unknown_command",
                    format!("unknown command '{name}'; run `spent-pay --help`"),
                ),
            },
        },
        ParsedInvocation::Version => {
            println!("spent-pay {}", crate::VERSION);
            0
        }
        ParsedInvocation::Command { root, cmd, args } => {
            if command_help(&cmd).is_none() {
                return emit_local_error(
                    "unknown_command",
                    format!("unknown command '{cmd}'; run `spent-pay --help`"),
                );
            }
            if cmd == "keygen" {
                if root.is_some() {
                    return emit_local_error(
                        "invalid_arguments",
                        "--root is not used with 'keygen'; pass --out <path>",
                    );
                }
                return cmd_keygen(&args);
            }
            let root_path = match resolve_root(root) {
                Ok(p) => p,
                Err(msg) => return emit_local_error("missing_root", msg),
            };
            match cmd.as_str() {
                "init" => {
                    if let Err(e) = expect_no_args(&args, "init") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_init(&root_path)
                }
                "check" => {
                    if let Err(e) = expect_no_args(&args, "check") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_check(&root_path)
                }
                "preview" => cmd_preview(&root_path, &args),
                "run" => {
                    if let Err(e) = expect_no_args(&args, "run") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_run(&root_path)
                }
                "service" => cmd_service(&root_path, &args),
                "health" => {
                    if let Err(e) = expect_no_args(&args, "health") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_admin_request(
                        &root_path,
                        AdminRequest::Health,
                        IpcCallKind::ReadOnly,
                        DEFAULT_IPC_TIMEOUT_SECS,
                    )
                }
                "pause" => cmd_pause(&root_path, &args),
                "resume" => {
                    if let Err(e) = expect_no_args(&args, "resume") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_admin_request(
                        &root_path,
                        AdminRequest::Resume,
                        IpcCallKind::AdminStateChange,
                        DEFAULT_IPC_TIMEOUT_SECS,
                    )
                }
                "resolve" => cmd_resolve(&root_path, &args),
                "approve" => cmd_approve(&root_path, &args),
                "deny" => cmd_deny(&root_path, &args),
                "capabilities" => {
                    if let Err(e) = expect_no_args(&args, "capabilities") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_agent_request(
                        &root_path,
                        AgentRequest::Capabilities,
                        IpcCallKind::ReadOnly,
                        DEFAULT_IPC_TIMEOUT_SECS,
                    )
                }
                "call" => cmd_call(&root_path, &args),
                "withdraw" => cmd_withdraw(&root_path, &args),
                "inspect" => cmd_inspect(&root_path, &args),
                "list" => cmd_list(&root_path, &args),
                _ => unreachable!(),
            }
        }
    }
}

fn expect_no_args(args: &[String], cmd: &str) -> Result<(), String> {
    if let Some(first) = args.first() {
        if first.starts_with('-') {
            return Err(format!(
                "unknown option '{}' for '{cmd}'",
                sanitize_option_label(first)
            ));
        }
        return Err(format!("unexpected argument for '{cmd}'"));
    }
    Ok(())
}

fn resolve_root(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Some(v) = env::var_os("SPENT_PAY_ROOT").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(v));
    }
    Err("missing --root <dir> (or SPENT_PAY_ROOT environment variable)".into())
}

fn read_stdin_bounded() -> Result<String, String> {
    let mut buf = Vec::new();
    io::stdin()
        .take((MAX_PROTOCOL_FRAME_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading --stdin: {e}"))?;
    if buf.len() > MAX_PROTOCOL_FRAME_BYTES {
        return Err(format!(
            "--stdin payload exceeds {MAX_PROTOCOL_FRAME_BYTES} bytes"
        ));
    }
    String::from_utf8(buf).map_err(|_| "--stdin payload must be valid UTF-8".to_owned())
}

fn parse_wait_secs(raw: &str) -> Result<u64, String> {
    let v: u64 = raw
        .parse()
        .map_err(|_| format!("invalid --wait value '{raw}'"))?;
    if v > MAX_WAIT_SECS {
        return Err(format!("--wait {v} exceeds maximum {MAX_WAIT_SECS}"));
    }
    Ok(v)
}

fn emit_client_error(err: ClientCallError) -> u8 {
    match err {
        ClientCallError::DaemonUnavailable(m) => emit_json(&IpcResponse::deferred(
            "daemon_unavailable",
            NextAction::RetrySameRequest,
            Some(1),
            m,
            None,
        )),
        ClientCallError::PermissionDenied(m) => {
            emit_json(&IpcResponse::refused("permission_denied", m, None))
        }
        ClientCallError::InvalidAuthorityPath(m) => {
            emit_json(&IpcResponse::refused("invalid_authority_path", m, None))
        }
        ClientCallError::PreSubmission(m) => emit_local_error("invalid_input", m),
        ClientCallError::ProtocolError(m) => {
            emit_json(&IpcResponse::refused("protocol_mismatch", m, None))
        }
        ClientCallError::AdminReplyLost(m) => {
            emit_json(&IpcResponse::uncertain("admin_reply_lost", m, None))
        }
        ClientCallError::PostSubmissionUncertain(m) => emit_json(&IpcResponse::uncertain(
            "uncertain_after_submission",
            m,
            None,
        )),
    }
}

fn cmd_agent_request(root: &Path, req: AgentRequest, kind: IpcCallKind, timeout_secs: u64) -> u8 {
    let canon = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => {
            return emit_json(&IpcResponse::refused(
                "invalid_authority_path",
                e.to_string(),
                None,
            ));
        }
    };
    match send_ipc_request(
        &canon.agent_socket,
        &req,
        MAX_PROTOCOL_FRAME_BYTES,
        Duration::from_secs(timeout_secs.max(5)),
        kind,
    ) {
        Ok(resp) => emit_json(&resp),
        Err(e) => emit_client_error(e),
    }
}

fn cmd_admin_request(root: &Path, req: AdminRequest, kind: IpcCallKind, timeout_secs: u64) -> u8 {
    let canon = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => {
            return emit_json(&IpcResponse::refused(
                "invalid_authority_path",
                e.to_string(),
                None,
            ));
        }
    };
    match send_ipc_request(
        &canon.admin_socket,
        &req,
        MAX_PROTOCOL_FRAME_BYTES,
        Duration::from_secs(timeout_secs.max(5)),
        kind,
    ) {
        Ok(resp) => emit_json(&resp),
        Err(e) => emit_client_error(e),
    }
}

fn optional_anchor_dir() -> Option<PathBuf> {
    env::var_os("SPENT_PAY_ANCHOR_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn funding_manifest_json(cfg: &TargetConfig, signer: &LoadedSigner) -> serde_json::Value {
    let spec = asset_display_spec(cfg.authority.rail, &cfg.authority.asset);
    let key_source = if cfg.authority.systemd_credential.is_some() {
        "systemd_credential"
    } else {
        "signing_key_file"
    };
    json!({
        "payer_address": signer.payer_eip55,
        "chain": cfg.authority.chain,
        "chain_id": cfg.authority.chain_id,
        "asset": cfg.authority.asset,
        "asset_symbol": spec.symbol,
        "asset_decimals": spec.decimals,
        "key_source": key_source,
        "sum_limit_atomic": cfg.allowance.max_sum_atomic.map(|v| v.to_string()),
        "sum_limit_display": cfg
            .allowance
            .max_sum_atomic
            .map(|v| format_atomic_display(v, spec)),
        "admissions_limit": cfg.allowance.max_admissions,
        "note": "fund payer_address on this exact chain and asset with a small spending balance only; keep an independent offline backup of the signing key",
    })
}

fn cmd_init(root: &Path) -> u8 {
    if let Err(e) = harden_process() {
        return emit_local_error("invalid_input", format!("process hardening failed: {e}"));
    }
    let canon = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_input", e.to_string()),
    };
    let root_dir = match open_dir_nofollow(&canon.path) {
        Ok(d) => d,
        Err(e) => return emit_local_error("invalid_input", format!("open root: {e}")),
    };
    let cfg = match read_target_config_from_dir(&root_dir) {
        Ok(c) => c,
        Err(e) => return emit_config_error(e),
    };
    let anchor = optional_anchor_dir();
    if let Err(e) = verify_approval_custody(&canon.path, &cfg, anchor.as_deref()) {
        return emit_config_error(e);
    }
    let signer = match load_signer(&root_dir, &cfg) {
        Ok(s) => s,
        Err(m) => return emit_local_error("invalid_input", m),
    };
    if let Err(m) = load_static_credential(&root_dir, &cfg, &signer) {
        return emit_local_error("invalid_input", m);
    }
    let pd = match cfg.policy_digest() {
        Ok(d) => d,
        Err(m) => return emit_local_error("invalid_input", m),
    };
    match AuthorityStore::init(&canon.path, &cfg, &signer, &pd, anchor.as_deref()) {
        Ok(store) => {
            let auth = store.load_authority().ok();
            emit_json(&IpcResponse::ok(json!({
                "initialized": true,
                "authority_uuid": auth.map(|a| a.authority_uuid),
                "origin": cfg.authority.origin,
                "rail": cfg.authority.rail.as_str(),
                "chain": cfg.authority.chain,
                "asset": cfg.authority.asset,
                "payer_address": signer.payer_eip55,
                "funding": funding_manifest_json(&cfg, &signer),
            })))
        }
        Err(m) => emit_local_error("init_failed", m),
    }
}

fn cmd_check(root: &Path) -> u8 {
    if let Err(e) = harden_process() {
        return emit_local_error("invalid_input", format!("process hardening failed: {e}"));
    }
    let canon = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_input", e.to_string()),
    };
    let root_dir = match open_dir_nofollow(&canon.path) {
        Ok(d) => d,
        Err(e) => return emit_local_error("invalid_input", format!("open root: {e}")),
    };
    let cfg = match read_target_config_from_dir(&root_dir) {
        Ok(c) => c,
        Err(e) => return emit_config_error(e),
    };
    let anchor = optional_anchor_dir();
    if let Err(e) = verify_approval_custody(&canon.path, &cfg, anchor.as_deref()) {
        return emit_config_error(e);
    }
    let (signer_opt, key_status) = if let Some(ref sc) = cfg.authority.systemd_credential {
        if std::env::var_os("CREDENTIALS_DIRECTORY").is_none() {
            let note = if cfg.authority.credential_file.is_some() {
                "CREDENTIALS_DIRECTORY is not set in this shell; daemon loads it under systemd (credential_file key-equality check deferred until service start)."
            } else {
                "CREDENTIALS_DIRECTORY is not set in this shell; daemon loads it under systemd."
            };
            (
                None,
                json!({
                    "present": false,
                    "source": "systemd_credential",
                    "name": sc,
                    "status": "unavailable_outside_service",
                    "note": note
                }),
            )
        } else {
            let s = match load_signer(&root_dir, &cfg) {
                Ok(s) => s,
                Err(m) => return emit_local_error("invalid_input", m),
            };
            (
                Some(s),
                json!({ "present": true, "source": "systemd_credential", "name": sc }),
            )
        }
    } else {
        let s = match load_signer(&root_dir, &cfg) {
            Ok(s) => s,
            Err(m) => return emit_local_error("invalid_input", m),
        };
        (
            Some(s),
            json!({ "present": true, "source": "signing_key_file" }),
        )
    };
    if let Err(m) = validate_static_credential_file(&root_dir, &cfg, signer_opt.as_ref()) {
        return emit_local_error("invalid_input", m);
    }
    let custody = inspect_custody_mode(
        &canon.path,
        cfg.authority.operator_uid,
        cfg.authority.signing_key_file.as_deref(),
        cfg.authority.credential_file.as_deref(),
    );
    let custody_valid = if custody.mode.is_isolated_multi_account() {
        custody.duplicate_fence && custody.credential_custody
    } else {
        custody.duplicate_fence
    };
    let data = json!({
        "valid": custody_valid,
        "canonical_root": canon.path.display().to_string(),
        "controller_uid": euid(),
        "origin": cfg.authority.origin,
        "rail": cfg.authority.rail.as_str(),
        "chain": cfg.authority.chain,
        "asset": cfg.authority.asset,
        "signing_key": key_status,
        "payer_address": signer_opt.as_ref().map(|s| s.payer_eip55.as_str()),
        "funding": signer_opt.as_ref().map(|s| funding_manifest_json(&cfg, s)),
        "routes": cfg.routes.keys().collect::<Vec<_>>(),
        "custody": {
            "isolation_mode": custody.isolation_mode,
            "duplicate_fence": custody.duplicate_fence,
            "credential_custody": custody.credential_custody,
            "operator_separation": custody.operator_separation,
            "notes": custody.notes,
        }
    });
    if custody_valid {
        emit_json(&IpcResponse::ok(data))
    } else {
        emit_json(&IpcResponse::local_error_with_data(
            "invalid_root",
            "target root fails custody checks; tighten directory/file/socket permissions for controller-owned 0700 or multi-account 0710/0711 custody",
            Some(data),
        ))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedPreviewArgs {
    pub route: String,
    pub json_arg: Option<String>,
    pub use_stdin: bool,
    pub probe: bool,
}

pub fn parse_preview_args(args: &[String]) -> Result<ParsedPreviewArgs, String> {
    let mut route_name: Option<String> = None;
    let mut json_arg: Option<String> = None;
    let mut use_stdin = false;
    let mut probe = false;
    let mut after_dd = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if !after_dd && a == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            match a {
                "--json" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--json requires a value".into());
                    };
                    if json_arg.is_some() {
                        return Err("duplicate --json".into());
                    }
                    json_arg = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--stdin" => {
                    use_stdin = true;
                    i += 1;
                    continue;
                }
                "--probe" => {
                    probe = true;
                    i += 1;
                    continue;
                }
                opt if opt.starts_with('-') => {
                    return Err(format!(
                        "unknown option '{}' for 'preview'",
                        sanitize_option_label(opt)
                    ));
                }
                _ => {}
            }
        }
        if route_name.is_some() {
            return Err("unexpected argument for preview".into());
        }
        route_name = Some(a.to_owned());
        i += 1;
    }
    let Some(route) = route_name else {
        return Err("preview requires <route>".into());
    };
    if json_arg.is_some() && use_stdin {
        return Err("--json and --stdin are mutually exclusive".into());
    }
    Ok(ParsedPreviewArgs {
        route,
        json_arg,
        use_stdin,
        probe,
    })
}

fn cmd_preview(root: &Path, args: &[String]) -> u8 {
    let parsed = match parse_preview_args(args) {
        Ok(p) => p,
        Err(e) => return emit_local_error("invalid_arguments", e),
    };
    let params_json = if parsed.use_stdin {
        match read_stdin_bounded() {
            Ok(s) => s,
            Err(m) => return emit_local_error("invalid_input", m),
        }
    } else {
        parsed.json_arg.unwrap_or_else(|| "{}".to_owned())
    };
    let canon = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_input", e.to_string()),
    };
    let root_dir = match open_dir_nofollow(&canon.path) {
        Ok(d) => d,
        Err(e) => return emit_local_error("invalid_input", e.to_string()),
    };
    let cfg = match read_target_config_from_dir(&root_dir) {
        Ok(c) => c,
        Err(e) => return emit_config_error(e),
    };
    let Some(route) = cfg.routes.get(&parsed.route) else {
        return emit_local_error("invalid_input", format!("unknown route '{}'", parsed.route));
    };
    let spec = asset_display_spec(cfg.authority.rail, &cfg.authority.asset);
    let resolved = match resolve_call_request(route, &params_json, euid()) {
        Ok(r) => r,
        Err(m) => return emit_local_error("invalid_input", m),
    };
    let mut base_data = json!({
        "dry_run": true,
        "route": resolved.route_name,
        "method": resolved.method,
        "url": format!("{}{}", cfg.authority.origin, resolved.resolved_path),
        "params_digest": resolved.params_digest,
        "asset": cfg.authority.asset,
        "asset_symbol": spec.symbol,
        "asset_decimals": spec.decimals,
        "max_amount": route.max_amount.to_string(),
        "max_amount_display": format_atomic_display(route.max_amount, spec),
        "approval_above": route.approval.as_ref().map(|a| a.above_atomic.to_string()),
        "approval_above_display": route
            .approval
            .as_ref()
            .map(|a| format_atomic_display(a.above_atomic, spec)),
        "recipients": route.recipients,
    });
    if !parsed.probe {
        return emit_json(&IpcResponse::ok(base_data));
    }
    if route.method != "GET" && !route.unpaid_challenge_safe {
        return emit_local_error(
            "invalid_input",
            "preview --probe requires GET or unpaid_challenge_safe = true",
        );
    }
    if cfg.authority.credential_file.is_some() {
        return emit_local_error(
            "invalid_input",
            "preview --probe is refused when authority.credential_file is configured",
        );
    }
    if let Err(e) = harden_process() {
        return emit_local_error("invalid_input", format!("process hardening failed: {e}"));
    }
    let policy = match cfg.merchant_destination_policy() {
        Ok(p) => p,
        Err(m) => return emit_local_error("invalid_input", m),
    };
    let mut headers = vec![
        (ACCEPT, HeaderValue::from_static("application/json")),
        (
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static("spent-pay/0.1"),
        ),
    ];
    if resolved.raw_body.is_some() {
        headers.push((CONTENT_TYPE, HeaderValue::from_static("application/json")));
    }
    if let Some((ref k, ref v)) = resolved.idempotency_header {
        let Ok(hn) = HeaderName::from_bytes(k.as_bytes()) else {
            return emit_local_error("invalid_input", format!("invalid header name '{k}'"));
        };
        let Ok(hv) = HeaderValue::from_str(v) else {
            return emit_local_error("invalid_input", format!("invalid header value for '{k}'"));
        };
        headers.push((hn, hv));
    }
    let transport = SharedHttpTransport::new(&policy, cfg.authority.limits.request_timeout_ms);
    let req_spec = HttpRequestSpec {
        method: &resolved.method,
        base_url: &cfg.authority.origin,
        resolved_path: &resolved.resolved_path,
        headers,
        body: resolved.raw_body.as_deref(),
        static_auth: None,
        timeout_ms: cfg.authority.limits.request_timeout_ms,
    };
    match transport.execute_single_send(&req_spec) {
        TransportResult::Response(resp) => {
            if resp.status == 402 {
                let params = ParseChallengeParams {
                    rail: cfg.authority.rail,
                    chain: &cfg.authority.chain,
                    chain_id: cfg.authority.chain_id,
                    asset: cfg.authority.asset_bytes,
                    recipients: &route.recipient_bytes,
                    eip712_name: &cfg.authority.eip712_name,
                    eip712_version: &cfg.authority.eip712_version,
                    allow_sender_fee: cfg.authority.allow_sender_fee,
                    tempo_gas_limit: cfg.authority.tempo_gas_limit,
                    tempo_max_fee_per_gas: cfg.authority.tempo_max_fee_per_gas,
                };
                match parse_challenge(&resp.headers, &params) {
                    Ok(quote) => {
                        let now_u64 = now_unix_secs().max(0) as u64;
                        if let Err(e) =
                            validate_challenge_timing(&quote, now_u64, route.max_auth_ttl_secs)
                        {
                            base_data["probe"] = json!({
                                "http_status": 402,
                                "matched": false,
                                "unverified_challenges": inspect_unverified_402_challenges(&resp.headers),
                            });
                            return emit_json(&IpcResponse::refused(
                                e.code,
                                e.message,
                                Some(base_data),
                            ));
                        }
                        let total_cost = quote.amount.saturating_add(quote.fee_bound);
                        let within_max_amount = total_cost <= route.max_amount;
                        let within_sum_limit = cfg
                            .allowance
                            .max_sum_atomic
                            .is_none_or(|lim| total_cost <= lim);
                        let would_require_approval = route
                            .approval
                            .as_ref()
                            .is_some_and(|a| a.above_atomic == 0 || total_cost > a.above_atomic);
                        base_data["probe"] = json!({
                            "http_status": 402,
                            "matched": true,
                            "rail": quote.rail.as_str(),
                            "chain": quote.chain,
                            "asset": to_eip55(quote.asset),
                            "asset_symbol": spec.symbol,
                            "asset_decimals": spec.decimals,
                            "recipient": to_eip55(quote.recipient),
                            "quoted_amount": quote.amount.to_string(),
                            "quoted_amount_display": format_atomic_display(quote.amount, spec),
                            "fee_payer": quote.fee_payer,
                            "fee_bound": quote.fee_bound.to_string(),
                            "fee_bound_display": format_atomic_display(quote.fee_bound, spec),
                            "total_cost": total_cost.to_string(),
                            "total_cost_display": format_atomic_display(total_cost, spec),
                            "realm": quote.realm,
                            "within_max_amount": within_max_amount,
                            "within_sum_limit": within_sum_limit,
                            "would_require_approval": would_require_approval,
                        });
                        if !within_max_amount {
                            return emit_json(&IpcResponse::refused(
                                "price_limit_exceeded",
                                format!(
                                    "quoted total {} exceeds route max_amount {}",
                                    format_atomic_display(total_cost, spec),
                                    format_atomic_display(route.max_amount, spec)
                                ),
                                Some(base_data),
                            ));
                        }
                        if !within_sum_limit {
                            return emit_json(&IpcResponse::refused(
                                "sum_limit_exceeded",
                                format!(
                                    "quoted total {} exceeds authority allowance.sum limit",
                                    format_atomic_display(total_cost, spec)
                                ),
                                Some(base_data),
                            ));
                        }
                        emit_json(&IpcResponse::ok(base_data))
                    }
                    Err(e) => {
                        base_data["probe"] = json!({
                            "http_status": 402,
                            "matched": false,
                            "unverified_challenges": inspect_unverified_402_challenges(&resp.headers),
                        });
                        emit_json(&IpcResponse::refused(e.code, e.message, Some(base_data)))
                    }
                }
            } else if resp.status == 429 || matches!(resp.status, 502..=504) {
                base_data["probe"] = json!({
                    "http_status": resp.status,
                    "matched": false,
                });
                emit_json(&IpcResponse::deferred(
                    "traffic_restricted",
                    NextAction::RetrySameRequest,
                    Some(5),
                    format!("preview --probe received HTTP {}", resp.status),
                    Some(base_data),
                ))
            } else {
                base_data["probe"] = json!({
                    "http_status": resp.status,
                    "matched": false,
                });
                emit_json(&IpcResponse::refused(
                    "challenge_invalid",
                    format!(
                        "preview --probe received HTTP {} instead of 402 payment challenge",
                        resp.status
                    ),
                    Some(base_data),
                ))
            }
        }
        TransportResult::LocalAbort(fault) => emit_json(&IpcResponse::deferred(
            "daemon_unavailable",
            NextAction::RetrySameRequest,
            Some(2),
            format!("preview --probe aborted pre-dispatch: {fault}"),
            Some(base_data),
        )),
        TransportResult::PartialResponse { status, fault, .. } => {
            base_data["probe"] = json!({
                "http_status": status,
                "matched": false,
            });
            emit_json(&IpcResponse::deferred(
                "daemon_unavailable",
                NextAction::RetrySameRequest,
                Some(2),
                format!("preview --probe interrupted after HTTP {status}: {fault}"),
                Some(base_data),
            ))
        }
        TransportResult::Uncertain(fault) => emit_json(&IpcResponse::deferred(
            "daemon_unavailable",
            NextAction::RetrySameRequest,
            Some(2),
            format!("preview --probe transport error: {fault}"),
            Some(base_data),
        )),
    }
}

fn cmd_run(root: &Path) -> u8 {
    if let Err(e) = harden_process() {
        return emit_local_error("invalid_input", format!("process hardening failed: {e}"));
    }
    let canon = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_input", e.to_string()),
    };
    let notifier = match ReadyNotifier::from_env() {
        Ok(n) => n,
        Err(m) => return emit_local_error("invalid_input", m),
    };
    let signals = match StopSignals::block_for_run() {
        Ok(s) => s,
        Err(e) => return emit_local_error("invalid_input", format!("signal setup failed: {e}")),
    };
    let anchor = optional_anchor_dir();
    let daemon = match TargetDaemon::open(canon, anchor.as_deref()) {
        Ok(d) => d,
        Err(m) => {
            write_stderr_event_nonblocking(&format!("spent-pay event=startup_failed error={m}\n"));
            return emit_json(&IpcResponse::uncertain("continuity_failed", m, None));
        }
    };
    let d_sig = Arc::clone(&daemon);
    let _ = thread::Builder::new()
        .name("spent-pay-sigwait".into())
        .spawn(move || {
            if let Ok(sig) = signals.wait() {
                d_sig.begin_shutdown_with_signal(signal_name(sig));
            }
        });
    match daemon.serve_with_notifier(notifier) {
        Ok(()) => 0,
        Err(m) => {
            write_stderr_event_nonblocking(&format!("spent-pay event=serve_error error={m}\n"));
            1
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParsedService {
    Systemd { anchor_dir: Option<PathBuf> },
    SystemdUser,
    Launchd { label: String },
}

pub fn parse_service_args(args: &[String]) -> Result<ParsedService, String> {
    let mut systemd = false;
    let mut systemd_user = false;
    let mut launchd = false;
    let mut label: Option<String> = None;
    let mut anchor_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--systemd" => {
                if systemd {
                    return Err("duplicate --systemd".into());
                }
                systemd = true;
                i += 1;
            }
            "--systemd-user" => {
                if systemd_user {
                    return Err("duplicate --systemd-user".into());
                }
                systemd_user = true;
                i += 1;
            }
            "--launchd" => {
                if launchd {
                    return Err("duplicate --launchd".into());
                }
                launchd = true;
                i += 1;
            }
            "--label" => {
                if label.is_some() {
                    return Err("duplicate --label".into());
                }
                let Some(v) = args.get(i + 1) else {
                    return Err("--label requires a value".into());
                };
                if v.trim().is_empty() || v.len() > 128 || v.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return Err("--label must be 1..=128 printable bytes".into());
                }
                label = Some(v.clone());
                i += 2;
            }
            "--anchor-dir" => {
                if anchor_dir.is_some() {
                    return Err("duplicate --anchor-dir".into());
                }
                let Some(v) = args.get(i + 1) else {
                    return Err("--anchor-dir requires a directory path".into());
                };
                if v.is_empty() {
                    return Err("--anchor-dir requires a directory path".into());
                }
                anchor_dir = Some(PathBuf::from(v));
                i += 2;
            }
            a if a.starts_with('-') => {
                return Err(format!(
                    "unknown option '{}' for 'service'",
                    sanitize_option_label(a)
                ));
            }
            _ => {
                return Err("unexpected argument for 'service'".into());
            }
        }
    }
    match (systemd, systemd_user, launchd) {
        (true, false, false) => {
            if label.is_some() {
                return Err("--label is only valid with 'service --launchd'".into());
            }
            Ok(ParsedService::Systemd { anchor_dir })
        }
        (false, true, false) => {
            if label.is_some() {
                return Err("--label is only valid with 'service --launchd'".into());
            }
            if anchor_dir.is_some() {
                return Err("--anchor-dir is only valid with 'service --systemd'".into());
            }
            Ok(ParsedService::SystemdUser)
        }
        (false, false, true) => {
            if anchor_dir.is_some() {
                return Err("--anchor-dir is only valid with 'service --systemd'".into());
            }
            Ok(ParsedService::Launchd {
                label: label.unwrap_or_else(|| "com.spent-pay.authority".to_owned()),
            })
        }
        _ => Err("specify exactly one of --systemd, --systemd-user, or --launchd".into()),
    }
}

pub fn parse_keygen_args(args: &[String]) -> Result<PathBuf, String> {
    let mut out: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                if out.is_some() {
                    return Err("duplicate --out".into());
                }
                let Some(v) = args.get(i + 1) else {
                    return Err("--out requires a file path".into());
                };
                if v.is_empty() || v.starts_with('-') {
                    return Err("--out requires a file path".into());
                }
                out = Some(PathBuf::from(v));
                i += 2;
            }
            a if a.starts_with("--out=") => {
                if out.is_some() {
                    return Err("duplicate --out".into());
                }
                let v = &a["--out=".len()..];
                if v.is_empty() || v == "-" {
                    return Err("--out requires a file path".into());
                }
                out = Some(PathBuf::from(v));
                i += 1;
            }
            "--" => {
                return Err("unexpected argument for 'keygen'".into());
            }
            a if a.starts_with('-') => {
                return Err(format!(
                    "unknown option '{}' for 'keygen'",
                    sanitize_option_label(a)
                ));
            }
            _ => {
                return Err("unexpected argument for 'keygen'".into());
            }
        }
    }
    out.ok_or_else(|| "keygen requires --out <path>".into())
}

fn cmd_keygen(args: &[String]) -> u8 {
    let out_path = match parse_keygen_args(args) {
        Ok(p) => p,
        Err(m) => return emit_local_error("invalid_arguments", m),
    };
    match generate_signing_key_file(&out_path) {
        Ok(info) => emit_json(&IpcResponse::ok(json!({
            "path": info.path.display().to_string(),
            "mode": "0400",
            "payer_address": info.payer_address,
            "key_fingerprint": info.key_fingerprint,
            "backup_required": true,
            "note": "Back up this key offline before funding. Use a distinct key per authority root and fund only a small spending balance.",
        }))),
        Err(KeygenError::InvalidInput(m)) => emit_local_error("invalid_input", m),
        Err(KeygenError::Operational(m)) => emit_local_error("keygen_failed", m),
    }
}

fn cmd_service(root: &Path, args: &[String]) -> u8 {
    let parsed = match parse_service_args(args) {
        Ok(p) => p,
        Err(m) => return emit_local_error("invalid_arguments", m),
    };
    let canon = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_input", e.to_string()),
    };
    let bin = env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/spent-pay"));
    match parsed {
        ParsedService::Systemd { anchor_dir } => {
            let anchor = anchor_dir
                .as_deref()
                .unwrap_or_else(|| Path::new(DEFAULT_SYSTEMD_WITNESS_DIR));
            match render_systemd_unit(&bin, &canon.path, anchor) {
                Ok(text) => {
                    print!("{text}");
                    0
                }
                Err(m) => emit_local_error("invalid_input", m),
            }
        }
        ParsedService::SystemdUser => match render_systemd_user_unit(&bin, &canon.path) {
            Ok(text) => {
                print!("{text}");
                0
            }
            Err(m) => emit_local_error("invalid_input", m),
        },
        ParsedService::Launchd { label } => match render_launchd_plist(&label, &bin, &canon.path) {
            Ok(plist) => {
                print!("{plist}");
                0
            }
            Err(m) => emit_local_error("invalid_input", m),
        },
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedCall {
    pub route: String,
    pub work_key: String,
    pub json_arg: Option<String>,
    pub use_stdin: bool,
    pub max_amount: Option<String>,
    pub wait_secs: u64,
}

pub fn parse_call_args(args: &[String]) -> Result<ParsedCall, String> {
    let mut route: Option<String> = None;
    let mut work_key: Option<String> = None;
    let mut json_arg: Option<String> = None;
    let mut use_stdin = false;
    let mut max_amount: Option<String> = None;
    let mut wait_secs = DEFAULT_WAIT_SECS;
    let mut after_dd = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if !after_dd && a == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            match a {
                "--work-key" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--work-key requires a value".into());
                    };
                    if work_key.is_some() {
                        return Err("duplicate --work-key".into());
                    }
                    validate_work_key(v)?;
                    work_key = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--json" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--json requires a value".into());
                    };
                    json_arg = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--stdin" => {
                    use_stdin = true;
                    i += 1;
                    continue;
                }
                "--max-amount" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--max-amount requires an unsigned integer string".into());
                    };
                    let parsed = parse_atomic_amount(v)?;
                    if parsed == 0 {
                        return Err("--max-amount must be positive".into());
                    }
                    max_amount = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--wait" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--wait requires seconds".into());
                    };
                    wait_secs = parse_wait_secs(v)?;
                    i += 2;
                    continue;
                }
                opt if opt.starts_with('-') => {
                    return Err(format!(
                        "unknown option '{}' for 'call'",
                        sanitize_option_label(opt)
                    ));
                }
                _ => {}
            }
        }
        if route.is_some() {
            return Err("unexpected positional argument for 'call'".into());
        }
        route = Some(a.to_owned());
        i += 1;
    }
    let Some(route) = route else {
        return Err("call requires <route>".into());
    };
    let Some(work_key) = work_key else {
        return Err("call requires explicit --work-key <key>".into());
    };
    if json_arg.is_some() && use_stdin {
        return Err("--json and --stdin are mutually exclusive".into());
    }
    Ok(ParsedCall {
        route,
        work_key,
        json_arg,
        use_stdin,
        max_amount,
        wait_secs,
    })
}

fn cmd_call(root: &Path, args: &[String]) -> u8 {
    let ParsedCall {
        route,
        work_key,
        json_arg,
        use_stdin,
        max_amount,
        wait_secs,
    } = match parse_call_args(args) {
        Ok(v) => v,
        Err(m) => return emit_local_error("invalid_arguments", m),
    };
    let params_json = if use_stdin {
        match read_stdin_bounded() {
            Ok(s) => s,
            Err(m) => return emit_local_error("invalid_input", m),
        }
    } else {
        json_arg.unwrap_or_else(|| "{}".to_owned())
    };
    let timeout = wait_secs.saturating_add(DEFAULT_IPC_TIMEOUT_SECS);
    cmd_agent_request(
        root,
        AgentRequest::Call {
            route,
            work_key,
            params_json,
            max_amount,
            wait_secs,
        },
        IpcCallKind::WriteSubmission,
        timeout,
    )
}

pub fn parse_withdraw_args(args: &[String]) -> Result<(String, String), String> {
    let mut work_key: Option<String> = None;
    let mut approval_ref: Option<String> = None;
    let mut after_dd = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if !after_dd && a == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            match a {
                "--approval-ref" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--approval-ref requires a value".into());
                    };
                    approval_ref = Some(v.clone());
                    i += 2;
                    continue;
                }
                opt if opt.starts_with('-') => {
                    return Err(format!(
                        "unknown option '{}' for 'withdraw'",
                        sanitize_option_label(opt)
                    ));
                }
                _ => {}
            }
        }
        if work_key.is_some() {
            return Err("unexpected argument for 'withdraw'".into());
        }
        work_key = Some(a.to_owned());
        i += 1;
    }
    let Some(work_key) = work_key else {
        return Err("withdraw requires <work_key>".into());
    };
    let Some(approval_ref) = approval_ref else {
        return Err("withdraw requires --approval-ref <apr>".into());
    };
    Ok((work_key, approval_ref))
}

fn cmd_withdraw(root: &Path, args: &[String]) -> u8 {
    let (work_key, approval_ref) = match parse_withdraw_args(args) {
        Ok(v) => v,
        Err(m) => return emit_local_error("invalid_arguments", m),
    };
    cmd_agent_request(
        root,
        AgentRequest::Withdraw {
            work_key,
            approval_ref,
        },
        IpcCallKind::WriteSubmission,
        DEFAULT_IPC_TIMEOUT_SECS,
    )
}

pub fn parse_approve_args(args: &[String]) -> Result<(String, bool, u64), String> {
    let mut approval_ref: Option<String> = None;
    let mut confirm = false;
    let mut wait_secs = DEFAULT_WAIT_SECS;
    let mut after_dd = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if !after_dd && a == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            match a {
                "--confirm" => {
                    confirm = true;
                    i += 1;
                    continue;
                }
                "--wait" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--wait requires seconds".into());
                    };
                    wait_secs = parse_wait_secs(v)?;
                    i += 2;
                    continue;
                }
                opt if opt.starts_with('-') => {
                    return Err(format!(
                        "unknown option '{}' for 'approve'",
                        sanitize_option_label(opt)
                    ));
                }
                _ => {}
            }
        }
        if approval_ref.is_some() {
            return Err("unexpected argument for 'approve'".into());
        }
        approval_ref = Some(a.to_owned());
        i += 1;
    }
    let Some(approval_ref) = approval_ref else {
        return Err("approve requires <approval_ref>".into());
    };
    if !confirm {
        return Err("approve requires --confirm".into());
    }
    Ok((approval_ref, confirm, wait_secs))
}

fn cmd_approve(root: &Path, args: &[String]) -> u8 {
    let (approval_ref, confirm, wait_secs) = match parse_approve_args(args) {
        Ok(v) => v,
        Err(m) => return emit_local_error("invalid_arguments", m),
    };
    cmd_admin_request(
        root,
        AdminRequest::Approve {
            approval_ref,
            confirm,
            wait_secs,
        },
        IpcCallKind::AdminStateChange,
        wait_secs.saturating_add(DEFAULT_IPC_TIMEOUT_SECS),
    )
}

pub fn parse_deny_args(args: &[String]) -> Result<(String, String), String> {
    let mut approval_ref: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut after_dd = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if !after_dd && a == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            match a {
                "--reason" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--reason requires a value".into());
                    };
                    reason = Some(v.clone());
                    i += 2;
                    continue;
                }
                opt if opt.starts_with('-') => {
                    return Err(format!(
                        "unknown option '{}' for 'deny'",
                        sanitize_option_label(opt)
                    ));
                }
                _ => {}
            }
        }
        if approval_ref.is_some() {
            return Err("unexpected argument for 'deny'".into());
        }
        approval_ref = Some(a.to_owned());
        i += 1;
    }
    let Some(approval_ref) = approval_ref else {
        return Err("deny requires <approval_ref>".into());
    };
    let Some(reason) = reason else {
        return Err("deny requires --reason <text>".into());
    };
    if reason.trim().is_empty() || reason.len() > MAX_REASON_BYTES {
        return Err(format!("--reason must be 1..={MAX_REASON_BYTES} bytes"));
    }
    Ok((approval_ref, reason))
}

fn cmd_deny(root: &Path, args: &[String]) -> u8 {
    let (approval_ref, reason) = match parse_deny_args(args) {
        Ok(v) => v,
        Err(m) => return emit_local_error("invalid_arguments", m),
    };
    cmd_admin_request(
        root,
        AdminRequest::Deny {
            approval_ref,
            reason,
        },
        IpcCallKind::AdminStateChange,
        DEFAULT_IPC_TIMEOUT_SECS,
    )
}

pub fn parse_pause_args(args: &[String]) -> Result<Option<String>, String> {
    let mut reason: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--reason" => {
                if reason.is_some() {
                    return Err("duplicate --reason".into());
                }
                let Some(v) = args.get(i + 1) else {
                    return Err("--reason requires a value".into());
                };
                if v.trim().is_empty() || v.len() > MAX_REASON_BYTES {
                    return Err(format!("--reason must be 1..={MAX_REASON_BYTES} bytes"));
                }
                reason = Some(v.clone());
                i += 2;
            }
            a => {
                return Err(format!(
                    "unexpected option '{}' for 'pause'",
                    sanitize_option_label(a)
                ));
            }
        }
    }
    Ok(reason)
}

fn cmd_pause(root: &Path, args: &[String]) -> u8 {
    let reason = match parse_pause_args(args) {
        Ok(r) => r,
        Err(m) => return emit_local_error("invalid_arguments", m),
    };
    cmd_admin_request(
        root,
        AdminRequest::Pause { reason },
        IpcCallKind::AdminStateChange,
        DEFAULT_IPC_TIMEOUT_SECS,
    )
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParsedInspect {
    AgentWork {
        work_key: String,
    },
    AdminWork {
        work_key: String,
        cursor: Option<String>,
    },
    AdminApproval {
        approval_ref: String,
    },
}

pub fn parse_inspect_args(args: &[String]) -> Result<ParsedInspect, String> {
    let mut admin = false;
    let mut cursor: Option<String> = None;
    let mut approval_ref: Option<String> = None;
    let mut work_key: Option<String> = None;
    let mut after_dd = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if !after_dd && a == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            match a {
                "--admin" => {
                    admin = true;
                    i += 1;
                    continue;
                }
                "--cursor" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--cursor requires a value".into());
                    };
                    cursor = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--approval-ref" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--approval-ref requires a value".into());
                    };
                    approval_ref = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--verbose" => {
                    return Err("--verbose is not supported; use --admin".into());
                }
                opt if opt.starts_with('-') => {
                    return Err(format!(
                        "unknown option '{}' for 'inspect'",
                        sanitize_option_label(opt)
                    ));
                }
                _ => {}
            }
        }
        if work_key.is_some() {
            return Err("unexpected positional argument for 'inspect'".into());
        }
        work_key = Some(a.to_owned());
        i += 1;
    }

    if let Some(aref) = approval_ref {
        if work_key.is_some() || cursor.is_some() {
            return Err("--approval-ref cannot be combined with <work_key> or --cursor".into());
        }
        return Ok(ParsedInspect::AdminApproval { approval_ref: aref });
    }
    let Some(wk) = work_key else {
        return Err("inspect requires <work_key> or --approval-ref <apr>".into());
    };
    if cursor.is_some() && !admin {
        return Err("--cursor on inspect requires --admin".into());
    }
    if admin {
        Ok(ParsedInspect::AdminWork {
            work_key: wk,
            cursor,
        })
    } else {
        Ok(ParsedInspect::AgentWork { work_key: wk })
    }
}

fn cmd_inspect(root: &Path, args: &[String]) -> u8 {
    match parse_inspect_args(args) {
        Ok(ParsedInspect::AgentWork { work_key }) => cmd_agent_request(
            root,
            AgentRequest::InspectWork { work_key },
            IpcCallKind::ReadOnly,
            DEFAULT_IPC_TIMEOUT_SECS,
        ),
        Ok(ParsedInspect::AdminWork { work_key, cursor }) => cmd_admin_request(
            root,
            AdminRequest::InspectWork { work_key, cursor },
            IpcCallKind::ReadOnly,
            DEFAULT_IPC_TIMEOUT_SECS,
        ),
        Ok(ParsedInspect::AdminApproval { approval_ref }) => cmd_admin_request(
            root,
            AdminRequest::InspectApproval { approval_ref },
            IpcCallKind::ReadOnly,
            DEFAULT_IPC_TIMEOUT_SECS,
        ),
        Err(m) => emit_local_error("invalid_arguments", m),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedList {
    pub use_admin: bool,
    pub admin_scope: AdminListScope,
    pub agent_scope: AgentListScope,
    pub route: Option<String>,
    pub since_unix: Option<i64>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

pub fn parse_list_args(args: &[String]) -> Result<ParsedList, String> {
    let mut admin = false;
    let mut unresolved = false;
    let mut pending_approvals = false;
    let mut needs_action = false;
    let mut route: Option<String> = None;
    let mut since_unix: Option<i64> = None;
    let mut limit: Option<usize> = None;
    let mut cursor: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--admin" => {
                admin = true;
                i += 1;
            }
            "--unresolved" => {
                unresolved = true;
                i += 1;
            }
            "--pending-approvals" => {
                pending_approvals = true;
                i += 1;
            }
            "--needs-action" => {
                needs_action = true;
                i += 1;
            }
            "--actionable" => {
                return Err("--actionable is not supported; use --admin --needs-action".into());
            }
            "--route" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("--route requires a value".into());
                };
                route = Some(v.clone());
                i += 2;
            }
            "--since" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("--since requires a unix timestamp".into());
                };
                let ts: i64 = v
                    .parse()
                    .map_err(|_| format!("invalid --since timestamp '{v}'"))?;
                since_unix = Some(ts);
                i += 2;
            }
            "--limit" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("--limit requires an integer".into());
                };
                let n: usize = v.parse().map_err(|_| format!("invalid --limit '{v}'"))?;
                if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&n) {
                    return Err(format!(
                        "--limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}"
                    ));
                }
                limit = Some(n);
                i += 2;
            }
            "--cursor" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("--cursor requires a value".into());
                };
                cursor = Some(v.clone());
                i += 2;
            }
            a => {
                return Err(format!(
                    "unknown option '{}' for 'list'",
                    sanitize_option_label(a)
                ));
            }
        }
    }
    let scope_count =
        usize::from(unresolved) + usize::from(pending_approvals) + usize::from(needs_action);
    if scope_count > 1 {
        return Err(
            "--unresolved, --pending-approvals, and --needs-action are mutually exclusive".into(),
        );
    }
    if needs_action && !admin {
        return Err("--needs-action requires --admin".into());
    }
    let use_admin = admin || pending_approvals || needs_action;
    let admin_scope = if needs_action {
        AdminListScope::NeedsAction
    } else if pending_approvals {
        AdminListScope::PendingApprovals
    } else if unresolved {
        AdminListScope::UnresolvedWorks
    } else {
        AdminListScope::Works
    };
    let agent_scope = if unresolved {
        AgentListScope::UnresolvedWorks
    } else {
        AgentListScope::Works
    };
    Ok(ParsedList {
        use_admin,
        admin_scope,
        agent_scope,
        route,
        since_unix,
        limit,
        cursor,
    })
}

fn cmd_list(root: &Path, args: &[String]) -> u8 {
    let p = match parse_list_args(args) {
        Ok(v) => v,
        Err(m) => return emit_local_error("invalid_arguments", m),
    };
    if p.use_admin {
        cmd_admin_request(
            root,
            AdminRequest::List {
                route: p.route,
                since_unix: p.since_unix,
                limit: p.limit,
                cursor: p.cursor,
                scope: p.admin_scope,
            },
            IpcCallKind::ReadOnly,
            DEFAULT_IPC_TIMEOUT_SECS,
        )
    } else {
        cmd_agent_request(
            root,
            AgentRequest::List {
                route: p.route,
                since_unix: p.since_unix,
                limit: p.limit,
                cursor: p.cursor,
                scope: p.agent_scope,
            },
            IpcCallKind::ReadOnly,
            DEFAULT_IPC_TIMEOUT_SECS,
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParsedResolve {
    Lookup {
        attempt_ref: String,
    },
    Executed {
        attempt_ref: String,
        reason: String,
        execution_id: Option<String>,
        confirm: bool,
    },
    NotExecuted {
        attempt_ref: String,
        reason: String,
        close: bool,
        confirm: bool,
    },
    Close {
        attempt_ref: String,
        reason: String,
        confirm: bool,
    },
    Replace {
        attempt_ref: String,
        json_arg: Option<String>,
        use_stdin: bool,
        max_amount: Option<String>,
        confirm: bool,
        wait_secs: u64,
    },
}

pub fn parse_resolve_args(args: &[String]) -> Result<ParsedResolve, String> {
    let mut attempt_ref: Option<String> = None;
    let mut lookup = false;
    let mut executed = false;
    let mut not_executed = false;
    let mut close = false;
    let mut replace = false;
    let mut confirm = false;
    let mut reason: Option<String> = None;
    let mut execution_id: Option<String> = None;
    let mut json_arg: Option<String> = None;
    let mut use_stdin = false;
    let mut max_amount: Option<String> = None;
    let mut wait_secs = DEFAULT_WAIT_SECS;
    let mut after_dd = false;
    let mut i = 0;

    while i < args.len() {
        let a = args[i].as_str();
        if !after_dd && a == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            match a {
                "--lookup" => {
                    lookup = true;
                    i += 1;
                    continue;
                }
                "--executed" => {
                    executed = true;
                    i += 1;
                    continue;
                }
                "--not-executed" => {
                    not_executed = true;
                    i += 1;
                    continue;
                }
                "--close" => {
                    close = true;
                    i += 1;
                    continue;
                }
                "--replace" => {
                    replace = true;
                    i += 1;
                    continue;
                }
                "--confirm" => {
                    confirm = true;
                    i += 1;
                    continue;
                }
                "--stdin" => {
                    use_stdin = true;
                    i += 1;
                    continue;
                }
                "--reason" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--reason requires a value".into());
                    };
                    reason = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--execution-id" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--execution-id requires a value".into());
                    };
                    execution_id = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--json" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--json requires a value".into());
                    };
                    json_arg = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--max-amount" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--max-amount requires an integer string".into());
                    };
                    let parsed = parse_atomic_amount(v)?;
                    if parsed == 0 {
                        return Err("--max-amount must be positive".into());
                    }
                    max_amount = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--wait" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--wait requires seconds".into());
                    };
                    wait_secs = parse_wait_secs(v)?;
                    i += 2;
                    continue;
                }
                "--accepted" | "--acceptance-id" | "--abandon" | "--close-not-executed" => {
                    return Err(format!(
                        "unsupported legacy flag '{}'",
                        sanitize_option_label(a)
                    ));
                }
                opt if opt.starts_with('-') => {
                    return Err(format!(
                        "unknown option '{}' for 'resolve'",
                        sanitize_option_label(opt)
                    ));
                }
                _ => {}
            }
        }
        if attempt_ref.is_some() {
            return Err("unexpected argument for 'resolve'".into());
        }
        attempt_ref = Some(a.to_owned());
        i += 1;
    }

    let Some(attempt_ref) = attempt_ref else {
        return Err("resolve requires <attempt_ref>".into());
    };
    let primary_count = usize::from(lookup)
        + usize::from(executed)
        + usize::from(not_executed)
        + usize::from(replace);
    if primary_count > 1 {
        return Err("resolve accepts only one primary action (--lookup, --executed, --not-executed, --replace)".into());
    }
    if primary_count == 0 && !close {
        return Err("resolve requires an action (--lookup, --executed, --not-executed, --close, or --replace)".into());
    }
    if close && (lookup || executed || replace) {
        return Err("--close cannot be combined with --lookup, --executed, or --replace".into());
    }
    if execution_id.is_some() && !executed {
        return Err("--execution-id is only valid with --executed".into());
    }
    if (json_arg.is_some() || use_stdin || max_amount.is_some()) && !replace {
        return Err("--json, --stdin, and --max-amount are only valid with --replace".into());
    }
    if json_arg.is_some() && use_stdin {
        return Err("--json and --stdin are mutually exclusive".into());
    }

    if lookup {
        if reason.is_some() || confirm {
            return Err("--lookup takes no --reason or --confirm".into());
        }
        return Ok(ParsedResolve::Lookup { attempt_ref });
    }
    if !confirm {
        return Err("state-changing resolve action requires --confirm".into());
    }
    if executed {
        let Some(reason) = reason else {
            return Err("resolve --executed requires --reason <text>".into());
        };
        return Ok(ParsedResolve::Executed {
            attempt_ref,
            reason,
            execution_id,
            confirm,
        });
    }
    if not_executed {
        let Some(reason) = reason else {
            return Err("resolve --not-executed requires --reason <text>".into());
        };
        return Ok(ParsedResolve::NotExecuted {
            attempt_ref,
            reason,
            close,
            confirm,
        });
    }
    if close {
        let Some(reason) = reason else {
            return Err("resolve --close requires --reason <text>".into());
        };
        return Ok(ParsedResolve::Close {
            attempt_ref,
            reason,
            confirm,
        });
    }
    Ok(ParsedResolve::Replace {
        attempt_ref,
        json_arg,
        use_stdin,
        max_amount,
        confirm,
        wait_secs,
    })
}

fn cmd_resolve(root: &Path, args: &[String]) -> u8 {
    match parse_resolve_args(args) {
        Ok(ParsedResolve::Lookup { attempt_ref }) => cmd_admin_request(
            root,
            AdminRequest::ResolveLookup { attempt_ref },
            IpcCallKind::AdminStateChange,
            60,
        ),
        Ok(ParsedResolve::Executed {
            attempt_ref,
            reason,
            execution_id,
            confirm,
        }) => cmd_admin_request(
            root,
            AdminRequest::ResolveExecuted {
                attempt_ref,
                reason,
                execution_id,
                confirm,
            },
            IpcCallKind::AdminStateChange,
            DEFAULT_IPC_TIMEOUT_SECS,
        ),
        Ok(ParsedResolve::NotExecuted {
            attempt_ref,
            reason,
            close,
            confirm,
        }) => cmd_admin_request(
            root,
            AdminRequest::ResolveNotExecuted {
                attempt_ref,
                reason,
                close,
                confirm,
            },
            IpcCallKind::AdminStateChange,
            DEFAULT_IPC_TIMEOUT_SECS,
        ),
        Ok(ParsedResolve::Close {
            attempt_ref,
            reason,
            confirm,
        }) => cmd_admin_request(
            root,
            AdminRequest::ResolveClose {
                attempt_ref,
                reason,
                confirm,
            },
            IpcCallKind::AdminStateChange,
            DEFAULT_IPC_TIMEOUT_SECS,
        ),
        Ok(ParsedResolve::Replace {
            attempt_ref,
            json_arg,
            use_stdin,
            max_amount,
            confirm,
            wait_secs,
        }) => {
            let params_json = if use_stdin {
                match read_stdin_bounded() {
                    Ok(s) => s,
                    Err(m) => return emit_local_error("invalid_input", m),
                }
            } else {
                json_arg.unwrap_or_else(|| "{}".to_owned())
            };
            cmd_admin_request(
                root,
                AdminRequest::ResolveReplace {
                    attempt_ref,
                    params_json,
                    max_amount,
                    confirm,
                    wait_secs,
                },
                IpcCallKind::AdminStateChange,
                wait_secs.saturating_add(DEFAULT_IPC_TIMEOUT_SECS),
            )
        }
        Err(m) => emit_local_error("invalid_arguments", m),
    }
}

fn print_help() {
    println!(
        concat!(
            "spent-pay {} — at-most-once local x402 and MPP payment authority for agents\n\n",
            "USAGE:\n",
            "  spent-pay [--root DIR] <command> [options]\n",
            "  spent-pay <command> [--root DIR] [options]\n",
            "  spent-pay --version\n\n",
            "ROOT:\n",
            "  --root DIR overrides SPENT_PAY_ROOT (SPENT_PAY_ANCHOR_DIR overrides witness dir).\n\n",
            "AGENT COMMANDS (via agent.sock):\n",
            "  capabilities                                  List routes, caps, input slots, and exit codes\n",
            "  call <route> --work-key K [--json J|--stdin] [--max-amount N] [--wait 0..=120]\n",
            "  withdraw <work_key> --approval-ref R          Permanently withdraw a pending approval\n",
            "  inspect <work_key> [--admin] [--cursor C]     Inspect work, attempts, payment, and approval\n",
            "  list [--admin] [--unresolved|--needs-action] [--route R] [--since U] [--limit 1..=200] [--cursor C]\n\n",
            "OPERATOR COMMANDS:\n",
            "  keygen --out <path>                           Generate an offline 0400 signing key; never print the private key\n",
            "  preview <route> [--probe] [--json J|--stdin]  Dry-run offline, or --probe live 402 with zero signing\n",
            "  check                                         Offline preflight for config, key/custody, and funding manifest\n",
            "  init                                          Initialize SQLite ledger and external witness\n",
            "  run                                           Run foreground authority daemon (SIGTERM/SIGINT drain)\n",
            "  health                                        Report ok | waiting | needs_operator, actions, and allowances\n",
            "  pause [--reason R]                            Durably pause outbound payment admissions\n",
            "  resume                                        Resume admissions and clear clock-discontinuity latches\n",
            "  list --pending-approvals [--route R] [--since U] [--limit 1..=200] [--cursor C]\n",
            "  inspect --approval-ref <ref>                  Review a frozen payment approval via admin.sock\n",
            "  approve <approval_ref> --confirm [--wait S]   Re-verify live 402 quote and execute payment\n",
            "  deny <approval_ref> --reason TEXT             Permanently deny a pending approval\n",
            "  resolve <attempt_ref> --lookup | --executed | --not-executed [--close] | --close | --replace\n",
            "  service --systemd | --systemd-user | --launchd  Print native service template (does not install)\n\n",
            "OUTPUT:\n",
            "  Operational commands emit one compact JSON object (contract_version: 1) on stdout.\n",
            "  Follow \"next\" for caller action.\n\n",
            "EXIT:\n",
            "  0 completed    1 local error    2 pending/deferred\n",
            "  3 refused      4 uncertain — do not pay again or change work_key\n\n",
            "Run `spent-pay <command> --help` for command-specific options."
        ),
        crate::VERSION
    );
}

fn command_help(cmd: &str) -> Option<&'static str> {
    match cmd {
        "keygen" => Some("usage: spent-pay keygen --out <path>\n"),
        "init" => Some("usage: spent-pay [--root <dir>] init\n"),
        "check" => Some("usage: spent-pay [--root <dir>] check\n"),
        "preview" => Some(
            "usage: spent-pay [--root <dir>] preview <route> [--probe] [--json '{\"path\"?,\"query\"?,\"body\"?,\"idempotency_key\"?}' | --stdin]\n",
        ),
        "run" => Some("usage: spent-pay [--root <dir>] run\n"),
        "service" => Some(
            "usage: spent-pay [--root <dir>] service (--systemd [--anchor-dir <dir>] | --systemd-user | --launchd [--label <name>])\n",
        ),
        "capabilities" => Some("usage: spent-pay [--root <dir>] capabilities\n"),
        "call" => Some(
            "usage: spent-pay [--root <dir>] call <route> --work-key <key> [--json '{\"path\"?,\"query\"?,\"body\"?,\"idempotency_key\"?}' | --stdin] [--max-amount <atomic>] [--wait <secs>]\n",
        ),
        "withdraw" => {
            Some("usage: spent-pay [--root <dir>] withdraw <work_key> --approval-ref <apr>\n")
        }
        "inspect" => Some(
            "usage: spent-pay [--root <dir>] inspect [--admin] [--cursor <c>] [--approval-ref <apr>] [--] [<work_key>]\n",
        ),
        "list" => Some(
            "usage: spent-pay [--root <dir>] list [--admin] [--unresolved | --pending-approvals | --needs-action] [--route <r>] [--since <unix>] [--limit <n>] [--cursor <c>]\n",
        ),
        "health" => Some("usage: spent-pay [--root <dir>] health\n"),
        "approve" => Some(
            "usage: spent-pay [--root <dir>] approve <approval_ref> --confirm [--wait <secs>]\n",
        ),
        "deny" => Some("usage: spent-pay [--root <dir>] deny <approval_ref> --reason <text>\n"),
        "pause" => Some("usage: spent-pay [--root <dir>] pause [--reason <text>]\n"),
        "resume" => Some("usage: spent-pay [--root <dir>] resume\n"),
        "resolve" => Some(
            "usage: spent-pay [--root <dir>] resolve <attempt_ref> (--lookup | --executed --reason <t> [--execution-id <id>] --confirm | --not-executed [--close] --reason <t> --confirm | --close --reason <t> --confirm | --replace [--json '{\"path\"?,\"query\"?,\"body\"?,\"idempotency_key\"?}' | --stdin] [--max-amount <atomic>] --confirm [--wait <secs>])\n",
        ),
        _ => None,
    }
}

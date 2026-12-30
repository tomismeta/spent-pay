#![forbid(unsafe_code)]

use std::path::Path;

pub const DEFAULT_SYSTEMD_WITNESS_DIR: &str = "/var/lib/spent-pay/.spent-pay-targets";

fn validate_systemd_path(p: &Path, is_executable: bool) -> Result<&str, String> {
    if !p.is_absolute() {
        return Err("systemd service path must be absolute".into());
    }
    let raw = p
        .to_str()
        .ok_or_else(|| "systemd service path must be valid UTF-8".to_owned())?;
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("systemd service path contains invalid control characters".into());
    }
    if is_executable && raw.bytes().any(|b| matches!(b, b'\'' | b'"' | b'\\')) {
        return Err("systemd executable path cannot contain quotes or backslashes".into());
    }
    Ok(raw)
}

fn quote_systemd_exec(p: &Path) -> Result<String, String> {
    let raw = validate_systemd_path(p, true)?;
    let escaped = raw.replace('%', "%%");
    Ok(format!("\":{escaped}\""))
}

fn quote_systemd_arg(p: &Path) -> Result<String, String> {
    let raw = validate_systemd_path(p, false)?;
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    Ok(format!("\"{escaped}\""))
}

fn quote_systemd_env(key: &str, p: &Path) -> Result<String, String> {
    let raw = validate_systemd_path(p, false)?;
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    Ok(format!("\"{key}={escaped}\""))
}

fn systemd_service_core(bin: &str, root: &str) -> String {
    format!(
        "Type=notify\n\
NotifyAccess=main\n\
ExecStart={bin} --root {root} run\n\
Restart=on-failure\n\
RestartSec=5s\n\
KillSignal=SIGTERM\n\
TimeoutStopSec=35s\n\
UMask=0077\n\
LimitCORE=0\n\
NoNewPrivileges=yes\n"
    )
}

pub fn render_systemd_unit(
    binary_path: &Path,
    canonical_root: &Path,
    anchor_dir: &Path,
) -> Result<String, String> {
    let bin = quote_systemd_exec(binary_path)?;
    let root = quote_systemd_arg(canonical_root)?;
    let anchor = quote_systemd_arg(anchor_dir)?;
    let anchor_env = quote_systemd_env("SPENT_PAY_ANCHOR_DIR", anchor_dir)?;
    let core = systemd_service_core(&bin, &root);
    Ok(format!(
        "[Unit]\n\
Description=spent-pay payment authority\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
User=spent-pay\n\
Group=spent-pay-ops\n\
SupplementaryGroups=spent-pay-clients\n\
Environment={anchor_env}\n\
{core}\
CapabilityBoundingSet=\n\
AmbientCapabilities=\n\
PrivateTmp=yes\n\
PrivateDevices=yes\n\
ProtectSystem=strict\n\
ProtectHome=yes\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
ProtectKernelLogs=yes\n\
ProtectControlGroups=yes\n\
RestrictSUIDSGID=yes\n\
RestrictRealtime=yes\n\
LockPersonality=yes\n\
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n\
ReadWritePaths={root} {anchor}\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    ))
}

pub fn render_systemd_user_unit(
    binary_path: &Path,
    canonical_root: &Path,
) -> Result<String, String> {
    let bin = quote_systemd_exec(binary_path)?;
    let root = quote_systemd_arg(canonical_root)?;
    let core = systemd_service_core(&bin, &root);
    Ok(format!(
        "[Unit]\n\
Description=spent-pay payment authority\n\
\n\
[Service]\n\
{core}\n\
[Install]\n\
WantedBy=default.target\n"
    ))
}

pub fn render_launchd_plist(
    label: &str,
    binary_path: &Path,
    canonical_root: &Path,
) -> Result<String, String> {
    let bin_str = binary_path
        .to_str()
        .ok_or_else(|| "binary path must be valid UTF-8 for launchd plist".to_owned())?;
    let root_str = canonical_root
        .to_str()
        .ok_or_else(|| "root path must be valid UTF-8 for launchd plist".to_owned())?;
    for (field, val) in [
        ("label", label),
        ("binary_path", bin_str),
        ("root_path", root_str),
    ] {
        if val.is_empty() || val.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(format!(
                "launchd {field} must be non-empty and contain no control characters"
            ));
        }
    }
    let bin = xml_escape(bin_str);
    let root = xml_escape(root_str);
    let lbl = xml_escape(label);
    Ok(format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "  <key>Label</key>\n",
            "  <string>{lbl}</string>\n",
            "  <key>ProgramArguments</key>\n",
            "  <array>\n",
            "    <string>{bin}</string>\n",
            "    <string>--root</string>\n",
            "    <string>{root}</string>\n",
            "    <string>run</string>\n",
            "  </array>\n",
            "  <key>Umask</key>\n",
            "  <integer>63</integer>\n",
            "  <key>SoftResourceLimits</key>\n",
            "  <dict>\n",
            "    <key>Core</key>\n",
            "    <integer>0</integer>\n",
            "  </dict>\n",
            "  <key>HardResourceLimits</key>\n",
            "  <dict>\n",
            "    <key>Core</key>\n",
            "    <integer>0</integer>\n",
            "  </dict>\n",
            "  <key>KeepAlive</key>\n",
            "  <true/>\n",
            "  <key>RunAtLoad</key>\n",
            "  <true/>\n",
            "  <key>ExitTimeOut</key>\n",
            "  <integer>35</integer>\n",
            "</dict>\n",
            "</plist>\n",
        ),
        lbl = lbl,
        bin = bin,
        root = root,
    ))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

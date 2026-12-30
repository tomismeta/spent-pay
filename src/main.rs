#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    spent_pay::os::install_redacted_panic_hook();
    if let Err(e) = spent_pay::os::harden_process() {
        eprintln!("spent-pay: process hardening failed: {e}");
        return ExitCode::from(1);
    }
    spent_pay::os::deny_debugger_attach();
    let args: Vec<String> = env::args().skip(1).collect();
    ExitCode::from(spent_pay::cli::run_cli(&args))
}

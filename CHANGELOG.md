# Changelog

All notable changes to `spent-pay` are documented in this file.

## [v0.1.0] - 2026-12-30

Initial public release of `spent-pay` — a local at-most-once `x402` and `MPP` payment authority for agents.
SQLite effects schema v1 (`PRAGMA application_id = SPYP`, `PRAGMA user_version = 1`), `SPENT-PAY-WITNESS-1` external continuity witness, IPC protocol v1, and Tier-1 `contract_version: 1` CLI/JSON parity with `spent`.

### Action Required
None.

### For Agents
- **At-most-once `x402` and `MPP` payments:** `spent-pay call` requires an explicit `--work-key` on every payment-bearing request, persists intent before releasing a signed payment authorization, and replays the recorded outcome instead of signing or dispatching a second payment. Supports **Base Mainnet `x402` v2 `exact`** (`rail = "x402_evm_eip3009"`, pinned `USDC` / `EIP-3009`) and **Tempo Mainnet `MPP` `charge`** (`rail = "mpp_tempo_charge"`, `USDC.e` / `OUSD` `0x78` fee-payer-sponsored pull mode by default plus opt-in `0x76` `allow_sender_fee` with worst-case fee-bound debiting).
- **Deterministic recovery contract:** Uniform `contract_version: 1` JSON on stdout (`{contract_version, exit_code, next, error?, retry_after?, data?}`), closed exit codes `0..=4`, and closed `next` actions (`done`, `inspect`, `retry_same_request`, `fix_input`, `operator_required`) matching `spent`.
- **Preflight, discovery & caller withdrawal:** Offline `spent-pay preview` validates parameters and policy with zero network I/O; opt-in `spent-pay preview --probe` inspects live `402` quotes without signing or creating state; `spent-pay capabilities` exposes routes, caps, and clear-signing decimal metadata; `spent-pay withdraw <work_key> --approval-ref <ref>` permanently withdraws pending approvals into the witness chain; includes a standalone Agent Skill (`skills/spent-pay/SKILL.md`).

### For Operators
- **Isolated signing-key custody & safe provisioning:** One authority root owns strictly one small-balance signing key, one HTTPS origin, one rail, one chain, one asset, and one monotonic allowance ledger. Supports three-account (`0711`/`0710`) and two-UID (`0710`) Unix-socket isolation, Linux `systemd` `LoadCredential=` / TPM2-sealed `systemd_credential`, offline file-only `spent-pay keygen --out <path>` (`0400`, `O_CREAT | O_EXCL | O_NOFOLLOW`, zero stdout secret exposure), offline `spent-pay check` with clear-signing `data.funding` manifest, and `spent-pay service --systemd | --systemd-user | --launchd`.
- **Two-socket privilege split & immutable approvals:** Separate `agent.sock` and `admin.sock` (with optional `operator_uid` peer-credential checks) isolate calling agents from `pause`, `resume`, `approve`, `deny`, and `resolve`. Routes declaring `[routes.<name>.approval]` freeze economic intent (`amount`, `asset`, `recipient`, `rail`, `chain`, `realm`, `fee_payer`) for explicit operator confirmation (`approve --confirm`, `deny --reason`), surfaced via `spent-pay health` and cursor-paginated `spent-pay list --admin --needs-action`.
- **2-RPC finalized reconciliation & honest closeout:** Ambiguous outcomes (`exit 4`, `outcome_unknown`) and unpaid non-GET `2xx` quarantines (`quarantined_unpaid_success`) fence further spend until resolved. `spent-pay resolve --lookup` reconciles strictly against two independent finalized RPCs — verifying Base `AuthorizationUsed` + `Transfer` / `AuthorizationCanceled` receipts and Tempo `TransferWithMemo` plus TIP-1028 `ReceivePolicyGuard` (`0xB10C...`) diversions — before permitting explicit `--not-executed`, `--close`, or `--replace`.

### Security & Verification
- **Minimal footprint:** Single Rust + bundled-SQLite binary using `aws-lc-rs` hybrid post-quantum TLS (`X25519MLKEM768`) + SHA-256, `k256`, and `tiny-keccak` (Unix domain sockets only, no `ring`/`tokio`/`reqwest`/`alloy`); `#![forbid(unsafe_code)]` everywhere outside `src/os.rs` and zero explanatory comments in `src/`.
- **Verified release gates:** Executable golden contract and wire fixtures (`tests/contract_golden.rs`, `tests/fixtures/*.json`), `49/49` Rust tests (real-process `SIGKILL` + witness-lag crash corpus, 12-seed blind-wire stateful simulation, security hardening), `15/15` Kani bounded-verification harnesses (`formal/kani/`), CI-validated `examples/base_x402.toml` and `examples/tempo_mpp.toml`, standalone unpacked `.crate` qualification, and clean RustSec audit.

### Install
- Source (Rust 1.96+): `cargo install spent-pay --locked`
- Prebuilt archives attached below: `x86_64-unknown-linux-musl` (static), `aarch64-unknown-linux-musl` (static), and `aarch64-apple-darwin`.

### Verify
- All release archives and SPDX SBOM: `sha256sum -c SHA256SUMS` (or `shasum -a 256 -c SHA256SUMS` on macOS)
- Build provenance (run once per artifact):
  - `gh attestation verify spent-pay-v0.1.0-x86_64-unknown-linux-musl.tar.gz -R tomismeta/spent-pay`
  - `gh attestation verify spent-pay-v0.1.0-aarch64-unknown-linux-musl.tar.gz -R tomismeta/spent-pay`
  - `gh attestation verify spent-pay-v0.1.0-aarch64-apple-darwin.tar.gz -R tomismeta/spent-pay`

[README](https://github.com/tomismeta/spent-pay/blob/v0.1.0/README.md) · [SECURITY](https://github.com/tomismeta/spent-pay/blob/v0.1.0/SECURITY.md) · [Changelog](https://github.com/tomismeta/spent-pay/blob/v0.1.0/CHANGELOG.md)

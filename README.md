# spent-pay

[![Release](https://img.shields.io/github/v/release/tomismeta/spent-pay?label=release&color=0284c7)](https://github.com/tomismeta/spent-pay/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/tomismeta/spent-pay/ci.yml?branch=main&label=CI&color=2563eb)](https://github.com/tomismeta/spent-pay/actions/workflows/ci.yml)
[![Rails: x402 · MPP](https://img.shields.io/badge/rails-x402%20%C2%B7%20MPP-0f766e)](#supported-rails-v010)
[![Rust: 1.96+](https://img.shields.io/badge/Rust-1.96%2B-b7410e)](./Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-6f42c1)](./LICENSE)

**At-most-once x402 and MPP payments for agents.**

> Looking to bound ordinary authenticated API writes (Stripe, Square, PayPal, GitHub, Slack)? Use [`spent`](https://github.com/tomismeta/spent) instead. `spent-pay` is a separate tool specifically for pay-per-request HTTP `402` APIs that require cryptographic payment authorizations.

A local payment boundary between your agent and HTTP `402` pay-per-request APIs (Base `x402` and Tempo `MPP`). The daemon holds one dedicated small-balance signing key (isolated under separate OS accounts or Linux TPM2 `systemd_credential`) and enforces declared routes, pinned `0x...` recipients, per-call caps, finite allowances, and optional approvals. Your harness gives each call a stable `work_key`, so retrying never signs a second payment. If the outcome is uncertain, **the payment authorization is spent** — settlement is not proof of fulfillment, and expiry is not proof of non-execution.

- **One signed payment per authorized revision:** Before signing a payment authorization, `spent-pay` commits the full `AuthDraft` and allowance debit to SQLite (`PRAGMA synchronous = FULL`, `PRAGMA fullfsync = ON`) and updates a separate external witness file. Settled successes replay locally, conflicting parameters on the same `work_key` are refused, and concurrent calls on the same `work_key` serialize behind a single-flight lock.
- **Uncertain payments stay blocked:** A mid-send crash (`SIGKILL`), dropped connection, second `402`, or `5xx` marks the attempt `outcome_unknown` (exit `4`) across restarts and is never auto-retried. Operators reconcile against 2 independent finalized RPCs (`resolve --lookup`) to separate finalized on-chain settlement (`payment_settled_unfulfilled`) from proven authorization expiry (`payment_expired_unexecuted`).
- **Grant routes and spend caps, not signing keys:** Agents call only declared routes on one pinned HTTPS origin (`aws-lc-rs` hybrid post-quantum `X25519MLKEM768` TLS, WebPKI roots, zero redirects, ambient proxies ignored). Under multi-account custody (`0711`/`0710` three-account or `0710` two-UID), signing keys, SQLite, and `admin.sock` stay out of the agent's reach, with zero wallet-sweep or key-export RPCs.
- **Preview live quotes at `$0`, cap total spend, and gate high-value calls:** `preview --probe` verifies real merchant `402` challenges with no signing key on disk; finite monotonic `[allowance]` caps debit at admission and never refund; multi-account `[routes.<name>.approval]` freezes the exact economic quote and fails closed if the merchant raises the price or changes recipients on refresh.

*Scope:* One CLI binary (Linux/macOS, `#![forbid(unsafe_code)]` outside `src/os.rs`) with bundled SQLite, Unix domain sockets, and no listening TCP ports. Operational commands write one compact `contract_version: 1` JSON object (`{contract_version, exit_code, next, error?, retry_after?, data?}`), exit `0`–`4`, and return a closed `next` action (`done`, `inspect`, `retry_same_request`, `fix_input`, `operator_required`).

## Architecture

Route `search` configured from [examples/base_x402.toml](examples/base_x402.toml) with multi-account custody, `operator_uid`, and `[routes.search.approval]` uncommented (the shipped example comments out `operator_uid` and `[routes.search.approval]` for single-UID quick start): **$0.05 max · approve > $0.01 · $25.00 allowance.**

![spent-pay architecture](docs/architecture.svg)

## Example walkthrough

```sh
# 1. Verify live 402 challenge BEFORE provisioning a key ($0.00 spent)
$ spent-pay preview search --probe --json '{"body":{"query":"example"}}'
exit 3 · recipient_not_allowed · data.probe.unverified_challenges shows quoted 0x... payTo · $0 spent

# 2. Caller cap below merchant quote ($0.007000 > $0.000100) -> refused pre-sign
$ spent-pay call search --work-key "task:order-42:search" --max-amount 100 \
    --json '{"body":{"query":"example"}}'
exit 3 · price_limit_exceeded · next: fix_input · 0 signed payments

# 3. Quote above approval gate (with operator_uid + [routes.search.approval] uncommented) -> frozen without signing or allowance debit
$ spent-pay call search --work-key "task:order-42:search" \
    --json '{"body":{"query":"example"}}'
exit 2 · approval_pending · ref apr-9f2a… · 0.015000 USDC · 0 signed payments

# 4. Operator approves on admin.sock -> re-verifies 402 quote, commits, signs once
$ spent-pay approve "$APPROVAL_REF" --confirm --wait 30
exit 0 · 1 payment signed (0.015000 USDC) · receipt saved

# 5. Agent retries after a timeout -> replayed locally, never double-paid
$ spent-pay call search --work-key "task:order-42:search" \
    --json '{"body":{"query":"example"}}'
exit 0 · same receipt · data.replayed: true · 0 extra spend

# 6. Another paid call drops mid-response -> spent, then reconciled across 2 finalized RPCs
$ spent-pay call search --work-key "task:order-43:search" \
    --json '{"body":{"query":"second"}}'
exit 4 · outcome_unknown · next: operator_required · never re-signed
$ spent-pay resolve "$ATTEMPT_REF" --lookup
exit 4 · payment_settled_unfulfilled · data.payment.settlement_ref: 0x… · replacement blocked
```

**6 commands, 2 signed payments, 0 double-pays.** Pre-sign refusals, approval holds, and replays never sign or debit allowance. Uncertain dispatches stay blocked until 2-RPC finalized reconciliation and operator resolution.

## Supported rails (`v0.1.0`)

One authority root owns strictly one signing key, one HTTPS origin, one rail, one chain, one token contract, and one monotonic allowance ledger:

- **Base Mainnet (`eip155:8453`, `rail = "x402_evm_eip3009"`):** HTTP `402` `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` (`x402` v2 `exact` with pinned `USD Coin` / `2` `EIP-3009` `TransferWithAuthorization`). Reconciles finalized settlement via paired `AuthorizationUsed` + `Transfer` logs in the same finalized transaction across 2 independent RPCs (never `authorizationState` alone).
- **Tempo Mainnet (`eip155:4217`, `rail = "mpp_tempo_charge"`):** HTTP `402` `WWW-Authenticate: Payment` / `Authorization: Payment` (`MPP` `tempo` `charge` over `USDC.e` or `OUSD`, `0x78` fee-payer-sponsored pull mode by default, opt-in `0x76` sender-paid `[authority]` `allow_sender_fee = true` with worst-case fee bound auto-computed and debited at admission). Uses TIP-1009/1106 expiring nonces (`<= 48`-bit nonce, per-attempt tag in `memo[15..25]`) and reconciles finalized settlement via indexed `TransferWithMemo` across 2 independent RPCs.

## Scope boundaries

`spent-pay` intentionally does not generate or infer `work_key`, auto-retry payments, auto-replace revisions, fall back across rails, broadcast on-chain transactions, manage gas markets, sweep wallets, accept `origin_attested` dynamic recipients, resolve mutable name services (such as ENS `.eth` / `.wei` / `.gwei`), or run caller workflow polling loops (such as `202 Location` polling). Operators resolve any human names externally, pin exact EIP-55 `0x...` addresses in `target.toml`, provision one dedicated small-balance signing key per authority root (externally or via the offline `keygen` helper), and retain independent offline recovery custody.

Relative to `spent`, `spent-pay v0.1.0` also intentionally omits `body_bounds`, `work_key_template`, and `safe_read` routes: payment spend bounds are enforced directly via per-route `max_amount`, caller `--max-amount`, authority `[allowance]` caps, and pinned `recipients`.

## Quick start

Linux or macOS (Rust 1.96+ and a C toolchain for Cargo builds):

```sh
cargo install spent-pay --locked
```

From a local checkout, run `cargo install --locked --path .`, or extract a release archive and place `spent-pay` on your `PATH` (archives also bundle `examples/` and `skills/spent-pay/SKILL.md`). Single-UID mode below is for local testing; see [SECURITY.md](SECURITY.md#accounts-permissions-and-sockets) for three-account (`0711`/`0710`) and two-UID (`0710`) key isolation and delegated operator approvals.

### 1. Verify the live `402` challenge first (zero signing key, `$0.00` spent)

Copy an example template ([examples/tempo_mpp.toml](examples/tempo_mpp.toml) or [examples/base_x402.toml](examples/base_x402.toml)) and edit `origin`, `routes.<name>.path`, `max_amount`, and `recipients`:

```sh
export SPENT_PAY_ROOT="$HOME/spent-pay-tempo"
mkdir -m 0700 "$SPENT_PAY_ROOT"
install -m 0600 examples/tempo_mpp.toml "$SPENT_PAY_ROOT/target.toml"
```

Run an offline dry-run first, then add `--probe` to check the live merchant `402` challenge with **no `signing_key` file and no SQLite database**:

```sh
spent-pay preview search --json '{"body":{"query":"example"}}'
spent-pay preview search --probe --json '{"body":{"query":"example"}}'
```

If your `recipients` allowlist, rail, or `[authority] allow_sender_fee` setting does not match the merchant's quote (or the challenge is expired/invalid), `preview --probe` exits `3` (`recipient_not_allowed`, `fee_limit_exceeded`, `rail_mismatch`, `challenge_invalid`, `unsupported_split_payment`) with `data.probe.matched: false` and read-only `data.probe.unverified_challenges` showing the merchant's quoted EIP-55 recipient, asset, amount, and `fee_payer` mode. If the quote parses cleanly but exceeds `max_amount` or `[allowance.sum]`, `preview --probe` exits `3` (`price_limit_exceeded` or `sum_limit_exceeded`) with `data.probe.matched: true` and the parsed quote fields (`quoted_amount`, `total_cost`, `within_max_amount`, `within_sum_limit`). Verify the address out-of-band, update `target.toml`, and re-run `preview --probe` until it exits `0` (`matched: true`).

### 2. Provision a small-balance signing key, verify funding manifest, and start the daemon

Provision a dedicated small-balance 32-byte secp256k1 private key (one distinct key per authority root, never your main wallet) using **one** of the following methods, and **back it up offline before funding** so you always retain independent recovery custody:

- **Option A — `signing_key_file` (macOS, Docker, or generic Linux on FileVault/LUKS under multi-UID `0710`/`0711` custody):**

Generate directly into the prepared `0700`/`0710`/`0711` controller-owned root with the offline `keygen` helper (writes mode `0400` via `O_CREAT | O_EXCL | O_NOFOLLOW`, refuses to overwrite existing files or write into shared/writable directories, and never prints the private key to stdout/stderr; in multi-account deployments run as the controller UID, e.g. `sudo -u spent-pay -- spent-pay keygen --out /var/lib/spent-pay/<root>/signing_key`):

```sh
spent-pay keygen --out "$SPENT_PAY_ROOT/signing_key"
```

Or import an existing externally generated 32-byte hex key without placing it in argv or shell history:

```sh
(set -C; umask 0377 && read -rs K && printf '%s\n' "$K" > "$SPENT_PAY_ROOT/signing_key" && unset K)
```

- **Option B — Linux TPM2-sealed `systemd_credential` (no persistent plaintext key file on disk; `systemd` decrypts into `CREDENTIALS_DIRECTORY` in unswappable/RAM-backed memory when supported and permitted, readable by the controller UID and subject to host `root` per [SECURITY.md](SECURITY.md)):**

Generate and back up the key offline first (or stage temporarily in a private `0700` directory with `spent-pay keygen`), then seal into `systemd-creds`:

```sh
(umask 077 && read -rs K && printf '%s\n' "$K" | \
  sudo systemd-creds encrypt --with-key=tpm2 --name=signing_key - \
  /etc/credstore.encrypted/spent-pay-signing-key.cred && unset K)
```

In `target.toml`, set `systemd_credential = "signing_key"` (omitting `signing_key_file`), ensure the authority root and `target.toml` are owned by the `spent-pay` controller UID per [SECURITY.md](SECURITY.md), and add `LoadCredentialEncrypted=signing_key:/etc/credstore.encrypted/spent-pay-signing-key.cred` to the `systemd` unit. Offline `spent-pay check` validates `target.toml` and custody even outside `systemd` (reporting `signing_key.status: "unavailable_outside_service"`); run one-shot `check`/`init` under `systemd-run` to inspect `data.funding` and initialize:

```sh
sudo systemd-run --wait --pipe --uid=spent-pay \
  -p LoadCredentialEncrypted=signing_key:/etc/credstore.encrypted/spent-pay-signing-key.cred \
  spent-pay --root "$SPENT_PAY_ROOT" check
sudo systemd-run --wait --pipe --uid=spent-pay \
  -p LoadCredentialEncrypted=signing_key:/etc/credstore.encrypted/spent-pay-signing-key.cred \
  spent-pay --root "$SPENT_PAY_ROOT" init
```

For `signing_key_file`, run `check` offline, verify `data.funding` (`payer_address`, `chain`, `asset_symbol`, `sum_limit_display`), fund only a small spending balance to `data.funding.payer_address`, initialize once, and run the daemon:

```sh
spent-pay check
spent-pay init
spent-pay run
```

### 3. Agent API calls

In a second terminal, inspect self-describing capabilities (`routes`, `asset_symbol`, `asset_decimals`, `query_allowed`, `body_allowed`, `allowance`, `cli`, `exit_codes`) and execute a paid request:

```sh
export SPENT_PAY_ROOT="$HOME/spent-pay-tempo"
spent-pay health
spent-pay capabilities
spent-pay call search \
  --work-key "task:order-42:search" \
  --json '{"body":{"query":"example"}}'
```

Repeating the exact command returns the stored result locally with `"replayed":true` and zero extra spend. Changing parameters under a bound `--work-key` returns exit `3` (`work_binding_conflict`, `next: "fix_input"`). To exercise crash recovery offline with no wallet or network, see [Local crash test](#local-crash-test).

## JSON envelopes and outcomes

Operational commands write one compact `contract_version: 1` JSON object to stdout (`--help`, `--version`, and `service` templates write plain text; `spent-pay run` writes lifecycle events to stderr). Top-level keys are strictly a subset of `{contract_version, exit_code, next, error, retry_after, data}`, with `error` always `{code, message}` when present.

### Input & response schema notes

- **Nested `--json` / `--stdin` input object:** Unlike `spent`'s flat `--json` parameter map, `spent-pay call`, `preview`, and `resolve --replace` take a nested JSON object with explicit transport slots: `{"path"?: {...}, "query"?: {...}, "body"?: ..., "idempotency_key"?: "..."}` (unknown top-level keys are rejected).
- **Payment object & response fields:** Every attempt's `payment` object includes human-readable display fields (`asset_symbol`, `asset_decimals`, `amount_display`, `fee_bound_display`), flat `valid_before_unix` (seconds since Unix epoch), `payment_outcome`, `fulfillment_outcome`, and `settlement_ref` (finalized on-chain tx hash after 2-RPC `--lookup`, or `null` before chain lookup — not `tx_hash`). On a normal green HTTP `200` call (`exit_code: 0`), `fulfillment_outcome: "confirmed"` while `payment_outcome: "unknown"` and `settlement_ref: null` because `spent-pay` distinguishes the merchant's HTTP response payload (`data.receipt`) and self-reported payment header (`data.payment.merchant_receipt`) from independent 2-RPC on-chain finality.
- **Agent vs. admin socket views:** `list` and `inspect` without `--admin` connect to `agent.sock` scoped to the calling UID; passing `--admin` connects to `admin.sock` across all caller UIDs and exposes operator metadata (`caller_uid`, `lookup_count`, and the durable `evidence` timeline).

### Literal response examples

First paid call (exit `0`, `replayed: false`) vs identical replay (exit `0`, `replayed: true`):

```json
{"contract_version":1,"exit_code":0,"next":"done","data":{"attempt_ref":"att-...","disposition":"http_success_validated","http_status":200,"payment":{"amount":"750","amount_display":"0.000750 USDC.e","asset":"0x20C0...","asset_decimals":6,"asset_symbol":"USDC.e","auth_id":"0x...","chain":"eip155:4217","fee_bound":"0","fee_bound_display":"0.000000 USDC.e","finalized_anchor":null,"fulfillment_outcome":"confirmed","merchant_receipt":{"...":"..."},"payment_outcome":"unknown","rail":"mpp_tempo_charge","recipient":"0x...","settlement_ref":null,"valid_before_unix":1798600025},"receipt":{"...":"..."},"replayed":false,"revision":0,"route":"search","work_key":"task:order-42:search"}}
{"contract_version":1,"exit_code":0,"next":"done","data":{"attempt_ref":"att-...","disposition":"http_success_validated","execution_id":null,"execution_source":null,"http_status":200,"payment":{"...":"..."},"receipt":{"...":"..."},"replayed":true,"revision":0,"route":"search","work_key":"task:order-42:search"}}
```

Triggered approval (exit `2`, frozen without signing or allowance debit):

```json
{"contract_version":1,"exit_code":2,"next":"inspect","error":{"code":"approval_pending","message":"quoted payment exceeds approval threshold; awaiting operator approval"},"data":{"approval_ref":"apr-...","approved_max_amount":"15000","approved_max_amount_display":"0.015000 USDC","asset":"0x8335...","asset_decimals":6,"asset_symbol":"USDC","expires_at_unix":1798603600,"original_quoted_amount":"15000","original_quoted_amount_display":"0.015000 USDC","recipient":"0x...","replayed":null,"work_key":"task:order-42:search"}}
```

Uncertain post-dispatch outcome (exit `4` — **do not retry or change keys**), and settled-unfulfilled after `resolve --lookup`:

```json
{"contract_version":1,"exit_code":4,"next":"operator_required","error":{"code":"outcome_unknown","message":"Payment or execution may have occurred. Do not resend, change keys, or switch routes/providers."},"data":{"attempt_ref":"att-...","disposition":"outcome_unknown","payment":{"fulfillment_outcome":"unknown","payment_outcome":"unknown","settlement_ref":null},"replayed":false,"revision":0,"work_key":"task:order-42:search"}}
{"contract_version":1,"exit_code":4,"next":"operator_required","error":{"code":"payment_settled_unfulfilled","message":"payment finalized on chain without confirmed fulfillment"},"data":{"attempt_ref":"att-...","disposition":"payment_settled_unfulfilled","payment":{"fulfillment_outcome":"unknown","payment_outcome":"settled","settlement_ref":"0x..."},"work_key":"task:order-42:search"}}
```

### Exit codes and closed `next` actions

- `0` — completed or replayed (`call` success, `preview` / `preview --probe` match, `keygen`, `withdraw`, `deny`, `approve` settled success, `resolve --executed`/`--not-executed`/`--close`, `inspect`, `list`, `health`, `capabilities`, `init`, `pause`, `resume`, `check`).
- `1` — local configuration, argument, cursor (`invalid_cursor`), or custody error; no payment admitted.
- `2` — pending or deferred (`approval_pending`, `in_flight`, `aborted_local`, `paused`, `daemon_unavailable`, `connection_limit`, `min_spacing`, `traffic_restricted`, `circuit_breaker_open`, or durable capacity blocks); follow `next`.
- `3` — refused (`price_limit_exceeded`, `recipient_not_allowed`, `rail_mismatch`, `fee_limit_exceeded`, `unsupported_split_payment`, `challenge_invalid`, `approval_refresh_mismatch`, `work_binding_conflict`, `work_closed`, `not_found`, `approval_denied`, `approval_withdrawn`, exhausted allowances, `replacement_required`/`blocked_capacity`/`local_abort_limit`, `clock_discontinuity`, `permission_denied`, `unauthorized`).
- `4` — uncertain, settled-unfulfilled, expired-unexecuted, quarantined, disputed, or storage/continuity/RPC-quorum fault (`outcome_unknown`, `payment_settled_unfulfilled`, `payment_expired_unexecuted`, `unexpected_unpaid_success`, `rpc_quorum_failed`, `disputed`, `storage_fault`, `continuity_failed`); payment or execution may have occurred.

Always branch on the closed `next` field:

- `done` — terminal outcome (`http_success_validated`, `execution_confirmed`, `closed`, `not_executed_closed`, `approval_denied`, `approval_withdrawn`, or completed operator action); stop.
- `inspect` — inspect the original key (`spent-pay inspect -- "$key"` or operator `--admin` / `--approval-ref` / `health`); do not resubmit on `in_flight`, `approval_pending`, or `aborted_local`.
- `retry_same_request` — wait `retry_after` seconds when present and retry with the exact same authority, caller UID, route, `work_key`, and parameters.
- `fix_input` — fix invalid flags, caps, or parameters; on `work_binding_conflict`, resend the original parameters rather than changing keys.
- `operator_required` — halt automation and escalate to an operator.

## Harness integration guide

For a standalone, agent-ready operational skill following the Agent Skills format, see [skills/spent-pay/SKILL.md](skills/spent-pay/SKILL.md).

Build a thin deterministic wrapper in the **tool harness** (not inside the LLM prompt loop):

1. **Persist intent atomically before first call:** Commit `(authority_root, route, work_key, canonical_params)` in your own durable store before invoking `spent-pay call`. Never derive `work_key` from LLM output, tool-call IDs, timestamps, or payload hashes.
2. **Pass payloads on `--stdin` using nested slots:** Pipe `{"path"?: {...}, "query"?: {...}, "body"?: ..., "idempotency_key"?: "..."}` via `spent-pay call <route> --work-key "$key" --stdin --wait 30` so payloads stay out of process argv.
3. **Discover caps and input allowlists via `capabilities`:** Read `asset_decimals`, `max_amount`, `query_allowed`, and `body_allowed` from `spent-pay capabilities` before setting caller `--max-amount <atomic>`.
4. **Branch strictly on `.next` and persist `approval_ref`:** On `approval_pending`, store `data.approval_ref` alongside your durable intent, inspect with `spent-pay inspect -- "$key"`, or cancel permanently via `spent-pay withdraw "$key" --approval-ref "$apr"`.
5. **Scan all revisions and keep payment vs. fulfillment separate:** Check `data.work.disposition` first and scan `data.work.attempts[]` across all `revision` values; never treat `payment_outcome == "settled"` as fulfillment or `payment_outcome == "expired_unsettled"` as permission to pay again.
6. **Drain cursor-paginated lists completely:** All `spent-pay list` modes return `data: { items, next_cursor, has_more }`. Loop with `--cursor "$cur"` until `has_more` is `false`.

## Recovery

If a paid call returns exit `4` or its reply is lost, keep the original `work_key` and inspect via `admin.sock`:

```sh
spent-pay health
spent-pay list --admin --needs-action --limit 50
spent-pay inspect --admin -- "$key"
```

Take the affected `attempt_ref` from `data.work.attempts[]` as `$ref`:

- **`outcome_unknown`:** Run `spent-pay resolve "$ref" --lookup` first to query 2 independent finalized RPCs:
  - **Finalized on-chain settlement (`payment_settled_unfulfilled`, exit `4`):** `data.payment.settlement_ref` records the finalized tx hash and permanently blocks replacement (`--not-executed` and `--replace` are refused). Contact the merchant with `settlement_ref` to verify fulfillment, then attest `resolve "$ref" --executed --confirm --reason ...` or close with `resolve "$ref" --close --confirm --reason ...`.
  - **Proven expiry past `valid_before_unix` at a common finalized block (`payment_expired_unexecuted`, exit `4`):** Confirm business non-execution separately, then run `resolve "$ref" --not-executed --confirm --reason ...` (add `--close` to terminate without replacing) before authorizing a new revision with `resolve "$ref" --replace --confirm --stdin < replacement.json`.
  - **Still uncertain (`rpc_quorum_failed` or pre-finality):** Wait for finality and re-run `--lookup` (wrong-chain `eth_chainId` mismatches and `rpc_quorum_failed` do not consume lookup budget).
- **`quarantined_unpaid_success`:** An unpaid probe returned unexpected `2xx` (or dropped carrying a static credential). Confirm with the merchant whether the operation ran, then run `resolve "$ref" --executed --confirm --reason ...` or `resolve "$ref" --close --confirm --reason ...` (moves to terminal `closed`, never `not_executed_closed`).
- **`eligible` (latest attempt `aborted_local`):** No payment bytes left the wire; retry the exact original `call` or permanently close via `resolve "$ref" --close --confirm --reason ...` (`not_executed_closed`).

## Operator commands

- `spent-pay keygen --out <path>` — offline-only key provisioning helper: generates a fresh OS-CSPRNG secp256k1 private key into a controller-owned `0700`/`0710`/`0711` directory using `O_CREAT | O_EXCL | O_NOFOLLOW` at mode `0400` (never overwrites existing paths, rejects shared/writable directories, and never prints private key bytes; outputs `path`, `mode`, `payer_address`, `key_fingerprint`, and `backup_required: true`).
- `spent-pay preview <route> [--probe] [--json '{"path"?, "query"?, "body"?, "idempotency_key"?}' | --stdin]` — dry-run offline (`dry_run: true`, zero network I/O by default); pass `--probe` for a strictly non-signing live `402` challenge check (never loads `signing_key`, never opens SQLite/witness, requires `GET` or `unpaid_challenge_safe = true`, refused when `credential_file` is configured; on parse/pinning/timing mismatch, exits `3` with `data.probe.unverified_challenges`; on cap refusal `price_limit_exceeded` / `sum_limit_exceeded`, exits `3` with parsed quote fields).
- `spent-pay check` — validate `target.toml`, signing key permissions (or `systemd_credential` status outside `systemd`), socket path length (`<= 100` bytes), `canonical_root`, `data.funding` manifest, and custody offline (exits `1` if root custody fails).
- `spent-pay init` — create `effects.sqlite3` (`PRAGMA application_id = SPYP`, `user_version = 1`) and external witness under `~/.spent-pay-targets/`.
- `spent-pay run` — serve `agent/agent.sock` and `admin/admin.sock`.
- `spent-pay service --systemd [--anchor-dir DIR] | --systemd-user | --launchd [--label NAME]` — render a hardened `systemd` unit or `launchd` plist (does not install).
- `spent-pay health` — verify continuity witness, `data.health` (`"ok" | "waiting" | "needs_operator"`), lifecycle, actions, capacity, allowances, and blockers.
- `spent-pay pause [--reason TEXT]` / `spent-pay resume` — halt or resume new payment admissions (clearing clock-discontinuity latches on `resume`).
- `spent-pay inspect [--admin] <work_key>` / `spent-pay inspect --approval-ref <ref>` — inspect durable work, attempts, evidence, or approvals.
- `spent-pay list [--admin] [--unresolved | --pending-approvals | --needs-action]` — paginated keyset listing (`data: { items, next_cursor, has_more }`).
- `spent-pay approve <ref> --confirm` / `spent-pay deny <ref> --reason TEXT` / `spent-pay withdraw <work_key> --approval-ref <ref>`.
- `spent-pay resolve <attempt_ref> --lookup` — 2-RPC finalized settlement/expiry check.
- `spent-pay resolve <attempt_ref> --executed --confirm --reason TEXT [--execution-id ID]`
- `spent-pay resolve <attempt_ref> --not-executed --confirm --reason TEXT [--close]`
- `spent-pay resolve <attempt_ref> --close --confirm --reason TEXT`
- `spent-pay resolve <attempt_ref> --replace --confirm --json JSON [--max-amount N]`

## Funding, sweeping & key rotation

- **Standard key, zero lock-in:** `signing_key` is a plain 32-byte secp256k1 EVM private key (no proprietary vault or smart-contract wallet). Keep an independent offline backup of the key and verify the `data.funding` manifest printed by `spent-pay check` and `spent-pay init` (`payer_address`, `chain`, `chain_id`, `asset`, `asset_symbol`, `sum_limit_display`) before funding. Fund only a small spending balance (never your main wallet).
- **Orderly retirement & key rotation:** `spent-pay` intentionally never embeds sweep or arbitrary-transfer RPCs. To retire an authority or recover residual balance cleanly: (1) run `spent-pay pause --reason "retiring"`, (2) wait until `spent-pay health` and `spent-pay list --admin --unresolved` show zero in-flight or unresolved attempts past finality, (3) sweep remaining funds externally (on **Base**, either via a gasless EIP-3009 `transferWithAuthorization` / `receiveWithAuthorization` pull submitted by your main wallet with zero ETH on the authority key or a standard USDC `transfer` with minimal Base ETH gas; on **Tempo**, gas is paid directly in `USDC.e`/`OUSD` with zero ETH needed), and (4) provision a fresh authority root for a new key.
- **Emergency key compromise:** If the host or controller account is suspected compromised: (1) immediately run `spent-pay pause --reason "key_compromise"` (or stop the daemon), (2) **do not wait for pending attempts to finalize** — sweep remaining funds externally right away from your offline backup key to a fresh cold address you control, (3) treat the compromised key as permanently burned and never reuse it, and (4) reconcile any remaining `outcome_unknown` records against on-chain finality afterward.

## Local crash test

Run the self-contained real-process `SIGKILL` crash and 2-RPC reconciliation test offline from a source checkout (zero wallet funds or external network access once Cargo dependencies are fetched):

```sh
cargo test --locked --test crash_corpus \
  real_process_sigkill_mid_paid_dispatch_prevents_double_payment_and_reconciles -- --nocapture
```

See [SECURITY.md](SECURITY.md) for trust boundaries, multi-account Linux/macOS isolation setup, backup/recovery, and verification.

## License

MIT — see [LICENSE](LICENSE).

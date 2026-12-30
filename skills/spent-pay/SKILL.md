---
name: spent-pay
description: Integrate and operate the `spent-pay` local at-most-once x402 and MPP payment authority for agents (Base x402 EIP-3009 and Tempo MPP charge). Use when wiring an agent tool harness around `spent-pay`, onboarding merchants with zero-key `preview --probe`, handling nested input slots and exit codes 0-4, or assisting with approvals, withdrawals, and 2-RPC finalized exit-4 recovery.
---

# Using `spent-pay` Safely

`spent-pay` is a single-host local CLI/daemon payment authority that releases **at most one payment authorization** and dispatches **at most one payment-bearing HTTP request per authorized `(work_key, revision)`** within one surviving local authority (target directory + separate witness file).

For ordinary authenticated API writes without HTTP `402` cryptographic payment authorizations (Stripe, Square, PayPal, GitHub, Slack), use `spent` instead.

## Non-Negotiable Invariants

1. **Tool harness owns `work_key`:** Persist one durable operation ID, target authority, route, and approved parameters *before* first submission, and pass that ID via `--work-key` (1–256 printable non-whitespace ASCII bytes, unique across the authority). `spent-pay` never generates or infers keys.
2. **Reuse exact identity on retry:** Always reuse the exact same authority, caller UID, route, `work_key`, and parameters across timeouts, restarts, retries, and worker handoffs. Never derive `work_key` from LLM output, tool-call IDs, worker IDs, timestamps, or payload hashes.
3. **Never mint a new key after uncertainty:** On exit `4` (`outcome_unknown`, `payment_settled_unfulfilled`, `payment_expired_unexecuted`, `unexpected_unpaid_success`), a timeout, or a lost reply, **stop**. Payment settlement is not proof of fulfillment, an expired authorization is not proof of non-execution, and uncertainty never grants permission to pay again.
4. **Never auto-pin recipients or resolve ENS:** Pin raw EIP-55 `0x...` recipients and token contracts manually in `target.toml` after verifying merchant quotes out-of-band. Never auto-write `target.toml` from live `402` headers and never pass mutable names (`.eth`, `.wei`, `.gwei`).
5. **Respect UID separation and small-balance key custody:** Single-UID mode (`0700`) is for local testing only. Production signing-key isolation and `[routes.<name>.approval]` require multi-account custody (`0711`/`0710` three-account or `0710` two-UID, optionally paired with Linux TPM2 `systemd_credential`), dedicated small-balance signing keys, and external offline key backups.

## First Steps (Zero-Spend Onboarding & Runtime Discovery)

1. **Onboard a merchant before provisioning a key (`$0.00` spent):**
   ```sh
   spent-pay preview <route> --json '{"body":{"query":"example"}}'
   spent-pay preview <route> --probe --json '{"body":{"query":"example"}}'
   ```
   `preview --probe` never loads `signing_key` and never opens SQLite/witness. On `402` parse/pinning/timing mismatch (`recipient_not_allowed`, `fee_limit_exceeded`, `rail_mismatch`, `challenge_invalid`, `unsupported_split_payment`), it exits `3` (`matched: false`) and returns read-only `data.probe.unverified_challenges` showing the merchant's quoted EIP-55 `recipient`, `asset`, `quoted_amount`, and `fee_payer`; on cap refusal (`price_limit_exceeded`, `sum_limit_exceeded`), it exits `3` (`matched: true`) with the parsed quote fields and `within_max_amount` / `within_sum_limit`. Verify out-of-band, pin `target.toml` (add `[authority] allow_sender_fee = true` only when intentionally allowing Tempo `0x76` sender-paid fees), and re-run until exit `0` (`matched: true`).
2. **Provision a small-balance signing key (never printed to stdout), validate offline, and inspect the funding manifest before funding:**
   ```sh
   spent-pay keygen --out "$SPENT_PAY_ROOT/signing_key"
   spent-pay --version
   spent-pay check
   ```
   `keygen --out <path>` is offline-only (zero daemon/RPC/DB surface), requires a controller-owned `0700`/`0710`/`0711` destination directory, writes mode `0400` via `O_CREAT | O_EXCL | O_NOFOLLOW`, and prints only `path`, `mode`, `payer_address`, `key_fingerprint`, and `backup_required: true`. Back up the key offline before funding, verify `data.funding` (`payer_address`, `chain`, `chain_id`, `asset_symbol`, `sum_limit_display`), and fund only a small spending balance (one distinct key per authority root, never your main wallet).
3. **Query live capabilities over `agent.sock` before calling paid routes:**
   ```sh
   spent-pay capabilities
   ```
   Read `asset_symbol`, `asset_decimals`, `allow_sender_fee`, `allowance`, `routes[].{max_amount, query_allowed, body_allowed, path_placeholders}`, `cli.nested_json_slots`, `exit_codes`, and `next_actions`.

## Issuing Calls, Withdrawing Approvals, and Paging

- **Nested `--json` / `--stdin` input object (unlike `spent`'s flat map):** Always wrap request inputs in explicit transport slots: `{"path"?: {...}, "query"?: {...}, "body"?: ..., "idempotency_key"?: "..."}` (unknown top-level keys exit `1`). Prefer `--stdin` in harnesses so payloads stay out of argv:
  ```sh
  printf '%s' '{"body":{"query":"example"}}' | \
    spent-pay call <route> --work-key "<durable-key>" --stdin --max-amount 10000 --wait 30
  ```
  `--max-amount` is an unsigned atomic integer string (convert using `asset_decimals` from `capabilities`, e.g., `6` decimals for `USDC` / `USDC.e` / `OUSD`).
- **Pending approvals & caller withdrawal:** When `call` returns exit `2` (`approval_pending`, `next: "inspect"`), persist `data.approval_ref` alongside your durable intent. Poll with `spent-pay inspect -- "$key"`, or permanently retract before approval:
  ```sh
  spent-pay withdraw "<durable-key>" --approval-ref "<apr-...>"
  ```
  `withdraw` seals a permanent tombstone without spending allowance (`approval_withdrawn` on resubmission).
- **Inspect & cursor pagination:**
  - `spent-pay inspect -- "$key"` exits `3` (`not_found`) for unknown keys. Check `data.work.disposition` first and scan all revisions in `data.work.attempts[]` (never hardcode `attempts[0]`).
  - On a normal green HTTP `200` call (`exit_code: 0`), `fulfillment_outcome: "confirmed"` while `payment_outcome: "unknown"` and `settlement_ref: null`: `data.receipt` is the merchant HTTP payload and `data.payment.merchant_receipt` is the merchant's self-reported payment header, distinct from independent 2-RPC finalized chain settlement (`settlement_ref`).
  - All `spent-pay list` modes return `data: { items, next_cursor, has_more }`; loop passing `--cursor "$cur"` until `has_more` is `false`.

## JSON Envelope, Exit Codes, and Closed `next` Decision Loop

Operational commands emit one compact `contract_version: 1` JSON object (`{contract_version, exit_code, next, error?, retry_after?, data?}`, `error: {code, message}`) and exit `0`–`4`:

- `0` — Completed or replayed (`call` success, `preview`/`preview --probe` match, `keygen`, `withdraw`, `deny`, `approve` settled, `resolve --executed`/`--not-executed`/`--close`, `inspect`, `list`, `health`, `capabilities`, `init`, `pause`, `resume`, `check`).
- `1` — Local config, argument, cursor (`invalid_cursor`), or custody error; no payment admitted.
- `2` — Pending or deferred (`approval_pending`, `in_flight`, `aborted_local`, `paused`, `daemon_unavailable`, `connection_limit`, `min_spacing`, `traffic_restricted`, `circuit_breaker_open`, or durable capacity blocks).
- `3` — Refused (`price_limit_exceeded`, `recipient_not_allowed`, `rail_mismatch`, `fee_limit_exceeded`, `unsupported_split_payment`, `challenge_invalid`, `approval_refresh_mismatch`, `work_binding_conflict`, `work_closed`, `not_found`, `approval_denied`, `approval_withdrawn`, exhausted allowance, `replacement_required`/`blocked_capacity`/`local_abort_limit`, `clock_discontinuity`, `permission_denied`, `unauthorized`).
- `4` — Uncertain, settled-unfulfilled, expired-unexecuted, quarantined, disputed, or storage/continuity/RPC-quorum fault (`outcome_unknown`, `payment_settled_unfulfilled`, `payment_expired_unexecuted`, `unexpected_unpaid_success`, `rpc_quorum_failed`, `disputed`, `storage_fault`, `continuity_failed`). **Do not pay again.**

Branch strictly on `next`:

- `done` — Terminal outcome; stop.
- `inspect` — Run `spent-pay inspect -- "$key"` (or operator `--admin` / `--approval-ref` / `health`); do not resubmit on `in_flight`, `approval_pending`, or `aborted_local`.
- `retry_same_request` — Wait `retry_after` seconds when present, apply bounded backoff, and retry with the identical authority, caller UID, route, `work_key`, and parameters.
- `fix_input` — Fix invalid flags, nested JSON slots, caps, or parameters; on `work_binding_conflict`, resend the original parameters rather than changing keys.
- `operator_required` — Halt automation and escalate to an operator.

## Operator Controls & 2-RPC Finalized Recovery

Operators interact over `admin.sock`:

- **Lifecycle, queue & approvals:** `spent-pay init` (once), `spent-pay run`, `spent-pay health`, `spent-pay pause [--reason "..."]`, `spent-pay resume`, `spent-pay list --admin --needs-action --limit 50`, `spent-pay list --pending-approvals --limit 50`, `spent-pay inspect --approval-ref <apr-...>`, `spent-pay approve <apr-...> --confirm --wait 30`, `spent-pay deny <apr-...> --reason "..."`.
- **Reconciling `outcome_unknown` (exit `4`):**
  1. Run `spent-pay resolve "$attempt_ref" --lookup` against the 2 independent finalized RPCs first (`eth_chainId` mismatch and `rpc_quorum_failed` do not consume lookup budget).
  2. **`payment_settled_unfulfilled`:** Finalized tx hash is recorded in `data.payment.settlement_ref`; replacement (`--not-executed` / `--replace`) is permanently blocked. Verify merchant fulfillment externally, then run `--executed --confirm --reason ...` or `--close --confirm --reason ...`.
  3. **`payment_expired_unexecuted`:** Proven expired past `valid_before_unix` at a common finalized block, but business non-execution is still unproven. Confirm non-execution separately, then run `--not-executed --confirm --reason ...` (add `--close` to terminate without replacing) before `--replace --stdin --confirm < replacement.json`.
  4. **`quarantined_unpaid_success`:** Allow only `--executed --confirm` or `--close --confirm` (moves to terminal `closed`, never `not_executed_closed`).
  5. **Never delete the witness file or restore an older matching SQLite + witness pair.** For key compromise, pause/stop immediately and sweep residual funds externally from offline backup without waiting for finality.

## Authoritative Raw Docs

- README: <https://raw.githubusercontent.com/tomismeta/spent-pay/main/README.md>
- Security model & multi-account setup: <https://raw.githubusercontent.com/tomismeta/spent-pay/main/SECURITY.md>
- Base x402 example config: <https://raw.githubusercontent.com/tomismeta/spent-pay/main/examples/base_x402.toml>
- Tempo MPP example config: <https://raw.githubusercontent.com/tomismeta/spent-pay/main/examples/tempo_mpp.toml>

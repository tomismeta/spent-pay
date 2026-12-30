# Security Model

## Security boundary and limits

Within a surviving local authority, across client retries, concurrent callers, daemon crashes (`SIGKILL`), lost HTTP responses, non-`2xx` post-dispatch responses, RPC divergence, clock jumps, and restarts, `spent-pay` releases at most one payment authorization and dispatches at most one payment-bearing HTTP request per authorized `(work_key, revision)`.

Seven limits bound that guarantee:

- **Wire and settlement boundary:** Once a payment-bearing HTTP request enters the kernel socket, both on-chain settlement and merchant fulfillment are unknown (`outcome_unknown`) until confirmed by a validated merchant `2xx` response (`http_success_validated`), 2-RPC finalized chain reconciliation (`resolve --lookup`), or explicit operator attestation. Payment settlement is not proof of fulfillment, and authorization expiry is not proof of business non-execution.
- **Local durability:** Relies on POSIX `fsync`, SQLite `PRAGMA synchronous = FULL` + `PRAGMA fullfsync = ON`, and the external witness file surviving crashes. Simultaneous loss of both the target root and the external witness requires manual operator reconciliation.
- **Process isolation:** Single-UID mode (`0700`) enforces spend caps, recipient pinning, allowances, and the duplicate-payment fence mechanically against a *confused* agent, not against a *malicious* process running as the same UID. Non-bypassable key isolation requires OS-enforced multi-UID custody (`0710` two-UID or `0711`/`0710` three-account delegated operator).
- **Signing key custody:** Operators provision one dedicated small-balance signing key per authority root (never a main wallet; either externally or via the offline `spent-pay keygen --out <path>` file helper run as the controller UID into a `0700`/`0710`/`0711` directory, which uses `O_CREAT | O_EXCL | O_NOFOLLOW` at mode `0400` and never prints private key bytes) and maintain independent offline recovery custody before funding. The daemon never exposes an RPC to generate, read, export, sweep, or delete keys or credentials, never broadcasts on-chain transactions or sweeps funds, and never resolves mutable name services (such as ENS `.eth` / `.wei` / `.gwei`) — recipients and token contracts are pinned strictly by raw EIP-55 `0x...` address.
- **At-rest sealing & emergency exit:** On Linux hosts with `systemd` and TPM2, `authority.systemd_credential` accepts a TPM2-encrypted credential sealed directly from stdin (with no persistent plaintext file on disk) and decrypted by `systemd` into `CREDENTIALS_DIRECTORY` (RAM-backed/unswappable when supported and permitted by the kernel and service configuration, readable by the controller UID and subject to host `root` as noted above). On macOS, Docker, or generic Linux, `signing_key_file` (`0400`) relies on full-disk encryption (FileVault/LUKS), multi-UID custody (`0710`/`0711`), and excluding key files from unencrypted backups. For orderly retirement, `pause` and drain past finality before sweeping externally; for suspected key compromise, `pause`/stop immediately and sweep residual funds to a fresh cold address without waiting for finality.
- **Upstream and RPC trust:** `spent-pay` cannot prevent a malicious merchant from charging and failing to deliver service, nor prevent collusion between both configured finalized RPC endpoints. Operators must configure 2 independent RPC providers per authority root.
- **Capacity and tombstone budget:** Permanent tombstones (`denied` / `withdrawn` approvals) count toward `limits.max_work_keys` (default `100,000`) to preserve replay safety without unbounded disk growth. Agents permitted on `agent.sock` share that capacity; size `max_work_keys` appropriately and monitor `health.capacity.work_keys_remaining`.

Out-of-scope actors: host `root` / `CAP_DAC_OVERRIDE` / kernel compromise, a compromised controller UID (which owns SQLite, `target.toml`, `signing_key`, and `~/.spent-pay-targets/`), compromised TLS trust roots, simultaneous corruption violating `fsync` across both target root and witness, and simultaneous compromise of both RPC endpoints.

## Accounts, permissions, and sockets

Custody modes:

- **Single-UID (default, root `0700`):** Local development and testing only. Does not isolate `signing_key`, `effects.sqlite3`, or `admin.sock` from same-UID processes. Forbidden whenever any route configures `[routes.<name>.approval]`.
- **Two-UID (root `0710`, owned by `controller:agent_group`):** `agent/` is `0750`, `agent.sock` is `0660`, `admin/` is `0700`, `target.toml` and `effects.sqlite3` are `0600`, `signing_key` (and optional `credential_file`) are `0400`, and `~/.spent-pay-targets/` is `0700`. Agents connect with matching primary effective GID (`SO_PEERCRED` on Linux, `getpeereid` on macOS).
- **Three-account delegated operator (root `0711`, disjoint `admin/` `0710` and `agent/` `0710`):** Separates the daemon controller UID (`spent-pay`), a dedicated `authority.operator_uid` (`spent-pay-ops`), and agent UIDs (`spent-pay-clients`) via disjoint socket directories and OS peer-credential verification with zero group overlap between operator and agent accounts.

### Three-account setup (Linux, recommended for `[approval]`)

Peer authentication (`SO_PEERCRED`) checks the connecting process's effective UID and primary effective GID (not supplementary groups). Creating `spent-pay`, `spent-pay-ops`, and `spent-pay-clients` also matches the unit rendered by `spent-pay service --systemd`:

```sh
sudo groupadd --system spent-pay-ops
sudo groupadd --system spent-pay-clients
sudo useradd --system --home-dir /var/lib/spent-pay --create-home --gid spent-pay-ops --groups spent-pay-clients --shell /usr/sbin/nologin spent-pay
sudo useradd --system --no-create-home --gid spent-pay-ops --shell /usr/sbin/nologin pay-op
sudo useradd --system --no-create-home --gid spent-pay-clients --shell /usr/sbin/nologin pay-agent
sudo chmod 0711 /var/lib/spent-pay
sudo install -d -o spent-pay -g spent-pay-ops -m 0711 /var/lib/spent-pay/tempo-search
sudo install -d -o spent-pay -g spent-pay-ops -m 0710 /var/lib/spent-pay/tempo-search/admin
sudo install -d -o spent-pay -g spent-pay-clients -m 0710 /var/lib/spent-pay/tempo-search/agent
sudo install -d -o spent-pay -g spent-pay-ops -m 0700 /var/lib/spent-pay/.spent-pay-targets
sudo install -o spent-pay -g spent-pay-ops -m 0600 examples/tempo_mpp.toml /var/lib/spent-pay/tempo-search/target.toml
sudo -u spent-pay -- spent-pay keygen --out /var/lib/spent-pay/tempo-search/signing_key
# Back up /var/lib/spent-pay/tempo-search/signing_key offline before funding, or install an existing key with mode 0400
# Set authority.operator_uid = $(id -u pay-op) and uncomment [routes.search.approval] in target.toml
sudo -u spent-pay spent-pay --root /var/lib/spent-pay/tempo-search check
sudo -u spent-pay spent-pay --root /var/lib/spent-pay/tempo-search init
```

### Two-UID setup (macOS)

Create dedicated local accounts (`spentpayctrl` as controller/operator and `spentpayagent` with primary group `spentpayclients`, since `getpeereid` checks the connecting process's primary effective GID; add `spentpayctrl` to `spentpayclients` so the daemon can `chgrp` `agent/`):

```sh
OP_UID=$(id -u spentpayctrl)
sudo chmod 0711 /Users/spentpayctrl
sudo install -d -o spentpayctrl -g spentpayclients -m 0710 /Users/spentpayctrl/tempo-search
sudo install -d -o spentpayctrl -g staff -m 0700 /Users/spentpayctrl/.spent-pay-targets
sudo install -o spentpayctrl -g staff -m 0600 examples/tempo_mpp.toml /Users/spentpayctrl/tempo-search/target.toml
sudo -u spentpayctrl -- spent-pay keygen --out /Users/spentpayctrl/tempo-search/signing_key
# Back up /Users/spentpayctrl/tempo-search/signing_key offline before funding, or install an existing key with mode 0400
# Set authority.operator_uid = $OP_UID in target.toml before check/init
sudo -u spentpayctrl spent-pay --root /Users/spentpayctrl/tempo-search check
sudo -u spentpayctrl spent-pay --root /Users/spentpayctrl/tempo-search init
```

### Process hardening

- Before reading config or keys, `spent-pay` sets `umask(0o077)`, disables core dumps (`RLIMIT_CORE = 0`), sets `PR_SET_DUMPABLE = 0` on Linux and `PT_DENY_ATTACH` on macOS, and installs a redacted panic hook.
- Signing keys are loaded into `Zeroizing` memory buffers, validated for exact `0400`/`0600` controller-owned permissions (`signing_key_file`) or strict `CREDENTIALS_DIRECTORY` regular-file/non-world-accessible checks (`systemd_credential`), and never logged or emitted over IPC.
- Outbound HTTPS uses `aws-lc-rs` hybrid post-quantum TLS (`X25519MLKEM768` with classical fallback) against WebPKI roots, ignores ambient HTTP proxies, enforces non-global IP rejection (`ip_guard`) with post-resolution connect pinning (except explicit loopback test relays), refuses all HTTP redirects (`max_redirects = 0`), and enforces `64 KB` response header bounds and strict JSON parsing with secret-echo detection.
- Target roots are canonicalized with a 100-byte Unix socket path bound; all internal opens (`target.toml`, `signing_key`, `effects.sqlite3`, `agent/`, `admin/`, external witness) reject symlinks (`O_NOFOLLOW`/`O_CLOEXEC`).

## Machine contract boundaries

Each machine boundary carries one private fail-closed identifier with zero format negotiation or legacy migration shims:

- **SQLite durable store (`effects.sqlite3`):** `PRAGMA application_id = 0x53505950` (`SPYP`), `PRAGMA user_version = 1`, plus exact `sqlite_schema` verification. Format mismatches fail closed without suggesting destructive state deletion.
- **External continuity witness (`~/.spent-pay-targets/*.witness`):** Exact literal header `SPENT-PAY-WITNESS-1\n` with monotonic `continuity_seq`, `admission_seq`, `seal_seq`, and `prev_witness_digest` crash-recovery verification.
- **Unix socket IPC (`agent.sock` / `admin.sock`):** Binary preface magic `SPYP` v1 with frame tags `PYRQ` / `PYRP` and Tier-1 `contract_version: 1` JSON envelopes.
- **Human-authored config (`target.toml`):** Unversioned under `deny_unknown_fields`; unknown or legacy keys fail closed at `check`, `init`, and `run`.

## Clock and reconciliation safety

- Approval expiry uses monotonic `effective_now = max(wall_now_unix, durable_clock_high_water_unix, anchor_unix + elapsed_mono_secs)`. Backward wall-clock jumps exceeding `5` seconds latch `clock_discontinuity` until an operator runs `spent-pay resume`.
- 2-RPC finalized reconciliation (`resolve --lookup`) requires exactly two configured RPC endpoints (distinct production hostnames are a basic configuration check, not proof of independent upstream RPC infrastructure), verifies `eth_chainId` matches the pinned chain across both RPCs, agrees on a common finalized anchor `(blockNumber, blockHash, timestamp)`, computes bounded consensus block scan windows across both RPCs (failing closed on excessive bound drift or scan span), and scans contiguous `<= 100`-block chunks while verifying exact cross-RPC `(txHash, blockNumber, blockHash)` and finalized receipt (`status == 1`) agreement on matched settlement/cancellation logs. Pre-finality and `rpc_quorum_failed` checks do not consume `lookup_max_lookups`.
- Base `EIP-3009` reconciliation requires paired `AuthorizationUsed` and `Transfer(from, to, amount)` logs inside the same finalized transaction receipt; when `authorizationState == true` without paired `Transfer`, it returns `ExpiredUnsettled` only if both RPCs prove a matching finalized `AuthorizationCanceled` event and receipt, otherwise failing closed (`rpc_quorum_failed`).
- Tempo `MPP` reconciliation verifies a finalized `TransferWithMemo(from, to, amount, memo)` log and receipt matching the exact per-attempt 10-byte CSPRNG tag committed in `memo[15..25]`. Before returning `ExpiredUnsettled`, it also scans both RPCs for finalized `Transfer(from, ReceivePolicyGuard)` (`0xB10C...`) debits under TIP-1028: an exact 2-RPC match against the attempt's finalized receipt (`Transfer` + `TransferBlocked`) and Tempo `calls` calldata is recorded as `settled` (`payment_settled_unfulfilled`, blocking replacement even if held by a receive policy), and any unexplained or ambiguous guard debit fails closed (`rpc_quorum_failed`).
- Unpaid non-GET challenge probes: when `credential_file` is configured, a durable `probe_sent` fence quarantines both unexpected `2xx` replies and dropped/crashed probes; on credential-free non-GET routes (where operators explicitly attest `unpaid_challenge_safe = true`), unexpected unpaid `2xx` and interrupted `2xx` responses are quarantined, while a dropped probe before any status returns `daemon_unavailable` (`retry_same_request`) with zero payment authorization signed.

## Running the service

- **File descriptors (`RLIMIT_NOFILE`):** Size open-file limits for both independent IPC pools (`max_connections` on `agent.sock`, admin connections on `admin.sock`), outbound merchant and RPC sockets, SQLite WAL files, the external witness, and listeners.
- **`systemd` templates (requires `systemd >= 242`):** Both `service --systemd` and `service --systemd-user` emit `Type=notify` (`NotifyAccess=main`), signaling `READY=1` only after sockets are listening and `STOPPING=1` on graceful drain. `--systemd` emits `User=spent-pay`, `Group=spent-pay-ops`, `SupplementaryGroups=spent-pay-clients`, and `Environment="SPENT_PAY_ANCHOR_DIR=/var/lib/spent-pay/.spent-pay-targets"`; create those accounts/groups (or adjust the unit) before starting. `--systemd-user` is single-UID only.
- **Shutdown:** `SIGTERM`/`SIGINT` stop new admissions, wake accept loops immediately, unlink sockets, and drain active handlers before exiting `0`. Interrupted `admitted` attempts recover as `outcome_unknown` on restart.

## Authority backup

1. Pause admission (`spent-pay pause --reason backup`) and wait for all active senders to settle.
2. Record `canonical_root` from `spent-pay check`, and `authority_uuid` and `admission_seq` from `spent-pay health`.
3. Stop the daemon cleanly (`SIGTERM`) and prevent automatic restart during backup.
4. Capture a consistent SQLite backup (`sqlite3 .backup` or post-checkpoint copy) and copy the matching witness file from `~/.spent-pay-targets/` (or `SPENT_PAY_ANCHOR_DIR`).
5. Store backups with the same access controls as the target root, and keep signing keys strictly separate from operational logs.

## Authority recovery

**Stale-pair warning (consistency != freshness):** A matching database and external witness prove consistency between those two files, not freshness. Restoring an older matching pair can silently erase knowledge of later payment authorizations, allowance debits, tombstones, or closeouts.

- Never run the original authority and a restored copy concurrently, and keep callers isolated until recovery completes.
- Preserve any surviving newer external witness; never delete or fabricate a witness to bypass a continuity error (`witness continuity mismatch`).
- Restore the target directory at its original canonical path with controller ownership and `0700`/`0710`/`0711` permissions (`target.toml` and `effects.sqlite3` `0600`).
- After startup, run `spent-pay health`, `spent-pay list --admin --needs-action`, and `spent-pay list --pending-approvals`, reconcile any uncertain payments against 2-RPC on-chain finality, and run `spent-pay resume` only after reconciliation.

## Verification

Source-checkout verification commands:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo kani --manifest-path formal/kani/Cargo.toml --jobs 4 --output-format terse
cargo audit --deny warnings
```

- **Executable golden contract (`tests/contract_golden.rs`, `tests/fixtures/*.json`):** Pins `contract_version: 1` parity, wire/domain/topic/fee vectors, payment object fields, and bundled `examples/*.toml` validation.
- **Crash corpus (`tests/crash_corpus.rs`):** Real-process `SIGKILL` mid-paid-dispatch and SQLite/witness-rename crash recovery tests.
- **Stateful simulator (`tests/stateful_sim.rs`):** Seeded blind-wire fault simulation across Base `x402` and Tempo `MPP`.
- **Security hardening & plumbing (`tests/security_hardening.rs`, `tests/unit_plumbing.rs`):** Multi-account custody, post-TLS pre-wire gates, live root-drift refusal, secret redaction, 2-RPC `eth_chainId`/settlement/cancellation reconciliation, clock discontinuities, and `systemd_credential` bounds.
- **Kani formal verification (`formal/kani/`, 15 harnesses):** Verifies orthogonal `(payment_outcome x fulfillment_outcome)` transitions, closeout precedence, health action buckets, Tempo fee bounds and 48-bit expiring nonces, traffic/breaker math, and non-public IP blocking.

## Reporting security issues

Report vulnerabilities privately to the repository maintainer with reproduction details and affected version rather than opening a public issue.

# octopus-guard

Transactional safety wrapper and 0-token watchdog for making declarative configuration changes to an [Octopus](https://github.com/mersinvald-agent/Octopus-SI-OS) runtime with an external dead-man's switch auto-rollback.

Zero external dependencies — pure Python 3 standard library.

## How it works

1. **`begin`** takes a fast, deduplicated snapshot of **only declarative state** under `--home` (default `~/.octopus`):
   - `registry/`
   - `state/` (excluding live `state/runtime-instance/`, sockets, and transient lock/tmp files)
   - `client/package-state/`
   - `interfaces/*/environment.json` (with strict `0600` permission preservation)
   - `host.json`

   It **never** snapshots or modifies `ledger/` (append-only movements and proofs remain untouched), `app-server-control/`, or runtime logs.

   It then arms an external transient `systemd --user` timer (`octopus-guard-rollback-<tx_id>.timer`) that fires `octopus-guard rollback <tx_id> --reason ttl_expired` if the transaction is not committed before `--ttl` expires.

2. **`verify`** checks declarative JSON integrity (including `octopus_os.json`), `octopus doctor --json`, `octopus status --json`, `octopus packages check --json` (unless `--allow-package-drift`), and an optional `--smoke-cmd`.

3. **`commit <tx_id>`** runs `verify` under an exclusive `fcntl.flock` lock. If all gates pass, it atomically marks the transaction `committed`, records the snapshot as `last_known_good`, and disarms the systemd timer. If any gate fails, the dead-man's switch remains armed (or rolls back immediately with `--auto-rollback-on-fail`).

4. **`rollback <tx_id|latest>`** is serialized via `fcntl.flock` and fully idempotent (if `<tx_id>` is already `committed`, a racing timer exits `0` quietly). Otherwise it disarms the timer, saves a postmortem copy of the broken state to `failed/<tx_id>/`, atomically syncs declarative files back from the snapshot (deleting extraneous added files and enforcing `0600` on `environment.json`), restarts `octopus.service` when needed and waits up to 45s for readiness, runs post-rollback `doctor`/`status`, and sends a 0-token Telegram alert directly via Bot API (reading `TELEGRAM_BOT_TOKEN` from `interfaces/world_telegram/environment.json`, never logging the token).

   Rollback compares SHA-256 and restores only changed, deleted, or added declarative files.
   Pass repeatable `--scope RELPATH` on `begin` to narrow manual and automatic rollback,
   or on `rollback` to select paths for that invocation. Paths are relative to Octopus Home;
   traversal and symlink parents are refused. Scope is not a transaction write log: unrelated
   edits **within** the selected scope are still eligible.
   By default, changed, added or deleted `state/runs/*.json` are left alone and reported
   under `restore.skipped_live_runs` (with a warning). A directory scope does not opt in.
   An exact run-file scope opts in for that run only; manual `rollback --include-live-runs`
   opts in for all run files within scope. Use either opt-in only when the run has not
   advanced in the ledger since the snapshot. The timer never sets `--include-live-runs`.

5. **`healthcheck`** runs `reconcile`, checks `octopus.service` / MainPID, bounded `octopus status --json`, and read-only `provider_health` diagnostics (Home crash-loop detection, `ledger-cursor.json` lag detection, and `deferred-provider-turn` poison-pill detection) on a 3-minute systemd timer. After 2 consecutive failures with no active transaction, it sends a rate-limited (15 min) 0-token Telegram alert, and sends a recovery notice once healthy again.

## Usage

```bash
# 1. Start a guarded transaction (120s dead-man's switch)
TX=$(octopus-guard begin --ttl 120 --reason "update interface descriptor")

# 2. Apply your declarative edit ...

# 3. Verify and commit (disarms timer and marks last_known_good)
octopus-guard commit "$TX"

# Or verify standalone:
octopus-guard verify --json
octopus-guard verify --allow-package-drift --smoke-cmd "test -f ~/.octopus/host.json"

# Manual rollback of an active tx or the latest known-good snapshot:
octopus-guard rollback "$TX" --reason "manual_abort"
octopus-guard rollback latest

# Check active transactions, last_known_good, and healthcheck timer:
octopus-guard status --json

# Run healthcheck manually:
octopus-guard healthcheck --json
```

## State directory (`~/.local/state/octopus-guard/`, `0700`)

- `snapshots/<tx_id>/` — declarative snapshot (`data/` + `manifest.json`), keeping the latest 20 (cross-snapshot hardlink deduplicated; active and `last_known_good` snapshots are protected from rotation).
- `active/<tx_id>.json` — active transaction metadata.
- `completed/<tx_id>.json` — committed or rolled-back transaction records.
- `failed/<tx_id>/` — postmortem copy of broken declarative state saved before rollback.
- `last_known_good.json` — pointer to the latest committed snapshot.
- `healthcheck-state.json` — consecutive failure counter and alert cooldown state.
- `history.jsonl` — append-only audit log of `begin`, `commit`, `rollback`, and `healthcheck` events.

## Systemd user units

Install `systemd/octopus-healthcheck.service` and `systemd/octopus-healthcheck.timer` into `~/.config/systemd/user/`:

Configure Telegram alert routing (optional, 0-token direct Bot API) in `~/.config/octopus-guard/config.json` (`0600`):

```json
{
  "telegram_chat_id": -1001234567890,
  "telegram_thread_id": 7
}
```

Or via environment variables `OCTOPUS_GUARD_TELEGRAM_CHAT_ID` and `OCTOPUS_GUARD_TELEGRAM_THREAD_ID`. The bot token is read from `<home>/interfaces/world_telegram/environment.json` and is never logged.

```bash
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
export DBUS_SESSION_BUS_ADDRESS="unix:path=${XDG_RUNTIME_DIR}/bus"
systemctl --user daemon-reload
systemctl --user enable --now octopus-healthcheck.timer
systemctl --user is-active octopus-healthcheck.timer
```

## Testing

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT

### Reboot recovery and watchdog

On a host where the systemd user manager runs at boot (linger enabled),
install and enable the supplied healthcheck timer. It runs once after boot
and every three minutes. The zero-model watchdog reconciles **before**
considering alert suppression, checks `octopus.service` and its MainPID,
and bounds the CLI readiness probe to 15s. Full doctor/package checks are
reserved for change gates and doctor runs after rollback. Run
`octopus-guard reconcile` manually for immediate recovery or use
`octopus-guard alert-self-test` for a no-network routing/metadata check.
Expired rollbacks log `rollback_applied` independently of
`post_rollback_healthy`. A scoped begin captures only its selected files;
an exact named run path is an explicit opt-in to restoring that run.

### Versioned binary bundles

Use `binary-snapshot TAG --root ROOT --include RELPATH ...` with explicit
distribution and installed executable paths. Whole included directories
are recursive and must not overlap the bundle directory. The command
checks file identity and SHA-256 again before publishing. `verify-bundle TAG`
checks inventory, SHA-256 and modes; `binary-stage TAG --destination NEWDIR`
creates a verified offline generation without modifying or restarting
the installation. Activation is an explicit deployment step: stop consumers
and use the host's supported installation/switch procedure, then check
readiness. A bundle is not a declarative transaction or a ledger backup.

### Six-hour runtime audit

On installations with the local `octopus-turn-error-watch` collector, copy
`systemd/octopus-runtime-audit.{service,timer}` to the user systemd unit directory
and enable the timer. It runs at 00:00, 06:00, 12:00 and 18:00 UTC and catches a
missed calendar event on activation. The collector queries the local ledger
read-only and writes `audit-reports/latest.md` and `latest.json` beside the script.
It keeps local-only peer timing metrics separate from alert-worthy incidents.

Run `python3 -B runtime-audit.py` for a manual report without notifications;
`--dry-run` also skips report writes. Only the scheduled `--notify` invocation
can send a deduplicated Telegram alert on critical findings.

### Binary bundle directory inventory

New `binary-snapshot` archives use manifest v2: it records each included
directory (including empty directories and included files' ancestors) and its
mode, in addition to file bytes and modes. Verification and staging check the
complete inventory. Legacy v1 archives remain readable, but cannot recover
directories not captured at the time. Re-capture both A and B from intact
generations under new tags before using pre-fix archives for a rollout.

## Paired Linux user-service rollout

```text
octopus-guard paired-rollout --plan PLAN.json [--smoke-cmd COMMAND] [--state-dir DIR] [--json]
octopus-guard paired-gc PAIR_ID [--apply] [--state-dir DIR] [--json]
octopus-guard paired-status PAIR_ID [--state-dir DIR] [--json]
octopus-guard paired-rollback PAIR_ID [--state-dir DIR] [--json]
```

The pair owns the declarative transaction; do **not** use ordinary `commit`,
`rollback` or `reconcile` to try to recover one half. A completed declarative
commit is the durable point of no return, even if the coordinator dies before
writing its final journal entry. `paired-rollback` on a committed pair is a
no-op. To move away from a committed generation, plan a new rollout.

Plan fields:

| Field | Contract |
| --- | --- |
| `home`, `install`, `bundles` | Disjoint canonical absolute paths. A and B are complete verified `binary-snapshot` tags in `bundles`, with a standalone Linux Octopus launcher. |
| `a`, `b` | Distinct tags; the actual current install must match A's full inventory, modes and bytes. Candidate B supplies the reviewed `safe-self-update.cjs`. |
| `unit`, `unit_dir` | Target systemd user service. Unless `exec_wrapper` is set, `ExecStart` must name the exact install's `octopus` and explicit Home. Use `$HOME/.config/systemd/user` (shared default guard state) for persistent units, or `$XDG_RUNTIME_DIR/systemd/user` with a disposable `octopus-guard-test-*.service` for a rehearsal. |
| `packages`, `scope` | Exact package IDs plus every old and new `registry/<kind>/<owner>` and `client/package-state/receipts/<id>.json` scope. The coordinator checks owners against Candidate B's package source and installed receipts. Broad scopes, `state/runs` and `ledger` are not accepted. |
| `package_status_sha256` | SHA-256 of the reviewed complete Candidate B result in the selected digest mode, canonicalized as UTF-8 `json.dumps(doc, sort_keys=True, separators=(",", ":"))` (Python defaults, no newline). The coordinator rejects baseline drift, unexpected skipped operations or a different repair set. |
| `package_digest_mode` | Optional: `status` (default; existing full byte-level pin) or `review` (Candidate B's `packages review --json`, requires support). The owner keeps shipped paths, configs, executables, non-collection owners, sources and receipts pinned; only owner-declared collection data may change between reviews. Real `packages sync` still uses full byte-level compare-and-swap preimages. No fallback or automatic re-pinning. |
| `preflight_cmd`, `smoke_cmd` | Trusted shell checks without embedded credentials. They receive `OCTOPUS_HOME` and the explicit `OCTOPUS_BIN`. Preflight must prove drain, ingress/other writers fenced, and any host-specific prerequisites; it is run twice. Smoke must verify the actual upgraded client/model/tool routes as appropriate, not just process liveness. Both must return zero. |
| `immutable`, `node`, `ttl` | Optional Home-relative non-secret file SHA-256 map, Node executable outside the install, and forward deadline (seconds, default 900). GNU `timeout` is required. |
| `exec_wrapper` | Optional object with `path`, `sha256`, and boolean `via_sudo`. The canonical regular file is digest-pinned and must reference the exact Octopus binary and Home (or `HOME=/parent` for `/parent/.octopus`). The user-unit command must be exactly the wrapper, or exactly `/usr/bin/sudo -n <wrapper>` when declared. The coordinator only validates the existing command; it does not invoke sudo itself. |
| `expected_skipped` | Optional exact set of `{"id":"package","action":"repair"}` records, default `[]`. Both preview and applied sync must match by ID and action; duplicates, selected packages and `review_local_changes` are refused. |
| `ready_timeout` | Optional readiness budget in seconds (integer, 30–900, default 75). The forward wait is still bounded by the rollout deadline. |
| `writer_anchors` | Optional list of offline pre-start writer anchors (`[{"interface": "...", "run_id": "...", "timeout_seconds": 600}]`; `timeout_seconds` optional, integer 30–1800, default 600). When non-empty, preflight requires an executable `app/build/cli/runtime/bin/octopus-writer-anchor` in Candidate B before stopping the service, and the stopped phase runs `issue` (if `<home>/interfaces/.life-ownership/<blake3(interface)>.seal` is absent) or `rotate <prev_digest>` (if present) after binary swap and package sync, before starting Candidate B. Any failure or timeout fails closed and triggers the standard paired rollback; any already written anchor files remain untouched and safe for A. Increase `ttl` (up to 3600s) when `issue` and cold boot share the rollout window. |

Node is passed to verification, readiness and site checks through
`OCTOPUS_NODE` and a prepended Node directory in `PATH`, including in the
independent watchdog's user-systemd environment.

The coordinator fences competing guard mutations under the guard lock before
stopping the target. After stop it rechecks the candidate plan and takes the
scoped snapshot, so the final background memory writes on A are in the rollback
image. The declarative transaction has a later deadline and **no independent
declarative timer**. Before stopping the target, the coordinator verifies
the staged B inventory, distribution roots, package library, executables and
the staged CLI's `--version`. A persistent calendar watchdog with a frozen
runner is armed before stopping the target. A recovery calendar
edge also covers a user manager that missed or interrupted the first firing;
the manager must be enabled/running for any user timer to operate. A systemd
condition blocks starts while the fence marker exists. Recovery stops the
target, recovers any incomplete Candidate B package transaction through its
owner, restores verified A (checked `.prev` or independent staged A), restores
and checks the scoped snapshot, then clears the unit's start-rate limit,
starts and verifies the target. Scoped restore and verification both leave
`.octopus-publication` bookkeeping out of the declarative comparison. The journal
records `rollback_applied` and `service_healthy` separately. If integrity or
recovery fails before startup, the service is left fenced; inspect the paired
journal and watchdog service instead of manually starting it.

For a memory-writing Home, run Candidate B's verified helper outside the live
generation with `packages review --install-dir=/path/to/B --home=/path/to/Home --json`.
Independently review the output and pin its canonical hash with
`"package_digest_mode": "review"`. This is not an authorization to accept a
new code/config fingerprint. The site preflight must still fence any writers
outside the stopped target. Use `status` for candidates without owner review.

The Guard package **gate** (not the Octopus CLI or package sync) accepts a
drift-only report for valid, already materialized runtime memory JSON in
`driver.system_room` → `artifact/artifact-system-library`. It requires no
issues or transfers, valid receipts, a readable shipped-file inventory, and
checks that each modified file is non-shipped, non-executable, an unchanged
mode, non-symlink, and matches its memory schema. Missing files, mode changes,
other packages and shipped files still fail. The gate preserves the raw
`packages check` result and lists the exception as
`ignored_runtime_memory_files`. Paired health refusals expose failed gates
and short reasons.

Use `paired-gc PAIR_ID` to preview archival for the newest committed or
successfully restored pair. `--apply` moves only verified siblings and that
pair's private staging/work tree under `.octopus-gc-PAIR_ID` alongside the
install; no files are deleted and neither the service nor Home is modified.
It requires no active guard or package transaction, a matching journal and
inventory, and currently passing live gates. Unknown staging or modified
siblings are refused. Remove the archive later under the site's retention
policy after inspection; it is not a substitute for a reviewed rollback pair.

The live install's sibling `<install>.staging`, `<install>.prev` and
`<install>.failed` paths must be absent at entry. Previous and failed
generations and the independent recovery stage are retained for diagnostics;
review and archive them before another rollout. Do not run other install or
package writers against the target while it is enrolled. The coordinator does
not itself drain unrelated ingress or certify any candidate for production.

To rehearse on temporary paths and disposable **real user-systemd units**:

```sh
export XDG_RUNTIME_DIR="/run/user/$(id -u)" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u)/bus"
python3 -B tests/paired_systemd.py --swap-helper /offline/candidate/app/scripts/safe-self-update.cjs
```

The rehearsal uses the real swap/rollback helper, small package/CLI fixtures,
and exercises success past deadline, smoke-fail rollback (including publication
metadata), SIGKILL recovery from an independent timer, recovery from systemd's
start-rate limit, and rejection of an incomplete stage without stopping A.
The fixture boots an archive staged through the ordinary CLI with an empty
`registry/interface`. It does not exercise the production package set or
authorize a live rollout.

## Stall diagnostics and native Stop recovery (Linux)

```sh
octopus-guard diagnose-stalls --json
octopus-guard recover-stalls --json --run run_EXACT_ID
octopus-guard recover-stalls --json --run run_EXACT_ID --apply [--notify]
```

`diagnose-stalls` reads the selected Home and Linux process evidence without
opening a Guard transaction or writing Octopus state. Findings are separate
from the four standard `verify` gates. `ok` describes scan availability; check
`incidents` for findings. Defaults: a 300s deferred-queue age, CPU at least 50%
in a 2s sample **and** over process lifetime, and process and unchanged
pending/cursor evidence at least 600s old. This is a bounded bootstrap signal,
not a continuous 10-minute CPU trace. No ledger JSONL scans: continuity is
looked up by the current run's exact authored artifact via read-only SQLite;
live process identity includes PID, start ticks and exact interface var dir.

Recovery is dry-run unless explicitly applied to one exact run in the shared
default Home and Guard state. It does not act on CPU or Telegram findings.
It requires a healthy running user service, no active or unfinished Guard
transaction, an idle run and a known provider with no active children or
result-input binding. It rechecks evidence before native `octopus stop`
(`--no-start`), and holds the paired/Guard locks while the attempt is in flight.
A 0600 journal records intent before submission and enforces 15 minutes per
run, including ambiguous outcomes. Stop admission or an acknowledgement
alone is not clearance: the report distinguishes that from disappearance of
pending continuity or release of the observed deferred items. Polling is
bounded by `--timeout` (default 145s). `--notify` is apply-only and reports
actual attempts to the configured Telegram Ops destination, topic 7.

Guard cannot make native Stop an atomic compare-and-stop against arbitrary
concurrent Octopus inputs. Enable automation only for explicitly approved
runs; test the mount, client scope and Stop behavior in an isolated canary.

## Provider coma / poison-pill healthcheck & quarantine

`octopus-guard healthcheck` (and read-only diagnostics in `octopus-guard reconcile`)
includes a read-only `provider_health` gate covering three failure modes that
`octopus status --json` alone can miss:

1. **`provider_crash_loop`** — inspects `interfaces/<provider>/interface-life.stderr.<unix_ns>.<pid>.<counter>.log`
   within a sliding window (`--crash-window`, default `3600s`). Triggers for Home
   providers (`world_provider_*_home_*`) on `>= 3` distinct PIDs (`--crash-pid-threshold`),
   `>= 2` fatal stderr logs, or a fatal error in the latest stderr log (`provider failed`,
   `provider could not resume queued movement`, `exited with`, `panic`, `FailedClosed`, etc.).
   With `--all-providers`, non-Home worker providers are also checked and require fatal
   matches so normal idle turn recycles do not false-alarm.
2. **`provider_cursor_lag`** — compares `interfaces/<provider>/ledger-cursor.json`
   (`seq` / `next_seq` and mtime) against the last ~64 KiB tail of `ledger/movements.jsonl`
   (never scanning the full ledger) and read-only `ledger-index.sqlite` (`mode=ro`).
   Triggers only when cursor age `>= 900s` (`--cursor-lag-age`) **and** either
   unconsumed movements addressed to that interface have waited `>= 900s`, or sequence lag
   `>= 200` (`--cursor-lag-seq`) is corroborated by an active `deferred-provider-turn` or
   `provider_crash_loop`. Healthy idle or retired Home interfaces with zero pending
   addressed movements do not false-alarm.
3. **`deferred_turn_poison_pill`** — scans `interfaces/world_provider_*/deferred-provider-turn/<seq>.json`.
   Triggers immediately (`crit`) if a matching terminal `turn.error` (`will_retry: false`,
   `source_movement_seq == seq`) already exists in read-only `ledger-index.sqlite`,
   `emitted/turn_error-*.artifact.json`, or the `movements.jsonl` tail; or if an entry
   remains stuck on disk longer than `--deferred-age` (default `300s`) without an active
   long-running turn in progress.

`healthcheck` is strictly read-only and never deletes or moves deferred-turn files.
To quarantine confirmed poison-pill files (`terminal_error_found: true`) safely:

```sh
# Dry-run preview (default; creates no files or locks)
octopus-guard quarantine-poison-pills --json

# Apply (requires stopped target provider and no active guard/paired transaction)
octopus-guard quarantine-poison-pills --apply --json
```

`--apply` moves only confirmed poison-pill files atomically into
`<home>/tmp/quarantined-deferred-provider-turn/<interface>-<seq>.json`.

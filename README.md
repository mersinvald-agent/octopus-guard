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

5. **`healthcheck`** runs `status` + `doctor` + declarative JSON checks on a 3-minute systemd timer. After 2 consecutive failures with no active transaction, it sends a rate-limited (15 min) 0-token Telegram alert with the recovery command `octopus-guard rollback latest`, and sends a recovery notice once healthy again.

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

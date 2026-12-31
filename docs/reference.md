# proc-janitor reference

Configuration, every command, and the safety guarantees. For how detection works, see [How it works](how-it-works.md).

## Configuration

Config file: `~/.config/proc-janitor/config.toml` (all platforms), or `$PROC_JANITOR_CONFIG` if set — useful for a second profile.

```toml
# How often to scan (seconds, 1–3600)
scan_interval = 5

# Wait time before killing a new orphan (seconds)
grace_period = 30

# Time to wait after SIGTERM before SIGKILL (seconds)
sigterm_timeout = 5

# Target process patterns (regex)
targets = [
    "^([^ ]*/)?claude( |$)",                  # Claude Code
    "node [^ ]*/claude(-code/[^ ]*)?( |$)",   # Claude Code installed with npm
    "node.*mcp",                              # MCP servers run by node
]

# Never kill these (regex)
whitelist = [
    "node.*server.*[.][cm]?[jt]s",  # Servers started from a script, such as node server.js
    "pm2",                          # Process managers
    "claude (daemon|bg-)",          # claude --bg sessions
]

# Require evidence that the process's session is gone, not just PPID=1
# (see "Orphan Evidence" in docs/how-it-works.md). On in the claude preset, off otherwise.
require_dead_session = true

[logging]
enabled = true
path = "/Users/you/.proc-janitor/logs"  # absolute path required (~ not expanded)
retention_days = 7
```

Edit with: `proc-janitor config edit`

### Environment Variable Overrides

Every config option can be overridden via environment variables. Values outside the valid range are rejected with a warning and the default is kept.

| Variable | Valid Range | Example |
|----------|------------|---------|
| `PROC_JANITOR_SCAN_INTERVAL` | 1–3600 | `10` |
| `PROC_JANITOR_GRACE_PERIOD` | 0–3600 | `60` |
| `PROC_JANITOR_SIGTERM_TIMEOUT` | 1–60 | `15` |
| `PROC_JANITOR_TARGETS` | comma-separated regexes | `"python.*test,node.*dev"` |
| `PROC_JANITOR_WHITELIST` | comma-separated regexes | `"safe1,safe2"` |
| `PROC_JANITOR_REQUIRE_DEAD_SESSION` | `true` / `false` | `true` |
| `PROC_JANITOR_CONFIG` | path to a config file | `"/etc/pj/work.toml"` |
| `PROC_JANITOR_LOG_ENABLED` | `true` / `false` | `false` |
| `PROC_JANITOR_LOG_PATH` | path under `$HOME` | `"/Users/you/.proc-janitor/logs"` |
| `PROC_JANITOR_LOG_RETENTION_DAYS` | 0–365 | `14` |

`PROC_JANITOR_LOG_PATH` is validated for safety: directory traversal (`..`), system paths (`/etc/`, `/usr/`, etc.), and paths outside `$HOME` are rejected. `/var/log/` is allowed as a standard log location.

## Common commands

```bash
# Create a config file with explanations
proc-janitor config init

# Detect orphaned processes (safe, no killing)
proc-janitor scan

# Watch mode: continuously scan every 5 seconds
proc-janitor scan --watch 5

# Preview what would be killed (no signals sent)
proc-janitor clean --dry-run

# Kill all detected orphans (asks for confirmation on a terminal)
proc-janitor clean

# Kill only specific PIDs
proc-janitor clean --pid 12345 67890

# Kill only orphans matching a pattern
proc-janitor clean --pattern "node.*mcp"

# Kill only orphans older than 5 minutes
proc-janitor clean --min-age 300

# Interactive mode: confirm each kill
proc-janitor clean --interactive

# Start the daemon (runs in background)
proc-janitor start

# Check status
proc-janitor status

# Stop the daemon
proc-janitor stop

# Restart the daemon (stop + start)
proc-janitor restart

# Reload config without restart (send SIGHUP)
proc-janitor reload

# View cleanup statistics (last 7 days)
proc-janitor stats
proc-janitor stats --days 30

# View process tree filtered by pattern
proc-janitor tree --pattern "node"

# Diagnose issues
proc-janitor doctor

# Generate shell completions (add to your .zshrc/.bashrc)
proc-janitor completions zsh > ~/.zfunc/_proc-janitor

# Get JSON output
proc-janitor -j status
proc-janitor -j config show
proc-janitor -j scan
```

## CLI Reference

### Global Options

| Option | Short | Description |
|--------|-------|-------------|
| `--json` | `-j` | Output results in JSON format (supported by: `status`, `config show`, `scan`, `clean`, `stats`) |
| `--quiet` | `-q` | Suppress non-essential output (hints, spinners). Useful for scripts and cron jobs. |

### Core Commands

| Command | Description |
|---------|-------------|
| `start [-f\|--foreground] [-d\|--dry-run]` | Start the daemon. With `--dry-run`, scan and log without killing. |
| `stop` | Stop the daemon |
| `status` | Show daemon status (systemctl-style with uptime) |
| `scan [-w\|--watch SECS]` | Detect orphaned processes (safe, no killing). With `--watch`, continuously scan at interval. |
| `clean [--pid PIDs] [--pattern REGEX] [-i\|--interactive] [-d\|--dry-run] [-y\|--yes] [--min-age SECS]` | Kill orphaned target processes (all by default, or filter by PID/pattern/age). On an interactive terminal it lists the targets and asks for confirmation first; `-y` skips the prompt, `-i` confirms each kill, `-d` only shows what would be killed. |
| `restart [-f\|--foreground] [-d\|--dry-run]` | Restart the daemon (stop + start) |
| `reload` | Reload daemon configuration (sends SIGHUP, no restart needed) |
| `exec [--sigterm-timeout SECS] -- <command>` | Run a command that cannot outlive the terminal that started it. See [Prevention](how-it-works.md#prevention-proc-janitor-exec). |
| `stats [--days N]` | Show cleanup statistics from the last N days (default: 7). Supports `--json`. |
| `tree [-t\|--targets-only] [-m\|--pattern REGEX]` | Visualize process tree (optionally filter by regex pattern) |
| `logs [-f\|--follow] [-n N]` | View logs (N: 1–10000, default 50) |
| `version` | Show version and build information |
| `doctor` | Diagnose common issues and check system health |
| `completions <shell>` | Generate shell completions (`bash`, `zsh`, `fish`, `powershell`) |

### Config Commands

| Command | Description |
|---------|-------------|
| `config init [--force] [--preset NAME] [-y\|--yes]` | Create config (auto-detects orphans, or use preset: `claude`, `dev`, `minimal`). Use `--yes` to skip prompts. `--list-presets` to see available presets. |
| `config show` | Display current config |
| `config edit` | Edit config in `$EDITOR` (validates after save, supports flags like `code --wait`) |
| `config env` | Show all environment variable overrides with current values |
| `config validate` | Validate configuration file and show a summary |

### Session Commands

Track related processes as a group. Each tracked PID stores its start_time for PID reuse detection — session cleanup verifies process identity before sending signals, even hours after registration.

`session clean` has two modes, which differ in how much they trust the caller:

| Session state | What is killed |
|---------------|----------------|
| Has explicitly tracked PIDs | Those PIDs and their whole subtrees, **without** pattern filtering — naming a PID via `session track` is consent |
| Nothing tracked | Descendants of the session's parent that match a target pattern and are not whitelisted — the same rule `scan` uses |

The second mode is what makes the [shell integration](../integrations/shell-integration.sh) useful: a shell registers one session at startup and runs `session clean` on exit, so closing the terminal cleans up the target processes it started and nothing else. With no target patterns configured it kills nothing.

```bash
proc-janitor session register --name "my-session" --source terminal
proc-janitor session register --id custom-id --name "dev" --source vscode --parent-pid 1234
proc-janitor session track <session-id> <pid>
proc-janitor session list
proc-janitor session clean <session-id> [--dry-run]
proc-janitor session unregister <session-id>
proc-janitor session auto-clean [--dry-run]
```

Supported `--source` values: `claude-code`, `terminal`, `vscode`, `tmux`, or any custom string.

## Daemon Features

### Config Auto-Reload

The daemon watches `config.toml` for changes and automatically reloads when the file is modified. No restart needed — just edit and save.

### Desktop Notifications (macOS)

When the daemon kills orphaned processes, it sends a macOS notification via Notification Center showing how many processes were cleaned.

### Cleanup Statistics

Every cleanup action is recorded to `~/.proc-janitor/stats.jsonl` as append-only JSON Lines. Each entry includes a timestamp, the number of processes cleaned, and details of each kill (PID, name, signal used, success/failure). The file is automatically rotated (to `stats.jsonl.old`) when it exceeds 5 MB.

## macOS LaunchAgent

Auto-start on login:

```bash
# Install (done automatically by install.sh)
launchctl load ~/Library/LaunchAgents/com.proc-janitor.plist

# Uninstall
launchctl unload ~/Library/LaunchAgents/com.proc-janitor.plist
```

## Safety

- **Whitelist protection** — matching processes are never killed
- **System PID guard** — PIDs 0, 1, 2 are always protected
- **Grace period** — orphans get time to self-cleanup before termination
- **PID reuse mitigation** — verifies process identity (start_time) before sending signals, including session-tracked PIDs
- **Daemon identity verification** — `stop` confirms the PID file points to an actual proc-janitor process before sending signals
- **Symlink protection** — refuses to write to symlinks at predictable paths (`~/.proc-janitor/`), preventing local symlink attacks
- **TOCTOU-safe session store** — exclusive file lock held across full read-modify-write cycle
- **Guided setup** — shows a helpful hint when no target patterns are configured, guiding users to `config init`
- **Safe by default** — with no config file, targets are empty and nothing is killed; the daemon refuses to start until you run `config init` (or set `PROC_JANITOR_TARGETS`)
- **Confirm before killing** — interactive `clean` lists targets and prompts on a terminal (`-y` to skip, `-d` for a dry-run); non-TTY usage (scripts/cron) proceeds unprompted
- **Scan before clean** — `scan` is always safe (detection only), `clean` is always destructive (with optional filters)
- **Atomic file operations** — config and session data use file locking with fsync for crash safety
- **File permissions** — `~/.proc-janitor/` is created with `0o700` and the config file is written with `0o600` (owner-only access)
- **Outdated preset warning** — `doctor` and `start` warn when the config still has the bare `claude` pattern from before 0.10.4 without `require_dead_session = true`
- **Audit logging** — every termination is recorded to the rotating log (`~/.proc-janitor/logs/proc-janitor.<date>.log`, subject to `retention_days`) and to `stats.jsonl`, with timestamps, PID, and the signal used
- **Supervisor logs are left alone** — `launchd.log` / `launchd.err` / `daemon.out` / `daemon.err` are written by launchd, systemd, or the daemonizer, which hold those files open; proc-janitor never rotates or deletes them (deleting a file the supervisor has open would silently discard all further output). They are unrotated, so `doctor` warns when one exceeds 10 MiB and tells you how to truncate it

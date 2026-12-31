# How proc-janitor works

The [README](../README.md) covers installing and using proc-janitor. This page explains what it does underneath and why.

## The detection loop

```
Discovery pass (every scan_interval, default 5s):

1. Scan process table for PPID=1 processes
2. Match against target patterns (regex)
3. Skip whitelisted processes
4. Wait grace period (default 30s) to avoid false positives
5. Send SIGTERM → wait → SIGKILL if unresponsive
6. Log everything

Between passes the daemon is not merely asleep — it is watching:

  • the PARENTS of processes that match a target but are not orphans yet
    → their exit is the instant a process becomes an orphan
  • tracked orphans themselves
    → so one that exits on its own leaves the grace-period map immediately
```

### Reacting without polling

A process becoming an orphan is an *event*, and macOS will report it: kqueue's
`EVFILT_PROC`/`NOTE_EXIT` watches any PID unprivileged. The daemon sleeps on
those notifications instead of only on a timer, so it notices the moment your
terminal dies rather than at the next tick.

Measured end-to-end (parent killed → orphan cleaned), debug build:

| `scan_interval` | Reaction |
|-----------------|----------|
| 5s | **30 ms** |
| 30s | **31 ms** |
| 60s | **29 ms** |

Reaction no longer depends on the interval, which means the interval is now free
to raise. The scan still bounds *discovery* — macOS has no unprivileged
process-creation event (`EndpointSecurity` requires an entitlement, and kqueue's
`NOTE_TRACK` returns `ENOTSUP`) — so a new process is picked up within one
interval. But once it is known, its death link is instant. At `scan_interval = 60`
the daemon does 1,440 scans a day instead of 17,280, with the same responsiveness.

On platforms without kqueue this degrades to the plain interval sleep. Linux's
own answer to the underlying problem is `PR_SET_PDEATHSIG`, which
[`proc-janitor exec`](#prevention-proc-janitor-exec) uses directly.

### Orphan Evidence

`PPID == 1` is a weaker signal than it looks. Measured on macOS 25.6: **470 of the
654 processes owned by the logged-in user already have PPID 1**, because launchd
both reparents orphans *and* directly launches most agents and services. The
PPID filter therefore removes under 30% of candidates, and safety rests almost
entirely on your target patterns.

The session id discriminates far better. Of those same 470 processes:

| Session state | Count | What it usually means |
|---------------|-------|-----------------------|
| In init's session (`sid == 1`) | 283 | launchd/systemd-managed service |
| Own session leader (`sid == pid`) | 179 | called `setsid()` — a detached daemon *or* a `disown`ed job |
| **Session leader gone** | **8** | **a terminal exited and left this behind** |

`scan` reports which of these applies to each detected process. Setting
`require_dead_session = true` restricts cleanup to the last category — the actual
signature of the problem this tool exists to solve. The trade-off: orphans that
called `setsid()` become their own session leader and are then indistinguishable
from an intentional daemon, so they are skipped. The `claude` preset turns this on,
because `claude --bg` sessions and launchd services have PPID 1 as well.

## Prevention: `proc-janitor exec`

The daemon is cleanup — it finds processes that have *already* been orphaned and
decides from regex patterns whether they should die. `exec` is prevention, and it
needs no patterns at all:

```bash
proc-janitor exec -- <command>
```

proc-janitor watches its own parent (your shell or terminal) and terminates the
command's process tree the instant that parent exits. It knows exactly which
process it started and exactly whose death should end it, so there is nothing to
match and no false positive to worry about.

```text
terminal ──spawns──▶ proc-janitor exec ──spawns──▶ command
   │                        │
   └── exits ───────────────┤  NOTE_EXIT (macOS) / PDEATHSIG (Linux)
                            ▼
                   SIGTERM → SIGKILL the process tree
```

Linux has a kernel mechanism for this, `prctl(PR_SET_PDEATHSIG)`. macOS does not
(see [the README](../README.md#why)), but kqueue's
`EVFILT_PROC`/`NOTE_EXIT` can watch any PID without privileges, so the same
guarantee is available there. Measured on macOS 25.6: **0.22 ms** from the parent
exiting to the notification arriving. No polling, no process-table scanning, no
daemon required.

`exec` is transparent: stdin/stdout/stderr are inherited and the command's exit
code is propagated unchanged, so it composes with shell aliases and scripts.

**Termination.** `exec` also takes the command down when it is itself told to
stop (`kill`, `pkill`, a service manager stopping the unit) — otherwise the very
orphan it exists to prevent would be left behind. Ctrl-C is unaffected: the child
stays in the terminal's process group, so the terminal signals both, and the
command keeps its normal signal dispositions.

Every process found in the tree gets SIGTERM. Those still running after
`--sigterm-timeout` get SIGKILL, even if the command itself has already exited.
Signals are sent per PID with the same `start_time` identity verification the daemon
uses, so a PID recycled between the process-tree snapshot and the signal is
skipped rather than killed.

### Limitations of `exec`

- **Double-forked processes survive.** `exec` finds the tree by following parent
  PIDs. A process whose own parent exited before termination started has already been
  re-parented to init (or launchd), so the walk cannot reach it. `setsid()` alone does
  not hide a process, because it leaves the parent PID unchanged.
- **Nothing is cleaned up when the command exits on its own.** A background process
  it leaves behind keeps running, as it would without `exec`. The same is true when
  the command is force-killed.
- **A closing terminal can end the command first.** It sends SIGHUP to the command as
  well as to `exec`. A command that takes a moment to shut down is cleaned up with
  everything under it. One that dies at once leaves its children re-parented before
  `exec` can find them, so a child that ignores SIGHUP survives.
- **A process started during the shutdown can be missed**, if the process that started
  it exits before `exec` next looks (every 100 ms).

The pattern-matching daemon can clean up all of these, if the process matches a target.

**Claude Code does not need `exec`.** In tests with Claude Code 2.1.358 in a macOS
pseudo-terminal, closing the terminal left nothing running with or without `exec`, even
an MCP server that ignores SIGHUP and SIGTERM. Force-killing Claude Code left that server
and a running shell command behind, also with or without `exec`.

## Architecture

```text
proc-janitor/
├── src/
│   ├── main.rs        # Entry point
│   ├── cli.rs         # CLI argument parsing (clap)
│   ├── daemon.rs      # Daemon lifecycle (start/stop/status)
│   ├── scanner.rs     # Orphan process detection
│   ├── cleaner.rs     # Process termination (SIGTERM/SIGKILL)
│   ├── kill.rs        # Shared kill logic (system PID guard, PID reuse check, polling)
│   ├── doctor.rs      # Health checks and diagnostics (13 checks)
│   ├── config.rs      # TOML config + env var overrides + presets
│   ├── config_template.toml  # Commented config template (embedded at compile time)
│   ├── logger.rs      # Structured logging with rotation
│   ├── session.rs     # Session-based process tracking (TrackedPid with start_time)
│   ├── util.rs        # Shared utilities (color, symlink protection, process snapshots)
│   ├── watch.rs       # Event-driven exit notification (kqueue NOTE_EXIT)
│   ├── exec.rs        # `exec`: parent-death link (macOS PR_SET_PDEATHSIG equivalent)
│   └── visualize.rs   # ASCII process tree
├── resources/
│   └── com.proc-janitor.plist  # LaunchAgent template
├── scripts/
│   └── install.sh     # One-line installer
├── tests/
│   └── integration_test.rs
├── Cargo.toml
└── LICENSE
```

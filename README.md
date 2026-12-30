# proc-janitor

> Find and stop orphaned dev processes (MCP servers, dev servers, AI agents) before they eat your RAM. macOS first, Linux experimental.

[![CI](https://github.com/jhlee0409/proc-janitor/actions/workflows/ci.yml/badge.svg)](https://github.com/jhlee0409/proc-janitor/actions/workflows/ci.yml)
[![Release](https://github.com/jhlee0409/proc-janitor/actions/workflows/release.yml/badge.svg)](https://github.com/jhlee0409/proc-janitor/releases)
[![crates.io](https://img.shields.io/crates/v/proc-janitor.svg)](https://crates.io/crates/proc-janitor)
[![Downloads](https://img.shields.io/crates/d/proc-janitor.svg)](https://crates.io/crates/proc-janitor)
[![GitHub Release](https://img.shields.io/github/v/release/jhlee0409/proc-janitor)](https://github.com/jhlee0409/proc-janitor/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why?

When a program dies without stopping the processes it started, they keep running. They
become orphans: the system hands them to PID 1, they keep their memory, and nothing
stops them until you find them yourself.

This happens because:

- **A program that is force-killed or crashes** never runs its own cleanup.
- **Some processes ignore the hint.** They ignore SIGHUP and SIGTERM, or never notice that their parent is gone.
- **macOS lacks `prctl(PR_SET_PDEATHSIG)`**, so a process cannot ask to be stopped when its parent dies.

Claude Code is an example. When you close its terminal it stops its MCP servers and
shell commands itself. When it is force-killed (`kill -9`), a shell command it was
running stays behind, and so does any MCP server that does not exit when its input
closes. (Tested with Claude Code 2.1.358 on macOS.)

proc-janitor finds the orphans that match patterns you choose and stops them, on demand
or as a daemon. For a single command, [`exec`](#tie-one-command-to-its-terminal) can keep
orphans from forming.

## Install

### Quick install

```bash
curl -fsSL https://raw.githubusercontent.com/jhlee0409/proc-janitor/main/scripts/install-binary.sh | sh
```

Downloads the latest pre-built binary for your platform (macOS/Linux, x86_64/ARM64) and installs it to `/usr/local/bin`.

### Homebrew (macOS/Linux)

```bash
brew install jhlee0409/tap/proc-janitor

# Start as a background service
brew services start proc-janitor
```

### From crates.io

```bash
cargo install proc-janitor
```

### Linux (systemd)

```bash
cargo install proc-janitor

# Create the data/config dirs (required by the sandboxed unit before it starts)
mkdir -p ~/.proc-janitor ~/.config/proc-janitor

# Choose what to clean up — nothing is killed until you configure targets
proc-janitor config init

# Install the user service, substituting the absolute path to your binary
# (cargo install puts it in ~/.cargo/bin, which is not on systemd's PATH).
mkdir -p ~/.config/systemd/user
sed "s|__BIN__|$(command -v proc-janitor)|" resources/proc-janitor.service \
  > ~/.config/systemd/user/proc-janitor.service

systemctl --user daemon-reload
systemctl --user enable --now proc-janitor

# IMPORTANT: keep the daemon running across reboots and without an active
# login session — without this, a --user service stops at logout/reboot.
loginctl enable-linger "$USER"
```

<details>
<summary>GitHub Releases</summary>

Pre-built binaries for every release are available on the [Releases page](https://github.com/jhlee0409/proc-janitor/releases/latest). Download the archive for your platform, extract, and place `proc-janitor` in your PATH.

| Platform | Architecture | Download |
|----------|-------------|----------|
| macOS | Apple Silicon (M1/M2/M3/M4) | `proc-janitor-v*-aarch64-apple-darwin.tar.gz` |
| macOS | Intel | `proc-janitor-v*-x86_64-apple-darwin.tar.gz` |
| Linux | x86_64 | `proc-janitor-v*-x86_64-unknown-linux-gnu.tar.gz` |
| Linux | ARM64 | `proc-janitor-v*-aarch64-unknown-linux-gnu.tar.gz` |

</details>

<details>
<summary>Build from Source</summary>

```bash
git clone https://github.com/jhlee0409/proc-janitor.git
cd proc-janitor
cargo build --release
sudo cp target/release/proc-janitor /usr/local/bin/
```

</details>

<details>
<summary>macOS Full Setup (LaunchAgent)</summary>

```bash
git clone https://github.com/jhlee0409/proc-janitor.git
cd proc-janitor && bash scripts/install.sh
```

This builds the binary, installs it, creates a default config, and sets up a macOS LaunchAgent for auto-start on login.

</details>

<details>
<summary>Uninstall</summary>

```bash
# If installed via install.sh
bash scripts/install.sh --uninstall

# If installed via Homebrew
brew uninstall proc-janitor
```

</details>

## Clean up orphans

```bash
proc-janitor config init          # pick what counts as a target (or: --preset claude)
proc-janitor scan                 # detect only, kills nothing
```

Example output:

```text
Found 3 orphaned process(es) holding 812.4 MB:
  PID 48213 - node (402.1 MB  2d 5h  session leader gone)
    Command: node /Users/you/project/node_modules/.bin/slow-mcp
  ...

Run 'proc-janitor clean --dry-run' to preview, then 'proc-janitor clean' to free 812.4 MB.
```

```bash
proc-janitor clean --dry-run      # show what would be killed, send no signals
proc-janitor clean                # list targets, ask, then SIGTERM → SIGKILL
proc-janitor start                # or run the daemon and stop thinking about it
```

Check what `scan` finds before you start the daemon. Patterns match the whole command
line, so `--preset claude` is a starting point, not a complete list:

- **It misses some MCP servers.** Its whitelist protects `node.*server`, which also covers
  `node .../mcp-server-filesystem`. Servers that do not run under node, such as Python ones,
  match no target.
- **It stops only the processes that match.** A dev server started by Claude Code needs its
  own pattern, even if the shell that ran it matches.
- **It can match something you want to keep**, such as a background service with `claude`
  in its path. Add those to the whitelist.

Once the daemon has seen a target process, it notices within about 30 ms when that
process's parent dies. It then waits a grace period (default 30 s) so the process
can exit on its own, and logs every kill.

## Tie one command to its terminal

```bash
proc-janitor exec -- <command>
```

`exec` runs the command and watches its parent, your shell or terminal. When the
parent exits, `exec` terminates the command and the processes still running under it.
On macOS it learns of the exit through kqueue in under a millisecond; on Linux it uses
`PR_SET_PDEATHSIG`. It needs no config and no patterns, because it only ever stops
the command it started and that command's descendants.

Use it for a command that keeps running after its terminal or parent script is gone. A
command that already cleans up after itself, as Claude Code does, gains nothing from it.

It does not catch everything. `exec` can only stop processes that are still under the
command when it starts cleaning up. If the command exits first, including when it is
force-killed or the closing terminal kills it outright, what it leaves behind keeps
running. See [Limitations](docs/how-it-works.md#limitations-of-exec).

`exec` is transparent. stdin, stdout and stderr pass through, the exit code is
preserved, and Ctrl-C behaves as before.

## Safe by default

proc-janitor kills processes, so it is built to refuse when unsure:

- **No config, no kills.** Without target patterns nothing is killed, and the daemon will not start.
- **`scan` never kills.** `clean` asks for confirmation on a terminal and has `--dry-run`.
- **Identity is checked before every signal.** A recycled PID is skipped, not killed.
- **Whitelists and a system PID guard** (0, 1, 2) apply to every kill, and the daemon waits a grace period before acting.

The full list is in [Safety](docs/reference.md#safety).

## Learn more

- [How it works](docs/how-it-works.md): the detection loop, event-driven reaction, orphan evidence, and `exec` internals
- [Reference](docs/reference.md): configuration, environment variables, every command, sessions, and safety guarantees

## License

[MIT](LICENSE)

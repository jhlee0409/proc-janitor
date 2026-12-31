use anyhow::{Context, Result};
use owo_colors::OwoColorize;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

use crate::util::use_color;

// Field defaults so that a config file missing keys (e.g. written by an older
// version, or hand-edited) still loads instead of failing to parse. Without
// these, adding a field in a future release would break every existing config.
fn default_scan_interval() -> u64 {
    5
}
fn default_grace_period() -> u64 {
    30
}
fn default_sigterm_timeout() -> u64 {
    5
}
fn default_log_enabled() -> bool {
    true
}
fn default_retention_days() -> u32 {
    7
}
fn default_log_path() -> String {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".proc-janitor")
        .join("logs")
        .to_string_lossy()
        .to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_scan_interval")]
    pub scan_interval: u64,
    #[serde(default = "default_grace_period")]
    pub grace_period: u64,
    #[serde(default = "default_sigterm_timeout")]
    pub sigterm_timeout: u64,
    // Missing targets => empty => safe no-op (see Config::load).
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub whitelist: Vec<String>,
    /// Require positive evidence that the process's session is gone before
    /// treating it as an orphan, instead of trusting `PPID == 1` alone.
    ///
    /// Off by default so behaviour does not change under anyone's feet. See
    /// `scanner::OrphanEvidence`: on macOS most user processes already have
    /// PPID 1, so with this on the candidate set shrinks to processes whose
    /// session leader has actually exited.
    #[serde(default)]
    pub require_dead_session: bool,
    #[serde(default)]
    pub logging: LoggingConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_enabled")]
    pub enabled: bool,
    #[serde(default = "default_log_path")]
    pub path: String,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            enabled: default_log_enabled(),
            path: default_log_path(),
            retention_days: default_retention_days(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new_default().unwrap_or_else(|_| {
            eprintln!("Warning: HOME directory not found, using current directory");
            let log_path = PathBuf::from(".")
                .join(".proc-janitor")
                .join("logs")
                .to_string_lossy()
                .to_string();
            Self {
                scan_interval: 5,
                grace_period: 30,
                sigterm_timeout: 5,
                targets: to_strings(CLAUDE_TARGETS),
                whitelist: to_strings(CLAUDE_WHITELIST),
                require_dead_session: true,
                logging: LoggingConfig {
                    enabled: true,
                    path: log_path,
                    retention_days: 7,
                },
            }
        })
    }
}

impl Config {
    /// Create a new default configuration with proper error handling
    pub fn new_default() -> Result<Self> {
        let home = dirs::home_dir().ok_or_else(|| anyhow::anyhow!("HOME directory not found"))?;
        let log_path = home
            .join(".proc-janitor")
            .join("logs")
            .to_string_lossy()
            .to_string();

        Ok(Self {
            scan_interval: 5,
            grace_period: 30,
            sigterm_timeout: 5,
            targets: to_strings(CLAUDE_TARGETS),
            whitelist: to_strings(CLAUDE_WHITELIST),
            require_dead_session: true,
            logging: LoggingConfig {
                enabled: true,
                path: log_path,
                retention_days: 7,
            },
        })
    }

    /// Validate all regex patterns in the configuration
    pub fn validate(&self) -> Result<()> {
        // Validate scan_interval range
        if self.scan_interval == 0 || self.scan_interval > 3600 {
            anyhow::bail!(
                "scan_interval must be between 1 and 3600 seconds, got {}",
                self.scan_interval
            );
        }

        // Validate grace_period range
        if self.grace_period > 3600 {
            anyhow::bail!(
                "grace_period must be between 0 and 3600 seconds, got {}",
                self.grace_period
            );
        }

        // Validate sigterm_timeout range
        if self.sigterm_timeout == 0 || self.sigterm_timeout > 60 {
            anyhow::bail!(
                "sigterm_timeout must be between 1 and 60 seconds, got {}",
                self.sigterm_timeout
            );
        }

        // Validate pattern counts
        if self.targets.len() > 100 {
            anyhow::bail!(
                "Too many target patterns (max 100, got {})",
                self.targets.len()
            );
        }
        if self.whitelist.len() > 100 {
            anyhow::bail!(
                "Too many whitelist patterns (max 100, got {})",
                self.whitelist.len()
            );
        }

        // Validate pattern lengths and compile regexes
        for pattern in self.targets.iter().chain(self.whitelist.iter()) {
            if pattern.len() > 1024 {
                anyhow::bail!(
                    "Pattern too long (max 1024 chars): {}...",
                    &pattern[..50.min(pattern.len())]
                );
            }
        }

        for pattern in &self.targets {
            crate::scanner::compile_pattern(pattern)
                .with_context(|| format!("Invalid target pattern: {pattern}"))?;
        }
        for pattern in &self.whitelist {
            crate::scanner::compile_pattern(pattern)
                .with_context(|| format!("Invalid whitelist pattern: {pattern}"))?;
        }
        Ok(())
    }

    /// Does this config still select what the `claude` preset selected before 0.10.4?
    ///
    /// A bare `claude` matches any command line containing the word, including
    /// `claude --bg` sessions and services, which have PPID 1 like an orphan.
    /// `require_dead_session` spares them, so either fix silences the warning.
    pub fn has_old_claude_preset(&self) -> bool {
        !self.require_dead_session && self.targets.iter().any(|t| t == "claude")
    }

    /// Load configuration from ~/.config/proc-janitor/config.toml
    pub fn load() -> Result<Self> {
        let mut config = Self::load_from_file()?;

        // Apply environment variable overrides
        config.apply_env_overrides();

        // Validate regex patterns after overrides
        config.validate()?;

        Ok(config)
    }

    /// Load configuration from file without environment overrides
    fn load_from_file() -> Result<Self> {
        let path = config_path()?;

        if !path.exists() {
            // No config file: return a SAFE no-op config (empty targets) rather
            // than the built-in default targets. A fresh install must never kill
            // anything until the user explicitly runs `config init`. Env-var
            // overrides (applied later) can still populate targets if desired.
            let mut config = Self::new_default()?;
            config.targets = Vec::new();
            config.whitelist = Vec::new();
            // Belongs to the built-in targets, not to targets from the environment.
            config.require_dead_session = false;
            return Ok(config);
        }

        // Warn if config file is world-readable or world-writable
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(metadata) = fs::metadata(&path) {
                let mode = metadata.permissions().mode();
                if mode & 0o077 != 0 {
                    eprintln!(
                        "Warning: Config file {} has overly permissive permissions ({:o}). \
                         Consider: chmod 600 {}",
                        path.display(),
                        mode & 0o777,
                        path.display()
                    );
                }
            }
        }

        let content = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;

        let config: Config = toml::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {}", path.display()))?;

        Ok(config)
    }

    /// Apply environment variable overrides to configuration
    fn apply_env_overrides(&mut self) {
        // Numeric settings with boundary validation
        if let Ok(val) = std::env::var("PROC_JANITOR_SCAN_INTERVAL") {
            if let Ok(v) = val.parse::<u64>() {
                if (1..=3600).contains(&v) {
                    self.scan_interval = v;
                } else {
                    eprintln!("Warning: PROC_JANITOR_SCAN_INTERVAL out of range (1-3600): {v}, using default");
                }
            } else {
                eprintln!("Warning: PROC_JANITOR_SCAN_INTERVAL is not a valid number: {val}");
            }
        }

        if let Ok(val) = std::env::var("PROC_JANITOR_GRACE_PERIOD") {
            if let Ok(v) = val.parse::<u64>() {
                if v <= 3600 {
                    self.grace_period = v;
                } else {
                    eprintln!("Warning: PROC_JANITOR_GRACE_PERIOD out of range (0-3600): {v}, using default");
                }
            } else {
                eprintln!("Warning: PROC_JANITOR_GRACE_PERIOD is not a valid number: {val}");
            }
        }

        if let Ok(val) = std::env::var("PROC_JANITOR_SIGTERM_TIMEOUT") {
            if let Ok(v) = val.parse::<u64>() {
                if (1..=60).contains(&v) {
                    self.sigterm_timeout = v;
                } else {
                    eprintln!("Warning: PROC_JANITOR_SIGTERM_TIMEOUT out of range (1-60): {v}, using default");
                }
            } else {
                eprintln!("Warning: PROC_JANITOR_SIGTERM_TIMEOUT is not a valid number: {val}");
            }
        }

        // Target patterns (comma-separated)
        if let Ok(val) = std::env::var("PROC_JANITOR_TARGETS") {
            self.targets = val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }

        // Whitelist patterns (comma-separated)
        if let Ok(val) = std::env::var("PROC_JANITOR_WHITELIST") {
            self.whitelist = val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }

        // Require dead-session evidence before treating PPID=1 as orphaned
        if let Ok(val) = std::env::var("PROC_JANITOR_REQUIRE_DEAD_SESSION") {
            match val.parse::<bool>() {
                Ok(v) => self.require_dead_session = v,
                Err(_) if val == "1" => self.require_dead_session = true,
                Err(_) if val == "0" => self.require_dead_session = false,
                Err(_) => eprintln!(
                    "Warning: PROC_JANITOR_REQUIRE_DEAD_SESSION is not a valid boolean: {val}"
                ),
            }
        }

        // Logging configuration
        if let Ok(val) = std::env::var("PROC_JANITOR_LOG_ENABLED") {
            if let Ok(v) = val.parse::<bool>() {
                self.logging.enabled = v;
            } else {
                eprintln!("Warning: PROC_JANITOR_LOG_ENABLED is not a valid boolean: {val}");
            }
        }

        if let Ok(val) = std::env::var("PROC_JANITOR_LOG_PATH") {
            if Self::is_safe_log_path(&val) {
                self.logging.path = val;
            } else {
                eprintln!("Warning: PROC_JANITOR_LOG_PATH rejected for security reasons: {val}, using default");
            }
        }

        if let Ok(val) = std::env::var("PROC_JANITOR_LOG_RETENTION_DAYS") {
            if let Ok(v) = val.parse::<u32>() {
                if v <= 365 {
                    self.logging.retention_days = v;
                } else {
                    eprintln!("Warning: PROC_JANITOR_LOG_RETENTION_DAYS out of range (0-365): {v}, using default");
                }
            } else {
                eprintln!("Warning: PROC_JANITOR_LOG_RETENTION_DAYS is not a valid number: {val}");
            }
        }
    }

    /// Validate log path to prevent directory traversal and system directory access
    fn is_safe_log_path(path: &str) -> bool {
        // Reject paths containing directory traversal
        if path.contains("..") {
            return false;
        }

        // Reject paths to system directories (case-insensitive)
        let lower_path = path.to_lowercase();
        let dangerous_prefixes = [
            "/etc/", "/usr/", "/bin/", "/sbin/", "/system/", "/boot/", "/root/", "/tmp/",
        ];

        for prefix in &dangerous_prefixes {
            if lower_path.starts_with(prefix) {
                return false;
            }
        }

        // Allow /var/log/ but block other /var/ subdirectories
        if lower_path.starts_with("/var/") && !lower_path.starts_with("/var/log/") {
            return false;
        }

        // For absolute paths, try to verify they're under user's home directory
        if path.starts_with('/') {
            if let Some(home) = dirs::home_dir() {
                let home_str = home.to_string_lossy();
                if !path.starts_with(home_str.as_ref()) {
                    return false;
                }
            }
        }

        true
    }
}

/// Get the configuration file path.
///
/// `$PROC_JANITOR_CONFIG` overrides it; otherwise
/// `~/.config/proc-janitor/config.toml` on all platforms. The override is what
/// makes a second profile — or an isolated test run — possible without rewriting
/// `$HOME`.
///
/// The value is used as given. Unlike `PROC_JANITOR_LOG_PATH`, which the daemon
/// writes to unattended and therefore validates, this names a file the invoking
/// user explicitly chose to point at, so there is no privilege boundary to
/// defend. Writes still go through `util::open_nofollow_write`, so a symlink
/// planted at the path is refused either way.
pub fn config_path() -> Result<PathBuf> {
    match std::env::var_os("PROC_JANITOR_CONFIG") {
        Some(path) if !path.is_empty() => return Ok(PathBuf::from(path)),
        _ => {}
    }
    let home = dirs::home_dir().ok_or_else(|| anyhow::anyhow!("HOME directory not found"))?;
    Ok(home
        .join(".config")
        .join("proc-janitor")
        .join("config.toml"))
}
/// Ensure configuration directory exists
pub fn ensure_config_dir() -> Result<()> {
    let path = config_path()?;
    let dir = path.parent().context("Failed to get config directory")?;

    fs::create_dir_all(dir)
        .with_context(|| format!("Failed to create config directory: {}", dir.display()))?;

    // Set directory permissions to 0o700 (rwx------)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Failed to set directory permissions: {}", dir.display()))?;
    }

    Ok(())
}

/// Shown by `doctor` and at daemon start. See [`Config::has_old_claude_preset`].
pub const OLD_CLAUDE_PRESET_PROBLEM: &str =
    "The target pattern 'claude' also matches 'claude --bg' sessions and services";
/// The key's position matters: after `[logging]` TOML reads it as part of that table,
/// where it is ignored.
pub const OLD_CLAUDE_PRESET_FIX: &str =
    "Add 'require_dead_session = true' above [logging] in the config, or back it up and run \
     'proc-janitor config init --force --preset claude'";

/// Commented config template (embedded at compile time)
const CONFIG_TEMPLATE: &str = include_str!("config_template.toml");

/// What Claude Code can leave behind: the CLI itself, and MCP servers run by node.
///
/// Patterns match the whole command line, so a bare `claude` also matched any
/// program with "claude" somewhere in a path or an argument.
const CLAUDE_TARGETS: &[&str] = &[
    "^([^ ]*/)?claude( |$)",
    "node [^ ]*/claude(-code/[^ ]*)?( |$)",
    "node.*mcp",
];

/// What the Claude targets must not touch.
///
/// - A server started from a script (`node /srv/my-mcp/server.js`) is likely to be one
///   the user runs on purpose. An installed MCP command (`node .../bin/mcp-server-git`)
///   has no script extension, so it is not protected.
/// - `claude --bg` sessions and their supervisor run without a terminal by design.
///
/// `[.]` rather than `\.`: these are written into TOML basic strings.
const CLAUDE_WHITELIST: &[&str] = &["node.*server.*[.][cm]?[jt]s", "pm2", "claude (daemon|bg-)"];

fn to_strings(patterns: &[&str]) -> Vec<String> {
    patterns.iter().map(|p| p.to_string()).collect()
}

const CLAUDE_CATEGORY: &str = "Claude Code";

/// Known dev tool categories for smart detection
const DEV_CATEGORIES: &[(&str, &[&str], &[&str])] = &[
    // (category_name, process_name_patterns, suggested_target_regexes)
    (
        "Node.js",
        &["node", "npm", "npx", "yarn", "pnpm"],
        &["node"],
    ),
    (CLAUDE_CATEGORY, &["claude"], CLAUDE_TARGETS),
    ("Rust/Cargo", &["cargo", "rustc", "rustup"], &["cargo"]),
    ("Python", &["python", "python3", "pip", "pip3"], &["python"]),
    (
        "Bundlers",
        &["webpack", "vite", "esbuild", "turbopack"],
        &["webpack|vite|esbuild"],
    ),
    ("Java/JVM", &["java", "gradle", "mvn"], &["java|gradle"]),
    ("Go", &["go"], &["go"]),
    ("Ruby", &["ruby", "bundle", "rails"], &["ruby"]),
];

/// Preset configurations
struct Preset {
    targets: Vec<&'static str>,
    whitelist: Vec<&'static str>,
    require_dead_session: bool,
}

fn get_preset(name: &str) -> Result<Preset> {
    match name {
        "claude" => Ok(Preset {
            targets: CLAUDE_TARGETS.to_vec(),
            whitelist: CLAUDE_WHITELIST.to_vec(),
            // Services and `claude --bg` sessions have PPID 1 too. Only a process
            // whose terminal is gone is certain to have been left behind.
            require_dead_session: true,
        }),
        "dev" => Ok(Preset {
            targets: vec!["node", "cargo", "python", "webpack|vite|esbuild"],
            whitelist: vec!["node.*server", "pm2", "node.*next"],
            require_dead_session: false,
        }),
        "minimal" => Ok(Preset {
            targets: vec![],
            whitelist: vec![],
            require_dead_session: false,
        }),
        _ => anyhow::bail!("Unknown preset: '{name}'. Available: claude, dev, minimal"),
    }
}

/// Format a TOML array field with parameterized name
fn format_toml_field(name: &str, items: &[&str]) -> String {
    if items.is_empty() {
        return format!("{name} = []");
    }
    let formatted = items
        .iter()
        .map(|t| format!("    \"{t}\""))
        .collect::<Vec<_>>()
        .join(",\n");
    format!("{name} = [\n{formatted}\n]")
}

/// Render config template with targets, whitelist, orphan evidence, and log path
fn render_template(
    targets: &[&str],
    whitelist: &[&str],
    require_dead_session: bool,
) -> Result<String> {
    let log_path = dirs::home_dir()
        .ok_or_else(|| anyhow::anyhow!("HOME directory not found"))?
        .join(".proc-janitor")
        .join("logs")
        .to_string_lossy()
        .to_string();
    Ok(CONFIG_TEMPLATE
        .replace("{targets}", &format_toml_field("targets", targets))
        .replace("{whitelist}", &format_toml_field("whitelist", whitelist))
        .replace(
            "{require_dead_session}",
            &format!("require_dead_session = {require_dead_session}"),
        )
        .replace("{log_path}", &log_path))
}

/// Detect orphaned dev processes on the system
fn detect_orphan_categories() -> Vec<(String, Vec<String>, usize)> {
    use sysinfo::{ProcessRefreshKind, RefreshKind, System};

    let mut sys =
        System::new_with_specifics(RefreshKind::new().with_processes(ProcessRefreshKind::new()));
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All);

    let mut results = Vec::new();

    for &(category, name_patterns, suggested) in DEV_CATEGORIES {
        let mut matched_cmds = Vec::new();
        for process in sys.processes().values() {
            // Only orphans (PPID=1)
            let is_orphan = process.parent().map(|p| p.as_u32()) == Some(1);
            if !is_orphan {
                continue;
            }

            let pname = process.name().to_string_lossy().to_lowercase();
            if name_patterns.iter().any(|pat| pname.contains(pat)) {
                let cmdline = process
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                if !cmdline.is_empty() {
                    let display = if cmdline.chars().count() > 60 {
                        format!("{}...", cmdline.chars().take(57).collect::<String>())
                    } else {
                        cmdline
                    };
                    matched_cmds.push(display);
                }
            }
        }

        let count = matched_cmds.len();
        if count > 0 {
            results.push((
                category.to_string(),
                suggested.iter().map(|s| s.to_string()).collect(),
                count,
            ));
        }
    }

    results
}

/// Write config file, readable by its owner only, and validate
fn write_config(path: &std::path::Path, content: &str) -> Result<()> {
    use std::io::Write;
    let mut file = crate::util::open_nofollow_write(path)?;
    // On the open file, not at creation: `--force` overwrites a file that already has
    // a mode. A failure is not fatal, because `Config::load` warns about loose modes.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    file.write_all(content.as_bytes())
        .with_context(|| format!("Failed to write config file: {}", path.display()))?;

    // Validate
    let config: Config = toml::from_str(content).context("Generated config is invalid")?;
    config.validate()?;

    Ok(())
}

/// Create config file with smart detection or preset
pub fn init(force: bool, preset: Option<String>, yes: bool) -> Result<()> {
    ensure_config_dir()?;
    let path = config_path()?;

    if path.exists() && !force {
        println!("Config file already exists: {}", path.display());
        println!("Use --force to overwrite.");
        return Ok(());
    }

    if let Some(preset_name) = preset {
        // Preset mode
        let p = get_preset(&preset_name)?;
        let content = render_template(&p.targets, &p.whitelist, p.require_dead_session)?;
        write_config(&path, &content)?;
        println!(
            "Config created with '{}' preset: {}",
            preset_name,
            path.display()
        );
        if preset_name == "dev" {
            let warn = "Warning: the 'dev' preset uses broad patterns (node, cargo, python, ...) \
                 that match by substring against the full command line. They can match your OWN \
                 running dev servers/scripts once they become orphans (PPID=1). \
                 Review with 'proc-janitor scan' and try 'proc-janitor clean --dry-run' before \
                 enabling the daemon.";
            if use_color() {
                println!("\n{}", warn.yellow());
            } else {
                println!("\n{warn}");
            }
        }
        println!("Edit with: proc-janitor config edit");
        return Ok(());
    }

    // Smart detection mode
    println!("Scanning for orphaned processes...\n");
    let detected = detect_orphan_categories();

    if detected.is_empty() {
        println!("No orphaned dev processes detected.");
        println!("Creating config with empty targets (add patterns manually).\n");
        let content = render_template(&[], &[], false)?;
        write_config(&path, &content)?;
        println!("Config file created: {}", path.display());
        println!("Edit with: proc-janitor config edit");
        println!("\nTip: Use a preset for quick setup:");
        println!("  proc-janitor config init --force --preset claude");
        println!("  proc-janitor config init --force --preset dev");
        return Ok(());
    }

    // Show detected orphans
    println!("Detected orphaned processes:");
    let mut all_targets: Vec<&str> = Vec::new();
    let found_claude = detected.iter().any(|(c, _, _)| c == CLAUDE_CATEGORY);
    for (category, patterns, count) in &detected {
        let check_mark = if use_color() {
            format!("{}", "✓".green())
        } else {
            "✓".to_string()
        };
        println!("  {check_mark} {category} {count} orphan(s)");
        for p in patterns {
            all_targets.push(p);
        }
    }

    println!("\nSuggested target patterns:");
    for t in &all_targets {
        println!("  - \"{t}\"");
    }

    let confirmed = if yes {
        println!("\nAuto-accepting detected targets (--yes).");
        true
    } else {
        println!("\nApply these targets? [Y/n] ");
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        let input = input.trim().to_lowercase();
        input != "n" && input != "no"
    };

    if !confirmed {
        println!("Creating config with empty targets instead.");
        let content = render_template(&[], &[], false)?;
        write_config(&path, &content)?;
    } else {
        let mut whitelist: Vec<&str> = Vec::new();
        if all_targets.contains(&"node") {
            // The broad `node` target needs the broad protection.
            whitelist.push("node.*server");
        }
        if found_claude {
            whitelist.extend(CLAUDE_WHITELIST);
        } else if !whitelist.is_empty() {
            whitelist.push("pm2");
        }
        let content = render_template(&all_targets, &whitelist, found_claude)?;
        write_config(&path, &content)?;
    }

    println!("\nConfig file created: {}", path.display());
    println!("Edit with: proc-janitor config edit");

    Ok(())
}

/// Open configuration file in editor
pub fn edit() -> Result<()> {
    ensure_config_dir()?;

    let path = config_path()?;

    // Create commented template if config doesn't exist
    if !path.exists() {
        let content = render_template(CLAUDE_TARGETS, CLAUDE_WHITELIST, true)?;
        write_config(&path, &content)?;
    }

    // Get editor from environment or use default
    let editor = std::env::var("EDITOR").unwrap_or_else(|_| "vim".to_string());

    // Split editor command - first token is the executable, rest are args
    let parts: Vec<&str> = editor.split_whitespace().collect();
    let editor_bin = parts.first().copied().unwrap_or(&editor);

    // Validate executable name only (not flags)
    let safe_editor = editor_bin
        .chars()
        .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '/' || c == '.');

    if !safe_editor {
        anyhow::bail!("Invalid EDITOR value: must contain only alphanumeric characters, hyphens, underscores, dots, or slashes");
    }

    // Open editor with args
    let mut cmd = std::process::Command::new(editor_bin);
    if parts.len() > 1 {
        cmd.args(&parts[1..]);
    }
    cmd.arg(&path);
    let _status = cmd
        .status()
        .with_context(|| format!("Failed to open editor for config: {}", path.display()))?;

    // Validate the edited config, retry on failure
    loop {
        match Config::load() {
            Ok(_) => {
                println!("Configuration validated successfully.");
                break;
            }
            Err(e) => {
                eprintln!("Warning: Configuration has errors: {e}");
                eprint!("Re-open editor to fix? [Y/n] ");
                let mut input = String::new();
                if std::io::stdin().read_line(&mut input).is_err() {
                    break;
                }
                let answer = input.trim();
                if answer.eq_ignore_ascii_case("n") || answer.eq_ignore_ascii_case("no") {
                    eprintln!("Config left with errors. Fix manually or run 'config edit' again.");
                    break;
                }
                // Re-open editor
                let mut retry_cmd = std::process::Command::new(editor_bin);
                if parts.len() > 1 {
                    retry_cmd.args(&parts[1..]);
                }
                retry_cmd.arg(&path);
                let _ = retry_cmd.status();
            }
        }
    }

    Ok(())
}

/// Show current configuration
pub fn show(json: bool) -> Result<()> {
    let config = Config::load()?;

    if json {
        println!("{}", serde_json::to_string_pretty(&config)?);
    } else {
        let content = toml::to_string_pretty(&config)?;
        println!("Current configuration:");
        println!("----------------------");
        println!("{content}");
        println!("----------------------");
        println!("Config file: {}", config_path()?.display());
    }

    Ok(())
}

/// Show all available environment variable overrides
pub fn show_env() -> Result<()> {
    println!("Environment variable overrides for proc-janitor:");
    println!("================================================\n");
    println!(
        "These override values from the config file ({}).\n",
        config_path()?.display()
    );

    let env_vars = [
        (
            "PROC_JANITOR_SCAN_INTERVAL",
            "Scan interval in seconds",
            "1-3600",
            "5",
        ),
        (
            "PROC_JANITOR_GRACE_PERIOD",
            "Grace period before killing (seconds)",
            "0-3600",
            "30",
        ),
        (
            "PROC_JANITOR_SIGTERM_TIMEOUT",
            "SIGTERM timeout before SIGKILL (seconds)",
            "1-60",
            "5",
        ),
        (
            "PROC_JANITOR_TARGETS",
            "Target patterns (comma-separated regexes)",
            "regex list",
            "(none)",
        ),
        (
            "PROC_JANITOR_WHITELIST",
            "Whitelist patterns (comma-separated regexes)",
            "regex list",
            "(none)",
        ),
        (
            "PROC_JANITOR_REQUIRE_DEAD_SESSION",
            "Require the session leader to be gone, not just PPID=1",
            "true/false",
            "false",
        ),
        (
            "PROC_JANITOR_LOG_ENABLED",
            "Enable file logging",
            "true/false",
            "true",
        ),
        (
            "PROC_JANITOR_LOG_PATH",
            "Log file directory path",
            "path",
            "~/.proc-janitor/logs",
        ),
        (
            "PROC_JANITOR_LOG_RETENTION_DAYS",
            "Log retention period in days",
            "0-365",
            "7",
        ),
    ];

    for (name, desc, range, default) in &env_vars {
        let current = std::env::var(name).ok();
        println!("  {name}");
        println!("    Description: {desc}");
        println!("    Valid range:  {range}");
        println!("    Default:      {default}");
        if let Some(val) = current {
            println!("    Current:      {val} (set)");
        } else {
            println!("    Current:      (not set)");
        }
        println!();
    }

    println!("Usage: export PROC_JANITOR_SCAN_INTERVAL=10");
    println!("Priority: CLI flags > env vars > config file > defaults");

    Ok(())
}

/// Validate configuration file and report results
pub fn validate_cmd() -> Result<()> {
    let path = config_path()?;
    if !path.exists() {
        anyhow::bail!(
            "Config file not found: {}\nRun 'proc-janitor config init' to create one.",
            path.display()
        );
    }

    let config = Config::load()?;
    config.validate()?;

    let use_color = crate::util::use_color();
    if use_color {
        use owo_colors::OwoColorize;
        println!("{}", "Configuration is valid.".green());
    } else {
        println!("Configuration is valid.");
    }
    println!("  Config file: {}", path.display());
    println!("  Targets: {} pattern(s)", config.targets.len());
    println!("  Whitelist: {} pattern(s)", config.whitelist.len());
    println!("  Scan interval: {}s", config.scan_interval);
    println!("  Grace period: {}s", config.grace_period);
    println!("  SIGTERM timeout: {}s", config.sigterm_timeout);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[test]
    fn test_default_config() {
        let config = Config::default();

        assert_eq!(config.scan_interval, 5);
        assert_eq!(config.grace_period, 30);
        assert_eq!(config.sigterm_timeout, 5);
        assert_eq!(config.targets, CLAUDE_TARGETS);
        assert_eq!(config.whitelist, CLAUDE_WHITELIST);
        assert!(config.logging.enabled);
        assert_eq!(config.logging.retention_days, 7);
    }

    #[test]
    fn test_partial_config_uses_defaults() {
        // A config missing most keys must still parse (forward/backward compat),
        // filling in sensible defaults instead of failing.
        let config: Config = toml::from_str(r#"targets = ["node.*claude"]"#).unwrap();
        assert_eq!(config.targets, vec!["node.*claude"]);
        assert_eq!(config.scan_interval, 5);
        assert_eq!(config.grace_period, 30);
        assert_eq!(config.sigterm_timeout, 5);
        assert!(config.logging.enabled);
        assert_eq!(config.logging.retention_days, 7);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_empty_config_uses_all_defaults() {
        // An empty file yields empty (safe) targets and valid numeric defaults.
        let config: Config = toml::from_str("").unwrap();
        assert!(config.targets.is_empty());
        assert_eq!(config.scan_interval, 5);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_config_serialization() {
        let config = Config::default();
        let serialized = toml::to_string(&config).unwrap();
        let deserialized: Config = toml::from_str(&serialized).unwrap();

        assert_eq!(config.scan_interval, deserialized.scan_interval);
        assert_eq!(config.grace_period, deserialized.grace_period);
        assert_eq!(config.targets, deserialized.targets);
        assert_eq!(config.whitelist, deserialized.whitelist);
    }

    #[test]
    #[serial]
    fn test_env_overrides_numeric() {
        std::env::set_var("PROC_JANITOR_SCAN_INTERVAL", "10");
        std::env::set_var("PROC_JANITOR_GRACE_PERIOD", "60");
        std::env::set_var("PROC_JANITOR_SIGTERM_TIMEOUT", "15");

        let mut config = Config::default();
        config.apply_env_overrides();

        assert_eq!(config.scan_interval, 10);
        assert_eq!(config.grace_period, 60);
        assert_eq!(config.sigterm_timeout, 15);

        // Cleanup
        std::env::remove_var("PROC_JANITOR_SCAN_INTERVAL");
        std::env::remove_var("PROC_JANITOR_GRACE_PERIOD");
        std::env::remove_var("PROC_JANITOR_SIGTERM_TIMEOUT");
    }

    #[test]
    #[serial]
    fn test_env_overrides_targets() {
        std::env::set_var("PROC_JANITOR_TARGETS", "pattern1,pattern2,pattern3");

        let mut config = Config::default();
        config.apply_env_overrides();

        assert_eq!(config.targets, vec!["pattern1", "pattern2", "pattern3"]);

        // Cleanup
        std::env::remove_var("PROC_JANITOR_TARGETS");
    }

    #[test]
    #[serial]
    fn test_env_overrides_whitelist() {
        std::env::set_var("PROC_JANITOR_WHITELIST", "safe1,safe2");

        let mut config = Config::default();
        config.apply_env_overrides();

        assert_eq!(config.whitelist, vec!["safe1", "safe2"]);

        // Cleanup
        std::env::remove_var("PROC_JANITOR_WHITELIST");
    }

    #[test]
    #[serial]
    fn test_env_overrides_logging() {
        // Cleanup first to ensure clean state
        std::env::remove_var("PROC_JANITOR_LOG_ENABLED");
        std::env::remove_var("PROC_JANITOR_LOG_PATH");
        std::env::remove_var("PROC_JANITOR_LOG_RETENTION_DAYS");

        // Use a safe relative path instead of absolute path
        std::env::set_var("PROC_JANITOR_LOG_ENABLED", "false");
        std::env::set_var("PROC_JANITOR_LOG_PATH", "custom/logs");
        std::env::set_var("PROC_JANITOR_LOG_RETENTION_DAYS", "14");

        let mut config = Config::default();
        config.apply_env_overrides();

        assert!(!config.logging.enabled);
        assert_eq!(config.logging.path, "custom/logs");
        assert_eq!(config.logging.retention_days, 14);

        // Cleanup
        std::env::remove_var("PROC_JANITOR_LOG_ENABLED");
        std::env::remove_var("PROC_JANITOR_LOG_PATH");
        std::env::remove_var("PROC_JANITOR_LOG_RETENTION_DAYS");
    }

    #[test]
    #[serial]
    fn test_env_overrides_invalid_values() {
        // Clean up any existing env vars first
        std::env::remove_var("PROC_JANITOR_SCAN_INTERVAL");
        std::env::remove_var("PROC_JANITOR_LOG_ENABLED");

        std::env::set_var("PROC_JANITOR_SCAN_INTERVAL", "invalid");
        std::env::set_var("PROC_JANITOR_LOG_ENABLED", "not_a_bool");

        let original = Config::default();
        let mut config = original.clone();
        config.apply_env_overrides();

        // Invalid values should be ignored, keeping original values
        assert_eq!(config.scan_interval, original.scan_interval);
        assert_eq!(config.logging.enabled, original.logging.enabled);

        // Cleanup
        std::env::remove_var("PROC_JANITOR_SCAN_INTERVAL");
        std::env::remove_var("PROC_JANITOR_LOG_ENABLED");
    }

    #[test]
    #[serial]
    fn test_env_overrides_empty_lists() {
        // Clean up any existing env vars first
        std::env::remove_var("PROC_JANITOR_TARGETS");
        std::env::remove_var("PROC_JANITOR_WHITELIST");

        std::env::set_var("PROC_JANITOR_TARGETS", "");
        std::env::set_var("PROC_JANITOR_WHITELIST", ",,,");

        let mut config = Config::default();
        config.apply_env_overrides();

        // Empty strings should result in empty lists
        assert!(config.targets.is_empty());
        assert!(config.whitelist.is_empty());

        // Cleanup
        std::env::remove_var("PROC_JANITOR_TARGETS");
        std::env::remove_var("PROC_JANITOR_WHITELIST");
    }

    /// Boundary matrix for [`Config::validate`].
    ///
    /// Table-driven so the accepted ranges are stated once instead of being
    /// spread across a dozen near-identical tests — and so the struct is built
    /// with update syntax rather than mutated after `Default::default()`, which
    /// clippy rightly flags.
    #[test]
    fn test_validate_boundaries() {
        let base = Config::default();
        let long_pattern = |n: usize| vec!["a".repeat(n)];
        let many = |n: usize| (0..n).map(|i| format!("pattern{i}")).collect::<Vec<_>>();

        let cases: Vec<(&str, Config, bool)> = vec![
            // scan_interval: 1..=3600
            (
                "scan_interval = 0",
                Config {
                    scan_interval: 0,
                    ..base.clone()
                },
                false,
            ),
            (
                "scan_interval = 1",
                Config {
                    scan_interval: 1,
                    ..base.clone()
                },
                true,
            ),
            (
                "scan_interval = 3600",
                Config {
                    scan_interval: 3600,
                    ..base.clone()
                },
                true,
            ),
            (
                "scan_interval = 3601",
                Config {
                    scan_interval: 3601,
                    ..base.clone()
                },
                false,
            ),
            // grace_period: 0..=3600 (0 is legal — kill on first sighting)
            (
                "grace_period = 0",
                Config {
                    grace_period: 0,
                    ..base.clone()
                },
                true,
            ),
            (
                "grace_period = 3600",
                Config {
                    grace_period: 3600,
                    ..base.clone()
                },
                true,
            ),
            (
                "grace_period = 3601",
                Config {
                    grace_period: 3601,
                    ..base.clone()
                },
                false,
            ),
            // sigterm_timeout: 1..=60
            (
                "sigterm_timeout = 0",
                Config {
                    sigterm_timeout: 0,
                    ..base.clone()
                },
                false,
            ),
            (
                "sigterm_timeout = 1",
                Config {
                    sigterm_timeout: 1,
                    ..base.clone()
                },
                true,
            ),
            (
                "sigterm_timeout = 60",
                Config {
                    sigterm_timeout: 60,
                    ..base.clone()
                },
                true,
            ),
            (
                "sigterm_timeout = 61",
                Config {
                    sigterm_timeout: 61,
                    ..base.clone()
                },
                false,
            ),
            // pattern counts: at most 100 per list
            (
                "100 targets",
                Config {
                    targets: many(100),
                    ..base.clone()
                },
                true,
            ),
            (
                "101 targets",
                Config {
                    targets: many(101),
                    ..base.clone()
                },
                false,
            ),
            (
                "100 whitelist",
                Config {
                    whitelist: many(100),
                    ..base.clone()
                },
                true,
            ),
            (
                "101 whitelist",
                Config {
                    whitelist: many(101),
                    ..base.clone()
                },
                false,
            ),
            // pattern length: at most 1024 chars
            (
                "pattern of 1024 chars",
                Config {
                    targets: long_pattern(1024),
                    ..base.clone()
                },
                true,
            ),
            (
                "pattern of 1025 chars",
                Config {
                    targets: long_pattern(1025),
                    ..base.clone()
                },
                false,
            ),
        ];

        for (what, config, expected_ok) in cases {
            assert_eq!(
                config.validate().is_ok(),
                expected_ok,
                "{what}: expected validate() to be {}",
                if expected_ok { "Ok" } else { "Err" }
            );
        }
    }

    #[test]
    #[serial]
    fn test_env_overrides_with_spaces() {
        std::env::set_var("PROC_JANITOR_TARGETS", " pattern1 , pattern2 , pattern3 ");

        let mut config = Config::default();
        config.apply_env_overrides();

        // Spaces should be trimmed
        assert_eq!(config.targets, vec!["pattern1", "pattern2", "pattern3"]);

        // Cleanup
        std::env::remove_var("PROC_JANITOR_TARGETS");
    }

    fn preset_selects(name: &str, cmdline: &str) -> bool {
        let preset = get_preset(name).unwrap();
        let compile = |patterns: &[&str]| -> Vec<regex::Regex> {
            patterns
                .iter()
                .map(|p| crate::scanner::compile_pattern(p).unwrap())
                .collect()
        };
        crate::scanner::matches_any(&compile(&preset.targets), cmdline)
            && !crate::scanner::matches_any(&compile(&preset.whitelist), cmdline)
    }

    #[test]
    fn test_claude_preset_selects_claude_code_and_mcp_servers() {
        for cmdline in [
            "claude",
            "claude --resume 1234",
            "/Users/me/.local/bin/claude --permission-mode auto",
            "node /opt/homebrew/bin/claude",
            "node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js -c",
            "node /Users/me/.npm/_npx/a1b2/node_modules/.bin/mcp-server-filesystem /Users/me/src",
            "node /Users/me/.npm/_npx/a1b2/node_modules/.bin/playwright-mcp",
        ] {
            assert!(preset_selects("claude", cmdline), "missed: {cmdline}");
        }
    }

    #[test]
    fn test_claude_preset_leaves_services_and_background_sessions_alone() {
        for cmdline in [
            "/Users/me/.local/bin/claude daemon run --origin transient",
            "claude bg-pty-host --bg-pty-host /tmp/cc-daemon/a.sock -- /Users/me/bin/claude",
            "claude bg-spare --bg-spare /tmp/cc-daemon/a.sock",
            "/opt/claude-history-viewer --serve --port 3799",
            "node --import tsx /srv/app/cli.ts --generator claude-subscription",
            "node /srv/my-mcp-server/dist/index.js",
            "node ./mcp/server.mjs",
            "vim notes/claude.md",
        ] {
            assert!(!preset_selects("claude", cmdline), "selected: {cmdline}");
        }
    }

    #[test]
    fn test_old_claude_preset_is_recognised() {
        let has_old_preset = |toml: &str| {
            toml::from_str::<Config>(toml)
                .unwrap()
                .has_old_claude_preset()
        };

        for old in [
            // What `--preset claude` wrote until 0.10.3.
            r#"targets = ["node.*claude", "claude", "node.*mcp"]"#,
            // What auto-detection could write, and the order the first README used.
            r#"targets = ["node", "claude", "node.*claude", "node.*mcp"]"#,
        ] {
            assert!(has_old_preset(old), "missed: {old}");
            let fixed = format!("require_dead_session = true\n{old}");
            assert!(!has_old_preset(&fixed), "still reported: {fixed}");
        }
        assert!(!has_old_preset(r#"targets = ["my-claude-tool"]"#));
        for name in ["claude", "dev", "minimal"] {
            let p = get_preset(name).unwrap();
            let toml = render_template(&p.targets, &p.whitelist, p.require_dead_session).unwrap();
            assert!(!has_old_preset(&toml), "reported current preset: {name}");
        }
    }

    /// The patterns alone cannot tell a service from an orphan, so every config
    /// written with them must also ask for evidence.
    #[test]
    fn test_claude_preset_config_round_trips_with_dead_session_required() {
        let preset = get_preset("claude").unwrap();
        let content = render_template(
            &preset.targets,
            &preset.whitelist,
            preset.require_dead_session,
        )
        .unwrap();
        let config: Config = toml::from_str(&content).unwrap();
        config.validate().unwrap();
        assert!(config.require_dead_session);
        assert_eq!(config.targets, preset.targets);
        assert_eq!(config.whitelist, preset.whitelist);
    }
}

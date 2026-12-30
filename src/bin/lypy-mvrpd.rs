//! Standalone IEEE 802.1Q MVRP reconciler daemon (`lypy-mvrpd`).
//!
//! Modes:
//! - Daemon: `lypy-mvrpd [--config-dir PATH] [--status-sock PATH]`
//! - Query: `lypy-mvrpd --status [--status-sock PATH]`
//! - One-shot FRR assembler: `lypy-mvrpd --assemble-frr [--config-dir PATH]`
//!
//! Reuses `lypy_switchd::mvrp` for `AF_PACKET` socket capture, MRPDU decoding,
//! and interface/VLAN name validation. Emits discrete `ifupdown2` `.intf` files
//! and FRR neighbour fragments matching the FRR configuration format.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use lypy_switchd::mvrp::{MvrpEvent, MvrpFrame, split_ifname_vid};

const DEFAULT_CONFIG_DIR: &str = "/etc/lypy-switchd/mvrp.conf.d";
const DEFAULT_STATUS_SOCK: &str = "/run/lypy-mvrpd/status.sock";
const DEFAULT_INTERFACES_DIR: &str = "/etc/network/interfaces.d";
const DEFAULT_FRR_BASE: &str = "/etc/frr/frr.conf.base";
const DEFAULT_FRR_MVRP_DIR: &str = "/etc/frr/mvrp.conf.d";
const DEFAULT_FRR_OUT: &str = "/etc/frr/frr.conf";
const DEFAULT_STATIC_INTERFACES: &str = "/etc/network/interfaces";

const DEFAULT_JOIN_DEBOUNCE_MS: u64 = 50;
const DEFAULT_LEAVE_HOLDDOWN_SEC: u64 = 45;
const DEFAULT_STARTUP_GRACE_SEC: u64 = 60;
const DEFAULT_SILENCE_TIMEOUT_SEC: u64 = 0;

const DEFAULT_IFQUERY_CMD: &str = "ifquery";
const DEFAULT_IFUP_CMD: &str = "ifup";
const DEFAULT_IFDOWN_CMD: &str = "ifdown";
const DEFAULT_FRR_RELOAD_CMD: &str = "/usr/lib/frr/frr-reload.py";

const FRR_MARKER_PREFIX: &str = "# LYPY-MVRP-NEIGHBORS vrf=";
const MAX_MVRP_FRAMES_PER_POLL: usize = 64;
const MAX_STATUS_ACCEPTS_PER_POLL: usize = 16;
const MAX_TRACKED_ENTRIES: usize = 8192;
const MAX_POLL_TIMEOUT: Duration = Duration::from_millis(1000);
const ERROR_RETRY_BACKOFF: Duration = Duration::from_secs(15);
const STATUS_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const INTF_FILE_MODE: u32 = 0o644;
const FRR_FILE_MODE: u32 = 0o640;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliMode {
    Daemon {
        config_dir: PathBuf,
        status_sock: PathBuf,
    },
    Status {
        status_sock: PathBuf,
    },
    AssembleFrr {
        config_dir: PathBuf,
    },
    Help,
}

fn parse_cli(args: &[String]) -> Result<CliMode, String> {
    let mut config_dir = PathBuf::from(DEFAULT_CONFIG_DIR);
    let mut status_sock = PathBuf::from(DEFAULT_STATUS_SOCK);
    let mut want_status = false;
    let mut want_assemble = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(CliMode::Help),
            "--status" => want_status = true,
            "--assemble-frr" => want_assemble = true,
            "--config-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--config-dir requires a path argument".to_string())?;
                config_dir = PathBuf::from(val);
            }
            "--status-sock" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--status-sock requires a path argument".to_string())?;
                status_sock = PathBuf::from(val);
            }
            _ => {
                if let Some(val) = arg.strip_prefix("--config-dir=") {
                    if val.is_empty() {
                        return Err("--config-dir requires a non-empty path".to_string());
                    }
                    config_dir = PathBuf::from(val);
                } else if let Some(val) = arg.strip_prefix("--status-sock=") {
                    if val.is_empty() {
                        return Err("--status-sock requires a non-empty path".to_string());
                    }
                    status_sock = PathBuf::from(val);
                } else {
                    return Err(format!("unknown argument: {}", arg));
                }
            }
        }
        i += 1;
    }

    if want_status && want_assemble {
        return Err("--status and --assemble-frr are mutually exclusive".to_string());
    }
    if want_status {
        Ok(CliMode::Status { status_sock })
    } else if want_assemble {
        Ok(CliMode::AssembleFrr { config_dir })
    } else {
        Ok(CliMode::Daemon {
            config_dir,
            status_sock,
        })
    }
}

fn print_usage() {
    println!(
        "Usage:
  lypy-mvrpd [--config-dir PATH] [--status-sock PATH]
  lypy-mvrpd --status [--status-sock PATH]
  lypy-mvrpd --assemble-frr [--config-dir PATH]

Defaults:
  --config-dir   {}
  --status-sock  {}",
        DEFAULT_CONFIG_DIR, DEFAULT_STATUS_SOCK
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MvrpMode {
    DryRun,
    Enforce,
}

impl MvrpMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry-run",
            Self::Enforce => "enforce",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dry-run" | "dryrun" => Ok(Self::DryRun),
            "enforce" => Ok(Self::Enforce),
            other => Err(format!(
                "invalid mode '{}': expected 'dry-run' or 'enforce'",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GlobalConfig {
    mode: MvrpMode,
    join_debounce_ms: u64,
    leave_holddown_sec: u64,
    startup_grace_sec: u64,
    silence_timeout_sec: u64,
    interfaces_dir: PathBuf,
    frr_base: PathBuf,
    frr_mvrp_dir: PathBuf,
    frr_out: PathBuf,
    static_interfaces: PathBuf,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            mode: MvrpMode::DryRun,
            join_debounce_ms: DEFAULT_JOIN_DEBOUNCE_MS,
            leave_holddown_sec: DEFAULT_LEAVE_HOLDDOWN_SEC,
            startup_grace_sec: DEFAULT_STARTUP_GRACE_SEC,
            silence_timeout_sec: DEFAULT_SILENCE_TIMEOUT_SEC,
            interfaces_dir: PathBuf::from(DEFAULT_INTERFACES_DIR),
            frr_base: PathBuf::from(DEFAULT_FRR_BASE),
            frr_mvrp_dir: PathBuf::from(DEFAULT_FRR_MVRP_DIR),
            frr_out: PathBuf::from(DEFAULT_FRR_OUT),
            static_interfaces: PathBuf::from(DEFAULT_STATIC_INTERFACES),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct VlanRanges {
    ranges: Vec<(u16, u16)>,
}

impl VlanRanges {
    fn parse(raw: &str, allow_empty: bool) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            if allow_empty {
                return Ok(Self { ranges: Vec::new() });
            }
            return Err("VLAN list must not be empty".to_string());
        }
        let mut ranges = Vec::new();
        for item in trimmed.split(',') {
            let tok = item.trim();
            if tok.is_empty() {
                return Err(format!("empty VLAN range element in '{}'", raw));
            }
            if let Some((a_s, b_s)) = tok.split_once('-') {
                let a = parse_vid(a_s.trim())?;
                let b = parse_vid(b_s.trim())?;
                if a > b {
                    return Err(format!("invalid VLAN range '{}-{}': start > end", a, b));
                }
                ranges.push((a, b));
            } else {
                let v = parse_vid(tok)?;
                ranges.push((v, v));
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
        for (a, b) in ranges {
            if let Some(last) = merged.last_mut()
                && a <= last.1.saturating_add(1)
            {
                if b > last.1 {
                    last.1 = b;
                }
                continue;
            }
            merged.push((a, b));
        }
        Ok(Self { ranges: merged })
    }

    fn contains(&self, vid: u16) -> bool {
        self.ranges.iter().any(|&(a, b)| vid >= a && vid <= b)
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    fn format_compact(&self) -> String {
        if self.ranges.is_empty() {
            return "none".to_string();
        }
        let mut parts = Vec::with_capacity(self.ranges.len());
        for &(a, b) in &self.ranges {
            if a == b {
                parts.push(a.to_string());
            } else {
                parts.push(format!("{}-{}", a, b));
            }
        }
        parts.join(",")
    }
}

fn parse_vid(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid VLAN ID '{}'", raw));
    }
    let vid: u16 = raw
        .parse()
        .map_err(|_| format!("invalid VLAN ID '{}'", raw))?;
    if !(1..=4094).contains(&vid) {
        return Err(format!("VLAN ID {} out of range 1..=4094", vid));
    }
    Ok(vid)
}

fn is_valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_vrf(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_peer_group(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

#[derive(Debug, Clone, Default)]
struct PartialRule {
    ports: Option<BTreeSet<String>>,
    vlans: Option<VlanRanges>,
    exclude_vlans: Option<VlanRanges>,
    vrf: Option<String>,
    bgp_peer_group: Option<String>,
    mtu: Option<Option<u32>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MvrpRule {
    name: String,
    ports: BTreeSet<String>,
    vlans: VlanRanges,
    exclude_vlans: VlanRanges,
    vrf: String,
    bgp_peer_group: String,
    mtu: Option<u32>,
}

impl MvrpRule {
    fn matches(&self, port: &str, vid: u16) -> bool {
        self.ports.contains(port) && self.vlans.contains(vid) && !self.exclude_vlans.contains(vid)
    }

    fn format_ports(&self) -> String {
        self.ports.iter().cloned().collect::<Vec<_>>().join(",")
    }
}

#[derive(Debug, Clone, Default)]
struct MvrpConfig {
    global: GlobalConfig,
    rules: BTreeMap<String, MvrpRule>,
    loaded_files: Vec<PathBuf>,
}

impl MvrpConfig {
    fn matching_rule(&self, port: &str, vid: u16) -> Option<&MvrpRule> {
        self.rules.values().find(|r| r.matches(port, vid))
    }
}

fn parse_port_list(raw: &str) -> Result<BTreeSet<String>, String> {
    let mut ports = BTreeSet::new();
    for item in raw.split(',') {
        let p = item.trim();
        if p.is_empty() {
            continue;
        }
        if !is_valid_ifname(p) {
            return Err(format!("invalid port name '{}'", p));
        }
        ports.insert(p.to_string());
    }
    if ports.is_empty() {
        return Err("ports list must not be empty".to_string());
    }
    Ok(ports)
}

fn load_config_dir(dir: &Path) -> Result<MvrpConfig, String> {
    let mut global = GlobalConfig::default();
    let mut partials: BTreeMap<String, PartialRule> = BTreeMap::new();
    let mut loaded_files = Vec::new();

    if !dir.exists() {
        return Ok(MvrpConfig {
            global,
            rules: BTreeMap::new(),
            loaded_files,
        });
    }

    let mut conf_paths: Vec<(String, PathBuf)> = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("read {}: {}", dir.display(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("readdir {}: {}", dir.display(), e))?;
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.starts_with('.') || !fname.ends_with(".conf") {
            continue;
        }
        conf_paths.push((fname.to_string(), path));
    }
    conf_paths.sort_by(|a, b| a.0.cmp(&b.0));

    for (_, path) in conf_paths {
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("read {}: {}", path.display(), e))?;
        parse_ini_into(&path, &content, &mut global, &mut partials)?;
        loaded_files.push(path);
    }

    let mut rules = BTreeMap::new();
    for (name, p) in partials {
        let ports = p
            .ports
            .ok_or_else(|| format!("rule.{}: missing required key 'ports'", name))?;
        let vlans = p
            .vlans
            .ok_or_else(|| format!("rule.{}: missing required key 'vlans'", name))?;
        let vrf = p
            .vrf
            .ok_or_else(|| format!("rule.{}: missing required key 'vrf'", name))?;
        let bgp_peer_group = p
            .bgp_peer_group
            .ok_or_else(|| format!("rule.{}: missing required key 'bgp_peer_group'", name))?;
        let exclude_vlans = p.exclude_vlans.unwrap_or_default();
        let mtu = p.mtu.unwrap_or(None);
        rules.insert(
            name.clone(),
            MvrpRule {
                name,
                ports,
                vlans,
                exclude_vlans,
                vrf,
                bgp_peer_group,
                mtu,
            },
        );
    }

    Ok(MvrpConfig {
        global,
        rules,
        loaded_files,
    })
}

fn parse_ini_into(
    path: &Path,
    content: &str,
    global: &mut GlobalConfig,
    partials: &mut BTreeMap<String, PartialRule>,
) -> Result<(), String> {
    enum Section {
        Global,
        Rule(String),
    }

    let mut current: Option<Section> = None;
    for (idx, raw_line) in content.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            if sec == "global" {
                current = Some(Section::Global);
            } else if let Some(rule_name) = sec.strip_prefix("rule.") {
                if rule_name.is_empty()
                    || !rule_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
                {
                    return Err(format!(
                        "{}:{}: invalid rule name '{}'",
                        path.display(),
                        lineno,
                        rule_name
                    ));
                }
                partials.entry(rule_name.to_string()).or_default();
                current = Some(Section::Rule(rule_name.to_string()));
            } else {
                return Err(format!(
                    "{}:{}: unknown section '[{}]'",
                    path.display(),
                    lineno,
                    sec
                ));
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "{}:{}: expected key = value",
                path.display(),
                lineno
            ));
        };
        let key = k.trim();
        let val = v.trim();
        match current {
            None => {
                return Err(format!(
                    "{}:{}: key '{}' outside any section",
                    path.display(),
                    lineno,
                    key
                ));
            }
            Some(Section::Global) => match key {
                "mode" => global.mode = MvrpMode::parse(val).map_err(|e| format!("{}:{}: {}", path.display(), lineno, e))?,
                "join_debounce_ms" => {
                    global.join_debounce_ms = val
                        .parse()
                        .map_err(|_| format!("{}:{}: invalid join_debounce_ms '{}'", path.display(), lineno, val))?;
                }
                "leave_holddown_sec" => {
                    global.leave_holddown_sec = val
                        .parse()
                        .map_err(|_| format!("{}:{}: invalid leave_holddown_sec '{}'", path.display(), lineno, val))?;
                }
                "startup_grace_sec" => {
                    global.startup_grace_sec = val
                        .parse()
                        .map_err(|_| format!("{}:{}: invalid startup_grace_sec '{}'", path.display(), lineno, val))?;
                }
                "silence_timeout_sec" => {
                    global.silence_timeout_sec = val
                        .parse()
                        .map_err(|_| format!("{}:{}: invalid silence_timeout_sec '{}'", path.display(), lineno, val))?;
                }
                "interfaces_dir" => global.interfaces_dir = non_empty_path(path, lineno, key, val)?,
                "frr_base" => global.frr_base = non_empty_path(path, lineno, key, val)?,
                "frr_mvrp_dir" => global.frr_mvrp_dir = non_empty_path(path, lineno, key, val)?,
                "frr_out" => global.frr_out = non_empty_path(path, lineno, key, val)?,
                "static_interfaces" => global.static_interfaces = non_empty_path(path, lineno, key, val)?,
                other => {
                    return Err(format!(
                        "{}:{}: unknown [global] key '{}'",
                        path.display(),
                        lineno,
                        other
                    ));
                }
            },
            Some(Section::Rule(ref name)) => {
                let entry = partials.entry(name.clone()).or_default();
                match key {
                    "ports" => {
                        entry.ports = Some(
                            parse_port_list(val)
                                .map_err(|e| format!("{}:{}: {}", path.display(), lineno, e))?,
                        );
                    }
                    "vlans" => {
                        entry.vlans = Some(
                            VlanRanges::parse(val, false)
                                .map_err(|e| format!("{}:{}: {}", path.display(), lineno, e))?,
                        );
                    }
                    "exclude_vlans" => {
                        entry.exclude_vlans = Some(
                            VlanRanges::parse(val, true)
                                .map_err(|e| format!("{}:{}: {}", path.display(), lineno, e))?,
                        );
                    }
                    "vrf" => {
                        if !is_valid_vrf(val) {
                            return Err(format!(
                                "{}:{}: invalid vrf '{}'",
                                path.display(),
                                lineno,
                                val
                            ));
                        }
                        entry.vrf = Some(val.to_string());
                    }
                    "bgp_peer_group" => {
                        if !is_valid_peer_group(val) {
                            return Err(format!(
                                "{}:{}: invalid bgp_peer_group '{}'",
                                path.display(),
                                lineno,
                                val
                            ));
                        }
                        entry.bgp_peer_group = Some(val.to_string());
                    }
                    "mtu" => {
                        if val.is_empty() {
                            entry.mtu = Some(None);
                        } else {
                            let mtu: u32 = val.parse().map_err(|_| {
                                format!("{}:{}: invalid mtu '{}'", path.display(), lineno, val)
                            })?;
                            if !(68..=9216).contains(&mtu) {
                                return Err(format!(
                                    "{}:{}: mtu {} out of range 68..=9216",
                                    path.display(),
                                    lineno,
                                    mtu
                                ));
                            }
                            entry.mtu = Some(Some(mtu));
                        }
                    }
                    other => {
                        return Err(format!(
                            "{}:{}: unknown [rule.{}] key '{}'",
                            path.display(),
                            lineno,
                            name,
                            other
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn non_empty_path(path: &Path, lineno: usize, key: &str, val: &str) -> Result<PathBuf, String> {
    if val.is_empty() {
        return Err(format!(
            "{}:{}: {} must not be empty",
            path.display(),
            lineno,
            key
        ));
    }
    Ok(PathBuf::from(val))
}

/// Parse static VLAN subinterfaces directly from `static_interfaces` without
/// following `source` directives (so MVRP-emitted `.intf` files are never
/// mistaken for static definitions).
fn parse_static_interfaces_content(content: &str) -> BTreeSet<(String, u16)> {
    let mut out = BTreeSet::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(kw) = tokens.next() else {
            continue;
        };
        match kw {
            "auto" | "allow-hotplug" => {
                for tok in tokens {
                    if let Some((port, vid)) = split_ifname_vid(tok) {
                        out.insert((port, vid));
                    }
                }
            }
            "iface" => {
                if let Some(tok) = tokens.next()
                    && let Some((port, vid)) = split_ifname_vid(tok)
                {
                    out.insert((port, vid));
                }
            }
            _ => {}
        }
    }
    out
}

fn load_static_interfaces(path: &Path) -> Result<BTreeSet<(String, u16)>, String> {
    if !path.exists() {
        eprintln!(
            "WARN: mvrp static_interfaces {} does not exist",
            path.display()
        );
        return Ok(BTreeSet::new());
    }
    let content = fs::read_to_string(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    Ok(parse_static_interfaces_content(&content))
}

fn intf_filename(port: &str, vid: u16) -> String {
    format!("mvrp-{}-{}.intf", port, vid)
}

fn parse_intf_filename(name: &str) -> Option<(String, u16)> {
    let stem = name.strip_prefix("mvrp-")?.strip_suffix(".intf")?;
    parse_port_dash_vid(stem)
}

fn frr_frag_filename(port: &str, vid: u16) -> String {
    format!("{}-{}.conf", port, vid)
}

fn parse_frr_frag_filename(name: &str) -> Option<(String, u16)> {
    let stem = name.strip_suffix(".conf")?;
    parse_port_dash_vid(stem)
}

fn parse_port_dash_vid(stem: &str) -> Option<(String, u16)> {
    let (port, vid_str) = stem.rsplit_once('-')?;
    if !is_valid_ifname(port) {
        return None;
    }
    if vid_str.is_empty() || !vid_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let vid: u16 = vid_str.parse().ok()?;
    if !(1..=4094).contains(&vid) || vid.to_string() != vid_str {
        return None;
    }
    Some((port.to_string(), vid))
}

/// Emit `ifupdown2` stanza matching the interface configuration format.
fn render_intf_content(port: &str, vid: u16, rule: &MvrpRule) -> String {
    let mut out = format!("auto {}.{}\niface {}.{} inet\n", port, vid, port, vid);
    if !rule.vrf.is_empty() && rule.vrf != "default" {
        out.push_str(&format!("    vrf {}\n", rule.vrf));
    }
    if let Some(mtu) = rule.mtu {
        out.push_str(&format!("    mtu {}\n", mtu));
    }
    out
}

/// Emit discrete FRR fragment matching the FRR neighbour line format.
fn render_frr_fragment_content(port: &str, vid: u16, rule: &MvrpRule) -> String {
    format!(
        "# vrf={}\n neighbor {}.{} interface peer-group {}\n",
        rule.vrf, port, vid, rule.bgp_peer_group
    )
}

fn parse_frr_fragment(source_name: &str, content: &str) -> Result<(String, Vec<String>), String> {
    let mut vrf: Option<String> = None;
    let mut lines = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('#') {
            let meta = rest.trim();
            if let Some(v) = meta.strip_prefix("vrf=") {
                let v = v.trim();
                if !is_valid_vrf(v) {
                    return Err(format!("fragment {}: invalid vrf '{}'", source_name, v));
                }
                vrf = Some(v.to_string());
            }
            continue;
        }
        lines.push(raw_line.to_string());
    }
    let vrf = vrf.ok_or_else(|| format!("fragment {}: missing '# vrf=<name>' header", source_name))?;
    Ok((vrf, lines))
}

fn assemble_frr_from_fragments(
    frr_base_path: &Path,
    frr_base_content: &str,
    fragments: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut sortable: Vec<((u8, String, u16, String), &str)> = Vec::with_capacity(fragments.len());
    for (fname, content) in fragments {
        let key = if let Some((port, vid)) = parse_frr_frag_filename(fname) {
            (0u8, port, vid, fname.clone())
        } else {
            (1u8, fname.clone(), 0u16, fname.clone())
        };
        sortable.push((key, content.as_str()));
    }
    sortable.sort_by(|a, b| a.0.cmp(&b.0));

    let mut by_vrf: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, content) in sortable {
        let (vrf, lines) = parse_frr_fragment(&key.3, content)?;
        if !lines.is_empty() {
            by_vrf.entry(vrf).or_default().extend(lines);
        }
    }

    let mut seen_markers: BTreeSet<String> = BTreeSet::new();
    let mut out = String::with_capacity(frr_base_content.len() + fragments.len() * 64);
    for raw_line in frr_base_content.lines() {
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix(FRR_MARKER_PREFIX) {
            let vrf = rest.trim();
            if vrf.is_empty() {
                return Err(format!(
                    "{}: empty VRF in '{}'",
                    frr_base_path.display(),
                    FRR_MARKER_PREFIX
                ));
            }
            seen_markers.insert(vrf.to_string());
            if let Some(lines) = by_vrf.get(vrf) {
                for line in lines {
                    out.push_str(line);
                    out.push('\n');
                }
            }
        } else {
            out.push_str(raw_line);
            out.push('\n');
        }
    }

    for (vrf, lines) in &by_vrf {
        if !lines.is_empty() && !seen_markers.contains(vrf) {
            return Err(format!(
                "missing marker '{}{}' in {}",
                FRR_MARKER_PREFIX,
                vrf,
                frr_base_path.display()
            ));
        }
    }
    Ok(out)
}

fn read_frr_fragments_dir(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    if !dir.exists() {
        return Ok(map);
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("read {}: {}", dir.display(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("readdir {}: {}", dir.display(), e))?;
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.starts_with('.') || !fname.ends_with(".conf") {
            continue;
        }
        let content =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {}", path.display(), e))?;
        map.insert(fname.to_string(), content);
    }
    Ok(map)
}

fn resolve_frr_owner(frr_out: &Path, frr_base: &Path) -> Option<(u32, u32)> {
    if !sys::is_root() {
        return None;
    }
    if let Some((uid, gid)) = sys::lookup_frr_uid_gid() {
        return Some((uid, gid));
    }
    for candidate in [frr_out, frr_base] {
        if let Ok(meta) = fs::metadata(candidate) {
            return Some((meta.uid(), meta.gid()));
        }
    }
    None
}

fn write_temp_file(
    target_path: &Path,
    content: &str,
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<PathBuf, String> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    let fname = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid target path {}", target_path.display()))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{}.tmp.{}.{}", fname, process::id(), seq));

    let write_res = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("create {}: {}", tmp_path.display(), e))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("write {}: {}", tmp_path.display(), e))?;
        file.sync_all()
            .map_err(|e| format!("fsync {}: {}", tmp_path.display(), e))?;
        let perms = fs::Permissions::from_mode(mode);
        file.set_permissions(perms)
            .map_err(|e| format!("chmod {}: {}", tmp_path.display(), e))?;
        if let Some((uid, gid)) = owner {
            sys::fchown_file(&file, uid, gid)
                .map_err(|e| format!("chown {} to {}:{}: {}", tmp_path.display(), uid, gid, e))?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(tmp_path)
}

fn write_file_atomic(
    target_path: &Path,
    content: &str,
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<(), String> {
    let tmp_path = write_temp_file(target_path, content, mode, owner)?;
    if let Err(e) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "rename {} -> {}: {}",
            tmp_path.display(),
            target_path.display(),
            e
        ));
    }
    Ok(())
}

fn assemble_frr_to_disk(global: &GlobalConfig) -> Result<usize, String> {
    let base_content = fs::read_to_string(&global.frr_base)
        .map_err(|e| format!("read {}: {}", global.frr_base.display(), e))?;
    let fragments = read_frr_fragments_dir(&global.frr_mvrp_dir)?;
    let assembled = assemble_frr_from_fragments(&global.frr_base, &base_content, &fragments)?;
    let owner = resolve_frr_owner(&global.frr_out, &global.frr_base);
    write_file_atomic(&global.frr_out, &assembled, FRR_FILE_MODE, owner)?;
    Ok(fragments.len())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryState {
    Active,
    Leaving,
    Adopted,
}

impl EntryState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Leaving => "leaving",
            Self::Adopted => "adopted",
        }
    }
}

#[derive(Debug, Clone)]
struct VlanEntry {
    state: EntryState,
    last_seen: Instant,
    leave_deadline: Option<Instant>,
    adopted_until: Option<Instant>,
}

#[derive(Debug, Clone)]
struct ReconcileStatus {
    status: String,
    timestamp: Option<Instant>,
    ifreload_ms: u64,
    frr_reload_ms: u64,
    added: usize,
    removed: usize,
    error: Option<String>,
}

impl Default for ReconcileStatus {
    fn default() -> Self {
        Self {
            status: "pending".to_string(),
            timestamp: None,
            ifreload_ms: 0,
            frr_reload_ms: 0,
            added: 0,
            removed: 0,
            error: None,
        }
    }
}

trait CommandRunner {
    fn netdev_exists(&self, ifname: &str) -> bool;
    fn run_ifquery(&self, ifnames: &[String]) -> Result<(), String>;
    fn run_ifup(&self, ifnames: &[String]) -> Result<u64, String>;
    fn run_ifdown(&self, ifnames: &[String]) -> Result<u64, String>;
    fn run_frr_test(&self, tmp_frr_path: &Path) -> Result<(), String>;
    fn run_frr_reload(&self, frr_out_path: &Path) -> Result<u64, String>;
}

struct SystemCommandRunner;

fn summarize_cmd_failure(name: &str, out: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let msg = stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let code = out
        .status
        .code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "signal".to_string());
    if msg.is_empty() {
        format!("{} failed (exit={})", name, code)
    } else {
        format!("{} failed (exit={}): {}", name, code, msg)
    }
}

impl CommandRunner for SystemCommandRunner {
    fn netdev_exists(&self, ifname: &str) -> bool {
        Path::new("/sys/class/net").join(ifname).exists()
    }

    fn run_ifquery(&self, ifnames: &[String]) -> Result<(), String> {
        if ifnames.is_empty() {
            return Ok(());
        }
        let label = format!("ifquery {}", ifnames.join(" "));
        let out = Command::new(DEFAULT_IFQUERY_CMD)
            .args(ifnames)
            .output()
            .map_err(|e| format!("spawn {}: {}", label, e))?;
        if !out.status.success() {
            return Err(summarize_cmd_failure(&label, &out));
        }
        Ok(())
    }

    fn run_ifup(&self, ifnames: &[String]) -> Result<u64, String> {
        if ifnames.is_empty() {
            return Ok(0);
        }
        let label = format!("ifup {}", ifnames.join(" "));
        let start = Instant::now();
        let out = Command::new(DEFAULT_IFUP_CMD)
            .args(ifnames)
            .output()
            .map_err(|e| format!("spawn {}: {}", label, e))?;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        if !out.status.success() {
            return Err(summarize_cmd_failure(&label, &out));
        }
        Ok(elapsed_ms)
    }

    fn run_ifdown(&self, ifnames: &[String]) -> Result<u64, String> {
        if ifnames.is_empty() {
            return Ok(0);
        }
        let label = format!("ifdown {}", ifnames.join(" "));
        let start = Instant::now();
        let out = Command::new(DEFAULT_IFDOWN_CMD)
            .args(ifnames)
            .output()
            .map_err(|e| format!("spawn {}: {}", label, e))?;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        if !out.status.success() {
            return Err(summarize_cmd_failure(&label, &out));
        }
        Ok(elapsed_ms)
    }

    fn run_frr_test(&self, tmp_frr_path: &Path) -> Result<(), String> {
        let out = Command::new(DEFAULT_FRR_RELOAD_CMD)
            .arg("--test")
            .arg(tmp_frr_path)
            .output()
            .map_err(|e| format!("spawn {} --test: {}", DEFAULT_FRR_RELOAD_CMD, e))?;
        if !out.status.success() {
            return Err(summarize_cmd_failure("frr-reload.py --test", &out));
        }
        Ok(())
    }

    fn run_frr_reload(&self, frr_out_path: &Path) -> Result<u64, String> {
        let start = Instant::now();
        let out = Command::new(DEFAULT_FRR_RELOAD_CMD)
            .arg("--reload")
            .arg(frr_out_path)
            .output()
            .map_err(|e| format!("spawn {} --reload: {}", DEFAULT_FRR_RELOAD_CMD, e))?;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        if !out.status.success() {
            return Err(summarize_cmd_failure("frr-reload.py --reload", &out));
        }
        Ok(elapsed_ms)
    }
}

struct MvrpDaemon {
    config_dir: PathBuf,
    config: MvrpConfig,
    static_vlans: BTreeSet<(String, u16)>,
    entries: BTreeMap<(String, u16), VlanEntry>,
    frames_rx: u64,
    dropped_untracked: u64,
    next_reconcile: Option<Instant>,
    reconcile_force_log: bool,
    last_reconcile: ReconcileStatus,
}

impl MvrpDaemon {
    fn new(config_dir: PathBuf, now: Instant) -> Result<Self, String> {
        let config = load_config_dir(&config_dir)?;
        let static_vlans = load_static_interfaces(&config.global.static_interfaces)?;
        let mut daemon = Self {
            config_dir,
            config,
            static_vlans,
            entries: BTreeMap::new(),
            frames_rx: 0,
            dropped_untracked: 0,
            next_reconcile: None,
            reconcile_force_log: false,
            last_reconcile: ReconcileStatus::default(),
        };
        let adopted = daemon.adopt_existing_intf(now);
        eprintln!(
            "INFO: lypy-mvrpd started mode={} rules={} static_guarded={} adopted={} files={}",
            daemon.config.global.mode.as_str(),
            daemon.config.rules.len(),
            daemon.static_vlans.len(),
            adopted,
            daemon.config.loaded_files.len()
        );
        Ok(daemon)
    }

    fn adopt_existing_intf(&mut self, now: Instant) -> usize {
        let dir = &self.config.global.interfaces_dir;
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return 0,
        };
        let grace_until = now + Duration::from_secs(self.config.global.startup_grace_sec);
        let mut adopted = 0usize;
        for entry in entries.flatten() {
            let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Some((port, vid)) = parse_intf_filename(&fname) else {
                continue;
            };
            if self.static_vlans.contains(&(port.clone(), vid)) {
                continue;
            }
            self.entries.insert(
                (port, vid),
                VlanEntry {
                    state: EntryState::Adopted,
                    last_seen: now,
                    leave_deadline: None,
                    adopted_until: Some(grace_until),
                },
            );
            adopted += 1;
        }
        adopted
    }

    fn schedule_reconcile(&mut self, when: Instant) {
        self.next_reconcile = Some(match self.next_reconcile {
            Some(existing) if existing <= when => existing,
            _ => when,
        });
    }

    fn record_frame(&mut self, port: &str, frame: &MvrpFrame, now: Instant) {
        self.frames_rx = self.frames_rx.saturating_add(1);
        let join_debounce = Duration::from_millis(self.config.global.join_debounce_ms);
        let leave_holddown = Duration::from_secs(self.config.global.leave_holddown_sec);

        let redeclared: BTreeSet<u16> = frame
            .events
            .iter()
            .filter_map(|&(vid, ev)| {
                if (1..=4094).contains(&vid)
                    && matches!(ev, MvrpEvent::New | MvrpEvent::JoinIn | MvrpEvent::JoinMt)
                {
                    Some(vid)
                } else {
                    None
                }
            })
            .collect();

        if frame.leave_all {
            let keys_to_leave: Vec<(String, u16)> = self
                .entries
                .iter()
                .filter_map(|((p, v), e)| {
                    if p == port
                        && !redeclared.contains(v)
                        && matches!(e.state, EntryState::Active | EntryState::Adopted)
                    {
                        Some((p.clone(), *v))
                    } else {
                        None
                    }
                })
                .collect();
            for key in keys_to_leave {
                if let Some(entry) = self.entries.get_mut(&key) {
                    entry.state = EntryState::Leaving;
                    entry.leave_deadline = Some(now + leave_holddown);
                    entry.adopted_until = None;
                }
            }
        }

        let mut join_changed = false;
        for &(vid, ev) in &frame.events {
            if !(1..=4094).contains(&vid) {
                continue;
            }
            let key = (port.to_string(), vid);
            match ev {
                MvrpEvent::New | MvrpEvent::JoinIn | MvrpEvent::JoinMt => {
                    if let Some(entry) = self.entries.get_mut(&key) {
                        let was_active = entry.state == EntryState::Active;
                        entry.state = EntryState::Active;
                        entry.last_seen = now;
                        entry.leave_deadline = None;
                        entry.adopted_until = None;
                        if !was_active {
                            join_changed = true;
                        }
                    } else if self.entries.len() < MAX_TRACKED_ENTRIES {
                        self.entries.insert(
                            key,
                            VlanEntry {
                                state: EntryState::Active,
                                last_seen: now,
                                leave_deadline: None,
                                adopted_until: None,
                            },
                        );
                        join_changed = true;
                    } else {
                        self.dropped_untracked = self.dropped_untracked.saturating_add(1);
                    }
                }
                MvrpEvent::Lv => {
                    if redeclared.contains(&vid) {
                        continue;
                    }
                    if let Some(entry) = self.entries.get_mut(&key)
                        && matches!(entry.state, EntryState::Active | EntryState::Adopted)
                    {
                        entry.state = EntryState::Leaving;
                        entry.leave_deadline = Some(now + leave_holddown);
                        entry.adopted_until = None;
                    }
                }
                MvrpEvent::In | MvrpEvent::Mt => {
                    if let Some(entry) = self.entries.get_mut(&key)
                        && entry.state == EntryState::Active
                    {
                        entry.last_seen = now;
                    }
                }
            }
        }

        if join_changed {
            self.schedule_reconcile(now + join_debounce);
        }
    }

    fn handle_sighup(&mut self, now: Instant) {
        match load_config_dir(&self.config_dir) {
            Ok(new_cfg) => {
                match load_static_interfaces(&new_cfg.global.static_interfaces) {
                    Ok(new_static) => {
                        self.static_vlans = new_static;
                    }
                    Err(e) => {
                        eprintln!("ERROR: mvrp SIGHUP failed to reload static_interfaces: {}", e);
                    }
                }
                self.config = new_cfg;
                eprintln!(
                    "INFO: mvrp SIGHUP reloaded config mode={} rules={} static_guarded={} entries={}",
                    self.config.global.mode.as_str(),
                    self.config.rules.len(),
                    self.static_vlans.len(),
                    self.entries.len()
                );
                self.reconcile_force_log = true;
                self.next_reconcile = Some(now);
            }
            Err(e) => {
                eprintln!("ERROR: mvrp SIGHUP config reload rejected (keeping previous): {}", e);
                self.last_reconcile.error = Some(format!("reload: {}", e));
                self.last_reconcile.timestamp = Some(now);
            }
        }
    }

    fn expire_timers(&mut self, now: Instant) -> bool {
        let silence_timeout = self.config.global.silence_timeout_sec;
        let mut removed = Vec::new();
        for (key, entry) in &self.entries {
            match entry.state {
                EntryState::Leaving => {
                    if entry.leave_deadline.is_some_and(|dl| now >= dl) {
                        removed.push((key.clone(), "leave-holddown"));
                    }
                }
                EntryState::Adopted => {
                    if entry.adopted_until.is_some_and(|dl| now >= dl) {
                        removed.push((key.clone(), "startup-grace"));
                    }
                }
                EntryState::Active => {
                    if silence_timeout > 0
                        && now.saturating_duration_since(entry.last_seen)
                            >= Duration::from_secs(silence_timeout)
                    {
                        removed.push((key.clone(), "silence-timeout"));
                    }
                }
            }
        }
        if removed.is_empty() {
            return false;
        }
        for (key, reason) in removed {
            self.entries.remove(&key);
            eprintln!(
                "INFO: mvrp expired port={} vid={} reason={}",
                key.0, key.1, reason
            );
        }
        self.schedule_reconcile(now);
        true
    }

    fn next_wakeup_timeout(&self, now: Instant) -> Duration {
        let mut earliest: Option<Instant> = self.next_reconcile;
        let silence_timeout = self.config.global.silence_timeout_sec;
        for entry in self.entries.values() {
            let cand = match entry.state {
                EntryState::Leaving => entry.leave_deadline,
                EntryState::Adopted => entry.adopted_until,
                EntryState::Active => {
                    if silence_timeout > 0 {
                        Some(entry.last_seen + Duration::from_secs(silence_timeout))
                    } else {
                        None
                    }
                }
            };
            if let Some(t) = cand {
                earliest = Some(match earliest {
                    Some(cur) if cur <= t => cur,
                    _ => t,
                });
            }
        }
        match earliest {
            Some(t) if t <= now => Duration::from_millis(0),
            Some(t) => t.duration_since(now).min(MAX_POLL_TIMEOUT),
            None => MAX_POLL_TIMEOUT,
        }
    }

    fn tick(&mut self, now: Instant, runner: &dyn CommandRunner) {
        self.expire_timers(now);
        if let Some(when) = self.next_reconcile
            && now >= when
        {
            self.next_reconcile = None;
            let force_log = std::mem::take(&mut self.reconcile_force_log);
            self.reconcile(now, runner, force_log);
        }
    }

    fn reconcile(&mut self, now: Instant, runner: &dyn CommandRunner, force_log: bool) {
        let global = self.config.global.clone();
        let mut desired_rules: BTreeMap<(String, u16), &MvrpRule> = BTreeMap::new();
        for (port, vid) in self.entries.keys() {
            if self.static_vlans.contains(&(port.clone(), *vid)) {
                continue;
            }
            if let Some(rule) = self.config.matching_rule(port, *vid) {
                desired_rules.insert((port.clone(), *vid), rule);
            }
        }

        // Diff `.intf` files under `interfaces_dir`.
        let mut existing_intf: BTreeMap<(String, u16), (PathBuf, String)> = BTreeMap::new();
        if let Ok(entries) = fs::read_dir(&global.interfaces_dir) {
            for entry in entries.flatten() {
                let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if let Some((port, vid)) = parse_intf_filename(&fname) {
                    let path = entry.path();
                    let body = fs::read_to_string(&path).unwrap_or_default();
                    existing_intf.insert((port, vid), (path, body));
                }
            }
        }

        let mut intf_writes: Vec<((String, u16), PathBuf, String, Option<String>)> = Vec::new();
        let mut intf_removals: Vec<((String, u16), PathBuf, String)> = Vec::new();
        for ((port, vid), rule) in &desired_rules {
            let content = render_intf_content(port, *vid, rule);
            let path = global.interfaces_dir.join(intf_filename(port, *vid));
            match existing_intf.get(&(port.clone(), *vid)) {
                Some((_, old_body)) if old_body == &content => {}
                Some((_, old_body)) => {
                    intf_writes.push(((port.clone(), *vid), path, content, Some(old_body.clone())));
                }
                None => {
                    intf_writes.push(((port.clone(), *vid), path, content, None));
                }
            }
        }
        for ((port, vid), (path, old_body)) in &existing_intf {
            if !desired_rules.contains_key(&(port.clone(), *vid))
                && !self.static_vlans.contains(&(port.clone(), *vid))
            {
                intf_removals.push(((port.clone(), *vid), path.clone(), old_body.clone()));
            }
        }

        // Diff FRR fragment files under `frr_mvrp_dir`.
        let mut existing_frags: BTreeMap<String, String> = BTreeMap::new();
        let mut existing_frr_by_pv: BTreeMap<(String, u16), (PathBuf, String)> = BTreeMap::new();
        if let Ok(entries) = fs::read_dir(&global.frr_mvrp_dir) {
            for entry in entries.flatten() {
                let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if fname.starts_with('.') || !fname.ends_with(".conf") {
                    continue;
                }
                let path = entry.path();
                let body = fs::read_to_string(&path).unwrap_or_default();
                existing_frags.insert(fname.clone(), body.clone());
                if let Some((port, vid)) = parse_frr_frag_filename(&fname) {
                    existing_frr_by_pv.insert((port, vid), (path, body));
                }
            }
        }

        let mut desired_frags = existing_frags.clone();
        let mut frr_writes: Vec<((String, u16), PathBuf, String)> = Vec::new();
        let mut frr_removals: Vec<((String, u16), PathBuf)> = Vec::new();
        for ((port, vid), rule) in &desired_rules {
            let fname = frr_frag_filename(port, *vid);
            let content = render_frr_fragment_content(port, *vid, rule);
            let path = global.frr_mvrp_dir.join(&fname);
            let unchanged = existing_frags.get(&fname).is_some_and(|b| b == &content);
            if !unchanged {
                frr_writes.push(((port.clone(), *vid), path, content.clone()));
            }
            desired_frags.insert(fname, content);
        }
        for ((port, vid), (path, _)) in &existing_frr_by_pv {
            if !desired_rules.contains_key(&(port.clone(), *vid))
                && !self.static_vlans.contains(&(port.clone(), *vid))
            {
                let fname = frr_frag_filename(port, *vid);
                desired_frags.remove(&fname);
                frr_removals.push(((port.clone(), *vid), path.clone()));
            }
        }

        let added_keys: BTreeSet<String> = intf_writes
            .iter()
            .map(|(k, ..)| format!("{}.{}", k.0, k.1))
            .chain(frr_writes.iter().map(|(k, ..)| format!("{}.{}", k.0, k.1)))
            .collect();
        let removed_keys: BTreeSet<String> = intf_removals
            .iter()
            .map(|(k, ..)| format!("{}.{}", k.0, k.1))
            .chain(frr_removals.iter().map(|(k, ..)| format!("{}.{}", k.0, k.1)))
            .collect();

        let intf_changed = !intf_writes.is_empty() || !intf_removals.is_empty();
        let frr_frags_changed = !frr_writes.is_empty() || !frr_removals.is_empty();

        // Check desired assembled FRR output.
        let assembled_result = (|| -> Result<Option<String>, String> {
            if !global.frr_base.exists() {
                if frr_frags_changed {
                    return Err(format!(
                        "missing frr_base {}",
                        global.frr_base.display()
                    ));
                }
                return Ok(None);
            }
            let base_content = fs::read_to_string(&global.frr_base)
                .map_err(|e| format!("read {}: {}", global.frr_base.display(), e))?;
            let assembled =
                assemble_frr_from_fragments(&global.frr_base, &base_content, &desired_frags)?;
            Ok(Some(assembled))
        })();

        let (desired_frr_out, frr_out_changed) = match assembled_result {
            Ok(Some(assembled)) => {
                let current = fs::read_to_string(&global.frr_out).unwrap_or_default();
                let changed = current != assembled;
                (Some(assembled), changed)
            }
            Ok(None) => (None, false),
            Err(err) => {
                eprintln!("ERROR: mvrp FRR assembly failed: {}", err);
                self.last_reconcile = ReconcileStatus {
                    status: "error".to_string(),
                    timestamp: Some(now),
                    ifreload_ms: 0,
                    frr_reload_ms: 0,
                    added: added_keys.len(),
                    removed: removed_keys.len(),
                    error: Some(err),
                };
                if global.mode == MvrpMode::Enforce {
                    self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                }
                return;
            }
        };

        let frr_changed = frr_frags_changed || frr_out_changed;

        if global.mode == MvrpMode::DryRun {
            if intf_changed || frr_changed || force_log {
                eprintln!(
                    "INFO: mvrp dry-run reconcile add=[{}] remove=[{}] intf_changed={} frr_changed={}",
                    added_keys.iter().cloned().collect::<Vec<_>>().join(","),
                    removed_keys.iter().cloned().collect::<Vec<_>>().join(","),
                    intf_changed,
                    frr_changed
                );
            }
            self.last_reconcile = ReconcileStatus {
                status: "dry-run".to_string(),
                timestamp: Some(now),
                ifreload_ms: 0,
                frr_reload_ms: 0,
                added: added_keys.len(),
                removed: removed_keys.len(),
                error: None,
            };
            return;
        }

        if !intf_changed && !frr_changed {
            self.last_reconcile = ReconcileStatus {
                status: "noop".to_string(),
                timestamp: Some(now),
                ifreload_ms: 0,
                frr_reload_ms: 0,
                added: 0,
                removed: 0,
                error: None,
            };
            return;
        }

        // Enforce Step A: validate assembled FRR config before touching anything on disk.
        let frr_owner = resolve_frr_owner(&global.frr_out, &global.frr_base);
        let mut tmp_frr_path: Option<PathBuf> = None;
        if frr_changed
            && let Some(ref assembled) = desired_frr_out
        {
            match write_temp_file(&global.frr_out, assembled, FRR_FILE_MODE, frr_owner) {
                Ok(tp) => {
                    if let Err(err) = runner.run_frr_test(&tp) {
                        let _ = fs::remove_file(&tp);
                        eprintln!("ERROR: mvrp reconcile aborted on FRR validation: {}", err);
                        self.last_reconcile = ReconcileStatus {
                            status: "error".to_string(),
                            timestamp: Some(now),
                            ifreload_ms: 0,
                            frr_reload_ms: 0,
                            added: added_keys.len(),
                            removed: removed_keys.len(),
                            error: Some(err),
                        };
                        self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                        return;
                    }
                    tmp_frr_path = Some(tp);
                }
                Err(err) => {
                    eprintln!("ERROR: mvrp failed to stage temp frr.conf: {}", err);
                    self.last_reconcile = ReconcileStatus {
                        status: "error".to_string(),
                        timestamp: Some(now),
                        ifreload_ms: 0,
                        frr_reload_ms: 0,
                        added: added_keys.len(),
                        removed: removed_keys.len(),
                        error: Some(err),
                    };
                    self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                    return;
                }
            }
        }

        // Enforce Step B: write new/updated `.intf` files, validate with targeted
        // `ifquery <added...>`, and roll back written `.intf` files on failure.
        // Then apply targeted `ifup <added...>`.
        // Enforce Step C: before unlinking removed `.intf` files, run targeted
        // `ifdown <existing_removed...>` for interfaces still present in
        // `/sys/class/net/<ifname>`, then unlink the removed `.intf` files.
        let mut ifreload_ms = 0u64;
        if intf_changed {
            let added_ifnames: Vec<String> = intf_writes
                .iter()
                .map(|((port, vid), _, _, _)| format!("{}.{}", port, vid))
                .collect();
            if !added_ifnames.is_empty() {
                let mut applied_writes: Vec<(&PathBuf, &Option<String>)> = Vec::new();
                let mut io_err: Option<String> = None;

                for (_, path, content, old_body) in &intf_writes {
                    match write_file_atomic(path, content, INTF_FILE_MODE, None) {
                        Ok(()) => applied_writes.push((path, old_body)),
                        Err(e) => {
                            io_err = Some(e);
                            break;
                        }
                    }
                }

                let val_res = match io_err {
                    Some(e) => Err(e),
                    None => runner.run_ifquery(&added_ifnames),
                };
                if let Err(err) = val_res {
                    rollback_intf_writes(&applied_writes);
                    if let Some(tp) = tmp_frr_path.take() {
                        let _ = fs::remove_file(&tp);
                    }
                    eprintln!(
                        "ERROR: mvrp reconcile aborted on ifquery validation (rolled back .intf): {}",
                        err
                    );
                    self.last_reconcile = ReconcileStatus {
                        status: "error".to_string(),
                        timestamp: Some(now),
                        ifreload_ms: 0,
                        frr_reload_ms: 0,
                        added: added_keys.len(),
                        removed: removed_keys.len(),
                        error: Some(err),
                    };
                    self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                    return;
                }

                match runner.run_ifup(&added_ifnames) {
                    Ok(ms) => ifreload_ms = ifreload_ms.saturating_add(ms),
                    Err(err) => {
                        if let Some(tp) = tmp_frr_path.take() {
                            let _ = fs::remove_file(&tp);
                        }
                        eprintln!("ERROR: mvrp ifup {} failed: {}", added_ifnames.join(" "), err);
                        self.last_reconcile = ReconcileStatus {
                            status: "error".to_string(),
                            timestamp: Some(now),
                            ifreload_ms,
                            frr_reload_ms: 0,
                            added: added_keys.len(),
                            removed: removed_keys.len(),
                            error: Some(err),
                        };
                        self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                        return;
                    }
                }
            }

            if !intf_removals.is_empty() {
                let existing_removed: Vec<String> = intf_removals
                    .iter()
                    .map(|((port, vid), _, _)| format!("{}.{}", port, vid))
                    .filter(|ifname| runner.netdev_exists(ifname))
                    .collect();
                if !existing_removed.is_empty() {
                    match runner.run_ifdown(&existing_removed) {
                        Ok(ms) => ifreload_ms = ifreload_ms.saturating_add(ms),
                        Err(err) => {
                            if let Some(tp) = tmp_frr_path.take() {
                                let _ = fs::remove_file(&tp);
                            }
                            eprintln!(
                                "ERROR: mvrp ifdown {} failed (kept .intf): {}",
                                existing_removed.join(" "),
                                err
                            );
                            self.last_reconcile = ReconcileStatus {
                                status: "error".to_string(),
                                timestamp: Some(now),
                                ifreload_ms,
                                frr_reload_ms: 0,
                                added: added_keys.len(),
                                removed: removed_keys.len(),
                                error: Some(err),
                            };
                            self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                            return;
                        }
                    }
                }

                for (_, path, _) in &intf_removals {
                    if let Err(err) = fs::remove_file(path)
                        && err.kind() != io::ErrorKind::NotFound
                    {
                        if let Some(tp) = tmp_frr_path.take() {
                            let _ = fs::remove_file(&tp);
                        }
                        let msg = format!("remove {}: {}", path.display(), err);
                        eprintln!("ERROR: mvrp failed to remove .intf: {}", msg);
                        self.last_reconcile = ReconcileStatus {
                            status: "error".to_string(),
                            timestamp: Some(now),
                            ifreload_ms,
                            frr_reload_ms: 0,
                            added: added_keys.len(),
                            removed: removed_keys.len(),
                            error: Some(msg),
                        };
                        self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                        return;
                    }
                }
            }
        }

        // Enforce Step D: write/remove FRR fragments, promote `frr.conf`, run `frr-reload.py --reload`.
        let mut frr_reload_ms = 0u64;
        if frr_changed {
            for (_, path, content) in &frr_writes {
                if let Err(err) = write_file_atomic(path, content, FRR_FILE_MODE, frr_owner) {
                    if let Some(tp) = tmp_frr_path.take() {
                        let _ = fs::remove_file(&tp);
                    }
                    eprintln!("ERROR: mvrp failed to write FRR fragment {}: {}", path.display(), err);
                    self.last_reconcile = ReconcileStatus {
                        status: "error".to_string(),
                        timestamp: Some(now),
                        ifreload_ms,
                        frr_reload_ms: 0,
                        added: added_keys.len(),
                        removed: removed_keys.len(),
                        error: Some(err),
                    };
                    self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                    return;
                }
            }
            for (_, path) in &frr_removals {
                if let Err(err) = fs::remove_file(path)
                    && err.kind() != io::ErrorKind::NotFound
                {
                    if let Some(tp) = tmp_frr_path.take() {
                        let _ = fs::remove_file(&tp);
                    }
                    let msg = format!("remove {}: {}", path.display(), err);
                    eprintln!("ERROR: mvrp failed to remove FRR fragment: {}", msg);
                    self.last_reconcile = ReconcileStatus {
                        status: "error".to_string(),
                        timestamp: Some(now),
                        ifreload_ms,
                        frr_reload_ms: 0,
                        added: added_keys.len(),
                        removed: removed_keys.len(),
                        error: Some(msg),
                    };
                    self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                    return;
                }
            }
            if let Some(tp) = tmp_frr_path.take() {
                if let Err(err) = fs::rename(&tp, &global.frr_out) {
                    let _ = fs::remove_file(&tp);
                    let msg = format!(
                        "rename {} -> {}: {}",
                        tp.display(),
                        global.frr_out.display(),
                        err
                    );
                    eprintln!("ERROR: mvrp failed to promote frr.conf: {}", msg);
                    self.last_reconcile = ReconcileStatus {
                        status: "error".to_string(),
                        timestamp: Some(now),
                        ifreload_ms,
                        frr_reload_ms: 0,
                        added: added_keys.len(),
                        removed: removed_keys.len(),
                        error: Some(msg),
                    };
                    self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                    return;
                }
                match runner.run_frr_reload(&global.frr_out) {
                    Ok(ms) => frr_reload_ms = ms,
                    Err(err) => {
                        eprintln!("ERROR: mvrp frr-reload.py --reload failed: {}", err);
                        self.last_reconcile = ReconcileStatus {
                            status: "error".to_string(),
                            timestamp: Some(now),
                            ifreload_ms,
                            frr_reload_ms,
                            added: added_keys.len(),
                            removed: removed_keys.len(),
                            error: Some(err),
                        };
                        self.schedule_reconcile(now + ERROR_RETRY_BACKOFF);
                        return;
                    }
                }
            }
        }

        eprintln!(
            "INFO: mvrp reconcile ok add=[{}] remove=[{}] ifreload_ms={} frr_reload_ms={}",
            added_keys.iter().cloned().collect::<Vec<_>>().join(","),
            removed_keys.iter().cloned().collect::<Vec<_>>().join(","),
            ifreload_ms,
            frr_reload_ms
        );
        self.last_reconcile = ReconcileStatus {
            status: "ok".to_string(),
            timestamp: Some(now),
            ifreload_ms,
            frr_reload_ms,
            added: added_keys.len(),
            removed: removed_keys.len(),
            error: None,
        };
    }

    fn format_status(&self, now: Instant) -> String {
        let mut active = 0usize;
        let mut leaving = 0usize;
        let mut adopted = 0usize;
        for entry in self.entries.values() {
            match entry.state {
                EntryState::Active => active += 1,
                EntryState::Leaving => leaving += 1,
                EntryState::Adopted => adopted += 1,
            }
        }

        let mut out = format!(
            "lypy-mvrpd mode={} frames_rx={} rules={} entries={} (active={} leaving={} adopted={}) static_guarded={}",
            self.config.global.mode.as_str(),
            self.frames_rx,
            self.config.rules.len(),
            self.entries.len(),
            active,
            leaving,
            adopted,
            self.static_vlans.len()
        );
        if self.dropped_untracked > 0 {
            out.push_str(&format!(" dropped_untracked={}", self.dropped_untracked));
        }
        out.push('\n');

        for rule in self.config.rules.values() {
            out.push_str(&format!(
                "rule name={} ports={} vlans={} exclude={} vrf={} pg={}",
                rule.name,
                rule.format_ports(),
                rule.vlans.format_compact(),
                rule.exclude_vlans.format_compact(),
                rule.vrf,
                rule.bgp_peer_group
            ));
            if let Some(mtu) = rule.mtu {
                out.push_str(&format!(" mtu={}", mtu));
            }
            out.push('\n');
        }

        let age_s = match self.last_reconcile.timestamp {
            Some(ts) => now.saturating_duration_since(ts).as_secs().to_string(),
            None => "none".to_string(),
        };
        out.push_str(&format!(
            "last_reconcile status={} age_s={} ifreload_ms={} frr_reload_ms={} added={} removed={}",
            self.last_reconcile.status,
            age_s,
            self.last_reconcile.ifreload_ms,
            self.last_reconcile.frr_reload_ms,
            self.last_reconcile.added,
            self.last_reconcile.removed
        ));
        if let Some(ref err) = self.last_reconcile.error {
            out.push_str(&format!(" err={}", err));
        }
        out.push('\n');

        for ((port, vid), entry) in &self.entries {
            let last_seen_age = now.saturating_duration_since(entry.last_seen).as_secs();
            let owner_tag = if self.static_vlans.contains(&(port.clone(), *vid)) {
                "static"
            } else if let Some(rule) = self.config.matching_rule(port, *vid) {
                rule.name.as_str()
            } else {
                "unmatched"
            };
            out.push_str(&format!(
                "entry port={} vid={} state={} last_seen_age_s={}",
                port,
                vid,
                entry.state.as_str(),
                last_seen_age
            ));
            if let Some(dl) = entry.leave_deadline {
                let rem = dl.saturating_duration_since(now).as_secs();
                out.push_str(&format!(" leave_in_s={}", rem));
            }
            if let Some(dl) = entry.adopted_until {
                let rem = dl.saturating_duration_since(now).as_secs();
                out.push_str(&format!(" grace_left_s={}", rem));
            }
            out.push_str(&format!(" rule={}\n", owner_tag));
        }
        out
    }
}

fn rollback_intf_writes(applied_writes: &[(&PathBuf, &Option<String>)]) {
    for (path, old_body) in applied_writes {
        match old_body {
            Some(content) => {
                let _ = write_file_atomic(path, content, INTF_FILE_MODE, None);
            }
            None => {
                let _ = fs::remove_file(path);
            }
        }
    }
}

fn bind_status_socket(path: &Path) -> Result<UnixListener, String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    }
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let listener =
        UnixListener::bind(path).map_err(|e| format!("bind {}: {}", path.display(), e))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("nonblocking {}: {}", path.display(), e))?;
    Ok(listener)
}

fn drain_status_clients(listener: &UnixListener, daemon: &MvrpDaemon) {
    for _ in 0..MAX_STATUS_ACCEPTS_PER_POLL {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_write_timeout(Some(STATUS_CONNECT_TIMEOUT));
                let payload = daemon.format_status(Instant::now());
                let _ = stream.write_all(payload.as_bytes());
                let _ = stream.flush();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn query_status_socket(path: &Path) -> Result<String, String> {
    let mut stream =
        UnixStream::connect(path).map_err(|e| format!("connect {}: {}", path.display(), e))?;
    let _ = stream.set_read_timeout(Some(STATUS_CONNECT_TIMEOUT));
    let mut out = String::new();
    stream
        .read_to_string(&mut out)
        .map_err(|e| format!("read {}: {}", path.display(), e))?;
    Ok(out)
}

#[cfg(target_os = "linux")]
mod sys {
    use super::*;
    use std::ffi::CStr;
    use std::os::fd::AsRawFd;
    use std::os::raw::{c_char, c_int, c_short, c_uint, c_ulong};
    use std::sync::atomic::AtomicBool;

    const SIGHUP: c_int = 1;
    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;
    const POLLIN: c_short = 0x0001;

    static GOT_HUP: AtomicBool = AtomicBool::new(false);
    static GOT_TERM: AtomicBool = AtomicBool::new(false);

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }

    #[repr(C)]
    struct Passwd {
        pw_name: *mut c_char,
        pw_passwd: *mut c_char,
        pw_uid: u32,
        pw_gid: u32,
    }

    #[repr(C)]
    struct Group {
        gr_name: *mut c_char,
        gr_passwd: *mut c_char,
        gr_gid: u32,
    }

    unsafe extern "C" {
        fn signal(signum: c_int, handler: extern "C" fn(c_int)) -> usize;
        fn siginterrupt(sig: c_int, flag: c_int) -> c_int;
        fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
        fn geteuid() -> c_uint;
        fn fchown(fd: c_int, owner: c_uint, group: c_uint) -> c_int;
        fn getpwnam(name: *const c_char) -> *mut Passwd;
        fn getgrnam(name: *const c_char) -> *mut Group;
    }

    extern "C" fn handle_hup(_sig: c_int) {
        GOT_HUP.store(true, Ordering::Release);
    }

    extern "C" fn handle_term(_sig: c_int) {
        GOT_TERM.store(true, Ordering::Release);
    }

    pub fn install_signal_handlers() {
        unsafe {
            signal(SIGHUP, handle_hup);
            siginterrupt(SIGHUP, 1);
            signal(SIGINT, handle_term);
            siginterrupt(SIGINT, 1);
            signal(SIGTERM, handle_term);
            siginterrupt(SIGTERM, 1);
        }
    }

    pub fn take_sighup() -> bool {
        GOT_HUP.swap(false, Ordering::AcqRel)
    }

    pub fn got_sigterm() -> bool {
        GOT_TERM.load(Ordering::Acquire)
    }

    pub fn poll_two(fd0: c_int, fd1: c_int, timeout: Duration) -> (bool, bool) {
        let mut fds = [
            PollFd {
                fd: fd0,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: fd1,
                events: POLLIN,
                revents: 0,
            },
        ];
        let ms = timeout.as_millis().min(i32::MAX as u128) as c_int;
        let rc = unsafe { poll(fds.as_mut_ptr(), 2, ms) };
        if rc <= 0 {
            return (false, false);
        }
        (fds[0].revents & POLLIN != 0, fds[1].revents & POLLIN != 0)
    }

    pub fn is_root() -> bool {
        unsafe { geteuid() == 0 }
    }

    pub fn fchown_file(file: &File, uid: u32, gid: u32) -> io::Result<()> {
        let rc = unsafe { fchown(file.as_raw_fd(), uid, gid) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn lookup_frr_uid_gid() -> Option<(u32, u32)> {
        let pw_name = CString::new("frr").ok()?;
        let gr_name = CString::new("frr").ok()?;
        unsafe {
            let pw = getpwnam(pw_name.as_ptr());
            let gr = getgrnam(gr_name.as_ptr());
            if !pw.is_null() && !gr.is_null() {
                let _ = CStr::from_ptr((*pw).pw_name);
                return Some(((*pw).pw_uid, (*gr).gr_gid));
            }
            if !pw.is_null() {
                return Some(((*pw).pw_uid, (*pw).pw_gid));
            }
        }
        None
    }
}

#[cfg(not(target_os = "linux"))]
mod sys {
    use super::*;
    use std::os::raw::c_int;

    pub fn install_signal_handlers() {}
    pub fn take_sighup() -> bool {
        false
    }
    pub fn got_sigterm() -> bool {
        false
    }
    pub fn poll_two(_fd0: c_int, _fd1: c_int, timeout: Duration) -> (bool, bool) {
        std::thread::sleep(timeout);
        (false, false)
    }
    pub fn is_root() -> bool {
        false
    }
    pub fn fchown_file(_file: &File, _uid: u32, _gid: u32) -> io::Result<()> {
        Ok(())
    }
    pub fn lookup_frr_uid_gid() -> Option<(u32, u32)> {
        None
    }
}

fn run_daemon(config_dir: PathBuf, status_sock: PathBuf) -> Result<(), String> {
    use std::os::fd::AsRawFd;

    let mut daemon = MvrpDaemon::new(config_dir, Instant::now())?;
    let mvrp_fd = lypy_switchd::mvrp::open_mvrp_packet_socket()
        .map_err(|e| format!("open AF_PACKET ETH_P_MVRP socket: {}", e))?;
    let status_listener = bind_status_socket(&status_sock)?;
    let runner = SystemCommandRunner;
    sys::install_signal_handlers();

    while !sys::got_sigterm() {
        if sys::take_sighup() {
            daemon.handle_sighup(Instant::now());
        }
        daemon.tick(Instant::now(), &runner);
        let timeout = daemon.next_wakeup_timeout(Instant::now());
        let (mvrp_ready, status_ready) =
            sys::poll_two(mvrp_fd.as_raw_fd(), status_listener.as_raw_fd(), timeout);
        if mvrp_ready {
            lypy_switchd::mvrp::drain_mvrp_socket_with(
                mvrp_fd.as_raw_fd(),
                MAX_MVRP_FRAMES_PER_POLL,
                |_ifindex, ifname, frame| {
                    daemon.record_frame(ifname, frame, Instant::now());
                },
            );
        }
        if status_ready {
            drain_status_clients(&status_listener, &daemon);
        }
    }

    let _ = fs::remove_file(&status_sock);
    eprintln!("INFO: lypy-mvrpd exiting cleanly");
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = match parse_cli(&args) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            process::exit(2);
        }
    };

    match mode {
        CliMode::Help => print_usage(),
        CliMode::Status { status_sock } => match query_status_socket(&status_sock) {
            Ok(text) => print!("{}", text),
            Err(e) => {
                eprintln!("ERROR: {}", e);
                process::exit(1);
            }
        },
        CliMode::AssembleFrr { config_dir } => {
            let res = load_config_dir(&config_dir).and_then(|cfg| assemble_frr_to_disk(&cfg.global));
            match res {
                Ok(count) => eprintln!("INFO: assembled frr.conf from {} fragment(s)", count),
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    process::exit(1);
                }
            }
        }
        CliMode::Daemon {
            config_dir,
            status_sock,
        } => {
            if let Err(e) = run_daemon(config_dir, status_sock) {
                eprintln!("ERROR: {}", e);
                process::exit(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "lypy-mvrpd-test-{}-{}-{}",
                label,
                process::id(),
                seq
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn join(&self, rel: &str) -> PathBuf {
            self.path.join(rel)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Default)]
    struct MockRunner {
        calls: RefCell<Vec<String>>,
        netdevs: BTreeSet<String>,
        intf_dir: Option<PathBuf>,
        ifdown_saw_intf: RefCell<Vec<(String, bool)>>,
        fail_ifquery: bool,
        fail_ifup: bool,
        fail_ifdown: bool,
        fail_frr_test: bool,
        fail_frr_reload: bool,
    }

    impl CommandRunner for MockRunner {
        fn netdev_exists(&self, ifname: &str) -> bool {
            self.netdevs.contains(ifname)
        }

        fn run_ifquery(&self, ifnames: &[String]) -> Result<(), String> {
            self.calls
                .borrow_mut()
                .push(format!("ifquery {}", ifnames.join(" ")));
            if self.fail_ifquery {
                Err("ifquery mock failure".to_string())
            } else {
                Ok(())
            }
        }

        fn run_ifup(&self, ifnames: &[String]) -> Result<u64, String> {
            self.calls
                .borrow_mut()
                .push(format!("ifup {}", ifnames.join(" ")));
            if self.fail_ifup {
                Err("ifup mock failure".to_string())
            } else {
                Ok(12)
            }
        }

        fn run_ifdown(&self, ifnames: &[String]) -> Result<u64, String> {
            self.calls
                .borrow_mut()
                .push(format!("ifdown {}", ifnames.join(" ")));
            if let Some(ref dir) = self.intf_dir {
                for ifname in ifnames {
                    let (port, vid) = split_ifname_vid(ifname).unwrap();
                    let exists = dir.join(intf_filename(&port, vid)).exists();
                    self.ifdown_saw_intf
                        .borrow_mut()
                        .push((ifname.clone(), exists));
                }
            }
            if self.fail_ifdown {
                Err("ifdown mock failure".to_string())
            } else {
                Ok(7)
            }
        }

        fn run_frr_test(&self, _tmp_frr_path: &Path) -> Result<(), String> {
            self.calls.borrow_mut().push("frr-test".to_string());
            if self.fail_frr_test {
                Err("frr-test mock failure".to_string())
            } else {
                Ok(())
            }
        }

        fn run_frr_reload(&self, _frr_out_path: &Path) -> Result<u64, String> {
            self.calls.borrow_mut().push("frr-reload".to_string());
            if self.fail_frr_reload {
                Err("frr-reload mock failure".to_string())
            } else {
                Ok(34)
            }
        }
    }

    fn make_frame(leave_all: bool, events: Vec<(u16, MvrpEvent)>) -> MvrpFrame {
        MvrpFrame {
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            leave_all,
            events,
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| x.to_string()).collect()
    }

    fn write_test_env(td: &TempDir, mode: &str, static_intf: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
        let cfg_dir = td.join("mvrp.conf.d");
        let intf_dir = td.join("interfaces.d");
        let frr_base = td.join("frr.conf.base");
        let frr_mvrp_dir = td.join("frr.mvrp.d");
        let frr_out = td.join("frr.conf");
        let static_path = td.join("interfaces");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&intf_dir).unwrap();
        fs::create_dir_all(&frr_mvrp_dir).unwrap();
        fs::write(&static_path, static_intf).unwrap();
        fs::write(
            &frr_base,
            "router bgp 65536 vrf hs\n neighbor hs-pods peer-group\n# LYPY-MVRP-NEIGHBORS vrf=hs\nexit\n",
        )
        .unwrap();
        let conf = format!(
            "[global]
mode = {mode}
join_debounce_ms = 50
leave_holddown_sec = 45
startup_grace_sec = 60
interfaces_dir = {}
frr_base = {}
frr_mvrp_dir = {}
frr_out = {}
static_interfaces = {}

[rule.hs_pods]
ports = swp30s1, swp30s2, swp30s3
vlans = 30-3599
exclude_vlans = 33, 35, 36
vrf = hs
bgp_peer_group = hs-pods
",
            intf_dir.display(),
            frr_base.display(),
            frr_mvrp_dir.display(),
            frr_out.display(),
            static_path.display()
        );
        fs::write(cfg_dir.join("10-hs.conf"), conf).unwrap();
        (cfg_dir, intf_dir, frr_mvrp_dir, frr_out, static_path)
    }

    #[test]
    fn test_cli_parse_modes_and_errors() {
        assert_eq!(
            parse_cli(&[]).unwrap(),
            CliMode::Daemon {
                config_dir: PathBuf::from(DEFAULT_CONFIG_DIR),
                status_sock: PathBuf::from(DEFAULT_STATUS_SOCK),
            }
        );
        assert_eq!(
            parse_cli(&s(&["--config-dir", "/tmp/c", "--status-sock=/tmp/s.sock"])).unwrap(),
            CliMode::Daemon {
                config_dir: PathBuf::from("/tmp/c"),
                status_sock: PathBuf::from("/tmp/s.sock"),
            }
        );
        assert_eq!(
            parse_cli(&s(&["--status", "--status-sock", "/tmp/q.sock"])).unwrap(),
            CliMode::Status {
                status_sock: PathBuf::from("/tmp/q.sock"),
            }
        );
        assert_eq!(
            parse_cli(&s(&["--assemble-frr", "--config-dir=/tmp/a"])).unwrap(),
            CliMode::AssembleFrr {
                config_dir: PathBuf::from("/tmp/a"),
            }
        );
        assert!(parse_cli(&s(&["--status", "--assemble-frr"])).is_err());
        assert!(parse_cli(&s(&["--bogus"])).is_err());
        assert!(parse_cli(&s(&["--config-dir"])).is_err());
    }

    #[test]
    fn test_vlan_ranges_parse_merge_and_errors() {
        let r = VlanRanges::parse("30-3599, 10, 11, 12, 3600", false).unwrap();
        assert!(r.contains(10));
        assert!(r.contains(12));
        assert!(r.contains(30));
        assert!(r.contains(3600));
        assert!(!r.contains(9));
        assert!(!r.contains(13));
        assert_eq!(r.format_compact(), "10-12,30-3600");
        assert!(VlanRanges::parse("", true).unwrap().is_empty());
        assert!(VlanRanges::parse("", false).is_err());
        assert!(VlanRanges::parse("40-30", false).is_err());
        assert!(VlanRanges::parse("0", false).is_err());
        assert!(VlanRanges::parse("4095", false).is_err());
    }

    #[test]
    fn test_config_dir_lexicographic_override_and_rules() {
        let td = TempDir::new("cfg-order");
        fs::write(
            td.join("10-base.conf"),
            "# comment
[global]
mode = dry-run
join_debounce_ms = 80
[rule.hs]
ports = swp30s1, swp30s2
vlans = 30-3599
exclude_vlans = 33, 35, 36
vrf = hs
bgp_peer_group = hs-pods
",
        )
        .unwrap();
        fs::write(
            td.join("20-override.conf"),
            "[global]
mode = enforce
join_debounce_ms = 50
[rule.hs]
mtu = 1500
",
        )
        .unwrap();
        fs::write(td.join("99-ignore.txt"), "not ini").unwrap();
        let cfg = load_config_dir(&td.path).unwrap();
        assert_eq!(cfg.global.mode, MvrpMode::Enforce);
        assert_eq!(cfg.global.join_debounce_ms, 50);
        assert_eq!(cfg.loaded_files.len(), 2);
        let rule = cfg.matching_rule("swp30s1", 30).unwrap();
        assert_eq!(rule.vrf, "hs");
        assert_eq!(rule.mtu, Some(1500));
        assert!(cfg.matching_rule("swp30s1", 33).is_none());
        assert!(cfg.matching_rule("swp30s1", 35).is_none());
        assert!(cfg.matching_rule("swp30s1", 36).is_none());
        assert!(cfg.matching_rule("swp30s3", 30).is_none());
    }

    #[test]
    fn test_static_interfaces_guard_ignores_comments_and_non_vlan() {
        let text = "
# auto swp30s1.99
auto lo swp30s1 swp30s1.10 swp30s2.30
iface swp30s1 inet manual
iface swp30s3.31 inet
    vrf hs
allow-hotplug swp30s2.32
source /etc/network/interfaces.d/*.intf
";
        let parsed = parse_static_interfaces_content(text);
        assert!(parsed.contains(&("swp30s1".to_string(), 10)));
        assert!(parsed.contains(&("swp30s2".to_string(), 30)));
        assert!(parsed.contains(&("swp30s3".to_string(), 31)));
        assert!(parsed.contains(&("swp30s2".to_string(), 32)));
        assert!(!parsed.contains(&("swp30s1".to_string(), 99)));
        assert_eq!(parsed.len(), 4);
    }

    #[test]
    fn test_render_intf_and_frr_fragment_format() {
        let rule = MvrpRule {
            name: "hs_pods".to_string(),
            ports: BTreeSet::from(["swp30s1".to_string()]),
            vlans: VlanRanges::parse("30-3599", false).unwrap(),
            exclude_vlans: VlanRanges::default(),
            vrf: "hs".to_string(),
            bgp_peer_group: "hs-pods".to_string(),
            mtu: None,
        };
        assert_eq!(
            render_intf_content("swp30s1", 30, &rule),
            "auto swp30s1.30\niface swp30s1.30 inet\n    vrf hs\n"
        );
        assert_eq!(
            render_frr_fragment_content("swp30s1", 30, &rule),
            "# vrf=hs\n neighbor swp30s1.30 interface peer-group hs-pods\n"
        );
        let mut rule_mtu = rule.clone();
        rule_mtu.mtu = Some(9000);
        assert_eq!(
            render_intf_content("swp30s1", 30, &rule_mtu),
            "auto swp30s1.30\niface swp30s1.30 inet\n    vrf hs\n    mtu 9000\n"
        );
    }

    #[test]
    fn test_assemble_frr_sorted_markers_and_missing_marker_error() {
        let base = "router bgp 65536 vrf hs\n# LYPY-MVRP-NEIGHBORS vrf=hs\nexit\n";
        let mut frags = BTreeMap::new();
        frags.insert(
            "swp30s2-30.conf".to_string(),
            "# vrf=hs\n neighbor swp30s2.30 interface peer-group hs-pods\n".to_string(),
        );
        frags.insert(
            "swp30s1-100.conf".to_string(),
            "# vrf=hs\n neighbor swp30s1.100 interface peer-group hs-pods\n".to_string(),
        );
        frags.insert(
            "swp30s1-30.conf".to_string(),
            "# vrf=hs\n neighbor swp30s1.30 interface peer-group hs-pods\n".to_string(),
        );
        let assembled = assemble_frr_from_fragments(Path::new("base"), base, &frags).unwrap();
        assert_eq!(
            assembled,
            "router bgp 65536 vrf hs
 neighbor swp30s1.30 interface peer-group hs-pods
 neighbor swp30s1.100 interface peer-group hs-pods
 neighbor swp30s2.30 interface peer-group hs-pods
exit
"
        );

        let mut bad = BTreeMap::new();
        bad.insert(
            "swp30s1-40.conf".to_string(),
            "# vrf=other\n neighbor swp30s1.40 interface peer-group pg\n".to_string(),
        );
        assert!(assemble_frr_from_fragments(Path::new("base"), base, &bad).is_err());
    }

    #[test]
    fn test_assemble_frr_to_disk_atomic_and_mode() {
        let td = TempDir::new("assemble-disk");
        let (cfg_dir, _, frr_mvrp_dir, frr_out, _) = write_test_env(&td, "dry-run", "");
        fs::write(
            frr_mvrp_dir.join("swp30s1-30.conf"),
            "# vrf=hs\n neighbor swp30s1.30 interface peer-group hs-pods\n",
        )
        .unwrap();
        let cfg = load_config_dir(&cfg_dir).unwrap();
        assert_eq!(assemble_frr_to_disk(&cfg.global).unwrap(), 1);
        let content = fs::read_to_string(&frr_out).unwrap();
        assert!(content.contains(" neighbor swp30s1.30 interface peer-group hs-pods\n"));
        let mode = fs::metadata(&frr_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }

    #[test]
    fn test_join_debounce_and_no_silence_expiry_by_default() {
        let td = TempDir::new("debounce");
        let (cfg_dir, ..) = write_test_env(&td, "dry-run", "");
        let t0 = Instant::now();
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame("swp30s1", &make_frame(false, vec![(30, MvrpEvent::New)]), t0);
        assert_eq!(d.next_reconcile, Some(t0 + Duration::from_millis(50)));
        assert!(!d.expire_timers(t0 + Duration::from_secs(3600)));
        assert!(d.entries.contains_key(&("swp30s1".to_string(), 30)));
    }

    #[test]
    fn test_leave_holddown_and_rejoin_clears_deadline() {
        let td = TempDir::new("leave");
        let (cfg_dir, ..) = write_test_env(&td, "dry-run", "");
        let t0 = Instant::now();
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame("swp30s1", &make_frame(false, vec![(30, MvrpEvent::JoinMt)]), t0);
        d.record_frame(
            "swp30s1",
            &make_frame(false, vec![(30, MvrpEvent::Lv)]),
            t0 + Duration::from_secs(1),
        );
        let e = d.entries.get(&("swp30s1".to_string(), 30)).unwrap();
        assert_eq!(e.state, EntryState::Leaving);
        assert_eq!(e.leave_deadline, Some(t0 + Duration::from_secs(46)));

        // Rejoin cancels hold-down immediately.
        d.record_frame(
            "swp30s1",
            &make_frame(false, vec![(30, MvrpEvent::JoinIn)]),
            t0 + Duration::from_secs(10),
        );
        let e = d.entries.get(&("swp30s1".to_string(), 30)).unwrap();
        assert_eq!(e.state, EntryState::Active);
        assert_eq!(e.leave_deadline, None);

        // Leave again and verify expiry at deadline.
        d.record_frame(
            "swp30s1",
            &make_frame(false, vec![(30, MvrpEvent::Lv)]),
            t0 + Duration::from_secs(15),
        );
        assert!(!d.expire_timers(t0 + Duration::from_secs(59)));
        assert!(d.expire_timers(t0 + Duration::from_secs(60)));
        assert!(!d.entries.contains_key(&("swp30s1".to_string(), 30)));
    }

    #[test]
    fn test_leave_all_respects_redeclared_vids_in_same_frame() {
        let td = TempDir::new("leaveall");
        let (cfg_dir, ..) = write_test_env(&td, "dry-run", "");
        let t0 = Instant::now();
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame(
            "swp30s1",
            &make_frame(false, vec![(30, MvrpEvent::JoinIn), (31, MvrpEvent::JoinIn)]),
            t0,
        );
        d.record_frame(
            "swp30s2",
            &make_frame(false, vec![(30, MvrpEvent::JoinIn)]),
            t0,
        );
        // LeaveAll on swp30s1 re-declaring VID 30 only.
        d.record_frame(
            "swp30s1",
            &make_frame(true, vec![(30, MvrpEvent::JoinIn)]),
            t0 + Duration::from_secs(2),
        );
        assert_eq!(
            d.entries.get(&("swp30s1".to_string(), 30)).unwrap().state,
            EntryState::Active
        );
        assert_eq!(
            d.entries.get(&("swp30s1".to_string(), 31)).unwrap().state,
            EntryState::Leaving
        );
        assert_eq!(
            d.entries.get(&("swp30s2".to_string(), 30)).unwrap().state,
            EntryState::Active
        );
    }

    #[test]
    fn test_silence_timeout_when_explicitly_enabled() {
        let td = TempDir::new("silence");
        let (cfg_dir, ..) = write_test_env(&td, "dry-run", "");
        fs::write(
            cfg_dir.join("20-silence.conf"),
            "[global]\nsilence_timeout_sec = 30\n",
        )
        .unwrap();
        let t0 = Instant::now();
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame("swp30s1", &make_frame(false, vec![(30, MvrpEvent::New)]), t0);
        assert!(!d.expire_timers(t0 + Duration::from_secs(29)));
        assert!(d.expire_timers(t0 + Duration::from_secs(30)));
        assert!(d.entries.is_empty());
    }

    #[test]
    fn test_startup_adoption_grace_protects_and_expires() {
        let td = TempDir::new("adopt");
        let (cfg_dir, intf_dir, ..) = write_test_env(&td, "enforce", "auto swp30s1.10\n");
        fs::write(
            intf_dir.join("mvrp-swp30s1-30.intf"),
            "auto swp30s1.30\niface swp30s1.30 inet\n    vrf hs\n",
        )
        .unwrap();
        fs::write(
            intf_dir.join("mvrp-swp30s1-10.intf"),
            "auto swp30s1.10\niface swp30s1.10 inet\n    vrf hs\n",
        )
        .unwrap();
        let t0 = Instant::now();
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        assert!(d.entries.contains_key(&("swp30s1".to_string(), 30)));
        assert!(!d.entries.contains_key(&("swp30s1".to_string(), 10)));
        assert_eq!(
            d.entries.get(&("swp30s1".to_string(), 30)).unwrap().state,
            EntryState::Adopted
        );
        assert!(!d.expire_timers(t0 + Duration::from_secs(59)));
        assert!(d.expire_timers(t0 + Duration::from_secs(60)));
        assert!(!d.entries.contains_key(&("swp30s1".to_string(), 30)));
    }

    #[test]
    fn test_sighup_reload_preserves_declarations_and_switches_mode() {
        let td = TempDir::new("sighup");
        let (cfg_dir, intf_dir, frr_mvrp_dir, frr_out, static_path) =
            write_test_env(&td, "dry-run", "auto swp30s1.30\n");
        let t0 = Instant::now();
        let runner = MockRunner::default();
        let mut d = MvrpDaemon::new(cfg_dir.clone(), t0).unwrap();
        d.record_frame("swp30s1", &make_frame(false, vec![(30, MvrpEvent::New)]), t0);
        d.tick(t0 + Duration::from_millis(60), &runner);
        assert!(runner.calls.borrow().is_empty());
        assert!(!intf_dir.join("mvrp-swp30s1-30.intf").exists());

        // Cutover: flip to enforce and drop static stanza, then SIGHUP.
        fs::write(&static_path, "").unwrap();
        fs::write(cfg_dir.join("20-enforce.conf"), "[global]\nmode = enforce\n").unwrap();
        d.handle_sighup(t0 + Duration::from_secs(1));
        assert!(d.entries.contains_key(&("swp30s1".to_string(), 30)));
        d.tick(t0 + Duration::from_secs(1), &runner);
        assert!(intf_dir.join("mvrp-swp30s1-30.intf").exists());
        assert!(frr_mvrp_dir.join("swp30s1-30.conf").exists());
        assert!(frr_out.exists());
        assert_eq!(
            *runner.calls.borrow(),
            vec!["frr-test", "ifquery swp30s1.30", "ifup swp30s1.30", "frr-reload"]
        );
    }

    #[test]
    fn test_enforce_reconcile_writes_validates_applies_and_skips_static() {
        let td = TempDir::new("enforce");
        let (cfg_dir, intf_dir, frr_mvrp_dir, frr_out, _) =
            write_test_env(&td, "enforce", "auto swp30s1.30\n");
        let t0 = Instant::now();
        let runner = MockRunner::default();
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame(
            "swp30s1",
            &make_frame(
                false,
                vec![(30, MvrpEvent::New), (31, MvrpEvent::New), (33, MvrpEvent::New)],
            ),
            t0,
        );
        d.tick(t0 + Duration::from_millis(60), &runner);
        // 30 is static (guarded), 33 is excluded, only 31 is emitted.
        assert!(!intf_dir.join("mvrp-swp30s1-30.intf").exists());
        assert!(!intf_dir.join("mvrp-swp30s1-33.intf").exists());
        assert_eq!(
            fs::read_to_string(intf_dir.join("mvrp-swp30s1-31.intf")).unwrap(),
            "auto swp30s1.31\niface swp30s1.31 inet\n    vrf hs\n"
        );
        assert_eq!(
            fs::read_to_string(frr_mvrp_dir.join("swp30s1-31.conf")).unwrap(),
            "# vrf=hs\n neighbor swp30s1.31 interface peer-group hs-pods\n"
        );
        let frr_text = fs::read_to_string(&frr_out).unwrap();
        assert!(frr_text.contains(" neighbor swp30s1.31 interface peer-group hs-pods\n"));
        assert_eq!(
            *runner.calls.borrow(),
            vec!["frr-test", "ifquery swp30s1.31", "ifup swp30s1.31", "frr-reload"]
        );
        assert_eq!(d.last_reconcile.status, "ok");
        assert_eq!(d.last_reconcile.ifreload_ms, 12);
        assert_eq!(d.last_reconcile.frr_reload_ms, 34);
    }

    #[test]
    fn test_enforce_reconcile_aborts_on_frr_test_failure() {
        let td = TempDir::new("frr-fail");
        let (cfg_dir, intf_dir, frr_mvrp_dir, frr_out, _) = write_test_env(&td, "enforce", "");
        let t0 = Instant::now();
        let runner = MockRunner {
            fail_frr_test: true,
            ..Default::default()
        };
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame("swp30s1", &make_frame(false, vec![(31, MvrpEvent::New)]), t0);
        d.tick(t0 + Duration::from_millis(60), &runner);
        assert!(!intf_dir.join("mvrp-swp30s1-31.intf").exists());
        assert!(!frr_mvrp_dir.join("swp30s1-31.conf").exists());
        assert!(!frr_out.exists());
        assert_eq!(d.last_reconcile.status, "error");
        assert_eq!(*runner.calls.borrow(), vec!["frr-test"]);
    }

    #[test]
    fn test_enforce_reconcile_rolls_back_intf_on_ifquery_failure() {
        let td = TempDir::new("ifq-fail");
        let (cfg_dir, intf_dir, frr_mvrp_dir, frr_out, _) = write_test_env(&td, "enforce", "");
        let t0 = Instant::now();
        let runner = MockRunner {
            fail_ifquery: true,
            ..Default::default()
        };
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame("swp30s1", &make_frame(false, vec![(31, MvrpEvent::New)]), t0);
        d.tick(t0 + Duration::from_millis(60), &runner);
        assert!(!intf_dir.join("mvrp-swp30s1-31.intf").exists());
        assert!(!frr_mvrp_dir.join("swp30s1-31.conf").exists());
        assert!(!frr_out.exists());
        assert_eq!(d.last_reconcile.status, "error");
        assert_eq!(*runner.calls.borrow(), vec!["frr-test", "ifquery swp30s1.31"]);
    }

    #[test]
    fn test_enforce_reconcile_removal_runs_ifdown_before_unlink() {
        let td = TempDir::new("rm-order");
        let (cfg_dir, intf_dir, frr_mvrp_dir, frr_out, _) = write_test_env(&td, "enforce", "");
        let intf30 = intf_dir.join("mvrp-swp30s1-30.intf");
        let intf32 = intf_dir.join("mvrp-swp30s2-32.intf");
        fs::write(&intf30, "auto swp30s1.30\niface swp30s1.30 inet\n    vrf hs\n").unwrap();
        fs::write(&intf32, "auto swp30s2.32\niface swp30s2.32 inet\n    vrf hs\n").unwrap();

        let t0 = Instant::now();
        let mut netdevs = BTreeSet::new();
        netdevs.insert("swp30s1.30".to_string()); // swp30s2.32 already gone from kernel
        let runner = MockRunner {
            netdevs,
            intf_dir: Some(intf_dir.clone()),
            ..Default::default()
        };
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        // Expire startup adoption grace so both stale .intf files are removed.
        d.tick(t0 + Duration::from_secs(61), &runner);

        assert_eq!(
            *runner.calls.borrow(),
            vec!["frr-test", "ifdown swp30s1.30", "frr-reload"]
        );
        assert_eq!(
            *runner.ifdown_saw_intf.borrow(),
            vec![("swp30s1.30".to_string(), true)]
        );
        assert!(!intf30.exists());
        assert!(!intf32.exists());
        assert!(!frr_mvrp_dir.join("swp30s1-30.conf").exists());
        assert!(frr_out.exists());
        assert_eq!(d.last_reconcile.status, "ok");
        assert_eq!(d.last_reconcile.ifreload_ms, 7);
        assert_eq!(d.last_reconcile.frr_reload_ms, 34);
    }

    #[test]
    fn test_enforce_reconcile_add_and_remove_orders_add_before_ifdown() {
        let td = TempDir::new("add-rm-order");
        let (cfg_dir, intf_dir, ..) = write_test_env(&td, "enforce", "");
        let intf30 = intf_dir.join("mvrp-swp30s1-30.intf");
        let intf31 = intf_dir.join("mvrp-swp30s1-31.intf");
        fs::write(&intf30, "auto swp30s1.30\niface swp30s1.30 inet\n    vrf hs\n").unwrap();

        let t0 = Instant::now();
        let mut netdevs = BTreeSet::new();
        netdevs.insert("swp30s1.30".to_string());
        let runner = MockRunner {
            netdevs,
            intf_dir: Some(intf_dir.clone()),
            ..Default::default()
        };
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame("swp30s1", &make_frame(false, vec![(31, MvrpEvent::New)]), t0 + Duration::from_secs(60));
        d.tick(t0 + Duration::from_secs(61), &runner);

        assert_eq!(
            *runner.calls.borrow(),
            vec![
                "frr-test",
                "ifquery swp30s1.31",
                "ifup swp30s1.31",
                "ifdown swp30s1.30",
                "frr-reload"
            ]
        );
        assert_eq!(
            *runner.ifdown_saw_intf.borrow(),
            vec![("swp30s1.30".to_string(), true)]
        );
        assert!(!intf30.exists());
        assert!(intf31.exists());
        assert_eq!(d.last_reconcile.status, "ok");
        assert_eq!(d.last_reconcile.ifreload_ms, 19);
    }

    #[test]
    fn test_enforce_reconcile_ifquery_failure_preserves_pending_removal() {
        let td = TempDir::new("ifq-fail-rm");
        let (cfg_dir, intf_dir, ..) = write_test_env(&td, "enforce", "");
        let intf30 = intf_dir.join("mvrp-swp30s1-30.intf");
        let intf31 = intf_dir.join("mvrp-swp30s1-31.intf");
        fs::write(&intf30, "auto swp30s1.30\niface swp30s1.30 inet\n    vrf hs\n").unwrap();

        let t0 = Instant::now();
        let mut netdevs = BTreeSet::new();
        netdevs.insert("swp30s1.30".to_string());
        let runner = MockRunner {
            netdevs,
            intf_dir: Some(intf_dir.clone()),
            fail_ifquery: true,
            ..Default::default()
        };
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame("swp30s1", &make_frame(false, vec![(31, MvrpEvent::New)]), t0 + Duration::from_secs(60));
        d.tick(t0 + Duration::from_secs(61), &runner);

        assert_eq!(*runner.calls.borrow(), vec!["frr-test", "ifquery swp30s1.31"]);
        assert!(intf30.exists());
        assert!(!intf31.exists());
        assert_eq!(d.last_reconcile.status, "error");
    }

    #[test]
    fn test_enforce_reconcile_ifdown_failure_keeps_intf() {
        let td = TempDir::new("ifd-fail");
        let (cfg_dir, intf_dir, ..) = write_test_env(&td, "enforce", "");
        let intf30 = intf_dir.join("mvrp-swp30s1-30.intf");
        fs::write(&intf30, "auto swp30s1.30\niface swp30s1.30 inet\n    vrf hs\n").unwrap();

        let t0 = Instant::now();
        let mut netdevs = BTreeSet::new();
        netdevs.insert("swp30s1.30".to_string());
        let runner = MockRunner {
            netdevs,
            intf_dir: Some(intf_dir.clone()),
            fail_ifdown: true,
            ..Default::default()
        };
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.tick(t0 + Duration::from_secs(61), &runner);

        assert_eq!(*runner.calls.borrow(), vec!["frr-test", "ifdown swp30s1.30"]);
        assert_eq!(
            *runner.ifdown_saw_intf.borrow(),
            vec![("swp30s1.30".to_string(), true)]
        );
        assert!(intf30.exists());
        assert_eq!(d.last_reconcile.status, "error");
    }

    #[test]
    fn test_dry_run_never_mutates_files_or_runs_commands() {
        let td = TempDir::new("dry-run");
        let (cfg_dir, intf_dir, frr_mvrp_dir, frr_out, _) = write_test_env(&td, "dry-run", "");
        let t0 = Instant::now();
        let runner = MockRunner::default();
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame("swp30s1", &make_frame(false, vec![(31, MvrpEvent::New)]), t0);
        d.tick(t0 + Duration::from_millis(60), &runner);
        assert!(!intf_dir.join("mvrp-swp30s1-31.intf").exists());
        assert!(!frr_mvrp_dir.join("swp30s1-31.conf").exists());
        assert!(!frr_out.exists());
        assert!(runner.calls.borrow().is_empty());
        assert_eq!(d.last_reconcile.status, "dry-run");
    }

    #[test]
    fn test_status_socket_roundtrip_and_format() {
        let td = TempDir::new("status-sock");
        let (cfg_dir, ..) = write_test_env(&td, "dry-run", "auto swp30s1.10\n");
        let sock_path = td.join("status.sock");
        let listener = bind_status_socket(&sock_path).unwrap();
        let t0 = Instant::now();
        let mut d = MvrpDaemon::new(cfg_dir, t0).unwrap();
        d.record_frame("swp30s1", &make_frame(false, vec![(31, MvrpEvent::New)]), t0);

        let sp = sock_path.clone();
        let client = std::thread::spawn(move || query_status_socket(&sp).unwrap());
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            drain_status_clients(&listener, &d);
            if client.is_finished() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let text = client.join().unwrap();
        assert!(text.contains("lypy-mvrpd mode=dry-run frames_rx=1 rules=1 entries=1"));
        assert!(text.contains("entry port=swp30s1 vid=31 state=active"));
        assert!(text.contains("rule=hs_pods"));
        assert!(text.contains("last_reconcile status=pending"));
    }
}

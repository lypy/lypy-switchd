use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::boards::{
    SwitchBoard, detect_board_from_bcm_params, detect_board_from_config_bcm,
    find_board_from_bcm_params,
};
use crate::types::LogicalPort;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortEntry {
    pub linux_intf: String,
    pub sdk_intf: String,
    pub unit: i32,
    pub is_fabric: bool,
    pub logical_port: LogicalPort,
    pub num_ganged_ports: i32,
    pub is_loopback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatapathCmdKind {
    Modify,
    Port,
    Modreg,
    Echo,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatapathCmd {
    pub line_no: usize,
    pub raw: String,
    pub kind: DatapathCmdKind,
}

#[derive(Debug, Clone)]
pub struct RefConfig {
    pub bcm_params: BTreeMap<String, String>,
    pub porttab: Vec<PortEntry>,
    pub datapath_cmds: Vec<DatapathCmd>,
    pub generated_bcm_text: Option<String>,
    pub port_attrs: BTreeMap<String, PortLinkAttrs>,
}

impl RefConfig {
    pub fn load_from_dir(ref_dir: &Path) -> Result<Self, String> {
        let cfg_dir = ref_dir.join("etc/lypy-switchd");
        let bcm_path = cfg_dir.join("config.bcm");
        let porttab_path = cfg_dir.join("porttab");
        let datapath_path = cfg_dir.join("rc.datapath_0");

        let bcm_text = fs::read_to_string(&bcm_path)
            .map_err(|e| format!("read {}: {}", bcm_path.display(), e))?;
        let devlink_path = ref_dir.join("etc/devlink.conf");
        let intf_path = ref_dir.join("etc/network/interfaces");

        let intf_cfg = if intf_path.exists() {
            parse_interfaces_file_with_root(&intf_path, ref_dir)?
        } else {
            InterfacesPortConfig::default()
        };

        let (bcm_params, porttab, generated_bcm_text) = if devlink_path.exists() {
            let devlink_text = fs::read_to_string(&devlink_path)
                .map_err(|e| format!("read {}: {}", devlink_path.display(), e))?;
            let splits = parse_devlink_conf(&devlink_text)?;
            let devlink = DevlinkConfig::from_parts(splits, intf_cfg.clone());
            let board = detect_board_from_config_bcm(&bcm_text);
            let (generated, porttab) = board.render_bcm_config_and_porttab(&bcm_text, &devlink)?;
            let bcm_params = parse_config_bcm(&generated);
            (bcm_params, porttab, Some(generated))
        } else {
            let bcm_params = parse_config_bcm(&bcm_text);
            let porttab = if porttab_path.exists() {
                let porttab_text = fs::read_to_string(&porttab_path)
                    .map_err(|e| format!("read {}: {}", porttab_path.display(), e))?;
                parse_porttab(&porttab_text)?
            } else {
                derive_porttab_from_config_bcm(&bcm_params)?
            };
            (bcm_params, porttab, None)
        };

        let mut port_attrs = BTreeMap::new();
        for p in &porttab {
            if let Some((cage, sub)) = parse_swp_cage_and_subport(&p.linux_intf)
                && let Some(attrs) = intf_cfg.port_attrs.get(&(cage, sub))
            {
                port_attrs.insert(p.linux_intf.clone(), attrs.clone());
            }
        }

        let datapath_cmds = if datapath_path.exists() {
            let datapath_text = fs::read_to_string(&datapath_path)
                .map_err(|e| format!("read {}: {}", datapath_path.display(), e))?;
            parse_rc_datapath(&datapath_text)
        } else {
            Vec::new()
        };

        Ok(Self {
            bcm_params,
            porttab,
            datapath_cmds,
            generated_bcm_text,
            port_attrs,
        })
    }

    pub fn board(&self) -> &'static dyn SwitchBoard {
        detect_board_from_bcm_params(&self.bcm_params)
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CageSplit {
    Unfanned1x,
    Split2x,
    Split4x,
}

impl std::fmt::Display for CageSplit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CageSplit::Unfanned1x => write!(f, "1x"),
            CageSplit::Split2x => write!(f, "2x"),
            CageSplit::Split4x => write!(f, "4x"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortFec {
    Off,
    BaseR,
    Rs,
    Auto,
}

impl PortFec {
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Ok(Self::Off),
            "baser" | "base-r" | "cl74" => Ok(Self::BaseR),
            "rs" | "cl91" | "cl108" => Ok(Self::Rs),
            "auto" => Ok(Self::Auto),
            other => Err(format!("invalid link-fec '{}' (expected off|baser|rs|auto)", other)),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::BaseR => "baser",
            Self::Rs => "rs",
            Self::Auto => "auto",
        }
    }

    pub const fn ethtool_str(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::BaseR => "BaseR",
            Self::Rs => "RS",
            Self::Auto => "Auto",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubportConfig {
    pub autoneg: bool,
    pub duplex_full: bool,
    pub fec: Option<PortFec>,
    pub pause: Option<(bool, bool)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CageConfig {
    pub cage: u8,
    pub split: CageSplit,
    pub speed_gbps: u32,
    pub autoneg: bool,
    pub duplex_full: bool,
    pub subports: Vec<SubportConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CageDrift {
    pub cage: u8,
    pub running: (CageSplit, u32),
    pub desired: (CageSplit, u32),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortLinkAttrs {
    pub speed_mbps: Option<u32>,
    pub autoneg: Option<bool>,
    pub duplex_full: Option<bool>,
    pub fec: Option<PortFec>,
    pub pause: Option<(bool, bool)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfacesPortConfig {
    pub port_attrs: BTreeMap<(u8, u8), PortLinkAttrs>,
    pub referenced_ports: BTreeSet<(u8, Option<u8>)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DevlinkConfig {
    pub splits: BTreeMap<u8, CageSplit>,
    pub interfaces: InterfacesPortConfig,
}

impl DevlinkConfig {
    pub fn from_parts(
        splits: BTreeMap<u8, CageSplit>,
        interfaces: InterfacesPortConfig,
    ) -> Self {
        Self { splits, interfaces }
    }

    pub fn resolve_cages(&self) -> Result<Vec<CageConfig>, String> {
        resolve_cage_configs(&self.splits, &self.interfaces)
    }
}

pub fn parse_swp_cage_and_subport(ifname: &str) -> Option<(u8, u8)> {
    if ifname.contains('.') {
        return None;
    }
    let rest = ifname.strip_prefix("swp")?;
    let (cage, subport) = if let Some((cage_s, sub_s)) = rest.split_once('s') {
        if cage_s.is_empty()
            || !cage_s.bytes().all(|b| b.is_ascii_digit())
            || sub_s.is_empty()
            || !sub_s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        (cage_s.parse::<u8>().ok()?, sub_s.parse::<u8>().ok()?)
    } else {
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        (rest.parse::<u8>().ok()?, 0u8)
    };
    if !(1..=32).contains(&cage) || subport > 3 {
        return None;
    }
    Some((cage, subport))
}

fn parse_intf_port_token(tok: &str) -> Option<(u8, Option<u8>)> {
    let base = tok.split('.').next().unwrap_or(tok);
    let (cage, subport) = parse_swp_cage_and_subport(base)?;
    let rest = base.strip_prefix("swp")?;
    if rest.contains('s') {
        Some((cage, Some(subport)))
    } else {
        Some((cage, None))
    }
}

pub fn parse_devlink_conf(text: &str) -> Result<BTreeMap<u8, CageSplit>, String> {
    let mut splits = BTreeMap::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() != 5 || tokens[0] != "port" || tokens[1] != "split" || tokens[3] != "count" {
            return Err(format!(
                "devlink.conf line {}: expected 'port split <ifname> count <2|4>', got '{}'",
                idx + 1,
                line
            ));
        }
        let ifname = tokens[2];
        let (cage, subport) = parse_swp_cage_and_subport(ifname).ok_or_else(|| {
            format!(
                "devlink.conf line {}: invalid switch port '{}' (expected swp1..=swp32)",
                idx + 1,
                ifname
            )
        })?;
        let rest = ifname.strip_prefix("swp").unwrap_or("");
        if subport != 0 || rest.contains('s') {
            return Err(format!(
                "devlink.conf line {}: port split requires unfanned cage name, got subport '{}'",
                idx + 1,
                ifname
            ));
        }
        let split = match tokens[4] {
            "2" => CageSplit::Split2x,
            "4" => CageSplit::Split4x,
            other => {
                return Err(format!(
                    "devlink.conf line {}: invalid split count '{}' (expected 2 or 4)",
                    idx + 1,
                    other
                ));
            }
        };
        if splits.insert(cage, split).is_some() {
            return Err(format!(
                "devlink.conf line {}: duplicate split entry for cage {}",
                idx + 1,
                cage
            ));
        }
    }
    Ok(splits)
}

fn infer_sys_root(base_dir: &Path) -> PathBuf {
    for anc in base_dir.ancestors() {
        if anc.ends_with("etc/network") {
            if let Some(root) = anc.parent().and_then(|p| p.parent()) {
                if !root.as_os_str().is_empty() {
                    return root.to_path_buf();
                }
                return PathBuf::from(".");
            }
        }
    }
    PathBuf::from("/")
}

fn check_within_sys_root(resolved: &Path, sys_root: &Path, orig: &str) -> Result<(), String> {
    if sys_root == Path::new("/") {
        return Ok(());
    }
    if let (Ok(canon_root), Ok(canon_target)) = (fs::canonicalize(sys_root), fs::canonicalize(resolved))
        && !canon_target.starts_with(&canon_root)
    {
        return Err(format!(
            "interfaces: include '{}' (resolved to '{}') escapes root '{}'",
            orig,
            canon_target.display(),
            canon_root.display()
        ));
    }
    Ok(())
}

fn resolve_include_path(pattern: &str, base_dir: &Path, sys_root: &Path) -> PathBuf {
    let p = Path::new(pattern);
    if p.is_absolute() {
        if sys_root != Path::new("/") {
            sys_root.join(pattern.trim_start_matches('/'))
        } else {
            p.to_path_buf()
        }
    } else {
        base_dir.join(p)
    }
}

fn simple_glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    if t.first() == Some(&'.') && p.first() != Some(&'.') {
        return false;
    }
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn join_logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut acc = String::new();
    for raw_line in text.lines() {
        let uncommented = raw_line.split('#').next().unwrap_or("");
        let trimmed_end = uncommented.trim_end();
        if let Some(prefix) = trimmed_end.strip_suffix('\\') {
            acc.push_str(prefix);
            acc.push(' ');
        } else {
            acc.push_str(uncommented);
            out.push(std::mem::take(&mut acc));
        }
    }
    if !acc.is_empty() {
        out.push(acc);
    }
    out
}

fn parse_interfaces_recursive(
    text: &str,
    base_dir: &Path,
    sys_root: &Path,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut InterfacesPortConfig,
) -> Result<(), String> {
    let mut current_physical_port: Option<(u8, u8)> = None;

    for line in join_logical_lines(text) {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        match tokens[0] {
            "source" => {
                current_physical_port = None;
                for pat in &tokens[1..] {
                    let resolved = resolve_include_path(pat, base_dir, sys_root);
                    let fname = resolved
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    let is_glob = pat.contains('*')
                        || pat.contains('?')
                        || fname.contains('*')
                        || fname.contains('?');
                    if is_glob {
                        if let Some(parent) = resolved.parent() {
                            if parent.is_dir() {
                                check_within_sys_root(parent, sys_root, pat)?;
                                let mut matched: Vec<PathBuf> = fs::read_dir(parent)
                                    .map_err(|e| format!("read_dir {}: {}", parent.display(), e))?
                                    .flatten()
                                    .map(|e| e.path())
                                    .filter(|p| {
                                        p.is_file()
                                            && p.file_name()
                                                .and_then(|n| n.to_str())
                                                .map(|n| simple_glob_match(fname, n))
                                                .unwrap_or(false)
                                    })
                                    .collect();
                                matched.sort();
                                for inc in matched {
                                    check_within_sys_root(&inc, sys_root, pat)?;
                                    let canon = fs::canonicalize(&inc).unwrap_or_else(|_| inc.clone());
                                    if visited.insert(canon) {
                                        let sub_txt = fs::read_to_string(&inc)
                                            .map_err(|e| format!("read {}: {}", inc.display(), e))?;
                                        let sub_base = inc.parent().unwrap_or(base_dir);
                                        parse_interfaces_recursive(&sub_txt, sub_base, sys_root, visited, out)?;
                                    }
                                }
                            }
                        }
                    } else if resolved.is_file() {
                        check_within_sys_root(&resolved, sys_root, pat)?;
                        let canon = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
                        if visited.insert(canon) {
                            let sub_txt = fs::read_to_string(&resolved)
                                .map_err(|e| format!("read {}: {}", resolved.display(), e))?;
                            let sub_base = resolved.parent().unwrap_or(base_dir);
                            parse_interfaces_recursive(&sub_txt, sub_base, sys_root, visited, out)?;
                        }
                    } else {
                        return Err(format!(
                            "interfaces: source target '{}' (resolved to '{}') does not exist or is not a file",
                            pat,
                            resolved.display()
                        ));
                    }
                }
            }
            "source-directory" => {
                current_physical_port = None;
                for dir_tok in &tokens[1..] {
                    let resolved = resolve_include_path(dir_tok, base_dir, sys_root);
                    if resolved.is_dir() {
                        check_within_sys_root(&resolved, sys_root, dir_tok)?;
                        let mut files: Vec<PathBuf> = fs::read_dir(&resolved)
                            .map_err(|e| format!("read_dir {}: {}", resolved.display(), e))?
                            .flatten()
                            .map(|e| e.path())
                            .filter(|p| {
                                p.is_file()
                                    && p.file_name()
                                        .and_then(|n| n.to_str())
                                        .map(|n| {
                                            !n.starts_with('.')
                                                && !n.ends_with('~')
                                                && !n.ends_with(".bak")
                                                && !n.ends_with(".dpkg-old")
                                                && !n.ends_with(".dpkg-dist")
                                        })
                                        .unwrap_or(false)
                            })
                            .collect();
                        files.sort();
                        for inc in files {
                            check_within_sys_root(&inc, sys_root, dir_tok)?;
                            let canon = fs::canonicalize(&inc).unwrap_or_else(|_| inc.clone());
                            if visited.insert(canon) {
                                let sub_txt = fs::read_to_string(&inc)
                                    .map_err(|e| format!("read {}: {}", inc.display(), e))?;
                                parse_interfaces_recursive(&sub_txt, &resolved, sys_root, visited, out)?;
                            }
                        }
                    }
                }
            }
            "auto" | "allow-hotplug" => {
                current_physical_port = None;
                for tok in &tokens[1..] {
                    if let Some(r) = parse_intf_port_token(tok) {
                        out.referenced_ports.insert(r);
                    }
                }
            }
            kw if kw.starts_with("allow-") => {
                current_physical_port = None;
                for tok in &tokens[1..] {
                    if let Some(r) = parse_intf_port_token(tok) {
                        out.referenced_ports.insert(r);
                    }
                }
            }
            "iface" => {
                current_physical_port = None;
                if tokens.len() >= 2 {
                    let ifname = tokens[1];
                    if let Some(r) = parse_intf_port_token(ifname) {
                        out.referenced_ports.insert(r);
                        if !ifname.contains('.') {
                            current_physical_port = Some((r.0, r.1.unwrap_or(0)));
                        }
                    }
                }
            }
            "mapping" | "rename" => {
                current_physical_port = None;
            }
            "link-speed" => {
                if let Some(key) = current_physical_port {
                    if tokens.len() < 2 {
                        return Err(format!("interfaces: link-speed missing value on cage {}", key.0));
                    }
                    let mbps = tokens[1].parse::<u32>().map_err(|e| {
                        format!("interfaces: invalid link-speed '{}': {}", tokens[1], e)
                    })?;
                    out.port_attrs.entry(key).or_default().speed_mbps = Some(mbps);
                }
            }
            "link-autoneg" => {
                if let Some(key) = current_physical_port {
                    if tokens.len() < 2 {
                        return Err(format!("interfaces: link-autoneg missing value on cage {}", key.0));
                    }
                    let an = match tokens[1].to_ascii_lowercase().as_str() {
                        "on" | "true" | "yes" | "1" => true,
                        "off" | "false" | "no" | "0" => false,
                        _ => return Err(format!("interfaces: invalid link-autoneg '{}'", tokens[1])),
                    };
                    out.port_attrs.entry(key).or_default().autoneg = Some(an);
                }
            }
            "link-duplex" => {
                if let Some(key) = current_physical_port {
                    if tokens.len() < 2 {
                        return Err(format!("interfaces: link-duplex missing value on cage {}", key.0));
                    }
                    let full = match tokens[1].to_ascii_lowercase().as_str() {
                        "full" => true,
                        "half" => false,
                        _ => return Err(format!("interfaces: invalid link-duplex '{}'", tokens[1])),
                    };
                    out.port_attrs.entry(key).or_default().duplex_full = Some(full);
                }
            }
            "link-fec" => {
                if let Some(key) = current_physical_port {
                    if tokens.len() < 2 {
                        return Err(format!("interfaces: link-fec missing value on cage {}", key.0));
                    }
                    let fec = PortFec::parse_str(tokens[1])
                        .map_err(|e| format!("interfaces: {}", e))?;
                    out.port_attrs.entry(key).or_default().fec = Some(fec);
                }
            }
            "link-pause" => {
                if let Some(key) = current_physical_port {
                    if tokens.len() < 2 {
                        return Err(format!("interfaces: link-pause missing value on cage {}", key.0));
                    }
                    let pause = parse_link_pause_tokens(&tokens[1..])
                        .map_err(|e| format!("interfaces: {}", e))?;
                    out.port_attrs.entry(key).or_default().pause = Some(pause);
                }
            }
            "bridge-ports" | "bond-slaves" => {
                for tok in &tokens[1..] {
                    if let Some(r) = parse_intf_port_token(tok) {
                        out.referenced_ports.insert(r);
                    }
                }
            }
            "vlan-raw-device" => {
                if let Some(tok) = tokens.get(1)
                    && let Some(r) = parse_intf_port_token(tok)
                {
                    out.referenced_ports.insert(r);
                }
            }
            _ => {}
        }
    }

    Ok(())
}

fn parse_bool_word(tok: &str) -> Result<bool, String> {
    match tok.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Ok(true),
        "off" | "false" | "no" | "0" => Ok(false),
        other => Err(format!("invalid boolean '{}'", other)),
    }
}

fn parse_link_pause_tokens(args: &[&str]) -> Result<(bool, bool), String> {
    if args.is_empty() {
        return Err("link-pause missing value".to_string());
    }
    if args.len() == 1 {
        return match args[0].to_ascii_lowercase().as_str() {
            "on" | "true" | "yes" | "1" => Ok((true, true)),
            "off" | "false" | "no" | "0" => Ok((false, false)),
            "tx" => Ok((true, false)),
            "rx" => Ok((false, true)),
            other => Err(format!("invalid link-pause '{}' (expected on|off|tx|rx)", other)),
        };
    }
    let mut tx = false;
    let mut rx = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].to_ascii_lowercase().as_str() {
            "tx" => {
                if i + 1 < args.len() && parse_bool_word(args[i + 1]).is_ok() {
                    tx = parse_bool_word(args[i + 1])?;
                    i += 2;
                } else {
                    tx = true;
                    i += 1;
                }
            }
            "rx" => {
                if i + 1 < args.len() && parse_bool_word(args[i + 1]).is_ok() {
                    rx = parse_bool_word(args[i + 1])?;
                    i += 2;
                } else {
                    rx = true;
                    i += 1;
                }
            }
            other => {
                return Err(format!("invalid link-pause token '{}'", other));
            }
        }
    }
    Ok((tx, rx))
}

pub fn parse_interfaces_text_with_base(text: &str, base_dir: &Path) -> Result<InterfacesPortConfig, String> {
    let mut out = InterfacesPortConfig::default();
    let mut visited = BTreeSet::new();
    let sys_root = infer_sys_root(base_dir);
    parse_interfaces_recursive(text, base_dir, &sys_root, &mut visited, &mut out)?;
    Ok(out)
}

pub fn parse_interfaces_file_with_root(
    path: &Path,
    sys_root: &Path,
) -> Result<InterfacesPortConfig, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("read {}: {}", path.display(), e))?;
    let mut out = InterfacesPortConfig::default();
    let mut visited = BTreeSet::new();
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    visited.insert(canon);
    let base_dir = path.parent().unwrap_or_else(|| Path::new("/"));
    parse_interfaces_recursive(&text, base_dir, sys_root, &mut visited, &mut out)?;
    Ok(out)
}

pub fn parse_interfaces_file(path: &Path) -> Result<InterfacesPortConfig, String> {
    let base_dir = path.parent().unwrap_or_else(|| Path::new("/"));
    let sys_root = infer_sys_root(base_dir);
    parse_interfaces_file_with_root(path, &sys_root)
}

pub fn resolve_cage_configs(
    splits: &BTreeMap<u8, CageSplit>,
    intf: &InterfacesPortConfig,
) -> Result<Vec<CageConfig>, String> {
    for &cage in splits.keys() {
        if !(1..=32).contains(&cage) {
            return Err(format!("invalid cage {} in devlink.conf (expected 1..=32)", cage));
        }
    }

    for &(cage, sub_opt) in &intf.referenced_ports {
        let split = splits.get(&cage).copied().unwrap_or(CageSplit::Unfanned1x);
        match (split, sub_opt) {
            (CageSplit::Unfanned1x, Some(s)) => {
                return Err(format!(
                    "interfaces references split port swp{}s{}, but /etc/devlink.conf has cage {} unfanned",
                    cage, s, cage
                ));
            }
            (CageSplit::Split2x | CageSplit::Split4x, None) => {
                return Err(format!(
                    "interfaces references unfanned port swp{}, but /etc/devlink.conf splits cage {} ({})",
                    cage, cage, split
                ));
            }
            (CageSplit::Split2x, Some(s)) if s >= 2 => {
                return Err(format!(
                    "interfaces references swp{}s{}, but cage {} is 2-way split (valid subports 0..=1)",
                    cage, s, cage
                ));
            }
            _ => {}
        }
    }

    let mut out = Vec::with_capacity(32);
    for cage in 1..=32u8 {
        let split = splits.get(&cage).copied().unwrap_or(CageSplit::Unfanned1x);
        let sub_count: u8 = match split {
            CageSplit::Unfanned1x => 1,
            CageSplit::Split2x => 2,
            CageSplit::Split4x => 4,
        };

        let mut explicit_speeds = BTreeSet::new();
        let mut subports = Vec::with_capacity(sub_count as usize);

        for sub in 0..sub_count {
            let attrs = intf.port_attrs.get(&(cage, sub));
            if let Some(attrs) = attrs {
                if let Some(mbps) = attrs.speed_mbps {
                    if mbps == 0 || mbps % 1000 != 0 {
                        return Err(format!(
                            "cage {} subport {}: invalid link-speed {} Mbps",
                            cage, sub, mbps
                        ));
                    }
                    let gbps = mbps / 1000;
                    let valid = match split {
                        CageSplit::Unfanned1x => matches!(gbps, 40 | 100),
                        CageSplit::Split2x => matches!(gbps, 20 | 40 | 50),
                        CageSplit::Split4x => matches!(gbps, 10 | 25),
                    };
                    if !valid {
                        return Err(format!(
                            "cage {} ({}) subport {}: unsupported speed {}G",
                            cage, split, sub, gbps
                        ));
                    }
                    explicit_speeds.insert(gbps);
                }
            }
            subports.push(SubportConfig {
                autoneg: attrs.and_then(|a| a.autoneg).unwrap_or(false),
                duplex_full: attrs.and_then(|a| a.duplex_full).unwrap_or(true),
                fec: attrs.and_then(|a| a.fec),
                pause: attrs.and_then(|a| a.pause),
            });
        }

        if explicit_speeds.len() > 1 {
            return Err(format!(
                "PM4x25 PLL speed conflict on cage {} ({}): subports disagree on speeds {:?} Gbps",
                cage, split, explicit_speeds
            ));
        }

        let speed_gbps = explicit_speeds.into_iter().next().unwrap_or(match split {
            CageSplit::Unfanned1x => 100,
            CageSplit::Split2x => 50,
            CageSplit::Split4x => 10,
        });

        let autoneg = subports.first().map(|s| s.autoneg).unwrap_or(false);
        let duplex_full = subports.first().map(|s| s.duplex_full).unwrap_or(true);
        out.push(CageConfig {
            cage,
            split,
            speed_gbps,
            autoneg,
            duplex_full,
            subports,
        });
    }

    Ok(out)
}

fn is_per_port_bcm_key(key: &str) -> bool {
    let k = key.trim();
    if k.starts_with("portmap_")
        || k.starts_with("dport_map_port_")
        || k.starts_with("phy_xaui_")
        || k.starts_with("xgxs_")
        || k.starts_with("phy_chain_rx_polarity_flip_physical")
        || k.starts_with("phy_chain_tx_polarity_flip_physical")
        || k.starts_with("phy_chain_rx_lane_map_physical")
        || k.starts_with("phy_chain_tx_lane_map_physical")
        || k.starts_with("port_init_")
        || k.starts_with("serdes_if_type_")
        || k.starts_with("pbmp_")
    {
        return true;
    }
    if k.starts_with("buf.") {
        if let Some((_, suffix)) = k.rsplit_once('_') {
            if let Some(num) = suffix.strip_prefix("xe").or_else(|| suffix.strip_prefix("ce")) {
                return !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit());
            }
        }
    }
    false
}

pub(crate) fn strip_per_port_bcm_keys(base_bcm_text: &str) -> String {
    let mut out = String::with_capacity(base_bcm_text.len() + 16_384);
    for raw_line in base_bcm_text.lines() {
        let t = raw_line.split('#').next().unwrap_or("").trim();
        if !t.is_empty() {
            if let Some((k, _)) = t.split_once('=') {
                if is_per_port_bcm_key(k) {
                    continue;
                }
            }
        }
        out.push_str(raw_line);
        out.push('\n');
    }
    out
}

pub(crate) fn format_pbmp_hex(words: &[u32; 5]) -> String {
    let mut hi = 4usize;
    while hi > 0 && words[hi] == 0 {
        hi -= 1;
    }
    let mut out = format!("0x{:x}", words[hi]);
    for i in (0..hi).rev() {
        out.push_str(&format!("{:08x}", words[i]));
    }
    out
}

pub(crate) fn set_pbmp_bit(words: &mut [u32; 5], bit: usize) {
    let idx = bit / 32;
    let off = bit % 32;
    if idx < words.len() {
        words[idx] |= 1u32 << off;
    }
}

pub(crate) fn write_port_buffer_config(out: &mut String, ports: &[(String, u32)]) {
    use std::fmt::Write as _;

    for q in [0u8, 1, 3, 4, 5, 6] {
        for (sdk_intf, speed_gbps) in ports {
            let q_guar = if *speed_gbps >= 100 {
                20
            } else if *speed_gbps >= 40 {
                8
            } else {
                2
            };
            let _ = writeln!(out, "buf.queue{}.guarantee_{}={}", q, sdk_intf, q_guar);
        }
    }
    for q in [0u8, 1, 3, 4, 5, 6] {
        for (sdk_intf, _) in ports {
            let _ = writeln!(out, "buf.mqueue{}.guarantee_{}=0", q, sdk_intf);
        }
    }
    for (sdk_intf, speed_gbps) in ports {
        let (pg0, pg2, pg7) = if *speed_gbps >= 100 {
            (1150, 10, 10)
        } else if *speed_gbps >= 40 {
            (460, 4, 4)
        } else {
            (115, 1, 1)
        };
        let _ = writeln!(out, "buf.prigroup0.guarantee_{}={}", sdk_intf, pg0);
        let _ = writeln!(out, "buf.prigroup2.guarantee_{}={}", sdk_intf, pg2);
        let _ = writeln!(out, "buf.prigroup7.guarantee_{}={}", sdk_intf, pg7);
    }
    for (sdk_intf, _) in ports {
        for (pg, lim, res) in [(0u8, 8452u32, 7952u32), (2, 1690, 1190), (7, 18594, 18094)] {
            let _ = writeln!(out, "buf.prigroup{}.pool_scale_{}=-1", pg, sdk_intf);
            let _ = writeln!(out, "buf.prigroup{}.pool_limit_{}={}", pg, sdk_intf, lim);
            let _ = writeln!(out, "buf.prigroup{}.pool_resume_{}={}", pg, sdk_intf, res);
        }
    }
    for (sdk_intf, _) in ports {
        for pg in [0u8, 2, 7] {
            let _ = writeln!(out, "buf.prigroup{}.device_headroom_enable_{}=1", pg, sdk_intf);
            let _ = writeln!(out, "buf.prigroup{}.headroom_{}=0", pg, sdk_intf);
        }
    }
    for (sdk_intf, _) in ports {
        let _ = writeln!(
            out,
            "buf.map.pri.prigroup_{}=0,0,2,0,0,0,0,7,0,0,0,0,0,0,0,0",
            sdk_intf
        );
    }
}

pub fn parse_running_bcm_cages(bcm_text: &str) -> BTreeMap<u8, (CageSplit, u32)> {
    let board = detect_board_from_config_bcm(bcm_text);
    let params = parse_config_bcm(bcm_text);
    let mut grouped: BTreeMap<u8, Vec<(u8, u32)>> = BTreeMap::new();
    for (k, v) in &params {
        if !k.starts_with("portmap_") {
            continue;
        }
        let mut parts = v.split(':');
        let Some(phys_lane) = parts.next().and_then(|s| s.parse::<u16>().ok()) else {
            continue;
        };
        let Some(speed_gbps) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if let Some((wiring, offset)) = board.cage_by_phys_lane(phys_lane) {
            grouped.entry(wiring.cage).or_default().push((offset, speed_gbps));
        }
    }

    let mut out = BTreeMap::new();
    for (cage, mut entries) in grouped {
        entries.sort_by_key(|&(off, _)| off);
        let split = match entries.len() {
            1 => CageSplit::Unfanned1x,
            2 => CageSplit::Split2x,
            4 => CageSplit::Split4x,
            _ => continue,
        };
        out.insert(cage, (split, entries[0].1));
    }
    out
}

fn parse_running_bcm_cages_strict(
    bcm_text: &str,
) -> Result<BTreeMap<u8, (CageSplit, u32)>, String> {
    let board = detect_board_from_config_bcm(bcm_text);
    let params = parse_config_bcm(bcm_text);
    let mut grouped: BTreeMap<u8, Vec<(u8, u32)>> = BTreeMap::new();
    for (k, v) in &params {
        if !k.starts_with("portmap_") {
            continue;
        }
        let mut parts = v.split(':');
        let Some(phys_lane) = parts.next().and_then(|s| s.parse::<u16>().ok()) else {
            return Err(format!(
                "malformed running config.bcm entry '{}={}': invalid physical lane",
                k, v
            ));
        };
        let Some(speed_gbps) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            return Err(format!(
                "malformed running config.bcm entry '{}={}': invalid speed",
                k, v
            ));
        };
        if speed_gbps == 0 {
            return Err(format!(
                "malformed running config.bcm entry '{}={}': speed must be > 0",
                k, v
            ));
        }
        let Some((wiring, offset)) = board.cage_by_phys_lane(phys_lane) else {
            return Err(format!(
                "malformed running config.bcm entry '{}={}': physical lane {} does not map to a board cage",
                k, v, phys_lane
            ));
        };
        grouped.entry(wiring.cage).or_default().push((offset, speed_gbps));
    }

    let mut out = BTreeMap::new();
    for (cage, mut entries) in grouped {
        entries.sort_by_key(|&(off, _)| off);
        let split = match entries.len() {
            1 => CageSplit::Unfanned1x,
            2 => CageSplit::Split2x,
            4 => CageSplit::Split4x,
            other => {
                return Err(format!(
                    "malformed running config.bcm cage {}: unexpected subport count {} (expected 1, 2, or 4)",
                    cage, other
                ));
            }
        };
        for w in entries.windows(2) {
            if w[0].0 == w[1].0 {
                return Err(format!(
                    "malformed running config.bcm cage {}: duplicate physical lane offset {}",
                    cage, w[0].0
                ));
            }
        }
        let speed0 = entries[0].1;
        if entries.iter().any(|&(_, spd)| spd != speed0) {
            return Err(format!(
                "malformed running config.bcm cage {}: subports disagree on speeds {:?}",
                cage,
                entries.iter().map(|&(_, s)| s).collect::<Vec<_>>()
            ));
        }
        out.insert(cage, (split, speed0));
    }
    Ok(out)
}

pub fn check_breakout_drift(
    running_bcm_path: &Path,
    devlink_path: &Path,
    interfaces_path: &Path,
) -> Result<Vec<CageDrift>, String> {
    let running_text = fs::read_to_string(running_bcm_path)
        .map_err(|e| format!("read {}: {}", running_bcm_path.display(), e))?;
    let running = parse_running_bcm_cages_strict(&running_text)?;

    let devlink_text = fs::read_to_string(devlink_path)
        .map_err(|e| format!("read {}: {}", devlink_path.display(), e))?;
    let splits = parse_devlink_conf(&devlink_text)?;

    let intf = if interfaces_path.exists() {
        parse_interfaces_file(interfaces_path)?
    } else {
        InterfacesPortConfig::default()
    };
    let desired = DevlinkConfig::from_parts(splits, intf).resolve_cages()?;

    let mut drifts = Vec::new();
    let mut missing_cages = Vec::new();
    for cc in desired {
        match running.get(&cc.cage) {
            Some(&r) => {
                if r != (cc.split, cc.speed_gbps) {
                    drifts.push(CageDrift {
                        cage: cc.cage,
                        running: r,
                        desired: (cc.split, cc.speed_gbps),
                    });
                }
            }
            None => {
                missing_cages.push(cc.cage);
            }
        }
    }
    if !missing_cages.is_empty() {
        return Err(format!(
            "running config.bcm ({}) is missing portmap entries for cage(s): {:?}",
            running_bcm_path.display(),
            missing_cages
        ));
    }
    Ok(drifts)
}

pub fn parse_config_bcm(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.is_empty() {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

pub fn derive_porttab_from_config_bcm(
    bcm_params: &BTreeMap<String, String>,
) -> Result<Vec<PortEntry>, String> {
    let board = find_board_from_bcm_params(bcm_params);

    let mut cages: BTreeMap<u32, Vec<(u32, LogicalPort, u32)>> = BTreeMap::new();

    for (key, val) in bcm_params {
        let Some(rest) = key.strip_prefix("portmap_") else {
            continue;
        };
        let lp_str = rest.strip_suffix(".0").unwrap_or(rest);
        let lp_raw = lp_str
            .parse::<i32>()
            .map_err(|e| format!("config.bcm key '{}': invalid logical port: {}", key, e))?;
        let logical_port = LogicalPort::try_new(lp_raw)
            .map_err(|e| format!("config.bcm key '{}': {}", key, e))?;

        let mut parts = val.split(':');
        let phys_lane_str = parts.next().ok_or_else(|| {
            format!("config.bcm '{}={}': missing physical lane", key, val)
        })?;
        let speed_str = parts.next().ok_or_else(|| {
            format!("config.bcm '{}={}': missing speed_gbps", key, val)
        })?;

        let phys_lane = phys_lane_str.parse::<u32>().map_err(|e| {
            format!("config.bcm '{}={}': invalid physical lane: {}", key, val, e)
        })?;
        if !(1..=128).contains(&phys_lane) {
            return Err(format!(
                "config.bcm '{}={}': physical lane {} out of range 1..=128",
                key, val, phys_lane
            ));
        }
        let speed_gbps = speed_str.parse::<u32>().map_err(|e| {
            format!("config.bcm '{}={}': invalid speed_gbps: {}", key, val, e)
        })?;

        let (cage, subport) = match board
            .and_then(|b| b.cage_by_phys_lane(phys_lane as u16))
        {
            Some((wiring, off)) => (u32::from(wiring.cage), u32::from(off)),
            None => (((phys_lane - 1) / 4) + 1, (phys_lane - 1) % 4),
        };
        cages
            .entry(cage)
            .or_default()
            .push((subport, logical_port, speed_gbps));
    }

    if cages.is_empty() {
        return Err("config.bcm contains no portmap_* entries".to_string());
    }

    let mut ports = Vec::new();
    for (cage, mut entries) in cages {
        entries.sort_by_key(|&(subport, lp, _)| (subport, lp));
        if entries.len() == 1 && entries[0].0 == 0 && entries[0].2 >= 40 {
            let (_, logical_port, speed_gbps) = entries[0];
            let sdk_intf = if speed_gbps >= 100 {
                if board.is_some() {
                    format!("ce{}", logical_port.as_raw())
                } else {
                    format!("ce{}", cage - 1)
                }
            } else {
                format!("xe{}", logical_port.as_raw())
            };
            ports.push(PortEntry {
                linux_intf: format!("swp{}", cage),
                sdk_intf,
                unit: 0,
                is_fabric: false,
                logical_port,
                num_ganged_ports: 1,
                is_loopback: false,
            });
        } else {
            for (subport, logical_port, _) in entries {
                ports.push(PortEntry {
                    linux_intf: format!("swp{}s{}", cage, subport),
                    sdk_intf: format!("xe{}", logical_port.as_raw()),
                    unit: 0,
                    is_fabric: false,
                    logical_port,
                    num_ganged_ports: 1,
                    is_loopback: false,
                });
            }
        }
    }

    Ok(ports)
}

pub fn parse_porttab(text: &str) -> Result<Vec<PortEntry>, String> {
    let mut ports = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = t.split_whitespace().collect();
        if cols.len() < 7 {
            return Err(format!("porttab line {}: expected 7 cols, got {}", idx + 1, cols.len()));
        }
        let unit = cols[2].parse::<i32>().map_err(|e| format!("porttab unit: {}", e))?;
        let is_fabric = cols[3] != "0";
        let logical_port_raw = cols[4].parse::<i32>().map_err(|e| format!("porttab port: {}", e))?;
        let logical_port = LogicalPort::try_new(logical_port_raw)
            .map_err(|e| format!("porttab line {}: {}", idx + 1, e))?;
        let num_ganged_ports = cols[5].parse::<i32>().map_err(|e| format!("porttab gang: {}", e))?;
        let is_loopback = cols[6] != "0";
        ports.push(PortEntry {
            linux_intf: cols[0].to_string(),
            sdk_intf: cols[1].to_string(),
            unit,
            is_fabric,
            logical_port,
            num_ganged_ports,
            is_loopback,
        });
    }
    Ok(ports)
}

pub fn parse_rc_datapath(text: &str) -> Vec<DatapathCmd> {
    let mut cmds = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let first = t.split_whitespace().next().unwrap_or("");
        let kind = match first {
            "modify" => DatapathCmdKind::Modify,
            "port" => DatapathCmdKind::Port,
            "modreg" => DatapathCmdKind::Modreg,
            "echo" => DatapathCmdKind::Echo,
            _ => DatapathCmdKind::Other,
        };
        cmds.push(DatapathCmd {
            line_no: idx + 1,
            raw: t.to_string(),
            kind,
        });
    }
    cmds
}



pub fn parse_mac_bytes(s: &str) -> Option<[u8; 6]> {
    let mut parts = s.split(':');
    let mut out = [0u8; 6];
    for slot in &mut out {
        let p = parts.next()?;
        if !(1..=2).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *slot = u8::from_str_radix(p, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

#[cfg(test)]

mod tests {
    use super::*;

    #[test]
    fn parses_porttab_and_datapath() {
        let pt = "# comment
swp1s0	xe68	0	0	68	1	0
swp32	xe130	0	0	130	1	0
";
        let parsed = parse_porttab(pt).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].linux_intf, "swp1s0");
        assert_eq!(parsed[0].logical_port.as_raw(), 68);
        assert_eq!(parsed[1].logical_port.as_raw(), 130);

        let dp = "# hdr
modify port 0 64 vt_enable=0
port xe68 TPAU=off
modreg hash_control l3_hash_select=4
";
        let cmds = parse_rc_datapath(dp);
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0].kind, DatapathCmdKind::Modify);
        assert_eq!(cmds[1].kind, DatapathCmdKind::Port);
        assert_eq!(cmds[2].kind, DatapathCmdKind::Modreg);
    }

    #[test]
    fn derives_porttab_from_config_bcm_mixed_cages() {
        let bcm = "
# Non-portmap params must be ignored
l3_alpm_enable=2
# Cage 32: 1x100G
portmap_130=125:100
# Cage 1: 4x10G breakout (intentionally out of order + trailing :hg)
portmap_69=2:10
portmap_71=4:10:hg
portmap_68=1:10
portmap_70=3:10
# Cage 2: 1x40G
portmap_72=5:40
# Cage 3: 1x40G with :hg suffix
portmap_76=9:40:hg
";
        let params = parse_config_bcm(bcm);
        let ports = derive_porttab_from_config_bcm(&params).unwrap();
        assert_eq!(ports.len(), 7);

        let expected = [
            ("swp1s0", "xe68", 68),
            ("swp1s1", "xe69", 69),
            ("swp1s2", "xe70", 70),
            ("swp1s3", "xe71", 71),
            ("swp2", "xe72", 72),
            ("swp3", "xe76", 76),
            ("swp32", "ce31", 130),
        ];

        for (port, (linux_intf, sdk_intf, lp)) in ports.iter().zip(expected.iter()) {
            assert_eq!(port.linux_intf, *linux_intf);
            assert_eq!(port.sdk_intf, *sdk_intf);
            assert_eq!(port.logical_port.as_raw(), *lp);
            assert_eq!(port.unit, 0);
            assert!(!port.is_fabric);
            assert_eq!(port.num_ganged_ports, 1);
            assert!(!port.is_loopback);
        }

        let empty_params = parse_config_bcm("l3_alpm_enable=2\n");
        assert!(derive_porttab_from_config_bcm(&empty_params).is_err());
    }


    #[test]
    fn loads_declarative_config_without_porttab_datapath_or_acl_files() {
        let tmp = std::env::temp_dir().join(format!(
            "lypy-switchd-config-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("etc/lypy-switchd")).unwrap();

        fs::write(
            tmp.join("etc/lypy-switchd/config.bcm"),
            "portmap_1=1:10
portmap_2=2:10
portmap_5=5:40
portmap_130=125:100
",
        )
        .unwrap();

        let cfg = RefConfig::load_from_dir(&tmp).unwrap();
        let _ = fs::remove_dir_all(&tmp);

        assert!(cfg.datapath_cmds.is_empty());
        assert_eq!(cfg.porttab.len(), 4);
        assert_eq!(cfg.porttab[0].linux_intf, "swp1s0");
        assert_eq!(cfg.porttab[1].linux_intf, "swp1s1");
        assert_eq!(cfg.porttab[2].linux_intf, "swp2");
        assert_eq!(cfg.porttab[2].sdk_intf, "xe5");
        assert_eq!(cfg.porttab[3].linux_intf, "swp32");
        assert_eq!(cfg.porttab[3].sdk_intf, "ce31");
    }

    #[test]
    fn breakout_drift_and_source_include_and_pm4x25_validation() {
        let tmp = std::env::temp_dir().join(format!("lypy-drift-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("etc/network/interfaces.d")).unwrap();
        fs::create_dir_all(tmp.join("etc/lypy-switchd")).unwrap();
        fs::create_dir_all(tmp.join("run/lypy-switchd")).unwrap();

        let devlink_path = tmp.join("etc/devlink.conf");
        let intf_path = tmp.join("etc/network/interfaces");
        let running_path = tmp.join("run/lypy-switchd/config.bcm");

        fs::write(&devlink_path, "port split swp1 count 4\n").unwrap();
        fs::write(
            &intf_path,
            "source /etc/network/interfaces.d/*.intf\nauto swp1s0\niface swp1s0 inet manual\n",
        )
        .unwrap();
        fs::write(
            tmp.join("etc/network/interfaces.d/swp32.intf"),
            "auto swp32.100\niface swp32 inet manual\n    link-speed 40000\n",
        )
        .unwrap();

        let splits = parse_devlink_conf(&fs::read_to_string(&devlink_path).unwrap()).unwrap();
        let intf = parse_interfaces_file(&intf_path).unwrap();
        assert!(intf.referenced_ports.contains(&(32, None)));
        assert!(intf.referenced_ports.contains(&(1, Some(0))));
        let devlink = DevlinkConfig::from_parts(splits, intf);
        let running_bcm = detect_board_from_config_bcm("l3_alpm_enable=2\n")
            .render_bcm_config("l3_alpm_enable=2\n", &devlink)
            .unwrap();
        fs::write(&running_path, &running_bcm).unwrap();

        // 1. Clean match
        assert!(check_breakout_drift(&running_path, &devlink_path, &intf_path).unwrap().is_empty());

        // 2. Unfanned -> fanned drift (cage 4 split 4x)
        fs::write(&devlink_path, "port split swp1 count 4\nport split swp4 count 4\n").unwrap();
        let d_unfan = check_breakout_drift(&running_path, &devlink_path, &intf_path).unwrap();
        assert_eq!(d_unfan.len(), 1);
        assert_eq!(d_unfan[0].cage, 4);
        assert_eq!(d_unfan[0].running, (CageSplit::Unfanned1x, 100));
        assert_eq!(d_unfan[0].desired, (CageSplit::Split4x, 10));

        // 3. Fanned -> unfanned drift (cage 1 unsplit) + update interfaces so cross-check passes
        fs::write(&devlink_path, "").unwrap();
        fs::write(&intf_path, "source /etc/network/interfaces.d/*.intf\nauto swp1\n").unwrap();
        let d_fan = check_breakout_drift(&running_path, &devlink_path, &intf_path).unwrap();
        assert_eq!(d_fan.len(), 1);
        assert_eq!(d_fan[0].cage, 1);
        assert_eq!(d_fan[0].running, (CageSplit::Split4x, 10));
        assert_eq!(d_fan[0].desired, (CageSplit::Unfanned1x, 100));

        // 4. Speed drift on swp32 (40G -> 100G)
        fs::write(&devlink_path, "port split swp1 count 4\n").unwrap();
        fs::write(&intf_path, "source /etc/network/interfaces.d/*.intf\nauto swp1s0\n").unwrap();
        fs::write(
            tmp.join("etc/network/interfaces.d/swp32.intf"),
            "iface swp32 inet manual\n    link-speed 100000\n",
        )
        .unwrap();
        let d_spd = check_breakout_drift(&running_path, &devlink_path, &intf_path).unwrap();
        assert_eq!(d_spd.len(), 1);
        assert_eq!(d_spd[0].cage, 32);
        assert_eq!(d_spd[0].running, (CageSplit::Unfanned1x, 40));
        assert_eq!(d_spd[0].desired, (CageSplit::Unfanned1x, 100));

        // 5. Cross-file mismatch: swp4s0 referenced without devlink split
        fs::write(&intf_path, "auto swp4s0\n").unwrap();
        assert!(check_breakout_drift(&running_path, &devlink_path, &intf_path).is_err());

        // 6. PM4x25 mixed-speed conflict on cage 1 (10G + 25G)
        fs::write(
            &intf_path,
            "iface swp1s0 inet manual\n    link-speed 10000\niface swp1s1 inet manual\n    link-speed 25000\n",
        )
        .unwrap();
        assert!(check_breakout_drift(&running_path, &devlink_path, &intf_path).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ref_config_load_from_dir_uses_devlink_when_present_and_handles_split2x() {
        let tmp = std::env::temp_dir().join(format!("lypy-ref-devlink-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("etc/lypy-switchd")).unwrap();
        fs::create_dir_all(tmp.join("etc/network")).unwrap();
        fs::create_dir_all(tmp.join("etc/iptables")).unwrap();

        fs::write(tmp.join("etc/devlink.conf"), "port split swp1 count 2\nport split swp30 count 4\n").unwrap();
        fs::write(
            tmp.join("etc/network/interfaces"),
            "auto swp1s0 swp1s1 swp32\niface swp1s0 inet manual\n    link-speed 50000\niface swp32 inet manual\n    link-speed 40000\n",
        )
        .unwrap();
        fs::write(tmp.join("etc/lypy-switchd/config.bcm"), "l3_alpm_enable=2\n").unwrap();
        fs::write(tmp.join("etc/iptables/rules.v4"), "*filter\nCOMMIT\n").unwrap();
        fs::write(tmp.join("etc/iptables/rules.v6"), "*filter\nCOMMIT\n").unwrap();

        let cfg = RefConfig::load_from_dir(&tmp).unwrap();
        let _ = fs::remove_dir_all(&tmp);

        let generated = cfg.generated_bcm_text.as_deref().expect("generated_bcm_text present");
        assert!(generated.contains("portmap_68.0=65:50"));
        assert!(generated.contains("portmap_69.0=67:50"));
        assert_eq!(cfg.bcm_params.get("phy_xaui_rx_polarity_flip_68.0").map(String::as_str), Some("0x0003"));
        assert_eq!(cfg.bcm_params.get("phy_xaui_rx_polarity_flip_69.0").map(String::as_str), Some("0x0002"));
        assert_eq!(cfg.bcm_params.get("portmap_130.0").map(String::as_str), Some("125:40"));
        // 30 unfanned (1) + 1 Split2x (2) + 1 Split4x (4) = 36 ports
        assert_eq!(cfg.porttab.len(), 36);
        assert!(cfg.porttab.iter().any(|p| p.linux_intf == "swp1s0" && p.logical_port.as_raw() == 68));
        assert!(cfg.porttab.iter().any(|p| p.linux_intf == "swp1s1" && p.logical_port.as_raw() == 69));
    }

    #[test]
    fn preserves_per_subport_autoneg_duplex_fec_and_pause() {
        let tmp = std::env::temp_dir().join(format!("lypy-subport-attrs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("etc/lypy-switchd")).unwrap();
        fs::create_dir_all(tmp.join("etc/network")).unwrap();

        fs::write(tmp.join("etc/devlink.conf"), "port split swp30 count 4
").unwrap();
        fs::write(
            tmp.join("etc/network/interfaces"),
            "auto swp30s0 swp30s1 swp30s2 swp32
iface swp30s0 inet manual
    link-autoneg on
    link-duplex half
    link-fec baser
    link-pause tx

iface swp30s1 inet manual
    link-autoneg off
    link-duplex full
    link-fec rs
    link-pause rx

iface swp30s2 inet manual
    link-pause on

iface swp32 inet manual
    link-fec auto
    link-pause tx off rx on
",
        )
        .unwrap();
        fs::write(tmp.join("etc/lypy-switchd/config.bcm"), "l3_alpm_enable=2
").unwrap();

        let cfg = RefConfig::load_from_dir(&tmp).unwrap();
        let _ = fs::remove_dir_all(&tmp);

        // Verify per-subport BCM params for swp30s0 (lp=122) vs swp30s1 (lp=123)
        assert_eq!(cfg.bcm_params.get("port_init_autoneg_122").map(String::as_str), Some("1"));
        assert_eq!(cfg.bcm_params.get("port_init_duplex_122").map(String::as_str), Some("0"));
        assert_eq!(cfg.bcm_params.get("port_init_autoneg_123").map(String::as_str), Some("0"));
        assert_eq!(cfg.bcm_params.get("port_init_duplex_123").map(String::as_str), Some("1"));

        // Verify RefConfig::port_attrs preserves per-subport fec and pause
        let s0 = cfg.port_attrs.get("swp30s0").unwrap();
        assert_eq!(s0.fec, Some(PortFec::BaseR));
        assert_eq!(s0.pause, Some((true, false)));

        let s1 = cfg.port_attrs.get("swp30s1").unwrap();
        assert_eq!(s1.fec, Some(PortFec::Rs));
        assert_eq!(s1.pause, Some((false, true)));

        let s2 = cfg.port_attrs.get("swp30s2").unwrap();
        assert_eq!(s2.pause, Some((true, true)));

        let s32 = cfg.port_attrs.get("swp32").unwrap();
        assert_eq!(s32.fec, Some(PortFec::Auto));
        assert_eq!(s32.pause, Some((false, true)));
    }

    #[test]
    fn ignores_non_swp_mgmt_interfaces_alongside_split_cages_and_supports_vlan_bond() {
        // devlink.conf must reject non-swp names
        for bad in [
            "port split eth1 count 4\n",
            "port split eth2 count 2\n",
            "port split eno1 count 4\n",
            "port split ens3 count 4\n",
            "port split p1 count 4\n",
        ] {
            assert!(parse_devlink_conf(bad).is_err(), "expected error for '{}'", bad.trim());
        }

        let splits = parse_devlink_conf("port split swp1 count 4\nport split swp2 count 2\n").unwrap();
        let intf_txt = "\
auto eth1 eth2 eno1 ens3 p1 swp1s0 swp2s0
iface eth1 inet static
    address 10.0.0.10/24
    link-speed 1000
iface eth2 inet static
    address 10.0.1.10/24
    link-speed 1000
iface bond0 inet manual
    bond-slaves eth1 eth2 swp1s1
iface vlan100 inet static
    vlan-raw-device eth1
iface vlan200 inet static
    vlan-raw-device swp32
iface swp1s0 inet manual
    link-speed 10000
iface swp2s0 inet manual
    link-speed 50000
";
        let intf = parse_interfaces_text_with_base(intf_txt, Path::new("/etc/network")).unwrap();
        assert!(intf.referenced_ports.contains(&(1, Some(0))));
        assert!(intf.referenced_ports.contains(&(1, Some(1))));
        assert!(intf.referenced_ports.contains(&(2, Some(0))));
        assert!(intf.referenced_ports.contains(&(32, None)));
        // eth1/eth2/eno1/ens3/p1 must NOT pollute referenced_ports or port_attrs
        assert!(!intf.referenced_ports.contains(&(1, None)));
        assert!(!intf.referenced_ports.contains(&(2, None)));
        assert!(!intf.referenced_ports.contains(&(3, None)));
        assert_eq!(intf.port_attrs.get(&(1, 0)).and_then(|a| a.speed_mbps), Some(10000));
        assert_eq!(intf.port_attrs.get(&(2, 0)).and_then(|a| a.speed_mbps), Some(50000));

        // Previously failed because eth1/eth2 collided with split cages 1 and 2
        let cages = resolve_cage_configs(&splits, &intf).unwrap();
        assert_eq!(cages[0].split, CageSplit::Split4x);
        assert_eq!(cages[0].speed_gbps, 10);
        assert_eq!(cages[1].split, CageSplit::Split2x);
        assert_eq!(cages[1].speed_gbps, 50);
    }

    #[test]
    fn strips_inline_hash_comments_and_parses_case_insensitive_link_attrs() {
        let intf_txt = "\
# comment with trailing backslash \\
auto swp32 # WAN uplink
iface swp32 inet manual # physical cage
    link-speed 40000 # 40G SR4
    link-autoneg ON # uppercase boolean
    link-duplex FULL # uppercase duplex
    link-fec RS # reed-solomon
    link-pause TX on RX off # asymmetric
";
        let intf = parse_interfaces_text_with_base(intf_txt, Path::new("/etc/network")).unwrap();
        assert!(intf.referenced_ports.contains(&(32, None)));
        let attrs = intf.port_attrs.get(&(32, 0)).unwrap();
        assert_eq!(attrs.speed_mbps, Some(40000));
        assert_eq!(attrs.autoneg, Some(true));
        assert_eq!(attrs.duplex_full, Some(true));
        assert_eq!(attrs.fec, Some(PortFec::Rs));
        assert_eq!(attrs.pause, Some((true, false)));

        let bcm = "l3_alpm_enable=2 # combined mode\nportmap_130=125:40 # cage 32\n";
        let params = parse_config_bcm(bcm);
        assert_eq!(params.get("l3_alpm_enable").map(String::as_str), Some("2"));
        assert_eq!(params.get("portmap_130").map(String::as_str), Some("125:40"));
    }

    #[test]
    fn errors_on_missing_explicit_source_and_contains_nested_subdir_includes_within_root() {
        let tmp = std::env::temp_dir().join(format!(
            "lypy-source-root-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("etc/network/interfaces.d/sub")).unwrap();

        // 1. Missing explicit non-glob source must fail
        let intf_missing = tmp.join("etc/network/interfaces");
        fs::write(&intf_missing, "source /etc/network/interfaces.d/does-not-exist.intf\n").unwrap();
        let err = parse_interfaces_file_with_root(&intf_missing, &tmp).unwrap_err();
        assert!(err.contains("does not exist"), "unexpected error: {}", err);

        // 2. Empty glob is allowed; nested subdirectory absolute include resolves inside tmp root
        fs::write(
            &intf_missing,
            "source /etc/network/interfaces.d/*.nope\nsource /etc/network/interfaces.d/sub/a.intf\n",
        )
        .unwrap();
        fs::write(
            tmp.join("etc/network/interfaces.d/sub/a.intf"),
            "source /etc/network/interfaces.d/b.intf\n",
        )
        .unwrap();
        fs::write(
            tmp.join("etc/network/interfaces.d/b.intf"),
            "iface swp31 inet manual\n    link-speed 40000\n",
        )
        .unwrap();

        // Verify infer_sys_root works even for nested subdirs
        assert_eq!(
            infer_sys_root(&tmp.join("etc/network/interfaces.d/sub")),
            tmp
        );
        let parsed = parse_interfaces_file(&tmp.join("etc/network/interfaces.d/sub/a.intf")).unwrap();
        assert_eq!(parsed.port_attrs.get(&(31, 0)).and_then(|a| a.speed_mbps), Some(40000));

        let parsed_root = parse_interfaces_file_with_root(&intf_missing, &tmp).unwrap();
        assert_eq!(parsed_root.port_attrs.get(&(31, 0)).and_then(|a| a.speed_mbps), Some(40000));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn check_breakout_drift_reports_missing_and_malformed_cages() {
        let tmp = std::env::temp_dir().join(format!(
            "lypy-missing-cage-drift-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("etc/network")).unwrap();
        fs::create_dir_all(tmp.join("run/lypy-switchd")).unwrap();

        let devlink_path = tmp.join("etc/devlink.conf");
        let intf_path = tmp.join("etc/network/interfaces");
        let running_path = tmp.join("run/lypy-switchd/config.bcm");

        fs::write(&devlink_path, "port split swp1 count 4\n").unwrap();
        fs::write(&intf_path, "auto swp1s0 swp32\n").unwrap();

        let splits = parse_devlink_conf("port split swp1 count 4\n").unwrap();
        let devlink = DevlinkConfig::from_parts(splits, InterfacesPortConfig::default());
        let full_bcm = detect_board_from_config_bcm("l3_alpm_enable=2\n")
            .render_bcm_config("l3_alpm_enable=2\n", &devlink)
            .unwrap();

        // 1. Missing cage 32 (drop portmap_130.0) must error instead of silently passing
        let missing_cage32: String = full_bcm
            .lines()
            .filter(|l| !l.starts_with("portmap_130.0="))
            .map(|l| format!("{}\n", l))
            .collect();
        fs::write(&running_path, &missing_cage32).unwrap();
        let err_missing = check_breakout_drift(&running_path, &devlink_path, &intf_path).unwrap_err();
        assert!(err_missing.contains("32"), "expected missing cage 32 error, got: {}", err_missing);

        // 2. Malformed cage 1 (only 3 subports instead of 4) must error
        let malformed_cage1: String = full_bcm
            .lines()
            .filter(|l| !l.starts_with("portmap_71.0="))
            .map(|l| format!("{}\n", l))
            .collect();
        fs::write(&running_path, &malformed_cage1).unwrap();
        let err_malformed = check_breakout_drift(&running_path, &devlink_path, &intf_path).unwrap_err();
        assert!(
            err_malformed.contains("unexpected subport count 3"),
            "expected malformed subport count error, got: {}",
            err_malformed
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_mac_bytes_rejects_plus_sign_non_hex_and_bad_lengths() {
        assert_eq!(
            parse_mac_bytes("02:00:00:00:02:51"),
            Some([0x02, 0x00, 0x00, 0x00, 0x02, 0x51])
        );
        assert_eq!(
            parse_mac_bytes("0:a:B:1:2:ff"),
            Some([0x00, 0x0a, 0x0b, 0x01, 0x02, 0xff])
        );
        assert_eq!(parse_mac_bytes("+0:a9:fc:d5:b4:51"), None);
        assert_eq!(parse_mac_bytes("b4:+a:fc:d5:b4:51"), None);
        assert_eq!(parse_mac_bytes("001:a9:fc:d5:b4:51"), None);
        assert_eq!(parse_mac_bytes(":a9:fc:d5:b4:51"), None);
        assert_eq!(parse_mac_bytes("zz:a9:fc:d5:b4:51"), None);
        assert_eq!(parse_mac_bytes("02:00:00:00:02"), None);
        assert_eq!(parse_mac_bytes("02:00:00:00:02:51:00"), None);
    }

}

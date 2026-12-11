use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::platform::{
    parse_port_cage_and_subport, qct_t7032_ix1_cage, qct_t7032_ix1_cage_by_phys_lane,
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

        let (bcm_params, porttab, generated_bcm_text) = if devlink_path.exists() {
            let devlink_text = fs::read_to_string(&devlink_path)
                .map_err(|e| format!("read {}: {}", devlink_path.display(), e))?;
            let splits = parse_devlink_conf(&devlink_text)?;
            let intf = if intf_path.exists() {
                parse_interfaces_file(&intf_path)?
            } else {
                InterfacesPortConfig::default()
            };
            let cages = resolve_qct_ix1_cages(&splits, &intf)?;
            let (generated, porttab) = render_qct_ix1_bcm_config(&bcm_text, &cages);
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
        })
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
pub struct CageConfig {
    pub cage: u8,
    pub split: CageSplit,
    pub speed_gbps: u32,
    pub autoneg: bool,
    pub duplex_full: bool,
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfacesPortConfig {
    pub port_attrs: BTreeMap<(u8, u8), PortLinkAttrs>,
    pub referenced_ports: BTreeSet<(u8, Option<u8>)>,
}

fn strip_port_prefix(ifname: &str) -> Option<&str> {
    ["swp", "eno", "ens", "eth", "p"]
        .into_iter()
        .find_map(|prefix| ifname.strip_prefix(prefix))
}

fn parse_intf_port_token(tok: &str) -> Option<(u8, Option<u8>)> {
    let base = tok.split('.').next().unwrap_or(tok);
    let (cage, subport) = parse_port_cage_and_subport(base)?;
    let rest = strip_port_prefix(base)?;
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
        let (cage, subport) = parse_port_cage_and_subport(ifname).ok_or_else(|| {
            format!(
                "devlink.conf line {}: invalid switch port '{}'",
                idx + 1,
                ifname
            )
        })?;
        let rest = strip_port_prefix(ifname).unwrap_or("");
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
    if base_dir.ends_with("etc/network/interfaces.d") {
        base_dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/"))
    } else if base_dir.ends_with("etc/network") {
        base_dir
            .parent()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/"))
    } else {
        PathBuf::from("/")
    }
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
        let trimmed_end = raw_line.trim_end();
        if let Some(prefix) = trimmed_end.strip_suffix('\\') {
            acc.push_str(prefix);
            acc.push(' ');
        } else {
            acc.push_str(raw_line);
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
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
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
                    if fname.contains('*') || fname.contains('?') {
                        if let Some(parent) = resolved.parent() {
                            if parent.is_dir() {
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
                        let canon = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
                        if visited.insert(canon) {
                            let sub_txt = fs::read_to_string(&resolved)
                                .map_err(|e| format!("read {}: {}", resolved.display(), e))?;
                            let sub_base = resolved.parent().unwrap_or(base_dir);
                            parse_interfaces_recursive(&sub_txt, sub_base, sys_root, visited, out)?;
                        }
                    }
                }
            }
            "source-directory" => {
                current_physical_port = None;
                for dir_tok in &tokens[1..] {
                    let resolved = resolve_include_path(dir_tok, base_dir, sys_root);
                    if resolved.is_dir() {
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
                    let an = match tokens[1] {
                        "on" | "true" | "yes" | "1" => true,
                        "off" | "false" | "no" | "0" => false,
                        other => return Err(format!("interfaces: invalid link-autoneg '{}'", other)),
                    };
                    out.port_attrs.entry(key).or_default().autoneg = Some(an);
                }
            }
            "link-duplex" => {
                if let Some(key) = current_physical_port {
                    if tokens.len() < 2 {
                        return Err(format!("interfaces: link-duplex missing value on cage {}", key.0));
                    }
                    let full = match tokens[1] {
                        "full" => true,
                        "half" => false,
                        other => return Err(format!("interfaces: invalid link-duplex '{}'", other)),
                    };
                    out.port_attrs.entry(key).or_default().duplex_full = Some(full);
                }
            }
            "bridge-ports" => {
                for tok in &tokens[1..] {
                    if let Some(r) = parse_intf_port_token(tok) {
                        out.referenced_ports.insert(r);
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

pub fn parse_interfaces_text_with_base(text: &str, base_dir: &Path) -> Result<InterfacesPortConfig, String> {
    let mut out = InterfacesPortConfig::default();
    let mut visited = BTreeSet::new();
    let sys_root = infer_sys_root(base_dir);
    parse_interfaces_recursive(text, base_dir, &sys_root, &mut visited, &mut out)?;
    Ok(out)
}

pub fn parse_interfaces_file(path: &Path) -> Result<InterfacesPortConfig, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("read {}: {}", path.display(), e))?;
    let mut out = InterfacesPortConfig::default();
    let mut visited = BTreeSet::new();
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    visited.insert(canon);
    let base_dir = path.parent().unwrap_or_else(|| Path::new("/"));
    let sys_root = infer_sys_root(base_dir);
    parse_interfaces_recursive(&text, base_dir, &sys_root, &mut visited, &mut out)?;
    Ok(out)
}

pub fn resolve_qct_ix1_cages(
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
        let mut autoneg: Option<bool> = None;
        let mut duplex_full: Option<bool> = None;

        for sub in 0..sub_count {
            if let Some(attrs) = intf.port_attrs.get(&(cage, sub)) {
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
                if autoneg.is_none() {
                    autoneg = attrs.autoneg;
                }
                if duplex_full.is_none() {
                    duplex_full = attrs.duplex_full;
                }
            }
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

        out.push(CageConfig {
            cage,
            split,
            speed_gbps,
            autoneg: autoneg.unwrap_or(false),
            duplex_full: duplex_full.unwrap_or(true),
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

fn format_pbmp_hex(words: &[u32; 5]) -> String {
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

fn set_pbmp_bit(words: &mut [u32; 5], bit: usize) {
    let idx = bit / 32;
    let off = bit % 32;
    if idx < words.len() {
        words[idx] |= 1u32 << off;
    }
}

pub fn render_qct_ix1_bcm_config(base_bcm_text: &str, cages: &[CageConfig]) -> (String, Vec<PortEntry>) {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(base_bcm_text.len() + 16_384);
    for raw_line in base_bcm_text.lines() {
        let t = raw_line.trim();
        if !t.is_empty() && !t.starts_with('#') {
            if let Some((k, _)) = t.split_once('=') {
                if is_per_port_bcm_key(k) {
                    continue;
                }
            }
        }
        out.push_str(raw_line);
        out.push('\n');
    }

    struct ResolvedPort {
        sdk_intf: String,
        lp: u16,
        phys_lane: u16,
        speed_gbps: u32,
        rx_pol: u16,
        tx_pol: u16,
        rx_lane_map: u16,
        tx_lane_map: u16,
        autoneg: bool,
        duplex_full: bool,
        serdes_if_type: u8,
    }

    let mut resolved = Vec::new();
    let mut porttab = Vec::new();
    let mut xport_words = [0u32; 5];

    for cc in cages {
        let Some(wiring) = qct_t7032_ix1_cage(cc.cage) else {
            continue;
        };
        let sub_count: u8 = match cc.split {
            CageSplit::Unfanned1x => 1,
            CageSplit::Split2x => 2,
            CageSplit::Split4x => 4,
        };
        for s in 0..sub_count {
            let linux_intf = match cc.split {
                CageSplit::Unfanned1x => format!("swp{}", cc.cage),
                CageSplit::Split2x | CageSplit::Split4x => format!("swp{}s{}", cc.cage, s),
            };
            let lp = wiring.lp_base + (s as u16);
            let phys_lane = match cc.split {
                CageSplit::Unfanned1x => wiring.phys_lane_base,
                CageSplit::Split2x => wiring.phys_lane_base + (s as u16) * 2,
                CageSplit::Split4x => wiring.phys_lane_base + (s as u16),
            };
            let (rx_pol, tx_pol) = match cc.split {
                CageSplit::Unfanned1x => (wiring.rx_pol_4b, wiring.tx_pol_4b),
                CageSplit::Split2x => (
                    (wiring.rx_pol_4b >> (s * 2)) & 0x3,
                    (wiring.tx_pol_4b >> (s * 2)) & 0x3,
                ),
                CageSplit::Split4x => ((wiring.rx_pol_4b >> s) & 1, (wiring.tx_pol_4b >> s) & 1),
            };
            let sdk_intf = if cc.speed_gbps >= 100 {
                format!("ce{}", lp)
            } else {
                format!("xe{}", lp)
            };
            set_pbmp_bit(&mut xport_words, lp as usize);
            if let Ok(logical_port) = LogicalPort::try_new(lp as i32) {
                porttab.push(PortEntry {
                    linux_intf: linux_intf.clone(),
                    sdk_intf: sdk_intf.clone(),
                    unit: 0,
                    is_fabric: false,
                    logical_port,
                    num_ganged_ports: 1,
                    is_loopback: false,
                });
            }
            resolved.push(ResolvedPort {
                sdk_intf,
                lp,
                phys_lane,
                speed_gbps: cc.speed_gbps,
                rx_pol,
                tx_pol,
                rx_lane_map: wiring.rx_lane_map,
                tx_lane_map: wiring.tx_lane_map,
                autoneg: cc.autoneg,
                duplex_full: cc.duplex_full,
                serdes_if_type: wiring.serdes_if_type,
            });
        }
    }

    let mut valid_words = xport_words;
    for bit in [0usize, 33, 67, 101, 135] {
        set_pbmp_bit(&mut valid_words, bit);
    }
    let xport_hex = format_pbmp_hex(&xport_words);
    let valid_hex = format_pbmp_hex(&valid_words);

    let _ = writeln!(out, "pbmp_xport_xe.0={}", xport_hex);
    let _ = writeln!(out, "pbmp_valid.0={}", valid_hex);
    let _ = writeln!(out, "pbmp_oversubscribe.0={}", xport_hex);

    for p in &resolved {
        let _ = writeln!(out, "dport_map_port_{}.0={}", p.lp, p.lp);
    }
    for p in &resolved {
        let _ = writeln!(out, "portmap_{}.0={}:{}", p.lp, p.phys_lane, p.speed_gbps);
        let _ = writeln!(out, "phy_xaui_rx_polarity_flip_{}.0=0x{:04x}", p.lp, p.rx_pol);
        let _ = writeln!(out, "phy_xaui_tx_polarity_flip_{}.0=0x{:04x}", p.lp, p.tx_pol);
        let _ = writeln!(out, "xgxs_rx_lane_map_{}.0=0x{:04x}", p.lp, p.rx_lane_map);
        let _ = writeln!(out, "xgxs_tx_lane_map_{}.0=0x{:04x}", p.lp, p.tx_lane_map);
    }
    for p in &resolved {
        let _ = writeln!(out, "port_init_autoneg_{}={}", p.lp, u8::from(p.autoneg));
        let _ = writeln!(out, "port_init_duplex_{}={}", p.lp, u8::from(p.duplex_full));
    }
    for p in &resolved {
        let _ = writeln!(out, "serdes_if_type_{}={}", p.lp, p.serdes_if_type);
    }

    for q in [0u8, 1, 3, 4, 5, 6] {
        for p in &resolved {
            let q_guar = if p.speed_gbps >= 100 {
                20
            } else if p.speed_gbps >= 40 {
                8
            } else {
                2
            };
            let _ = writeln!(out, "buf.queue{}.guarantee_{}={}", q, p.sdk_intf, q_guar);
        }
    }
    for q in [0u8, 1, 3, 4, 5, 6] {
        for p in &resolved {
            let _ = writeln!(out, "buf.mqueue{}.guarantee_{}=0", q, p.sdk_intf);
        }
    }
    for p in &resolved {
        let (pg0, pg2, pg7) = if p.speed_gbps >= 100 {
            (1150, 10, 10)
        } else if p.speed_gbps >= 40 {
            (460, 4, 4)
        } else {
            (115, 1, 1)
        };
        let _ = writeln!(out, "buf.prigroup0.guarantee_{}={}", p.sdk_intf, pg0);
        let _ = writeln!(out, "buf.prigroup2.guarantee_{}={}", p.sdk_intf, pg2);
        let _ = writeln!(out, "buf.prigroup7.guarantee_{}={}", p.sdk_intf, pg7);
    }
    for p in &resolved {
        for (pg, lim, res) in [(0u8, 8452u32, 7952u32), (2, 1690, 1190), (7, 18594, 18094)] {
            let _ = writeln!(out, "buf.prigroup{}.pool_scale_{}=-1", pg, p.sdk_intf);
            let _ = writeln!(out, "buf.prigroup{}.pool_limit_{}={}", pg, p.sdk_intf, lim);
            let _ = writeln!(out, "buf.prigroup{}.pool_resume_{}={}", pg, p.sdk_intf, res);
        }
    }
    for p in &resolved {
        for pg in [0u8, 2, 7] {
            let _ = writeln!(out, "buf.prigroup{}.device_headroom_enable_{}=1", pg, p.sdk_intf);
            let _ = writeln!(out, "buf.prigroup{}.headroom_{}=0", pg, p.sdk_intf);
        }
    }
    for p in &resolved {
        let _ = writeln!(
            out,
            "buf.map.pri.prigroup_{}=0,0,2,0,0,0,0,7,0,0,0,0,0,0,0,0",
            p.sdk_intf
        );
    }

    let _ = porttab.iter().map(|e| &e.linux_intf).count();
    (out, porttab)
}

pub fn parse_running_bcm_cages(bcm_text: &str) -> BTreeMap<u8, (CageSplit, u32)> {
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
        if let Some((wiring, offset)) = qct_t7032_ix1_cage_by_phys_lane(phys_lane) {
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

pub fn check_breakout_drift(
    running_bcm_path: &Path,
    devlink_path: &Path,
    interfaces_path: &Path,
) -> Result<Vec<CageDrift>, String> {
    let running_text = fs::read_to_string(running_bcm_path)
        .map_err(|e| format!("read {}: {}", running_bcm_path.display(), e))?;
    let running = parse_running_bcm_cages(&running_text);

    let devlink_text = fs::read_to_string(devlink_path)
        .map_err(|e| format!("read {}: {}", devlink_path.display(), e))?;
    let splits = parse_devlink_conf(&devlink_text)?;

    let intf = if interfaces_path.exists() {
        parse_interfaces_file(interfaces_path)?
    } else {
        InterfacesPortConfig::default()
    };
    let desired = resolve_qct_ix1_cages(&splits, &intf)?;

    let mut drifts = Vec::new();
    for cc in desired {
        if let Some(&r) = running.get(&cc.cage) {
            if r != (cc.split, cc.speed_gbps) {
                drifts.push(CageDrift {
                    cage: cc.cage,
                    running: r,
                    desired: (cc.split, cc.speed_gbps),
                });
            }
        }
    }
    Ok(drifts)
}

pub fn parse_config_bcm(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

pub fn derive_porttab_from_config_bcm(
    bcm_params: &BTreeMap<String, String>,
) -> Result<Vec<PortEntry>, String> {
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

        let cage = ((phys_lane - 1) / 4) + 1;
        let subport = (phys_lane - 1) % 4;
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
                format!("ce{}", cage - 1)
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
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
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
    fn generates_exact_ix1_bcm_config_and_porttab_from_devlink_and_interfaces() {
        let devlink = "# QCT T7032-IX1 breakout cages
port split swp1 count 4
port split swp2 count 4
port split swp3 count 4
port split swp30 count 4
port split swp31 count 4
";
        let splits = parse_devlink_conf(devlink).unwrap();
        assert_eq!(splits.len(), 5);
        assert!(parse_devlink_conf("port split swp1s0 count 4").is_err());
        assert!(parse_devlink_conf("port split swp1 count 8").is_err());

        let intf_txt = "
auto lo swp2s0 swp30s1.10 swp32.100 swp32.400
iface swp32 inet manual
    link-speed 40000
    link-duplex full
    link-autoneg off
iface swp31s0 inet manual
    link-speed 10000
    link-duplex full
    link-autoneg off
";
        let intf = parse_interfaces_text_with_base(intf_txt, Path::new("/etc/network")).unwrap();
        let cages = resolve_qct_ix1_cages(&splits, &intf).unwrap();
        assert_eq!(cages.len(), 32);

        let base_bcm = "mdio_output_delay=15
l3_alpm_enable=2
buf.queue0.qgroup_id=-1
buf.mqueue0.guarantee_cpu0=546
buf.prigroup0.guarantee_cpu0=45
buf.map.pri.prigroup_cpu0=0,0,2,0,0,0,0,7,0,0,0,0,0,0,0,0
dport_map_enable=1
phy_ext_rom_boot=0
portmap_999.0=1:10
buf.queue0.guarantee_xe999=2
pbmp_xport_xe.0=0x1
";
        let (generated, porttab) = render_qct_ix1_bcm_config(base_bcm, &cages);
        let params = parse_config_bcm(&generated);

        // Stale per-port keys stripped, _cpu0 and global keys retained
        assert!(!params.contains_key("portmap_999.0"));
        assert!(!params.contains_key("buf.queue0.guarantee_xe999"));
        assert_eq!(params.get("l3_alpm_enable").map(String::as_str), Some("2"));
        assert_eq!(params.get("buf.mqueue0.guarantee_cpu0").map(String::as_str), Some("546"));
        assert_eq!(params.get("buf.prigroup0.guarantee_cpu0").map(String::as_str), Some("45"));
        assert_eq!(params.get("dport_map_enable").map(String::as_str), Some("1"));
        assert_eq!(params.get("phy_ext_rom_boot").map(String::as_str), Some("0"));

        // Exact switch-a pbmp masks
        assert_eq!(
            params.get("pbmp_xport_xe.0").map(String::as_str),
            Some("0x7fc4444411111fff04444444422222222")
        );
        assert_eq!(
            params.get("pbmp_valid.0").map(String::as_str),
            Some("0x87fc4444611111fff84444444622222223")
        );
        assert_eq!(
            params.get("pbmp_oversubscribe.0").map(String::as_str),
            Some("0x7fc4444411111fff04444444422222222")
        );

        // Exact 47 PortEntry records
        assert_eq!(porttab.len(), 47);
        let expected_ports: &[(&str, &str, i32)] = &[
            ("swp1s0", "xe68", 68), ("swp1s1", "xe69", 69), ("swp1s2", "xe70", 70), ("swp1s3", "xe71", 71),
            ("swp2s0", "xe72", 72), ("swp2s1", "xe73", 73), ("swp2s2", "xe74", 74), ("swp2s3", "xe75", 75),
            ("swp3s0", "xe76", 76), ("swp3s1", "xe77", 77), ("swp3s2", "xe78", 78), ("swp3s3", "xe79", 79),
            ("swp4", "ce80", 80), ("swp5", "ce46", 46), ("swp6", "ce42", 42), ("swp7", "ce54", 54),
            ("swp8", "ce50", 50), ("swp9", "ce62", 62), ("swp10", "ce58", 58), ("swp11", "ce38", 38),
            ("swp12", "ce34", 34), ("swp13", "ce84", 84), ("swp14", "ce88", 88), ("swp15", "ce92", 92),
            ("swp16", "ce96", 96), ("swp17", "ce102", 102), ("swp18", "ce106", 106), ("swp19", "ce110", 110),
            ("swp20", "ce114", 114), ("swp21", "ce29", 29), ("swp22", "ce25", 25), ("swp23", "ce5", 5),
            ("swp24", "ce1", 1), ("swp25", "ce13", 13), ("swp26", "ce9", 9), ("swp27", "ce21", 21),
            ("swp28", "ce17", 17), ("swp29", "ce118", 118),
            ("swp30s0", "xe122", 122), ("swp30s1", "xe123", 123), ("swp30s2", "xe124", 124), ("swp30s3", "xe125", 125),
            ("swp31s0", "xe126", 126), ("swp31s1", "xe127", 127), ("swp31s2", "xe128", 128), ("swp31s3", "xe129", 129),
            ("swp32", "xe130", 130),
        ];
        for (pe, &(li, si, lp)) in porttab.iter().zip(expected_ports.iter()) {
            assert_eq!(pe.linux_intf, li);
            assert_eq!(pe.sdk_intf, si);
            assert_eq!(pe.logical_port.as_raw(), lp);
        }

        // Exact SerDes polarities & lane maps for swp1s0..swp1s3, swp4, swp24, swp30s0..swp32
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_68.0").unwrap(), "0x0001");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_68.0").unwrap(), "0x0000");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_69.0").unwrap(), "0x0001");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_69.0").unwrap(), "0x0001");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_70.0").unwrap(), "0x0000");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_70.0").unwrap(), "0x0000");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_71.0").unwrap(), "0x0001");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_71.0").unwrap(), "0x0001");
        assert_eq!(params.get("xgxs_rx_lane_map_68.0").unwrap(), "0x1230");
        assert_eq!(params.get("xgxs_tx_lane_map_68.0").unwrap(), "0x3012");

        assert_eq!(params.get("portmap_80.0").unwrap(), "77:100");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_80.0").unwrap(), "0x0005");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_80.0").unwrap(), "0x0000");
        assert_eq!(params.get("xgxs_rx_lane_map_80.0").unwrap(), "0x2130");
        assert_eq!(params.get("xgxs_tx_lane_map_80.0").unwrap(), "0x3210");

        assert_eq!(params.get("portmap_1.0").unwrap(), "1:100");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_1.0").unwrap(), "0x000a");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_1.0").unwrap(), "0x0007");
        assert_eq!(params.get("xgxs_rx_lane_map_1.0").unwrap(), "0x3120");
        assert_eq!(params.get("xgxs_tx_lane_map_1.0").unwrap(), "0x1230");

        assert_eq!(params.get("portmap_122.0").unwrap(), "117:10");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_122.0").unwrap(), "0x0000");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_122.0").unwrap(), "0x0001");
        assert_eq!(params.get("serdes_if_type_122").unwrap(), "16");
        assert_eq!(params.get("portmap_130.0").unwrap(), "125:40");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_130.0").unwrap(), "0x000a");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_130.0").unwrap(), "0x0003");
        assert_eq!(params.get("xgxs_rx_lane_map_130.0").unwrap(), "0x0321");
        assert_eq!(params.get("xgxs_tx_lane_map_130.0").unwrap(), "0x3021");
        assert_eq!(params.get("serdes_if_type_130").unwrap(), "16");
        assert_eq!(params.get("buf.queue0.guarantee_xe130").unwrap(), "8");
        assert_eq!(params.get("buf.prigroup0.guarantee_xe130").unwrap(), "460");
        assert_eq!(params.get("buf.prigroup0.guarantee_ce80").unwrap(), "1150");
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
        let cages = resolve_qct_ix1_cages(&splits, &intf).unwrap();
        let (running_bcm, _) = render_qct_ix1_bcm_config("l3_alpm_enable=2\n", &cages);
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

}

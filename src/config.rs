use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use crate::platform::{
    parse_port_cage_and_subport, qct_t7032_ix1_cage, qct_t7032_ix1_cage_by_phys_lane,
};
use crate::sdk::FieldEntrySpec;
use crate::types::{FieldActionKind, FieldGroupId, FieldRule, LogicalPort, PolicerSpec};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclTable {
    Iptables,
    Ip6tables,
    Ebtables,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclRule {
    pub file: String,
    pub table: AclTable,
    pub chain: String,
    pub in_intf: Option<String>,
    pub src_cidr: Option<String>,
    pub dst_cidr: Option<String>,
    pub proto: Option<String>,
    pub sport: Option<String>,
    pub dport: Option<String>,
    pub dst_mac: Option<String>,
    pub addrtype: Option<String>,
    pub icmp_type: Option<String>,
    pub unsupported_qualifiers: Vec<String>,
    pub action: FieldActionKind,
    pub gid: FieldGroupId,
    pub raw: String,
}

#[derive(Debug, Clone)]
pub struct RefConfig {
    pub bcm_params: BTreeMap<String, String>,
    pub porttab: Vec<PortEntry>,
    pub datapath_cmds: Vec<DatapathCmd>,
    pub acl_rules: Vec<AclRule>,
    pub generated_bcm_text: Option<String>,
}

impl RefConfig {
    pub fn load_from_dir(ref_dir: &Path) -> Result<Self, String> {
        let cfg_dir = ref_dir.join("etc/lypy-switchd");
        let bcm_path = cfg_dir.join("config.bcm");
        let porttab_path = cfg_dir.join("porttab");
        let datapath_path = cfg_dir.join("rc.datapath_0");
        let acl_dir = cfg_dir.join("acl/policy.d");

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

        let mut acl_rules = Vec::new();
        let rules_v4_path = ref_dir.join("etc/iptables/rules.v4");
        let rules_v6_path = ref_dir.join("etc/iptables/rules.v6");
        let ebtables_path = ref_dir.join("etc/ebtables.conf");

        if rules_v4_path.exists() || rules_v6_path.exists() {
            for (path, fname, table) in [
                (&rules_v4_path, "rules.v4", AclTable::Iptables),
                (&rules_v6_path, "rules.v6", AclTable::Ip6tables),
                (&ebtables_path, "ebtables.conf", AclTable::Ebtables),
            ] {
                if path.exists() {
                    let txt = fs::read_to_string(path)
                        .map_err(|e| format!("read {}: {}", path.display(), e))?;
                    acl_rules.extend(parse_iptables_restore_file(fname, table, &txt)?);
                }
            }
        } else {
            for fname in [
                "00control_plane.rules",
                "98sec.rules",
                "99control_plane_catch_all.rules",
            ] {
                let p = acl_dir.join(fname);
                let txt = fs::read_to_string(&p)
                    .map_err(|e| format!("read {}: {}", p.display(), e))?;
                acl_rules.extend(parse_acl_file(fname, &txt)?);
            }
        }

        Ok(Self {
            bcm_params,
            porttab,
            datapath_cmds,
            acl_rules,
            generated_bcm_text,
        })
    }

    pub fn to_field_entries(&self, port_map: &BTreeMap<String, LogicalPort>) -> Vec<FieldEntrySpec> {
        let mut out = Vec::with_capacity(self.acl_rules.len());
        for (idx, rule) in self.acl_rules.iter().enumerate() {
            let is_drop = matches!(rule.action, FieldActionKind::Drop);
            let mut drop_blockers: Vec<String> = rule.unsupported_qualifiers.clone();

            let in_port = match rule.in_intf.as_deref() {
                None => None,
                Some(iface) if iface.ends_with('+') => None,
                Some(iface) => match port_map.get(iface).copied() {
                    Some(lp) => Some(lp),
                    None => {
                        if is_drop {
                            drop_blockers.push(format!("unknown -i {}", iface));
                        }
                        None
                    }
                },
            };

            let ip_proto = match rule.proto.as_deref() {
                None => None,
                Some(p) if rule.gid == FieldGroupId::L2Ebtables => {
                    let _ = p;
                    None
                }
                Some(p) => match parse_proto(p) {
                    Some(v) => Some(v),
                    None => {
                        if is_drop {
                            drop_blockers.push(format!("unknown -p {}", p));
                        }
                        None
                    }
                },
            };

            let l4_src_port = match rule.sport.as_deref() {
                None => None,
                Some(p) => match parse_l4_port(p) {
                    Some(v) => Some(v),
                    None => {
                        if is_drop {
                            drop_blockers.push(format!("unknown --sport {}", p));
                        }
                        None
                    }
                },
            };
            let l4_dst_port = match rule.dport.as_deref() {
                None => None,
                Some(p) => match parse_l4_port(p) {
                    Some(v) => Some(v),
                    None => {
                        if is_drop {
                            drop_blockers.push(format!("unknown --dport {}", p));
                        }
                        None
                    }
                },
            };
            let icmp_type_code = match rule.icmp_type.as_deref() {
                None => None,
                Some(t) => match parse_icmp_type_code(rule.table, t) {
                    Some(v) => Some(v),
                    None => {
                        if is_drop {
                            drop_blockers.push(format!("unknown --icmp-type {}", t));
                        }
                        None
                    }
                },
            };

            if is_drop && let Some(at) = &rule.addrtype {
                drop_blockers.push(format!("--dst-type {}", at));
            }

            let typed_rule = match rule.gid {
                FieldGroupId::Ipv4Sec => {
                    let src_ip = match rule.src_cidr.as_deref() {
                        None => None,
                        Some(c) => match parse_v4_cidr(c) {
                            Some(v) => Some(v),
                            None => {
                                if is_drop {
                                    drop_blockers.push(format!("invalid -s {}", c));
                                }
                                None
                            }
                        },
                    };
                    let dst_ip = match rule.dst_cidr.as_deref() {
                        None => None,
                        Some(c) => match parse_v4_cidr(c) {
                            Some(v) => Some(v),
                            None => {
                                if is_drop {
                                    drop_blockers.push(format!("invalid -d {}", c));
                                }
                                None
                            }
                        },
                    };
                    FieldRule::Ipv4Sec {
                        in_port,
                        src_ip,
                        dst_ip,
                        ip_proto,
                        l4_src_port,
                        l4_dst_port,
                        icmp_type_code,
                        action: rule.action.clone(),
                    }
                }
                FieldGroupId::Ipv6Sec => {
                    let src_ip6 = match rule.src_cidr.as_deref() {
                        None => None,
                        Some(c) => match parse_v6_cidr(c) {
                            Some(v) => Some(v),
                            None => {
                                if is_drop {
                                    drop_blockers.push(format!("invalid -s {}", c));
                                }
                                None
                            }
                        },
                    };
                    let dst_ip6 = match rule.dst_cidr.as_deref() {
                        None => None,
                        Some(c) => match parse_v6_cidr(c) {
                            Some(v) => Some(v),
                            None => {
                                if is_drop {
                                    drop_blockers.push(format!("invalid -d {}", c));
                                }
                                None
                            }
                        },
                    };
                    FieldRule::Ipv6Sec {
                        in_port,
                        src_ip6,
                        dst_ip6,
                        ip_proto,
                        l4_src_port,
                        l4_dst_port,
                        icmp_type_code,
                        action: rule.action.clone(),
                    }
                }
                FieldGroupId::ControlPlane => {
                    if is_drop && (rule.src_cidr.is_some() || rule.dst_cidr.is_some()) {
                        drop_blockers.push("ip cidr in ControlPlane group".to_string());
                    }
                    FieldRule::ControlPlane {
                        in_port,
                        ip_proto,
                        l4_src_port,
                        l4_dst_port,
                        icmp_type_code,
                        action: rule.action.clone(),
                    }
                }
                FieldGroupId::L2Ebtables => {
                    let ether_type = match rule.proto.as_deref() {
                        None => None,
                        Some(p) => match parse_ethertype(p) {
                            Some(v) => Some(v),
                            None => {
                                if is_drop {
                                    drop_blockers.push(format!("unknown ethertype {}", p));
                                }
                                None
                            }
                        },
                    };
                    let dst_mac = match rule.dst_mac.as_deref() {
                        None => None,
                        Some(m) => match parse_mac_mask(m) {
                            Some(v) => Some(v),
                            None => {
                                if is_drop {
                                    drop_blockers.push(format!("invalid dst_mac {}", m));
                                }
                                None
                            }
                        },
                    };
                    FieldRule::L2Ebtables {
                        in_port,
                        ether_type,
                        dst_mac,
                        action: rule.action.clone(),
                    }
                }
            };

            if is_drop && !drop_blockers.is_empty() {
                eprintln!(
                    "WARN: refusing to widen hardware DROP rule ({}: {}): unsupported qualifiers [{}]",
                    rule.file,
                    rule.raw,
                    drop_blockers.join(", ")
                );
                continue;
            }

            out.push(FieldEntrySpec {
                unit: 0,
                entry_id: (idx + 1) as i32,
                priority: 1000 - (idx as i32),
                rule: typed_rule,
                description: format!("{}: {}", rule.file, rule.raw),
            });
        }
        out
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

fn expand_vars(s: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            let name = &s[start..end];
            if let Some(val) = vars.get(name) {
                out.push_str(val);
            } else {
                out.push('$');
                out.push_str(name);
            }
            i = end;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn parse_class_id(s: &str) -> Option<u32> {
    let part = match s.split_once(':') {
        Some((_, minor)) => minor,
        None => s,
    };
    part.parse::<u32>().ok()
}

fn parse_limit_rate_pps(s: &str) -> Option<u32> {
    if let Some((num_s, unit)) = s.split_once('/') {
        let num = num_s.parse::<u32>().ok()?;
        match unit {
            "s" | "sec" | "second" => Some(num),
            "m" | "min" | "minute" => Some((num / 60).max(u32::from(num > 0))),
            "h" | "hr" | "hour" => Some((num / 3600).max(u32::from(num > 0))),
            "d" | "day" => Some((num / 86400).max(u32::from(num > 0))),
            _ => None,
        }
    } else {
        s.parse::<u32>().ok()
    }
}

enum ParsedIptablesTarget {
    Offload(FieldActionKind),
    #[allow(dead_code)]
    SkipNonOffloadable(&'static str),
    UnknownTarget(String),
}

fn classify_iptables_target(
    target: &str,
    policer: Option<PolicerSpec>,
    class_id: Option<u32>,
) -> ParsedIptablesTarget {
    match target {
        "DROP" | "REJECT" => ParsedIptablesTarget::Offload(FieldActionKind::Drop),
        "ACCEPT" if policer.is_some() => ParsedIptablesTarget::Offload(FieldActionKind::Police {
            policer,
            class_id,
        }),
        "ACCEPT" => ParsedIptablesTarget::Offload(FieldActionKind::Accept),
        "CLASSIFY" | "classify" | "SETCLASS" | "setclass" if policer.is_some() => {
            ParsedIptablesTarget::Offload(FieldActionKind::Police {
                policer,
                class_id,
            })
        }
        "CLASSIFY" | "classify" | "SETCLASS" | "setclass" => {
            ParsedIptablesTarget::Offload(FieldActionKind::SetClass(class_id.unwrap_or(0)))
        }
        "POLICE" | "police" => ParsedIptablesTarget::Offload(FieldActionKind::Police {
            policer,
            class_id,
        }),
        "COPY_TO_CPU" | "copy_to_cpu" => ParsedIptablesTarget::Offload(FieldActionKind::CopyToCpu),
        "" => ParsedIptablesTarget::SkipNonOffloadable("missing target"),
        "RETURN" => ParsedIptablesTarget::SkipNonOffloadable("RETURN"),
        "LOG" => ParsedIptablesTarget::SkipNonOffloadable("LOG"),
        "NFLOG" => ParsedIptablesTarget::SkipNonOffloadable("NFLOG"),
        "ULOG" => ParsedIptablesTarget::SkipNonOffloadable("ULOG"),
        "CT" => ParsedIptablesTarget::SkipNonOffloadable("CT"),
        "NOTRACK" => ParsedIptablesTarget::SkipNonOffloadable("NOTRACK"),
        other => ParsedIptablesTarget::UnknownTarget(other.to_string()),
    }
}

fn parse_acl_rule_line(fname: &str, cur_table: AclTable, expanded: &str, rules: &mut Vec<AclRule>) {
    let tokens: Vec<&str> = expanded.split_whitespace().collect();
    if tokens.len() < 2 {
        return;
    }
    let chains_raw = tokens[1];
    let mut idx = 2;
    if tokens[0] == "-I" && idx < tokens.len() && tokens[idx].chars().all(|c| c.is_ascii_digit()) {
        idx += 1;
    }

    let mut in_intf = None;
    let mut src_list: Vec<String> = Vec::new();
    let mut dst_list: Vec<String> = Vec::new();
    let mut proto = None;
    let mut sport = None;
    let mut dport = None;
    let mut dst_mac = None;
    let mut addrtype = None;
    let mut icmp_type = None;
    let mut unsupported_qualifiers: Vec<String> = Vec::new();
    let mut target = String::new();
    let mut police_rate = 0u32;
    let mut police_burst = 0u32;
    let mut class_id: Option<u32> = None;

    while idx < tokens.len() {
        match tokens[idx] {
            "!" => {
                if idx + 2 < tokens.len() && tokens[idx + 1].starts_with('-') && !tokens[idx + 2].starts_with('-') {
                    unsupported_qualifiers.push(format!("! {} {}", tokens[idx + 1], tokens[idx + 2]));
                    idx += 3;
                    continue;
                } else if idx + 1 < tokens.len() {
                    unsupported_qualifiers.push(format!("! {}", tokens[idx + 1]));
                    idx += 2;
                    continue;
                } else {
                    unsupported_qualifiers.push("!".to_string());
                }
            }
            "-i" | "--in-interface" => {
                if idx + 1 < tokens.len() {
                    in_intf = Some(tokens[idx + 1].to_string());
                    idx += 2;
                    continue;
                }
            }
            "-s" | "--source" => {
                if idx + 1 < tokens.len() {
                    for part in tokens[idx + 1].split(',') {
                        src_list.push(part.to_string());
                    }
                    idx += 2;
                    continue;
                }
            }
            "-p" | "--protocol" => {
                if idx + 1 < tokens.len() {
                    proto = Some(tokens[idx + 1].to_string());
                    idx += 2;
                    continue;
                }
            }
            "--sport" | "--source-port" => {
                if idx + 1 < tokens.len() {
                    sport = Some(tokens[idx + 1].to_string());
                    idx += 2;
                    continue;
                }
            }
            "--dport" | "--destination-port" => {
                if idx + 1 < tokens.len() {
                    dport = Some(tokens[idx + 1].to_string());
                    idx += 2;
                    continue;
                }
            }
            "-d" | "--destination" => {
                if idx + 1 < tokens.len() {
                    if cur_table == AclTable::Ebtables {
                        dst_mac = Some(tokens[idx + 1].to_string());
                    } else {
                        for part in tokens[idx + 1].split(',') {
                            dst_list.push(part.to_string());
                        }
                    }
                    idx += 2;
                    continue;
                }
            }
            "-m" => {
                if idx + 1 < tokens.len() {
                    let module = tokens[idx + 1];
                    match module {
                        "limit" | "tcp" | "udp" | "icmp" | "icmp6" | "addrtype" => {}
                        other => unsupported_qualifiers.push(format!("-m {}", other)),
                    }
                    idx += 2;
                    continue;
                }
            }
            "--dst-type" => {
                if idx + 1 < tokens.len() {
                    addrtype = Some(tokens[idx + 1].to_string());
                    idx += 2;
                    continue;
                }
            }
            "--icmp-type" | "--icmpv6-type" => {
                if idx + 1 < tokens.len() {
                    icmp_type = Some(tokens[idx + 1].to_string());
                    idx += 2;
                    continue;
                }
            }
            "-j" => {
                if idx + 1 < tokens.len() {
                    target = tokens[idx + 1].to_string();
                    idx += 2;
                    continue;
                }
            }
            "--class" | "--set-class" => {
                if idx + 1 < tokens.len() {
                    class_id = parse_class_id(tokens[idx + 1]);
                    idx += 2;
                    continue;
                }
            }
            "--set-mode" => {
                if idx + 1 < tokens.len() {
                    idx += 2;
                    continue;
                }
            }
            "--set-rate" | "--limit" => {
                if idx + 1 < tokens.len() {
                    police_rate = parse_limit_rate_pps(tokens[idx + 1]).unwrap_or(0);
                    idx += 2;
                    continue;
                }
            }
            "--set-burst" | "--limit-burst" => {
                if idx + 1 < tokens.len() {
                    police_burst = tokens[idx + 1].parse::<u32>().unwrap_or(0);
                    idx += 2;
                    continue;
                }
            }
            other => {
                if other.starts_with('-') && idx + 1 < tokens.len() && !tokens[idx + 1].starts_with('-') && tokens[idx + 1] != "!" {
                    unsupported_qualifiers.push(format!("{} {}", other, tokens[idx + 1]));
                    idx += 2;
                    continue;
                } else {
                    unsupported_qualifiers.push(other.to_string());
                }
            }
        }
        idx += 1;
    }

    let policer = PolicerSpec::new(
        police_rate,
        (police_burst > 0).then_some(police_burst),
    );

    let action = match classify_iptables_target(
        target.as_str(),
        policer,
        class_id,
    ) {
        ParsedIptablesTarget::Offload(action) => action,
        ParsedIptablesTarget::SkipNonOffloadable(_) => return,
        ParsedIptablesTarget::UnknownTarget(unknown) => {
            eprintln!(
                "WARN: skipping ACL rule with unrecognised target {:?} ({}: {})",
                unknown, fname, expanded
            );
            return;
        }
    };

    let srcs: Vec<Option<String>> = if src_list.is_empty() {
        vec![None]
    } else {
        src_list.into_iter().map(Some).collect()
    };
    let dsts: Vec<Option<String>> = if dst_list.is_empty() {
        vec![None]
    } else {
        dst_list.into_iter().map(Some).collect()
    };

    for chain in chains_raw.split(',') {
        for src in &srcs {
            for dst in &dsts {
                let gid = classify_acl_gid(
                    cur_table,
                    chain,
                    &action,
                    fname,
                    src.is_some() || dst.is_some(),
                );
                rules.push(AclRule {
                    file: fname.to_string(),
                    table: cur_table,
                    chain: chain.to_string(),
                    in_intf: in_intf.clone(),
                    src_cidr: src.clone(),
                    dst_cidr: dst.clone(),
                    proto: proto.clone(),
                    sport: sport.clone(),
                    dport: dport.clone(),
                    dst_mac: dst_mac.clone(),
                    addrtype: addrtype.clone(),
                    icmp_type: icmp_type.clone(),
                    unsupported_qualifiers: unsupported_qualifiers.clone(),
                    action: action.clone(),
                    gid,
                    raw: expanded.to_string(),
                });
            }
        }
    }
}

pub fn parse_iptables_restore_file(
    fname: &str,
    default_table: AclTable,
    text: &str,
) -> Result<Vec<AclRule>, String> {
    let mut rules = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty()
            || t.starts_with('#')
            || t == "COMMIT"
            || t.starts_with('*')
            || t.starts_with(':')
        {
            continue;
        }
        parse_acl_rule_line(fname, default_table, t, &mut rules);
    }
    Ok(rules)
}

pub fn parse_acl_file(fname: &str, text: &str) -> Result<Vec<AclRule>, String> {
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut table: Option<AclTable> = None;
    let mut rules = Vec::new();

    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        match t {
            "[iptables]" => {
                table = Some(AclTable::Iptables);
                continue;
            }
            "[ip6tables]" => {
                table = Some(AclTable::Ip6tables);
                continue;
            }
            "[ebtables]" => {
                table = Some(AclTable::Ebtables);
                continue;
            }
            _ => {}
        }
        if table.is_none() {
            if let Some((k, v)) = t.split_once('=') {
                vars.insert(k.trim().to_string(), v.trim().to_string());
                continue;
            }
        }
        let cur_table = match table {
            Some(tb) => tb,
            None => continue,
        };
        let expanded = expand_vars(t, &vars);
        parse_acl_rule_line(fname, cur_table, &expanded, &mut rules);
    }

    Ok(rules)
}

fn classify_acl_gid(table: AclTable, chain: &str, action: &FieldActionKind, fname: &str, has_src_cidr: bool) -> FieldGroupId {
    if table == AclTable::Ebtables {
        return FieldGroupId::L2Ebtables;
    }
    if has_src_cidr {
        return if table == AclTable::Ip6tables {
            FieldGroupId::Ipv6Sec
        } else {
            FieldGroupId::Ipv4Sec
        };
    }
    match action {
        FieldActionKind::SetClass(_) | FieldActionKind::Police { .. } => FieldGroupId::ControlPlane,
        _ => {
            if fname == "99control_plane_catch_all.rules" || (chain == "INPUT" && fname == "00control_plane.rules") {
                FieldGroupId::ControlPlane
            } else if table == AclTable::Ip6tables {
                FieldGroupId::Ipv6Sec
            } else {
                FieldGroupId::Ipv4Sec
            }
        }
    }
}

fn parse_v4_cidr(cidr: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (ip_s, plen) = if let Some((a, b)) = cidr.split_once('/') {
        (a, b.parse::<u8>().ok()?)
    } else {
        (cidr, 32)
    };
    let ip: Ipv4Addr = ip_s.parse().ok()?;
    let mask_u32 = if plen == 0 { 0 } else if plen >= 32 { !0u32 } else { (!0u32) << (32 - plen) };
    Some((ip, Ipv4Addr::from(mask_u32)))
}

fn parse_v6_cidr(cidr: &str) -> Option<(Ipv6Addr, Ipv6Addr)> {
    let (ip_s, plen) = if let Some((a, b)) = cidr.split_once('/') {
        (a, b.parse::<u8>().ok()?)
    } else {
        (cidr, 128)
    };
    let ip: Ipv6Addr = ip_s.parse().ok()?;
    let mut octs = [0u8; 16];
    let mut rem = plen.min(128);
    for b in &mut octs {
        if rem >= 8 {
            *b = 0xff;
            rem -= 8;
        } else if rem > 0 {
            *b = 0xffu8 << (8 - rem);
            rem = 0;
        }
    }
    Some((ip, Ipv6Addr::from(octs)))
}

fn parse_proto(p: &str) -> Option<u8> {
    match p {
        "icmp" => Some(1),
        "igmp" => Some(2),
        "tcp" => Some(6),
        "udp" => Some(17),
        "ipv6-icmp" => Some(58),
        "ospf" => Some(89),
        "pim" => Some(103),
        "vrrp" => Some(112),
        _ => p.parse::<u8>().ok(),
    }
}

fn parse_l4_port(p: &str) -> Option<(u16, u16)> {
    let first = p.split(':').next().unwrap_or(p);
    let port = match first {
        "bgp" => 179,
        _ => first.parse::<u16>().ok()?,
    };
    Some((port, 0xffff))
}

fn parse_ethertype(p: &str) -> Option<u16> {
    let lower = p.trim().to_ascii_lowercase();
    match lower.as_str() {
        "ipv4" | "0x0800" | "0x800" => Some(0x0800),
        "ipv6" | "0x86dd" => Some(0x86dd),
        "arp" | "0x0806" | "0x806" => Some(0x0806),
        other => {
            if let Some(hex) = other.strip_prefix("0x") {
                u16::from_str_radix(hex, 16).ok()
            } else {
                other.parse::<u16>().ok()
            }
        }
    }
}

fn parse_icmp_type_code(table: AclTable, s: &str) -> Option<(u16, u16)> {
    let lower = s.trim().to_ascii_lowercase();
    if let Some((ty_s, code_s)) = lower.split_once('/') {
        let ty = ty_s.parse::<u8>().ok()?;
        let code = code_s.parse::<u8>().ok()?;
        return Some((((ty as u16) << 8) | (code as u16), 0xffff));
    }
    if let Ok(ty) = lower.parse::<u8>() {
        return Some(((ty as u16) << 8, 0xff00));
    }
    let ty_opt: Option<u8> = match lower.as_str() {
        "echo-reply" | "pong" => Some(if table == AclTable::Ip6tables { 129 } else { 0 }),
        "destination-unreachable" => Some(if table == AclTable::Ip6tables { 1 } else { 3 }),
        "echo-request" | "ping" => Some(if table == AclTable::Ip6tables { 128 } else { 8 }),
        "router-advertisement" => Some(if table == AclTable::Ip6tables { 134 } else { 9 }),
        "router-solicitation" => Some(if table == AclTable::Ip6tables { 133 } else { 10 }),
        "time-exceeded" | "ttl-exceeded" => Some(if table == AclTable::Ip6tables { 3 } else { 11 }),
        "parameter-problem" => Some(if table == AclTable::Ip6tables { 4 } else { 12 }),
        "timestamp-request" => Some(13),
        "timestamp-reply" => Some(14),
        "packet-too-big" => Some(2),
        "neighbor-solicitation" | "neighbour-solicitation" => Some(135),
        "neighbor-advertisement" | "neighbour-advertisement" => Some(136),
        "redirect" => Some(if table == AclTable::Ip6tables { 137 } else { 5 }),
        _ => None,
    };
    ty_opt.map(|ty| ((ty as u16) << 8, 0xff00))
}

fn parse_mac_mask(s: &str) -> Option<([u8; 6], [u8; 6])> {
    if let Some((m_s, mask_s)) = s.split_once('/') {
        let mac = parse_mac_bytes(m_s)?;
        let mask = parse_mac_bytes(mask_s)?;
        Some((mac, mask))
    } else {
        let mac = parse_mac_bytes(s)?;
        Some((mac, [0xff; 6]))
    }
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
    fn parses_iptables_restore_classify_and_limit() {
        let txt = "# Generated by iptables-save
*mangle
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
-A INPUT -p tcp --dport 179 -j CLASSIFY --set-class 0:7
-A INPUT -p udp --dport 3784 -j CLASSIFY --set-class 1:5
-A INPUT -p tcp --dport 22 -m limit --limit 250/s -j CLASSIFY --set-class 0:6
COMMIT
*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
-A FORWARD -i swp+ -s 240.0.0.0/5 -j DROP
-A INPUT -p icmp -m limit --limit 400/sec --limit-burst 100 -j ACCEPT
COMMIT
*raw
:PREROUTING ACCEPT [0:0]
COMMIT
*nat
:POSTROUTING ACCEPT [0:0]
COMMIT
";
        let rules = parse_iptables_restore_file("rules.v4", AclTable::Iptables, txt).unwrap();
        assert_eq!(rules.len(), 5);

        assert_eq!(rules[0].action, FieldActionKind::SetClass(7));
        assert_eq!(rules[0].gid, FieldGroupId::ControlPlane);
        assert_eq!(rules[0].dport.as_deref(), Some("179"));

        assert_eq!(rules[1].action, FieldActionKind::SetClass(5));
        assert_eq!(rules[1].gid, FieldGroupId::ControlPlane);

        assert_eq!(
            rules[2].action,
            FieldActionKind::Police {
                policer: PolicerSpec::new(250, None),
                class_id: Some(6),
            }
        );
        assert_eq!(rules[2].gid, FieldGroupId::ControlPlane);

        assert_eq!(rules[3].action, FieldActionKind::Drop);
        assert_eq!(rules[3].gid, FieldGroupId::Ipv4Sec);
        assert_eq!(rules[3].src_cidr.as_deref(), Some("240.0.0.0/5"));

        assert_eq!(
            rules[4].action,
            FieldActionKind::Police {
                policer: PolicerSpec::new(400, Some(100)),
                class_id: None,
            }
        );
        assert_eq!(rules[4].gid, FieldGroupId::ControlPlane);
    }

    #[test]
    fn loads_declarative_config_without_porttab_or_datapath() {
        let tmp = std::env::temp_dir().join(format!(
            "lypy-switchd-config-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("etc/lypy-switchd")).unwrap();
        fs::create_dir_all(tmp.join("etc/iptables")).unwrap();

        fs::write(
            tmp.join("etc/lypy-switchd/config.bcm"),
            "portmap_1=1:10
portmap_2=2:10
portmap_5=5:40
portmap_130=125:100
",
        )
        .unwrap();

        fs::write(
            tmp.join("etc/iptables/rules.v4"),
            "*mangle
:INPUT ACCEPT [0:0]
-A INPUT -p tcp --dport 179 -j CLASSIFY --set-class 0:7
COMMIT
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p icmp -m limit --limit 400/sec --limit-burst 100 -j ACCEPT
-A FORWARD -s 127.0.0.0/8 -j DROP
COMMIT
",
        )
        .unwrap();

        fs::write(
            tmp.join("etc/iptables/rules.v6"),
            "*filter
:FORWARD ACCEPT [0:0]
-A FORWARD -s ::1/128 -j DROP
COMMIT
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

        assert_eq!(cfg.acl_rules.len(), 4);
        assert!(cfg.acl_rules.iter().any(|r| r.table == AclTable::Iptables && r.action == FieldActionKind::SetClass(7)));
        assert!(cfg.acl_rules.iter().any(|r| r.table == AclTable::Iptables && r.action == FieldActionKind::Police { policer: PolicerSpec::new(400, Some(100)), class_id: None }));
        assert!(cfg.acl_rules.iter().any(|r| r.table == AclTable::Iptables && r.gid == FieldGroupId::Ipv4Sec));
        assert!(cfg.acl_rules.iter().any(|r| r.table == AclTable::Ip6tables && r.gid == FieldGroupId::Ipv6Sec));
    }

    #[test]
    fn expands_martian_acl_vars_into_gids() {
        let txt = "
INGRESS_INTF = swp+
INNFWD_CHAIN = INPUT,FORWARD
MARTIAN_SOURCES_4 = 240.0.0.0/5,127.0.0.0/8
[iptables]
-A $INNFWD_CHAIN --in-interface $INGRESS_INTF -s $MARTIAN_SOURCES_4 -j DROP
-A INPUT -p tcp --dport bgp -j SETCLASS --class 7
-A INPUT -p tcp --dport 179 -j CLASSIFY --set-class 0:7
-A INPUT -p icmp -m limit --limit 400/sec --limit-burst 100 -j ACCEPT
[ip6tables]
-A FORWARD -s ::1/128 -j DROP
[ebtables]
-A INPUT -p ipv4 -j ACCEPT
";
        let rules = parse_acl_file("test.rules", txt).unwrap();
        // 2 chains * 2 v4 CIDRs (4 rules) + 1 SETCLASS + 1 CLASSIFY + 1 limit ACCEPT + 1 v6 DROP + 1 ebtables
        assert_eq!(rules.len(), 9);
        assert!(rules.iter().any(|r| r.gid == FieldGroupId::Ipv4Sec));
        assert!(rules.iter().any(|r| r.gid == FieldGroupId::Ipv6Sec));
        assert!(rules.iter().any(|r| r.gid == FieldGroupId::ControlPlane));
        assert!(rules.iter().any(|r| r.gid == FieldGroupId::L2Ebtables));
        assert!(rules.iter().any(|r| r.action == FieldActionKind::SetClass(7)));
        assert!(rules.iter().any(|r| r.action == FieldActionKind::Police {
            policer: PolicerSpec::new(400, Some(100)),
            class_id: None,
        }));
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

    #[test]
    fn compiles_switch_a_acl_policies_with_icmp_type_dst_ip_and_arp_ethertype() {
        let ctrl_txt = r#"
[ebtables]
-A INPUT --in-interface swp+ -p ARP -j POLICE --set-mode pkt --set-rate 400 --set-burst 400 --set-class 4
-A INPUT --in-interface swp+ -p ipv4 -d 01:00:5e:00:00:00/ff:ff:ff:00:00:00 -j POLICE --set-mode pkt --set-rate 1000 --set-burst 1000 --set-class 3
-A INPUT --in-interface swp+ -d 01:00:0c:cc:cc:cc -j POLICE --set-mode pkt --set-rate 2000 --set-burst 2000 --set-class 6

[iptables]
-A INPUT --in-interface swp+ -p icmp -j POLICE --set-mode pkt --set-rate 100 --set-burst 100 --set-class 2
-A INPUT --in-interface swp+ -d 224.0.0.0/24 -j POLICE --set-mode pkt --set-rate 2000 --set-burst 2000 --set-class 5
-A INPUT --in-interface swp+ -m addrtype --dst-type BROADCAST -j POLICE --set-mode pkt --set-rate 500 --set-burst 500 --set-class 1

[ip6tables]
-A INPUT --in-interface swp+ -p ipv6-icmp --icmpv6-type neighbour-solicitation -j POLICE --set-mode pkt --set-rate 1000 --set-burst 1000 --set-class 4
-A INPUT --in-interface swp+ -p ipv6-icmp --icmpv6-type neighbour-advertisement -j POLICE --set-mode pkt --set-rate 1000 --set-burst 1000 --set-class 4
-A INPUT --in-interface swp+ -p ipv6-icmp --icmpv6-type router-solicitation -j POLICE --set-mode pkt --set-rate 1000 --set-burst 1000 --set-class 4
-A INPUT --in-interface swp+ -p ipv6-icmp --icmpv6-type router-advertisement -j POLICE --set-mode pkt --set-rate 1000 --set-burst 1000 --set-class 4
"#;
        let sec_txt = r#"
BOGONS = 0.0.0.0/8,10.0.0.0/8,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/4,240.0.0.0/4
BOGONS6 = ::/128,::1/128,::ffff:0:0/96,::ffff:0.0.0.0/96,2001:db8::/32,fc00::/7,fe80::/10,ff00::/8

[iptables]
-A FORWARD,INPUT --in-interface swp31s0 -s $BOGONS -j DROP
-A FORWARD,INPUT --in-interface swp31s0 -p icmp --icmp-type timestamp-request -j DROP
-A FORWARD,INPUT --in-interface swp31s0 -p icmp --icmp-type timestamp-reply -j DROP

[ip6tables]
-A FORWARD,INPUT --in-interface swp31s0 -s $BOGONS6 -j DROP
"#;
        let catch_all_txt = r#"
[iptables]
-A INPUT --in-interface swp+ -j POLICE --set-mode pkt --set-rate 400 --set-burst 100 --set-class 0

[ip6tables]
-A INPUT --in-interface swp+ -j POLICE --set-mode pkt --set-rate 400 --set-burst 100 --set-class 0
"#;

        let mut acl_rules = Vec::new();
        acl_rules.extend(parse_acl_file("00control_plane.rules", ctrl_txt).unwrap());
        acl_rules.extend(parse_acl_file("98sec.rules", sec_txt).unwrap());
        acl_rules.extend(parse_acl_file("99control_plane_catch_all.rules", catch_all_txt).unwrap());

        for r in &acl_rules {
            if matches!(r.action, FieldActionKind::Drop) {
                assert!(
                    r.unsupported_qualifiers.is_empty(),
                    "drop rule unexpectedly had unsupported qualifiers: {:?} ({})",
                    r.unsupported_qualifiers,
                    r.raw
                );
            }
        }

        let cfg = RefConfig {
            bcm_params: BTreeMap::new(),
            porttab: Vec::new(),
            datapath_cmds: Vec::new(),
            acl_rules,
            generated_bcm_text: None,
        };
        let mut port_map = BTreeMap::new();
        port_map.insert("swp31s0".to_string(), LogicalPort::try_new(126).unwrap());
        let entries = cfg.to_field_entries(&port_map);

        // 1. Verify 98sec.rules ICMP timestamp drops carry exact IcmpTypeCode (no wildcard ICMP DROP!)
        let icmp_drops: Vec<_> = entries
            .iter()
            .filter_map(|e| match &e.rule {
                FieldRule::Ipv4Sec {
                    in_port,
                    ip_proto: Some(1),
                    icmp_type_code,
                    action: FieldActionKind::Drop,
                    ..
                } => Some((*in_port, *icmp_type_code)),
                _ => None,
            })
            .collect();
        assert_eq!(icmp_drops.len(), 4);
        assert!(icmp_drops.iter().all(|(p, tc)| *p == Some(LogicalPort::try_new(126).unwrap()) && tc.is_some()));
        assert_eq!(
            icmp_drops.iter().filter(|(_, tc)| *tc == Some((0x0d00, 0xff00))).count(),
            2
        );
        assert_eq!(
            icmp_drops.iter().filter(|(_, tc)| *tc == Some((0x0e00, 0xff00))).count(),
            2
        );

        // 2. Verify -d 224.0.0.0/24 compiles into dst_ip
        let has_mcast_dst = entries.iter().any(|e| {
            matches!(
                &e.rule,
                FieldRule::Ipv4Sec {
                    dst_ip: Some((ip, mask)),
                    ..
                } if *ip == Ipv4Addr::new(224, 0, 0, 0) && *mask == Ipv4Addr::new(255, 255, 255, 0)
            )
        });
        assert!(has_mcast_dst, "expected -d 224.0.0.0/24 dst_ip entry");

        // 3. Verify [ebtables] -p ARP and bare MAC 01:00:0c:cc:cc:cc
        assert!(entries.iter().any(|e| matches!(
            &e.rule,
            FieldRule::L2Ebtables {
                ether_type: Some(0x0806),
                ..
            }
        )));
        assert!(entries.iter().any(|e| matches!(
            &e.rule,
            FieldRule::L2Ebtables {
                dst_mac: Some(([0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc], [0xff, 0xff, 0xff, 0xff, 0xff, 0xff])),
                ..
            }
        )));

        // 4. Verify IPv4-mapped IPv6 prefixes ::ffff:0:0/96 and ::ffff:0.0.0.0/96
        let v4_mapped_count = entries
            .iter()
            .filter(|e| matches!(
                &e.rule,
                FieldRule::Ipv6Sec {
                    src_ip6: Some((ip, mask)),
                    action: FieldActionKind::Drop,
                    ..
                } if *ip == Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0)
                    && *mask == Ipv6Addr::new(0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0)
            ))
            .count();
        assert_eq!(v4_mapped_count, 4); // 2 formats x 2 chains (FORWARD, INPUT)

        // 5. Verify ICMPv6 neighbour/router solicitation/advertisement in ControlPlane
        for expected_ty in [133u16, 134, 135, 136] {
            assert!(
                entries.iter().any(|e| matches!(
                    &e.rule,
                    FieldRule::ControlPlane {
                        ip_proto: Some(58),
                        icmp_type_code: Some((d, 0xff00)),
                        ..
                    } if *d == (expected_ty << 8)
                )),
                "missing ControlPlane ICMPv6 type {}",
                expected_ty
            );
        }
    }

    #[test]
    fn drop_rules_with_unsupported_or_unparsed_qualifiers_fail_closed() {
        let bad_rules = r#"
[iptables]
-A FORWARD --in-interface swp31s0 -p tcp --tcp-flags SYN,RST SYN -j DROP
-A FORWARD --in-interface swp31s0 ! -s 10.0.0.0/8 -j DROP
-A FORWARD --in-interface swp31s0 -m state --state INVALID -j DROP
-A FORWARD --in-interface swp31s0 -m addrtype --dst-type BROADCAST -j DROP
-A FORWARD --in-interface swp31s0 -p icmp --icmp-type bogus-type -j DROP
-A FORWARD --in-interface swp99 -p icmp --icmp-type timestamp-request -j DROP
-A FORWARD --in-interface swp31s0 -p icmp --icmp-type 3/4 -j DROP
"#;
        let parsed = parse_acl_file("98bad.rules", bad_rules).unwrap();
        assert_eq!(parsed.len(), 7);
        assert!(!parsed[0].unsupported_qualifiers.is_empty());
        assert!(!parsed[1].unsupported_qualifiers.is_empty());
        assert!(!parsed[2].unsupported_qualifiers.is_empty());

        let cfg = RefConfig {
            bcm_params: BTreeMap::new(),
            porttab: Vec::new(),
            datapath_cmds: Vec::new(),
            acl_rules: parsed,
            generated_bcm_text: None,
        };
        let mut port_map = BTreeMap::new();
        port_map.insert("swp31s0".to_string(), LogicalPort::try_new(126).unwrap());
        let entries = cfg.to_field_entries(&port_map);

        // Only the last valid rule (--icmp-type 3/4) should be emitted!
        assert_eq!(entries.len(), 1);
        assert!(matches!(
            &entries[0].rule,
            FieldRule::Ipv4Sec {
                in_port: Some(p),
                ip_proto: Some(1),
                icmp_type_code: Some((0x0304, 0xffff)),
                action: FieldActionKind::Drop,
                ..
            } if p.as_raw() == 126
        ));
    }

    #[test]
    fn rejects_map_to_drop_and_non_offloadable_or_unknown_targets_are_skipped() {
        let txt = r#"
*filter
:INPUT ACCEPT [0:0]
:POD-MESH-BGP - [0:0]
-A INPUT -i swp31s0 -p tcp --dport 179 -j REJECT
-A INPUT -i swp31s0 -p tcp --dport 179 -j REJECT --reject-with tcp-reset
-A INPUT -i swp31s0 -p tcp --dport 179 -j RETURN
-A INPUT -i swp31s0 -p tcp --dport 179 -j LOG --log-prefix "bgp: "
-A INPUT -i swp31s0 -p tcp --dport 179 -j NFLOG
-A INPUT -i swp31s0 -p tcp --dport 179 -j ULOG
-A INPUT -i swp31s0 -p tcp --dport 179 -j CT --notrack
-A INPUT -i swp31s0 -p tcp --dport 179 -j NOTRACK
-A INPUT -i swp31s0 -p tcp --dport 179 -j POD-MESH-BGP
-A INPUT -i swp31s0 -p tcp --dport 179
-A INPUT -i swp31s0 -p tcp --dport 179 -j COPY_TO_CPU
COMMIT
"#;
        let parsed = parse_iptables_restore_file("rules.v4", AclTable::Iptables, txt).unwrap();
        // Only the two REJECT rules and explicit COPY_TO_CPU produce AclRules; RETURN/LOG/NFLOG/ULOG/CT/NOTRACK/custom/empty are skipped.
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].action, FieldActionKind::Drop);
        assert!(parsed[0].unsupported_qualifiers.is_empty());
        assert_eq!(parsed[1].action, FieldActionKind::Drop);
        assert!(
            parsed[1]
                .unsupported_qualifiers
                .iter()
                .any(|q| q.contains("--reject-with")),
            "expected --reject-with blocker on REJECT rule: {:?}",
            parsed[1].unsupported_qualifiers
        );
        assert_eq!(parsed[2].action, FieldActionKind::CopyToCpu);

        let cfg = RefConfig {
            bcm_params: BTreeMap::new(),
            porttab: Vec::new(),
            datapath_cmds: Vec::new(),
            acl_rules: parsed,
            generated_bcm_text: None,
        };
        let mut port_map = BTreeMap::new();
        port_map.insert("swp31s0".to_string(), LogicalPort::try_new(126).unwrap());
        let entries = cfg.to_field_entries(&port_map);

        // REJECT with --reject-with is refused by drop_blockers; bare REJECT and COPY_TO_CPU remain.
        assert_eq!(entries.len(), 2);
        assert!(matches!(
            &entries[0].rule,
            FieldRule::Ipv4Sec {
                action: FieldActionKind::Drop,
                ..
            }
        ));
        assert!(matches!(
            &entries[1].rule,
            FieldRule::Ipv4Sec {
                action: FieldActionKind::CopyToCpu,
                ..
            }
        ));
    }
}

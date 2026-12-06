use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::sdk::FieldEntrySpec;
use crate::types::{FieldActionKind, FieldGroupId, FieldRule, LogicalPort};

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
    pub proto: Option<String>,
    pub sport: Option<String>,
    pub dport: Option<String>,
    pub dst_mac: Option<String>,
    pub addrtype: Option<String>,
    pub icmp_type: Option<String>,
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
        let porttab_text = fs::read_to_string(&porttab_path)
            .map_err(|e| format!("read {}: {}", porttab_path.display(), e))?;
        let datapath_text = fs::read_to_string(&datapath_path)
            .map_err(|e| format!("read {}: {}", datapath_path.display(), e))?;

        let bcm_params = parse_config_bcm(&bcm_text);
        let porttab = parse_porttab(&porttab_text)?;
        let datapath_cmds = parse_rc_datapath(&datapath_text);

        let mut acl_rules = Vec::new();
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

        Ok(Self {
            bcm_params,
            porttab,
            datapath_cmds,
            acl_rules,
        })
    }

    pub fn to_field_entries(&self, port_map: &BTreeMap<String, LogicalPort>) -> Vec<FieldEntrySpec> {
        let mut out = Vec::with_capacity(self.acl_rules.len());
        for (idx, rule) in self.acl_rules.iter().enumerate() {
            let in_port = rule.in_intf.as_deref().and_then(|iface| {
                if iface.ends_with('+') {
                    None
                } else {
                    port_map.get(iface).copied()
                }
            });
            let ip_proto = rule.proto.as_deref().and_then(parse_proto);
            let l4_src_port = rule.sport.as_deref().and_then(parse_l4_port);
            let l4_dst_port = rule.dport.as_deref().and_then(parse_l4_port);

            let typed_rule = match rule.gid {
                FieldGroupId::Ipv4Sec => FieldRule::Ipv4Sec {
                    in_port,
                    src_ip: rule.src_cidr.as_deref().and_then(parse_v4_cidr),
                    ip_proto,
                    l4_src_port,
                    l4_dst_port,
                    action: rule.action.clone(),
                },
                FieldGroupId::Ipv6Sec => FieldRule::Ipv6Sec {
                    in_port,
                    src_ip6: rule.src_cidr.as_deref().and_then(parse_v6_cidr),
                    ip_proto,
                    l4_src_port,
                    l4_dst_port,
                    action: rule.action.clone(),
                },
                FieldGroupId::ControlPlane => FieldRule::ControlPlane {
                    in_port,
                    ip_proto,
                    l4_src_port,
                    l4_dst_port,
                    action: rule.action.clone(),
                },
                FieldGroupId::L2Ebtables => {
                    let ether_type = match rule.proto.as_deref() {
                        Some("ipv4") => Some(0x0800),
                        Some("ipv6") => Some(0x86dd),
                        _ => None,
                    };
                    FieldRule::L2Ebtables {
                        in_port,
                        ether_type,
                        dst_mac: rule.dst_mac.as_deref().and_then(parse_mac_mask),
                        action: rule.action.clone(),
                    }
                }
            };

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
        let tokens: Vec<&str> = expanded.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let chains_raw = tokens[1];
        let mut idx = 2;
        if tokens[0] == "-I" && idx < tokens.len() && tokens[idx].chars().all(|c| c.is_ascii_digit()) {
            idx += 1;
        }

        let mut in_intf = None;
        let mut src_list: Vec<String> = Vec::new();
        let mut proto = None;
        let mut sport = None;
        let mut dport = None;
        let mut dst_mac = None;
        let mut addrtype = None;
        let mut icmp_type = None;
        let mut target = String::new();
        let mut police_rate = 0u32;
        let mut police_burst = 0u32;
        let mut class_id: Option<u32> = None;

        while idx < tokens.len() {
            match tokens[idx] {
                "-i" | "--in-interface" => {
                    if idx + 1 < tokens.len() {
                        in_intf = Some(tokens[idx + 1].to_string());
                        idx += 2;
                        continue;
                    }
                }
                "-s" => {
                    if idx + 1 < tokens.len() {
                        for part in tokens[idx + 1].split(',') {
                            src_list.push(part.to_string());
                        }
                        idx += 2;
                        continue;
                    }
                }
                "-p" => {
                    if idx + 1 < tokens.len() {
                        proto = Some(tokens[idx + 1].to_string());
                        idx += 2;
                        continue;
                    }
                }
                "--sport" => {
                    if idx + 1 < tokens.len() {
                        sport = Some(tokens[idx + 1].to_string());
                        idx += 2;
                        continue;
                    }
                }
                "--dport" => {
                    if idx + 1 < tokens.len() {
                        dport = Some(tokens[idx + 1].to_string());
                        idx += 2;
                        continue;
                    }
                }
                "-d" => {
                    if idx + 1 < tokens.len() {
                        dst_mac = Some(tokens[idx + 1].to_string());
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
                        class_id = tokens[idx + 1].parse::<u32>().ok();
                        idx += 2;
                        continue;
                    }
                }
                "--set-rate" => {
                    if idx + 1 < tokens.len() {
                        police_rate = tokens[idx + 1].parse::<u32>().unwrap_or(0);
                        idx += 2;
                        continue;
                    }
                }
                "--set-burst" => {
                    if idx + 1 < tokens.len() {
                        police_burst = tokens[idx + 1].parse::<u32>().unwrap_or(0);
                        idx += 2;
                        continue;
                    }
                }
                _ => {}
            }
            idx += 1;
        }

        let action = match target.as_str() {
            "DROP" => FieldActionKind::Drop,
            "ACCEPT" => FieldActionKind::Accept,
            "SETCLASS" | "setclass" => FieldActionKind::SetClass(class_id.unwrap_or(0)),
            "POLICE" | "police" => FieldActionKind::Police {
                rate_pps: police_rate,
                burst_pps: police_burst,
                class_id,
            },
            _ => FieldActionKind::CopyToCpu,
        };

        let srcs: Vec<Option<String>> = if src_list.is_empty() {
            vec![None]
        } else {
            src_list.into_iter().map(Some).collect()
        };

        for chain in chains_raw.split(',') {
            for src in &srcs {
                let gid = classify_acl_gid(cur_table, chain, &action, fname, src.is_some());
                rules.push(AclRule {
                    file: fname.to_string(),
                    table: cur_table,
                    chain: chain.to_string(),
                    in_intf: in_intf.clone(),
                    src_cidr: src.clone(),
                    proto: proto.clone(),
                    sport: sport.clone(),
                    dport: dport.clone(),
                    dst_mac: dst_mac.clone(),
                    addrtype: addrtype.clone(),
                    icmp_type: icmp_type.clone(),
                    action: action.clone(),
                    gid,
                    raw: expanded.clone(),
                });
            }
        }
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

fn parse_mac_mask(s: &str) -> Option<([u8; 6], [u8; 6])> {
    let (m_s, mask_s) = s.split_once('/')?;
    let mac = parse_mac_bytes(m_s)?;
    let mask = parse_mac_bytes(mask_s)?;
    Some((mac, mask))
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
    fn expands_martian_acl_vars_into_gids() {
        let txt = "
INGRESS_INTF = swp+
INNFWD_CHAIN = INPUT,FORWARD
MARTIAN_SOURCES_4 = 240.0.0.0/5,127.0.0.0/8
[iptables]
-A $INNFWD_CHAIN --in-interface $INGRESS_INTF -s $MARTIAN_SOURCES_4 -j DROP
-A INPUT -p tcp --dport bgp -j SETCLASS --class 7
[ip6tables]
-A FORWARD -s ::1/128 -j DROP
[ebtables]
-A INPUT -p ipv4 -j ACCEPT
";
        let rules = parse_acl_file("test.rules", txt).unwrap();
        // 2 chains * 2 v4 CIDRs (4 rules) + 1 v4 SETCLASS + 1 v6 DROP + 1 ebtables
        assert_eq!(rules.len(), 7);
        assert!(rules.iter().any(|r| r.gid == FieldGroupId::Ipv4Sec));
        assert!(rules.iter().any(|r| r.gid == FieldGroupId::Ipv6Sec));
        assert!(rules.iter().any(|r| r.gid == FieldGroupId::ControlPlane));
        assert!(rules.iter().any(|r| r.gid == FieldGroupId::L2Ebtables));
    }
}

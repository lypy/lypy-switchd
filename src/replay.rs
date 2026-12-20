use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use crate::config::parse_mac_bytes;
use crate::netlink::{
    AddrInfo, BridgeVlanInfo, LinkInfo, LinkKind, NeighInfo, NetlinkEvent, NexthopInfo, RouteInfo,
};
use crate::types::{
    BridgeVid, ExternalVid, MultipathBranch, NexthopGroupMember, NexthopId, NexthopSpec,
    NonEmptyVec, RouteAction, RoutePrefix, UnicastMac,
};

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(n) if *n >= 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(n) => Some(*n as i64),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(o) => Some(o),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let val = parse_value(bytes, &mut pos)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(format!("trailing JSON bytes at {}", pos));
    }
    Ok(val)
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn parse_value(b: &[u8], pos: &mut usize) -> Result<JsonValue, String> {
    skip_ws(b, pos);
    if *pos >= b.len() {
        return Err("unexpected EOF in JSON".to_string());
    }
    match b[*pos] {
        b'n' => {
            if b[*pos..].starts_with(b"null") {
                *pos += 4;
                Ok(JsonValue::Null)
            } else {
                Err(format!("invalid token at {}", *pos))
            }
        }
        b't' => {
            if b[*pos..].starts_with(b"true") {
                *pos += 4;
                Ok(JsonValue::Bool(true))
            } else {
                Err(format!("invalid token at {}", *pos))
            }
        }
        b'f' => {
            if b[*pos..].starts_with(b"false") {
                *pos += 5;
                Ok(JsonValue::Bool(false))
            } else {
                Err(format!("invalid token at {}", *pos))
            }
        }
        b'"' => parse_string(b, pos).map(JsonValue::Str),
        b'[' => parse_array(b, pos),
        b'{' => parse_object(b, pos),
        c if c == b'-' || c.is_ascii_digit() => parse_number(b, pos),
        c => Err(format!("unexpected byte '{}' at {}", c as char, *pos)),
    }
}

fn parse_hex4(b: &[u8], pos: &mut usize) -> Result<u16, String> {
    if *pos + 4 > b.len() {
        return Err("short \\u escape".to_string());
    }
    let hex = std::str::from_utf8(&b[*pos..*pos + 4]).map_err(|e| e.to_string())?;
    if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid \\u hex escape '{}'", hex));
    }
    let code = u16::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
    *pos += 4;
    Ok(code)
}

fn parse_string(b: &[u8], pos: &mut usize) -> Result<String, String> {
    *pos += 1; // skip '"'
    let mut raw: Vec<u8> = Vec::new();
    while *pos < b.len() {
        let ch = b[*pos];
        *pos += 1;
        if ch == b'"' {
            return String::from_utf8(raw)
                .map_err(|e| format!("invalid UTF-8 in JSON string: {}", e));
        }
        if ch == b'\\' {
            if *pos >= b.len() {
                return Err("unterminated escape".to_string());
            }
            let esc = b[*pos];
            *pos += 1;
            match esc {
                b'"' => raw.push(b'"'),
                b'\\' => raw.push(b'\\'),
                b'/' => raw.push(b'/'),
                b'b' => raw.push(0x08),
                b'f' => raw.push(0x0c),
                b'n' => raw.push(b'\n'),
                b'r' => raw.push(b'\r'),
                b't' => raw.push(b'\t'),
                b'u' => {
                    let code = parse_hex4(b, pos)?;
                    let decoded = if (0xD800..=0xDBFF).contains(&code) {
                        if *pos + 2 > b.len() || b[*pos] != b'\\' || b[*pos + 1] != b'u' {
                            return Err("unpaired high UTF-16 surrogate in JSON string".to_string());
                        }
                        *pos += 2;
                        let low = parse_hex4(b, pos)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err("invalid low UTF-16 surrogate in JSON string".to_string());
                        }
                        let cp = 0x10000
                            + (((code as u32) - 0xD800) << 10)
                            + ((low as u32) - 0xDC00);
                        char::from_u32(cp)
                            .ok_or_else(|| "invalid Unicode scalar from surrogate pair".to_string())?
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return Err("unpaired low UTF-16 surrogate in JSON string".to_string());
                    } else {
                        char::from_u32(code as u32)
                            .ok_or_else(|| "invalid Unicode codepoint".to_string())?
                    };
                    let mut utf8_buf = [0u8; 4];
                    raw.extend_from_slice(decoded.encode_utf8(&mut utf8_buf).as_bytes());
                }
                other => raw.push(other),
            }
        } else {
            raw.push(ch);
        }
    }
    Err("unterminated JSON string".to_string())
}

fn parse_number(b: &[u8], pos: &mut usize) -> Result<JsonValue, String> {
    let start = *pos;
    if b[*pos] == b'-' {
        *pos += 1;
    }
    while *pos < b.len() && (b[*pos].is_ascii_digit() || matches!(b[*pos], b'.' | b'e' | b'E' | b'+' | b'-')) {
        *pos += 1;
    }
    let s = std::str::from_utf8(&b[start..*pos]).map_err(|e| e.to_string())?;
    let n = s.parse::<f64>().map_err(|e| format!("bad number '{}': {}", s, e))?;
    Ok(JsonValue::Number(n))
}

fn parse_array(b: &[u8], pos: &mut usize) -> Result<JsonValue, String> {
    *pos += 1; // skip '['
    let mut arr = Vec::new();
    skip_ws(b, pos);
    if *pos < b.len() && b[*pos] == b']' {
        *pos += 1;
        return Ok(JsonValue::Array(arr));
    }
    loop {
        let v = parse_value(b, pos)?;
        arr.push(v);
        skip_ws(b, pos);
        if *pos >= b.len() {
            return Err("unterminated array".to_string());
        }
        match b[*pos] {
            b',' => *pos += 1,
            b']' => {
                *pos += 1;
                return Ok(JsonValue::Array(arr));
            }
            c => return Err(format!("expected ',' or ']', got '{}'", c as char)),
        }
    }
}

fn parse_object(b: &[u8], pos: &mut usize) -> Result<JsonValue, String> {
    *pos += 1; // skip '{'
    let mut map = BTreeMap::new();
    skip_ws(b, pos);
    if *pos < b.len() && b[*pos] == b'}' {
        *pos += 1;
        return Ok(JsonValue::Object(map));
    }
    loop {
        skip_ws(b, pos);
        if *pos >= b.len() || b[*pos] != b'"' {
            return Err(format!("expected object key at {}", *pos));
        }
        let k = parse_string(b, pos)?;
        skip_ws(b, pos);
        if *pos >= b.len() || b[*pos] != b':' {
            return Err(format!("expected ':' at {}", *pos));
        }
        *pos += 1;
        let v = parse_value(b, pos)?;
        map.insert(k, v);
        skip_ws(b, pos);
        if *pos >= b.len() {
            return Err("unterminated object".to_string());
        }
        match b[*pos] {
            b',' => *pos += 1,
            b'}' => {
                *pos += 1;
                return Ok(JsonValue::Object(map));
            }
            c => return Err(format!("expected ',' or '}}', got '{}'", c as char)),
        }
    }
}

pub fn load_snapshot_events(snapshot_dir: &Path) -> Result<Vec<NetlinkEvent>, String> {
    let mut events = Vec::new();
    let mut vrf_tables: BTreeMap<String, u32> = BTreeMap::new();

    // 1. ip-vrf.json
    let vrf_json = parse_json(&fs::read_to_string(snapshot_dir.join("ip-vrf.json")).map_err(|e| e.to_string())?)?;
    if let Some(arr) = vrf_json.as_array() {
        for item in arr {
            if let (Some(name), Some(table)) = (
                item.get("name").and_then(|v| v.as_str()),
                item.get("table").and_then(|v| v.as_u64()),
            ) {
                vrf_tables.insert(name.to_string(), table as u32);
                events.push(NetlinkEvent::VrfTable {
                    name: name.to_string(),
                    table: table as u32,
                });
            }
        }
    }

    // 2. bridge-vlan.json (and bridge-link.json)
    let bv_json = parse_json(&fs::read_to_string(snapshot_dir.join("bridge-vlan.json")).map_err(|e| e.to_string())?)?;
    let mut bridge_names = BTreeSet::new();
    let mut bridge_vlans = Vec::new();
    if let Some(arr) = bv_json.as_array() {
        for item in arr {
            let ifname = item.get("ifname").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if ifname.starts_with("br-") {
                bridge_names.insert(ifname.clone());
            }
            let mut vlans = Vec::new();
            let mut untagged_vlans = Vec::new();
            let mut pvid = None;
            if let Some(varr) = item.get("vlans").and_then(|v| v.as_array()) {
                for vent in varr {
                    let Some(start_vid) = vent.get("vlan").and_then(|v| v.as_u64()) else {
                        continue;
                    };
                    let end_vid = vent
                        .get("vlanEnd")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(start_vid)
                        .max(start_vid)
                        .min(4094);
                    let is_pvid = vent
                        .get("flags")
                        .and_then(|v| v.as_array())
                        .map(|fl| fl.iter().any(|x| x.as_str() == Some("PVID")))
                        .unwrap_or(false);
                    let is_untagged = vent
                        .get("flags")
                        .and_then(|v| v.as_array())
                        .map(|fl| fl.iter().any(|x| x.as_str() == Some("Egress Untagged")))
                        .unwrap_or(false);
                    for raw_vid in start_vid..=end_vid {
                        if let Ok(bvid) = BridgeVid::try_new(raw_vid as u16) {
                            vlans.push(bvid);
                            if is_pvid {
                                pvid = Some(bvid);
                            }
                            if is_untagged {
                                untagged_vlans.push(bvid);
                            }
                        }
                    }
                }
            }
            bridge_vlans.push(BridgeVlanInfo {
                ifname,
                vlans,
                untagged_vlans,
                pvid,
            });
        }
    }

    // 3. ip-link.json
    let link_json = parse_json(&fs::read_to_string(snapshot_dir.join("ip-link.json")).map_err(|e| e.to_string())?)?;
    if let Some(arr) = link_json.as_array() {
        for item in arr {
            let ifindex = item.get("ifindex").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let ifname = item.get("ifname").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mac = item
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_mac_bytes)
                .and_then(|b| UnicastMac::try_new(b).ok());
            let mtu = item.get("mtu").and_then(|v| v.as_u64()).unwrap_or(1500) as u32;
            let link_ifname = item.get("link").and_then(|v| v.as_str()).map(|s| s.to_string());
            let master_ifname = item.get("master").and_then(|v| v.as_str()).map(|s| s.to_string());
            let mut flags = 0u32;
            if let Some(fl) = item.get("flags").and_then(|v| v.as_array()) {
                for f in fl {
                    match f.as_str() {
                        Some("UP") => flags |= 0x1,
                        Some("LOOPBACK") => flags |= 0x8,
                        Some("LOWER_UP") => flags |= 0x10000,
                        _ => {}
                    }
                }
            }
            let linkinfo = item.get("linkinfo");
            let info_kind = linkinfo
                .and_then(|li| li.get("info_kind"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            let info_data = linkinfo.and_then(|li| li.get("info_data"));

            let (kind, vlan_id, vrf_table) = if let Some(ik) = info_kind {
                match ik {
                    "bridge" => (LinkKind::Bridge, None, None),
                    "dummy" => (LinkKind::Dummy, None, None),
                    "bond" | "team" => (LinkKind::Bond, None, None),
                    "vrf" => {
                        let tbl = info_data
                            .and_then(|d| d.get("table"))
                            .and_then(|v| v.as_u64())
                            .map(|t| t as u32)
                            .or_else(|| vrf_tables.get(&ifname).copied());
                        (LinkKind::Vrf, None, tbl)
                    }
                    "vlan" => {
                        let proto = info_data
                            .and_then(|d| d.get("protocol"))
                            .and_then(|v| v.as_str());
                        if let Some(p) = proto
                            && !p.eq_ignore_ascii_case("802.1Q")
                        {
                            (LinkKind::Other(format!("vlan-{}", p)), None, None)
                        } else {
                            let vid = info_data
                                .and_then(|d| d.get("id"))
                                .and_then(|v| v.as_u64())
                                .and_then(|v| u16::try_from(v).ok())
                                .and_then(|v| ExternalVid::try_new(v).ok())
                                .or_else(|| {
                                    ifname
                                        .rsplit('.')
                                        .next()
                                        .and_then(|s| s.parse::<u16>().ok())
                                        .and_then(|v| ExternalVid::try_new(v).ok())
                                });
                            (LinkKind::Vlan, vid, None)
                        }
                    }
                    other => (LinkKind::Other(other.to_string()), None, None),
                }
            } else if ifname == "lo" || (flags & 0x8) != 0 {
                (LinkKind::Loopback, None, None)
            } else if let Some(tbl) = vrf_tables.get(&ifname) {
                (LinkKind::Vrf, None, Some(*tbl))
            } else if bridge_names.contains(&ifname) || (ifname.starts_with("br-") && !ifname.contains('.')) {
                (LinkKind::Bridge, None, None)
            } else if link_ifname.is_some() && ifname.contains('.') {
                let vid = ifname
                    .rsplit('.')
                    .next()
                    .and_then(|s| s.parse::<u16>().ok())
                    .and_then(|v| ExternalVid::try_new(v).ok());
                (LinkKind::Vlan, vid, None)
            } else {
                (LinkKind::Physical, None, None)
            };

            if kind == LinkKind::Vrf
                && let Some(tbl) = vrf_table
                && !vrf_tables.contains_key(&ifname)
            {
                vrf_tables.insert(ifname.clone(), tbl);
                events.push(NetlinkEvent::VrfTable {
                    name: ifname.clone(),
                    table: tbl,
                });
            }

            events.push(NetlinkEvent::NewLink(LinkInfo {
                ifindex,
                ifname,
                mac,
                mtu,
                flags,
                link_ifname,
                master_ifname,
                kind,
                vlan_id,
                vrf_table,
            }));
        }
    }

    for bv in bridge_vlans {
        events.push(NetlinkEvent::BridgeVlan(bv));
    }

    // 4. ip-addr.json
    let addr_json = parse_json(&fs::read_to_string(snapshot_dir.join("ip-addr.json")).map_err(|e| e.to_string())?)?;
    if let Some(arr) = addr_json.as_array() {
        for item in arr {
            let ifindex = item.get("ifindex").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let ifname = item.get("ifname").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if let Some(ainfos) = item.get("addr_info").and_then(|v| v.as_array()) {
                for ai in ainfos {
                    let local_s = match ai.get("local").and_then(|v| v.as_str()) {
                        Some(s) => s,
                        None => continue,
                    };
                    let addr: IpAddr = match local_s.parse() {
                        Ok(a) => a,
                        Err(_) => continue,
                    };
                    let prefix_len = ai.get("prefixlen").and_then(|v| v.as_u64()).unwrap_or(32) as u8;
                    let scope = ai.get("scope").and_then(|v| v.as_str()).unwrap_or("global").to_string();
                    events.push(NetlinkEvent::NewAddr(AddrInfo {
                        ifindex,
                        ifname: ifname.clone(),
                        addr,
                        prefix_len,
                        scope,
                    }));
                }
            }
        }
    }

    // 5. ip-neigh.json
    let neigh_json = parse_json(&fs::read_to_string(snapshot_dir.join("ip-neigh.json")).map_err(|e| e.to_string())?)?;
    if let Some(arr) = neigh_json.as_array() {
        for item in arr {
            let dst_s = match item.get("dst").and_then(|v| v.as_str()) {
                Some(s) => s,
                None => continue,
            };
            let dst: IpAddr = match dst_s.parse() {
                Ok(a) => a,
                Err(_) => continue,
            };
            let dev = item.get("dev").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let lladdr = item
                .get("lladdr")
                .and_then(|v| v.as_str())
                .and_then(parse_mac_bytes)
                .and_then(|b| UnicastMac::try_new(b).ok());
            let mut is_permanent = false;
            let mut is_failed = false;
            if let Some(st) = item.get("state").and_then(|v| v.as_array()) {
                for s in st {
                    match s.as_str() {
                        Some("PERMANENT") => is_permanent = true,
                        Some("FAILED") | Some("INCOMPLETE") => is_failed = true,
                        _ => {}
                    }
                }
            }
            events.push(NetlinkEvent::NewNeigh(NeighInfo {
                ifindex: 0,
                dev,
                dst,
                lladdr,
                is_permanent,
                is_failed,
            }));
        }
    }

    // 5b. Optional ip-nexthop.json
    let nh_path = snapshot_dir.join("ip-nexthop.json");
    if nh_path.exists() {
        let nh_json = parse_json(&fs::read_to_string(&nh_path).map_err(|e| e.to_string())?)?;
        if let Some(arr) = nh_json.as_array() {
            for item in arr {
                let is_fdb = has_json_flag(item, "fdb")
                    || matches!(item.get("fdb"), Some(JsonValue::Null | JsonValue::Bool(true)));
                if is_fdb {
                    continue;
                }
                let Some(id) = item
                    .get("id")
                    .and_then(|v| v.as_u64())
                    .and_then(|raw| u32::try_from(raw).ok())
                    .and_then(|raw| NexthopId::try_new(raw).ok())
                else {
                    continue;
                };
                let is_blackhole = has_json_flag(item, "blackhole")
                    || matches!(
                        item.get("blackhole"),
                        Some(JsonValue::Null | JsonValue::Bool(true))
                    );
                let spec = if is_blackhole {
                    NexthopSpec::Blackhole
                } else if let Some(grp_arr) = item.get("group").and_then(|v| v.as_array()) {
                    let mut members = Vec::new();
                    for g in grp_arr {
                        if let Some(mid) = g
                            .get("id")
                            .and_then(|v| v.as_u64())
                            .and_then(|raw| u32::try_from(raw).ok())
                            .and_then(|raw| NexthopId::try_new(raw).ok())
                        {
                            let weight = g
                                .get("weight")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(1)
                                .clamp(1, u16::MAX as u64) as u16;
                            members.push(NexthopGroupMember { id: mid, weight });
                        }
                    }
                    let Some(non_empty) = NonEmptyVec::from_vec(members) else {
                        continue;
                    };
                    NexthopSpec::Group(non_empty)
                } else if let Some(dev) = item.get("dev").and_then(|v| v.as_str()) {
                    let gateway = parse_json_gateway_or_via(item);
                    let dead_or_linkdown =
                        has_json_flag(item, "dead") || has_json_flag(item, "linkdown");
                    NexthopSpec::Single {
                        dev: dev.to_string(),
                        gateway,
                        dead_or_linkdown,
                    }
                } else {
                    continue;
                };
                events.push(NetlinkEvent::NewNexthop(NexthopInfo { id, spec }));
            }
        }
    }

    // 6. ip-4-route-all.json and ip-6-route-all.json
    for (fname, is_v6) in [("ip-4-route-all.json", false), ("ip-6-route-all.json", true)] {
        let r_json = parse_json(&fs::read_to_string(snapshot_dir.join(fname)).map_err(|e| e.to_string())?)?;
        if let Some(arr) = r_json.as_array() {
            for item in arr {
                let table = item.get("table").and_then(|v| v.as_str()).unwrap_or("main").to_string();
                let dst_s = item.get("dst").and_then(|v| v.as_str()).unwrap_or("default");
                let (dst, prefix_len) = parse_route_dst(dst_s, is_v6);
                let Ok(prefix) = RoutePrefix::from_netlink(is_v6, dst, prefix_len) else {
                    continue;
                };
                let dev = item.get("dev").and_then(|v| v.as_str()).map(|s| s.to_string());
                let gateway = parse_json_gateway_or_via(item);
                let protocol = item.get("protocol").and_then(|v| v.as_str()).unwrap_or("kernel").to_string();
                let metric = item.get("metric").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let nhid = item
                    .get("nhid")
                    .and_then(|v| v.as_u64())
                    .and_then(|raw| u32::try_from(raw).ok())
                    .and_then(|raw| NexthopId::try_new(raw).ok());
                let mut nexthops = Vec::new();
                if let Some(nh_arr) = item.get("nexthops").and_then(|v| v.as_array()) {
                    for nh in nh_arr {
                        let nh_dev = nh.get("dev").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let nh_gw = parse_json_gateway_or_via(nh);
                        let weight = nh
                            .get("weight")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(1)
                            .clamp(1, u16::MAX as u64) as u16;
                        let dead_or_linkdown =
                            has_json_flag(nh, "dead") || has_json_flag(nh, "linkdown");
                        nexthops.push(MultipathBranch {
                            dev: nh_dev,
                            gateway: nh_gw,
                            weight,
                            dead_or_linkdown,
                        });
                    }
                }
                let action = match item.get("type").and_then(|v| v.as_str()) {
                    Some("local") => RouteAction::Local,
                    Some("broadcast") => RouteAction::Broadcast,
                    Some("anycast") => RouteAction::Anycast,
                    Some("blackhole") => RouteAction::Blackhole,
                    Some("unreachable") => RouteAction::Unreachable,
                    Some("prohibit") => RouteAction::Prohibit,
                    Some("multicast") | Some("throw") => continue,
                    _ => {
                        if let Some(id) = nhid {
                            RouteAction::NexthopRef(id)
                        } else if let Some(mp) = NonEmptyVec::from_vec(nexthops) {
                            RouteAction::Multipath(mp)
                        } else if let (Some(d), Some(gw)) = (dev.clone(), gateway) {
                            RouteAction::ViaGateway { dev: d, gateway: gw }
                        } else if let Some(d) = dev {
                            RouteAction::Connected { dev: d }
                        } else {
                            continue;
                        }
                    }
                };
                events.push(NetlinkEvent::NewRoute(RouteInfo {
                    table,
                    prefix,
                    action,
                    protocol,
                    metric,
                }));
            }
        }
    }

    Ok(events)
}

fn has_json_flag(obj: &JsonValue, flag: &str) -> bool {
    obj.get("flags")
        .and_then(|v| v.as_array())
        .map(|fl| fl.iter().any(|x| x.as_str() == Some(flag)))
        .unwrap_or(false)
}

fn parse_json_gateway_or_via(obj: &JsonValue) -> Option<IpAddr> {
    if let Some(gw) = obj
        .get("gateway")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<IpAddr>().ok())
    {
        return Some(gw);
    }
    if let Some(via) = obj.get("via") {
        if let Some(host) = via.get("host").and_then(|v| v.as_str()) {
            let parsed = host.parse::<IpAddr>().ok()?;
            if let Some(fam) = via.get("family").and_then(|v| v.as_str()) {
                match fam {
                    "inet" if !parsed.is_ipv4() => return None,
                    "inet6" if !parsed.is_ipv6() => return None,
                    _ => {}
                }
            }
            return Some(parsed);
        }
        if let Some(s) = via.as_str() {
            return s.parse::<IpAddr>().ok();
        }
    }
    None
}

fn parse_route_dst(dst_s: &str, is_v6: bool) -> (Option<IpAddr>, u8) {
    if dst_s == "default" {
        return (None, 0);
    }
    if let Some((ip_s, plen_s)) = dst_s.split_once('/') {
        let ip = ip_s.parse::<IpAddr>().ok();
        let plen = plen_s.parse::<u8>().unwrap_or(if is_v6 { 128 } else { 32 });
        (ip, plen)
    } else {
        let ip = dst_s.parse::<IpAddr>().ok();
        let plen = if is_v6 { 128 } else { 32 };
        (ip, plen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_objects_arrays_and_escapes() {
        let s = r#"[{"name":"n3","table":1005,"flags":["onlink"],"ok":true,"n":null}]"#;
        let v = parse_json(s).unwrap();
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0].get("name").unwrap().as_str(), Some("n3"));
        assert_eq!(arr[0].get("table").unwrap().as_u64(), Some(1005));
    }

    #[test]
    fn parses_route_dst_variants() {
        assert_eq!(parse_route_dst("default", false), (None, 0));
        assert_eq!(
            parse_route_dst("192.0.2.2", false),
            (Some("192.0.2.2".parse().unwrap()), 32)
        );
        assert_eq!(
            parse_route_dst("2001:db8::3", true),
            (Some("2001:db8::3".parse().unwrap()), 128)
        );
        assert_eq!(
            parse_route_dst("10.10.2.16/28", false),
            (Some("10.10.2.16".parse().unwrap()), 28)
        );
    }

    #[test]
    fn parses_multibyte_utf8_and_surrogate_pairs_in_json_strings() {
        let s = r#"{"raw":"café 日本語 🚀","bmp":"\u00e9","pair":"\uD83D\uDE80"}"#;
        let v = parse_json(s).unwrap();
        assert_eq!(v.get("raw").unwrap().as_str(), Some("café 日本語 🚀"));
        assert_eq!(v.get("bmp").unwrap().as_str(), Some("é"));
        assert_eq!(v.get("pair").unwrap().as_str(), Some("🚀"));

        // Unpaired high / low surrogates must error
        assert!(parse_json(r#""\uD83D""#).is_err());
        assert!(parse_json(r#""\uD83Dabc""#).is_err());
        assert!(parse_json(r#""\uDE80""#).is_err());
    }

    #[test]
    fn loads_snapshot_nhid_rfc5549_via_metric_prohibit_vlan_end_and_linkinfo() {
        let tmp = std::env::temp_dir().join(format!(
            "lypy-replay-hardening-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        fs::write(
            tmp.join("ip-vrf.json"),
            r#"[{"name":"internet","table":1001}]"#,
        )
        .unwrap();
        fs::write(
            tmp.join("bridge-vlan.json"),
            r#"[
              {"ifname":"swp1","vlans":[
                {"vlan":10,"flags":["PVID","Egress Untagged"]},
                {"vlan":100,"vlanEnd":103,"flags":["Egress Untagged"]}
              ]}
            ]"#,
        )
        .unwrap();
        fs::write(
            tmp.join("ip-link.json"),
            r#"[
              {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"mtu":65536},
              {"ifindex":2,"ifname":"dummy0","flags":["UP"],"mtu":1500,"linkinfo":{"info_kind":"dummy"}},
              {"ifindex":3,"ifname":"lan0","flags":["UP"],"mtu":1500,"linkinfo":{"info_kind":"bridge"}},
              {"ifindex":4,"ifname":"vlan200","link":"swp32","flags":["UP"],"mtu":1500,"linkinfo":{"info_kind":"vlan","info_data":{"protocol":"802.1Q","id":200}}},
              {"ifindex":5,"ifname":"qinq300","link":"swp32","flags":["UP"],"mtu":1500,"linkinfo":{"info_kind":"vlan","info_data":{"protocol":"802.1ad","id":300}}},
              {"ifindex":6,"ifname":"vrf-hs","flags":["UP"],"mtu":65575,"linkinfo":{"info_kind":"vrf","info_data":{"table":1009}}},
              {"ifindex":7,"ifname":"bond0","flags":["UP"],"mtu":1500,"linkinfo":{"info_kind":"bond"}},
              {"ifindex":8,"ifname":"veth0","flags":["UP"],"mtu":1500,"linkinfo":{"info_kind":"veth"}}
            ]"#,
        )
        .unwrap();
        fs::write(tmp.join("ip-addr.json"), "[]").unwrap();
        fs::write(tmp.join("ip-neigh.json"), "[]").unwrap();
        fs::write(
            tmp.join("ip-nexthop.json"),
            r#"[
              {"id":10,"gateway":"fe80::1","dev":"swp32.100","flags":["onlink"]},
              {"id":11,"gateway":"fe80::2","dev":"swp31.100","flags":["linkdown"]},
              {"id":12,"blackhole":null},
              {"id":20,"group":[{"id":10,"weight":1},{"id":11,"weight":256}]},
              {"id":99,"gateway":"10.0.0.1","fdb":null}
            ]"#,
        )
        .unwrap();
        fs::write(
            tmp.join("ip-4-route-all.json"),
            r#"[
              {"table":"internet","dst":"192.0.2.0/24","nhid":20,"protocol":"bgp","metric":20},
              {"table":"internet","dst":"198.51.100.1/32","via":{"family":"inet6","host":"fe80::200:5eff:fe00:5302"},"dev":"swp32.100","protocol":"bgp","metric":15},
              {"table":"internet","dst":"203.0.113.0/24","protocol":"bgp","metric":30,"nexthops":[
                {"via":{"family":"inet6","host":"fe80::1"},"dev":"swp32.100","weight":1},
                {"via":{"family":"inet6","host":"fe80::2"},"dev":"swp31.100","weight":256,"flags":["linkdown"]}
              ]},
              {"table":"internet","dst":"198.51.100.0/24","type":"prohibit","protocol":"static","metric":50},
              {"table":"internet","dst":"224.0.0.0/4","type":"multicast","protocol":"kernel"},
              {"table":"internet","dst":"192.0.2.0/24","type":"throw","protocol":"static"}
            ]"#,
        )
        .unwrap();
        fs::write(tmp.join("ip-6-route-all.json"), "[]").unwrap();

        let events = load_snapshot_events(&tmp).unwrap();
        let _ = fs::remove_dir_all(&tmp);

        // LinkInfo kinds from linkinfo.info_kind / info_data
        let find_link = |name: &str| {
            events
                .iter()
                .find_map(|e| match e {
                    NetlinkEvent::NewLink(li) if li.ifname == name => Some(li),
                    _ => None,
                })
                .unwrap()
        };
        assert_eq!(find_link("dummy0").kind, LinkKind::Dummy);
        assert_eq!(find_link("lan0").kind, LinkKind::Bridge);
        assert_eq!(find_link("vlan200").kind, LinkKind::Vlan);
        assert_eq!(find_link("vlan200").vlan_id, Some(ExternalVid::try_new(200).unwrap()));
        assert_eq!(find_link("qinq300").kind, LinkKind::Other("vlan-802.1ad".to_string()));
        assert_eq!(find_link("qinq300").vlan_id, None);
        assert_eq!(find_link("vrf-hs").kind, LinkKind::Vrf);
        assert_eq!(find_link("vrf-hs").vrf_table, Some(1009));
        assert_eq!(find_link("bond0").kind, LinkKind::Bond);
        assert_eq!(find_link("veth0").kind, LinkKind::Other("veth".to_string()));
        assert!(events.iter().any(|e| matches!(
            e,
            NetlinkEvent::VrfTable { name, table } if name == "vrf-hs" && *table == 1009
        )));

        // Bridge VLAN vlanEnd expansion
        let bv = events
            .iter()
            .find_map(|e| match e {
                NetlinkEvent::BridgeVlan(b) if b.ifname == "swp1" => Some(b),
                _ => None,
            })
            .unwrap();
        let vids: Vec<u16> = bv.vlans.iter().map(|v| v.as_u16()).collect();
        assert_eq!(vids, vec![10, 100, 101, 102, 103]);
        assert_eq!(bv.untagged_vlans.len(), 5);
        assert_eq!(bv.pvid, Some(BridgeVid::try_new(10).unwrap()));

        // Nexthop events (fdb id=99 skipped)
        let nexthops: Vec<&NexthopInfo> = events
            .iter()
            .filter_map(|e| match e {
                NetlinkEvent::NewNexthop(nh) => Some(nh),
                _ => None,
            })
            .collect();
        assert_eq!(nexthops.len(), 4);
        assert_eq!(
            nexthops[0].spec,
            NexthopSpec::Single {
                dev: "swp32.100".to_string(),
                gateway: Some("fe80::1".parse().unwrap()),
                dead_or_linkdown: false,
            }
        );
        assert_eq!(
            nexthops[1].spec,
            NexthopSpec::Single {
                dev: "swp31.100".to_string(),
                gateway: Some("fe80::2".parse().unwrap()),
                dead_or_linkdown: true,
            }
        );
        assert_eq!(nexthops[2].spec, NexthopSpec::Blackhole);
        match &nexthops[3].spec {
            NexthopSpec::Group(g) => {
                let members = g.to_vec();
                assert_eq!(members.len(), 2);
                assert_eq!(members[0].weight, 1);
                assert_eq!(members[1].weight, 256);
            }
            other => panic!("expected Group, got {:?}", other),
        }

        // Routes: nhid, RFC 5549 single + multipath, metric, prohibit (multicast & throw skipped)
        let routes: Vec<&RouteInfo> = events
            .iter()
            .filter_map(|e| match e {
                NetlinkEvent::NewRoute(r) => Some(r),
                _ => None,
            })
            .collect();
        assert_eq!(routes.len(), 4);
        assert_eq!(routes[0].metric, 20);
        assert_eq!(
            routes[0].action,
            RouteAction::NexthopRef(NexthopId::try_new(20).unwrap())
        );
        assert_eq!(routes[1].metric, 15);
        assert_eq!(
            routes[1].action,
            RouteAction::ViaGateway {
                dev: "swp32.100".to_string(),
                gateway: "fe80::200:5eff:fe00:5302".parse().unwrap(),
            }
        );
        assert_eq!(routes[2].metric, 30);
        match &routes[2].action {
            RouteAction::Multipath(mp) => {
                let b = mp.to_vec();
                assert_eq!(b.len(), 2);
                assert_eq!(b[0].gateway, Some("fe80::1".parse().unwrap()));
                assert_eq!(b[0].weight, 1);
                assert!(!b[0].dead_or_linkdown);
                assert_eq!(b[1].gateway, Some("fe80::2".parse().unwrap()));
                assert_eq!(b[1].weight, 256);
                assert!(b[1].dead_or_linkdown);
            }
            other => panic!("expected Multipath, got {:?}", other),
        }
        assert_eq!(routes[3].metric, 50);
        assert_eq!(routes[3].action, RouteAction::Prohibit);
    }
}

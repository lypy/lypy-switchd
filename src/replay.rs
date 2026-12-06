use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use crate::config::parse_mac_bytes;
use crate::netlink::{
    AddrInfo, BridgeVlanInfo, LinkInfo, LinkKind, NeighInfo, NetlinkEvent, RouteInfo,
};
use crate::types::{
    BridgeVid, ExternalVid, MultipathBranch, NonEmptyVec, RouteAction, RoutePrefix, UnicastMac,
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

fn parse_string(b: &[u8], pos: &mut usize) -> Result<String, String> {
    *pos += 1; // skip '"'
    let mut out = String::new();
    while *pos < b.len() {
        let ch = b[*pos];
        *pos += 1;
        if ch == b'"' {
            return Ok(out);
        }
        if ch == b'\\' {
            if *pos >= b.len() {
                return Err("unterminated escape".to_string());
            }
            let esc = b[*pos];
            *pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0c'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if *pos + 4 > b.len() {
                        return Err("short \\u escape".to_string());
                    }
                    let hex = std::str::from_utf8(&b[*pos..*pos + 4]).map_err(|e| e.to_string())?;
                    let code = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                    if let Some(c) = char::from_u32(code) {
                        out.push(c);
                    }
                    *pos += 4;
                }
                other => out.push(other as char),
            }
        } else {
            out.push(ch as char);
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
                    if let Some(vid) = vent.get("vlan").and_then(|v| v.as_u64())
                        && let Ok(bvid) = BridgeVid::try_new(vid as u16)
                    {
                        vlans.push(bvid);
                        if let Some(fl) = vent.get("flags").and_then(|v| v.as_array()) {
                            if fl.iter().any(|x| x.as_str() == Some("PVID")) {
                                pvid = Some(bvid);
                            }
                            if fl.iter().any(|x| x.as_str() == Some("Egress Untagged")) {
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
            let (kind, vlan_id, vrf_table) = if ifname == "lo" {
                (LinkKind::Loopback, None, None)
            } else if let Some(tbl) = vrf_tables.get(&ifname) {
                (LinkKind::Vrf, None, Some(*tbl))
            } else if bridge_names.contains(&ifname) || ifname.starts_with("br-") && !ifname.contains('.') {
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
                        Some("FAILED") => is_failed = true,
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
                let gateway = item
                    .get("gateway")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<IpAddr>().ok());
                let protocol = item.get("protocol").and_then(|v| v.as_str()).unwrap_or("kernel").to_string();
                let mut nexthops = Vec::new();
                if let Some(nh_arr) = item.get("nexthops").and_then(|v| v.as_array()) {
                    for nh in nh_arr {
                        let nh_dev = nh.get("dev").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let nh_gw = nh
                            .get("gateway")
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse::<IpAddr>().ok());
                        let weight = nh.get("weight").and_then(|v| v.as_u64()).unwrap_or(1) as u8;
                        nexthops.push(MultipathBranch {
                            dev: nh_dev,
                            gateway: nh_gw,
                            weight,
                        });
                    }
                }
                let action = match item.get("type").and_then(|v| v.as_str()) {
                    Some("local") => RouteAction::Local,
                    Some("broadcast") => RouteAction::Broadcast,
                    Some("anycast") => RouteAction::Anycast,
                    Some("blackhole") => RouteAction::Blackhole,
                    Some("unreachable") => RouteAction::Unreachable,
                    _ => {
                        if let Some(mp) = NonEmptyVec::from_vec(nexthops) {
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
                }));
            }
        }
    }

    Ok(events)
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
}

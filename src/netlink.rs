use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_int, c_uint, c_void};

use crate::types::{
    BridgeVid, ExternalVid, MultipathBranch, NexthopGroupMember, NexthopId, NexthopSpec,
    NonEmptyVec, RouteAction, RoutePrefix, UnicastMac,
};

pub const AF_NETLINK: c_int = 16;
pub const SOCK_RAW: c_int = 3;
pub const NETLINK_ROUTE: c_int = 0;

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_MULTI: u16 = 0x02;
pub const NLM_F_DUMP: u16 = 0x300;

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_DELNEIGH: u16 = 29;
pub const RTM_GETNEIGH: u16 = 30;
pub const RTM_NEWNEXTHOP: u16 = 104;
pub const RTM_DELNEXTHOP: u16 = 105;
pub const RTM_GETNEXTHOP: u16 = 106;

pub const RTMGRP_LINK: u32 = 0x1;
pub const RTMGRP_NEIGH: u32 = 0x4;
pub const RTMGRP_IPV4_IFADDR: u32 = 0x10;
pub const RTMGRP_IPV4_ROUTE: u32 = 0x40;
pub const RTMGRP_IPV6_IFADDR: u32 = 0x100;
pub const RTMGRP_IPV6_ROUTE: u32 = 0x400;
pub const RTMGRP_NEXTHOP: u32 = 1u32 << 31;

pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_LINK: u16 = 5;
pub const IFLA_MASTER: u16 = 10;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;
pub const IFLA_VLAN_ID: u16 = 1;
pub const IFLA_VRF_TABLE: u16 = 1;

pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;

pub const NDA_DST: u16 = 1;
pub const NDA_LLADDR: u16 = 2;

pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_MULTIPATH: u16 = 9;
pub const RTA_TABLE: u16 = 15;
pub const RTA_VIA: u16 = 18;
pub const RTA_NH_ID: u16 = 30;

pub const NHA_ID: u16 = 1;
pub const NHA_GROUP: u16 = 2;
pub const NHA_BLACKHOLE: u16 = 4;
pub const NHA_OIF: u16 = 5;
pub const NHA_GATEWAY: u16 = 6;

pub const AF_BRIDGE: u8 = 7;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
pub const IFLA_AF_SPEC: u16 = 26;
pub const IFLA_BRIDGE_VLAN_INFO: u16 = 2;
pub const BRIDGE_VLAN_INFO_PVID: u16 = 1 << 1;
pub const BRIDGE_VLAN_INFO_UNTAGGED: u16 = 1 << 2;
pub const BRIDGE_VLAN_INFO_RANGE_BEGIN: u16 = 1 << 3;
pub const BRIDGE_VLAN_INFO_RANGE_END: u16 = 1 << 4;
pub const MSG_DONTWAIT: c_int = 0x40;

pub const RTN_UNICAST: u8 = 1;
pub const RTN_LOCAL: u8 = 2;
pub const RTN_BROADCAST: u8 = 3;
pub const RTN_ANYCAST: u8 = 4;
pub const RTN_BLACKHOLE: u8 = 6;
pub const RTN_UNREACHABLE: u8 = 7;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SockAddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RtAttr {
    pub rta_len: u16,
    pub rta_type: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IfInfoMsg {
    pub ifi_family: u8,
    pub ifi_pad: u8,
    pub ifi_type: u16,
    pub ifi_index: i32,
    pub ifi_flags: u32,
    pub ifi_change: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IfAddrMsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NdMsg {
    pub ndm_family: u8,
    pub ndm_pad1: u8,
    pub ndm_pad2: u16,
    pub ndm_ifindex: i32,
    pub ndm_state: u16,
    pub ndm_flags: u8,
    pub ndm_type: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RtMsg {
    pub rtm_family: u8,
    pub rtm_dst_len: u8,
    pub rtm_src_len: u8,
    pub rtm_tos: u8,
    pub rtm_table: u8,
    pub rtm_protocol: u8,
    pub rtm_scope: u8,
    pub rtm_type: u8,
    pub rtm_flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RtNexthop {
    pub rtnh_len: u16,
    pub rtnh_flags: u8,
    pub rtnh_hops: u8,
    pub rtnh_ifindex: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NhMsg {
    pub nh_family: u8,
    pub nh_scope: u8,
    pub nh_protocol: u8,
    pub resvd: u8,
    pub nh_flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NexthopGrpRaw {
    pub id: u32,
    pub weight: u8,
    pub resvd1: u8,
    pub resvd2: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

unsafe extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn send(sockfd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn poll(fds: *mut PollFd, nfds: c_uint, timeout: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkKind {
    Physical,
    Loopback,
    Bridge,
    Vlan,
    Vrf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    pub ifindex: i32,
    pub ifname: String,
    pub mac: Option<UnicastMac>,
    pub mtu: u32,
    pub flags: u32,
    pub link_ifname: Option<String>,
    pub master_ifname: Option<String>,
    pub kind: LinkKind,
    pub vlan_id: Option<ExternalVid>,
    pub vrf_table: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeVlanInfo {
    pub ifname: String,
    pub vlans: Vec<BridgeVid>,
    pub untagged_vlans: Vec<BridgeVid>,
    pub pvid: Option<BridgeVid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrInfo {
    pub ifindex: i32,
    pub ifname: String,
    pub addr: IpAddr,
    pub prefix_len: u8,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighInfo {
    pub ifindex: i32,
    pub dev: String,
    pub dst: IpAddr,
    pub lladdr: Option<UnicastMac>,
    pub is_permanent: bool,
    pub is_failed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NexthopInfo {
    pub id: NexthopId,
    pub spec: NexthopSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteInfo {
    pub table: String,
    pub prefix: RoutePrefix,
    pub action: RouteAction,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetlinkEvent {
    VrfTable { name: String, table: u32 },
    NewLink(LinkInfo),
    DelLink { ifindex: i32, ifname: String },
    BridgeVlan(BridgeVlanInfo),
    NewAddr(AddrInfo),
    DelAddr(AddrInfo),
    NewNeigh(NeighInfo),
    DelNeigh { dev: String, dst: IpAddr },
    NewNexthop(NexthopInfo),
    DelNexthop { id: NexthopId },
    NewRoute(RouteInfo),
    DelRoute { table: String, prefix: RoutePrefix },
}

pub struct NetlinkSocket {
    fd: c_int,
    seq: u32,
    ifindex_to_name: BTreeMap<i32, String>,
    table_to_vrf: BTreeMap<u32, String>,
}

impl NetlinkSocket {
    pub fn open(subscribe_groups: u32) -> Result<Self, String> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
        if fd < 0 {
            return Err(format!("socket(AF_NETLINK) failed: {}", std::io::Error::last_os_error()));
        }
        let sa = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: subscribe_groups,
        };
        let rc = unsafe {
            bind(
                fd,
                &sa as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as u32,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(format!("bind(AF_NETLINK) failed: {}", err));
        }
        Ok(Self {
            fd,
            seq: 1,
            ifindex_to_name: BTreeMap::new(),
            table_to_vrf: BTreeMap::new(),
        })
    }

    pub fn register_vrf(&mut self, table: u32, name: String) {
        self.table_to_vrf.insert(table, name);
    }

    pub fn send_dump(&mut self, msg_type: u16, family: u8) -> Result<u32, String> {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);

        let n = if msg_type == RTM_GETNEXTHOP {
            #[repr(C)]
            struct NhDumpReq {
                hdr: NlMsgHdr,
                nhm: NhMsg,
            }
            let req = NhDumpReq {
                hdr: NlMsgHdr {
                    nlmsg_len: std::mem::size_of::<NhDumpReq>() as u32,
                    nlmsg_type: msg_type,
                    nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
                    nlmsg_seq: seq,
                    nlmsg_pid: 0,
                },
                nhm: NhMsg {
                    nh_family: family,
                    nh_scope: 0,
                    nh_protocol: 0,
                    resvd: 0,
                    nh_flags: 0,
                },
            };
            unsafe {
                send(
                    self.fd,
                    &req as *const NhDumpReq as *const c_void,
                    std::mem::size_of::<NhDumpReq>(),
                    0,
                )
            }
        } else {
            #[repr(C)]
            struct DumpReq {
                hdr: NlMsgHdr,
                rtgen: [u8; 4],
            }
            let req = DumpReq {
                hdr: NlMsgHdr {
                    nlmsg_len: std::mem::size_of::<DumpReq>() as u32,
                    nlmsg_type: msg_type,
                    nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
                    nlmsg_seq: seq,
                    nlmsg_pid: 0,
                },
                rtgen: [family, 0, 0, 0],
            };
            unsafe {
                send(
                    self.fd,
                    &req as *const DumpReq as *const c_void,
                    std::mem::size_of::<DumpReq>(),
                    0,
                )
            }
        };
        if n < 0 {
            return Err(format!("send dump failed: {}", std::io::Error::last_os_error()));
        }
        Ok(seq)
    }

    pub fn dump_all(&mut self, msg_type: u16, family: u8) -> Result<Vec<NetlinkEvent>, String> {
        let _seq = self.send_dump(msg_type, family)?;
        let mut events = Vec::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let n = unsafe { recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
            if n < 0 {
                return Err(format!("recv dump failed: {}", std::io::Error::last_os_error()));
            }
            let (parsed, done) = parse_netlink_buffer(
                &buf[..n as usize],
                &mut self.ifindex_to_name,
                &mut self.table_to_vrf,
            )?;
            events.extend(parsed);
            if done {
                break;
            }
        }
        Ok(events)
    }

    pub fn poll_events(&mut self, timeout_ms: i32) -> Result<Vec<NetlinkEvent>, String> {
        let mut pfd = PollFd {
            fd: self.fd,
            events: 1, // POLLIN
            revents: 0,
        };
        let rc = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if rc <= 0 {
            return Ok(Vec::new());
        }
        let mut all = Vec::new();
        let mut buf = vec![0u8; 65536];
        let mut flags = 0;
        loop {
            let n = unsafe { recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), flags) };
            if n <= 0 {
                break;
            }
            let (parsed, _) = parse_netlink_buffer(
                &buf[..n as usize],
                &mut self.ifindex_to_name,
                &mut self.table_to_vrf,
            )?;
            all.extend(parsed);
            flags = MSG_DONTWAIT;
        }
        Ok(all)
    }
}

impl Drop for NetlinkSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { close(self.fd) };
        }
    }
}

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn read_struct<T: Copy>(buf: &[u8]) -> Option<T> {
    if buf.len() < std::mem::size_of::<T>() {
        return None;
    }
    Some(unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const T) })
}

fn iter_attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while let Some(rta) = read_struct::<RtAttr>(buf) {
        let len = rta.rta_len as usize;
        if len < 4 || len > buf.len() {
            break;
        }
        out.push((rta.rta_type & 0x7fff, &buf[4..len]));
        let step = align4(len);
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    out
}

fn parse_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_u32_ne(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 4 {
        return None;
    }
    Some(u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn parse_u16_ne(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 2 {
        return None;
    }
    Some(u16::from_ne_bytes([bytes[0], bytes[1]]))
}

fn parse_ip(family: u8, bytes: &[u8]) -> Option<IpAddr> {
    if family == AF_INET && bytes.len() >= 4 {
        Some(IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])))
    } else if family == AF_INET6 && bytes.len() >= 16 {
        let mut oct = [0u8; 16];
        oct.copy_from_slice(&bytes[..16]);
        Some(IpAddr::V6(Ipv6Addr::from(oct)))
    } else {
        None
    }
}

pub fn parse_netlink_buffer(
    mut buf: &[u8],
    ifmap: &mut BTreeMap<i32, String>,
    vrfmap: &mut BTreeMap<u32, String>,
) -> Result<(Vec<NetlinkEvent>, bool), String> {
    let mut events = Vec::new();
    let mut done = false;

    while let Some(hdr) = read_struct::<NlMsgHdr>(buf) {
        let msg_len = hdr.nlmsg_len as usize;
        if msg_len < std::mem::size_of::<NlMsgHdr>() || msg_len > buf.len() {
            break;
        }
        let payload = &buf[std::mem::size_of::<NlMsgHdr>()..msg_len];
        match hdr.nlmsg_type {
            NLMSG_NOOP => {}
            NLMSG_DONE => {
                done = true;
            }
            NLMSG_ERROR => {
                if payload.len() >= 4 {
                    let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if err != 0 {
                        return Err(format!("netlink error {}", err));
                    }
                }
            }
            RTM_NEWLINK | RTM_DELLINK => {
                if let Some(ev) = parse_link_msg(hdr.nlmsg_type == RTM_DELLINK, payload, ifmap, vrfmap) {
                    events.push(ev);
                }
            }
            RTM_NEWADDR | RTM_DELADDR => {
                if let Some(ev) = parse_addr_msg(hdr.nlmsg_type == RTM_DELADDR, payload, ifmap) {
                    events.push(ev);
                }
            }
            RTM_NEWNEIGH | RTM_DELNEIGH => {
                if let Some(ev) = parse_neigh_msg(hdr.nlmsg_type == RTM_DELNEIGH, payload, ifmap) {
                    events.push(ev);
                }
            }
            RTM_NEWNEXTHOP | RTM_DELNEXTHOP => {
                if let Some(ev) = parse_nexthop_msg(hdr.nlmsg_type == RTM_DELNEXTHOP, payload, ifmap) {
                    events.push(ev);
                }
            }
            RTM_NEWROUTE | RTM_DELROUTE => {
                if let Some(ev) = parse_route_msg(hdr.nlmsg_type == RTM_DELROUTE, payload, ifmap, vrfmap) {
                    events.push(ev);
                }
            }
            _ => {}
        }
        let step = align4(msg_len);
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    Ok((events, done))
}

fn parse_link_msg(
    is_del: bool,
    payload: &[u8],
    ifmap: &mut BTreeMap<i32, String>,
    vrfmap: &mut BTreeMap<u32, String>,
) -> Option<NetlinkEvent> {
    let ifi = read_struct::<IfInfoMsg>(payload)?;
    let attrs = iter_attrs(&payload[std::mem::size_of::<IfInfoMsg>()..]);
    if ifi.ifi_family == AF_BRIDGE {
        if is_del {
            return None;
        }
        let mut ifname = ifmap.get(&ifi.ifi_index).cloned().unwrap_or_default();
        let mut vlans = Vec::new();
        let mut untagged_vlans = Vec::new();
        let mut pvid = None;
        let mut range_start: Option<u16> = None;
        for (t, v) in &attrs {
            if *t == IFLA_IFNAME {
                ifname = parse_cstr(v);
            } else if *t == IFLA_AF_SPEC {
                for (bt, bv) in iter_attrs(v) {
                    if bt == IFLA_BRIDGE_VLAN_INFO && bv.len() >= 4 {
                        let flags = u16::from_ne_bytes([bv[0], bv[1]]);
                        let vid = u16::from_ne_bytes([bv[2], bv[3]]);
                        if (flags & BRIDGE_VLAN_INFO_RANGE_BEGIN) != 0 {
                            range_start = Some(vid);
                            continue;
                        }
                        if (flags & BRIDGE_VLAN_INFO_RANGE_END) != 0 {
                            let start = range_start.take().unwrap_or(vid);
                            for x in start..=vid {
                                if let Ok(bvid) = BridgeVid::try_new(x) {
                                    vlans.push(bvid);
                                    if (flags & BRIDGE_VLAN_INFO_UNTAGGED) != 0 {
                                        untagged_vlans.push(bvid);
                                    }
                                }
                            }
                            continue;
                        }
                        if let Ok(bvid) = BridgeVid::try_new(vid) {
                            vlans.push(bvid);
                            if (flags & BRIDGE_VLAN_INFO_PVID) != 0 {
                                pvid = Some(bvid);
                            }
                            if (flags & BRIDGE_VLAN_INFO_UNTAGGED) != 0 {
                                untagged_vlans.push(bvid);
                            }
                        }
                    }
                }
            }
        }
        if ifname.is_empty() || vlans.is_empty() {
            return None;
        }
        return Some(NetlinkEvent::BridgeVlan(BridgeVlanInfo {
            ifname,
            vlans,
            untagged_vlans,
            pvid,
        }));
    }
    let mut ifname = String::new();
    let mut mac: Option<UnicastMac> = None;
    let mut mtu = 1500u32;
    let mut link_idx: Option<i32> = None;
    let mut master_idx: Option<i32> = None;
    let mut kind = if (ifi.ifi_flags & 0x8) != 0 {
        LinkKind::Loopback
    } else {
        LinkKind::Physical
    };
    let mut vlan_id = None;
    let mut vrf_table = None;

    for (t, v) in attrs {
        match t {
            IFLA_IFNAME => ifname = parse_cstr(v),
            IFLA_ADDRESS if v.len() >= 6 => {
                let mut raw = [0u8; 6];
                raw.copy_from_slice(&v[..6]);
                mac = UnicastMac::try_new(raw).ok();
            }
            IFLA_MTU => {
                if let Some(m) = parse_u32_ne(v) {
                    mtu = m;
                }
            }
            IFLA_LINK => {
                if let Some(l) = parse_u32_ne(v) {
                    link_idx = Some(l as i32);
                }
            }
            IFLA_MASTER => {
                if let Some(m) = parse_u32_ne(v) {
                    master_idx = Some(m as i32);
                }
            }
            IFLA_LINKINFO => {
                let mut kind_str = String::new();
                let mut data_bytes: Option<&[u8]> = None;
                for (lt, lv) in iter_attrs(v) {
                    match lt {
                        IFLA_INFO_KIND => kind_str = parse_cstr(lv),
                        IFLA_INFO_DATA => data_bytes = Some(lv),
                        _ => {}
                    }
                }
                kind = match kind_str.as_str() {
                    "bridge" => LinkKind::Bridge,
                    "vlan" => LinkKind::Vlan,
                    "vrf" => LinkKind::Vrf,
                    _ => kind,
                };
                if let Some(db) = data_bytes {
                    for (dt, dv) in iter_attrs(db) {
                        if kind == LinkKind::Vlan && dt == IFLA_VLAN_ID {
                            vlan_id = parse_u16_ne(dv).and_then(|v| ExternalVid::try_new(v).ok());
                        } else if kind == LinkKind::Vrf && dt == IFLA_VRF_TABLE {
                            vrf_table = parse_u32_ne(dv);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if is_del {
        let name = if ifname.is_empty() {
            ifmap.remove(&ifi.ifi_index).unwrap_or_default()
        } else {
            ifmap.remove(&ifi.ifi_index);
            ifname
        };
        return Some(NetlinkEvent::DelLink {
            ifindex: ifi.ifi_index,
            ifname: name,
        });
    }

    if !ifname.is_empty() {
        ifmap.insert(ifi.ifi_index, ifname.clone());
    }
    if kind == LinkKind::Vrf {
        if let Some(tbl) = vrf_table {
            vrfmap.insert(tbl, ifname.clone());
        }
    }
    let link_ifname = link_idx.and_then(|i| ifmap.get(&i).cloned());
    let master_ifname = master_idx.and_then(|i| ifmap.get(&i).cloned());

    Some(NetlinkEvent::NewLink(LinkInfo {
        ifindex: ifi.ifi_index,
        ifname,
        mac,
        mtu,
        flags: ifi.ifi_flags,
        link_ifname,
        master_ifname,
        kind,
        vlan_id,
        vrf_table,
    }))
}

fn parse_addr_msg(
    is_del: bool,
    payload: &[u8],
    ifmap: &BTreeMap<i32, String>,
) -> Option<NetlinkEvent> {
    let ifa = read_struct::<IfAddrMsg>(payload)?;
    let attrs = iter_attrs(&payload[std::mem::size_of::<IfAddrMsg>()..]);
    let mut addr = None;
    let mut label = None;
    for (t, v) in attrs {
        match t {
            IFA_LOCAL => addr = parse_ip(ifa.ifa_family, v),
            IFA_ADDRESS if addr.is_none() => addr = parse_ip(ifa.ifa_family, v),
            IFA_LABEL => label = Some(parse_cstr(v)),
            _ => {}
        }
    }
    let addr = addr?;
    let ifname = label
        .or_else(|| ifmap.get(&(ifa.ifa_index as i32)).cloned())
        .unwrap_or_else(|| format!("if{}", ifa.ifa_index));
    let scope = match ifa.ifa_scope {
        0 => "global",
        253 => "link",
        254 => "host",
        _ => "other",
    }
    .to_string();
    let info = AddrInfo {
        ifindex: ifa.ifa_index as i32,
        ifname,
        addr,
        prefix_len: ifa.ifa_prefixlen,
        scope,
    };
    Some(if is_del {
        NetlinkEvent::DelAddr(info)
    } else {
        NetlinkEvent::NewAddr(info)
    })
}

fn parse_neigh_msg(
    is_del: bool,
    payload: &[u8],
    ifmap: &BTreeMap<i32, String>,
) -> Option<NetlinkEvent> {
    let ndm = read_struct::<NdMsg>(payload)?;
    let attrs = iter_attrs(&payload[std::mem::size_of::<NdMsg>()..]);
    let mut dst = None;
    let mut lladdr = None;
    for (t, v) in attrs {
        match t {
            NDA_DST => dst = parse_ip(ndm.ndm_family, v),
            NDA_LLADDR if v.len() >= 6 => {
                let mut m = [0u8; 6];
                m.copy_from_slice(&v[..6]);
                lladdr = UnicastMac::try_new(m).ok();
            }
            _ => {}
        }
    }
    let dst = dst?;
    let dev = ifmap
        .get(&ndm.ndm_ifindex)
        .cloned()
        .unwrap_or_else(|| format!("if{}", ndm.ndm_ifindex));
    if is_del {
        return Some(NetlinkEvent::DelNeigh { dev, dst });
    }
    Some(NetlinkEvent::NewNeigh(NeighInfo {
        ifindex: ndm.ndm_ifindex,
        dev,
        dst,
        lladdr,
        is_permanent: (ndm.ndm_state & 0x80) != 0, // NUD_PERMANENT
        is_failed: (ndm.ndm_state & 0x20) != 0,    // NUD_FAILED
    }))
}

fn parse_via_attr(v: &[u8]) -> Option<IpAddr> {
    if v.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([v[0], v[1]]) as u8;
    parse_ip(family, &v[2..])
}

fn parse_nexthop_msg(
    is_del: bool,
    payload: &[u8],
    ifmap: &BTreeMap<i32, String>,
) -> Option<NetlinkEvent> {
    let nhm = read_struct::<NhMsg>(payload)?;
    let attrs = iter_attrs(&payload[std::mem::size_of::<NhMsg>()..]);
    let mut id: Option<u32> = None;
    let mut blackhole = false;
    let mut oif: Option<i32> = None;
    let mut gateway: Option<IpAddr> = None;
    let mut group: Vec<NexthopGroupMember> = Vec::new();

    for (t, v) in attrs {
        match t {
            NHA_ID => id = parse_u32_ne(v),
            NHA_BLACKHOLE => blackhole = true,
            NHA_OIF => {
                if let Some(idx) = parse_u32_ne(v) {
                    oif = Some(idx as i32);
                }
            }
            NHA_GATEWAY => {
                gateway = parse_ip(nhm.nh_family, v).or_else(|| {
                    if v.len() == 4 {
                        parse_ip(AF_INET, v)
                    } else if v.len() == 16 {
                        parse_ip(AF_INET6, v)
                    } else {
                        None
                    }
                });
            }
            NHA_GROUP => {
                let mut g = v;
                let sz = std::mem::size_of::<NexthopGrpRaw>();
                while g.len() >= sz {
                    if let Some(raw) = read_struct::<NexthopGrpRaw>(g)
                        && let Ok(member_id) = NexthopId::try_new(raw.id)
                    {
                        group.push(NexthopGroupMember {
                            id: member_id,
                            weight: raw.weight.saturating_add(1),
                        });
                    }
                    g = &g[sz..];
                }
            }
            _ => {}
        }
    }

    let id = NexthopId::try_new(id?).ok()?;
    if is_del {
        return Some(NetlinkEvent::DelNexthop { id });
    }
    let spec = if blackhole {
        NexthopSpec::Blackhole
    } else if let Some(members) = NonEmptyVec::from_vec(group) {
        NexthopSpec::Group(members)
    } else if let Some(idx) = oif {
        let dev = ifmap
            .get(&idx)
            .cloned()
            .unwrap_or_else(|| format!("if{}", idx));
        NexthopSpec::Single { dev, gateway }
    } else {
        return None;
    };
    Some(NetlinkEvent::NewNexthop(NexthopInfo { id, spec }))
}

fn parse_route_msg(
    is_del: bool,
    payload: &[u8],
    ifmap: &BTreeMap<i32, String>,
    vrfmap: &BTreeMap<u32, String>,
) -> Option<NetlinkEvent> {
    let rtm = read_struct::<RtMsg>(payload)?;
    let attrs = iter_attrs(&payload[std::mem::size_of::<RtMsg>()..]);
    let mut table_id = rtm.rtm_table as u32;
    let mut dst = None;
    let mut gateway = None;
    let mut oif: Option<i32> = None;
    let mut nh_id: Option<u32> = None;
    let mut nexthops = Vec::new();

    for (t, v) in attrs {
        match t {
            RTA_TABLE => {
                if let Some(tid) = parse_u32_ne(v) {
                    table_id = tid;
                }
            }
            RTA_DST => dst = parse_ip(rtm.rtm_family, v),
            RTA_GATEWAY => gateway = parse_ip(rtm.rtm_family, v),
            RTA_VIA => {
                if let Some(via_ip) = parse_via_attr(v) {
                    gateway = Some(via_ip);
                }
            }
            RTA_OIF => {
                if let Some(idx) = parse_u32_ne(v) {
                    oif = Some(idx as i32);
                }
            }
            RTA_NH_ID => nh_id = parse_u32_ne(v),
            RTA_MULTIPATH => {
                let mut mp = v;
                while let Some(rtnh) = read_struct::<RtNexthop>(mp) {
                    let len = rtnh.rtnh_len as usize;
                    if len < std::mem::size_of::<RtNexthop>() || len > mp.len() {
                        break;
                    }
                    let nh_attrs = iter_attrs(&mp[std::mem::size_of::<RtNexthop>()..len]);
                    let mut nh_gw = None;
                    for (nt, nv) in nh_attrs {
                        if nt == RTA_GATEWAY {
                            nh_gw = parse_ip(rtm.rtm_family, nv);
                        } else if nt == RTA_VIA {
                            if let Some(via_ip) = parse_via_attr(nv) {
                                nh_gw = Some(via_ip);
                            }
                        }
                    }
                    let dev = ifmap
                        .get(&rtnh.rtnh_ifindex)
                        .cloned()
                        .unwrap_or_else(|| format!("if{}", rtnh.rtnh_ifindex));
                    nexthops.push(MultipathBranch {
                        dev,
                        gateway: nh_gw,
                        weight: rtnh.rtnh_hops.saturating_add(1),
                    });
                    let step = align4(len);
                    if step >= mp.len() {
                        break;
                    }
                    mp = &mp[step..];
                }
            }
            _ => {}
        }
    }

    let table = match table_id {
        254 => "main".to_string(),
        255 => "local".to_string(),
        253 => "default".to_string(),
        id => vrfmap
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("table{}", id)),
    };
    let prefix = RoutePrefix::from_netlink(rtm.rtm_family == AF_INET6, dst, rtm.rtm_dst_len).ok()?;
    if is_del {
        return Some(NetlinkEvent::DelRoute { table, prefix });
    }

    let dev = oif.and_then(|i| ifmap.get(&i).cloned());
    let action = match rtm.rtm_type {
        RTN_LOCAL => RouteAction::Local,
        RTN_BROADCAST => RouteAction::Broadcast,
        RTN_ANYCAST => RouteAction::Anycast,
        RTN_BLACKHOLE => RouteAction::Blackhole,
        RTN_UNREACHABLE => RouteAction::Unreachable,
        _ => {
            if let Some(id) = nh_id.and_then(|raw| NexthopId::try_new(raw).ok()) {
                RouteAction::NexthopRef(id)
            } else if let Some(mp) = NonEmptyVec::from_vec(nexthops) {
                RouteAction::Multipath(mp)
            } else if let (Some(d), Some(gw)) = (dev.clone(), gateway) {
                RouteAction::ViaGateway { dev: d, gateway: gw }
            } else if let Some(d) = dev {
                RouteAction::Connected { dev: d }
            } else {
                return None;
            }
        }
    };

    Some(NetlinkEvent::NewRoute(RouteInfo {
        table,
        prefix,
        action,
        protocol: format!("{}", rtm.rtm_protocol),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_attr(buf: &mut Vec<u8>, rta_type: u16, data: &[u8]) {
        let len = (4 + data.len()) as u16;
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&rta_type.to_ne_bytes());
        buf.extend_from_slice(data);
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    }

    fn wrap_nlmsg(nlmsg_type: u16, body: &[u8]) -> Vec<u8> {
        let total = (16 + body.len()) as u32;
        let mut msg = Vec::new();
        msg.extend_from_slice(&total.to_ne_bytes());
        msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&1u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(body);
        msg
    }

    #[test]
    fn parses_synthetic_netlink_link_neigh_and_multipath_route() {
        let mut ifmap = BTreeMap::new();
        let mut vrfmap = BTreeMap::new();
        vrfmap.insert(1005, "n3".to_string());

        // 1. RTM_NEWLINK for swp30s2.21 (ifindex 87)
        let mut link_body = vec![0u8; std::mem::size_of::<IfInfoMsg>()];
        link_body[4..8].copy_from_slice(&87i32.to_ne_bytes());
        push_attr(&mut link_body, IFLA_IFNAME, b"swp30s2.21\0");
        push_attr(&mut link_body, IFLA_ADDRESS, &[0x02, 0x00, 0x00, 0x00, 0x02, 0x51]);
        let msg1 = wrap_nlmsg(RTM_NEWLINK, &link_body);

        // 2. RTM_NEWNEIGH for 169.254.0.1 PERMANENT
        let mut neigh_body = vec![0u8; std::mem::size_of::<NdMsg>()];
        neigh_body[0] = AF_INET;
        neigh_body[4..8].copy_from_slice(&87i32.to_ne_bytes());
        neigh_body[8..10].copy_from_slice(&0x80u16.to_ne_bytes()); // NUD_PERMANENT
        push_attr(&mut neigh_body, NDA_DST, &[169, 254, 0, 1]);
        push_attr(&mut neigh_body, NDA_LLADDR, &[0xa8, 0x1e, 0x84, 0x61, 0xd3, 0x3f]);
        let msg2 = wrap_nlmsg(RTM_NEWNEIGH, &neigh_body);

        // 3. RTM_NEWROUTE multipath with RTA_TABLE=1005
        let mut route_body = vec![0u8; std::mem::size_of::<RtMsg>()];
        route_body[0] = AF_INET;
        route_body[1] = 28;
        route_body[7] = RTN_UNICAST;
        push_attr(&mut route_body, RTA_DST, &[10, 207, 193, 16]);
        push_attr(&mut route_body, RTA_TABLE, &1005u32.to_ne_bytes());

        let mut mp_buf = Vec::new();
        let mut nh1 = Vec::new();
        nh1.extend_from_slice(&0u16.to_ne_bytes()); // len placeholder
        nh1.push(0x04); // RTNH_F_ONLINK
        nh1.push(0);    // hops
        nh1.extend_from_slice(&87i32.to_ne_bytes());
        push_attr(&mut nh1, RTA_GATEWAY, &[169, 254, 0, 1]);
        let nh1_len = nh1.len() as u16;
        nh1[0..2].copy_from_slice(&nh1_len.to_ne_bytes());
        mp_buf.extend_from_slice(&nh1);
        push_attr(&mut route_body, RTA_MULTIPATH, &mp_buf);
        let msg3 = wrap_nlmsg(RTM_NEWROUTE, &route_body);

        let mut combined = Vec::new();
        combined.extend_from_slice(&msg1);
        combined.extend_from_slice(&msg2);
        combined.extend_from_slice(&msg3);

        let (events, _) = parse_netlink_buffer(&combined, &mut ifmap, &mut vrfmap).unwrap();
        assert_eq!(events.len(), 3);
        match &events[1] {
            NetlinkEvent::NewNeigh(n) => {
                assert_eq!(n.dev, "swp30s2.21");
                assert!(n.is_permanent);
            }
            _ => panic!("expected NewNeigh"),
        }
        match &events[2] {
            NetlinkEvent::NewRoute(r) => {
                assert_eq!(r.table, "n3");
                assert_eq!(r.prefix.prefix_len(), 28);
                match &r.action {
                    RouteAction::Multipath(mp) => assert_eq!(mp.len(), 1),
                    other => panic!("expected Multipath, got {:?}", other),
                }
            }
            _ => panic!("expected NewRoute"),
        }
    }

    #[test]
    fn parses_rta_via_and_nexthop_objects_from_frr8() {
        let mut ifmap = BTreeMap::new();
        ifmap.insert(55, "swp32.100".to_string());
        ifmap.insert(87, "swp30s2.21".to_string());
        let mut vrfmap = BTreeMap::new();
        vrfmap.insert(1002, "internet".to_string());

        let peer_fe80: Ipv6Addr = "fe80::200:5eff:fe00:5302".parse().unwrap();
        let peer_fe80_b: Ipv6Addr = "fe80::211:22ff:fe33:4455".parse().unwrap();

        // 1. Single-path IPv4 route with RTA_VIA (AF_INET6 fe80::) + RTA_OIF
        let mut r1_body = vec![0u8; std::mem::size_of::<RtMsg>()];
        r1_body[0] = AF_INET;
        r1_body[1] = 32;
        r1_body[7] = RTN_UNICAST;
        push_attr(&mut r1_body, RTA_DST, &[192, 0, 2, 2]);
        push_attr(&mut r1_body, RTA_TABLE, &1002u32.to_ne_bytes());
        push_attr(&mut r1_body, RTA_OIF, &55u32.to_ne_bytes());
        let mut via_bytes = Vec::new();
        via_bytes.extend_from_slice(&(AF_INET6 as u16).to_ne_bytes());
        via_bytes.extend_from_slice(&peer_fe80.octets());
        push_attr(&mut r1_body, RTA_VIA, &via_bytes);
        let msg1 = wrap_nlmsg(RTM_NEWROUTE, &r1_body);

        // 2. Multipath IPv4 route with RTA_VIA inside RTA_MULTIPATH
        let mut r2_body = vec![0u8; std::mem::size_of::<RtMsg>()];
        r2_body[0] = AF_INET;
        r2_body[1] = 32;
        r2_body[7] = RTN_UNICAST;
        push_attr(&mut r2_body, RTA_DST, &[192, 0, 2, 51]);
        push_attr(&mut r2_body, RTA_TABLE, &1002u32.to_ne_bytes());
        let mut mp_buf = Vec::new();
        for (ifidx, ip6) in [(55i32, peer_fe80), (87i32, peer_fe80_b)] {
            let mut nh = Vec::new();
            nh.extend_from_slice(&0u16.to_ne_bytes());
            nh.push(0x04);
            nh.push(0);
            nh.extend_from_slice(&ifidx.to_ne_bytes());
            let mut vb = Vec::new();
            vb.extend_from_slice(&(AF_INET6 as u16).to_ne_bytes());
            vb.extend_from_slice(&ip6.octets());
            push_attr(&mut nh, RTA_VIA, &vb);
            let nlen = nh.len() as u16;
            nh[0..2].copy_from_slice(&nlen.to_ne_bytes());
            mp_buf.extend_from_slice(&nh);
        }
        push_attr(&mut r2_body, RTA_MULTIPATH, &mp_buf);
        let msg2 = wrap_nlmsg(RTM_NEWROUTE, &r2_body);

        // 3. RTM_NEWNEXTHOP single (id=10, oif=55, gw=fe80::) + group (id=20, member 10)
        let mut nh_single = vec![0u8; std::mem::size_of::<NhMsg>()];
        nh_single[0] = AF_INET6;
        push_attr(&mut nh_single, NHA_ID, &10u32.to_ne_bytes());
        push_attr(&mut nh_single, NHA_OIF, &55u32.to_ne_bytes());
        push_attr(&mut nh_single, NHA_GATEWAY, &peer_fe80.octets());
        let msg3 = wrap_nlmsg(RTM_NEWNEXTHOP, &nh_single);

        let mut nh_grp = vec![0u8; std::mem::size_of::<NhMsg>()];
        nh_grp[0] = 0;
        push_attr(&mut nh_grp, NHA_ID, &20u32.to_ne_bytes());
        let mut grp_bytes = Vec::new();
        grp_bytes.extend_from_slice(&10u32.to_ne_bytes());
        grp_bytes.push(0);
        grp_bytes.push(0);
        grp_bytes.extend_from_slice(&0u16.to_ne_bytes());
        push_attr(&mut nh_grp, NHA_GROUP, &grp_bytes);
        let msg4 = wrap_nlmsg(RTM_NEWNEXTHOP, &nh_grp);

        // 4. Route referencing RTA_NH_ID=20
        let mut r3_body = vec![0u8; std::mem::size_of::<RtMsg>()];
        r3_body[0] = AF_INET;
        r3_body[1] = 32;
        r3_body[7] = RTN_UNICAST;
        push_attr(&mut r3_body, RTA_DST, &[192, 0, 2, 52]);
        push_attr(&mut r3_body, RTA_TABLE, &1002u32.to_ne_bytes());
        push_attr(&mut r3_body, RTA_NH_ID, &20u32.to_ne_bytes());
        let msg5 = wrap_nlmsg(RTM_NEWROUTE, &r3_body);

        let mut combined = Vec::new();
        for m in [msg1, msg2, msg3, msg4, msg5] {
            combined.extend_from_slice(&m);
        }
        let (events, _) = parse_netlink_buffer(&combined, &mut ifmap, &mut vrfmap).unwrap();
        assert_eq!(events.len(), 5);
        match &events[0] {
            NetlinkEvent::NewRoute(r) => {
                assert_eq!(
                    r.action,
                    RouteAction::ViaGateway {
                        dev: "swp32.100".to_string(),
                        gateway: IpAddr::V6(peer_fe80),
                    }
                );
            }
            _ => panic!("expected NewRoute with RTA_VIA"),
        }
        match &events[1] {
            NetlinkEvent::NewRoute(r) => match &r.action {
                RouteAction::Multipath(mp) => {
                    let v = mp.to_vec();
                    assert_eq!(v.len(), 2);
                    assert_eq!(v[0].gateway, Some(IpAddr::V6(peer_fe80)));
                    assert_eq!(v[1].gateway, Some(IpAddr::V6(peer_fe80_b)));
                }
                other => panic!("expected multipath NewRoute, got {:?}", other),
            },
            _ => panic!("expected multipath NewRoute with RTA_VIA"),
        }
        match &events[2] {
            NetlinkEvent::NewNexthop(nh) => {
                assert_eq!(nh.id.as_u32(), 10);
                assert_eq!(
                    nh.spec,
                    NexthopSpec::Single {
                        dev: "swp32.100".to_string(),
                        gateway: Some(IpAddr::V6(peer_fe80)),
                    }
                );
            }
            _ => panic!("expected NewNexthop"),
        }
        match &events[3] {
            NetlinkEvent::NewNexthop(nh) => {
                assert_eq!(nh.id.as_u32(), 20);
                match &nh.spec {
                    NexthopSpec::Group(g) => {
                        assert_eq!(g.len(), 1);
                        assert_eq!(g.first().id.as_u32(), 10);
                    }
                    other => panic!("expected group NexthopSpec, got {:?}", other),
                }
            }
            _ => panic!("expected group NewNexthop"),
        }
        match &events[4] {
            NetlinkEvent::NewRoute(r) => {
                assert_eq!(r.action, RouteAction::NexthopRef(NexthopId::try_new(20).unwrap()));
            }
            _ => panic!("expected NewRoute with RTA_NH_ID"),
        }
    }
}

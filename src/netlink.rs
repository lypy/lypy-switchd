use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_int, c_uint, c_void};

use crate::types::{
    BridgeVid, ExternalVid, L4PortMatch, MultipathBranch, NexthopGroupMember, NexthopId,
    NexthopSpec, NonEmptyVec, RouteAction, RoutePrefix, TC_ACL_CHAIN, TcFlowerAction,
    TcFlowerFilter, TcFlowerProto, UnicastMac,
};

pub const AF_NETLINK: c_int = 16;
pub const SOCK_RAW: c_int = 3;
pub const NETLINK_ROUTE: c_int = 0;

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_MULTI: u16 = 0x02;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_CREATE: u16 = 0x400;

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
pub const RTM_NEWQDISC: u16 = 36;
pub const RTM_DELQDISC: u16 = 37;
pub const RTM_NEWTFILTER: u16 = 44;
pub const RTM_DELTFILTER: u16 = 45;
pub const RTM_GETTFILTER: u16 = 46;
pub const RTM_NEWNEXTHOP: u16 = 104;
pub const RTM_DELNEXTHOP: u16 = 105;
pub const RTM_GETNEXTHOP: u16 = 106;

pub const RTMGRP_LINK: u32 = 0x1;
pub const RTMGRP_NEIGH: u32 = 0x4;
pub const RTMGRP_TC: u32 = 0x8;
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
pub const IFLA_PROTINFO: u16 = 12;
pub const IFLA_BRPORT_STATE: u16 = 1;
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

pub const TC_H_CLSACT: u32 = 0xffff_fff1;
pub const TC_H_MIN_INGRESS: u32 = 0xffff_fff2;
pub const TC_H_CLSACT_HANDLE: u32 = 0xffff_0000;

pub const TCA_KIND: u16 = 1;
pub const TCA_OPTIONS: u16 = 2;
pub const TCA_CHAIN: u16 = 11;
pub const TCA_FLOWER_ACT: u16 = 3;
pub const TCA_FLOWER_KEY_ETH_TYPE: u16 = 8;
pub const TCA_FLOWER_KEY_IP_PROTO: u16 = 9;
pub const TCA_FLOWER_KEY_IPV4_SRC: u16 = 10;
pub const TCA_FLOWER_KEY_IPV4_SRC_MASK: u16 = 11;
pub const TCA_FLOWER_KEY_IPV4_DST: u16 = 12;
pub const TCA_FLOWER_KEY_IPV4_DST_MASK: u16 = 13;
pub const TCA_FLOWER_KEY_IPV6_SRC: u16 = 14;
pub const TCA_FLOWER_KEY_IPV6_SRC_MASK: u16 = 15;
pub const TCA_FLOWER_KEY_IPV6_DST: u16 = 16;
pub const TCA_FLOWER_KEY_IPV6_DST_MASK: u16 = 17;
pub const TCA_FLOWER_KEY_TCP_SRC: u16 = 18;
pub const TCA_FLOWER_KEY_TCP_DST: u16 = 19;
pub const TCA_FLOWER_KEY_UDP_SRC: u16 = 20;
pub const TCA_FLOWER_KEY_UDP_DST: u16 = 21;
pub const TCA_FLOWER_FLAGS: u16 = 22;
pub const TCA_FLOWER_KEY_VLAN_ID: u16 = 23;
pub const TCA_FLOWER_KEY_VLAN_ETH_TYPE: u16 = 25;
pub const TCA_FLOWER_KEY_TCP_SRC_MASK: u16 = 35;
pub const TCA_FLOWER_KEY_TCP_DST_MASK: u16 = 36;
pub const TCA_FLOWER_KEY_UDP_SRC_MASK: u16 = 37;
pub const TCA_FLOWER_KEY_UDP_DST_MASK: u16 = 38;
pub const TCA_FLOWER_KEY_ICMPV4_CODE: u16 = 49;
pub const TCA_FLOWER_KEY_ICMPV4_CODE_MASK: u16 = 50;
pub const TCA_FLOWER_KEY_ICMPV4_TYPE: u16 = 51;
pub const TCA_FLOWER_KEY_ICMPV4_TYPE_MASK: u16 = 52;
pub const TCA_FLOWER_KEY_ICMPV6_CODE: u16 = 53;
pub const TCA_FLOWER_KEY_ICMPV6_CODE_MASK: u16 = 54;
pub const TCA_FLOWER_KEY_ICMPV6_TYPE: u16 = 55;
pub const TCA_FLOWER_KEY_ICMPV6_TYPE_MASK: u16 = 56;
pub const TCA_FLOWER_IN_HW_COUNT: u16 = 86;
pub const TCA_FLOWER_KEY_PORT_SRC_MIN: u16 = 87;
pub const TCA_FLOWER_KEY_PORT_SRC_MAX: u16 = 88;
pub const TCA_FLOWER_KEY_PORT_DST_MIN: u16 = 89;
pub const TCA_FLOWER_KEY_PORT_DST_MAX: u16 = 90;
pub const TCA_ACT_KIND: u16 = 1;
pub const TCA_ACT_OPTIONS: u16 = 2;
pub const TCA_GACT_PARMS: u16 = 2;
pub const TC_ACT_OK: i32 = 0;
pub const TC_ACT_SHOT: i32 = 2;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86dd;
pub const TCA_VLAN_PARMS: u16 = 2;
pub const TCA_VLAN_PUSH_VLAN_ID: u16 = 3;
pub const TCA_VLAN_ACT_POP: i32 = 1;
pub const TCA_VLAN_ACT_MODIFY: i32 = 3;
pub const TC_ACT_PIPE: i32 = 3;
pub const NLA_F_NESTED: u16 = 1 << 15;
pub const ETH_P_8021Q: u16 = 0x8100;

// Linux socket option constants (used on AF_NETLINK sockets).
const SOL_SOCKET: c_int = 1;
const SO_RCVBUF: c_int = 8;
const SO_RCVBUFFORCE: c_int = 33;
const SOL_NETLINK: c_int = 270;
const NETLINK_NO_ENOBUFS: c_int = 5;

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
#[allow(non_snake_case)]
pub struct TcMsg {
    pub tcm_family: u8,
    pub tcm__pad1: u8,
    pub tcm__pad2: u16,
    pub tcm_ifindex: i32,
    pub tcm_handle: u32,
    pub tcm_parent: u32,
    pub tcm_info: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TcVlan {
    pub index: u32,
    pub capab: u32,
    pub action: i32,
    pub refcnt: i32,
    pub bindcnt: i32,
    pub v_action: i32,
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
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn send(sockfd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn poll(fds: *mut PollFd, nfds: c_uint, timeout: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn if_nametoindex(ifname: *const std::os::raw::c_char) -> c_uint;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkKind {
    Physical,
    Loopback,
    Dummy,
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
    BridgeVlanDel { ifname: String, vids: Vec<BridgeVid> },
    BridgePortStp { ifname: String, state: u8 },
    NewAddr(AddrInfo),
    DelAddr(AddrInfo),
    NewNeigh(NeighInfo),
    DelNeigh { dev: String, dst: IpAddr },
    NewNexthop(NexthopInfo),
    DelNexthop { id: NexthopId },
    NewRoute(RouteInfo),
    DelRoute { table: String, prefix: RoutePrefix },
    TcChanged { ifindex: i32 },
    TcFlowerAdd(TcFlowerFilter),
    TcFlowerDel {
        ifindex: i32,
        chain: u32,
        pref: u16,
        handle: u32,
    },
}

pub struct NetlinkSocket {
    fd: c_int,
    seq: u32,
    ifindex_to_name: BTreeMap<i32, String>,
    table_to_vrf: BTreeMap<u32, String>,
}

const COMMAND_SOCKET_RCVBUF_BYTES: c_int = 256 * 1024;
const EVENT_SOCKET_RCVBUF_BYTES: c_int = 64 * 1024 * 1024;

impl NetlinkSocket {
    pub fn open(subscribe_groups: u32) -> Result<Self, String> {
        Self::open_with_rcvbuf(subscribe_groups, EVENT_SOCKET_RCVBUF_BYTES)
    }

    pub fn open_command() -> Result<Self, String> {
        Self::open_with_rcvbuf(0, COMMAND_SOCKET_RCVBUF_BYTES)
    }

    fn open_with_rcvbuf(subscribe_groups: u32, rcvbuf: c_int) -> Result<Self, String> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
        if fd < 0 {
            return Err(format!("socket(AF_NETLINK) failed: {}", std::io::Error::last_os_error()));
        }
        let rc_force = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVBUFFORCE,
                &rcvbuf as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as u32,
            )
        };
        if rc_force < 0 {
            let _ = unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVBUF,
                    &rcvbuf as *const c_int as *const c_void,
                    std::mem::size_of::<c_int>() as u32,
                )
            };
        }
        let no_enobufs: c_int = 1;
        let _ = unsafe {
            setsockopt(
                fd,
                SOL_NETLINK,
                NETLINK_NO_ENOBUFS,
                &no_enobufs as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as u32,
            )
        };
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

    pub fn dump_tfilters_ingress(&mut self, ifindex: i32) -> Result<Vec<NetlinkEvent>, String> {
        if ifindex <= 0 {
            return Ok(Vec::new());
        }
        let seq = self.next_seq();
        let mut msg = Vec::with_capacity(64);
        let hdr = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: RTM_GETTFILTER,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
            nlmsg_seq: seq,
            nlmsg_pid: 0,
        };
        let tc = TcMsg {
            tcm_family: 0,
            tcm__pad1: 0,
            tcm__pad2: 0,
            tcm_ifindex: ifindex,
            tcm_handle: 0,
            tcm_parent: TC_H_MIN_INGRESS,
            tcm_info: 0,
        };
        append_nlmsghdr_and_tcmsg(&mut msg, hdr, tc);
        let total_len = msg.len() as u32;
        msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
        let n = unsafe { send(self.fd, msg.as_ptr() as *const c_void, msg.len(), 0) };
        if n < 0 {
            return Err(format!("send RTM_GETTFILTER failed: {}", std::io::Error::last_os_error()));
        }
        let mut events = Vec::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let n = unsafe { recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
            if n < 0 {
                return Err(format!("recv RTM_GETTFILTER failed: {}", std::io::Error::last_os_error()));
            }
            let (parsed, done) = match parse_netlink_buffer(
                &buf[..n as usize],
                &mut self.ifindex_to_name,
                &mut self.table_to_vrf,
            ) {
                Ok(pair) => pair,
                Err(_) => break,
            };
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

    fn next_seq(&mut self) -> u32 {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        seq
    }

    fn send_and_recv_ack(
        &mut self,
        msg: &[u8],
        expected_seq: u32,
        ignore_eexist: bool,
        ignore_enoent: bool,
    ) -> Result<(), String> {
        let n = unsafe { send(self.fd, msg.as_ptr() as *const c_void, msg.len(), 0) };
        if n < 0 {
            return Err(format!(
                "netlink send failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut buf = vec![0u8; 4096];
        loop {
            let r = unsafe { recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
            if r < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("netlink recv ack failed: {}", err));
            }
            if r == 0 {
                return Err("netlink socket closed while awaiting ACK".to_string());
            }
            let mut slice = &buf[..r as usize];
            while let Some(hdr) = read_struct::<NlMsgHdr>(slice) {
                let msg_len = hdr.nlmsg_len as usize;
                if msg_len < std::mem::size_of::<NlMsgHdr>() || msg_len > slice.len() {
                    break;
                }
                if hdr.nlmsg_type == NLMSG_ERROR && hdr.nlmsg_seq == expected_seq {
                    let payload = &slice[std::mem::size_of::<NlMsgHdr>()..msg_len];
                    if payload.len() >= 4 {
                        let err =
                            i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        if err == 0
                            || (ignore_eexist && err == -17)
                            || (ignore_enoent && err == -2)
                        {
                            return Ok(());
                        }
                        return Err(format!("netlink error {}", err));
                    }
                    return Err("truncated NLMSG_ERROR payload".to_string());
                }
                let step = align4(msg_len);
                if step >= slice.len() {
                    break;
                }
                slice = &slice[step..];
            }
        }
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
    if family == AF_INET && bytes.len() == 4 {
        Some(IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])))
    } else if family == AF_INET6 && bytes.len() == 16 {
        let mut oct = [0u8; 16];
        oct.copy_from_slice(bytes);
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
                parse_link_msg(hdr.nlmsg_type == RTM_DELLINK, payload, ifmap, vrfmap, &mut events);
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
            RTM_NEWTFILTER => {
                if let Some(ev) = parse_tfilter_add(payload) {
                    events.push(ev);
                }
            }
            RTM_DELQDISC => {
                if let Some(tc) = read_struct::<TcMsg>(payload) {
                    if tc.tcm_ifindex > 0 {
                        events.push(NetlinkEvent::TcFlowerDel {
                            ifindex: tc.tcm_ifindex,
                            chain: TC_ACL_CHAIN,
                            pref: 0,
                            handle: 0,
                        });
                        events.push(NetlinkEvent::TcChanged {
                            ifindex: tc.tcm_ifindex,
                        });
                    }
                }
            }
            RTM_DELTFILTER => {
                if let Some(ev) = parse_tfilter_del(payload) {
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

fn parse_tc_chain_attr(payload: &[u8]) -> u32 {
    if payload.len() <= std::mem::size_of::<TcMsg>() {
        return 0;
    }
    for (t, v) in iter_attrs(&payload[std::mem::size_of::<TcMsg>()..]) {
        if t == TCA_CHAIN && v.len() >= 4 {
            return u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
        }
    }
    0
}

fn parse_tfilter_del(payload: &[u8]) -> Option<NetlinkEvent> {
    let tc = read_struct::<TcMsg>(payload)?;
    if tc.tcm_ifindex <= 0 {
        return None;
    }
    let chain = parse_tc_chain_attr(payload);
    let pref = (tc.tcm_info >> 16) as u16;
    if chain == TC_ACL_CHAIN {
        return Some(NetlinkEvent::TcFlowerDel {
            ifindex: tc.tcm_ifindex,
            chain,
            pref,
            handle: tc.tcm_handle,
        });
    }
    // Only replay KNET act_vlan rules when chain 0 pref 0 (flush) or pref 10 is affected;
    // deleting a chain 0 pref 100 goto jump must not disturb KNET act_vlan.
    if chain == 0 && (pref == 0 || pref == 10) {
        return Some(NetlinkEvent::TcChanged {
            ifindex: tc.tcm_ifindex,
        });
    }
    None
}

fn parse_tfilter_add(payload: &[u8]) -> Option<NetlinkEvent> {
    let tc = read_struct::<TcMsg>(payload)?;
    if tc.tcm_ifindex <= 0 || tc.tcm_handle == 0 || tc.tcm_parent != TC_H_MIN_INGRESS {
        return None;
    }
    let attr_bytes = payload.get(std::mem::size_of::<TcMsg>()..)?;
    let mut kind = String::new();
    let mut chain = 0u32;
    let mut options: Option<&[u8]> = None;
    for (t, v) in iter_attrs(attr_bytes) {
        match t {
            TCA_KIND => kind = parse_cstr(v),
            TCA_CHAIN if v.len() >= 4 => {
                chain = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            }
            TCA_OPTIONS => options = Some(v),
            _ => {}
        }
    }
    if chain != TC_ACL_CHAIN || kind != "flower" {
        return None;
    }
    let opts = options?;
    let pref = (tc.tcm_info >> 16) as u16;
    let tc_proto = u16::from_be((tc.tcm_info & 0xffff) as u16);

    let mut eth_type: Option<u16> = match tc_proto {
        ETH_P_IP => Some(ETH_P_IP),
        ETH_P_IPV6 => Some(ETH_P_IPV6),
        _ => None,
    };
    let mut vlan_id: Option<u16> = None;
    let mut vlan_eth_type: Option<u16> = None;
    let mut ip_proto: Option<u8> = None;
    let mut src_ip4_val: Option<Ipv4Addr> = None;
    let mut src_ip4_mask: Option<Ipv4Addr> = None;
    let mut dst_ip4_val: Option<Ipv4Addr> = None;
    let mut dst_ip4_mask: Option<Ipv4Addr> = None;
    let mut src_ip6_val: Option<Ipv6Addr> = None;
    let mut src_ip6_mask: Option<Ipv6Addr> = None;
    let mut dst_ip6_val: Option<Ipv6Addr> = None;
    let mut dst_ip6_mask: Option<Ipv6Addr> = None;
    let mut src_port_exact: Option<u16> = None;
    let mut dst_port_exact: Option<u16> = None;
    let mut src_port_min: Option<u16> = None;
    let mut src_port_max: Option<u16> = None;
    let mut dst_port_min: Option<u16> = None;
    let mut dst_port_max: Option<u16> = None;
    let mut icmp_type: Option<u8> = None;
    let mut icmp_type_mask: Option<u8> = None;
    let mut icmp_code: Option<u8> = None;
    let mut icmp_code_mask: Option<u8> = None;
    let mut action: Option<TcFlowerAction> = None;
    let mut unsupported_attrs: Vec<String> = Vec::new();

    for (t, v) in iter_attrs(opts) {
        match t {
            TCA_FLOWER_KEY_ETH_TYPE if v.len() >= 2 => {
                eth_type = Some(u16::from_be_bytes([v[0], v[1]]));
            }
            TCA_FLOWER_KEY_VLAN_ID if v.len() >= 2 => {
                // Linux cls_flower encodes TCA_FLOWER_KEY_VLAN_ID in host endianness.
                vlan_id = Some(u16::from_ne_bytes([v[0], v[1]]));
            }
            TCA_FLOWER_KEY_VLAN_ETH_TYPE if v.len() >= 2 => {
                vlan_eth_type = Some(u16::from_be_bytes([v[0], v[1]]));
            }
            TCA_FLOWER_KEY_IP_PROTO if !v.is_empty() => {
                ip_proto = Some(v[0]);
            }
            TCA_FLOWER_KEY_IPV4_SRC if v.len() >= 4 => {
                src_ip4_val = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3]));
            }
            TCA_FLOWER_KEY_IPV4_SRC_MASK if v.len() >= 4 => {
                src_ip4_mask = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3]));
            }
            TCA_FLOWER_KEY_IPV4_DST if v.len() >= 4 => {
                dst_ip4_val = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3]));
            }
            TCA_FLOWER_KEY_IPV4_DST_MASK if v.len() >= 4 => {
                dst_ip4_mask = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3]));
            }
            TCA_FLOWER_KEY_IPV6_SRC if v.len() >= 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&v[..16]);
                src_ip6_val = Some(Ipv6Addr::from(b));
            }
            TCA_FLOWER_KEY_IPV6_SRC_MASK if v.len() >= 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&v[..16]);
                src_ip6_mask = Some(Ipv6Addr::from(b));
            }
            TCA_FLOWER_KEY_IPV6_DST if v.len() >= 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&v[..16]);
                dst_ip6_val = Some(Ipv6Addr::from(b));
            }
            TCA_FLOWER_KEY_IPV6_DST_MASK if v.len() >= 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&v[..16]);
                dst_ip6_mask = Some(Ipv6Addr::from(b));
            }
            TCA_FLOWER_KEY_TCP_SRC | TCA_FLOWER_KEY_UDP_SRC if v.len() >= 2 => {
                src_port_exact = Some(u16::from_be_bytes([v[0], v[1]]));
            }
            TCA_FLOWER_KEY_TCP_DST | TCA_FLOWER_KEY_UDP_DST if v.len() >= 2 => {
                dst_port_exact = Some(u16::from_be_bytes([v[0], v[1]]));
            }
            TCA_FLOWER_KEY_TCP_SRC_MASK | TCA_FLOWER_KEY_UDP_SRC_MASK if v.len() >= 2 => {
                let mask = u16::from_be_bytes([v[0], v[1]]);
                if mask != 0xffff {
                    unsupported_attrs.push(format!("src_port_mask={:#06x}", mask));
                }
            }
            TCA_FLOWER_KEY_TCP_DST_MASK | TCA_FLOWER_KEY_UDP_DST_MASK if v.len() >= 2 => {
                let mask = u16::from_be_bytes([v[0], v[1]]);
                if mask != 0xffff {
                    unsupported_attrs.push(format!("dst_port_mask={:#06x}", mask));
                }
            }
            TCA_FLOWER_KEY_PORT_SRC_MIN if v.len() >= 2 => {
                src_port_min = Some(u16::from_be_bytes([v[0], v[1]]));
            }
            TCA_FLOWER_KEY_PORT_SRC_MAX if v.len() >= 2 => {
                src_port_max = Some(u16::from_be_bytes([v[0], v[1]]));
            }
            TCA_FLOWER_KEY_PORT_DST_MIN if v.len() >= 2 => {
                dst_port_min = Some(u16::from_be_bytes([v[0], v[1]]));
            }
            TCA_FLOWER_KEY_PORT_DST_MAX if v.len() >= 2 => {
                dst_port_max = Some(u16::from_be_bytes([v[0], v[1]]));
            }
            TCA_FLOWER_KEY_ICMPV4_TYPE | TCA_FLOWER_KEY_ICMPV6_TYPE if !v.is_empty() => {
                icmp_type = Some(v[0]);
            }
            TCA_FLOWER_KEY_ICMPV4_TYPE_MASK | TCA_FLOWER_KEY_ICMPV6_TYPE_MASK if !v.is_empty() => {
                icmp_type_mask = Some(v[0]);
            }
            TCA_FLOWER_KEY_ICMPV4_CODE | TCA_FLOWER_KEY_ICMPV6_CODE if !v.is_empty() => {
                icmp_code = Some(v[0]);
            }
            TCA_FLOWER_KEY_ICMPV4_CODE_MASK | TCA_FLOWER_KEY_ICMPV6_CODE_MASK if !v.is_empty() => {
                icmp_code_mask = Some(v[0]);
            }
            TCA_FLOWER_ACT => {
                let mut act_count = 0usize;
                for (_idx, act_entry) in iter_attrs(v) {
                    act_count += 1;
                    let mut akind = String::new();
                    let mut aopts: Option<&[u8]> = None;
                    for (at, av) in iter_attrs(act_entry) {
                        match at {
                            TCA_ACT_KIND => akind = parse_cstr(av),
                            TCA_ACT_OPTIONS => aopts = Some(av),
                            _ => {}
                        }
                    }
                    if akind == "gact" {
                        if let Some(ao) = aopts {
                            for (gt, gv) in iter_attrs(ao) {
                                if gt == TCA_GACT_PARMS && gv.len() >= 12 {
                                    let gact_action = i32::from_ne_bytes([gv[8], gv[9], gv[10], gv[11]]);
                                    match gact_action {
                                        TC_ACT_OK => action = Some(TcFlowerAction::Pass),
                                        TC_ACT_SHOT => action = Some(TcFlowerAction::Drop),
                                        other => unsupported_attrs.push(format!("gact_action={}", other)),
                                    }
                                }
                            }
                        } else {
                            unsupported_attrs.push("gact_missing_options".to_string());
                        }
                    } else {
                        unsupported_attrs.push(format!("action_kind={}", akind));
                    }
                }
                if act_count != 1 {
                    unsupported_attrs.push(format!("action_count={}", act_count));
                }
            }
            TCA_FLOWER_FLAGS | TCA_FLOWER_IN_HW_COUNT => {}
            other => {
                unsupported_attrs.push(format!("flower_attr={}", other));
            }
        }
    }

    let effective_eth = if tc_proto == ETH_P_8021Q || eth_type == Some(ETH_P_8021Q) {
        vlan_eth_type
    } else {
        eth_type
    };
    let proto = match effective_eth {
        Some(ETH_P_IP) => TcFlowerProto::Ipv4,
        Some(ETH_P_IPV6) => TcFlowerProto::Ipv6,
        other => {
            unsupported_attrs.push(format!("eth_type={:?}", other));
            TcFlowerProto::Ipv4
        }
    };

    let l4_src_port = match (src_port_exact, src_port_min, src_port_max) {
        (Some(p), _, _) => Some(L4PortMatch::Exact(p)),
        (None, Some(min), Some(max)) => Some(L4PortMatch::Range { min, max }),
        (None, Some(_), None) | (None, None, Some(_)) => {
            unsupported_attrs.push("partial_src_port_range".to_string());
            None
        }
        (None, None, None) => None,
    };
    let l4_dst_port = match (dst_port_exact, dst_port_min, dst_port_max) {
        (Some(p), _, _) => Some(L4PortMatch::Exact(p)),
        (None, Some(min), Some(max)) => Some(L4PortMatch::Range { min, max }),
        (None, Some(_), None) | (None, None, Some(_)) => {
            unsupported_attrs.push("partial_dst_port_range".to_string());
            None
        }
        (None, None, None) => None,
    };
    let icmp_type_code = match (icmp_type, icmp_code) {
        (Some(t), Some(c)) => {
            let tm = icmp_type_mask.unwrap_or(0xff);
            let cm = icmp_code_mask.unwrap_or(0xff);
            Some((((u16::from(t)) << 8) | u16::from(c), ((u16::from(tm)) << 8) | u16::from(cm)))
        }
        (Some(t), None) => {
            let tm = icmp_type_mask.unwrap_or(0xff);
            Some(((u16::from(t)) << 8, (u16::from(tm)) << 8))
        }
        (None, Some(c)) => {
            let cm = icmp_code_mask.unwrap_or(0xff);
            Some((u16::from(c), u16::from(cm)))
        }
        (None, None) => None,
    };

    let resolved_action = match action {
        Some(a) => a,
        None => {
            unsupported_attrs.push("missing_gact_action".to_string());
            TcFlowerAction::Drop
        }
    };

    Some(NetlinkEvent::TcFlowerAdd(TcFlowerFilter {
        ifindex: tc.tcm_ifindex,
        chain,
        pref,
        handle: tc.tcm_handle,
        proto,
        vlan_id,
        src_ip4: src_ip4_val.map(|ip| (ip, src_ip4_mask.unwrap_or(Ipv4Addr::from(u32::MAX)))),
        dst_ip4: dst_ip4_val.map(|ip| (ip, dst_ip4_mask.unwrap_or(Ipv4Addr::from(u32::MAX)))),
        src_ip6: src_ip6_val.map(|ip| (ip, src_ip6_mask.unwrap_or(Ipv6Addr::from(u128::MAX)))),
        dst_ip6: dst_ip6_val.map(|ip| (ip, dst_ip6_mask.unwrap_or(Ipv6Addr::from(u128::MAX)))),
        ip_proto,
        l4_src_port,
        l4_dst_port,
        icmp_type_code,
        action: resolved_action,
        unsupported_attrs,
    }))
}

fn parse_link_msg(
    is_del: bool,
    payload: &[u8],
    ifmap: &mut BTreeMap<i32, String>,
    vrfmap: &mut BTreeMap<u32, String>,
    out: &mut Vec<NetlinkEvent>,
) {
    let Some(ifi) = read_struct::<IfInfoMsg>(payload) else {
        return;
    };
    let attrs = iter_attrs(&payload[std::mem::size_of::<IfInfoMsg>()..]);
    if ifi.ifi_family == AF_BRIDGE {
        let mut ifname = ifmap.get(&ifi.ifi_index).cloned().unwrap_or_default();
        let mut vlans = Vec::new();
        let mut untagged_vlans = Vec::new();
        let mut pvid = None;
        let mut stp_state: Option<u8> = None;
        let mut range_start: Option<u16> = None;
        for (t, v) in &attrs {
            if *t == IFLA_IFNAME {
                ifname = parse_cstr(v);
            } else if *t == IFLA_PROTINFO {
                for (pt, pv) in iter_attrs(v) {
                    if pt == IFLA_BRPORT_STATE && !pv.is_empty() {
                        stp_state = Some(pv[0]);
                    }
                }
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
                                match BridgeVid::try_new(x) {
                                    Ok(bvid) => {
                                        vlans.push(bvid);
                                        if (flags & BRIDGE_VLAN_INFO_UNTAGGED) != 0 {
                                            untagged_vlans.push(bvid);
                                        }
                                    }
                                    Err(err) => {
                                        if (3600..=4094).contains(&x) {
                                            eprintln!(
                                                "WARN: ignoring reserved bridge VLAN {} on {}: {}",
                                                x, ifname, err
                                            );
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        match BridgeVid::try_new(vid) {
                            Ok(bvid) => {
                                vlans.push(bvid);
                                if (flags & BRIDGE_VLAN_INFO_PVID) != 0 {
                                    pvid = Some(bvid);
                                }
                                if (flags & BRIDGE_VLAN_INFO_UNTAGGED) != 0 {
                                    untagged_vlans.push(bvid);
                                }
                            }
                            Err(err) => {
                                if (3600..=4094).contains(&vid) {
                                    eprintln!(
                                        "WARN: ignoring reserved bridge VLAN {} on {}: {}",
                                        vid, ifname, err
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        if ifname.is_empty() {
            return;
        }
        if !is_del {
            if let Some(state) = stp_state {
                out.push(NetlinkEvent::BridgePortStp {
                    ifname: ifname.clone(),
                    state,
                });
            }
        }
        if !vlans.is_empty() {
            if is_del {
                out.push(NetlinkEvent::BridgeVlanDel {
                    ifname,
                    vids: vlans,
                });
            } else {
                out.push(NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                    ifname,
                    vlans,
                    untagged_vlans,
                    pvid,
                }));
            }
        }
        return;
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
                    "dummy" => LinkKind::Dummy,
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
        out.push(NetlinkEvent::DelLink {
            ifindex: ifi.ifi_index,
            ifname: name,
        });
        return;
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

    out.push(NetlinkEvent::NewLink(LinkInfo {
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
    }));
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
        if matches!(rtm.rtm_type, RTN_LOCAL | RTN_BROADCAST | RTN_ANYCAST) {
            return None;
        }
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

fn append_nla(buf: &mut Vec<u8>, nla_type: u16, data: &[u8]) {
    let nla_len = (4 + data.len()) as u16;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(data);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn append_nlmsghdr_and_tcmsg(buf: &mut Vec<u8>, hdr: NlMsgHdr, tc: TcMsg) {
    buf.extend_from_slice(&hdr.nlmsg_len.to_ne_bytes());
    buf.extend_from_slice(&hdr.nlmsg_type.to_ne_bytes());
    buf.extend_from_slice(&hdr.nlmsg_flags.to_ne_bytes());
    buf.extend_from_slice(&hdr.nlmsg_seq.to_ne_bytes());
    buf.extend_from_slice(&hdr.nlmsg_pid.to_ne_bytes());

    buf.push(tc.tcm_family);
    buf.push(tc.tcm__pad1);
    buf.extend_from_slice(&tc.tcm__pad2.to_ne_bytes());
    buf.extend_from_slice(&tc.tcm_ifindex.to_ne_bytes());
    buf.extend_from_slice(&tc.tcm_handle.to_ne_bytes());
    buf.extend_from_slice(&tc.tcm_parent.to_ne_bytes());
    buf.extend_from_slice(&tc.tcm_info.to_ne_bytes());
}

pub fn build_tc_clsact_qdisc_msg(ifindex: i32, seq: u32) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64);
    let hdr = NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: RTM_NEWQDISC,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        nlmsg_seq: seq,
        nlmsg_pid: 0,
    };
    let tc = TcMsg {
        tcm_family: 0,
        tcm__pad1: 0,
        tcm__pad2: 0,
        tcm_ifindex: ifindex,
        tcm_handle: TC_H_CLSACT_HANDLE,
        tcm_parent: TC_H_CLSACT,
        tcm_info: 0,
    };
    append_nlmsghdr_and_tcmsg(&mut msg, hdr, tc);
    append_nla(&mut msg, TCA_KIND, b"clsact\0");
    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg
}

pub fn build_tc_vlan_xlate_filter_msg(
    ifindex: i32,
    internal_vid: u16,
    external_vid: u16,
    seq: u32,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(256);
    let hdr = NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: RTM_NEWTFILTER,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        nlmsg_seq: seq,
        nlmsg_pid: 0,
    };
    let tc = TcMsg {
        tcm_family: 0,
        tcm__pad1: 0,
        tcm__pad2: 0,
        tcm_ifindex: ifindex,
        tcm_handle: internal_vid as u32,
        tcm_parent: TC_H_MIN_INGRESS,
        tcm_info: (10u32 << 16) | (ETH_P_8021Q.to_be() as u32),
    };
    append_nlmsghdr_and_tcmsg(&mut msg, hdr, tc);
    append_nla(&mut msg, TCA_KIND, b"flower\0");

    // Innermost: TCA_ACT_OPTIONS containing TCA_VLAN_PARMS (+ TCA_VLAN_PUSH_VLAN_ID for modify)
    let mut act_opts = Vec::with_capacity(48);
    let vlan = TcVlan {
        index: 0,
        capab: 0,
        action: TC_ACT_PIPE,
        refcnt: 0,
        bindcnt: 0,
        v_action: if external_vid == 0 {
            TCA_VLAN_ACT_POP
        } else {
            TCA_VLAN_ACT_MODIFY
        },
    };
    let mut vlan_bytes = Vec::with_capacity(std::mem::size_of::<TcVlan>());
    vlan_bytes.extend_from_slice(&vlan.index.to_ne_bytes());
    vlan_bytes.extend_from_slice(&vlan.capab.to_ne_bytes());
    vlan_bytes.extend_from_slice(&vlan.action.to_ne_bytes());
    vlan_bytes.extend_from_slice(&vlan.refcnt.to_ne_bytes());
    vlan_bytes.extend_from_slice(&vlan.bindcnt.to_ne_bytes());
    vlan_bytes.extend_from_slice(&vlan.v_action.to_ne_bytes());
    append_nla(&mut act_opts, TCA_VLAN_PARMS, &vlan_bytes);
    if external_vid > 0 {
        append_nla(&mut act_opts, TCA_VLAN_PUSH_VLAN_ID, &external_vid.to_ne_bytes());
    }

    // Action index 1: TCA_ACT_KIND + nested TCA_ACT_OPTIONS
    let mut act_entry = Vec::with_capacity(64);
    append_nla(&mut act_entry, TCA_ACT_KIND, b"vlan\0");
    append_nla(&mut act_entry, TCA_ACT_OPTIONS | NLA_F_NESTED, &act_opts);

    // TCA_FLOWER_ACT containing nested action index 1
    let mut flower_act = Vec::with_capacity(80);
    append_nla(&mut flower_act, 1 | NLA_F_NESTED, &act_entry);

    // TCA_OPTIONS containing flower keys + nested TCA_FLOWER_ACT
    let mut options = Vec::with_capacity(128);
    append_nla(
        &mut options,
        TCA_FLOWER_KEY_ETH_TYPE,
        &ETH_P_8021Q.to_be().to_ne_bytes(),
    );
    append_nla(&mut options, TCA_FLOWER_KEY_VLAN_ID, &internal_vid.to_ne_bytes());
    append_nla(&mut options, TCA_FLOWER_ACT | NLA_F_NESTED, &flower_act);

    append_nla(&mut msg, TCA_OPTIONS | NLA_F_NESTED, &options);

    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg
}

pub fn build_tc_vlan_xlate_del_msg(
    ifindex: i32,
    internal_vid: u16,
    seq: u32,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64);
    let hdr = NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: RTM_DELTFILTER,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
        nlmsg_seq: seq,
        nlmsg_pid: 0,
    };
    let tc = TcMsg {
        tcm_family: 0,
        tcm__pad1: 0,
        tcm__pad2: 0,
        tcm_ifindex: ifindex,
        tcm_handle: internal_vid as u32,
        tcm_parent: TC_H_MIN_INGRESS,
        tcm_info: (10u32 << 16) | (ETH_P_8021Q.to_be() as u32),
    };
    append_nlmsghdr_and_tcmsg(&mut msg, hdr, tc);
    append_nla(&mut msg, TCA_KIND, b"flower\0");

    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg
}

fn resolve_tc_ifindex(ifname: &str) -> Result<i32, String> {
    let c_ifname = std::ffi::CString::new(ifname)
        .map_err(|e| format!("invalid interface name {}: {}", ifname, e))?;
    let idx = unsafe { if_nametoindex(c_ifname.as_ptr()) };
    if idx == 0 {
        return Err(format!("if_nametoindex({}) returned 0", ifname));
    }
    Ok(idx as i32)
}

impl NetlinkSocket {
    pub fn install_tc_vlan_xlate_on(
        &mut self,
        ifname: &str,
        internal_vid: u16,
        external_vid: u16,
    ) -> Result<(), String> {
        let ifindex = resolve_tc_ifindex(ifname)?;
        let qdisc_seq = self.next_seq();
        let qdisc_msg = build_tc_clsact_qdisc_msg(ifindex, qdisc_seq);
        self.send_and_recv_ack(&qdisc_msg, qdisc_seq, true, false)?;

        let filter_seq = self.next_seq();
        let filter_msg = build_tc_vlan_xlate_filter_msg(ifindex, internal_vid, external_vid, filter_seq);
        self.send_and_recv_ack(&filter_msg, filter_seq, false, false)?;
        Ok(())
    }

    pub fn delete_tc_vlan_xlate_on(
        &mut self,
        ifname: &str,
        internal_vid: u16,
    ) -> Result<(), String> {
        let ifindex = resolve_tc_ifindex(ifname)?;
        let del_seq = self.next_seq();
        let del_msg = build_tc_vlan_xlate_del_msg(ifindex, internal_vid, del_seq);
        self.send_and_recv_ack(&del_msg, del_seq, false, true)?;
        Ok(())
    }
}

pub fn install_tc_vlan_xlate(
    ifname: &str,
    internal_vid: u16,
    external_vid: u16,
) -> Result<(), String> {
    let mut sock = NetlinkSocket::open_command()?;
    sock.install_tc_vlan_xlate_on(ifname, internal_vid, external_vid)
}

pub fn delete_tc_vlan_xlate(
    ifname: &str,
    internal_vid: u16,
) -> Result<(), String> {
    let mut sock = NetlinkSocket::open_command()?;
    sock.delete_tc_vlan_xlate_on(ifname, internal_vid)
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

    #[test]
    fn builds_tc_clsact_qdisc_msg() {
        let msg = build_tc_clsact_qdisc_msg(42, 7);
        assert_eq!(msg.len() % 4, 0);

        let hdr = read_struct::<NlMsgHdr>(&msg).unwrap();
        assert_eq!(hdr.nlmsg_len as usize, msg.len());
        assert_eq!(hdr.nlmsg_type, RTM_NEWQDISC);
        assert_eq!(
            hdr.nlmsg_flags,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        );
        assert_eq!(hdr.nlmsg_seq, 7);
        assert_eq!(hdr.nlmsg_pid, 0);

        let tc_off = std::mem::size_of::<NlMsgHdr>();
        let tc = read_struct::<TcMsg>(&msg[tc_off..]).unwrap();
        assert_eq!(tc.tcm_family, 0);
        assert_eq!(tc.tcm_ifindex, 42);
        assert_eq!(tc.tcm_handle, TC_H_CLSACT_HANDLE);
        assert_eq!(tc.tcm_parent, TC_H_CLSACT);
        assert_eq!(tc.tcm_info, 0);

        let attr_off = tc_off + std::mem::size_of::<TcMsg>();
        let raw_attr = read_struct::<RtAttr>(&msg[attr_off..]).unwrap();
        assert_eq!(raw_attr.rta_len, (4 + b"clsact\0".len()) as u16);
        assert_eq!(raw_attr.rta_type, TCA_KIND);

        let attrs = iter_attrs(&msg[attr_off..]);
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0].0, TCA_KIND);
        assert_eq!(attrs[0].1, b"clsact\0");
    }

    #[test]
    fn builds_tc_vlan_xlate_filter_msg_pop_and_modify() {
        // Case 1: external_vid == 0 -> POP
        let pop_msg = build_tc_vlan_xlate_filter_msg(42, 3672, 0, 11);
        assert_eq!(pop_msg.len() % 4, 0);

        let hdr = read_struct::<NlMsgHdr>(&pop_msg).unwrap();
        assert_eq!(hdr.nlmsg_len as usize, pop_msg.len());
        assert_eq!(hdr.nlmsg_type, RTM_NEWTFILTER);
        assert_eq!(
            hdr.nlmsg_flags,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        );
        assert_eq!(hdr.nlmsg_seq, 11);

        let tc_off = std::mem::size_of::<NlMsgHdr>();
        let tc = read_struct::<TcMsg>(&pop_msg[tc_off..]).unwrap();
        assert_eq!(tc.tcm_ifindex, 42);
        assert_eq!(tc.tcm_handle, 3672);
        assert_eq!(tc.tcm_parent, TC_H_MIN_INGRESS);
        assert_eq!(tc.tcm_info, (10u32 << 16) | (ETH_P_8021Q.to_be() as u32));

        let attr_off = tc_off + std::mem::size_of::<TcMsg>();
        let top_attrs = iter_attrs(&pop_msg[attr_off..]);
        assert_eq!(top_attrs.len(), 2);
        assert_eq!(top_attrs[0], (TCA_KIND, &b"flower\0"[..]));
        assert_eq!(top_attrs[1].0, TCA_OPTIONS);

        // Verify raw NLA_F_NESTED flag on TCA_OPTIONS
        let kind_padded = align4(4 + b"flower\0".len());
        let raw_opts_hdr = read_struct::<RtAttr>(&pop_msg[attr_off + kind_padded..]).unwrap();
        assert_eq!(raw_opts_hdr.rta_type, TCA_OPTIONS | NLA_F_NESTED);

        let opts_attrs = iter_attrs(top_attrs[1].1);
        assert_eq!(opts_attrs.len(), 3);
        assert_eq!(
            opts_attrs[0],
            (TCA_FLOWER_KEY_ETH_TYPE, &ETH_P_8021Q.to_be().to_ne_bytes()[..])
        );
        assert_eq!(
            opts_attrs[1],
            (TCA_FLOWER_KEY_VLAN_ID, &3672u16.to_ne_bytes()[..])
        );
        assert_eq!(opts_attrs[2].0, TCA_FLOWER_ACT);

        let act_list = iter_attrs(opts_attrs[2].1);
        assert_eq!(act_list.len(), 1);
        assert_eq!(act_list[0].0, 1);

        let act_attrs = iter_attrs(act_list[0].1);
        assert_eq!(act_attrs.len(), 2);
        assert_eq!(act_attrs[0], (TCA_ACT_KIND, &b"vlan\0"[..]));
        assert_eq!(act_attrs[1].0, TCA_ACT_OPTIONS);

        let vlan_attrs = iter_attrs(act_attrs[1].1);
        assert_eq!(vlan_attrs.len(), 1);
        assert_eq!(vlan_attrs[0].0, TCA_VLAN_PARMS);
        assert_eq!(vlan_attrs[0].1.len(), std::mem::size_of::<TcVlan>());
        let parms = read_struct::<TcVlan>(vlan_attrs[0].1).unwrap();
        assert_eq!(parms.action, TC_ACT_PIPE);
        assert_eq!(parms.v_action, TCA_VLAN_ACT_POP);

        // Case 2: external_vid == 100 -> MODIFY + TCA_VLAN_PUSH_VLAN_ID
        let mod_msg = build_tc_vlan_xlate_filter_msg(42, 3731, 100, 12);
        assert_eq!(mod_msg.len() % 4, 0);

        let mod_hdr = read_struct::<NlMsgHdr>(&mod_msg).unwrap();
        assert_eq!(mod_hdr.nlmsg_len as usize, mod_msg.len());
        assert_eq!(mod_hdr.nlmsg_type, RTM_NEWTFILTER);
        assert_eq!(mod_hdr.nlmsg_seq, 12);

        let mod_tc = read_struct::<TcMsg>(&mod_msg[tc_off..]).unwrap();
        assert_eq!(mod_tc.tcm_ifindex, 42);
        assert_eq!(mod_tc.tcm_handle, 3731);
        assert_eq!(mod_tc.tcm_parent, TC_H_MIN_INGRESS);
        assert_eq!(mod_tc.tcm_info, (10u32 << 16) | (ETH_P_8021Q.to_be() as u32));

        let mod_top = iter_attrs(&mod_msg[attr_off..]);
        let mod_opts = iter_attrs(mod_top[1].1);
        assert_eq!(
            mod_opts[1],
            (TCA_FLOWER_KEY_VLAN_ID, &3731u16.to_ne_bytes()[..])
        );
        let mod_act_list = iter_attrs(mod_opts[2].1);
        let mod_act_attrs = iter_attrs(mod_act_list[0].1);
        let mod_vlan_attrs = iter_attrs(mod_act_attrs[1].1);
        assert_eq!(mod_vlan_attrs.len(), 2);
        assert_eq!(mod_vlan_attrs[0].0, TCA_VLAN_PARMS);
        let mod_parms = read_struct::<TcVlan>(mod_vlan_attrs[0].1).unwrap();
        assert_eq!(mod_parms.action, TC_ACT_PIPE);
        assert_eq!(mod_parms.v_action, TCA_VLAN_ACT_MODIFY);
        assert_eq!(
            mod_vlan_attrs[1],
            (TCA_VLAN_PUSH_VLAN_ID, &100u16.to_ne_bytes()[..])
        );
    }

    #[test]
    fn parses_tc_delqdisc_and_deltfilter_as_tc_changed() {
        let mut ifmap = BTreeMap::new();
        let mut vrfmap = BTreeMap::new();

        let make_tc_body = |ifindex: i32| {
            let mut body = vec![0u8; std::mem::size_of::<TcMsg>()];
            body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
            body
        };

        let msg1 = wrap_nlmsg(RTM_DELQDISC, &make_tc_body(42));
        let msg2 = wrap_nlmsg(RTM_DELTFILTER, &make_tc_body(87));
        let msg3 = wrap_nlmsg(RTM_DELQDISC, &make_tc_body(0));

        let mut combined = Vec::new();
        combined.extend_from_slice(&msg1);
        combined.extend_from_slice(&msg2);
        combined.extend_from_slice(&msg3);

        let (events, done) = parse_netlink_buffer(&combined, &mut ifmap, &mut vrfmap).unwrap();
        assert!(!done);
        assert_eq!(
            events,
            vec![
                NetlinkEvent::TcFlowerDel {
                    ifindex: 42,
                    chain: TC_ACL_CHAIN,
                    pref: 0,
                    handle: 0,
                },
                NetlinkEvent::TcChanged { ifindex: 42 },
                NetlinkEvent::TcChanged { ifindex: 87 },
            ]
        );
    }

    #[test]
    fn parses_af_bridge_dellink_single_and_range() {
        let mut ifmap = BTreeMap::new();
        ifmap.insert(49, "swp31s1".to_string());
        let mut vrfmap = BTreeMap::new();

        let mut body = vec![0u8; std::mem::size_of::<IfInfoMsg>()];
        body[0] = AF_BRIDGE;
        body[4..8].copy_from_slice(&49i32.to_ne_bytes());

        let mut af_spec = Vec::new();
        // Single VID 1 (PVID + UNTAGGED)
        let mut v1 = Vec::new();
        v1.extend_from_slice(&(BRIDGE_VLAN_INFO_PVID | BRIDGE_VLAN_INFO_UNTAGGED).to_ne_bytes());
        v1.extend_from_slice(&1u16.to_ne_bytes());
        push_attr(&mut af_spec, IFLA_BRIDGE_VLAN_INFO, &v1);

        // Range VID 10..=12
        let mut r_beg = Vec::new();
        r_beg.extend_from_slice(&BRIDGE_VLAN_INFO_RANGE_BEGIN.to_ne_bytes());
        r_beg.extend_from_slice(&10u16.to_ne_bytes());
        push_attr(&mut af_spec, IFLA_BRIDGE_VLAN_INFO, &r_beg);
        let mut r_end = Vec::new();
        r_end.extend_from_slice(&BRIDGE_VLAN_INFO_RANGE_END.to_ne_bytes());
        r_end.extend_from_slice(&12u16.to_ne_bytes());
        push_attr(&mut af_spec, IFLA_BRIDGE_VLAN_INFO, &r_end);

        push_attr(&mut body, IFLA_AF_SPEC | NLA_F_NESTED, &af_spec);
        let msg = wrap_nlmsg(RTM_DELLINK, &body);

        let (events, _) = parse_netlink_buffer(&msg, &mut ifmap, &mut vrfmap).unwrap();
        assert_eq!(
            events,
            vec![NetlinkEvent::BridgeVlanDel {
                ifname: "swp31s1".to_string(),
                vids: vec![
                    BridgeVid::try_new(1).unwrap(),
                    BridgeVid::try_new(10).unwrap(),
                    BridgeVid::try_new(11).unwrap(),
                    BridgeVid::try_new(12).unwrap(),
                ],
            }]
        );
    }

    #[test]
    fn builds_tc_vlan_xlate_del_message() {
        let msg = build_tc_vlan_xlate_del_msg(49, 3727, 7);
        let hdr = read_struct::<NlMsgHdr>(&msg).unwrap();
        assert_eq!(hdr.nlmsg_len as usize, msg.len());
        assert_eq!(hdr.nlmsg_type, RTM_DELTFILTER);
        assert_eq!(hdr.nlmsg_flags, NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(hdr.nlmsg_seq, 7);

        let tc = read_struct::<TcMsg>(&msg[std::mem::size_of::<NlMsgHdr>()..]).unwrap();
        assert_eq!(tc.tcm_ifindex, 49);
        assert_eq!(tc.tcm_handle, 3727);
        assert_eq!(tc.tcm_parent, TC_H_MIN_INGRESS);
        assert_eq!(tc.tcm_info, (10u32 << 16) | (ETH_P_8021Q.to_be() as u32));
    }

    #[test]
    fn open_command_creates_reusable_netlink_socket() {
        let mut sock = NetlinkSocket::open_command().expect("open_command should succeed");
        let s1 = sock.next_seq();
        let s2 = sock.next_seq();
        assert_eq!(s1 + 1, s2);
        let err = sock
            .delete_tc_vlan_xlate_on("nonexistent-lypy-if0", 3731)
            .unwrap_err();
        assert!(err.contains("if_nametoindex"));
    }

    #[test]
    fn parses_tc_flower_chain100_add_del_and_skips_handle0_and_chain0_pref100() {
        let mut ifmap = BTreeMap::new();
        let mut vrfmap = BTreeMap::new();

        // 1. RTM_NEWTFILTER handle == 0 (tcf_proto dump header) -> skipped
        let mut hdr_body = vec![0u8; std::mem::size_of::<TcMsg>()];
        hdr_body[4..8].copy_from_slice(&55i32.to_ne_bytes());
        hdr_body[8..12].copy_from_slice(&0u32.to_ne_bytes());
        hdr_body[12..16].copy_from_slice(&TC_H_MIN_INGRESS.to_ne_bytes());
        hdr_body[16..20].copy_from_slice(&((100u32 << 16) | (ETH_P_IP.to_be() as u32)).to_ne_bytes());
        push_attr(&mut hdr_body, TCA_KIND, b"flower\0");
        push_attr(&mut hdr_body, TCA_CHAIN, &TC_ACL_CHAIN.to_ne_bytes());

        // 2. RTM_NEWTFILTER chain 100 IPv4 src_ip + tcp dport 179 + gact pass
        let mut add_body = vec![0u8; std::mem::size_of::<TcMsg>()];
        add_body[4..8].copy_from_slice(&55i32.to_ne_bytes());
        add_body[8..12].copy_from_slice(&1u32.to_ne_bytes());
        add_body[12..16].copy_from_slice(&TC_H_MIN_INGRESS.to_ne_bytes());
        add_body[16..20].copy_from_slice(&((100u32 << 16) | (ETH_P_IP.to_be() as u32)).to_ne_bytes());
        push_attr(&mut add_body, TCA_KIND, b"flower\0");
        push_attr(&mut add_body, TCA_CHAIN, &TC_ACL_CHAIN.to_ne_bytes());
        let mut opts = Vec::new();
        push_attr(&mut opts, TCA_FLOWER_KEY_ETH_TYPE, &ETH_P_IP.to_be_bytes());
        push_attr(&mut opts, TCA_FLOWER_KEY_IP_PROTO, &[6u8]);
        push_attr(&mut opts, TCA_FLOWER_KEY_IPV4_SRC, &[203, 0, 113, 32]);
        push_attr(&mut opts, TCA_FLOWER_KEY_IPV4_SRC_MASK, &[255, 255, 255, 255]);
        push_attr(&mut opts, TCA_FLOWER_KEY_TCP_DST, &179u16.to_be_bytes());
        push_attr(&mut opts, TCA_FLOWER_KEY_TCP_DST_MASK, &0xffffu16.to_be_bytes());
        let mut gact_parms = [0u8; 20];
        gact_parms[8..12].copy_from_slice(&TC_ACT_OK.to_ne_bytes());
        let mut act_opts = Vec::new();
        push_attr(&mut act_opts, TCA_GACT_PARMS, &gact_parms);
        let mut act_entry = Vec::new();
        push_attr(&mut act_entry, TCA_ACT_KIND, b"gact\0");
        push_attr(&mut act_entry, TCA_ACT_OPTIONS | NLA_F_NESTED, &act_opts);
        let mut act_tab = Vec::new();
        push_attr(&mut act_tab, 1 | NLA_F_NESTED, &act_entry);
        push_attr(&mut opts, TCA_FLOWER_ACT | NLA_F_NESTED, &act_tab);
        push_attr(&mut add_body, TCA_OPTIONS | NLA_F_NESTED, &opts);

        // 3. RTM_DELTFILTER chain 100 pref 100 handle 0 (tfilter_notify_chain flush)
        let mut del_c100 = vec![0u8; std::mem::size_of::<TcMsg>()];
        del_c100[4..8].copy_from_slice(&55i32.to_ne_bytes());
        del_c100[8..12].copy_from_slice(&0u32.to_ne_bytes());
        del_c100[12..16].copy_from_slice(&TC_H_MIN_INGRESS.to_ne_bytes());
        del_c100[16..20].copy_from_slice(&((100u32 << 16) | (ETH_P_IP.to_be() as u32)).to_ne_bytes());
        push_attr(&mut del_c100, TCA_CHAIN, &TC_ACL_CHAIN.to_ne_bytes());

        // 4. RTM_DELTFILTER chain 0 pref 100 (goto jump deletion) -> ignored, no TcChanged
        let mut del_c0_p100 = vec![0u8; std::mem::size_of::<TcMsg>()];
        del_c0_p100[4..8].copy_from_slice(&55i32.to_ne_bytes());
        del_c0_p100[16..20].copy_from_slice(&(100u32 << 16).to_ne_bytes());

        let mut combined = Vec::new();
        combined.extend_from_slice(&wrap_nlmsg(RTM_NEWTFILTER, &hdr_body));
        combined.extend_from_slice(&wrap_nlmsg(RTM_NEWTFILTER, &add_body));
        combined.extend_from_slice(&wrap_nlmsg(RTM_DELTFILTER, &del_c100));
        combined.extend_from_slice(&wrap_nlmsg(RTM_DELTFILTER, &del_c0_p100));

        let (events, _) = parse_netlink_buffer(&combined, &mut ifmap, &mut vrfmap).unwrap();
        assert_eq!(events.len(), 2);
        match &events[0] {
            NetlinkEvent::TcFlowerAdd(f) => {
                assert_eq!(f.ifindex, 55);
                assert_eq!(f.chain, TC_ACL_CHAIN);
                assert_eq!(f.pref, 100);
                assert_eq!(f.handle, 1);
                assert_eq!(f.proto, TcFlowerProto::Ipv4);
                assert_eq!(f.src_ip4, Some((Ipv4Addr::new(203, 0, 113, 32), Ipv4Addr::new(255, 255, 255, 255))));
                assert_eq!(f.ip_proto, Some(6));
                assert_eq!(f.l4_dst_port, Some(L4PortMatch::Exact(179)));
                assert_eq!(f.action, TcFlowerAction::Pass);
                assert!(f.unsupported_attrs.is_empty());
            }
            other => panic!("expected TcFlowerAdd, got {:?}", other),
        }
        assert_eq!(
            events[1],
            NetlinkEvent::TcFlowerDel {
                ifindex: 55,
                chain: TC_ACL_CHAIN,
                pref: 100,
                handle: 0,
            }
        );
    }

    #[test]
    fn ignores_rtn_local_broadcast_anycast_delroute_in_vrf_tables() {
        let mut ifmap = BTreeMap::new();
        let mut vrfmap = BTreeMap::new();
        vrfmap.insert(1001u32, "internet".to_string());

        let make_del_route = |family: u8, dst_len: u8, rtm_type: u8, dst_bytes: &[u8]| {
            let mut body = Vec::new();
            let rtm = RtMsg {
                rtm_family: family,
                rtm_dst_len: dst_len,
                rtm_src_len: 0,
                rtm_tos: 0,
                rtm_table: 0,
                rtm_protocol: 2,
                rtm_scope: 0,
                rtm_type,
                rtm_flags: 0,
            };
            let rtm_bytes = unsafe {
                std::slice::from_raw_parts(&rtm as *const RtMsg as *const u8, std::mem::size_of::<RtMsg>())
            };
            body.extend_from_slice(rtm_bytes);
            append_nla(&mut body, RTA_TABLE, &1001u32.to_ne_bytes());
            append_nla(&mut body, RTA_DST, dst_bytes);
            wrap_nlmsg(RTM_DELROUTE, &body)
        };

        let v4 = [203u8, 0, 113, 33];
        let v6 = Ipv6Addr::new(0x2001, 0x0668, 0, 3, 0xffff, 1, 0, 0x3b0e).octets();
        let mut buf = Vec::new();
        buf.extend_from_slice(&make_del_route(AF_INET, 32, RTN_LOCAL, &v4));
        buf.extend_from_slice(&make_del_route(AF_INET, 32, RTN_BROADCAST, &v4));
        buf.extend_from_slice(&make_del_route(AF_INET6, 128, RTN_LOCAL, &v6));
        buf.extend_from_slice(&make_del_route(AF_INET6, 128, RTN_ANYCAST, &v6));
        // Regular unicast route deletion in the same VRF table MUST still propagate.
        buf.extend_from_slice(&make_del_route(AF_INET, 30, 1, &[203, 0, 113, 32]));

        let (events, _) = parse_netlink_buffer(&buf, &mut ifmap, &mut vrfmap).unwrap();
        assert_eq!(events.len(), 1);
        match &events[0] {
            NetlinkEvent::DelRoute { table, prefix } => {
                assert_eq!(table, "internet");
                assert_eq!(*prefix, RoutePrefix::from_netlink(false, Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 32))), 30).unwrap());
            }
            other => panic!("expected single unicast DelRoute, got {:?}", other),
        }
    }

    #[test]
    fn parse_ip_requires_exact_length() {
        assert_eq!(
            parse_ip(AF_INET, &[192, 0, 2, 1]),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert_eq!(parse_ip(AF_INET, &[192, 0, 2]), None);
        assert_eq!(parse_ip(AF_INET, &[192, 0, 2, 1, 0]), None);
        let v6_bytes = Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4).octets();
        assert_eq!(parse_ip(AF_INET, &v6_bytes), None);

        assert_eq!(
            parse_ip(AF_INET6, &v6_bytes),
            Some(IpAddr::V6(Ipv6Addr::from(v6_bytes)))
        );
        assert_eq!(parse_ip(AF_INET6, &[192, 0, 2, 1]), None);
        assert_eq!(parse_ip(AF_INET6, &v6_bytes[..15]), None);
        let mut v6_long = [0u8; 17];
        v6_long[..16].copy_from_slice(&v6_bytes);
        assert_eq!(parse_ip(AF_INET6, &v6_long), None);
    }

    #[test]
    fn parses_af_bridge_protinfo_stp_with_and_without_vlans_and_dummy_kind() {
        let mut ifmap = BTreeMap::new();
        let mut vrfmap = BTreeMap::new();
        ifmap.insert(10, "swp31s0".to_string());

        let make_bridge_msg = |stp_state: Option<u8>, vids: &[(u16, u16)]| {
            let mut body = Vec::new();
            let ifi = IfInfoMsg {
                ifi_family: AF_BRIDGE,
                ifi_pad: 0,
                ifi_type: 0,
                ifi_index: 10,
                ifi_flags: 1,
                ifi_change: 0,
            };
            let ifi_bytes = unsafe {
                std::slice::from_raw_parts(&ifi as *const IfInfoMsg as *const u8, std::mem::size_of::<IfInfoMsg>())
            };
            body.extend_from_slice(ifi_bytes);
            if let Some(st) = stp_state {
                let mut prot = Vec::new();
                append_nla(&mut prot, IFLA_BRPORT_STATE, &[st]);
                append_nla(&mut body, IFLA_PROTINFO | NLA_F_NESTED, &prot);
            }
            if !vids.is_empty() {
                let mut spec = Vec::new();
                for &(flags, vid) in vids {
                    let mut vinfo = [0u8; 4];
                    vinfo[0..2].copy_from_slice(&flags.to_ne_bytes());
                    vinfo[2..4].copy_from_slice(&vid.to_ne_bytes());
                    append_nla(&mut spec, IFLA_BRIDGE_VLAN_INFO, &vinfo);
                }
                append_nla(&mut body, IFLA_AF_SPEC | NLA_F_NESTED, &spec);
            }
            wrap_nlmsg(RTM_NEWLINK, &body)
        };

        // Case 1: STP state only (no VLANs) must NOT be dropped
        let buf1 = make_bridge_msg(Some(4), &[]);
        let (evs1, _) = parse_netlink_buffer(&buf1, &mut ifmap, &mut vrfmap).unwrap();
        assert_eq!(evs1, vec![NetlinkEvent::BridgePortStp { ifname: "swp31s0".to_string(), state: 4 }]);

        // Case 2: Both STP state and VLAN (plus reserved VLAN 3605 ignored with warning)
        let buf2 = make_bridge_msg(Some(3), &[(0, 1121), (0, 3605)]);
        let (evs2, _) = parse_netlink_buffer(&buf2, &mut ifmap, &mut vrfmap).unwrap();
        assert_eq!(evs2.len(), 2);
        assert_eq!(evs2[0], NetlinkEvent::BridgePortStp { ifname: "swp31s0".to_string(), state: 3 });
        match &evs2[1] {
            NetlinkEvent::BridgeVlan(bv) => {
                assert_eq!(bv.ifname, "swp31s0");
                assert_eq!(bv.vlans, vec![BridgeVid::try_new(1121).unwrap()]);
            }
            other => panic!("expected BridgeVlan, got {:?}", other),
        }

        // Case 3: IFLA_INFO_KIND = "dummy" -> LinkKind::Dummy
        let mut body3 = Vec::new();
        let ifi3 = IfInfoMsg {
            ifi_family: 0,
            ifi_pad: 0,
            ifi_type: 0,
            ifi_index: 99,
            ifi_flags: 1,
            ifi_change: 0,
        };
        let ifi3_bytes = unsafe {
            std::slice::from_raw_parts(&ifi3 as *const IfInfoMsg as *const u8, std::mem::size_of::<IfInfoMsg>())
        };
        body3.extend_from_slice(ifi3_bytes);
        append_nla(&mut body3, IFLA_IFNAME, b"dummy0 ");
        let mut linfo = Vec::new();
        append_nla(&mut linfo, IFLA_INFO_KIND, b"dummy ");
        append_nla(&mut body3, IFLA_LINKINFO | NLA_F_NESTED, &linfo);
        let buf3 = wrap_nlmsg(RTM_NEWLINK, &body3);
        let (evs3, _) = parse_netlink_buffer(&buf3, &mut ifmap, &mut vrfmap).unwrap();
        assert_eq!(evs3.len(), 1);
        match &evs3[0] {
            NetlinkEvent::NewLink(li) => {
                assert_eq!(li.ifname, "dummy0");
                assert_eq!(li.kind, LinkKind::Dummy);
            }
            other => panic!("expected NewLink dummy0, got {:?}", other),
        }
    }
}

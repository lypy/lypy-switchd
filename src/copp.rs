//! Built-in Tomahawk 1 ASIC Control-Plane Policing (CoPP), RFC 6890 wire source martians,
//! and stateless `tc flower` wire transit ACL lowering and validation (`--check-tc`).

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::sdk::FieldEntrySpec;
use crate::types::{
    FieldActionKind, FieldIpType, FieldRule, L4PortMatch, LogicalPort, PolicerSpec, TC_ACL_CHAIN,
    TcFlowerAction, TcFlowerFilter, TcFlowerProto,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuDestScope {
    /// Host IP match (L3_DEFIP /32 or /128 route with l3a_lookup_class = 2): DstPort=0, DstTrunk=0, DstClassL3=2
    LocalHostIp,
    /// Subnet ARP glean, TTL=1, or L3 slow-path exception: DstPort=0, DstTrunk=0, DstClassL3=0, MyStationHit=1
    RouterException,
    /// Any packet punted to CPU port 0 regardless of L2 or L3 punt path: DstPort=0, DstTrunk=0
    AnyCpuPunt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoppMatch {
    L2EtherType(u16),
    L2DstMac {
        mac: [u8; 6],
        mask: [u8; 6],
        ethertype: Option<u16>,
    },
    Ipv4Proto {
        proto: u8,
        l4_src_port: Option<u16>,
        l4_dst_port: Option<u16>,
        dst_port_range: Option<(u16, u16)>,
    },
    Ipv4DstPrefix {
        addr: [u8; 4],
        prefix_len: u8,
    },
    Ipv4IcmpType {
        icmp_type: u8,
    },
    Ipv6Proto {
        proto: u8,
        l4_src_port: Option<u16>,
        l4_dst_port: Option<u16>,
        dst_port_range: Option<(u16, u16)>,
    },
    Ipv6IcmpType {
        icmp_type: u8,
    },
    CatchAllIpv4,
    CatchAllIpv6,
    CatchAllNonIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinCoppRule {
    pub name: &'static str,
    pub entry_prio: i32,
    pub scope: CpuDestScope,
    pub matcher: CoppMatch,
    pub cos_queue: u8,
    pub rate_pps: u32,
    pub burst_pkts: u32,
}

/// Priority base for built-in RFC 6890 wire source martians, permanently above the
/// maximum `TcFlowerFilter::hw_priority()` (`(65_535 << 12) + 4096 = 268_435_456`).
pub const BUILTIN_MARTIAN_PRIORITY_BASE: i32 = 300_000_000;

/// Switch-wide RFC 6890 invalid wire source prefixes installed above all `tc` wire ACLs
/// in GID 2 (IpType = Ipv4Any) and GID 3 (IpType = Ipv6).
/// Excludes RFC 1918 (used by internal/uplink links), fe80::/10 (BGP unnumbered / ND),
/// and ::/128 (RFC 4862 DAD).
pub const BUILTIN_IPV4_SOURCE_MARTIANS: [([u8; 4], u8); 3] = [
    ([127, 0, 0, 0], 8),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

pub const BUILTIN_IPV6_SOURCE_MARTIANS: [([u16; 8], u8); 3] = [
    ([0, 0, 0, 0, 0, 0, 0, 1], 128),
    ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),
    ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
];

/// Default StageIngress CoPP table partitioned strictly across disjoint IpType values:
/// - GID 4 (`ControlPlane`): `IpType = Ipv4Any` or `IpType = Ipv6` only
/// - GID 5 (`L2Ebtables`): `IpType = NonIp` only
/// Every rule is qualified on `DstPort = 0, DstTrunk = 0` (`cpu_dest_only = true`).
pub const BUILTIN_COPP_DEFAULTS: [BuiltinCoppRule; 32] = [
    // CoS 7: BGP (both dport 179 and active-open peer sport 179) and BFD (3784, 4784)
    BuiltinCoppRule {
        name: "bgp-v4-dst",
        entry_prio: 950,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv4Proto {
            proto: 6,
            l4_src_port: None,
            l4_dst_port: Some(179),
            dst_port_range: None,
        },
        cos_queue: 7,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    BuiltinCoppRule {
        name: "bgp-v6-dst",
        entry_prio: 949,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv6Proto {
            proto: 6,
            l4_src_port: None,
            l4_dst_port: Some(179),
            dst_port_range: None,
        },
        cos_queue: 7,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    BuiltinCoppRule {
        name: "bgp-v4-src",
        entry_prio: 948,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv4Proto {
            proto: 6,
            l4_src_port: Some(179),
            l4_dst_port: None,
            dst_port_range: None,
        },
        cos_queue: 7,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    BuiltinCoppRule {
        name: "bgp-v6-src",
        entry_prio: 947,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv6Proto {
            proto: 6,
            l4_src_port: Some(179),
            l4_dst_port: None,
            dst_port_range: None,
        },
        cos_queue: 7,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    BuiltinCoppRule {
        name: "bfd-v4",
        entry_prio: 940,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv4Proto {
            proto: 17,
            l4_src_port: None,
            l4_dst_port: Some(3784),
            dst_port_range: None,
        },
        cos_queue: 7,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    BuiltinCoppRule {
        name: "bfd-v6",
        entry_prio: 939,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv6Proto {
            proto: 17,
            l4_src_port: None,
            l4_dst_port: Some(3784),
            dst_port_range: None,
        },
        cos_queue: 7,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    BuiltinCoppRule {
        name: "bfd-mh-v4",
        entry_prio: 938,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv4Proto {
            proto: 17,
            l4_src_port: None,
            l4_dst_port: Some(4784),
            dst_port_range: None,
        },
        cos_queue: 7,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    BuiltinCoppRule {
        name: "bfd-mh-v6",
        entry_prio: 937,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv6Proto {
            proto: 17,
            l4_src_port: None,
            l4_dst_port: Some(4784),
            dst_port_range: None,
        },
        cos_queue: 7,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    // CoS 6: IEEE link-local L2 control (NonIp, GID 5) and interactive SSH (GID 4)
    BuiltinCoppRule {
        name: "ieee-l2-ctrl",
        entry_prio: 920,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::L2DstMac {
            mac: [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00],
            mask: [0xff, 0xff, 0xff, 0xff, 0xff, 0xf0],
            ethertype: None,
        },
        cos_queue: 6,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    BuiltinCoppRule {
        name: "pvst-cdp",
        entry_prio: 919,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::L2DstMac {
            mac: [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc],
            mask: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ethertype: None,
        },
        cos_queue: 6,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    BuiltinCoppRule {
        name: "mvrp",
        entry_prio: 918,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::L2DstMac {
            mac: [0x01, 0x80, 0xc2, 0x00, 0x00, 0x21],
            mask: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ethertype: Some(0x88f5),
        },
        cos_queue: 6,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    BuiltinCoppRule {
        name: "ssh-v4",
        entry_prio: 910,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv4Proto {
            proto: 6,
            l4_src_port: None,
            l4_dst_port: Some(22),
            dst_port_range: None,
        },
        cos_queue: 6,
        rate_pps: 500,
        burst_pkts: 500,
    },
    BuiltinCoppRule {
        name: "ssh-v6",
        entry_prio: 909,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv6Proto {
            proto: 6,
            l4_src_port: None,
            l4_dst_port: Some(22),
            dst_port_range: None,
        },
        cos_queue: 6,
        rate_pps: 500,
        burst_pkts: 500,
    },
    // CoS 5: Link-local IPv4 multicast control (224.0.0.0/24)
    BuiltinCoppRule {
        name: "v4-link-mcast",
        entry_prio: 880,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::Ipv4DstPrefix {
            addr: [224, 0, 0, 0],
            prefix_len: 24,
        },
        cos_queue: 5,
        rate_pps: 2000,
        burst_pkts: 2000,
    },
    // CoS 4: ARP (NonIp, GID 5) and IPv6 Neighbour Discovery (GID 4)
    BuiltinCoppRule {
        name: "arp",
        entry_prio: 850,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::L2EtherType(0x0806),
        cos_queue: 4,
        rate_pps: 400,
        burst_pkts: 400,
    },
    BuiltinCoppRule {
        name: "ndp-rs",
        entry_prio: 849,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::Ipv6IcmpType { icmp_type: 133 },
        cos_queue: 4,
        rate_pps: 1000,
        burst_pkts: 1000,
    },
    BuiltinCoppRule {
        name: "ndp-ra",
        entry_prio: 848,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::Ipv6IcmpType { icmp_type: 134 },
        cos_queue: 4,
        rate_pps: 1000,
        burst_pkts: 1000,
    },
    BuiltinCoppRule {
        name: "ndp-ns",
        entry_prio: 847,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::Ipv6IcmpType { icmp_type: 135 },
        cos_queue: 4,
        rate_pps: 1000,
        burst_pkts: 1000,
    },
    BuiltinCoppRule {
        name: "ndp-na",
        entry_prio: 846,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::Ipv6IcmpType { icmp_type: 136 },
        cos_queue: 4,
        rate_pps: 1000,
        burst_pkts: 1000,
    },
    // CoS 3: IPv4 multicast data (224.0.0.0/4 in GID 4, keeping GID 5 NonIp-only) and DHCPv4/v6
    BuiltinCoppRule {
        name: "v4-mcast-all",
        entry_prio: 800,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::Ipv4DstPrefix {
            addr: [224, 0, 0, 0],
            prefix_len: 4,
        },
        cos_queue: 3,
        rate_pps: 1000,
        burst_pkts: 1000,
    },
    BuiltinCoppRule {
        name: "dhcpv4",
        entry_prio: 790,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::Ipv4Proto {
            proto: 17,
            l4_src_port: None,
            l4_dst_port: None,
            dst_port_range: Some((67, 68)),
        },
        cos_queue: 3,
        rate_pps: 100,
        burst_pkts: 100,
    },
    BuiltinCoppRule {
        name: "dhcpv6",
        entry_prio: 789,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::Ipv6Proto {
            proto: 17,
            l4_src_port: None,
            l4_dst_port: None,
            dst_port_range: Some((546, 547)),
        },
        cos_queue: 3,
        rate_pps: 100,
        burst_pkts: 100,
    },
    // CoS 3: Host PMTUD (ICMPv4 Dest Unreachable / Frag Needed type 3, ICMPv6 Packet Too Big type 2)
    // separated from CoS 2 Echo Request 100 pps bucket so ping floods cannot break PMTUD
    BuiltinCoppRule {
        name: "pmtud-icmpv4-unreach",
        entry_prio: 760,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv4IcmpType { icmp_type: 3 },
        cos_queue: 3,
        rate_pps: 500,
        burst_pkts: 500,
    },
    BuiltinCoppRule {
        name: "pmtud-icmpv6-ptb",
        entry_prio: 759,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv6IcmpType { icmp_type: 2 },
        cos_queue: 3,
        rate_pps: 500,
        burst_pkts: 500,
    },
    // CoS 2: Host-destined ICMPv4 and non-NDP/non-PTB ICMPv6
    BuiltinCoppRule {
        name: "icmpv4-host",
        entry_prio: 750,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv4Proto {
            proto: 1,
            l4_src_port: None,
            l4_dst_port: None,
            dst_port_range: None,
        },
        cos_queue: 2,
        rate_pps: 100,
        burst_pkts: 100,
    },
    BuiltinCoppRule {
        name: "icmpv6-host",
        entry_prio: 749,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::Ipv6Proto {
            proto: 58,
            l4_src_port: None,
            l4_dst_port: None,
            dst_port_range: None,
        },
        cos_queue: 2,
        rate_pps: 100,
        burst_pkts: 100,
    },
    // CoS 1: Catch-all local host IPv4 and IPv6 (CLASS=2)
    BuiltinCoppRule {
        name: "catchall-local-v4",
        entry_prio: 200,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::CatchAllIpv4,
        cos_queue: 1,
        rate_pps: 1000,
        burst_pkts: 1000,
    },
    BuiltinCoppRule {
        name: "catchall-local-v6",
        entry_prio: 199,
        scope: CpuDestScope::LocalHostIp,
        matcher: CoppMatch::CatchAllIpv6,
        cos_queue: 1,
        rate_pps: 1000,
        burst_pkts: 1000,
    },
    // CoS 0: Router exceptions (glean/TTL-1) and disjoint per-family AnyCpuPunt catch-alls
    BuiltinCoppRule {
        name: "catchall-glean-v4",
        entry_prio: 110,
        scope: CpuDestScope::RouterException,
        matcher: CoppMatch::CatchAllIpv4,
        cos_queue: 0,
        rate_pps: 400,
        burst_pkts: 100,
    },
    BuiltinCoppRule {
        name: "catchall-glean-v6",
        entry_prio: 109,
        scope: CpuDestScope::RouterException,
        matcher: CoppMatch::CatchAllIpv6,
        cos_queue: 0,
        rate_pps: 400,
        burst_pkts: 100,
    },
    BuiltinCoppRule {
        name: "catchall-any-cpu-v4",
        entry_prio: 51,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::CatchAllIpv4,
        cos_queue: 0,
        rate_pps: 400,
        burst_pkts: 100,
    },
    BuiltinCoppRule {
        name: "catchall-any-cpu-v6",
        entry_prio: 50,
        scope: CpuDestScope::AnyCpuPunt,
        matcher: CoppMatch::CatchAllIpv6,
        cos_queue: 0,
        rate_pps: 400,
        burst_pkts: 100,
    },
];

/// Non-IP catch-all installed in GID 5 (`L2Ebtables`, `IpType = NonIp`) so every NonIp frame
/// punted to CPU port 0 is capped without touching IPv4/IPv6 in GID 4.
pub const BUILTIN_COPP_NONIP_CATCHALL: BuiltinCoppRule = BuiltinCoppRule {
    name: "catchall-any-cpu-nonip",
    entry_prio: 50,
    scope: CpuDestScope::AnyCpuPunt,
    matcher: CoppMatch::CatchAllNonIp,
    cos_queue: 0,
    rate_pps: 400,
    burst_pkts: 100,
};

/// StageEgress CPU CoPP queue ceilings (`GID 6`, `OutPort = 0`, `CpuQueue = 0..=8`).
/// Queue 8 carries dedicated sFlow sampled frames (`bcmRxReasonSampleSource`).
/// Operates identically across IPv4, IPv6, and NonIp frames because ingress CoPP already
/// assigns `CosQCpuNew` before egress queueing.
pub const BUILTIN_EGRESS_COPP_QUEUES: [(u8, u32, u32); 9] = [
    (8, 5000, 1000),
    (7, 2000, 2000),
    (6, 2000, 2000),
    (5, 2000, 2000),
    (4, 1000, 1000),
    (3, 1000, 1000),
    (2, 200, 200),
    (1, 1000, 1000),
    (0, 400, 100),
];

fn ipv4_prefix_mask(prefix_len: u8) -> Ipv4Addr {
    if prefix_len == 0 {
        Ipv4Addr::UNSPECIFIED
    } else if prefix_len >= 32 {
        Ipv4Addr::from(u32::MAX)
    } else {
        Ipv4Addr::from(!0u32 << (32 - prefix_len))
    }
}

fn ipv6_prefix_mask(prefix_len: u8) -> Ipv6Addr {
    if prefix_len == 0 {
        Ipv6Addr::UNSPECIFIED
    } else if prefix_len >= 128 {
        Ipv6Addr::from(u128::MAX)
    } else {
        Ipv6Addr::from(!0u128 << (128 - prefix_len))
    }
}

fn scope_qualifiers(scope: CpuDestScope) -> (Option<(u32, u32)>, Option<bool>) {
    match scope {
        CpuDestScope::LocalHostIp => (Some((2, 0xff)), None),
        CpuDestScope::RouterException => (Some((0, 0xff)), Some(true)),
        CpuDestScope::AnyCpuPunt => (None, None),
    }
}

fn copp_rule_to_field_rule(r: &BuiltinCoppRule) -> FieldRule {
    let policer = PolicerSpec::new(r.rate_pps, Some(r.burst_pkts))
        .expect("builtin CoPP rule rate_pps must be non-zero");
    let action = FieldActionKind::Police {
        policer,
        class_id: Some(u32::from(r.cos_queue)),
    };
    let (dst_class_l3, my_station_hit) = scope_qualifiers(r.scope);

    match r.matcher {
        CoppMatch::L2EtherType(et) => FieldRule::L2Ebtables {
            in_port: None,
            ip_type: Some(FieldIpType::NonIp),
            cpu_dest_only: true,
            my_station_hit,
            ether_type: Some(et),
            dst_mac: None,
            action,
        },
        CoppMatch::L2DstMac {
            mac,
            mask,
            ethertype,
        } => FieldRule::L2Ebtables {
            in_port: None,
            ip_type: Some(FieldIpType::NonIp),
            cpu_dest_only: true,
            my_station_hit,
            ether_type: ethertype,
            dst_mac: Some((mac, mask)),
            action,
        },
        CoppMatch::CatchAllNonIp => FieldRule::L2Ebtables {
            in_port: None,
            ip_type: Some(FieldIpType::NonIp),
            cpu_dest_only: true,
            my_station_hit,
            ether_type: None,
            dst_mac: None,
            action,
        },
        CoppMatch::Ipv4Proto {
            proto,
            l4_src_port,
            l4_dst_port,
            dst_port_range,
        } => FieldRule::ControlPlane {
            in_port: None,
            ip_type: Some(FieldIpType::Ipv4Any),
            cpu_dest_only: true,
            dst_class_l3,
            my_station_hit,
            dst_ip: None,
            ip_proto: Some(proto),
            l4_src_port: l4_src_port.map(L4PortMatch::Exact),
            l4_dst_port: dst_port_range
                .map(|(min, max)| L4PortMatch::Range { min, max })
                .or_else(|| l4_dst_port.map(L4PortMatch::Exact)),
            icmp_type_code: None,
            action,
        },
        CoppMatch::Ipv4DstPrefix { addr, prefix_len } => FieldRule::ControlPlane {
            in_port: None,
            ip_type: Some(FieldIpType::Ipv4Any),
            cpu_dest_only: true,
            dst_class_l3,
            my_station_hit,
            dst_ip: Some((Ipv4Addr::from(addr), ipv4_prefix_mask(prefix_len))),
            ip_proto: None,
            l4_src_port: None,
            l4_dst_port: None,
            icmp_type_code: None,
            action,
        },
        CoppMatch::Ipv4IcmpType { icmp_type } => FieldRule::ControlPlane {
            in_port: None,
            ip_type: Some(FieldIpType::Ipv4Any),
            cpu_dest_only: true,
            dst_class_l3,
            my_station_hit,
            dst_ip: None,
            ip_proto: Some(1),
            l4_src_port: None,
            l4_dst_port: None,
            icmp_type_code: Some(((u16::from(icmp_type)) << 8, 0xff00)),
            action,
        },
        CoppMatch::Ipv6Proto {
            proto,
            l4_src_port,
            l4_dst_port,
            dst_port_range,
        } => FieldRule::ControlPlane {
            in_port: None,
            ip_type: Some(FieldIpType::Ipv6),
            cpu_dest_only: true,
            dst_class_l3,
            my_station_hit,
            dst_ip: None,
            ip_proto: Some(proto),
            l4_src_port: l4_src_port.map(L4PortMatch::Exact),
            l4_dst_port: dst_port_range
                .map(|(min, max)| L4PortMatch::Range { min, max })
                .or_else(|| l4_dst_port.map(L4PortMatch::Exact)),
            icmp_type_code: None,
            action,
        },
        CoppMatch::Ipv6IcmpType { icmp_type } => FieldRule::ControlPlane {
            in_port: None,
            ip_type: Some(FieldIpType::Ipv6),
            cpu_dest_only: true,
            dst_class_l3,
            my_station_hit,
            dst_ip: None,
            ip_proto: Some(58),
            l4_src_port: None,
            l4_dst_port: None,
            icmp_type_code: Some(((u16::from(icmp_type)) << 8, 0xff00)),
            action,
        },
        CoppMatch::CatchAllIpv4 => FieldRule::ControlPlane {
            in_port: None,
            ip_type: Some(FieldIpType::Ipv4Any),
            cpu_dest_only: true,
            dst_class_l3,
            my_station_hit,
            dst_ip: None,
            ip_proto: None,
            l4_src_port: None,
            l4_dst_port: None,
            icmp_type_code: None,
            action,
        },
        CoppMatch::CatchAllIpv6 => FieldRule::ControlPlane {
            in_port: None,
            ip_type: Some(FieldIpType::Ipv6),
            cpu_dest_only: true,
            dst_class_l3,
            my_station_hit,
            dst_ip: None,
            ip_proto: None,
            l4_src_port: None,
            l4_dst_port: None,
            icmp_type_code: None,
            action,
        },
    }
}

/// Build the complete set of built-in ASIC CoPP and RFC 6890 wire source martian Field Processor entries.
pub fn builtin_copp_field_entries(unit: i32) -> Vec<FieldEntrySpec> {
    let mut out = Vec::new();
    let mut next_eid = 1i32;

    for (idx, (octets, prefix_len)) in BUILTIN_IPV4_SOURCE_MARTIANS.iter().enumerate() {
        out.push(FieldEntrySpec {
            unit,
            entry_id: next_eid,
            priority: BUILTIN_MARTIAN_PRIORITY_BASE - (idx as i32),
            rule: FieldRule::Ipv4Sec {
                in_port: None,
                forwarding_vlan: None,
                cpu_dest_only: false,
                src_ip: Some((Ipv4Addr::from(*octets), ipv4_prefix_mask(*prefix_len))),
                dst_ip: None,
                ip_proto: None,
                l4_src_port: None,
                l4_dst_port: None,
                icmp_type_code: None,
                action: FieldActionKind::Drop,
            },
            description: format!("builtin-martian-v4-{}/{}", Ipv4Addr::from(*octets), prefix_len),
        });
        next_eid += 1;
    }

    for (idx, (segs, prefix_len)) in BUILTIN_IPV6_SOURCE_MARTIANS.iter().enumerate() {
        out.push(FieldEntrySpec {
            unit,
            entry_id: next_eid,
            priority: BUILTIN_MARTIAN_PRIORITY_BASE - (idx as i32),
            rule: FieldRule::Ipv6Sec {
                in_port: None,
                forwarding_vlan: None,
                cpu_dest_only: false,
                src_ip6: Some((Ipv6Addr::from(*segs), ipv6_prefix_mask(*prefix_len))),
                dst_ip6: None,
                ip_proto: None,
                l4_src_port: None,
                l4_dst_port: None,
                icmp_type_code: None,
                action: FieldActionKind::Drop,
            },
            description: format!("builtin-martian-v6-{}/{}", Ipv6Addr::from(*segs), prefix_len),
        });
        next_eid += 1;
    }

    for r in BUILTIN_COPP_DEFAULTS
        .iter()
        .chain(std::iter::once(&BUILTIN_COPP_NONIP_CATCHALL))
    {
        out.push(FieldEntrySpec {
            unit,
            entry_id: next_eid,
            priority: r.entry_prio,
            rule: copp_rule_to_field_rule(r),
            description: format!("builtin-copp-{}", r.name),
        });
        next_eid += 1;
    }

    for &(cos_q, rate_pps, burst_pkts) in &BUILTIN_EGRESS_COPP_QUEUES {
        out.push(FieldEntrySpec {
            unit,
            entry_id: next_eid,
            priority: 100 + i32::from(cos_q),
            rule: FieldRule::EgressCpuCopp {
                cpu_queue: Some(cos_q),
                action: FieldActionKind::Police {
                    policer: PolicerSpec::new(rate_pps, Some(burst_pkts))
                        .expect("builtin egress CoPP queue rate_pps must be non-zero"),
                    class_id: Some(u32::from(cos_q)),
                },
            },
            description: format!("builtin-egress-copp-cos{}", cos_q),
        });
        next_eid += 1;
    }

    // Catch-all StageEgress CPU CoPP ceiling covering any unmapped CPU queues (8..=47).
    out.push(FieldEntrySpec {
        unit,
        entry_id: next_eid,
        priority: 1,
        rule: FieldRule::EgressCpuCopp {
            cpu_queue: None,
            action: FieldActionKind::Police {
                policer: PolicerSpec::new(400, Some(100))
                    .expect("builtin egress CoPP catch-all rate_pps must be non-zero"),
                class_id: None,
            },
        },
        description: "builtin-egress-copp-catchall".to_string(),
    });

    out
}

/// Lower a validated `chain 100` `tc flower` filter into a QSET-safe `FieldRule` for Tomahawk 1 IFP.
pub fn tc_flower_to_field_rule(
    filter: &TcFlowerFilter,
    in_port: Option<LogicalPort>,
    forwarding_vlan: Option<u16>,
) -> Result<FieldRule, String> {
    if filter.chain != TC_ACL_CHAIN {
        return Err(format!(
            "only chain {} is offloaded to hardware IFP (got chain {})",
            TC_ACL_CHAIN, filter.chain
        ));
    }
    if !filter.unsupported_attrs.is_empty() {
        return Err(format!(
            "refusing to offload tc flower rule with unsupported hardware attributes: {}",
            filter.unsupported_attrs.join(", ")
        ));
    }
    if in_port.is_none() && forwarding_vlan.is_none() {
        return Err("tc flower rule must bind to a physical port or forwarding VLAN".to_string());
    }
    if let (Some(fvid), Some(fwd_vid)) = (filter.vlan_id, forwarding_vlan) {
        return Err(format!(
            "refusing to override forwarding VLAN {} with tc flower vlan_id {} (QinQ / BridgeSvi bypass)",
            fwd_vid, fvid
        ));
    }
    let effective_vlan = filter.vlan_id.or(forwarding_vlan);
    let action = match filter.action {
        TcFlowerAction::Pass => FieldActionKind::Accept,
        TcFlowerAction::Drop => FieldActionKind::Drop,
    };

    match filter.proto {
        TcFlowerProto::Ipv4 => {
            if filter.src_ip6.is_some() || filter.dst_ip6.is_some() {
                return Err("IPv6 address qualifier on IPv4 tc flower rule".to_string());
            }
            Ok(FieldRule::Ipv4Sec {
                in_port,
                forwarding_vlan: effective_vlan,
                cpu_dest_only: false,
                src_ip: filter.src_ip4,
                dst_ip: filter.dst_ip4,
                ip_proto: filter.ip_proto,
                l4_src_port: filter.l4_src_port,
                l4_dst_port: filter.l4_dst_port,
                icmp_type_code: filter.icmp_type_code,
                action,
            })
        }
        TcFlowerProto::Ipv6 => {
            if filter.src_ip4.is_some() || filter.dst_ip4.is_some() {
                return Err("IPv4 address qualifier on IPv6 tc flower rule".to_string());
            }
            Ok(FieldRule::Ipv6Sec {
                in_port,
                forwarding_vlan: effective_vlan,
                cpu_dest_only: false,
                src_ip6: filter.src_ip6,
                dst_ip6: filter.dst_ip6,
                ip_proto: filter.ip_proto,
                l4_src_port: filter.l4_src_port,
                l4_dst_port: filter.l4_dst_port,
                icmp_type_code: filter.icmp_type_code,
                action,
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcBatchEntry {
    GotoChain {
        dev: String,
        pref: u16,
        handle: u32,
        target_chain: u32,
    },
    Filter {
        dev: String,
        filter: TcFlowerFilter,
    },
}

fn parse_v4_cidr_strict(s: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    if let Some((ip_s, plen_s)) = s.split_once('/') {
        let ip: Ipv4Addr = ip_s.parse().map_err(|_| format!("invalid IPv4 address: {}", s))?;
        let plen: u8 = plen_s.parse().map_err(|_| format!("invalid IPv4 prefix length: {}", s))?;
        if plen > 32 {
            return Err(format!("IPv4 prefix length out of range: {}", s));
        }
        let mask = ipv4_prefix_mask(plen);
        Ok((Ipv4Addr::from(u32::from(ip) & u32::from(mask)), mask))
    } else {
        let ip: Ipv4Addr = s.parse().map_err(|_| format!("invalid IPv4 address: {}", s))?;
        Ok((ip, Ipv4Addr::from(u32::MAX)))
    }
}

fn parse_v6_cidr_strict(s: &str) -> Result<(Ipv6Addr, Ipv6Addr), String> {
    if let Some((ip_s, plen_s)) = s.split_once('/') {
        let ip: Ipv6Addr = ip_s.parse().map_err(|_| format!("invalid IPv6 address: {}", s))?;
        let plen: u8 = plen_s.parse().map_err(|_| format!("invalid IPv6 prefix length: {}", s))?;
        if plen > 128 {
            return Err(format!("IPv6 prefix length out of range: {}", s));
        }
        let mask = ipv6_prefix_mask(plen);
        Ok((Ipv6Addr::from(u128::from(ip) & u128::from(mask)), mask))
    } else {
        let ip: Ipv6Addr = s.parse().map_err(|_| format!("invalid IPv6 address: {}", s))?;
        Ok((ip, Ipv6Addr::from(u128::MAX)))
    }
}

fn parse_tc_port_match(s: &str) -> Result<L4PortMatch, String> {
    if let Some((a, b)) = s.split_once('-') {
        let min: u16 = a.parse().map_err(|_| format!("invalid port range start: {}", s))?;
        let max: u16 = b.parse().map_err(|_| format!("invalid port range end: {}", s))?;
        if min == 0 || min > max {
            return Err(format!("invalid port range bounds: {}", s));
        }
        Ok(L4PortMatch::Range { min, max })
    } else {
        let port: u16 = s.parse().map_err(|_| format!("invalid L4 port: {}", s))?;
        Ok(L4PortMatch::Exact(port))
    }
}

fn parse_tc_ip_proto(s: &str) -> Result<u8, String> {
    match s {
        "icmp" => Ok(1),
        "tcp" => Ok(6),
        "udp" => Ok(17),
        "icmpv6" => Ok(58),
        other => other
            .parse::<u8>()
            .map_err(|_| format!("unsupported ip_proto: {}", other)),
    }
}

fn parse_tc_handle_hex(s: &str) -> Result<u32, String> {
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if hex.is_empty() {
        return Err(format!("invalid hex handle: {}", s));
    }
    u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex handle: {}", s))
}

fn preprocess_tc_batch_lines(text: &str) -> Vec<(usize, String)> {
    let mut logical_lines = Vec::new();
    let mut current = String::new();
    let mut start_line = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let without_comment = raw_line.split('#').next().unwrap_or("");
        let trimmed_end = without_comment.trim_end();
        if current.is_empty() {
            if trimmed_end.trim().is_empty() {
                continue;
            }
            start_line = line_no;
        }
        if let Some(prefix) = trimmed_end.strip_suffix('\\') {
            let seg = prefix.trim();
            if !seg.is_empty() {
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(seg);
            }
        } else {
            let seg = trimmed_end.trim();
            if !seg.is_empty() {
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(seg);
            }
            let finished = std::mem::take(&mut current);
            if !finished.trim().is_empty() {
                logical_lines.push((start_line, finished));
            }
        }
    }
    if !current.trim().is_empty() {
        logical_lines.push((start_line, current));
    }
    logical_lines
}

/// Strictly parse and validate a `/etc/network/tc.batch` file against the Tomahawk 1 IFP offload subset.
pub fn parse_tc_batch_text(text: &str) -> Result<Vec<TcBatchEntry>, String> {
    let mut entries = Vec::new();
    let mut seen_keys: BTreeMap<(String, u32, u16, u32), usize> = BTreeMap::new();
    let mut seen_hw_prios: BTreeMap<(String, i32), (usize, u16, u32)> = BTreeMap::new();

    for (line_no, line) in preprocess_tc_batch_lines(text) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 8 || tokens[0] != "filter" || (tokens[1] != "add" && tokens[1] != "replace") {
            return Err(format!(
                "line {}: only 'filter add|replace' statements are permitted in tc.batch (got '{}')",
                line_no, line
            ));
        }
        let mut dev: Option<String> = None;
        let mut ingress = false;
        let mut chain: Option<u32> = None;
        let mut pref: Option<u16> = None;
        let mut handle: Option<u32> = None;
        let mut protocol: Option<String> = None;

        let mut i = 2usize;
        let mut flower_idx: Option<usize> = None;
        while i < tokens.len() {
            match tokens[i] {
                "dev" if i + 1 < tokens.len() => {
                    dev = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                "ingress" => {
                    ingress = true;
                    i += 1;
                }
                "egress" => {
                    return Err(format!(
                        "line {}: egress tc filters are not supported in tc.batch",
                        line_no
                    ));
                }
                "chain" if i + 1 < tokens.len() => {
                    chain = Some(
                        tokens[i + 1]
                            .parse::<u32>()
                            .map_err(|_| format!("line {}: invalid chain '{}'", line_no, tokens[i + 1]))?,
                    );
                    i += 2;
                }
                "pref" | "prio" if i + 1 < tokens.len() => {
                    pref = Some(
                        tokens[i + 1]
                            .parse::<u16>()
                            .map_err(|_| format!("line {}: invalid pref '{}'", line_no, tokens[i + 1]))?,
                    );
                    i += 2;
                }
                "handle" if i + 1 < tokens.len() => {
                    handle = Some(
                        parse_tc_handle_hex(tokens[i + 1])
                            .map_err(|e| format!("line {}: {}", line_no, e))?,
                    );
                    i += 2;
                }
                "protocol" if i + 1 < tokens.len() => {
                    protocol = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                "flower" => {
                    flower_idx = Some(i + 1);
                    break;
                }
                other => {
                    return Err(format!(
                        "line {}: unsupported tc filter token '{}' before flower",
                        line_no, other
                    ));
                }
            }
        }

        let dev = dev.ok_or_else(|| format!("line {}: missing dev <iface>", line_no))?;
        if !ingress {
            return Err(format!("line {}: missing ingress hook", line_no));
        }
        let chain = chain.ok_or_else(|| format!("line {}: missing chain <N>", line_no))?;
        let pref = pref.ok_or_else(|| format!("line {}: missing pref <N>", line_no))?;
        if pref == 0 || pref == 65535 {
            return Err(format!(
                "line {}: pref {} is invalid (expected 1..=65534)",
                line_no, pref
            ));
        }
        let handle = handle.ok_or_else(|| format!("line {}: missing handle <N>", line_no))?;
        if handle == 0 {
            return Err(format!("line {}: handle must be non-zero", line_no));
        }
        let protocol = protocol.ok_or_else(|| format!("line {}: missing protocol", line_no))?;
        let fi = flower_idx.ok_or_else(|| format!("line {}: only flower classifier is supported", line_no))?;

        let dup_key = (dev.clone(), chain, pref, handle);
        if let Some(&prev_line) = seen_keys.get(&dup_key) {
            return Err(format!(
                "line {}: duplicate tc filter (dev={}, chain={}, pref={}, handle=0x{:x}) already defined on line {}",
                line_no, dev, chain, pref, handle, prev_line
            ));
        }
        seen_keys.insert(dup_key, line_no);

        // Chain 0 jump rule into chain 100
        if chain == 0 {
            if pref == 10 {
                return Err(format!(
                    "line {}: chain 0 pref 10 is reserved for lypy-switchd KNET VLAN normalisation",
                    line_no
                ));
            }
            let rest = &tokens[fi..];
            if protocol == "all" && rest == ["action", "goto", "chain", "100"] {
                entries.push(TcBatchEntry::GotoChain {
                    dev,
                    pref,
                    handle,
                    target_chain: TC_ACL_CHAIN,
                });
                continue;
            }
            return Err(format!(
                "line {}: chain 0 only permits 'protocol all flower action goto chain {}'",
                line_no, TC_ACL_CHAIN
            ));
        }

        if chain != TC_ACL_CHAIN {
            return Err(format!(
                "line {}: wire ACLs must live in chain {} (got chain {})",
                line_no, TC_ACL_CHAIN, chain
            ));
        }

        let mut proto: Option<TcFlowerProto> = match protocol.as_str() {
            "ip" | "ipv4" => Some(TcFlowerProto::Ipv4),
            "ipv6" => Some(TcFlowerProto::Ipv6),
            "802.1q" => None,
            other => {
                return Err(format!(
                    "line {}: unsupported flower protocol '{}' (expected ip, ipv6, or 802.1q)",
                    line_no, other
                ));
            }
        };
        let mut vlan_id: Option<u16> = None;
        let mut src_ip4: Option<(Ipv4Addr, Ipv4Addr)> = None;
        let mut dst_ip4: Option<(Ipv4Addr, Ipv4Addr)> = None;
        let mut src_ip6: Option<(Ipv6Addr, Ipv6Addr)> = None;
        let mut dst_ip6: Option<(Ipv6Addr, Ipv6Addr)> = None;
        let mut ip_proto: Option<u8> = None;
        let mut l4_src_port: Option<L4PortMatch> = None;
        let mut l4_dst_port: Option<L4PortMatch> = None;
        let mut icmp_type: Option<u8> = None;
        let mut icmp_code: Option<u8> = None;
        let mut action: Option<TcFlowerAction> = None;

        let mut j = fi;
        while j < tokens.len() {
            match tokens[j] {
                "vlan_id" if j + 1 < tokens.len() => {
                    if protocol != "802.1q" {
                        return Err(format!(
                            "line {}: vlan_id requires protocol 802.1q",
                            line_no
                        ));
                    }
                    let vid: u16 = tokens[j + 1]
                        .parse()
                        .map_err(|_| format!("line {}: invalid vlan_id '{}'", line_no, tokens[j + 1]))?;
                    if !(1..=4094).contains(&vid) {
                        return Err(format!("line {}: vlan_id {} out of range 1..=4094", line_no, vid));
                    }
                    vlan_id = Some(vid);
                    j += 2;
                }
                "vlan_ethtype" if j + 1 < tokens.len() => {
                    if protocol != "802.1q" {
                        return Err(format!(
                            "line {}: vlan_ethtype requires protocol 802.1q",
                            line_no
                        ));
                    }
                    proto = match tokens[j + 1] {
                        "ipv4" | "ip" => Some(TcFlowerProto::Ipv4),
                        "ipv6" => Some(TcFlowerProto::Ipv6),
                        other => {
                            return Err(format!(
                                "line {}: unsupported vlan_ethtype '{}' (expected ipv4 or ipv6)",
                                line_no, other
                            ));
                        }
                    };
                    j += 2;
                }
                "src_ip" if j + 1 < tokens.len() => {
                    match proto {
                        Some(TcFlowerProto::Ipv4) => {
                            src_ip4 = Some(
                                parse_v4_cidr_strict(tokens[j + 1])
                                    .map_err(|e| format!("line {}: {}", line_no, e))?,
                            );
                        }
                        Some(TcFlowerProto::Ipv6) => {
                            src_ip6 = Some(
                                parse_v6_cidr_strict(tokens[j + 1])
                                    .map_err(|e| format!("line {}: {}", line_no, e))?,
                            );
                        }
                        None => {
                            return Err(format!(
                                "line {}: vlan_ethtype must precede src_ip on protocol 802.1q",
                                line_no
                            ));
                        }
                    }
                    j += 2;
                }
                "dst_ip" if j + 1 < tokens.len() => {
                    match proto {
                        Some(TcFlowerProto::Ipv4) => {
                            dst_ip4 = Some(
                                parse_v4_cidr_strict(tokens[j + 1])
                                    .map_err(|e| format!("line {}: {}", line_no, e))?,
                            );
                        }
                        Some(TcFlowerProto::Ipv6) => {
                            dst_ip6 = Some(
                                parse_v6_cidr_strict(tokens[j + 1])
                                    .map_err(|e| format!("line {}: {}", line_no, e))?,
                            );
                        }
                        None => {
                            return Err(format!(
                                "line {}: vlan_ethtype must precede dst_ip on protocol 802.1q",
                                line_no
                            ));
                        }
                    }
                    j += 2;
                }
                "ip_proto" if j + 1 < tokens.len() => {
                    ip_proto = Some(
                        parse_tc_ip_proto(tokens[j + 1])
                            .map_err(|e| format!("line {}: {}", line_no, e))?,
                    );
                    j += 2;
                }
                "src_port" if j + 1 < tokens.len() => {
                    l4_src_port = Some(
                        parse_tc_port_match(tokens[j + 1])
                            .map_err(|e| format!("line {}: {}", line_no, e))?,
                    );
                    j += 2;
                }
                "dst_port" if j + 1 < tokens.len() => {
                    l4_dst_port = Some(
                        parse_tc_port_match(tokens[j + 1])
                            .map_err(|e| format!("line {}: {}", line_no, e))?,
                    );
                    j += 2;
                }
                "type" if j + 1 < tokens.len() => {
                    if ip_proto != Some(1) && ip_proto != Some(58) {
                        return Err(format!(
                            "line {}: ICMP type requires preceding ip_proto icmp or icmpv6",
                            line_no
                        ));
                    }
                    icmp_type = Some(
                        tokens[j + 1]
                            .parse::<u8>()
                            .map_err(|_| format!("line {}: invalid ICMP type '{}'", line_no, tokens[j + 1]))?,
                    );
                    j += 2;
                }
                "code" if j + 1 < tokens.len() => {
                    if ip_proto != Some(1) && ip_proto != Some(58) {
                        return Err(format!(
                            "line {}: ICMP code requires preceding ip_proto icmp or icmpv6",
                            line_no
                        ));
                    }
                    icmp_code = Some(
                        tokens[j + 1]
                            .parse::<u8>()
                            .map_err(|_| format!("line {}: invalid ICMP code '{}'", line_no, tokens[j + 1]))?,
                    );
                    j += 2;
                }
                "action" if j + 1 < tokens.len() => {
                    let rest = &tokens[j + 1..];
                    action = match rest {
                        ["pass"] | ["ok"] | ["gact", "pass"] | ["gact", "ok"] => {
                            Some(TcFlowerAction::Pass)
                        }
                        ["drop"] | ["gact", "drop"] => Some(TcFlowerAction::Drop),
                        _ => {
                            return Err(format!(
                                "line {}: unsupported tc action '{}' (only [gact] pass|ok|drop can offload to IFP)",
                                line_no,
                                tokens[j..].join(" ")
                            ));
                        }
                    };
                    j = tokens.len();
                }
                other => {
                    return Err(format!(
                        "line {}: unsupported tc flower key '{}' (cannot offload to switch IFP)",
                        line_no, other
                    ));
                }
            }
        }

        if protocol == "802.1q" && vlan_id.is_none() {
            return Err(format!(
                "line {}: protocol 802.1q requires vlan_id",
                line_no
            ));
        }
        let proto = proto.ok_or_else(|| {
            format!(
                "line {}: protocol 802.1q requires vlan_ethtype ipv4 or ipv6",
                line_no
            )
        })?;
        if (l4_src_port.is_some() || l4_dst_port.is_some())
            && !matches!(ip_proto, Some(6) | Some(17))
        {
            return Err(format!(
                "line {}: src_port/dst_port requires ip_proto tcp (6) or udp (17)",
                line_no
            ));
        }
        let action = action.ok_or_else(|| format!("line {}: missing action pass|drop", line_no))?;
        let icmp_type_code = match (icmp_type, icmp_code) {
            (Some(t), Some(c)) => Some(((u16::from(t) << 8) | u16::from(c), 0xffff)),
            (Some(t), None) => Some((u16::from(t) << 8, 0xff00)),
            (None, Some(c)) => Some((u16::from(c), 0x00ff)),
            (None, None) => None,
        };

        let filter = TcFlowerFilter {
            ifindex: 0,
            chain,
            pref,
            handle,
            proto,
            vlan_id,
            src_ip4,
            dst_ip4,
            src_ip6,
            dst_ip6,
            ip_proto,
            l4_src_port,
            l4_dst_port,
            icmp_type_code,
            action,
            unsupported_attrs: Vec::new(),
        };

        let hw_prio = filter.hw_priority();
        if let Some(&(prev_line, prev_pref, prev_handle)) =
            seen_hw_prios.get(&(dev.clone(), hw_prio))
        {
            return Err(format!(
                "line {}: hw_priority() collision ({}) on dev={} between (pref={}, handle=0x{:x}) and line {} (pref={}, handle=0x{:x})",
                line_no, hw_prio, dev, pref, handle, prev_line, prev_pref, prev_handle
            ));
        }
        seen_hw_prios.insert((dev.clone(), hw_prio), (line_no, pref, handle));

        // Dry-validate lowering into Tomahawk 1 QSET-safe FieldRule
        let dummy_lp = LogicalPort::try_new(1).expect("valid dummy port");
        tc_flower_to_field_rule(&filter, Some(dummy_lp), None)
            .map_err(|e| format!("line {}: {}", line_no, e))?;

        entries.push(TcBatchEntry::Filter { dev, filter });
    }
    Ok(entries)
}

pub fn validate_tc_batch_file(path: &Path) -> Result<usize, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("read {}: {}", path.display(), e))?;
    let entries = parse_tc_batch_text(&text)?;
    let filter_count = entries
        .iter()
        .filter(|e| matches!(e, TcBatchEntry::Filter { .. }))
        .count();
    Ok(filter_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::FieldGroupId;

    #[test]
    fn builtin_copp_partitions_gid4_and_gid5_disjointly_and_scopes_all_copp_to_cpu() {
        let entries = builtin_copp_field_entries(0);
        let mut by_gid: std::collections::BTreeMap<FieldGroupId, usize> = std::collections::BTreeMap::new();
        for e in &entries {
            *by_gid.entry(e.rule.group_id()).or_insert(0) += 1;
            match &e.rule {
                FieldRule::ControlPlane {
                    ip_type,
                    cpu_dest_only,
                    ..
                } => {
                    assert!(*cpu_dest_only, "GID 4 CoPP rule must set DstPort=0");
                    assert!(
                        matches!(ip_type, Some(FieldIpType::Ipv4Any | FieldIpType::Ipv6)),
                        "GID 4 must only carry IPv4/IPv6 rules, got {:?}",
                        ip_type
                    );
                }
                FieldRule::L2Ebtables {
                    ip_type,
                    cpu_dest_only,
                    ..
                } => {
                    assert!(*cpu_dest_only, "GID 5 CoPP rule must set DstPort=0");
                    assert_eq!(
                        *ip_type,
                        Some(FieldIpType::NonIp),
                        "GID 5 must only carry NonIp rules so it is disjoint from GID 4"
                    );
                }
                FieldRule::EgressCpuCopp { cpu_queue, .. } => {
                    if cpu_queue.is_none() {
                        assert_eq!(e.priority, 1, "GID 6 catch-all must have priority 1");
                    }
                }
                FieldRule::Ipv4Sec { .. } | FieldRule::Ipv6Sec { .. } => {
                    assert_eq!(*e.rule.action(), FieldActionKind::Drop);
                }
            }
        }

        assert_eq!(by_gid.get(&FieldGroupId::Ipv4Sec), Some(&3));
        assert_eq!(by_gid.get(&FieldGroupId::Ipv6Sec), Some(&3));
        assert_eq!(by_gid.get(&FieldGroupId::L2Ebtables), Some(&5));
        assert_eq!(by_gid.get(&FieldGroupId::EgressCpuCopp), Some(&10));
        assert!(by_gid.get(&FieldGroupId::ControlPlane).copied().unwrap_or(0) >= 28);

        // Verify BGP sport 179, multihop BFD 4784, and IPv6 catch-alls exist in GID 4
        assert!(entries.iter().any(|e| matches!(
            e.rule,
            FieldRule::ControlPlane {
                ip_type: Some(FieldIpType::Ipv4Any),
                ip_proto: Some(6),
                l4_src_port: Some(L4PortMatch::Exact(179)),
                ..
            }
        )));
        assert!(entries.iter().any(|e| matches!(
            e.rule,
            FieldRule::ControlPlane {
                ip_type: Some(FieldIpType::Ipv6),
                ip_proto: Some(6),
                l4_src_port: Some(L4PortMatch::Exact(179)),
                ..
            }
        )));
        assert!(entries.iter().any(|e| matches!(
            e.rule,
            FieldRule::ControlPlane {
                ip_type: Some(FieldIpType::Ipv6),
                ip_proto: Some(17),
                l4_dst_port: Some(L4PortMatch::Exact(4784)),
                ..
            }
        )));
        assert!(entries.iter().any(|e| matches!(
            e.rule,
            FieldRule::ControlPlane {
                ip_type: Some(FieldIpType::Ipv6),
                dst_class_l3: Some((2, 0xff)),
                ip_proto: None,
                ..
            }
        )));
        assert!(entries.iter().any(|e| matches!(
            e.rule,
            FieldRule::ControlPlane {
                ip_type: Some(FieldIpType::Ipv6),
                dst_class_l3: Some((0, 0xff)),
                my_station_hit: Some(true),
                ip_proto: None,
                ..
            }
        )));
    }

    #[test]
    fn check_tc_accepts_full_example_tc_batch_and_8021q_and_empty_batch() {
        let batch = "
# example tc.batch
filter replace dev br-wan.1121 ingress chain 0 pref 100 handle 1 protocol all flower action goto chain 100
filter replace dev br-wan.1121 ingress chain 100 pref 100 handle 1 protocol ip flower src_ip 203.0.113.32/32 ip_proto tcp dst_port 179 action pass
filter replace dev br-wan.1121 ingress chain 100 pref 110 handle 1 protocol ip flower ip_proto tcp dst_port 179 action drop
filter replace dev br-wan.1121 ingress chain 100 pref 120 handle 1 protocol ip flower ip_proto icmp type 13 action drop
filter replace dev br-wan.1121 ingress chain 100 pref 130 handle 1 protocol ip flower ip_proto icmp type 14 action drop
filter replace dev br-wan.1121 ingress chain 100 pref 200 handle 1 protocol ip flower src_ip 10.0.0.0/8 action drop
filter replace dev br-wan.1121 ingress chain 100 pref 300 handle 1 protocol ipv6 flower src_ip 2001:db8:1::1/128 ip_proto tcp dst_port 179 action pass
filter replace dev br-wan.1121 ingress chain 100 pref 310 handle 1 protocol ipv6 flower ip_proto tcp dst_port 179 action drop
filter replace dev br-wan.1121 ingress chain 100 pref 320 handle 1 protocol ipv6 flower ip_proto udp dst_port 3784 action drop
filter replace dev br-wan.1121 ingress chain 100 pref 321 handle 1 protocol ipv6 flower ip_proto udp dst_port 4784 action drop
filter replace dev br-wan.1121 ingress chain 100 pref 400 handle 1 protocol ipv6 flower src_ip 2001:db8::/32 action drop
filter replace dev swp2s0 ingress chain 0 pref 100 handle 1 protocol all flower action goto chain 100
filter replace dev swp2s0 ingress chain 100 pref 100 handle 1 protocol ip flower src_ip 10.255.255.253/32 ip_proto tcp dst_port 179 action pass
filter replace dev swp2s0 ingress chain 100 pref 110 handle 1 protocol ip flower ip_proto tcp dst_port 179 action drop
filter add dev swp31s0 ingress chain 100 pref 100 handle 1 protocol 802.1q flower vlan_id 1121 vlan_ethtype ipv4 ip_proto icmp type 13 action drop
";
        let parsed = parse_tc_batch_text(batch).unwrap();
        assert_eq!(parsed.len(), 15);
        assert!(parse_tc_batch_text("# comment only\n\n").unwrap().is_empty());
    }

    #[test]
    fn check_tc_fails_closed_on_unsupported_keys_actions_and_chains() {
        let bad_cases = [
            "filter add dev br-wan.1121 ingress chain 100 pref 100 handle 1 protocol ip flower ct_state +est action drop",
            "filter add dev br-wan.1121 ingress chain 100 pref 100 handle 1 protocol ip flower ip_proto tcp dst_port 179 action police rate 100pps",
            "filter add dev br-wan.1121 ingress chain 0 pref 10 handle 1 protocol all flower action goto chain 100",
            "filter add dev br-wan.1121 ingress chain 50 pref 100 handle 1 protocol ip flower ip_proto tcp dst_port 179 action drop",
            "filter del dev br-wan.1121 ingress chain 100",
            "qdisc replace dev br-wan.1121 clsact",
            "filter add dev br-wan.1121 egress chain 100 pref 100 handle 1 protocol ip flower ip_proto tcp action drop",
        ];
        for bad in bad_cases {
            assert!(
                parse_tc_batch_text(bad).is_err(),
                "expected --check-tc to fail closed on: {}",
                bad
            );
        }
    }

    #[test]
    fn builtin_martians_outrank_maximum_tc_flower_priority() {
        let entries = builtin_copp_field_entries(0);
        let max_tc_prio = TcFlowerFilter {
            ifindex: 1,
            chain: TC_ACL_CHAIN,
            pref: 0,
            handle: 0,
            proto: TcFlowerProto::Ipv4,
            vlan_id: None,
            src_ip4: None,
            dst_ip4: None,
            src_ip6: None,
            dst_ip6: None,
            ip_proto: None,
            l4_src_port: None,
            l4_dst_port: None,
            icmp_type_code: None,
            action: TcFlowerAction::Pass,
            unsupported_attrs: Vec::new(),
        }
        .hw_priority();
        let martians: Vec<_> = entries
            .iter()
            .filter(|e| e.description.starts_with("builtin-martian-"))
            .collect();
        assert_eq!(martians.len(), 6);
        for m in martians {
            assert!(
                m.priority > max_tc_prio,
                "{} prio {} must exceed max tc prio {}",
                m.description,
                m.priority,
                max_tc_prio
            );
        }
    }

    #[test]
    fn builtin_copp_separates_host_pmtud_and_adds_cos8_plus_efp_catchall() {
        let entries = builtin_copp_field_entries(0);

        let pmtud_v4 = entries
            .iter()
            .find(|e| e.description == "builtin-copp-pmtud-icmpv4-unreach")
            .expect("missing ICMPv4 PMTUD rule");
        let icmp_v4 = entries
            .iter()
            .find(|e| e.description == "builtin-copp-icmpv4-host")
            .expect("missing icmpv4-host rule");
        assert!(pmtud_v4.priority > icmp_v4.priority);
        assert!(matches!(
            pmtud_v4.rule,
            FieldRule::ControlPlane {
                ip_type: Some(FieldIpType::Ipv4Any),
                dst_class_l3: Some((2, 0xff)),
                ip_proto: Some(1),
                icmp_type_code: Some((0x0300, 0xff00)),
                action: FieldActionKind::Police {
                    class_id: Some(3),
                    ..
                },
                ..
            }
        ));

        let pmtud_v6 = entries
            .iter()
            .find(|e| e.description == "builtin-copp-pmtud-icmpv6-ptb")
            .expect("missing ICMPv6 PMTUD rule");
        let icmp_v6 = entries
            .iter()
            .find(|e| e.description == "builtin-copp-icmpv6-host")
            .expect("missing icmpv6-host rule");
        assert!(pmtud_v6.priority > icmp_v6.priority);
        assert!(matches!(
            pmtud_v6.rule,
            FieldRule::ControlPlane {
                ip_type: Some(FieldIpType::Ipv6),
                dst_class_l3: Some((2, 0xff)),
                ip_proto: Some(58),
                icmp_type_code: Some((0x0200, 0xff00)),
                action: FieldActionKind::Police {
                    class_id: Some(3),
                    ..
                },
                ..
            }
        ));

        let cos8 = entries
            .iter()
            .find(|e| e.description == "builtin-egress-copp-cos8")
            .expect("missing EFP CoS 8 sFlow rule");
        assert!(matches!(
            cos8.rule,
            FieldRule::EgressCpuCopp {
                cpu_queue: Some(8),
                action: FieldActionKind::Police { policer, .. },
            } if policer.rate_pps().get() == 5000 && policer.burst_pps().get() == 1000
        ));

        let catchall = entries
            .iter()
            .find(|e| e.description == "builtin-egress-copp-catchall")
            .expect("missing EFP catch-all rule");
        assert_eq!(catchall.priority, 1);
        assert!(matches!(
            catchall.rule,
            FieldRule::EgressCpuCopp {
                cpu_queue: None,
                action: FieldActionKind::Police { policer, .. },
            } if policer.rate_pps().get() == 400 && policer.burst_pps().get() == 100
        ));
    }

    #[test]
    fn builtin_copp_mvrp_lowers_into_l2_ebtables_nonip_cos6() {
        let entries = builtin_copp_field_entries(0);
        let mvrp = entries
            .iter()
            .find(|e| e.description == "builtin-copp-mvrp")
            .expect("missing builtin-copp-mvrp rule");
        assert_eq!(mvrp.priority, 918);
        assert_eq!(mvrp.rule.group_id(), FieldGroupId::L2Ebtables);
        assert!(matches!(
            mvrp.rule,
            FieldRule::L2Ebtables {
                in_port: None,
                ip_type: Some(FieldIpType::NonIp),
                cpu_dest_only: true,
                my_station_hit: None,
                ether_type: Some(0x88f5),
                dst_mac: Some(([0x01, 0x80, 0xc2, 0x00, 0x00, 0x21], [0xff, 0xff, 0xff, 0xff, 0xff, 0xff])),
                action: FieldActionKind::Police {
                    policer,
                    class_id: Some(6),
                },
            } if policer.rate_pps().get() == 2000 && policer.burst_pps().get() == 2000
        ));
    }

    #[test]
    fn tc_flower_rejects_vlan_override_on_forwarding_vlan() {
        let filter = TcFlowerFilter {
            ifindex: 10,
            chain: TC_ACL_CHAIN,
            pref: 100,
            handle: 1,
            proto: TcFlowerProto::Ipv4,
            vlan_id: Some(999),
            src_ip4: None,
            dst_ip4: None,
            src_ip6: None,
            dst_ip6: None,
            ip_proto: Some(6),
            l4_src_port: None,
            l4_dst_port: Some(L4PortMatch::Exact(179)),
            icmp_type_code: None,
            action: TcFlowerAction::Drop,
            unsupported_attrs: Vec::new(),
        };
        let err = tc_flower_to_field_rule(&filter, None, Some(1121)).unwrap_err();
        assert!(err.contains("QinQ"), "unexpected error: {}", err);

        // Physical port without forwarding_vlan allows filter.vlan_id
        let lp = LogicalPort::try_new(1).unwrap();
        assert!(tc_flower_to_field_rule(&filter, Some(lp), None).is_ok());
    }

    #[test]
    fn check_tc_parses_hex_handles_continuations_inline_comments_and_gact() {
        let batch = "
filter replace dev br-wan.1121 ingress chain 100 pref 100 handle a protocol ip \\
    flower src_ip 198.51.100.1/32 ip_proto tcp dst_port 179 action gact pass # inline comment
filter replace dev br-wan.1121 ingress chain 100 pref 100 handle 10 protocol ip flower \\
    ip_proto tcp dst_port 179 action gact drop # 10 hex == 16
filter replace dev br-wan.1121 ingress chain 100 pref 100 handle 0x20 protocol ip flower \\
    ip_proto udp dst_port 3784 action drop
";
        let entries = parse_tc_batch_text(batch).unwrap();
        assert_eq!(entries.len(), 3);
        let handles: Vec<u32> = entries
            .iter()
            .map(|e| match e {
                TcBatchEntry::Filter { filter, .. } => filter.handle,
                _ => panic!("expected filter"),
            })
            .collect();
        assert_eq!(handles, vec![0xa, 0x10, 0x20]);
    }

    #[test]
    fn check_tc_rejects_bad_prefs_missing_ip_proto_missing_vlan_id_and_collisions() {
        let bad_cases = [
            // pref 0 and 65535 rejected
            "filter add dev swp1 ingress chain 100 pref 0 handle 1 protocol ip flower ip_proto tcp dst_port 179 action drop",
            "filter add dev swp1 ingress chain 100 pref 65535 handle 1 protocol ip flower ip_proto tcp dst_port 179 action drop",
            // L4 ports require ip_proto tcp or udp
            "filter add dev swp1 ingress chain 100 pref 100 handle 1 protocol ip flower dst_port 179 action drop",
            "filter add dev swp1 ingress chain 100 pref 100 handle 1 protocol ip flower ip_proto 132 dst_port 179 action drop",
            "filter add dev swp1 ingress chain 100 pref 100 handle 1 protocol ip flower ip_proto icmp src_port 80 action drop",
            // protocol 802.1q requires vlan_id
            "filter add dev swp1 ingress chain 100 pref 100 handle 1 protocol 802.1q flower vlan_ethtype ipv4 ip_proto tcp dst_port 179 action drop",
            // duplicate (dev, chain, pref, handle)
            "filter add dev swp1 ingress chain 100 pref 100 handle a protocol ip flower ip_proto tcp dst_port 179 action drop\n\
             filter add dev swp1 ingress chain 100 pref 100 handle 0xa protocol ip flower ip_proto tcp dst_port 22 action drop",
            // hw_priority() collision on same device (handles 0x1000 and 0x1001 both clamp to 4095)
            "filter add dev swp1 ingress chain 100 pref 100 handle 1000 protocol ip flower ip_proto tcp dst_port 179 action drop\n\
             filter add dev swp1 ingress chain 100 pref 100 handle 1001 protocol ip flower ip_proto tcp dst_port 22 action drop",
        ];
        for bad in bad_cases {
            assert!(
                parse_tc_batch_text(bad).is_err(),
                "expected parse_tc_batch_text to reject: {}",
                bad
            );
        }
    }
}

//! Strongly typed domain primitives enforcing Tomahawk 1 (BCM56960) hardware invariants.
//!
//! All numeric range checks, VLAN namespace partitions, ALPM Combined Mode /0 pivot rules,
//! egress/ECMP ID domains, port roles, IP address classes, and IFP ACL group QSET constraints
//! are encoded in private-constructor newtypes and disjoint algebraic enums so contradictory
//! dataplane states cannot be constructed.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU8};

// ---------------------------------------------------------------------------
// NonEmptyVec
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonEmptyVec<T> {
    first: T,
    rest: Vec<T>,
}

impl<T> NonEmptyVec<T> {
    pub fn new(first: T, rest: Vec<T>) -> Self {
        Self { first, rest }
    }

    pub fn from_vec(mut items: Vec<T>) -> Option<Self> {
        if items.is_empty() {
            return None;
        }
        let first = items.remove(0);
        Some(Self { first, rest: items })
    }

    pub fn first(&self) -> &T {
        &self.first
    }

    pub fn len(&self) -> usize {
        1 + self.rest.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        std::iter::once(&self.first).chain(self.rest.iter())
    }

    pub fn contains(&self, target: &T) -> bool
    where
        T: PartialEq,
    {
        &self.first == target || self.rest.contains(target)
    }

    pub fn to_vec(&self) -> Vec<T>
    where
        T: Clone,
    {
        let mut out = Vec::with_capacity(self.len());
        out.push(self.first.clone());
        out.extend(self.rest.iter().cloned());
        out
    }
}

// ---------------------------------------------------------------------------
// UnicastMac
// ---------------------------------------------------------------------------

/// A validated unicast, non-zero IEEE 802 MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnicastMac([u8; 6]);

impl UnicastMac {
    pub fn try_new(bytes: [u8; 6]) -> Result<Self, &'static str> {
        if bytes == [0; 6] {
            return Err("MAC address cannot be all zeroes");
        }
        if (bytes[0] & 0x01) != 0 {
            return Err("MAC address must be unicast (LSB of octet 0 must be 0)");
        }
        Ok(Self(bytes))
    }

    pub const fn as_bytes(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for UnicastMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

// ---------------------------------------------------------------------------
// Ports & Port Groups
// ---------------------------------------------------------------------------

/// Front-panel Tomahawk 1 logical SDK port (1..=130). Never CPU port 0.
///
/// The inner field is private, so callers cannot bypass range validation:
/// ```compile_fail
/// use std::num::NonZeroU16;
/// use lypy_switchd::types::LogicalPort;
/// let _ = LogicalPort(NonZeroU16::new(1).unwrap());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogicalPort(NonZeroU16);

impl LogicalPort {
    pub const MIN_RAW: u16 = 1;
    pub const MAX_RAW: u16 = 133;

    pub fn try_new(port: i32) -> Result<Self, String> {
        if !(Self::MIN_RAW as i32..=Self::MAX_RAW as i32).contains(&port) {
            return Err(format!(
                "invalid switch logical port {}: expected {}..={}",
                port,
                Self::MIN_RAW,
                Self::MAX_RAW
            ));
        }
        Ok(Self(NonZeroU16::new(port as u16).expect("checked non-zero")))
    }

    pub const fn as_raw(self) -> i32 {
        self.0.get() as i32
    }

    pub const fn as_u16(self) -> u16 {
        self.0.get()
    }

    /// Bijective dedicated internal PVID for this physical port (3601..=3733).
    pub const fn internal_pvid(self) -> PortInternalVid {
        PortInternalVid(3600 + self.0.get())
    }
}

impl fmt::Display for LogicalPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.get())
    }
}

/// Egress VLAN translation port-group identifier (EGR_PORT.VT_PORT_GROUP_ID, non-zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VtPortGroupId(NonZeroU16);

impl VtPortGroupId {
    pub fn try_new(id: u32) -> Result<Self, String> {
        if id == 0 || id > u16::MAX as u32 {
            return Err(format!("invalid VT_PORT_GROUP_ID: {}", id));
        }
        Ok(Self(NonZeroU16::new(id as u16).expect("checked non-zero")))
    }

    pub const fn as_u32(self) -> u32 {
        self.0.get() as u32
    }

    pub const fn as_raw(self) -> i32 {
        self.0.get() as i32
    }
}

/// Either the Tomahawk CPU port (0) or a front-panel LogicalPort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortOrCpu {
    Cpu,
    FrontPanel(LogicalPort),
}

impl PortOrCpu {
    pub const fn as_raw(self) -> i32 {
        match self {
            PortOrCpu::Cpu => 0,
            PortOrCpu::FrontPanel(lp) => lp.as_raw(),
        }
    }
}

// ---------------------------------------------------------------------------
// Disjoint Hardware VLAN Namespaces
// ---------------------------------------------------------------------------

/// Wire 802.1Q VLAN tag (1..=4094). Cannot be passed directly as a routed subinterface RIF VLAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalVid(u16);

impl ExternalVid {
    pub fn try_new(vid: u16) -> Result<Self, String> {
        if !(1..=4094).contains(&vid) {
            return Err(format!("invalid external VLAN ID {}: expected 1..=4094", vid));
        }
        Ok(Self(vid))
    }

    pub const fn as_u16(self) -> u16 {
        self.0
    }
}

/// Bridge-domain VLAN (1..=3599). Disjoint from trap VLAN 3600, port PVIDs 3601..=3730,
/// and subinterface internal VLANs 3731..=4094.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BridgeVid(u16);

impl BridgeVid {
    pub const VLAN_1: Self = Self(1);
    pub const MAX_RAW: u16 = 3599;

    pub fn try_new(vid: u16) -> Result<Self, String> {
        if !(1..=Self::MAX_RAW).contains(&vid) {
            return Err(format!(
                "invalid bridge VLAN ID {}: expected 1..={}",
                vid,
                Self::MAX_RAW
            ));
        }
        Ok(Self(vid))
    }

    pub const fn as_u16(self) -> u16 {
        self.0
    }
}

/// Reserved hardware VLAN 3600 used exclusively by static CPU trap egress objects (100002..100003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrapVid;

impl TrapVid {
    pub const VID: u16 = 3600;

    pub const fn as_u16(self) -> u16 {
        Self::VID
    }
}

/// Per-port dedicated internal PVID (3601..=3733), constructible only via LogicalPort::internal_pvid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortInternalVid(u16);

impl PortInternalVid {
    pub const fn as_u16(self) -> u16 {
        self.0
    }
}

/// Per-subinterface unique internal VLAN (3734..=4094), constructible only via SubifVidAllocator.
///
/// Direct construction is forbidden at compile time:
/// ```compile_fail
/// use lypy_switchd::types::SubifInternalVid;
/// let _ = SubifInternalVid(3734);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubifInternalVid(u16);

impl SubifInternalVid {
    pub const MIN_RAW: u16 = 3734;
    pub const MAX_RAW: u16 = 4094;

    pub const fn as_u16(self) -> u16 {
        self.0
    }
}

/// Injective allocator guaranteeing every active routed VLAN subinterface receives a unique SubifInternalVid.
#[derive(Debug, Clone)]
pub struct SubifVidAllocator {
    next: u16,
    freed: BTreeSet<u16>,
}

impl Default for SubifVidAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl SubifVidAllocator {
    pub const fn new() -> Self {
        Self {
            next: SubifInternalVid::MIN_RAW,
            freed: BTreeSet::new(),
        }
    }

    pub fn alloc(&mut self) -> Result<SubifInternalVid, String> {
        if let Some(vid) = self.freed.pop_first() {
            return Ok(SubifInternalVid(vid));
        }
        if self.next > SubifInternalVid::MAX_RAW {
            return Err("exhausted subinterface internal VLAN pool (3734..=4094)".to_string());
        }
        let vid = SubifInternalVid(self.next);
        self.next += 1;
        Ok(vid)
    }

    pub fn reclaim(&mut self, vid: SubifInternalVid) {
        let raw = vid.as_u16();
        if raw < self.next {
            self.freed.insert(raw);
        }
    }
}

/// Closed set of hardware VLANs valid for an L3 Router Interface (l3_intf_create + vlan_control_vlan_set).
/// ExternalVid and TrapVid are excluded by construction.
///
/// ```compile_fail
/// use lypy_switchd::types::{ExternalVid, RifVlan};
/// let ext = ExternalVid::try_new(20).unwrap();
/// let _: RifVlan = RifVlan::Subinterface(ext);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RifVlan {
    UntaggedPort(PortInternalVid),
    Subinterface(SubifInternalVid),
    BridgeSvi(BridgeVid),
}

impl RifVlan {
    pub const fn as_u16(self) -> u16 {
        match self {
            RifVlan::UntaggedPort(v) => v.as_u16(),
            RifVlan::Subinterface(v) => v.as_u16(),
            RifVlan::BridgeSvi(v) => v.as_u16(),
        }
    }
}

/// Closed set of hardware VLANs that may exist in the ASIC VLAN table (vlan_create / vlan_port_add).
/// Wire ExternalVid tags for routed subinterfaces are excluded by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HwVlan {
    Bridge(BridgeVid),
    Trap(TrapVid),
    PortInternal(PortInternalVid),
    SubifInternal(SubifInternalVid),
}

impl HwVlan {
    pub const fn as_u16(self) -> u16 {
        match self {
            HwVlan::Bridge(v) => v.as_u16(),
            HwVlan::Trap(v) => v.as_u16(),
            HwVlan::PortInternal(v) => v.as_u16(),
            HwVlan::SubifInternal(v) => v.as_u16(),
        }
    }
}

impl From<RifVlan> for HwVlan {
    fn from(v: RifVlan) -> Self {
        match v {
            RifVlan::UntaggedPort(p) => HwVlan::PortInternal(p),
            RifVlan::Subinterface(s) => HwVlan::SubifInternal(s),
            RifVlan::BridgeSvi(b) => HwVlan::Bridge(b),
        }
    }
}

/// Closed set of PVIDs assignable to a front-panel port via port_untagged_vlan_set.
/// TrapVid (3600) and SubifInternalVid (3731..=4094) are unrepresentable as port PVIDs.
///
/// ```compile_fail
/// use lypy_switchd::types::{PortPvid, TrapVid};
/// let _ = PortPvid::Internal(TrapVid);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortPvid {
    Internal(PortInternalVid),
    Bridge(BridgeVid),
}

impl PortPvid {
    pub const fn as_u16(self) -> u16 {
        match self {
            PortPvid::Internal(v) => v.as_u16(),
            PortPvid::Bridge(v) => v.as_u16(),
        }
    }
}

/// Closed set of Linux `tc` ingress (`clsact` + `cls_flower` + `act_vlan`) RX VLAN translation mappings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KnetVlanMapping {
    UntaggedPort(PortInternalVid),
    Subinterface {
        internal: SubifInternalVid,
        external: ExternalVid,
    },
    BridgeUntaggedPvid(BridgeVid),
}

impl KnetVlanMapping {
    pub const fn internal_vid(self) -> u16 {
        match self {
            KnetVlanMapping::UntaggedPort(v) => v.as_u16(),
            KnetVlanMapping::Subinterface { internal, .. } => internal.as_u16(),
            KnetVlanMapping::BridgeUntaggedPvid(v) => v.as_u16(),
        }
    }

    pub const fn external_vid(self) -> u16 {
        match self {
            KnetVlanMapping::UntaggedPort(_) => 0,
            KnetVlanMapping::Subinterface { external, .. } => external.as_u16(),
            KnetVlanMapping::BridgeUntaggedPvid(_) => 0,
        }
    }
}

/// Mutually exclusive L2/L3 egress mode of a switch router interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceEgress {
    Direct(LogicalPort),
    BridgeSvi {
        vid: BridgeVid,
        members: Vec<LogicalPort>,
    },
}

/// Mutually exclusive role of a front-panel physical port on Tomahawk 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortRole {
    Unconfigured {
        internal_pvid: PortInternalVid,
    },
    BridgeMember {
        bridge: String,
        pvid: Option<BridgeVid>,
        vlans: std::collections::BTreeSet<BridgeVid>,
        untagged: std::collections::BTreeSet<BridgeVid>,
    },
    RoutedUntagged {
        internal_pvid: PortInternalVid,
        vrf: SeededVrf,
        rif: RifId,
    },
    RoutedTrunk {
        internal_pvid: PortInternalVid,
        vt_group: VtPortGroupId,
        subifs: std::collections::BTreeMap<ExternalVid, (SubifInternalVid, SeededVrf, RifId)>,
    },
}

// ---------------------------------------------------------------------------
// VRF Identity, Sealed SeededVrf, and ALPM-Safe Prefixes
// ---------------------------------------------------------------------------

/// Non-default private VRF identifier (>= 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrivateVrfId(NonZeroU16);

impl PrivateVrfId {
    pub fn try_new(id: i32) -> Result<Self, String> {
        if id <= 0 || id > u16::MAX as i32 {
            return Err(format!("invalid private VRF ID {}: expected 1..={}", id, u16::MAX));
        }
        Ok(Self(NonZeroU16::new(id as u16).expect("checked > 0")))
    }

    pub const fn as_raw(self) -> i32 {
        self.0.get() as i32
    }
}

/// Complete VRF identity: global default VRF (0) or a private VRF (>= 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VrfId {
    Default,
    Private(PrivateVrfId),
}

impl VrfId {
    pub const fn as_raw(self) -> i32 {
        match self {
            VrfId::Default => 0,
            VrfId::Private(p) => p.as_raw(),
        }
    }

    /// Fallback `/0` ALPM root-pivot trap for this VRF when no dynamic default route is installed.
    /// Matches BCM56960 ALPM default-VRF convention: VRF 0 (`BCM_L3_VRF_DEFAULT`) punts `/0` to `LocalCpu` (100002),
    /// while private VRFs (`1..N`) discard unrouted traffic (`Discard` / 100000).
    pub const fn default_fallback_trap(self) -> StaticTrapId {
        match self {
            VrfId::Default => StaticTrapId::LocalCpu,
            VrfId::Private(_) => StaticTrapId::Discard,
        }
    }
}

/// Sealed capability witness proving a VRF has been initialised in the Tomahawk 1 ALPM trie
/// (with `/0` root pivots for both IPv4 and IPv6 plus `fe80::/64` and `ff00::/8` CPU traps).
///
/// External callers cannot forge a `SeededVrf` without going through `VrfRegistry`:
/// ```compile_fail
/// use lypy_switchd::types::{SeededVrf, VrfId};
/// let _ = SeededVrf(VrfId::Default);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeededVrf(VrfId);

impl SeededVrf {
    /// Mints a SeededVrf witness. Only called immediately after seeding ALPM root pivots
    /// and link-local/multicast traps via DataplaneBackend.
    pub(crate) const fn mint_after_alpm_seed(vrf: VrfId) -> Self {
        Self(vrf)
    }

    pub const fn id(self) -> VrfId {
        self.0
    }

    pub const fn as_raw(self) -> i32 {
        self.0.as_raw()
    }

    pub const fn default_fallback_trap(self) -> StaticTrapId {
        self.0.default_fallback_trap()
    }
}

/// Default prefix (/0) for IPv4 or IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DefaultPrefix {
    V4,
    V6,
}

impl DefaultPrefix {
    pub const fn into_route_prefix(self) -> RoutePrefix {
        match self {
            DefaultPrefix::V4 => RoutePrefix::DefaultV4,
            DefaultPrefix::V6 => RoutePrefix::DefaultV6,
        }
    }
}

/// A validated non-default prefix (prefix_len >= 1), with host bits masked canonically to zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpecificPrefix {
    V4 { addr: Ipv4Addr, prefix_len: NonZeroU8 },
    V6 { addr: Ipv6Addr, prefix_len: NonZeroU8 },
}

impl SpecificPrefix {
    pub fn try_v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, String> {
        if !(1..=32).contains(&prefix_len) {
            return Err(format!("invalid specific IPv4 prefix length: {}", prefix_len));
        }
        let mask = if prefix_len == 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - prefix_len)
        };
        Ok(Self::V4 {
            addr: Ipv4Addr::from(u32::from(addr) & mask),
            prefix_len: NonZeroU8::new(prefix_len).expect("checked >= 1"),
        })
    }

    pub fn try_v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, String> {
        if !(1..=128).contains(&prefix_len) {
            return Err(format!("invalid specific IPv6 prefix length: {}", prefix_len));
        }
        let mask = if prefix_len == 128 {
            u128::MAX
        } else {
            u128::MAX << (128 - prefix_len)
        };
        Ok(Self::V6 {
            addr: Ipv6Addr::from(u128::from(addr) & mask),
            prefix_len: NonZeroU8::new(prefix_len).expect("checked >= 1"),
        })
    }

    pub fn host_v4(addr: Ipv4Addr) -> Self {
        Self::V4 {
            addr,
            prefix_len: NonZeroU8::new(32).expect("32 != 0"),
        }
    }

    pub fn host_v6(addr: Ipv6Addr) -> Self {
        Self::V6 {
            addr,
            prefix_len: NonZeroU8::new(128).expect("128 != 0"),
        }
    }

    pub const fn is_v6(self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    pub const fn prefix_len(self) -> u8 {
        match self {
            Self::V4 { prefix_len, .. } | Self::V6 { prefix_len, .. } => prefix_len.get(),
        }
    }

    pub const fn addr(self) -> IpAddr {
        match self {
            Self::V4 { addr, .. } => IpAddr::V4(addr),
            Self::V6 { addr, .. } => IpAddr::V6(addr),
        }
    }
}

/// Canonical, family-consistent IP route prefix (0.0.0.0/0, ::/0, or a SpecificPrefix).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoutePrefix {
    DefaultV4,
    DefaultV6,
    Specific(SpecificPrefix),
}

impl RoutePrefix {
    pub fn try_new(addr: IpAddr, prefix_len: u8) -> Result<Self, String> {
        match (addr, prefix_len) {
            (IpAddr::V4(_), 0) => Ok(Self::DefaultV4),
            (IpAddr::V6(_), 0) => Ok(Self::DefaultV6),
            (IpAddr::V4(v4), len) => Ok(Self::Specific(SpecificPrefix::try_v4(v4, len)?)),
            (IpAddr::V6(v6), len) => Ok(Self::Specific(SpecificPrefix::try_v6(v6, len)?)),
        }
    }

    pub fn from_netlink(family_v6: bool, dst: Option<IpAddr>, prefix_len: u8) -> Result<Self, String> {
        if prefix_len == 0 {
            if let Some(ip) = dst
                && ip.is_ipv6() != family_v6
            {
                return Err(format!("route family mismatch: family_v6={} dst={}", family_v6, ip));
            }
            return Ok(if family_v6 { Self::DefaultV6 } else { Self::DefaultV4 });
        }
        let ip = dst.ok_or_else(|| format!("non-zero prefix_len {} missing RTA_DST", prefix_len))?;
        if ip.is_ipv6() != family_v6 {
            return Err(format!("route family mismatch: family_v6={} dst={}", family_v6, ip));
        }
        Self::try_new(ip, prefix_len)
    }

    pub const fn is_v6(self) -> bool {
        match self {
            Self::DefaultV4 => false,
            Self::DefaultV6 => true,
            Self::Specific(s) => s.is_v6(),
        }
    }

    pub const fn prefix_len(self) -> u8 {
        match self {
            Self::DefaultV4 | Self::DefaultV6 => 0,
            Self::Specific(s) => s.prefix_len(),
        }
    }

    pub const fn addr(self) -> IpAddr {
        match self {
            Self::DefaultV4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Self::DefaultV6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            Self::Specific(s) => s.addr(),
        }
    }

    pub const fn is_default(self) -> bool {
        matches!(self, Self::DefaultV4 | Self::DefaultV6)
    }
}

/// Route key legally removable via `bcm_l3_route_delete`.
/// Under Tomahawk 1 ALPM Combined Mode (`l3_alpm_enable=2`, `alpm_util_def_check`), every VRF
/// (`VrfId::Default` and `VrfId::Private`) requires a permanent `/0` root pivot while specific
/// prefixes exist, so a `/0` prefix cannot be represented as a `DeletableRoute` in any VRF.
///
/// Deleting any `/0` root pivot is unrepresentable at compile time:
/// ```compile_fail
/// use lypy_switchd::types::{DefaultPrefix, DeletableRoute, VrfId};
/// let _ = DeletableRoute { vrf: VrfId::Default, prefix: DefaultPrefix::V4 };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeletableRoute {
    pub vrf: VrfId,
    pub prefix: SpecificPrefix,
}

impl DeletableRoute {
    pub const fn vrf_raw(self) -> i32 {
        self.vrf.as_raw()
    }

    pub const fn prefix(self) -> RoutePrefix {
        RoutePrefix::Specific(self.prefix)
    }
}

/// Total classification of any `RTM_DELROUTE` withdrawal under Tomahawk 1 ALPM Combined Mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteWithdrawal {
    Delete(DeletableRoute),
    ReplaceWithFallback {
        vrf: SeededVrf,
        default_prefix: DefaultPrefix,
        fallback: StaticTrapId,
    },
}

impl RouteWithdrawal {
    pub const fn classify(vrf: SeededVrf, prefix: RoutePrefix) -> Self {
        let fallback = vrf.default_fallback_trap();
        match prefix {
            RoutePrefix::DefaultV4 => Self::ReplaceWithFallback {
                vrf,
                default_prefix: DefaultPrefix::V4,
                fallback,
            },
            RoutePrefix::DefaultV6 => Self::ReplaceWithFallback {
                vrf,
                default_prefix: DefaultPrefix::V6,
                fallback,
            },
            RoutePrefix::Specific(sp) => Self::Delete(DeletableRoute {
                vrf: vrf.id(),
                prefix: sp,
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// RIF, Egress, ECMP, and Route/Host Targets
// ---------------------------------------------------------------------------

/// Valid Tomahawk 1 L3 Router Interface ID (`1..=4095`) under `bcmSwitchL3IngressInterfaceMapSet=1`.
/// On BCM56960 (`soc_feature_l3_iif_zero_invalid`), `l3a_intf_id = 0` is rejected with `BCM_E_PARAM`
/// (`src/bcm/esw/firebolt/l3.c:9523-9534`).
///
/// External callers cannot forge `RifId(0)` directly:
/// ```compile_fail
/// use lypy_switchd::types::RifId;
/// let _ = RifId(0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RifId(i32);

impl RifId {
    pub fn try_new(id: i32) -> Result<Self, String> {
        if !(1..=4095).contains(&id) {
            return Err(format!("invalid RIF ID {}: must be in 1..=4095 (IIF 0 invalid on TH1)", id));
        }
        Ok(Self(id))
    }

    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

/// The four reserved Tomahawk 1 static egress trap IDs (100000..=100003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StaticTrapId {
    Discard,
    Broadcast,
    LocalCpu,
    SubnetArp,
}

impl StaticTrapId {
    pub const fn as_raw(self) -> i32 {
        match self {
            StaticTrapId::Discard => 100_000,
            StaticTrapId::Broadcast => 100_001,
            StaticTrapId::LocalCpu => 100_002,
            StaticTrapId::SubnetArp => 100_003,
        }
    }
}

/// Dynamic L3 adjacency egress ID (100_004..=199_999). Disjoint from static traps and ECMP IDs.
///
/// Direct construction with a static trap ID fails to compile:
/// ```compile_fail
/// use lypy_switchd::types::DynamicEgressId;
/// let _ = DynamicEgressId(100_000);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DynamicEgressId(i32);

impl DynamicEgressId {
    pub const MIN_RAW: i32 = 100_004;
    pub const MAX_RAW: i32 = 199_999;

    pub fn try_new(id: i32) -> Result<Self, String> {
        if !(Self::MIN_RAW..=Self::MAX_RAW).contains(&id) {
            return Err(format!(
                "invalid dynamic egress ID {}: expected {}..={}",
                id,
                Self::MIN_RAW,
                Self::MAX_RAW
            ));
        }
        Ok(Self(id))
    }

    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

/// Allocator for DynamicEgressId with free-list reclamation.
#[derive(Debug, Clone)]
pub struct DynamicEgressAllocator {
    next: i32,
    free_list: BTreeSet<i32>,
}

impl Default for DynamicEgressAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamicEgressAllocator {
    pub const fn new() -> Self {
        Self {
            next: DynamicEgressId::MIN_RAW,
            free_list: BTreeSet::new(),
        }
    }

    pub fn alloc(&mut self) -> Result<DynamicEgressId, String> {
        if let Some(raw) = self.free_list.pop_first() {
            return DynamicEgressId::try_new(raw);
        }
        let id = DynamicEgressId::try_new(self.next)?;
        self.next += 1;
        Ok(id)
    }

    pub fn free(&mut self, id: DynamicEgressId) {
        let raw = id.as_raw();
        if raw < self.next {
            self.free_list.insert(raw);
        }
    }
}

/// ECMP group identifier (200_000..=204_095). Disjoint from static traps and dynamic egress IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EcmpGroupId(i32);

impl EcmpGroupId {
    pub const MIN_RAW: i32 = 200_000;
    /// Trident 3 X7 RIOT underlay ECMP groups start after split_idx (2048) +
    /// EGR_VPLAG_GROUP (256) = 202_304, with double-wide L3_ECMP_COUNT slots (step = 2).
    pub const UNDERLAY_MIN_RAW: i32 = Self::MIN_RAW + 2048 + 256;
    pub const MAX_RAW: i32 = 204_095;

    pub fn try_new(id: i32) -> Result<Self, String> {
        if !(Self::MIN_RAW..=Self::MAX_RAW).contains(&id) {
            return Err(format!(
                "invalid ECMP group ID {}: expected {}..={}",
                id,
                Self::MIN_RAW,
                Self::MAX_RAW
            ));
        }
        Ok(Self(id))
    }

    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

/// Allocator for EcmpGroupId with free-list reclamation.
#[derive(Debug, Clone)]
pub struct EcmpGroupAllocator {
    next: i32,
    step: i32,
    free_list: BTreeSet<i32>,
}

impl Default for EcmpGroupAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl EcmpGroupAllocator {
    pub const fn new() -> Self {
        Self {
            next: EcmpGroupId::MIN_RAW,
            step: 1,
            free_list: BTreeSet::new(),
        }
    }

    pub fn configure(&mut self, start: i32, step: i32) -> Result<(), String> {
        if step <= 0 {
            return Err(format!("invalid ECMP group step {}: expected > 0", step));
        }
        EcmpGroupId::try_new(start)?;
        if step > 1 {
            EcmpGroupId::try_new(start + step - 1)?;
        }
        self.next = start;
        self.step = step;
        self.free_list.clear();
        Ok(())
    }

    pub fn set_next(&mut self, next: i32) -> Result<(), String> {
        self.configure(next, self.step)
    }

    pub const fn next_raw(&self) -> i32 {
        self.next
    }

    pub const fn step(&self) -> i32 {
        self.step
    }

    pub fn alloc(&mut self) -> Result<EcmpGroupId, String> {
        if let Some(raw) = self.free_list.pop_first() {
            let id = EcmpGroupId::try_new(raw)?;
            if self.step > 1 {
                EcmpGroupId::try_new(raw + self.step - 1)?;
            }
            return Ok(id);
        }
        let id = EcmpGroupId::try_new(self.next)?;
        if self.step > 1 {
            EcmpGroupId::try_new(self.next + self.step - 1)?;
        }
        self.next += self.step;
        Ok(id)
    }

    pub fn free(&mut self, id: EcmpGroupId) {
        let raw = id.as_raw();
        if raw < self.next {
            self.free_list.insert(raw);
        }
    }
}

/// Validated ECMP path list guaranteeing at least two distinct DynamicEgressId members.
///
/// Passing static trap IDs into an ECMP group fails to compile:
/// ```compile_fail
/// use lypy_switchd::types::{EcmpPaths, StaticTrapId};
/// let _ = EcmpPaths::try_new(vec![StaticTrapId::LocalCpu, StaticTrapId::SubnetArp]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EcmpPaths {
    members: Vec<DynamicEgressId>,
}

impl EcmpPaths {
    pub fn try_new(mut ids: Vec<DynamicEgressId>) -> Result<Self, String> {
        ids.sort();
        ids.dedup();
        if ids.len() < 2 {
            return Err(format!(
                "ECMP group requires at least 2 distinct dynamic egress IDs, got {}",
                ids.len()
            ));
        }
        Ok(Self { members: ids })
    }

    pub fn as_slice(&self) -> &[DynamicEgressId] {
        &self.members
    }

    pub fn to_raw_vec(&self) -> Vec<i32> {
        self.members.iter().map(|id| id.as_raw()).collect()
    }
}

/// Closed set of egress objects legal to pass to bcm_l3_egress_create.
/// SDK-preallocated 100_000 (Discard) and 100_001 (Broadcast) are unrepresentable here.
///
/// ```compile_fail
/// use lypy_switchd::types::{CreatableEgress, StaticTrapId};
/// let _ = CreatableEgress::Discard(StaticTrapId::Discard);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreatableEgress {
    LocalCpuTrap,
    SubnetArpTrap,
    Dynamic {
        id: DynamicEgressId,
        replace: bool,
        rif: RifId,
        port: LogicalPort,
        vlan: RifVlan,
        mac: UnicastMac,
        class_id: i32,
    },
}

impl CreatableEgress {
    pub const fn raw_id(&self) -> i32 {
        match self {
            CreatableEgress::LocalCpuTrap => StaticTrapId::LocalCpu.as_raw(),
            CreatableEgress::SubnetArpTrap => StaticTrapId::SubnetArp.as_raw(),
            CreatableEgress::Dynamic { id, .. } => id.as_raw(),
        }
    }
}

/// Closed, contradiction-free forwarding target for an ALPM route entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteTarget {
    Trap(StaticTrapId),
    Nexthop(DynamicEgressId),
    Ecmp(EcmpGroupId),
}

impl RouteTarget {
    pub const fn raw_id(self) -> i32 {
        match self {
            RouteTarget::Trap(t) => t.as_raw(),
            RouteTarget::Nexthop(n) => n.as_raw(),
            RouteTarget::Ecmp(e) => e.as_raw(),
        }
    }

    pub const fn is_multipath(self) -> bool {
        matches!(self, RouteTarget::Ecmp(_))
    }
}

/// Closed forwarding target for a hardware L3_ENTRY host entry (l3_host_add).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostTarget {
    LocalCpuTrap,
    Nexthop(DynamicEgressId),
}

impl HostTarget {
    pub const fn raw_id(self) -> i32 {
        match self {
            HostTarget::LocalCpuTrap => StaticTrapId::LocalCpu.as_raw(),
            HostTarget::Nexthop(n) => n.as_raw(),
        }
    }

    pub const fn copy_to_cpu(self) -> bool {
        matches!(self, HostTarget::LocalCpuTrap)
    }
}

// ---------------------------------------------------------------------------
// IP Address Classification
// ---------------------------------------------------------------------------

/// Exhaustive classification of IP addresses so link-local IPv6 (fe80::/10) can never be
/// silently conflated with loopback or non-routable IPv4 addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClass {
    Loopback,
    Multicast,
    V4LinkLocal,
    V6LinkLocal,
    GlobalUnicast,
}

pub fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                IpClass::Loopback
            } else if v4.is_multicast() {
                IpClass::Multicast
            } else if v4.is_link_local() {
                IpClass::V4LinkLocal
            } else {
                IpClass::GlobalUnicast
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                IpClass::Loopback
            } else if v6.is_multicast() {
                IpClass::Multicast
            } else if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                IpClass::V6LinkLocal
            } else {
                IpClass::GlobalUnicast
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Typed Netlink Route Actions & Nexthop Objects
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NexthopId(NonZeroU32);

impl NexthopId {
    pub fn try_new(id: u32) -> Result<Self, String> {
        NonZeroU32::new(id)
            .map(Self)
            .ok_or_else(|| "nexthop object ID cannot be 0".to_string())
    }

    pub const fn as_u32(self) -> u32 {
        self.0.get()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipathBranch {
    pub dev: String,
    pub gateway: Option<IpAddr>,
    pub weight: u16,
    pub dead_or_linkdown: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NexthopGroupMember {
    pub id: NexthopId,
    pub weight: u16,
}

/// Disjoint specification of a Linux RTM_NEWNEXTHOP object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NexthopSpec {
    Blackhole,
    Single {
        dev: String,
        gateway: Option<IpAddr>,
        dead_or_linkdown: bool,
    },
    Group(NonEmptyVec<NexthopGroupMember>),
}

/// Disjoint forwarding action parsed from a Linux RTM_NEWROUTE / JSON route record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction {
    Blackhole,
    Unreachable,
    Prohibit,
    Local,
    Broadcast,
    Anycast,
    Connected { dev: String },
    ViaGateway { dev: String, gateway: IpAddr },
    Multipath(NonEmptyVec<MultipathBranch>),
    NexthopRef(NexthopId),
}

// ---------------------------------------------------------------------------
// Typed Field Processor ACL Rules (QSET-safe by construction)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FieldIpType {
    Ipv4Any,
    Ipv6,
    NonIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum L4PortMatch {
    Exact(u16),
    Range { min: u16, max: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FieldGroupId {
    Ipv4Sec = 2,
    Ipv6Sec = 3,
    ControlPlane = 4,
    L2Ebtables = 5,
    EgressCpuCopp = 6,
}

impl FieldGroupId {
    pub const fn as_raw(self) -> i32 {
        self as i32
    }

    pub const fn priority(self) -> i32 {
        match self {
            FieldGroupId::Ipv4Sec => 103,
            FieldGroupId::Ipv6Sec => 102,
            FieldGroupId::ControlPlane => 101,
            FieldGroupId::L2Ebtables => 100,
            FieldGroupId::EgressCpuCopp => 99,
        }
    }

    pub const ALL: [FieldGroupId; 5] = [
        FieldGroupId::Ipv4Sec,
        FieldGroupId::Ipv6Sec,
        FieldGroupId::ControlPlane,
        FieldGroupId::L2Ebtables,
        FieldGroupId::EgressCpuCopp,
    ];
}

/// Validated IFP CoPP policer parameters (non-zero rate and burst in packets/sec).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PolicerSpec {
    rate_pps: NonZeroU32,
    burst_pps: NonZeroU32,
}

impl PolicerSpec {
    pub fn new(rate_pps: u32, burst_pps: Option<u32>) -> Option<Self> {
        let rate = NonZeroU32::new(rate_pps)?;
        let burst = burst_pps.and_then(NonZeroU32::new).unwrap_or(rate);
        Some(Self {
            rate_pps: rate,
            burst_pps: burst,
        })
    }

    pub const fn rate_pps(&self) -> NonZeroU32 {
        self.rate_pps
    }

    pub const fn burst_pps(&self) -> NonZeroU32 {
        self.burst_pps
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FieldActionKind {
    Drop,
    CopyToCpu,
    SetClass(u32),
    Police {
        policer: PolicerSpec,
        class_id: Option<u32>,
    },
    Accept,
}

/// Per-group Field Processor rule whose variants expose only qualifiers supported by that group's Tomahawk 1 QSET.
///
/// Attempting to supply an IPv4 qualifier on an IPv6 security group fails to compile:
/// ```compile_fail
/// use std::net::Ipv4Addr;
/// use lypy_switchd::types::{FieldActionKind, FieldRule};
/// let _ = FieldRule::Ipv6Sec {
///     in_port: None,
///     cpu_dest_only: false,
///     src_ip: Some((Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED)),
///     dst_ip6: None,
///     ip_proto: None,
///     l4_src_port: None,
///     l4_dst_port: None,
///     icmp_type_code: None,
///     action: FieldActionKind::Drop,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FieldRule {
    Ipv4Sec {
        in_port: Option<LogicalPort>,
        forwarding_vlan: Option<u16>,
        cpu_dest_only: bool,
        src_ip: Option<(Ipv4Addr, Ipv4Addr)>,
        dst_ip: Option<(Ipv4Addr, Ipv4Addr)>,
        ip_proto: Option<u8>,
        l4_src_port: Option<L4PortMatch>,
        l4_dst_port: Option<L4PortMatch>,
        icmp_type_code: Option<(u16, u16)>,
        action: FieldActionKind,
    },
    Ipv6Sec {
        in_port: Option<LogicalPort>,
        forwarding_vlan: Option<u16>,
        cpu_dest_only: bool,
        src_ip6: Option<(Ipv6Addr, Ipv6Addr)>,
        dst_ip6: Option<(Ipv6Addr, Ipv6Addr)>,
        ip_proto: Option<u8>,
        l4_src_port: Option<L4PortMatch>,
        l4_dst_port: Option<L4PortMatch>,
        icmp_type_code: Option<(u16, u16)>,
        action: FieldActionKind,
    },
    ControlPlane {
        in_port: Option<LogicalPort>,
        ip_type: Option<FieldIpType>,
        cpu_dest_only: bool,
        dst_class_l3: Option<(u32, u32)>,
        my_station_hit: Option<bool>,
        dst_ip: Option<(Ipv4Addr, Ipv4Addr)>,
        ip_proto: Option<u8>,
        l4_src_port: Option<L4PortMatch>,
        l4_dst_port: Option<L4PortMatch>,
        icmp_type_code: Option<(u16, u16)>,
        action: FieldActionKind,
    },
    L2Ebtables {
        in_port: Option<LogicalPort>,
        ip_type: Option<FieldIpType>,
        cpu_dest_only: bool,
        my_station_hit: Option<bool>,
        ether_type: Option<u16>,
        dst_mac: Option<([u8; 6], [u8; 6])>,
        action: FieldActionKind,
    },
    EgressCpuCopp {
        cpu_queue: Option<u8>,
        action: FieldActionKind,
    },
}

impl FieldRule {
    pub const fn group_id(&self) -> FieldGroupId {
        match self {
            FieldRule::Ipv4Sec { .. } => FieldGroupId::Ipv4Sec,
            FieldRule::Ipv6Sec { .. } => FieldGroupId::Ipv6Sec,
            FieldRule::ControlPlane { .. } => FieldGroupId::ControlPlane,
            FieldRule::L2Ebtables { .. } => FieldGroupId::L2Ebtables,
            FieldRule::EgressCpuCopp { .. } => FieldGroupId::EgressCpuCopp,
        }
    }

    pub fn action(&self) -> &FieldActionKind {
        match self {
            FieldRule::Ipv4Sec { action, .. }
            | FieldRule::Ipv6Sec { action, .. }
            | FieldRule::ControlPlane { action, .. }
            | FieldRule::L2Ebtables { action, .. }
            | FieldRule::EgressCpuCopp { action, .. } => action,
        }
    }

    pub const fn ip_type(&self) -> Option<FieldIpType> {
        match self {
            FieldRule::Ipv4Sec { .. } => Some(FieldIpType::Ipv4Any),
            FieldRule::Ipv6Sec { .. } => Some(FieldIpType::Ipv6),
            FieldRule::ControlPlane { ip_type, .. }
            | FieldRule::L2Ebtables { ip_type, .. } => *ip_type,
            FieldRule::EgressCpuCopp { .. } => None,
        }
    }

    pub const fn is_cpu_scoped(&self) -> bool {
        match self {
            FieldRule::EgressCpuCopp { .. } => true,
            FieldRule::Ipv4Sec { cpu_dest_only, .. }
            | FieldRule::Ipv6Sec { cpu_dest_only, .. }
            | FieldRule::ControlPlane { cpu_dest_only, .. }
            | FieldRule::L2Ebtables { cpu_dest_only, .. } => *cpu_dest_only,
        }
    }
}

/// Hardware-offloadable stateless ingress tc flower wire ACL chain.
pub const TC_ACL_CHAIN: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TcFlowerProto {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TcFlowerAction {
    Pass,
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TcFlowerFilter {
    pub ifindex: i32,
    pub chain: u32,
    pub pref: u16,
    pub handle: u32,
    pub proto: TcFlowerProto,
    pub vlan_id: Option<u16>,
    pub src_ip4: Option<(Ipv4Addr, Ipv4Addr)>,
    pub dst_ip4: Option<(Ipv4Addr, Ipv4Addr)>,
    pub src_ip6: Option<(Ipv6Addr, Ipv6Addr)>,
    pub dst_ip6: Option<(Ipv6Addr, Ipv6Addr)>,
    pub ip_proto: Option<u8>,
    pub l4_src_port: Option<L4PortMatch>,
    pub l4_dst_port: Option<L4PortMatch>,
    pub icmp_type_code: Option<(u16, u16)>,
    pub action: TcFlowerAction,
    pub unsupported_attrs: Vec<String>,
}

impl TcFlowerFilter {
    /// Strictly positive IFP priority preserving Linux `(pref, handle)` ordering
    /// (lower `pref` wins, then lower `handle` wins). Uses 12 handle bits (`0..=4095`)
    /// so `handle 1` and `handle 257` never collide, and stays strictly `>= 1` even at
    /// `pref = 65535` (never colliding with OpenBCM negative priority sentinels).
    pub const fn hw_priority(&self) -> i32 {
        let h = if self.handle > 4095 { 4095 } else { self.handle as i32 };
        ((65_535i32 - self.pref as i32) << 12) + (4095 - h) + 1
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        parts.push(match self.proto {
            TcFlowerProto::Ipv4 => "ip".to_string(),
            TcFlowerProto::Ipv6 => "ipv6".to_string(),
        });
        if let Some(vid) = self.vlan_id {
            parts.push(format!("vlan_id={}", vid));
        }
        if let Some((ip, mask)) = self.src_ip4 {
            parts.push(format!("src={}/{}", ip, u32::from(mask).count_ones()));
        }
        if let Some((ip, mask)) = self.dst_ip4 {
            parts.push(format!("dst={}/{}", ip, u32::from(mask).count_ones()));
        }
        if let Some((ip, mask)) = self.src_ip6 {
            let bits: u32 = mask.octets().iter().map(|b| b.count_ones()).sum();
            parts.push(format!("src={}/{}", ip, bits));
        }
        if let Some((ip, mask)) = self.dst_ip6 {
            let bits: u32 = mask.octets().iter().map(|b| b.count_ones()).sum();
            parts.push(format!("dst={}/{}", ip, bits));
        }
        if let Some(p) = self.ip_proto {
            let pname = match p {
                1 => "icmp".to_string(),
                6 => "tcp".to_string(),
                17 => "udp".to_string(),
                58 => "icmpv6".to_string(),
                other => other.to_string(),
            };
            parts.push(format!("proto={}", pname));
        }
        if let Some(sp) = self.l4_src_port {
            match sp {
                L4PortMatch::Exact(v) => parts.push(format!("sport={}", v)),
                L4PortMatch::Range { min, max } => parts.push(format!("sport={}-{}", min, max)),
            }
        }
        if let Some(dp) = self.l4_dst_port {
            match dp {
                L4PortMatch::Exact(v) => parts.push(format!("dport={}", v)),
                L4PortMatch::Range { min, max } => parts.push(format!("dport={}-{}", min, max)),
            }
        }
        if let Some((data, mask)) = self.icmp_type_code {
            let ty = data >> 8;
            let code = data & 0xff;
            if (mask & 0xff) != 0 {
                parts.push(format!("icmp={}/{}", ty, code));
            } else {
                parts.push(format!("icmp_type={}", ty));
            }
        }
        parts.join(" ")
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlan_namespaces_are_strictly_disjoint() {
        assert!(BridgeVid::try_new(0).is_err());
        assert!(BridgeVid::try_new(1).is_ok());
        assert!(BridgeVid::try_new(3599).is_ok());
        assert!(BridgeVid::try_new(3600).is_err());
        assert!(BridgeVid::try_new(3601).is_err());

        let lp1 = LogicalPort::try_new(1).unwrap();
        let lp133 = LogicalPort::try_new(133).unwrap();
        assert_eq!(lp1.internal_pvid().as_u16(), 3601);
        assert_eq!(lp133.internal_pvid().as_u16(), 3733);
        assert!(LogicalPort::try_new(0).is_err());
        assert!(LogicalPort::try_new(134).is_err());

        let mut alloc = SubifVidAllocator::new();
        let s1 = alloc.alloc().unwrap();
        let s2 = alloc.alloc().unwrap();
        assert_eq!(s1.as_u16(), 3734);
        assert_eq!(s2.as_u16(), 3735);
        assert_eq!(TrapVid.as_u16(), 3600);
    }

    #[test]
    fn alpm_withdrawal_never_deletes_any_default_prefix() {
        let default_vrf = SeededVrf::mint_after_alpm_seed(VrfId::Default);
        let priv_vrf = SeededVrf::mint_after_alpm_seed(VrfId::Private(PrivateVrfId::try_new(2).unwrap()));

        assert!(matches!(
            RouteWithdrawal::classify(default_vrf, RoutePrefix::DefaultV4),
            RouteWithdrawal::ReplaceWithFallback {
                default_prefix: DefaultPrefix::V4,
                fallback: StaticTrapId::LocalCpu,
                ..
            }
        ));
        assert!(matches!(
            RouteWithdrawal::classify(default_vrf, RoutePrefix::DefaultV6),
            RouteWithdrawal::ReplaceWithFallback {
                default_prefix: DefaultPrefix::V6,
                fallback: StaticTrapId::LocalCpu,
                ..
            }
        ));
        assert!(matches!(
            RouteWithdrawal::classify(priv_vrf, RoutePrefix::DefaultV4),
            RouteWithdrawal::ReplaceWithFallback {
                default_prefix: DefaultPrefix::V4,
                fallback: StaticTrapId::Discard,
                ..
            }
        ));
        assert!(matches!(
            RouteWithdrawal::classify(priv_vrf, RoutePrefix::DefaultV6),
            RouteWithdrawal::ReplaceWithFallback {
                default_prefix: DefaultPrefix::V6,
                fallback: StaticTrapId::Discard,
                ..
            }
        ));

        let spec = RoutePrefix::try_new(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 99)), 24).unwrap();
        assert_eq!(spec.addr(), IpAddr::V4(Ipv4Addr::new(10, 1, 2, 0)));
        assert!(matches!(
            RouteWithdrawal::classify(default_vrf, spec),
            RouteWithdrawal::Delete(DeletableRoute { vrf: VrfId::Default, .. })
        ));
        assert!(matches!(
            RouteWithdrawal::classify(priv_vrf, spec),
            RouteWithdrawal::Delete(DeletableRoute { vrf: VrfId::Private(_), .. })
        ));
    }

    #[test]
    fn unicast_mac_and_ecmp_paths_reject_invalid_values() {
        assert!(UnicastMac::try_new([0; 6]).is_err());
        assert!(UnicastMac::try_new([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]).is_err());
        assert!(UnicastMac::try_new([0xff; 6]).is_err());
        assert!(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x57]).is_ok());

        let e1 = DynamicEgressId::try_new(100_004).unwrap();
        let e2 = DynamicEgressId::try_new(100_005).unwrap();
        assert!(DynamicEgressId::try_new(100_000).is_err());
        assert!(DynamicEgressId::try_new(200_000).is_err());
        assert!(EcmpPaths::try_new(vec![]).is_err());
        assert!(EcmpPaths::try_new(vec![e1]).is_err());
        assert!(EcmpPaths::try_new(vec![e1, e1]).is_err());
        assert_eq!(EcmpPaths::try_new(vec![e2, e1, e2]).unwrap().as_slice(), &[e1, e2]);
    }

    #[test]
    fn ip_class_distinguishes_fe80_from_loopback_and_v4_link_local() {
        assert_eq!(classify_ip("127.0.0.1".parse().unwrap()), IpClass::Loopback);
        assert_eq!(classify_ip("169.254.0.1".parse().unwrap()), IpClass::V4LinkLocal);
        assert_eq!(classify_ip("fe80::1".parse().unwrap()), IpClass::V6LinkLocal);
        assert_eq!(classify_ip("ff02::1".parse().unwrap()), IpClass::Multicast);
        assert_eq!(classify_ip("2001:db8::1".parse().unwrap()), IpClass::GlobalUnicast);
    }

    #[test]
    fn knet_vlan_mapping_bridge_untagged_pvid_pops_tag() {
        let mapping = KnetVlanMapping::BridgeUntaggedPvid(BridgeVid::try_new(1122).unwrap());
        assert_eq!(mapping.internal_vid(), 1122);
        assert_eq!(mapping.external_vid(), 0);
    }

    #[test]
    fn policer_spec_enforces_nonzero_rate_and_burst_defaults() {
        assert!(PolicerSpec::new(0, None).is_none());
        assert!(PolicerSpec::new(0, Some(100)).is_none());

        let p_default = PolicerSpec::new(250, None).unwrap();
        assert_eq!(p_default.rate_pps().get(), 250);
        assert_eq!(p_default.burst_pps().get(), 250);

        let p_zero_burst = PolicerSpec::new(250, Some(0)).unwrap();
        assert_eq!(p_zero_burst.rate_pps().get(), 250);
        assert_eq!(p_zero_burst.burst_pps().get(), 250);

        let p_custom = PolicerSpec::new(400, Some(100)).unwrap();
        assert_eq!(p_custom.rate_pps().get(), 400);
        assert_eq!(p_custom.burst_pps().get(), 100);
    }

    #[test]
    fn subif_vid_allocator_reuses_reclaimed_ids_in_order() {
        let mut alloc = SubifVidAllocator::new();
        let v1 = alloc.alloc().unwrap();
        let v2 = alloc.alloc().unwrap();
        let v3 = alloc.alloc().unwrap();
        assert_eq!((v1.as_u16(), v2.as_u16(), v3.as_u16()), (3734, 3735, 3736));

        alloc.reclaim(v2);
        alloc.reclaim(v1);
        assert_eq!(alloc.alloc().unwrap().as_u16(), 3734);
        assert_eq!(alloc.alloc().unwrap().as_u16(), 3735);
        assert_eq!(alloc.alloc().unwrap().as_u16(), 3737);
    }

    #[test]
    fn ecmp_group_id_allows_underlay_range_and_rejects_above_max() {
        assert!(EcmpGroupId::try_new(EcmpGroupId::MIN_RAW).is_ok());
        assert_eq!(EcmpGroupId::UNDERLAY_MIN_RAW, 202_304);
        assert!(EcmpGroupId::try_new(EcmpGroupId::UNDERLAY_MIN_RAW).is_ok());
        assert!(EcmpGroupId::try_new(EcmpGroupId::MAX_RAW).is_ok());
        assert!(EcmpGroupId::try_new(EcmpGroupId::MAX_RAW + 1).is_err());

        // Single-wide step = 1 from 200_000
        let mut alloc_ix1 = EcmpGroupAllocator::new();
        assert_eq!(alloc_ix1.next_raw(), 200_000);
        assert_eq!(alloc_ix1.step(), 1);
        assert_eq!(alloc_ix1.alloc().unwrap().as_raw(), 200_000);
        assert_eq!(alloc_ix1.alloc().unwrap().as_raw(), 200_001);
        assert_eq!(alloc_ix1.alloc().unwrap().as_raw(), 200_002);

        // Double-wide RIOT step = 2 from 202_304 (split_idx 2048 + EGR_VPLAG_GROUP 256)
        let mut alloc_ix7 = EcmpGroupAllocator::new();
        alloc_ix7.configure(EcmpGroupId::UNDERLAY_MIN_RAW, 2).unwrap();
        assert_eq!(alloc_ix7.next_raw(), 202_304);
        assert_eq!(alloc_ix7.step(), 2);
        assert_eq!(alloc_ix7.alloc().unwrap().as_raw(), 202_304);
        assert_eq!(alloc_ix7.alloc().unwrap().as_raw(), 202_306);
        assert_eq!(alloc_ix7.alloc().unwrap().as_raw(), 202_308);

        // Reject invalid steps and double-wide overflow past MAX_RAW
        assert!(alloc_ix7.configure(EcmpGroupId::UNDERLAY_MIN_RAW, 0).is_err());
        assert!(alloc_ix7.configure(EcmpGroupId::MAX_RAW, 2).is_err());
    }

    #[test]
    fn dynamic_egress_and_ecmp_allocators_reclaim_smallest_freed_id() {
        let mut e_alloc = DynamicEgressAllocator::new();
        let e0 = e_alloc.alloc().unwrap();
        let e1 = e_alloc.alloc().unwrap();
        let e2 = e_alloc.alloc().unwrap();
        assert_eq!(e0.as_raw(), DynamicEgressId::MIN_RAW);
        assert_eq!(e1.as_raw(), DynamicEgressId::MIN_RAW + 1);
        assert_eq!(e2.as_raw(), DynamicEgressId::MIN_RAW + 2);

        e_alloc.free(e1);
        e_alloc.free(e0);
        // Pops smallest freed ID first (e0, then e1), then advances monotonic next.
        assert_eq!(e_alloc.alloc().unwrap(), e0);
        assert_eq!(e_alloc.alloc().unwrap(), e1);
        assert_eq!(e_alloc.alloc().unwrap().as_raw(), DynamicEgressId::MIN_RAW + 3);

        let mut g_alloc = EcmpGroupAllocator::new();
        g_alloc.configure(EcmpGroupId::UNDERLAY_MIN_RAW, 2).unwrap();
        let g0 = g_alloc.alloc().unwrap();
        let g1 = g_alloc.alloc().unwrap();
        let g2 = g_alloc.alloc().unwrap();
        assert_eq!(g0.as_raw(), EcmpGroupId::UNDERLAY_MIN_RAW);
        assert_eq!(g1.as_raw(), EcmpGroupId::UNDERLAY_MIN_RAW + 2);
        assert_eq!(g2.as_raw(), EcmpGroupId::UNDERLAY_MIN_RAW + 4);

        g_alloc.free(g1);
        g_alloc.free(g0);
        assert_eq!(g_alloc.alloc().unwrap(), g0);
        assert_eq!(g_alloc.alloc().unwrap(), g1);
        assert_eq!(g_alloc.alloc().unwrap().as_raw(), EcmpGroupId::UNDERLAY_MIN_RAW + 6);
    }
}

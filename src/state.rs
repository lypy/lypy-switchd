use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::path::Path;

use crate::boards::{ALL_BOARDS, SwitchBoard};
use crate::config::{PortFec, RefConfig};
use crate::netlink::{
    AddrInfo, BridgeVlanInfo, LinkInfo, LinkKind, NeighInfo, NetlinkEvent, NexthopInfo, RouteInfo,
};
use crate::platform::derive_port_mac;
use crate::sflow::{PortCounterSnapshot, SflowAgentContext, SflowConfig, VlanNormalizeAction};

const FALLBACK_BASE_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0xd9];
use crate::sdk::{
    ffi, BCM_E_UNAVAIL_CODE, BCM_PORT_PHY_CONTROL_FEC_AUTO, BCM_PORT_PHY_CONTROL_FEC_OFF,
    BCM_PORT_PHY_CONTROL_FEC_ON, BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION,
    BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL108,
    BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL91, BCM_STG_STP_BLOCK, BCM_STG_STP_DISABLE,
    BCM_STG_STP_FORWARD, BCM_STG_STP_LEARN, BCM_STG_STP_LISTEN, DataplaneBackend, FieldEntrySpec,
    FieldGroupSpec, KnetFilterSpec, KnetNetifSpec, L2StationSpec, L3EcmpSpec, L3HostSpec,
    L3IngressSpec, L3IntfSpec, L3RouteSpec, SdkError, VlanTranslateSpec,
};
use crate::types::{
    classify_ip, BridgeVid, CreatableEgress, DeletableRoute, DynamicEgressAllocator, DynamicEgressId,
    EcmpGroupAllocator, EcmpGroupId, EcmpPaths, ExternalVid, FieldGroupId, HostTarget, HwVlan,
    InterfaceEgress, IpClass, KnetVlanMapping, LogicalPort, NexthopId, NexthopSpec,
    PortOrCpu, PortPvid, PortRole, PrivateVrfId, RifId, RifVlan, RouteAction, RoutePrefix,
    RouteTarget, RouteWithdrawal, SeededVrf, SpecificPrefix, StaticTrapId, SubifVidAllocator,
    TC_ACL_CHAIN, TcFlowerAction, TcFlowerFilter, TrapVid, UnicastMac, VrfId, VtPortGroupId,
};

/// FRR zebra synthetic IPv4 next-hop placeholder (`ipv4_ll_buf = "169.254.0.1"`)
/// installed for RFC 5549 BGP unnumbered IPv4 routes over IPv6 link-local peers.
const FRR_UNNUMBERED_IPV4_NH: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1));

#[derive(Debug, Clone)]
pub struct InstalledTcAcl {
    pub ifname: String,
    pub filter: TcFlowerFilter,
    pub eid: i32,
    pub gid: FieldGroupId,
    pub priority: i32,
}

#[derive(Debug, Clone)]
pub struct SwitchIntfState {
    pub vrf: SeededVrf,
    pub rif_id: RifId,
    pub vlan: RifVlan,
    pub egress: InterfaceEgress,
    pub mac: UnicastMac,
    pub mtu: u32,
}

#[derive(Debug, Default, Clone)]
pub struct ReconcileReport {
    pub config_bcm_count: usize,
    pub datapath_cmds_count: usize,
    pub knet_netifs_count: usize,
    pub knet_filters_count: usize,
    pub linkscan_ports_count: usize,
    pub sflow_rate: i32,
    pub sflow_ports_count: usize,
    pub sflow_rx_filter_installed: bool,
    pub vrf_count: usize,
    pub vrfs: BTreeMap<String, i32>,
    pub vlan_translations_count: usize,
    pub bridge_vlans_count: usize,
    pub l3_rifs_count: usize,
    pub static_traps_count: usize,
    pub adjacencies_count: usize,
    pub bgp_unnumbered_169_count: usize,
    pub skipped_non_switch_neigh: usize,
    pub ecmp_groups_count: usize,
    pub routes_v4_count: usize,
    pub routes_v6_count: usize,
    pub routes_v4_by_vrf: BTreeMap<i32, usize>,
    pub routes_v6_by_vrf: BTreeMap<i32, usize>,
    pub unresolved_routes: usize,
    pub host_entries_count: usize,
    pub field_groups_count: usize,
    pub field_entries_by_gid: BTreeMap<i32, usize>,
}

/// Sealed VRF registry: the only component permitted to mint a SeededVrf witness,
/// and only after programming ALPM Combined Mode /0 discard pivots and fe80::/64 + ff00::/8 traps.
#[derive(Debug)]
struct VrfRegistry {
    by_name: BTreeMap<String, SeededVrf>,
    next_private_id: i32,
}

impl VrfRegistry {
    fn new() -> Self {
        Self {
            by_name: BTreeMap::new(),
            next_private_id: 1,
        }
    }

    fn get(&self, name: &str) -> Option<SeededVrf> {
        self.by_name.get(name).copied()
    }

    fn seed_alpm_vrf<B: DataplaneBackend>(
        backend: &mut B,
        unit: i32,
        vrf: SeededVrf,
    ) -> Result<(), SdkError> {
        // Tomahawk 1 ALPM Combined Mode (`l3_alpm_enable=2`, `alpm_util_def_check`) requires
        // `/0` root pivots in EVERY VRF (including VRF 0 / `BCM_L3_VRF_DEFAULT`) before any
        // specific prefix (`fe80::/64`, `ff00::/8`, etc.) can be inserted.
        let fallback = vrf.default_fallback_trap();
        for default_prefix in [RoutePrefix::DefaultV4, RoutePrefix::DefaultV6] {
            backend.l3_route_add(&L3RouteSpec {
                unit,
                vrf,
                prefix: default_prefix,
                target: RouteTarget::Trap(fallback),
            })?;
        }
        Self::install_v6_control_traps(backend, unit, vrf)?;
        Ok(())
    }

    fn seed_default<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        unit: i32,
        report: &mut ReconcileReport,
    ) -> Result<SeededVrf, SdkError> {
        if let Some(&vrf) = self.by_name.get("default") {
            return Ok(vrf);
        }
        let vrf = SeededVrf::mint_after_alpm_seed(VrfId::Default);
        Self::seed_alpm_vrf(backend, unit, vrf)?;
        self.by_name.insert("default".to_string(), vrf);
        report.vrfs.insert("default".to_string(), vrf.as_raw());
        report.vrf_count = self.by_name.len();
        Ok(vrf)
    }

    fn ensure_named<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        unit: i32,
        name: &str,
        report: &mut ReconcileReport,
    ) -> Result<SeededVrf, SdkError> {
        let key = if name == "main" || name == "local" || name.is_empty() {
            "default"
        } else {
            name
        };
        if let Some(&existing) = self.by_name.get(key) {
            return Ok(existing);
        }
        if key == "default" {
            return self.seed_default(backend, unit, report);
        }
        let pvrf = PrivateVrfId::try_new(self.next_private_id)
            .map_err(|e| SdkError::new("ensure_vrf", -4, e))?;
        self.next_private_id += 1;
        let vrf = SeededVrf::mint_after_alpm_seed(VrfId::Private(pvrf));
        Self::seed_alpm_vrf(backend, unit, vrf)?;

        self.by_name.insert(key.to_string(), vrf);
        report.vrfs.insert(key.to_string(), vrf.as_raw());
        report.vrf_count = self.by_name.len();
        Ok(vrf)
    }

    fn install_v6_control_traps<B: DataplaneBackend>(
        backend: &mut B,
        unit: i32,
        vrf: SeededVrf,
    ) -> Result<(), SdkError> {
        let fe80 = SpecificPrefix::try_v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 64)
            .expect("valid fe80::/64");
        let ff00 = SpecificPrefix::try_v6(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8)
            .expect("valid ff00::/8");
        for sp in [fe80, ff00] {
            backend.l3_route_add(&L3RouteSpec {
                unit,
                vrf,
                prefix: RoutePrefix::Specific(sp),
                target: RouteTarget::Trap(StaticTrapId::SubnetArp),
            })?;
        }
        Ok(())
    }
}

pub const L2_STATION_PRIO_ROUTER_MAC: i32 = 100;
pub const L2_STATION_PRIO_WILDCARD_ARP: i32 = 10;

/// Adjust ingress drop counters for L3 TTL<=1 CPU-punted packets that hardware
/// counts in both the drop/error registers and the dedicated custom Rx debug counter.
pub fn adjust_l3_ttl_punt_drops(
    rx_dropped: u64,
    rx_dot1d_discards: u64,
    rx_ip_discards: u64,
    rx_ip_hdr_errors: u64,
    rx_drop_ripd4: u64,
    rx_drop_ripd6: u64,
    l3_ttl_punts: u64,
) -> (u64, u64, u64, u64, u64, u64) {
    let adj_rx_dropped = rx_dropped.saturating_sub(l3_ttl_punts);
    let adj_rx_dot1d_discards = rx_dot1d_discards.saturating_sub(l3_ttl_punts);
    let ripd_sum = u128::from(rx_drop_ripd4) + u128::from(rx_drop_ripd6);
    let (ttl_v4, ttl_v6) = if l3_ttl_punts == 0 || ripd_sum == 0 {
        (0, 0)
    } else if u128::from(l3_ttl_punts) >= ripd_sum {
        (rx_drop_ripd4, rx_drop_ripd6)
    } else if rx_drop_ripd6 == 0 {
        (l3_ttl_punts.min(rx_drop_ripd4), 0)
    } else if rx_drop_ripd4 == 0 {
        (0, l3_ttl_punts.min(rx_drop_ripd6))
    } else {
        let mut v4 = ((u128::from(l3_ttl_punts) * u128::from(rx_drop_ripd4)) / ripd_sum) as u64;
        v4 = v4.min(rx_drop_ripd4);
        let v6 = (l3_ttl_punts - v4).min(rx_drop_ripd6);
        let rem = l3_ttl_punts - v4 - v6;
        v4 = (v4 + rem).min(rx_drop_ripd4);
        (v4, v6)
    };
    let adj_ripd4 = rx_drop_ripd4.saturating_sub(ttl_v4);
    let adj_ripd6 = rx_drop_ripd6.saturating_sub(ttl_v6);
    let adj_ip_hdr_errors = rx_ip_hdr_errors.saturating_sub(ttl_v4);
    let adj_ip_discards = rx_ip_discards.saturating_sub(ttl_v4);
    (
        adj_rx_dropped,
        adj_rx_dot1d_discards,
        adj_ip_discards,
        adj_ip_hdr_errors,
        adj_ripd4,
        adj_ripd6,
    )
}

pub struct SwitchReconciler {
    pub unit: i32,
    pub base_mac: UnicastMac,
    pub override_base_mac: bool,
    pub port_map: BTreeMap<String, LogicalPort>,
    pub port_macs: BTreeMap<String, UnicastMac>,
    pub port_roles: BTreeMap<LogicalPort, PortRole>,
    pub port_admin_up: BTreeMap<LogicalPort, bool>,
    pub port_stp_states: BTreeMap<LogicalPort, i32>,
    pub port_frame_max: BTreeMap<LogicalPort, i32>,
    pub knet_vlan_mappings: BTreeMap<String, BTreeSet<KnetVlanMapping>>,
    pub active_tc_pop_vid: BTreeMap<LogicalPort, u16>,
    pub links: BTreeMap<String, LinkInfo>,
    pub bridge_vlans: BTreeMap<String, BridgeVlanInfo>,
    pub addrs: BTreeMap<String, Vec<AddrInfo>>,
    pub neigh_cache: BTreeMap<(String, IpAddr), NeighInfo>,
    pub nexthop_objs: BTreeMap<NexthopId, NexthopInfo>,
    pub routes: BTreeMap<(String, RoutePrefix), RouteInfo>,
    pub programmed_route_keys: BTreeSet<(i32, RoutePrefix)>,
    pub unresolved_route_keys: BTreeSet<(String, RoutePrefix)>,
    pub local_fe80_traps: BTreeSet<(i32, Ipv6Addr)>,
    pub local_v4_traps: BTreeSet<(i32, Ipv4Addr)>,
    pub local_v6_traps: BTreeSet<(i32, Ipv6Addr)>,
    pub switch_intfs: BTreeMap<String, SwitchIntfState>,
    pub adjacencies: BTreeMap<(String, IpAddr), (DynamicEgressId, UnicastMac, LogicalPort)>,
    pub ecmp_groups: BTreeMap<EcmpPaths, EcmpGroupId>,
    pub station_macs: BTreeSet<UnicastMac>,
    pub board: &'static dyn SwitchBoard,
    pub needs_underlay_l2_station: bool,
    pub l2_cache_macs: BTreeMap<UnicastMac, i32>,
    pub tc_acl_entries: BTreeMap<(i32, u16, u32), InstalledTcAcl>,
    pub pending_tc_filters: BTreeMap<(i32, u16, u32), TcFlowerFilter>,
    pub report: ReconcileReport,

    vrf_registry: VrfRegistry,
    created_vlans: BTreeSet<u16>,
    port_vt_groups: BTreeMap<LogicalPort, VtPortGroupId>,
    next_vt_group_id: u32,
    subif_vid_alloc: SubifVidAllocator,
    next_rif_id: i32,
    free_rif_ids: BTreeSet<RifId>,
    egress_alloc: DynamicEgressAllocator,
    pub(crate) ecmp_alloc: EcmpGroupAllocator,
}

impl SwitchReconciler {
    pub fn new(unit: i32) -> Self {
        Self::with_base_mac(unit, FALLBACK_BASE_MAC, false)
    }

    pub fn with_base_mac(unit: i32, base_mac: [u8; 6], override_base_mac: bool) -> Self {
        let mac = UnicastMac::try_new(base_mac)
            .unwrap_or_else(|_| UnicastMac::try_new(FALLBACK_BASE_MAC).expect("valid default base MAC"));
        Self {
            unit,
            base_mac: mac,
            override_base_mac,
            port_map: BTreeMap::new(),
            port_macs: BTreeMap::new(),
            port_roles: BTreeMap::new(),
            port_admin_up: BTreeMap::new(),
            port_stp_states: BTreeMap::new(),
            port_frame_max: BTreeMap::new(),
            knet_vlan_mappings: BTreeMap::new(),
            active_tc_pop_vid: BTreeMap::new(),
            links: BTreeMap::new(),
            bridge_vlans: BTreeMap::new(),
            addrs: BTreeMap::new(),
            neigh_cache: BTreeMap::new(),
            nexthop_objs: BTreeMap::new(),
            routes: BTreeMap::new(),
            programmed_route_keys: BTreeSet::new(),
            unresolved_route_keys: BTreeSet::new(),
            local_fe80_traps: BTreeSet::new(),
            local_v4_traps: BTreeSet::new(),
            local_v6_traps: BTreeSet::new(),
            switch_intfs: BTreeMap::new(),
            adjacencies: BTreeMap::new(),
            ecmp_groups: BTreeMap::new(),
            station_macs: BTreeSet::new(),
            board: ALL_BOARDS[0],
            needs_underlay_l2_station: false,
            l2_cache_macs: BTreeMap::new(),
            tc_acl_entries: BTreeMap::new(),
            pending_tc_filters: BTreeMap::new(),
            report: ReconcileReport::default(),
            vrf_registry: VrfRegistry::new(),
            created_vlans: BTreeSet::new(),
            port_vt_groups: BTreeMap::new(),
            next_vt_group_id: 1,
            subif_vid_alloc: SubifVidAllocator::new(),
            next_rif_id: 1,
            free_rif_ids: BTreeSet::new(),
            egress_alloc: DynamicEgressAllocator::new(),
            ecmp_alloc: EcmpGroupAllocator::new(),
        }
    }

    fn apply_knet_vlan_xlate<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        ifname: &str,
        mapping: KnetVlanMapping,
    ) -> Result<(), SdkError> {
        self.knet_vlan_mappings
            .entry(ifname.to_string())
            .or_default()
            .insert(mapping);
        backend.knet_vlan_xlate_set(ifname, mapping)
    }

    fn sync_port_tc_pop_vid<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        ifname: &str,
        lp: LogicalPort,
    ) -> Result<(), SdkError> {
        let desired: Option<(u16, KnetVlanMapping)> = match self.port_roles.get(&lp) {
            Some(PortRole::BridgeMember { pvid, untagged, .. }) => match pvid {
                Some(v) if untagged.contains(v) => {
                    Some((v.as_u16(), KnetVlanMapping::BridgeUntaggedPvid(*v)))
                }
                Some(_) => None,
                None => {
                    let internal_pvid = lp.internal_pvid();
                    Some((internal_pvid.as_u16(), KnetVlanMapping::UntaggedPort(internal_pvid)))
                }
            },
            _ => {
                let internal_pvid = lp.internal_pvid();
                Some((internal_pvid.as_u16(), KnetVlanMapping::UntaggedPort(internal_pvid)))
            }
        };
        let desired_vid = desired.map(|(v, _)| v);
        let current_vid = self.active_tc_pop_vid.get(&lp).copied();
        if desired_vid == current_vid {
            return Ok(());
        }
        if let Some(old_vid) = current_vid {
            if let Some(set) = self.knet_vlan_mappings.get_mut(ifname) {
                set.retain(|m| !(m.external_vid() == 0 && m.internal_vid() == old_vid));
            }
            backend.knet_vlan_xlate_del(ifname, old_vid)?;
            self.active_tc_pop_vid.remove(&lp);
        }
        if let Some((new_vid, mapping)) = desired {
            self.apply_knet_vlan_xlate(backend, ifname, mapping)?;
            self.active_tc_pop_vid.insert(lp, new_vid);
        }
        Ok(())
    }

    fn ensure_vlan<B: DataplaneBackend>(&mut self, backend: &mut B, vid: HwVlan) -> Result<(), SdkError> {
        let raw = vid.as_u16();
        if self.created_vlans.insert(raw) {
            backend.vlan_create(self.unit, vid)?;
        }
        Ok(())
    }

    fn ensure_port_vt_enabled<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        lp: LogicalPort,
    ) -> Result<VtPortGroupId, SdkError> {
        if let Some(&gid) = self.port_vt_groups.get(&lp) {
            return Ok(gid);
        }
        let gid = VtPortGroupId::try_new(self.next_vt_group_id)
            .map_err(|e| SdkError::new("port_vlan_translate_enable", -4, e))?;
        self.next_vt_group_id += 1;
        backend.port_vlan_translate_enable(self.unit, lp, gid)?;
        self.port_vt_groups.insert(lp, gid);
        Ok(gid)
    }

    pub(crate) fn ensure_station_mac<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        mac: UnicastMac,
    ) -> Result<(), SdkError> {
        if self.station_macs.insert(mac) {
            let overlay_flags =
                ffi::BCM_L2_STATION_IPV4 | ffi::BCM_L2_STATION_IPV6 | ffi::BCM_L2_STATION_ARP_RARP;
            if self.needs_underlay_l2_station {
                backend.l2_station_add(&L2StationSpec::exact(
                    self.unit,
                    mac,
                    overlay_flags | ffi::BCM_L2_STATION_UNDERLAY,
                    L2_STATION_PRIO_ROUTER_MAC,
                ))?;
            }
            backend.l2_station_add(&L2StationSpec::exact(
                self.unit,
                mac,
                overlay_flags,
                L2_STATION_PRIO_ROUTER_MAC,
            ))?;
        }
        if !self.l2_cache_macs.contains_key(&mac) {
            let idx = backend.l2_cache_router_mac_add(self.unit, mac)?;
            self.l2_cache_macs.insert(mac, idx);
        }
        Ok(())
    }

    fn alloc_rif_id(&mut self) -> Result<RifId, SdkError> {
        if let Some(id) = self.free_rif_ids.pop_first() {
            return Ok(id);
        }
        let id = RifId::try_new(self.next_rif_id).map_err(|e| SdkError::new("alloc_rif_id", -4, e))?;
        self.next_rif_id += 1;
        Ok(id)
    }

    pub fn bootstrap<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        cfg: &RefConfig,
        bcm_config_path: &str,
    ) -> Result<(), SdkError> {
        self.report.config_bcm_count = cfg.bcm_params.len();
        let board = cfg.board();
        self.board = board;
        self.needs_underlay_l2_station = board.needs_underlay_l2_station();
        let ecmp_params = board.ecmp_allocator_params();
        self.ecmp_alloc
            .configure(ecmp_params.base_id, ecmp_params.step)
            .map_err(|e| SdkError::new("alloc_ecmp_id", -4, e))?;
        backend.init_asic(self.unit, bcm_config_path)?;
        backend.rx_start(self.unit)?;

        if cfg.datapath_cmds.is_empty() {
            backend.switch_control_set(
                self.unit,
                crate::sdk::BCM_SWITCH_HASH_L3,
                crate::sdk::BCM_HASH_CRC16L_ARG,
            )?;
        } else {
            for cmd in &cfg.datapath_cmds {
                backend.run_diag_cmd(self.unit, &cmd.raw)?;
                self.report.datapath_cmds_count += 1;
            }
        }

        // L3 ingress/egress mode and interface-map mode so RIF IDs 0..4095 work
        backend.switch_control_set(self.unit, ffi::bcm_switch_control_e_bcmSwitchL3EgressMode, 1)?;
        backend.switch_control_set(self.unit, ffi::bcm_switch_control_e_bcmSwitchL3IngressMode, 1)?;
        backend.switch_control_set(self.unit, ffi::bcm_switch_control_e_bcmSwitchL3IngressInterfaceMapSet, 1)?;

        // Control-plane punt-to-CPU switch controls
        for (name, ctrl) in [
            ("ArpRequestToCpu", ffi::bcm_switch_control_e_bcmSwitchArpRequestToCpu),
            ("ArpReplyToCpu", ffi::bcm_switch_control_e_bcmSwitchArpReplyToCpu),
            ("NdPktToCpu", ffi::bcm_switch_control_e_bcmSwitchNdPktToCpu),
            ("IgmpPktToCpu", ffi::bcm_switch_control_e_bcmSwitchIgmpPktToCpu),
            ("MldPktToCpu", ffi::bcm_switch_control_e_bcmSwitchMldPktToCpu),
            ("DhcpPktToCpu", ffi::bcm_switch_control_e_bcmSwitchDhcpPktToCpu),
            ("V4ResvdMcPktToCpu", ffi::bcm_switch_control_e_bcmSwitchV4ResvdMcPktToCpu),
            ("V6ResvdMcPktToCpu", ffi::bcm_switch_control_e_bcmSwitchV6ResvdMcPktToCpu),
            ("L3MtuFailToCpu", ffi::bcm_switch_control_e_bcmSwitchL3MtuFailToCpu),
            ("L3SlowpathToCpu", ffi::bcm_switch_control_e_bcmSwitchL3SlowpathToCpu),
            ("V4L3DstMissToCpu", ffi::bcm_switch_control_e_bcmSwitchV4L3DstMissToCpu),
            ("V6L3DstMissToCpu", ffi::bcm_switch_control_e_bcmSwitchV6L3DstMissToCpu),
            ("UnknownIpmcToCpu", ffi::bcm_switch_control_e_bcmSwitchUnknownIpmcToCpu),
            ("UnknownL3DestToCpu", ffi::bcm_switch_control_e_bcmSwitchUnknownL3DestToCpu),
            ("L3UcastTtl1ToCpu", ffi::bcm_switch_control_e_bcmSwitchL3UcastTtl1ToCpu),
            ("L3UcTtlErrToCpu", ffi::bcm_switch_control_e_bcmSwitchL3UcTtlErrToCpu),
            ("L3HeaderErrToCpu", ffi::bcm_switch_control_e_bcmSwitchL3HeaderErrToCpu),
            ("NonIpL3ErrToCpu", ffi::bcm_switch_control_e_bcmSwitchNonIpL3ErrToCpu),
        ] {
            let applied = backend.switch_control_set(self.unit, ctrl, 1)?;
            if !applied {
                eprintln!("INFO: switch_control {} unavailable on ASIC (skipped)", name);
            }
        }

        // Configure per-stage IPIPE debug drop counters.
        // RDBGC0 (BCM_DBG_CNT_DROP -> snmpIfInDiscards) and RDBGC1..2 (IMBP/RIMDR)
        // are owned/reserved by OpenBCM; RDISC is already exposed via snmpEtherStatsDropEvents.
        // That gives 6 free customer slots RDBGC3..8 to isolate RIPD4, RIPD6, VLANDR, RDROP, and RFILDR.
        board.configure_drop_counters(self.unit, backend)?;

        // Static egress trap objects 100002..100003 on TrapVid (3600)
        self.ensure_vlan(backend, HwVlan::Trap(TrapVid))?;
        self.create_static_egress_traps(backend)?;

        // Seed global default VRF 0 (with fe80::/64 and ff00::/8 CPU traps)
        self.vrf_registry.seed_default(backend, self.unit, &mut self.report)?;

        // On boards that require an ARP station entry, install a lower-priority exact
        // broadcast ARP_RARP entry (ff:ff:ff:ff:ff:ff) so broadcast ARP requests terminate
        // into L3 without ever matching unicast L2 frames.
        if board.install_broadcast_arp_station() {
            backend.l2_station_add(&L2StationSpec::wildcard_arp(
                self.unit,
                L2_STATION_PRIO_WILDCARD_ARP,
            ))?;
        }

        // Configure each front-panel port with dedicated internal PVID (3601..=3730) and KNET netif/filter
        self.created_vlans.insert(BridgeVid::VLAN_1.as_u16());
        let mut all_ports: Vec<(LogicalPort, String)> = Vec::new();
        for (idx, p) in cfg.porttab.iter().enumerate() {
            let lp = p.logical_port;
            let internal_pvid = lp.internal_pvid();
            let derived = derive_port_mac(self.base_mac.as_bytes(), &p.linux_intf)
                .unwrap_or_else(|| self.base_mac.as_bytes());
            let port_mac = UnicastMac::try_new(derived).unwrap_or(self.base_mac);

            self.port_map.insert(p.linux_intf.clone(), lp);
            self.port_macs.insert(p.linux_intf.clone(), port_mac);
            self.port_roles
                .insert(lp, PortRole::Unconfigured { internal_pvid });
            all_ports.push((lp, p.linux_intf.clone()));

            // Remove physical port from default VLAN 1; assign dedicated internal PVID (3600 + lp)
            backend.vlan_port_remove(
                self.unit,
                HwVlan::Bridge(BridgeVid::VLAN_1),
                &[PortOrCpu::FrontPanel(lp)],
            )?;
            let hw_pvid = HwVlan::PortInternal(internal_pvid);
            self.ensure_vlan(backend, hw_pvid)?;
            backend.vlan_port_add(
                self.unit,
                hw_pvid,
                &[PortOrCpu::FrontPanel(lp), PortOrCpu::Cpu],
                &[PortOrCpu::FrontPanel(lp)],
            )?;
            backend.port_untagged_vlan_set(self.unit, lp, PortPvid::Internal(internal_pvid))?;
            let port_attr = cfg.port_attrs.get(&p.linux_intf);
            if let Some((ptx, prx)) = port_attr.and_then(|a| a.pause) {
                backend.port_pause_set(self.unit, lp, ptx, prx)?;
            } else if cfg.datapath_cmds.is_empty() {
                backend.port_pause_set(self.unit, lp, false, false)?;
            }
            if cfg.datapath_cmds.is_empty() {
                backend.port_untagged_priority_set(self.unit, lp, 0)?;
            }
            if let Some(fec) = port_attr.and_then(|a| a.fec) {
                if let Err(e) = apply_port_fec(backend, self.unit, lp, fec) {
                    if e.code == BCM_E_UNAVAIL_CODE {
                        eprintln!(
                            "WARN: bootstrap link-fec {} on {} ({}) unavailable: {}",
                            fec.as_str(), p.linux_intf, lp, e
                        );
                    } else {
                        return Err(e);
                    }
                }
            }

            backend.port_stp_set(self.unit, lp, BCM_STG_STP_FORWARD)?;
            self.port_stp_states.insert(lp, BCM_STG_STP_FORWARD);
            backend.port_learn_set(self.unit, lp, ffi::BCM_PORT_LEARN_FWD)?;

            let netif_id = (idx + 1) as i32;
            let created_id = backend.knet_netif_create(&KnetNetifSpec {
                unit: self.unit,
                id: netif_id,
                name: p.linux_intf.clone(),
                port: lp,
                vlan: 0,
                mac: port_mac,
            })?;
            self.report.knet_netifs_count += 1;
            self.sync_port_tc_pop_vid(backend, &p.linux_intf, lp)?;

            backend.knet_filter_create(&KnetFilterSpec {
                unit: self.unit,
                id: (idx + 2) as i32,
                desc: format!("rx-{}", p.linux_intf),
                priority: 50,
                ing_port: lp,
                dest_netif_id: created_id,
            })?;
            self.report.knet_filters_count += 1;
            backend.port_enable_set(self.unit, lp, true)?;
            self.port_admin_up.insert(lp, true);
        }

        // Isolate non-bridge routed ports at L2
        let block_flags = ffi::BCM_PORT_FLOOD_BLOCK_BCAST
            | ffi::BCM_PORT_FLOOD_BLOCK_UNKNOWN_UCAST
            | ffi::BCM_PORT_FLOOD_BLOCK_UNKNOWN_MCAST;
        for &(p1, _) in &all_ports {
            for &(p2, _) in &all_ports {
                if p1 != p2 {
                    backend.port_flood_block_set(self.unit, p1, p2, block_flags)?;
                }
            }
        }

        // Linkscan & sFlow
        backend.enable_linkscan(250_000, &all_ports)?;
        self.report.linkscan_ports_count = all_ports.len();
        backend.sync_linkscan_ports(self.unit, &all_ports)?;

        let config_root = Path::new(bcm_config_path)
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .unwrap_or_else(|| Path::new("/"));
        let sflow_rate = Self::load_sflow_rate_from_root(config_root);
        self.report.sflow_rate = sflow_rate;
        if sflow_rate > 0 {
            // Install priority-10 BCM_RX_API filter BEFORE enabling ASIC sampling so sampled
            // transit frames never slip into priority-50 swp* KNET netdev filters.
            backend.knet_sflow_filter_create(self.unit, 10)?;
            self.report.sflow_rx_filter_installed = true;
            for &(lp, _) in &all_ports {
                backend.set_port_sflow(lp, sflow_rate)?;
                self.report.sflow_ports_count += 1;
            }
        }

        // IFP Field Processor groups (GID 2..=5) and typed QSET-safe entries
        for gid in FieldGroupId::ALL {
            let name = match gid {
                FieldGroupId::Ipv4Sec => "ifp-ipv4-sec",
                FieldGroupId::Ipv6Sec => "ifp-ipv6-sec",
                FieldGroupId::ControlPlane => "ifp-ctrl-plane",
                FieldGroupId::L2Ebtables => "ifp-l2-ebtables",
                FieldGroupId::EgressCpuCopp => "efp-cpu-copp",
            };
            backend.field_group_create(&FieldGroupSpec {
                unit: self.unit,
                group_id: gid,
                priority: gid.priority(),
                name: name.to_string(),
            })?;
            self.report.field_groups_count += 1;
        }
        let entries = crate::copp::builtin_copp_field_entries(self.unit);
        for entry in &entries {
            backend.field_entry_create_and_install(entry)?;
            *self
                .report
                .field_entries_by_gid
                .entry(entry.rule.group_id().as_raw())
                .or_insert(0) += 1;
        }

        Ok(())
    }

    fn load_sflow_rate_from_root(root: &Path) -> i32 {
        SflowConfig::load_default_from_root(root).sampling_rate as i32
    }

    fn reconcile_port_frame_max<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
    ) -> Result<(), SdkError> {
        let mut updates = Vec::new();
        for (ifname, &lp) in &self.port_map {
            if !self.links.contains_key(ifname) && !self.port_frame_max.contains_key(&lp) {
                continue;
            }
            let mut max_mtu = self.links.get(ifname).map(|l| l.mtu).unwrap_or(1500);
            for l in self.links.values() {
                if l.kind == LinkKind::Vlan && l.link_ifname.as_deref() == Some(ifname.as_str()) {
                    max_mtu = max_mtu.max(l.mtu);
                }
            }
            let bridge_name = self
                .links
                .get(ifname)
                .and_then(|l| l.master_ifname.as_deref())
                .filter(|m| self.links.get(*m).is_some_and(|ml| ml.kind == LinkKind::Bridge));
            if let Some(bname) = bridge_name {
                if let Some(blink) = self.links.get(bname) {
                    max_mtu = max_mtu.max(blink.mtu);
                }
                for l in self.links.values() {
                    if l.kind == LinkKind::Vlan && l.link_ifname.as_deref() == Some(bname) {
                        max_mtu = max_mtu.max(l.mtu);
                    }
                }
            }
            let desired = (max_mtu.saturating_add(22)).max(9412) as i32;
            if self.port_frame_max.get(&lp).copied() != Some(desired) {
                updates.push((lp, desired));
            }
        }
        for (lp, desired) in updates {
            backend.port_frame_max_set(self.unit, lp, desired)?;
            self.port_frame_max.insert(lp, desired);
        }
        Ok(())
    }

    pub fn handle_diag_cmd<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        cmd: &str,
    ) -> Option<String> {
        let trimmed = cmd.trim();
        if trimmed == "tc-acl show" {
            return Some(self.format_tc_acl_show(backend));
        }
        let mut parts = trimmed.split_whitespace();
        let verb = parts.next()?;
        match verb {
            "port-get" => {
                let Some(ifname) = parts.next() else {
                    return Some("ERROR: usage: port-get <swpX>
".to_string());
                };
                if parts.next().is_some() {
                    return Some("ERROR: usage: port-get <swpX>
".to_string());
                }
                let Some(&lp) = self.port_map.get(ifname) else {
                    return Some(format!("ERROR: unknown port '{}'
", ifname));
                };
                let autoneg = match backend.port_autoneg_get(self.unit, lp) {
                    Ok(v) => v,
                    Err(e) => return Some(format!("ERROR: {}
", e)),
                };
                let duplex_full = match backend.port_duplex_get(self.unit, lp) {
                    Ok(v) => v,
                    Err(e) => return Some(format!("ERROR: {}
", e)),
                };
                let (pause_tx, pause_rx) = match backend.port_pause_get(self.unit, lp) {
                    Ok(v) => v,
                    Err(e) => return Some(format!("ERROR: {}
", e)),
                };
                let fec = match query_port_fec(backend, self.unit, lp) {
                    Ok(v) => v,
                    Err(e) => return Some(format!("ERROR: {}
", e)),
                };
                Some(format!(
                    "port={} lp={} autoneg={} duplex={} pause_tx={} pause_rx={} fec={}
",
                    ifname,
                    lp.as_raw(),
                    if autoneg { "on" } else { "off" },
                    if duplex_full { "full" } else { "half" },
                    if pause_tx { "on" } else { "off" },
                    if pause_rx { "on" } else { "off" },
                    fec.as_str(),
                ))
            }
            "port-set" => {
                let Some(ifname) = parts.next() else {
                    return Some(
                        "ERROR: usage: port-set <swpX> [autoneg on|off] [duplex full|half] [pause-tx on|off] [pause-rx on|off] [fec off|baser|rs|auto]
".to_string(),
                    );
                };
                let Some(&lp) = self.port_map.get(ifname) else {
                    return Some(format!("ERROR: unknown port '{}'
", ifname));
                };
                let mut set_autoneg: Option<bool> = None;
                let mut set_duplex: Option<bool> = None;
                let mut set_pause_tx: Option<bool> = None;
                let mut set_pause_rx: Option<bool> = None;
                let mut set_fec: Option<PortFec> = None;
                while let Some(key) = parts.next() {
                    let Some(val) = parts.next() else {
                        return Some(format!("ERROR: missing value for '{}'
", key));
                    };
                    match key {
                        "autoneg" => match val {
                            "on" | "true" | "1" => set_autoneg = Some(true),
                            "off" | "false" | "0" => set_autoneg = Some(false),
                            _ => return Some(format!("ERROR: invalid autoneg '{}'
", val)),
                        },
                        "duplex" => match val {
                            "full" => set_duplex = Some(true),
                            "half" => set_duplex = Some(false),
                            _ => return Some(format!("ERROR: invalid duplex '{}'
", val)),
                        },
                        "pause-tx" => match val {
                            "on" | "true" | "1" => set_pause_tx = Some(true),
                            "off" | "false" | "0" => set_pause_tx = Some(false),
                            _ => return Some(format!("ERROR: invalid pause-tx '{}'
", val)),
                        },
                        "pause-rx" => match val {
                            "on" | "true" | "1" => set_pause_rx = Some(true),
                            "off" | "false" | "0" => set_pause_rx = Some(false),
                            _ => return Some(format!("ERROR: invalid pause-rx '{}'
", val)),
                        },
                        "fec" => match PortFec::parse_str(val) {
                            Ok(f) => set_fec = Some(f),
                            Err(e) => return Some(format!("ERROR: {}
", e)),
                        },
                        other => return Some(format!("ERROR: unknown port-set key '{}'
", other)),
                    }
                }
                if set_autoneg.is_none()
                    && set_duplex.is_none()
                    && set_pause_tx.is_none()
                    && set_pause_rx.is_none()
                    && set_fec.is_none()
                {
                    return Some("ERROR: port-set requires at least one parameter
".to_string());
                }
                if let Some(an) = set_autoneg
                    && let Err(e) = backend.port_autoneg_set(self.unit, lp, an)
                {
                    return Some(format!("ERROR: {}
", e));
                }
                if let Some(full) = set_duplex
                    && let Err(e) = backend.port_duplex_set(self.unit, lp, full)
                {
                    return Some(format!("ERROR: {}
", e));
                }
                if set_pause_tx.is_some() || set_pause_rx.is_some() {
                    let (cur_tx, cur_rx) = match backend.port_pause_get(self.unit, lp) {
                        Ok(v) => v,
                        Err(e) => return Some(format!("ERROR: {}
", e)),
                    };
                    let new_tx = set_pause_tx.unwrap_or(cur_tx);
                    let new_rx = set_pause_rx.unwrap_or(cur_rx);
                    if let Err(e) = backend.port_pause_set(self.unit, lp, new_tx, new_rx) {
                        return Some(format!("ERROR: {}
", e));
                    }
                }
                if let Some(fec) = set_fec
                    && let Err(e) = apply_port_fec(backend, self.unit, lp, fec)
                {
                    return Some(format!("ERROR: {}
", e));
                }
                if set_autoneg.is_some() || set_duplex.is_some() {
                    let _ = self.sync_port_links(backend);
                }
                Some("OK
".to_string())
            }
            _ => None,
        }
    }

    pub fn sync_port_links<B: DataplaneBackend>(&self, backend: &mut B) -> Result<(), SdkError> {
        let port_map: Vec<(LogicalPort, String)> = self
            .port_map
            .iter()
            .map(|(ifname, &lp)| (lp, ifname.clone()))
            .collect();
        backend.sync_linkscan_ports(self.unit, &port_map)
    }

    fn create_static_egress_traps<B: DataplaneBackend>(&mut self, backend: &mut B) -> Result<(), SdkError> {
        // 100000 (Discard) and 100001 (Broadcast) are SDK-preallocated by bcm_xgs3_l3_init().
        // Only LocalCpuTrap (100002) and SubnetArpTrap (100003) are legal CreatableEgress traps.
        backend.l3_egress_create(self.unit, &CreatableEgress::LocalCpuTrap)?;
        backend.l3_egress_create(self.unit, &CreatableEgress::SubnetArpTrap)?;
        self.report.static_traps_count = 4;
        Ok(())
    }

    pub fn apply_snapshot_events<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        events: Vec<NetlinkEvent>,
    ) -> Result<(), SdkError> {
        let mut vrfs = Vec::new();
        let mut links = Vec::new();
        let mut bvlans = Vec::new();
        let mut addrs = Vec::new();
        let mut neighs = Vec::new();
        let mut nexthops = Vec::new();
        let mut routes = Vec::new();
        let mut tc_events = Vec::new();

        for ev in events {
            match ev {
                NetlinkEvent::VrfTable { .. } => vrfs.push(ev),
                NetlinkEvent::NewLink(_) | NetlinkEvent::DelLink { .. } => links.push(ev),
                NetlinkEvent::BridgeVlan(_) | NetlinkEvent::BridgeVlanDel { .. } | NetlinkEvent::BridgePortStp { .. } => bvlans.push(ev),
                NetlinkEvent::NewAddr(_) | NetlinkEvent::DelAddr(_) => addrs.push(ev),
                NetlinkEvent::NewNeigh(_) | NetlinkEvent::DelNeigh { .. } => neighs.push(ev),
                NetlinkEvent::NewNexthop(_) | NetlinkEvent::DelNexthop { .. } => nexthops.push(ev),
                NetlinkEvent::NewRoute(_) | NetlinkEvent::DelRoute { .. } => routes.push(ev),
                NetlinkEvent::TcChanged { .. }
                | NetlinkEvent::TcFlowerAdd(_)
                | NetlinkEvent::TcFlowerDel { .. } => tc_events.push(ev),
            }
        }

        for ev in vrfs {
            self.apply_event(backend, ev)?;
        }
        for ev in links {
            self.apply_event(backend, ev)?;
        }
        for ev in bvlans {
            self.apply_event(backend, ev)?;
        }
        self.reconcile_l3_interfaces(backend)?;
        for ev in addrs {
            self.apply_event(backend, ev)?;
        }
        for ev in neighs {
            self.apply_event(backend, ev)?;
        }
        for ev in nexthops {
            self.apply_event(backend, ev)?;
        }
        for ev in routes {
            self.apply_event(backend, ev)?;
        }
        for ev in tc_events {
            self.apply_event(backend, ev)?;
        }
        Ok(())
    }

    pub fn apply_event<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        event: NetlinkEvent,
    ) -> Result<(), SdkError> {
        match event {
            NetlinkEvent::VrfTable { name, .. } => {
                self.vrf_registry
                    .ensure_named(backend, self.unit, &name, &mut self.report)?;
            }
            NetlinkEvent::NewLink(li) => {
                if li.kind == LinkKind::Vrf {
                    self.vrf_registry
                        .ensure_named(backend, self.unit, &li.ifname, &mut self.report)?;
                }
                if let Some(master) = &li.master_ifname
                    && self.vrf_registry.get(master).is_some()
                {
                    let _ = self
                        .vrf_registry
                        .ensure_named(backend, self.unit, master, &mut self.report)?;
                }
                if let Some(&lp) = self.port_map.get(&li.ifname) {
                    let old_bridge = match self.port_roles.get(&lp) {
                        Some(PortRole::BridgeMember { bridge, .. }) => Some(bridge.clone()),
                        _ => None,
                    };
                    if let Some(bridge) = old_bridge {
                        let prev_link_master = self
                            .links
                            .get(&li.ifname)
                            .and_then(|l| l.master_ifname.as_deref());
                        let new_master = li.master_ifname.as_deref();
                        if new_master != Some(bridge.as_str()) {
                            let revealing_initial_master = prev_link_master.is_none()
                                && bridge == "bridge"
                                && new_master.is_some_and(|m| {
                                    self.links.get(m).is_some_and(|ml| ml.kind == LinkKind::Bridge)
                                });
                            if revealing_initial_master {
                                let new_b = new_master.unwrap().to_string();
                                if let Some(PortRole::BridgeMember { bridge: b, .. }) =
                                    self.port_roles.get_mut(&lp)
                                {
                                    *b = new_b.clone();
                                }
                                self.sync_bridge_flood_isolation(backend, lp, &new_b)?;
                            } else {
                                if let Some(bv) = self.bridge_vlans.remove(&li.ifname) {
                                    for vid in bv.vlans {
                                        backend.l2_addr_delete_by_vlan_port(
                                            self.unit,
                                            HwVlan::Bridge(vid),
                                            lp,
                                        )?;
                                        backend.vlan_port_remove(
                                            self.unit,
                                            HwVlan::Bridge(vid),
                                            &[PortOrCpu::FrontPanel(lp)],
                                        )?;
                                        if !self.bridge_vlans.values().any(|other| other.vlans.contains(&vid)) {
                                            backend.l2_addr_delete_by_vlan(self.unit, HwVlan::Bridge(vid))?;
                                        }
                                    }
                                }
                                self.refresh_bridge_vlans_count();
                                self.detach_bridge_member(backend, &li.ifname, lp)?;
                                self.refresh_bridge_svi_members(backend)?;
                            }
                        }
                    }
                    let admin_up = (li.flags & 0x1) != 0;
                    if self.port_admin_up.get(&lp).copied() != Some(admin_up) {
                        backend.port_enable_set(self.unit, lp, admin_up)?;
                        self.port_admin_up.insert(lp, admin_up);
                        if !admin_up {
                            backend.l2_addr_delete_by_port(self.unit, lp)?;
                        }
                    }
                }
                self.links.insert(li.ifname.clone(), li);
                self.reconcile_port_frame_max(backend)?;
                self.reconcile_l3_interfaces(backend)?;
            }
            NetlinkEvent::DelLink { ifname, ifindex } => {
                self.handle_del_link(backend, &ifname, ifindex)?;
            }
            NetlinkEvent::BridgeVlan(bv) => {
                self.handle_bridge_vlan(backend, bv)?;
            }
            NetlinkEvent::BridgeVlanDel { ifname, vids } => {
                self.handle_bridge_vlan_del(backend, &ifname, &vids)?;
            }
            NetlinkEvent::BridgePortStp { ifname, state } => {
                self.handle_bridge_port_stp(backend, &ifname, state)?;
            }
            NetlinkEvent::NewAddr(a) => {
                self.handle_new_addr(backend, a)?;
            }
            NetlinkEvent::DelAddr(a) => {
                self.handle_del_addr(backend, a)?;
            }
            NetlinkEvent::NewNeigh(n) => {
                self.handle_new_neigh(backend, n)?;
            }
            NetlinkEvent::DelNeigh { dev, dst } => {
                self.handle_del_neigh(backend, &dev, dst)?;
            }
            NetlinkEvent::NewNexthop(nh) => {
                let id = nh.id;
                self.nexthop_objs.insert(id, nh);
                self.reconcile_routes_for_nexthop(backend, id)?;
            }
            NetlinkEvent::DelNexthop { id } => {
                self.nexthop_objs.remove(&id);
                self.reconcile_routes_for_nexthop(backend, id)?;
            }
            NetlinkEvent::NewRoute(r) => {
                self.handle_new_route(backend, r)?;
            }
            NetlinkEvent::DelRoute { table, prefix } => {
                self.handle_del_route(backend, &table, prefix)?;
            }
            NetlinkEvent::TcChanged { ifindex } => {
                let ifname = self.links.iter().find_map(|(name, link)| {
                    (link.ifindex == ifindex && self.port_map.contains_key(name))
                        .then(|| name.clone())
                });
                if let Some(ifname) = ifname {
                    let mappings: Vec<KnetVlanMapping> = self
                        .knet_vlan_mappings
                        .get(&ifname)
                        .map(|set| set.iter().copied().collect())
                        .unwrap_or_default();
                    for mapping in mappings {
                        backend.knet_vlan_xlate_set(&ifname, mapping)?;
                    }
                }
            }
            NetlinkEvent::TcFlowerAdd(filter) => {
                self.handle_tc_flower_add(backend, filter)?;
            }
            NetlinkEvent::TcFlowerDel {
                ifindex,
                chain,
                pref,
                handle,
            } => {
                self.handle_tc_flower_del(backend, ifindex, chain, pref, handle)?;
            }
        }
        Ok(())
    }

    fn bridge_svi_members(&self, bridge_ifname: &str, bvid: BridgeVid) -> Vec<LogicalPort> {
        let mut members: Vec<LogicalPort> = self
            .links
            .values()
            .filter(|l| l.master_ifname.as_deref() == Some(bridge_ifname))
            .filter(|l| {
                self.bridge_vlans
                    .get(&l.ifname)
                    .is_some_and(|bv| bv.vlans.contains(&bvid))
            })
            .filter_map(|l| self.port_map.get(&l.ifname).copied())
            .collect();
        members.sort();
        members.dedup();
        members
    }

    fn refresh_bridge_vlans_count(&mut self) {
        self.report.bridge_vlans_count = self.bridge_vlans.values().map(|b| b.vlans.len()).sum();
    }

    fn handle_bridge_port_stp<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        ifname: &str,
        linux_state: u8,
    ) -> Result<(), SdkError> {
        let Some(&lp) = self.port_map.get(ifname) else {
            return Ok(());
        };
        let bcm_state = match linux_state {
            0 => BCM_STG_STP_DISABLE,
            1 => BCM_STG_STP_LISTEN,
            2 => BCM_STG_STP_LEARN,
            3 => BCM_STG_STP_FORWARD,
            4 => BCM_STG_STP_BLOCK,
            other => {
                eprintln!("WARN: ignoring unknown Linux bridge STP state {} on {}", other, ifname);
                return Ok(());
            }
        };
        if self.port_stp_states.get(&lp).copied() != Some(bcm_state) {
            backend.port_stp_set(self.unit, lp, bcm_state)?;
            self.port_stp_states.insert(lp, bcm_state);
            if matches!(bcm_state, BCM_STG_STP_DISABLE | BCM_STG_STP_BLOCK | BCM_STG_STP_LISTEN) {
                backend.l2_addr_delete_by_port(self.unit, lp)?;
            }
        }
        Ok(())
    }

    fn refresh_bridge_svi_members<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
    ) -> Result<(), SdkError> {
        let svi_names: Vec<(String, BridgeVid, Vec<LogicalPort>)> = self
            .switch_intfs
            .iter()
            .filter_map(|(name, si)| match &si.egress {
                InterfaceEgress::BridgeSvi { vid, members } => {
                    Some((name.clone(), *vid, members.clone()))
                }
                InterfaceEgress::Direct(_) => None,
            })
            .collect();

        for (svi_name, bvid, old_members) in svi_names {
            let Some(parent) = self
                .links
                .get(&svi_name)
                .and_then(|l| l.link_ifname.clone())
            else {
                continue;
            };
            let new_members = self.bridge_svi_members(&parent, bvid);
            if new_members != old_members {
                let became_non_empty = !new_members.is_empty();
                if let Some(si) = self.switch_intfs.get_mut(&svi_name) {
                    si.egress = InterfaceEgress::BridgeSvi {
                        vid: bvid,
                        members: new_members,
                    };
                }
                if became_non_empty {
                    let cached_neighs: Vec<NeighInfo> = self
                        .neigh_cache
                        .iter()
                        .filter(|((dev, _), _)| dev == &svi_name)
                        .map(|(_, n)| n.clone())
                        .collect();
                    for n in cached_neighs {
                        if let Some(mac) = n.lladdr {
                            let _ = self.ensure_adjacency(backend, &svi_name, n.dst, mac)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_bridge_vlan<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        bv: BridgeVlanInfo,
    ) -> Result<(), SdkError> {
        let ifname = bv.ifname.clone();
        // Merge incremental RTM_NEWLINK AF_BRIDGE updates into existing port VLAN state.
        let mut vlans_set: BTreeSet<BridgeVid> = self
            .bridge_vlans
            .get(&ifname)
            .map(|e| e.vlans.iter().copied().collect())
            .unwrap_or_default();
        let mut untagged_set: BTreeSet<BridgeVid> = self
            .bridge_vlans
            .get(&ifname)
            .map(|e| e.untagged_vlans.iter().copied().collect())
            .unwrap_or_default();
        let mut merged_pvid = self.bridge_vlans.get(&ifname).and_then(|e| e.pvid);

        for &v in &bv.vlans {
            vlans_set.insert(v);
            if bv.untagged_vlans.contains(&v) {
                untagged_set.insert(v);
            } else {
                untagged_set.remove(&v);
            }
        }
        if bv.pvid.is_some() {
            merged_pvid = bv.pvid;
        }
        if let Some(p) = merged_pvid
            && !vlans_set.contains(&p)
        {
            merged_pvid = None;
        }

        let merged = BridgeVlanInfo {
            ifname: ifname.clone(),
            vlans: vlans_set.iter().copied().collect(),
            untagged_vlans: untagged_set.iter().copied().collect(),
            pvid: merged_pvid,
        };

        let Some(&lp) = self.port_map.get(&ifname) else {
            self.bridge_vlans.insert(ifname, merged);
            return Ok(());
        };

        let bridge_name = self
            .links
            .get(&ifname)
            .and_then(|l| l.master_ifname.clone())
            .unwrap_or_else(|| "bridge".to_string());

        if let Some(PortRole::BridgeMember { bridge: prev_bridge, .. }) = self.port_roles.get(&lp)
            && prev_bridge != &bridge_name
        {
            self.detach_bridge_member(backend, &ifname, lp)?;
        }

        // Transition port role into BridgeMember (mutually exclusive with routed roles)
        self.port_roles.insert(
            lp,
            PortRole::BridgeMember {
                bridge: bridge_name.clone(),
                pvid: merged_pvid,
                vlans: vlans_set,
                untagged: untagged_set,
            },
        );

        // Unblock flooding only within the same bridge; keep distinct bridges isolated
        self.sync_bridge_flood_isolation(backend, lp, &bridge_name)?;
        backend.port_learn_set(self.unit, lp, ffi::BCM_PORT_LEARN_ARL | ffi::BCM_PORT_LEARN_FWD)?;

        if let Some(pvid) = merged_pvid {
            backend.port_untagged_vlan_set(self.unit, lp, PortPvid::Bridge(pvid))?;
        } else {
            backend.port_untagged_vlan_set(self.unit, lp, PortPvid::Internal(lp.internal_pvid()))?;
        }
        self.sync_port_tc_pop_vid(backend, &ifname, lp)?;

        for &vid in &bv.vlans {
            let hw_vid = HwVlan::Bridge(vid);
            self.ensure_vlan(backend, hw_vid)?;
            let untagged: Vec<PortOrCpu> = if bv.untagged_vlans.contains(&vid) {
                vec![PortOrCpu::FrontPanel(lp)]
            } else {
                vec![]
            };
            backend.vlan_port_add(
                self.unit,
                hw_vid,
                &[PortOrCpu::FrontPanel(lp), PortOrCpu::Cpu],
                &untagged,
            )?;
        }
        self.bridge_vlans.insert(ifname, merged);
        self.refresh_bridge_vlans_count();
        self.refresh_bridge_svi_members(backend)?;
        self.reconcile_l3_interfaces(backend)?;
        Ok(())
    }

    fn sync_bridge_flood_isolation<B: DataplaneBackend>(
        &self,
        backend: &mut B,
        lp: LogicalPort,
        bridge_name: &str,
    ) -> Result<(), SdkError> {
        let block_flags = ffi::BCM_PORT_FLOOD_BLOCK_BCAST
            | ffi::BCM_PORT_FLOOD_BLOCK_UNKNOWN_UCAST
            | ffi::BCM_PORT_FLOOD_BLOCK_UNKNOWN_MCAST;
        let peers: Vec<(LogicalPort, bool)> = self
            .port_roles
            .iter()
            .filter_map(|(&p, role)| match role {
                PortRole::BridgeMember { bridge, .. } if p != lp => Some((p, bridge == bridge_name)),
                _ => None,
            })
            .collect();
        for (peer, same_bridge) in peers {
            let flags = if same_bridge { 0 } else { block_flags };
            backend.port_flood_block_set(self.unit, lp, peer, flags)?;
            backend.port_flood_block_set(self.unit, peer, lp, flags)?;
        }
        Ok(())
    }

    fn detach_bridge_member<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        ifname: &str,
        lp: LogicalPort,
    ) -> Result<(), SdkError> {
        let old_bridge = match self.port_roles.get(&lp) {
            Some(PortRole::BridgeMember { bridge, .. }) => bridge.clone(),
            _ => return Ok(()),
        };
        let block_flags = ffi::BCM_PORT_FLOOD_BLOCK_BCAST
            | ffi::BCM_PORT_FLOOD_BLOCK_UNKNOWN_UCAST
            | ffi::BCM_PORT_FLOOD_BLOCK_UNKNOWN_MCAST;
        let same_bridge_peers: Vec<LogicalPort> = self
            .port_roles
            .iter()
            .filter_map(|(&p, role)| match role {
                PortRole::BridgeMember { bridge, .. } if p != lp && *bridge == old_bridge => Some(p),
                _ => None,
            })
            .collect();
        for peer in same_bridge_peers {
            backend.port_flood_block_set(self.unit, lp, peer, block_flags)?;
            backend.port_flood_block_set(self.unit, peer, lp, block_flags)?;
        }
        self.port_roles.insert(
            lp,
            PortRole::Unconfigured {
                internal_pvid: lp.internal_pvid(),
            },
        );
        backend.l2_addr_delete_by_port(self.unit, lp)?;
        if self.port_stp_states.get(&lp).copied() != Some(BCM_STG_STP_FORWARD) {
            backend.port_stp_set(self.unit, lp, BCM_STG_STP_FORWARD)?;
            self.port_stp_states.insert(lp, BCM_STG_STP_FORWARD);
        }
        backend.port_learn_set(self.unit, lp, ffi::BCM_PORT_LEARN_FWD)?;
        backend.port_untagged_vlan_set(self.unit, lp, PortPvid::Internal(lp.internal_pvid()))?;
        self.sync_port_tc_pop_vid(backend, ifname, lp)?;
        Ok(())
    }

    fn handle_bridge_vlan_del<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        ifname: &str,
        vids: &[BridgeVid],
    ) -> Result<(), SdkError> {
        let mut updated_state: Option<(BTreeSet<BridgeVid>, BTreeSet<BridgeVid>, Option<BridgeVid>)> =
            None;
        if let Some(entry) = self.bridge_vlans.get_mut(ifname) {
            entry.vlans.retain(|v| !vids.contains(v));
            entry.untagged_vlans.retain(|v| !vids.contains(v));
            if let Some(p) = entry.pvid
                && vids.contains(&p)
            {
                entry.pvid = None;
            }
            updated_state = Some((
                entry.vlans.iter().copied().collect(),
                entry.untagged_vlans.iter().copied().collect(),
                entry.pvid,
            ));
        }

        if let Some(&lp) = self.port_map.get(ifname) {
            let empty_after = updated_state
                .as_ref()
                .is_some_and(|(vs, _, np)| vs.is_empty() && np.is_none());
            if empty_after {
                self.bridge_vlans.remove(ifname);
            }
            for &vid in vids {
                backend.l2_addr_delete_by_vlan_port(self.unit, HwVlan::Bridge(vid), lp)?;
                backend.vlan_port_remove(
                    self.unit,
                    HwVlan::Bridge(vid),
                    &[PortOrCpu::FrontPanel(lp)],
                )?;
                if !self.bridge_vlans.values().any(|other| other.vlans.contains(&vid)) {
                    backend.l2_addr_delete_by_vlan(self.unit, HwVlan::Bridge(vid))?;
                }
            }
            if let Some((vlans_set, untagged_set, new_pvid)) = updated_state {
                if vlans_set.is_empty() && new_pvid.is_none() {
                    self.detach_bridge_member(backend, ifname, lp)?;
                } else {
                    if let Some(PortRole::BridgeMember {
                        pvid,
                        vlans,
                        untagged,
                        ..
                    }) = self.port_roles.get_mut(&lp)
                    {
                        *pvid = new_pvid;
                        *vlans = vlans_set;
                        *untagged = untagged_set;
                    }
                    if new_pvid.is_none() {
                        backend.port_untagged_vlan_set(
                            self.unit,
                            lp,
                            PortPvid::Internal(lp.internal_pvid()),
                        )?;
                    }
                    self.sync_port_tc_pop_vid(backend, ifname, lp)?;
                }
            }
        }
        self.refresh_bridge_vlans_count();
        self.refresh_bridge_svi_members(backend)?;
        Ok(())
    }

    fn handle_del_link<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        ifname: &str,
        ifindex: i32,
    ) -> Result<(), SdkError> {
        if ifindex > 0 {
            self.handle_tc_flower_del(backend, ifindex, TC_ACL_CHAIN, 0, 0)?;
        }
        let old_link = self.links.get(ifname).cloned();
        let old_si = self.switch_intfs.get(ifname).cloned();

        if let Some(ref si) = old_si {
            self.purge_intf_from_vrf(backend, ifname, si.vrf)?;
        }
        self.addrs.remove(ifname);
        self.neigh_cache.retain(|(dev, _), _| dev != ifname);
        self.adjacencies.retain(|(dev, _), _| dev != ifname);
        self.report.adjacencies_count = self.adjacencies.len();

        self.switch_intfs.remove(ifname);
        self.links.remove(ifname);

        if let Some(si) = old_si {
            match si.vlan {
                RifVlan::Subinterface(subif_vid) => {
                    if let InterfaceEgress::Direct(lp) = si.egress {
                        let parent_name = old_link
                            .as_ref()
                            .and_then(|l| l.link_ifname.clone())
                            .or_else(|| {
                                self.port_map
                                    .iter()
                                    .find_map(|(name, &p)| (p == lp).then(|| name.clone()))
                            });
                        let outer_vid_from_link = old_link.as_ref().and_then(|l| l.vlan_id);
                        let mut found_entry: Option<(ExternalVid, VtPortGroupId, bool)> = None;
                        if let Some(PortRole::RoutedTrunk {
                            vt_group,
                            subifs,
                            ..
                        }) = self.port_roles.get_mut(&lp)
                        {
                            let matched_outer = outer_vid_from_link
                                .filter(|ov| subifs.get(ov).is_some_and(|(sv, _, _)| *sv == subif_vid))
                                .or_else(|| {
                                    subifs
                                        .iter()
                                        .find_map(|(&ov, &(sv, _, _))| (sv == subif_vid).then_some(ov))
                                });
                            if let Some(ov) = matched_outer {
                                subifs.remove(&ov);
                                found_entry = Some((ov, *vt_group, subifs.is_empty()));
                            }
                        }
                        if let Some((outer_vid, vt_group, is_empty)) = found_entry {
                            if let Some(ref parent) = parent_name {
                                let mapping = KnetVlanMapping::Subinterface {
                                    internal: subif_vid,
                                    external: outer_vid,
                                };
                                if let Some(set) = self.knet_vlan_mappings.get_mut(parent) {
                                    set.remove(&mapping);
                                }
                                backend.knet_vlan_xlate_del(parent, subif_vid.as_u16())?;
                            }
                            backend.vlan_translate_delete(
                                self.unit,
                                lp,
                                vt_group,
                                outer_vid,
                                subif_vid,
                            )?;
                            if is_empty {
                                self.port_roles.insert(
                                    lp,
                                    PortRole::Unconfigured {
                                        internal_pvid: lp.internal_pvid(),
                                    },
                                );
                            }
                        }
                        backend.vlan_port_remove(
                            self.unit,
                            HwVlan::SubifInternal(subif_vid),
                            &[PortOrCpu::FrontPanel(lp), PortOrCpu::Cpu],
                        )?;
                    }
                    backend.vlan_control_vlan_clear_ingress_if(self.unit, si.vlan)?;
                    backend.l3_ingress_destroy(self.unit, si.rif_id)?;
                    backend.l3_intf_delete(self.unit, si.rif_id)?;
                    self.free_rif_ids.insert(si.rif_id);
                    self.subif_vid_alloc.reclaim(subif_vid);
                }
                RifVlan::BridgeSvi(bvid) => {
                    backend.vlan_control_vlan_clear_ingress_if(self.unit, si.vlan)?;
                    backend.l3_ingress_destroy(self.unit, si.rif_id)?;
                    backend.l3_intf_delete(self.unit, si.rif_id)?;
                    self.free_rif_ids.insert(si.rif_id);
                    if !self.bridge_vlans.values().any(|bv| bv.vlans.contains(&bvid)) {
                        backend.vlan_port_remove(
                            self.unit,
                            HwVlan::Bridge(bvid),
                            &[PortOrCpu::Cpu],
                        )?;
                    }
                }
                RifVlan::UntaggedPort(pvid) => {
                    if let InterfaceEgress::Direct(lp) = si.egress
                        && matches!(self.port_roles.get(&lp), Some(PortRole::RoutedUntagged { .. }))
                    {
                        self.port_roles.insert(
                            lp,
                            PortRole::Unconfigured {
                                internal_pvid: pvid,
                            },
                        );
                    }
                    backend.vlan_control_vlan_clear_ingress_if(self.unit, si.vlan)?;
                    backend.l3_ingress_destroy(self.unit, si.rif_id)?;
                    backend.l3_intf_delete(self.unit, si.rif_id)?;
                    self.free_rif_ids.insert(si.rif_id);
                }
            }
        }

        if old_link.as_ref().is_some_and(|l| l.kind == LinkKind::Bridge) {
            let members: Vec<(String, LogicalPort)> = self
                .port_roles
                .iter()
                .filter_map(|(&lp, role)| match role {
                    PortRole::BridgeMember { bridge, .. } if bridge == ifname => {
                        let pname = self
                            .port_map
                            .iter()
                            .find_map(|(n, &p)| (p == lp).then(|| n.clone()))?;
                        Some((pname, lp))
                    }
                    _ => None,
                })
                .collect();
            for (pname, lp) in members {
                if let Some(bv) = self.bridge_vlans.remove(&pname) {
                    for vid in bv.vlans {
                        backend.l2_addr_delete_by_vlan_port(self.unit, HwVlan::Bridge(vid), lp)?;
                        backend.vlan_port_remove(
                            self.unit,
                            HwVlan::Bridge(vid),
                            &[PortOrCpu::FrontPanel(lp)],
                        )?;
                        if !self.bridge_vlans.values().any(|other| other.vlans.contains(&vid)) {
                            backend.l2_addr_delete_by_vlan(self.unit, HwVlan::Bridge(vid))?;
                        }
                    }
                }
                self.detach_bridge_member(backend, &pname, lp)?;
            }
        }

        if let Some(&lp) = self.port_map.get(ifname)
            && matches!(self.port_roles.get(&lp), Some(PortRole::BridgeMember { .. }))
        {
            if let Some(bv) = self.bridge_vlans.remove(ifname) {
                for vid in bv.vlans {
                    backend.l2_addr_delete_by_vlan_port(self.unit, HwVlan::Bridge(vid), lp)?;
                    backend.vlan_port_remove(
                        self.unit,
                        HwVlan::Bridge(vid),
                        &[PortOrCpu::FrontPanel(lp)],
                    )?;
                    if !self.bridge_vlans.values().any(|other| other.vlans.contains(&vid)) {
                        backend.l2_addr_delete_by_vlan(self.unit, HwVlan::Bridge(vid))?;
                    }
                }
            }
            self.detach_bridge_member(backend, ifname, lp)?;
            self.refresh_bridge_svi_members(backend)?;
        }

        self.refresh_bridge_vlans_count();
        self.reconcile_port_frame_max(backend)?;
        self.report.l3_rifs_count = self.switch_intfs.len();
        Ok(())
    }

    fn resolve_vrf_for_link<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        li: &LinkInfo,
    ) -> Result<SeededVrf, SdkError> {
        if let Some(master) = &li.master_ifname
            && let Some(mlink) = self.links.get(master)
            && mlink.kind == LinkKind::Vrf
        {
            return self
                .vrf_registry
                .ensure_named(backend, self.unit, master, &mut self.report);
        }
        self.vrf_registry.seed_default(backend, self.unit, &mut self.report)
    }

    fn resolve_intf_mac(&self, li: &LinkInfo, port_key: &str) -> UnicastMac {
        if self.override_base_mac {
            if let Some(&pmac) = self.port_macs.get(port_key) {
                return pmac;
            }
            return self.base_mac;
        }
        li.mac
            .or_else(|| self.port_macs.get(port_key).copied())
            .unwrap_or(self.base_mac)
    }

    fn purge_intf_from_vrf<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        ifname: &str,
        old_vrf: SeededVrf,
    ) -> Result<(), SdkError> {
        let addrs = self.addrs.get(ifname).cloned().unwrap_or_default();
        for a in &addrs {
            match classify_ip(a.addr) {
                IpClass::V6LinkLocal => {
                    if let IpAddr::V6(v6) = a.addr {
                        let shared = self.addrs.iter().any(|(other_name, other_addrs)| {
                            other_name != ifname
                                && self.switch_intfs.get(other_name).map(|s| s.vrf) == Some(old_vrf)
                                && other_addrs.iter().any(|a2| a2.addr == IpAddr::V6(v6))
                        });
                        if !shared && self.local_fe80_traps.remove(&(old_vrf.as_raw(), v6)) {
                            backend.l3_route_delete(
                                self.unit,
                                DeletableRoute {
                                    vrf: old_vrf.id(),
                                    prefix: SpecificPrefix::host_v6(v6),
                                },
                            )?;
                            self.report.host_entries_count =
                                self.report.host_entries_count.saturating_sub(1);
                        }
                    }
                }
                IpClass::GlobalUnicast => {
                    if a.scope != "link" {
                        let shared = self.addr_owned_by_other_in_vrf(ifname, old_vrf, a.addr);
                        if !shared {
                            backend.l3_host_delete(self.unit, old_vrf, a.addr)?;
                            self.report.host_entries_count =
                                self.report.host_entries_count.saturating_sub(1);
                            match a.addr {
                                IpAddr::V4(v4) if self.local_v4_traps.remove(&(old_vrf.as_raw(), v4)) => {
                                    backend.l3_route_delete(
                                        self.unit,
                                        DeletableRoute {
                                            vrf: old_vrf.id(),
                                            prefix: SpecificPrefix::host_v4(v4),
                                        },
                                    )?;
                                }
                                IpAddr::V6(v6) if self.local_v6_traps.remove(&(old_vrf.as_raw(), v6)) => {
                                    backend.l3_route_delete(
                                        self.unit,
                                        DeletableRoute {
                                            vrf: old_vrf.id(),
                                            prefix: SpecificPrefix::host_v6(v6),
                                        },
                                    )?;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                IpClass::Loopback | IpClass::Multicast | IpClass::V4LinkLocal => {}
            }
        }

        let cached_neighs: Vec<NeighInfo> = self
            .neigh_cache
            .iter()
            .filter(|((dev, _), _)| dev == ifname)
            .map(|(_, n)| n.clone())
            .collect();
        for n in &cached_neighs {
            match classify_ip(n.dst) {
                IpClass::GlobalUnicast | IpClass::V6LinkLocal => {
                    backend.l3_host_delete(self.unit, old_vrf, n.dst)?;
                }
                IpClass::Loopback | IpClass::Multicast | IpClass::V4LinkLocal => {}
            }
        }
        Ok(())
    }

    fn reconcile_l3_interfaces<B: DataplaneBackend>(&mut self, backend: &mut B) -> Result<(), SdkError> {
        let link_list: Vec<LinkInfo> = self.links.values().cloned().collect();
        let mut changed_intfs: Vec<String> = Vec::new();

        for li in link_list {
            if let Some(existing) = self.switch_intfs.get(&li.ifname).cloned() {
                // Tear down RoutedUntagged RIF if a physical port detaches from its VRF
                // and has no global IP addresses configured.
                if let (RifVlan::UntaggedPort(pvid), InterfaceEgress::Direct(lp)) =
                    (existing.vlan, &existing.egress)
                {
                    let has_vrf_master = li
                        .master_ifname
                        .as_deref()
                        .and_then(|m| self.links.get(m))
                        .is_some_and(|ml| ml.kind == LinkKind::Vrf);
                    if !has_vrf_master && !self.has_non_link_local_ip(&li.ifname) {
                        self.purge_intf_from_vrf(backend, &li.ifname, existing.vrf)?;
                        self.adjacencies.retain(|(dev, _), _| dev != &li.ifname);
                        self.report.adjacencies_count = self.adjacencies.len();
                        self.switch_intfs.remove(&li.ifname);
                        backend.vlan_control_vlan_clear_ingress_if(self.unit, existing.vlan)?;
                        backend.l3_ingress_destroy(self.unit, existing.rif_id)?;
                        backend.l3_intf_delete(self.unit, existing.rif_id)?;
                        self.free_rif_ids.insert(existing.rif_id);
                        self.port_roles.insert(
                            *lp,
                            PortRole::Unconfigured {
                                internal_pvid: pvid,
                            },
                        );
                        continue;
                    }
                }

                // Re-programme RIF/ingress/VLAN-control in place if VRF, MAC, or MTU changed
                // (e.g. live netlink creates swp30s1.10 in VRF 0 before enslaving it to vrf hs).
                let new_vrf = self.resolve_vrf_for_link(backend, &li)?;
                let port_key = match &existing.egress {
                    InterfaceEgress::BridgeSvi { members, .. } => members
                        .first()
                        .and_then(|first_lp| {
                            self.port_map
                                .iter()
                                .find_map(|(name, &p)| (p == *first_lp).then(|| name.clone()))
                        })
                        .unwrap_or_default(),
                    InterfaceEgress::Direct(_) => li
                        .link_ifname
                        .clone()
                        .unwrap_or_else(|| li.ifname.clone()),
                };
                let new_mac = self.resolve_intf_mac(&li, &port_key);
                if existing.vrf != new_vrf || existing.mac != new_mac || existing.mtu != li.mtu {
                    let vrf_or_mac_changed = existing.vrf != new_vrf || existing.mac != new_mac;
                    if existing.vrf != new_vrf {
                        self.purge_intf_from_vrf(backend, &li.ifname, existing.vrf)?;
                    }
                    if vrf_or_mac_changed {
                        self.ensure_station_mac(backend, new_mac)?;
                    }
                    backend.l3_intf_create(&L3IntfSpec {
                        unit: self.unit,
                        intf_id: existing.rif_id,
                        vid: existing.vlan,
                        vrf: new_vrf,
                        mac: new_mac,
                        mtu: li.mtu as i32,
                        with_id: true,
                    })?;
                    if vrf_or_mac_changed {
                        backend.l3_ingress_create(&L3IngressSpec {
                            unit: self.unit,
                            ingress_intf_id: existing.rif_id,
                            vrf: new_vrf,
                            with_id: true,
                        })?;
                        backend.vlan_control_vlan_set(
                            self.unit,
                            existing.vlan,
                            new_vrf,
                            existing.rif_id,
                        )?;
                    }

                    if let Some(si) = self.switch_intfs.get_mut(&li.ifname) {
                        si.vrf = new_vrf;
                        si.mac = new_mac;
                        si.mtu = li.mtu;
                    }
                    if existing.vrf != new_vrf
                        && let InterfaceEgress::Direct(lp) = existing.egress
                    {
                        match self.port_roles.get_mut(&lp) {
                            Some(PortRole::RoutedTrunk { subifs, .. }) => {
                                if let Some(outer_vid) = li.vlan_id
                                    && let Some(entry) = subifs.get_mut(&outer_vid)
                                {
                                    entry.1 = new_vrf;
                                }
                            }
                            Some(PortRole::RoutedUntagged { vrf, .. }) => {
                                *vrf = new_vrf;
                            }
                            _ => {}
                        }
                    }
                    if vrf_or_mac_changed {
                        changed_intfs.push(li.ifname.clone());
                    }
                }
                continue;
            }
            match li.kind {
                LinkKind::Vlan => {
                    let Some(outer_vid) = li.vlan_id else {
                        continue;
                    };
                    let Some(parent) = li.link_ifname.clone() else {
                        continue;
                    };

                    // Case A: Bridge SVI (e.g. br-wan.1121 -> BridgeVid 1121)
                    if let Some(parent_link) = self.links.get(&parent)
                        && parent_link.kind == LinkKind::Bridge
                    {
                        let Ok(bvid) = BridgeVid::try_new(outer_vid.as_u16()) else {
                            continue;
                        };
                        let members = self.bridge_svi_members(&parent, bvid);
                        if members.is_empty() {
                            continue;
                        }
                        let first_port_name = members
                            .first()
                            .and_then(|first_lp| {
                                self.port_map
                                    .iter()
                                    .find_map(|(name, &p)| (p == *first_lp).then(|| name.clone()))
                            })
                            .unwrap_or_default();
                        let mac = self.resolve_intf_mac(&li, &first_port_name);
                        let vrf = self.resolve_vrf_for_link(backend, &li)?;
                        let rif_id = self.alloc_rif_id()?;
                        let rif_vlan = RifVlan::BridgeSvi(bvid);

                        self.ensure_vlan(backend, HwVlan::Bridge(bvid))?;
                        self.ensure_station_mac(backend, mac)?;
                        backend.l3_intf_create(&L3IntfSpec {
                            unit: self.unit,
                            intf_id: rif_id,
                            vid: rif_vlan,
                            vrf,
                            mac,
                            mtu: li.mtu as i32,
                            with_id: true,
                        })?;
                        backend.l3_ingress_create(&L3IngressSpec {
                            unit: self.unit,
                            ingress_intf_id: rif_id,
                            vrf,
                            with_id: true,
                        })?;
                        backend.vlan_control_vlan_set(self.unit, rif_vlan, vrf, rif_id)?;

                        self.switch_intfs.insert(
                            li.ifname.clone(),
                            SwitchIntfState {
                                vrf,
                                rif_id,
                                vlan: rif_vlan,
                                egress: InterfaceEgress::BridgeSvi {
                                    vid: bvid,
                                    members,
                                },
                                mac,
                                mtu: li.mtu,
                            },
                        );
                        changed_intfs.push(li.ifname.clone());
                        continue;
                    }

                    // Case B: Routed VLAN subinterface on a physical front-panel port (e.g. swp32.100)
                    let Some(&lp) = self.port_map.get(&parent) else {
                        continue;
                    };
                    // Refuse to turn an active BridgeMember into a RoutedTrunk
                    if matches!(self.port_roles.get(&lp), Some(PortRole::BridgeMember { .. })) {
                        continue;
                    }
                    let vrf = self.resolve_vrf_for_link(backend, &li)?;
                    let mac = self.resolve_intf_mac(&li, &parent);
                    let rif_id = self.alloc_rif_id()?;
                    let subif_vid = self
                        .subif_vid_alloc
                        .alloc()
                        .map_err(|e| SdkError::new("alloc_subif_vid", -4, e))?;
                    let rif_vlan = RifVlan::Subinterface(subif_vid);
                    let vt_group = self.ensure_port_vt_enabled(backend, lp)?;

                    let hw_vid = HwVlan::SubifInternal(subif_vid);
                    self.ensure_vlan(backend, hw_vid)?;
                    backend.vlan_port_add(
                        self.unit,
                        hw_vid,
                        &[PortOrCpu::FrontPanel(lp), PortOrCpu::Cpu],
                        &[],
                    )?;
                    backend.vlan_translate_add(&VlanTranslateSpec {
                        unit: self.unit,
                        logical_port: lp,
                        port_group_id: vt_group,
                        outer_vid,
                        internal_vid: subif_vid,
                        prio: 0,
                    })?;
                    self.apply_knet_vlan_xlate(
                        backend,
                        &parent,
                        KnetVlanMapping::Subinterface {
                            internal: subif_vid,
                            external: outer_vid,
                        },
                    )?;
                    self.report.vlan_translations_count += 1;

                    self.ensure_station_mac(backend, mac)?;
                    backend.l3_intf_create(&L3IntfSpec {
                        unit: self.unit,
                        intf_id: rif_id,
                        vid: rif_vlan,
                        vrf,
                        mac,
                        mtu: li.mtu as i32,
                        with_id: true,
                    })?;
                    backend.l3_ingress_create(&L3IngressSpec {
                        unit: self.unit,
                        ingress_intf_id: rif_id,
                        vrf,
                        with_id: true,
                    })?;
                    backend.vlan_control_vlan_set(self.unit, rif_vlan, vrf, rif_id)?;

                    let internal_pvid = lp.internal_pvid();
                    match self.port_roles.get_mut(&lp) {
                        Some(PortRole::RoutedTrunk { subifs, .. }) => {
                            subifs.insert(outer_vid, (subif_vid, vrf, rif_id));
                        }
                        _ => {
                            let mut subifs = BTreeMap::new();
                            subifs.insert(outer_vid, (subif_vid, vrf, rif_id));
                            self.port_roles.insert(
                                lp,
                                PortRole::RoutedTrunk {
                                    internal_pvid,
                                    vt_group,
                                    subifs,
                                },
                            );
                        }
                    }

                    self.switch_intfs.insert(
                        li.ifname.clone(),
                        SwitchIntfState {
                            vrf,
                            rif_id,
                            vlan: rif_vlan,
                            egress: InterfaceEgress::Direct(lp),
                            mac,
                            mtu: li.mtu,
                        },
                    );
                    changed_intfs.push(li.ifname.clone());
                }
                LinkKind::Physical => {
                    let Some(&lp) = self.port_map.get(&li.ifname) else {
                        continue;
                    };
                    if matches!(
                        self.port_roles.get(&lp),
                        Some(PortRole::BridgeMember { .. } | PortRole::RoutedTrunk { .. })
                    ) {
                        continue;
                    }
                    let vrf = if let Some(master) = &li.master_ifname {
                        let Some(mlink) = self.links.get(master) else {
                            continue;
                        };
                        if mlink.kind != LinkKind::Vrf {
                            continue;
                        }
                        self.vrf_registry
                            .ensure_named(backend, self.unit, master, &mut self.report)?
                    } else if self.has_non_link_local_ip(&li.ifname) {
                        self.vrf_registry
                            .seed_default(backend, self.unit, &mut self.report)?
                    } else {
                        continue;
                    };
                    let mac = self.resolve_intf_mac(&li, &li.ifname);
                    let rif_id = self.alloc_rif_id()?;
                    let internal_pvid = lp.internal_pvid();
                    let rif_vlan = RifVlan::UntaggedPort(internal_pvid);

                    self.ensure_vlan(backend, HwVlan::PortInternal(internal_pvid))?;
                    self.ensure_station_mac(backend, mac)?;
                    backend.l3_intf_create(&L3IntfSpec {
                        unit: self.unit,
                        intf_id: rif_id,
                        vid: rif_vlan,
                        vrf,
                        mac,
                        mtu: li.mtu as i32,
                        with_id: true,
                    })?;
                    backend.l3_ingress_create(&L3IngressSpec {
                        unit: self.unit,
                        ingress_intf_id: rif_id,
                        vrf,
                        with_id: true,
                    })?;
                    backend.vlan_control_vlan_set(self.unit, rif_vlan, vrf, rif_id)?;

                    self.port_roles.insert(
                        lp,
                        PortRole::RoutedUntagged {
                            internal_pvid,
                            vrf,
                            rif: rif_id,
                        },
                    );

                    self.switch_intfs.insert(
                        li.ifname.clone(),
                        SwitchIntfState {
                            vrf,
                            rif_id,
                            vlan: rif_vlan,
                            egress: InterfaceEgress::Direct(lp),
                            mac,
                            mtu: li.mtu,
                        },
                    );
                    changed_intfs.push(li.ifname.clone());
                }
                LinkKind::Loopback | LinkKind::Dummy => {
                    let cached_addrs = self.addrs.get(&li.ifname).cloned().unwrap_or_default();
                    for a in cached_addrs {
                        self.program_addr(backend, &a)?;
                    }
                }
                _ => {}
            }
        }

        self.report.l3_rifs_count = self.switch_intfs.len();

        // Replay cached addresses, neighbours, and routes for newly created or VRF-updated interfaces
        for ifname in changed_intfs {
            let cached_addrs = self.addrs.get(&ifname).cloned().unwrap_or_default();
            for a in cached_addrs {
                self.program_addr(backend, &a)?;
            }
            let cached_neighs: Vec<NeighInfo> = self
                .neigh_cache
                .iter()
                .filter(|((dev, _), _)| dev == &ifname)
                .map(|(_, n)| n.clone())
                .collect();
            for n in cached_neighs {
                self.handle_new_neigh(backend, n)?;
            }
            self.reconcile_routes_for_dev(backend, &ifname)?;
        }
        self.reconcile_pending_tc_filters(backend)?;
        Ok(())
    }

    fn addr_owned_by_other_in_vrf(&self, exclude_ifname: &str, vrf: SeededVrf, addr: IpAddr) -> bool {
        self.addrs.iter().any(|(other_name, other_addrs)| {
            if other_name == exclude_ifname {
                return false;
            }
            let other_vrf = self
                .switch_intfs
                .get(other_name)
                .map(|s| s.vrf)
                .or_else(|| self.vrf_registry.get(other_name));
            other_vrf == Some(vrf) && other_addrs.iter().any(|a2| a2.addr == addr)
        })
    }

    fn has_non_link_local_ip(&self, ifname: &str) -> bool {
        self.addrs.get(ifname).is_some_and(|list| {
            list.iter()
                .any(|a| classify_ip(a.addr) == IpClass::GlobalUnicast && a.scope != "link")
        })
    }

    fn resolve_addr_vrf<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        ifname: &str,
    ) -> Result<Option<SeededVrf>, SdkError> {
        if let Some(si) = self.switch_intfs.get(ifname) {
            return Ok(Some(si.vrf));
        }
        if let Some(vrf) = self.vrf_registry.get(ifname) {
            return Ok(Some(vrf));
        }
        if ifname == "lo" {
            return self
                .vrf_registry
                .seed_default(backend, self.unit, &mut self.report)
                .map(Some);
        }
        if let Some(link) = self.links.get(ifname).cloned() {
            match link.kind {
                LinkKind::Loopback => {
                    return self
                        .vrf_registry
                        .seed_default(backend, self.unit, &mut self.report)
                        .map(Some);
                }
                LinkKind::Dummy => {
                    if let Some(master) = link.master_ifname
                        && self
                            .links
                            .get(&master)
                            .is_some_and(|ml| ml.kind == LinkKind::Vrf)
                    {
                        return self
                            .vrf_registry
                            .ensure_named(backend, self.unit, &master, &mut self.report)
                            .map(Some);
                    }
                    return self
                        .vrf_registry
                        .seed_default(backend, self.unit, &mut self.report)
                        .map(Some);
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn addr_owned_by_other_with_vrf(
        &self,
        exclude_ifname: &str,
        vrf: SeededVrf,
        addr: IpAddr,
    ) -> bool {
        self.addrs.iter().any(|(other_name, other_addrs)| {
            if other_name == exclude_ifname {
                return false;
            }
            let other_vrf = self
                .switch_intfs
                .get(other_name)
                .map(|s| s.vrf)
                .or_else(|| self.vrf_registry.get(other_name))
                .or_else(|| {
                    if other_name == "lo" {
                        self.vrf_registry.get("default")
                    } else if let Some(link) = self.links.get(other_name) {
                        match link.kind {
                            LinkKind::Loopback => self.vrf_registry.get("default"),
                            LinkKind::Dummy => link
                                .master_ifname
                                .as_deref()
                                .and_then(|m| self.vrf_registry.get(m))
                                .or_else(|| self.vrf_registry.get("default")),
                            _ => None,
                        }
                    } else {
                        None
                    }
                });
            other_vrf == Some(vrf) && other_addrs.iter().any(|a2| a2.addr == addr)
        })
    }

    fn handle_new_addr<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        a: AddrInfo,
    ) -> Result<(), SdkError> {
        self.addrs.entry(a.ifname.clone()).or_default().push(a.clone());
        let needs_untagged_rif = !self.switch_intfs.contains_key(&a.ifname)
            && self.port_map.contains_key(&a.ifname)
            && self
                .links
                .get(&a.ifname)
                .is_some_and(|l| l.kind == LinkKind::Physical && l.master_ifname.is_none())
            && classify_ip(a.addr) == IpClass::GlobalUnicast
            && a.scope != "link";
        if needs_untagged_rif {
            self.reconcile_l3_interfaces(backend)?;
            return Ok(());
        }
        self.program_addr(backend, &a)
    }

    fn handle_del_addr<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        a: AddrInfo,
    ) -> Result<(), SdkError> {
        if let Some(list) = self.addrs.get_mut(&a.ifname) {
            list.retain(|x| !(x.addr == a.addr && x.prefix_len == a.prefix_len));
        }
        let Some(vrf) = self.resolve_addr_vrf(backend, &a.ifname)? else {
            return Ok(());
        };
        let still_on_same_intf = self
            .addrs
            .get(&a.ifname)
            .is_some_and(|list| list.iter().any(|x| x.addr == a.addr));
        if still_on_same_intf || self.addr_owned_by_other_with_vrf(&a.ifname, vrf, a.addr) {
            self.reconcile_l3_interfaces(backend)?;
            return Ok(());
        }
        match classify_ip(a.addr) {
            IpClass::V6LinkLocal => {
                if let IpAddr::V6(v6) = a.addr
                    && self.local_fe80_traps.remove(&(vrf.as_raw(), v6))
                {
                    backend.l3_route_delete(
                        self.unit,
                        DeletableRoute {
                            vrf: vrf.id(),
                            prefix: SpecificPrefix::host_v6(v6),
                        },
                    )?;
                    self.report.host_entries_count =
                        self.report.host_entries_count.saturating_sub(1);
                }
            }
            IpClass::GlobalUnicast => {
                if a.scope != "link" {
                    backend.l3_host_delete(self.unit, vrf, a.addr)?;
                    self.report.host_entries_count =
                        self.report.host_entries_count.saturating_sub(1);
                    match a.addr {
                        IpAddr::V4(v4) if self.local_v4_traps.remove(&(vrf.as_raw(), v4)) => {
                            backend.l3_route_delete(
                                self.unit,
                                DeletableRoute {
                                    vrf: vrf.id(),
                                    prefix: SpecificPrefix::host_v4(v4),
                                },
                            )?;
                        }
                        IpAddr::V6(v6) if self.local_v6_traps.remove(&(vrf.as_raw(), v6)) => {
                            backend.l3_route_delete(
                                self.unit,
                                DeletableRoute {
                                    vrf: vrf.id(),
                                    prefix: SpecificPrefix::host_v6(v6),
                                },
                            )?;
                        }
                        _ => {}
                    }
                }
            }
            IpClass::Loopback | IpClass::Multicast | IpClass::V4LinkLocal => {}
        }
        self.reconcile_l3_interfaces(backend)?;
        Ok(())
    }

    fn program_addr<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        a: &AddrInfo,
    ) -> Result<(), SdkError> {
        let Some(vrf) = self.resolve_addr_vrf(backend, &a.ifname)? else {
            return Ok(());
        };

        match classify_ip(a.addr) {
            IpClass::Loopback | IpClass::Multicast => Ok(()),
            IpClass::V4LinkLocal => Ok(()),
            IpClass::V6LinkLocal => {
                // Only programme local fe80::/128 CPU traps on L3 switch interfaces
                if !self.switch_intfs.contains_key(&a.ifname) {
                    return Ok(());
                }
                if let IpAddr::V6(v6) = a.addr
                    && self.local_fe80_traps.insert((vrf.as_raw(), v6))
                {
                    backend.l3_route_add(&L3RouteSpec {
                        unit: self.unit,
                        vrf,
                        prefix: RoutePrefix::Specific(SpecificPrefix::host_v6(v6)),
                        target: RouteTarget::Trap(StaticTrapId::LocalCpu),
                    })?;
                    self.report.host_entries_count += 1;
                }
                Ok(())
            }
            IpClass::GlobalUnicast => {
                if a.scope == "link" {
                    return Ok(());
                }
                let inserted = match a.addr {
                    IpAddr::V4(v4) => {
                        if self.local_v4_traps.insert((vrf.as_raw(), v4)) {
                            backend.l3_host_add(&L3HostSpec {
                                unit: self.unit,
                                vrf,
                                addr: a.addr,
                                target: HostTarget::LocalCpuTrap,
                            })?;
                            // ALPM Combined Mode requires a /32 LocalCpu route in L3_DEFIP
                            // alongside L3_ENTRY so unicast ARP replies (TPA lookup) punt to CPU.
                            backend.l3_route_add(&L3RouteSpec {
                                unit: self.unit,
                                vrf,
                                prefix: RoutePrefix::Specific(SpecificPrefix::host_v4(v4)),
                                target: RouteTarget::Trap(StaticTrapId::LocalCpu),
                            })?;
                            true
                        } else {
                            false
                        }
                    }
                    IpAddr::V6(v6) => {
                        if self.local_v6_traps.insert((vrf.as_raw(), v6)) {
                            backend.l3_host_add(&L3HostSpec {
                                unit: self.unit,
                                vrf,
                                addr: a.addr,
                                target: HostTarget::LocalCpuTrap,
                            })?;
                            // Install global IPv6 local /128 CPU trap in L3_DEFIP with CLASS=2
                            // alongside L3_ENTRY so both tables expose DstClassL3=2.
                            backend.l3_route_add(&L3RouteSpec {
                                unit: self.unit,
                                vrf,
                                prefix: RoutePrefix::Specific(SpecificPrefix::host_v6(v6)),
                                target: RouteTarget::Trap(StaticTrapId::LocalCpu),
                            })?;
                            true
                        } else {
                            false
                        }
                    }
                };
                if inserted {
                    self.report.host_entries_count += 1;
                }
                Ok(())
            }
        }
    }

    fn resolve_egress_port<B: DataplaneBackend>(
        &self,
        backend: &mut B,
        egress: &InterfaceEgress,
        mac: UnicastMac,
    ) -> Result<Option<LogicalPort>, SdkError> {
        match egress {
            InterfaceEgress::Direct(lp) => Ok(Some(*lp)),
            InterfaceEgress::BridgeSvi { vid, members } => {
                if let Some(learned) = backend.l2_addr_port_get(self.unit, mac, *vid)?
                    && members.contains(&learned)
                {
                    return Ok(Some(learned));
                }
                Ok(members.first().copied())
            }
        }
    }

    fn ensure_adjacency<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        dev: &str,
        dst: IpAddr,
        mac: UnicastMac,
    ) -> Result<Option<DynamicEgressId>, SdkError> {
        let Some(si) = self.switch_intfs.get(dev).cloned() else {
            return Ok(None);
        };
        let Some(port) = self.resolve_egress_port(backend, &si.egress, mac)? else {
            return Ok(None);
        };
        let key = (dev.to_string(), dst);
        if let Some(&(eid, prev_mac, prev_port)) = self.adjacencies.get(&key) {
            if prev_mac == mac && prev_port == port {
                return Ok(Some(eid));
            }
            backend.l3_egress_create(
                self.unit,
                &CreatableEgress::Dynamic {
                    id: eid,
                    replace: true,
                    rif: si.rif_id,
                    port,
                    vlan: si.vlan,
                    mac,
                    class_id: 0,
                },
            )?;
            self.adjacencies.insert(key, (eid, mac, port));
            return Ok(Some(eid));
        }
        let eid = self
            .egress_alloc
            .alloc()
            .map_err(|e| SdkError::new("alloc_egress_id", -4, e))?;
        backend.l3_egress_create(
            self.unit,
            &CreatableEgress::Dynamic {
                id: eid,
                replace: false,
                rif: si.rif_id,
                port,
                vlan: si.vlan,
                mac,
                class_id: 0,
            },
        )?;
        self.adjacencies.insert(key, (eid, mac, port));
        self.report.adjacencies_count = self.adjacencies.len();
        if dst == FRR_UNNUMBERED_IPV4_NH {
            self.report.bgp_unnumbered_169_count += 1;
        }
        Ok(Some(eid))
    }

    fn handle_new_neigh<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        n: NeighInfo,
    ) -> Result<(), SdkError> {
        if n.is_failed {
            self.handle_del_neigh(backend, &n.dev, n.dst)?;
            return Ok(());
        }
        let Some(mac) = n.lladdr else {
            return Ok(());
        };
        self.neigh_cache.insert((n.dev.clone(), n.dst), n.clone());

        let Some(si) = self.switch_intfs.get(&n.dev).cloned() else {
            self.report.skipped_non_switch_neigh += 1;
            return Ok(());
        };

        let Some(eid) = self.ensure_adjacency(backend, &n.dev, n.dst, mac)? else {
            return Ok(());
        };

        // Exhaustive IP classification: install L3_ENTRY host records for GlobalUnicast and V6LinkLocal (fe80::),
        // skipping FRR synthetic 169.254.0.1 which collides across interfaces in the same VRF.
        match classify_ip(n.dst) {
            IpClass::GlobalUnicast | IpClass::V6LinkLocal => {
                backend.l3_host_add(&L3HostSpec {
                    unit: self.unit,
                    vrf: si.vrf,
                    addr: n.dst,
                    target: HostTarget::Nexthop(eid),
                })?;
            }
            IpClass::V4LinkLocal | IpClass::Loopback | IpClass::Multicast => {}
        }

        self.reconcile_routes_for_dev(backend, &n.dev)?;
        Ok(())
    }

    fn handle_del_neigh<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        dev: &str,
        dst: IpAddr,
    ) -> Result<(), SdkError> {
        let key = (dev.to_string(), dst);
        self.neigh_cache.remove(&key);
        let removed_adj = self.adjacencies.remove(&key).is_some();
        self.report.adjacencies_count = self.adjacencies.len();

        if let Some(si) = self.switch_intfs.get(dev) {
            match classify_ip(dst) {
                IpClass::GlobalUnicast | IpClass::V6LinkLocal => {
                    backend.l3_host_delete(self.unit, si.vrf, dst)?;
                }
                IpClass::V4LinkLocal | IpClass::Loopback | IpClass::Multicast => {}
            }
        }
        if removed_adj {
            self.reconcile_routes_for_dev(backend, dev)?;
        }
        Ok(())
    }

    pub(crate) fn ensure_ecmp_group<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        paths: EcmpPaths,
    ) -> Result<EcmpGroupId, SdkError> {
        if let Some(&id) = self.ecmp_groups.get(&paths) {
            return Ok(id);
        }
        let id = self
            .ecmp_alloc
            .alloc()
            .map_err(|e| SdkError::new("alloc_ecmp_id", -4, e))?;
        backend.l3_egress_ecmp_create(&L3EcmpSpec {
            unit: self.unit,
            ecmp_id: id,
            with_id: true,
            paths: paths.clone(),
        })?;
        self.ecmp_groups.insert(paths, id);
        self.report.ecmp_groups_count = self.ecmp_groups.len();
        Ok(id)
    }

    fn refresh_route_report(&mut self) {
        self.report.routes_v4_count = 0;
        self.report.routes_v6_count = 0;
        self.report.routes_v4_by_vrf.clear();
        self.report.routes_v6_by_vrf.clear();
        for &(vrf_raw, prefix) in &self.programmed_route_keys {
            if prefix.is_v6() {
                self.report.routes_v6_count += 1;
                *self.report.routes_v6_by_vrf.entry(vrf_raw).or_insert(0) += 1;
            } else {
                self.report.routes_v4_count += 1;
                *self.report.routes_v4_by_vrf.entry(vrf_raw).or_insert(0) += 1;
            }
        }
        self.report.unresolved_routes = self.unresolved_route_keys.len();
    }

    fn handle_new_route<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        r: RouteInfo,
    ) -> Result<(), SdkError> {
        let key = (r.table.clone(), r.prefix);
        self.routes.insert(key, r.clone());
        self.program_route(backend, &r)
    }

    fn is_switch_vrf_dev(&self, dev: &str) -> bool {
        dev != "mgmt"
            && (self.vrf_registry.get(dev).is_some()
                || self
                    .links
                    .get(dev)
                    .is_some_and(|l| l.kind == LinkKind::Vrf))
    }

    fn resolve_nexthop_obj(&self, nh_id: NexthopId) -> Option<ResolvedNexthop> {
        let nh = self.nexthop_objs.get(&nh_id)?;
        match &nh.spec {
            NexthopSpec::Blackhole => Some(ResolvedNexthop::Blackhole),
            NexthopSpec::Single { dev, gateway } => Some(ResolvedNexthop::Branches(vec![(dev.clone(), *gateway)])),
            NexthopSpec::Group(members) => {
                let mut branches = Vec::new();
                for m in members.iter() {
                    if let Some(leaf) = self.nexthop_objs.get(&m.id)
                        && let NexthopSpec::Single { dev, gateway } = &leaf.spec
                    {
                        branches.push((dev.clone(), *gateway));
                    }
                }
                if branches.is_empty() {
                    None
                } else {
                    Some(ResolvedNexthop::Branches(branches))
                }
            }
        }
    }

    fn program_route<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        r: &RouteInfo,
    ) -> Result<(), SdkError> {
        let route_key = (r.table.clone(), r.prefix);
        if r.table == "local" || r.table == "mgmt" {
            return Ok(());
        }
        if let RoutePrefix::Specific(sp) = r.prefix {
            match classify_ip(sp.addr()) {
                IpClass::Loopback | IpClass::Multicast | IpClass::V6LinkLocal => return Ok(()),
                IpClass::V4LinkLocal if sp.addr() == FRR_UNNUMBERED_IPV4_NH => return Ok(()),
                IpClass::V4LinkLocal | IpClass::GlobalUnicast => {}
            }
        }
        let vrf = self
            .vrf_registry
            .ensure_named(backend, self.unit, &r.table, &mut self.report)?;

        let target: RouteTarget = match &r.action {
            RouteAction::Local | RouteAction::Broadcast | RouteAction::Anycast => return Ok(()),
            RouteAction::Blackhole | RouteAction::Unreachable => RouteTarget::Trap(StaticTrapId::Discard),
            RouteAction::Connected { dev } => {
                if !self.switch_intfs.contains_key(dev)
                    && !self.port_map.contains_key(dev)
                    && !self.is_switch_vrf_dev(dev)
                {
                    return Ok(());
                }
                RouteTarget::Trap(StaticTrapId::SubnetArp)
            }
            RouteAction::ViaGateway { dev, gateway } => {
                if !self.switch_intfs.contains_key(dev) && !self.port_map.contains_key(dev) {
                    return Ok(());
                }
                if let Some(&(eid, _, _)) = self.adjacencies.get(&(dev.clone(), *gateway)) {
                    RouteTarget::Nexthop(eid)
                } else {
                    RouteTarget::Trap(StaticTrapId::SubnetArp)
                }
            }
            RouteAction::Multipath(branches) => {
                let mut eids = Vec::new();
                for br in branches.iter() {
                    if let Some(gw) = br.gateway
                        && let Some(&(eid, _, _)) = self.adjacencies.get(&(br.dev.clone(), gw))
                    {
                        eids.push(eid);
                    }
                }
                eids.sort();
                eids.dedup();
                match eids.len() {
                    0 => {
                        self.unresolved_route_keys.insert(route_key);
                        self.refresh_route_report();
                        return Ok(());
                    }
                    1 => RouteTarget::Nexthop(eids[0]),
                    _ => {
                        let paths = EcmpPaths::try_new(eids)
                            .map_err(|e| SdkError::new("ecmp_paths", -4, e))?;
                        let ecmp_id = self.ensure_ecmp_group(backend, paths)?;
                        RouteTarget::Ecmp(ecmp_id)
                    }
                }
            }
            RouteAction::NexthopRef(nh_id) => match self.resolve_nexthop_obj(*nh_id) {
                None => {
                    self.unresolved_route_keys.insert(route_key);
                    self.refresh_route_report();
                    return Ok(());
                }
                Some(ResolvedNexthop::Blackhole) => RouteTarget::Trap(StaticTrapId::Discard),
                Some(ResolvedNexthop::Branches(branches)) => {
                    let mut eids = Vec::new();
                    let mut any_switch_dev = false;
                    for (dev, gw_opt) in &branches {
                        if self.switch_intfs.contains_key(dev)
                            || self.port_map.contains_key(dev)
                            || (gw_opt.is_none() && self.is_switch_vrf_dev(dev))
                        {
                            any_switch_dev = true;
                        }
                        if let Some(gw) = gw_opt
                            && let Some(&(eid, _, _)) = self.adjacencies.get(&(dev.clone(), *gw))
                        {
                            eids.push(eid);
                        }
                    }
                    if !any_switch_dev {
                        return Ok(());
                    }
                    eids.sort();
                    eids.dedup();
                    match eids.len() {
                        0 => {
                            if !branches.is_empty() && branches.iter().all(|(_, gw)| gw.is_none()) {
                                RouteTarget::Trap(StaticTrapId::SubnetArp)
                            } else {
                                self.unresolved_route_keys.insert(route_key);
                                self.refresh_route_report();
                                return Ok(());
                            }
                        }
                        1 => RouteTarget::Nexthop(eids[0]),
                        _ => {
                            let paths = EcmpPaths::try_new(eids)
                                .map_err(|e| SdkError::new("ecmp_paths", -4, e))?;
                            let ecmp_id = self.ensure_ecmp_group(backend, paths)?;
                            RouteTarget::Ecmp(ecmp_id)
                        }
                    }
                }
            },
        };

        backend.l3_route_add(&L3RouteSpec {
            unit: self.unit,
            vrf,
            prefix: r.prefix,
            target,
        })?;
        self.unresolved_route_keys.remove(&route_key);
        self.programmed_route_keys.insert((vrf.as_raw(), r.prefix));
        self.refresh_route_report();
        Ok(())
    }

    fn route_references_dev(&self, r: &RouteInfo, dev: &str) -> bool {
        match &r.action {
            RouteAction::Connected { dev: d } | RouteAction::ViaGateway { dev: d, .. } => d == dev,
            RouteAction::Multipath(mp) => mp.iter().any(|b| b.dev == dev),
            RouteAction::NexthopRef(nh_id) => match self.resolve_nexthop_obj(*nh_id) {
                Some(ResolvedNexthop::Branches(bs)) => bs.iter().any(|(d, _)| d == dev),
                _ => false,
            },
            _ => false,
        }
    }

    fn reconcile_routes_for_dev<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        dev: &str,
    ) -> Result<(), SdkError> {
        let matching: Vec<RouteInfo> = self
            .routes
            .values()
            .filter(|r| self.route_references_dev(r, dev))
            .cloned()
            .collect();
        for r in matching {
            self.program_route(backend, &r)?;
        }
        Ok(())
    }

    fn reconcile_routes_for_nexthop<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        nh_id: NexthopId,
    ) -> Result<(), SdkError> {
        let mut affected_ids = BTreeSet::new();
        affected_ids.insert(nh_id);
        for (&gid, nh) in &self.nexthop_objs {
            if let NexthopSpec::Group(members) = &nh.spec
                && members.iter().any(|m| m.id == nh_id)
            {
                affected_ids.insert(gid);
            }
        }
        let matching: Vec<RouteInfo> = self
            .routes
            .values()
            .filter(|r| matches!(r.action, RouteAction::NexthopRef(id) if affected_ids.contains(&id)))
            .cloned()
            .collect();
        for r in matching {
            self.program_route(backend, &r)?;
        }
        Ok(())
    }

    fn handle_del_route<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        table: &str,
        prefix: RoutePrefix,
    ) -> Result<(), SdkError> {
        if table == "local" || table == "mgmt" {
            return Ok(());
        }
        let route_key = (table.to_string(), prefix);
        self.routes.remove(&route_key);
        self.unresolved_route_keys.remove(&route_key);

        // Protect seeded fe80::/64 and ff00::/8 hardware traps (and loopback/unnumbered-NH)
        // from deletion when a single interface in a VRF withdraws its link-local route.
        if let RoutePrefix::Specific(sp) = prefix {
            match classify_ip(sp.addr()) {
                IpClass::Loopback | IpClass::Multicast | IpClass::V6LinkLocal => return Ok(()),
                IpClass::V4LinkLocal if sp.addr() == FRR_UNNUMBERED_IPV4_NH => return Ok(()),
                IpClass::V4LinkLocal | IpClass::GlobalUnicast => {}
            }
        }

        let vrf_key = if table == "main" || table.is_empty() {
            "default"
        } else {
            table
        };
        let Some(vrf) = self.vrf_registry.get(vrf_key) else {
            return Ok(());
        };

        // Never delete a /32 or /128 CLASS=2 local trap that is still owned by an assigned
        // interface address in this VRF (for example RTN_LOCAL withdrawal during keep_addr_on_down flap).
        if let RoutePrefix::Specific(sp) = prefix {
            let owned_local_trap = match sp.addr() {
                IpAddr::V4(v4) => {
                    sp.prefix_len() == 32 && self.local_v4_traps.contains(&(vrf.as_raw(), v4))
                }
                IpAddr::V6(v6) => {
                    sp.prefix_len() == 128 && self.local_v6_traps.contains(&(vrf.as_raw(), v6))
                }
            };
            if owned_local_trap {
                return Ok(());
            }
        }

        // Mathematically airtight ALPM withdrawal: `/0` prefixes in ANY VRF (including VRF 0)
        // can ONLY be replaced with the VRF fallback trap; `l3_route_delete` accepts only
        // `DeletableRoute` (which excludes `/0` in every VRF).
        match RouteWithdrawal::classify(vrf, prefix) {
            RouteWithdrawal::ReplaceWithFallback {
                vrf,
                default_prefix,
                fallback,
            } => {
                backend.l3_route_add(&L3RouteSpec {
                    unit: self.unit,
                    vrf,
                    prefix: default_prefix.into_route_prefix(),
                    target: RouteTarget::Trap(fallback),
                })?;
            }
            RouteWithdrawal::Delete(deletable) => {
                backend.l3_route_delete(self.unit, deletable)?;
                self.programmed_route_keys.remove(&(vrf.as_raw(), prefix));
            }
        }
        self.refresh_route_report();
        Ok(())
    }

    pub fn poll_and_write_port_stats<B: DataplaneBackend>(
        &self,
        backend: &mut B,
        out_path: &Path,
    ) -> Result<(), String> {
        let proc_dev_path = out_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/run/lypy-switchd"))
            .join("proc/net/dev");
        self.poll_and_write_port_stats_with_proc_dev(backend, out_path, &proc_dev_path)
    }

    pub fn poll_and_write_port_stats_with_proc_dev<B: DataplaneBackend>(
        &self,
        backend: &mut B,
        out_path: &Path,
        proc_dev_path: &Path,
    ) -> Result<(), String> {
        backend.stat_sync().map_err(|e| e.to_string())?;
        let mut json = String::from("{\n");
        let mut proc_dev = String::from(
            "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
        );
        let total = self.port_map.len();
        for (idx, (ifname, &port)) in self.port_map.iter().enumerate() {
            let rx_bytes = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfInOctets)
                .unwrap_or(0);
            let tx_bytes = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfOutOctets)
                .unwrap_or(0);
            let rx_ucast = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfInUcastPkts)
                .unwrap_or(0);
            let rx_nucast = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfInNUcastPkts)
                .unwrap_or(0);
            let rx_multicast = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfInMulticastPkts)
                .unwrap_or(0);
            let rx_dropped = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfInDiscards)
                .unwrap_or(0);
            let rx_errors = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfInErrors)
                .unwrap_or(0);
            let tx_ucast = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfOutUcastPkts)
                .unwrap_or(0);
            let tx_nucast = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfOutNUcastPkts)
                .unwrap_or(0);
            let tx_multicast = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfOutMulticastPkts)
                .unwrap_or(0);
            let tx_dropped = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfOutDiscards)
                .unwrap_or(0);
            let tx_errors = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfOutErrors)
                .unwrap_or(0);
            let rx_dot1d_discards = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpDot1dPortInDiscards)
                .unwrap_or(0);
            let rx_ip_discards = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIpInDiscards)
                .unwrap_or(0);
            let rx_ip_hdr_errors = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIpInHdrErrors)
                .unwrap_or(0);
            let rx_drop_events = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpEtherStatsDropEvents)
                .unwrap_or(0);
            let rx_drop_ripd4 = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpBcmCustomReceive3)
                .unwrap_or(0);
            let rx_drop_ripd6 = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpBcmCustomReceive4)
                .unwrap_or(0);
            let rx_drop_vlandr = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpBcmCustomReceive5)
                .unwrap_or(0);
            let rx_drop_rdrop = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpBcmCustomReceive6)
                .unwrap_or(0);
            let rx_drop_rfildr = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpBcmCustomReceive7)
                .unwrap_or(0);
            let rx_drop_rportd_pdisc = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpBcmCustomReceive8)
                .unwrap_or(0);
            let rx_l3_ttl_punts = self
                .board
                .l3_ttl_punt_stat_id()
                .and_then(|stat_id| backend.stat_get(self.unit, port, stat_id).ok())
                .unwrap_or(0);
            let (
                rx_dropped,
                rx_dot1d_discards,
                rx_ip_discards,
                rx_ip_hdr_errors,
                rx_drop_ripd4,
                rx_drop_ripd6,
            ) = adjust_l3_ttl_punt_drops(
                rx_dropped,
                rx_dot1d_discards,
                rx_ip_discards,
                rx_ip_hdr_errors,
                rx_drop_ripd4,
                rx_drop_ripd6,
                rx_l3_ttl_punts,
            );
            let oper_up = backend.port_link_up(self.unit, port).unwrap_or(false);
            let speed_mbps = backend.port_speed_mbps(self.unit, port).unwrap_or(0);
            let rx_packets = rx_ucast.saturating_add(rx_nucast);
            let tx_packets = tx_ucast.saturating_add(tx_nucast);
            let comma = if idx + 1 < total { "," } else { "" };
            json.push_str(&format!(
                "  \"{}\": {{\"rx_bytes\":{},\"tx_bytes\":{},\"rx_packets\":{},\"tx_packets\":{},\"rx_multicast\":{},\"tx_multicast\":{},\"rx_dropped\":{},\"tx_dropped\":{},\"rx_errors\":{},\"tx_errors\":{},\"rx_dot1d_discards\":{},\"rx_ip_discards\":{},\"rx_ip_hdr_errors\":{},\"rx_drop_events\":{},\"rx_drop_ripd4\":{},\"rx_drop_ripd6\":{},\"rx_drop_vlandr\":{},\"rx_drop_rdrop\":{},\"rx_drop_rfildr\":{},\"rx_drop_rportd_pdisc\":{},\"rx_l3_ttl_punts\":{},\"oper_up\":{},\"speed_mbps\":{}}}{}\n",
                ifname,
                rx_bytes,
                tx_bytes,
                rx_packets,
                tx_packets,
                rx_multicast,
                tx_multicast,
                rx_dropped,
                tx_dropped,
                rx_errors,
                tx_errors,
                rx_dot1d_discards,
                rx_ip_discards,
                rx_ip_hdr_errors,
                rx_drop_events,
                rx_drop_ripd4,
                rx_drop_ripd6,
                rx_drop_vlandr,
                rx_drop_rdrop,
                rx_drop_rfildr,
                rx_drop_rportd_pdisc,
                rx_l3_ttl_punts,
                oper_up,
                speed_mbps,
                comma
            ));
            proc_dev.push_str(&format!(
                "{:>6}: {:>7} {:>7} {:>4} {:>4} {:>4} {:>5} {:>10} {:>9} {:>8} {:>7} {:>4} {:>4} {:>4} {:>5} {:>7} {:>10}\n",
                ifname,
                rx_bytes,
                rx_packets,
                rx_errors,
                rx_dropped,
                0u64,
                0u64,
                0u64,
                rx_multicast,
                tx_bytes,
                tx_packets,
                tx_errors,
                tx_dropped,
                0u64,
                0u64,
                0u64,
                0u64
            ));
        }
        json.push_str("}\n");
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
        }
        let tmp = out_path.with_extension("json.tmp");
        fs::write(&tmp, json.as_bytes()).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
        fs::rename(&tmp, out_path).map_err(|e| format!("rename {}: {}", out_path.display(), e))?;

        if let Some(parent) = proc_dev_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
        }
        let mut proc_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(proc_dev_path)
            .map_err(|e| format!("open {}: {}", proc_dev_path.display(), e))?;
        proc_file
            .write_all(proc_dev.as_bytes())
            .map_err(|e| format!("write {}: {}", proc_dev_path.display(), e))?;
        Ok(())
    }

    pub fn port_ifindex_map(&self) -> BTreeMap<LogicalPort, u32> {
        let mut out = BTreeMap::new();
        for (ifname, &lp) in &self.port_map {
            if let Some(link) = self.links.get(ifname)
                && link.ifindex > 0
            {
                out.insert(lp, link.ifindex as u32);
            }
        }
        out
    }

    pub fn sflow_vlan_actions(&self) -> BTreeMap<(LogicalPort, u16), VlanNormalizeAction> {
        let mut out = BTreeMap::new();
        for (&lp, role) in &self.port_roles {
            match role {
                PortRole::Unconfigured { internal_pvid }
                | PortRole::RoutedUntagged { internal_pvid, .. } => {
                    out.insert((lp, internal_pvid.as_u16()), VlanNormalizeAction::StripInternalPvid);
                }
                PortRole::RoutedTrunk { internal_pvid, subifs, .. } => {
                    out.insert((lp, internal_pvid.as_u16()), VlanNormalizeAction::StripInternalPvid);
                    for (&ext_vid, &(int_vid, _, _)) in subifs {
                        out.insert(
                            (lp, int_vid.as_u16()),
                            VlanNormalizeAction::RewriteToExternal(ext_vid.as_u16()),
                        );
                    }
                }
                PortRole::BridgeMember { .. } => {}
            }
        }
        out
    }

    pub fn sflow_agent_ip(&self, agent_ifname: &str) -> Option<IpAddr> {
        let addrs = self.addrs.get(agent_ifname)?;
        // Prefer non-link-local IPv4 on the agent interface (e.g. 192.0.2.10)
        for a in addrs {
            if let IpAddr::V4(v4) = a.addr
                && !v4.is_link_local()
                && !v4.is_loopback()
            {
                return Some(IpAddr::V4(v4));
            }
        }
        for a in addrs {
            if let IpAddr::V6(v6) = a.addr
                && !v6.is_loopback()
                && (v6.segments()[0] & 0xffc0) != 0xfe80
            {
                return Some(IpAddr::V6(v6));
            }
        }
        None
    }

    pub fn sflow_agent_vrf_ifindex(&self, agent_ifname: &str) -> Option<NonZeroU32> {
        if agent_ifname.is_empty() {
            return None;
        }
        self.links
            .get(agent_ifname)
            .and_then(|l| u32::try_from(l.ifindex).ok())
            .and_then(NonZeroU32::new)
    }

    fn resolve_tc_target(&self, ifindex: i32) -> Option<(String, Option<LogicalPort>, Option<u16>)> {
        let ifname = self
            .links
            .iter()
            .find_map(|(name, l)| (l.ifindex == ifindex).then(|| name.clone()))?;
        if let Some(&lp) = self.port_map.get(&ifname) {
            return Some((ifname, Some(lp), None));
        }
        if let Some(si) = self.switch_intfs.get(&ifname) {
            return Some((ifname, None, Some(si.vlan.as_u16())));
        }
        None
    }

    fn handle_tc_flower_add<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        filter: TcFlowerFilter,
    ) -> Result<(), SdkError> {
        if filter.chain != TC_ACL_CHAIN {
            return Ok(());
        }
        let key = (filter.ifindex, filter.pref, filter.handle);
        let Some((ifname, in_port, mut fwd_vlan)) = self.resolve_tc_target(filter.ifindex) else {
            self.pending_tc_filters.insert(key, filter);
            return Ok(());
        };
        self.pending_tc_filters.remove(&key);
        let mut effective_filter = filter.clone();
        if let (Some(lp), Some(ext_vid)) = (in_port, filter.vlan_id)
            && let Some(PortRole::RoutedTrunk { subifs, .. }) = self.port_roles.get(&lp)
        {
            let int_vid = ExternalVid::try_new(ext_vid)
                .ok()
                .and_then(|k| subifs.get(&k))
                .map(|&(iv, _, _)| iv.as_u16());
            if let Some(iv) = int_vid {
                fwd_vlan = Some(iv);
                effective_filter.vlan_id = None;
            } else {
                eprintln!(
                    "WARN: skipping tc chain {} 802.1q vlan_id={} filter on RoutedTrunk {} pref={} handle={}: no subinterface {}.{} exists (attach untagged filter on {}.{} instead)",
                    filter.chain, ext_vid, ifname, filter.pref, filter.handle, ifname, ext_vid, ifname, ext_vid
                );
                if let Some(old) = self.tc_acl_entries.remove(&key) {
                    backend.field_entry_destroy(self.unit, old.eid)?;
                }
                return Ok(());
            }
        }
        let rule = match crate::copp::tc_flower_to_field_rule(&effective_filter, in_port, fwd_vlan) {
            Ok(r) => r,
            Err(reason) => {
                eprintln!(
                    "WARN: skipping tc chain {} filter on {} pref={} handle={}: {}",
                    filter.chain, ifname, filter.pref, filter.handle, reason
                );
                if let Some(old) = self.tc_acl_entries.remove(&key) {
                    backend.field_entry_destroy(self.unit, old.eid)?;
                }
                return Ok(());
            }
        };
        if let Some(old) = self.tc_acl_entries.remove(&key) {
            backend.field_entry_destroy(self.unit, old.eid)?;
        }
        let gid = rule.group_id();
        let priority = filter.hw_priority();
        let eid = backend.field_entry_create_and_install(&FieldEntrySpec {
            unit: self.unit,
            entry_id: 0,
            priority,
            rule,
            description: format!(
                "tc:{}:c{}:p{}:h{}",
                ifname, filter.chain, filter.pref, filter.handle
            ),
        })?;
        self.tc_acl_entries.insert(
            key,
            InstalledTcAcl {
                ifname,
                filter,
                eid,
                gid,
                priority,
            },
        );
        Ok(())
    }

    fn handle_tc_flower_del<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        ifindex: i32,
        chain: u32,
        pref: u16,
        handle: u32,
    ) -> Result<(), SdkError> {
        if chain != TC_ACL_CHAIN {
            return Ok(());
        }
        let matches_del = |k: &(i32, u16, u32)| -> bool {
            k.0 == ifindex
                && (pref == 0 || k.1 == pref)
                && (handle == 0 || k.2 == handle)
        };
        self.pending_tc_filters.retain(|k, _| !matches_del(k));
        let to_remove: Vec<(i32, u16, u32)> = self
            .tc_acl_entries
            .keys()
            .copied()
            .filter(|k| matches_del(k))
            .collect();
        for k in to_remove {
            if let Some(entry) = self.tc_acl_entries.remove(&k) {
                backend.field_entry_destroy(self.unit, entry.eid)?;
            }
        }
        Ok(())
    }

    fn reconcile_pending_tc_filters<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
    ) -> Result<(), SdkError> {
        if self.pending_tc_filters.is_empty() {
            return Ok(());
        }
        let ready_keys: Vec<(i32, u16, u32)> = self
            .pending_tc_filters
            .keys()
            .copied()
            .filter(|(ifindex, _, _)| self.resolve_tc_target(*ifindex).is_some())
            .collect();
        for key in ready_keys {
            if let Some(filter) = self.pending_tc_filters.remove(&key) {
                self.handle_tc_flower_add(backend, filter)?;
            }
        }
        Ok(())
    }

    pub fn format_tc_acl_show<B: DataplaneBackend>(&self, backend: &mut B) -> String {
        if self.tc_acl_entries.is_empty() && self.pending_tc_filters.is_empty() {
            return "No tc chain 100 hardware ACLs installed.\n".to_string();
        }
        let mut out = String::from(
            "DEV            CHAIN PREF HANDLE GID EID   ACTION PACKETS    BYTES      MATCH\n",
        );
        for entry in self.tc_acl_entries.values() {
            let (pkts, bytes) = backend
                .field_entry_stat_get(self.unit, entry.eid)
                .unwrap_or((0, 0));
            let act = match entry.filter.action {
                TcFlowerAction::Pass => "pass",
                TcFlowerAction::Drop => "drop",
            };
            out.push_str(&format!(
                "{:<14} {:<5} {:<4} {:<6} {:<3} {:<5} {:<6} {:<10} {:<10} {}\n",
                entry.ifname,
                entry.filter.chain,
                entry.filter.pref,
                entry.filter.handle,
                entry.gid.as_raw(),
                entry.eid,
                act,
                pkts,
                bytes,
                entry.filter.summary()
            ));
        }
        if !self.pending_tc_filters.is_empty() {
            out.push_str(&format!(
                "# pending (unresolved interface): {}\n",
                self.pending_tc_filters.len()
            ));
        }
        out
    }

    pub fn sflow_agent_context(&self, agent_ifname: &str) -> Option<SflowAgentContext> {
        let agent_ip = self.sflow_agent_ip(agent_ifname)?;
        let vrf_ifindex = self.sflow_agent_vrf_ifindex(agent_ifname);
        Some(SflowAgentContext {
            agent_ip,
            vrf_ifindex,
        })
    }

    pub fn collect_sflow_counters<B: DataplaneBackend>(
        &self,
        backend: &mut B,
    ) -> Result<Vec<PortCounterSnapshot>, String> {
        backend.stat_sync().map_err(|e| e.to_string())?;
        let mut snaps = Vec::with_capacity(self.port_map.len());
        for (ifname, &port) in &self.port_map {
            let Some(link) = self.links.get(ifname) else {
                continue;
            };
            if link.ifindex <= 0 {
                continue;
            }
            let admin_up = (link.flags & 0x1) != 0;
            let oper_up = backend.port_link_up(self.unit, port).unwrap_or(false);
            let speed_mbps = backend.port_speed_mbps(self.unit, port).unwrap_or(10_000);
            let if_speed = (speed_mbps as u64).saturating_mul(1_000_000);

            let stat = |b: &mut B, id: u32| b.stat_get(self.unit, port, id).unwrap_or(0);
            let in_octets = stat(backend, ffi::bcm_stat_val_e_snmpIfInOctets);
            let in_ucast = stat(backend, ffi::bcm_stat_val_e_snmpIfInUcastPkts) as u32;
            let in_mcast = stat(backend, ffi::bcm_stat_val_e_snmpIfInMulticastPkts) as u32;
            let in_bcast = stat(backend, ffi::bcm_stat_val_e_snmpIfInBroadcastPkts) as u32;
            let raw_in_discards = stat(backend, ffi::bcm_stat_val_e_snmpIfInDiscards);
            let l3_ttl_punts = self
                .board
                .l3_ttl_punt_stat_id()
                .map(|stat_id| stat(backend, stat_id))
                .unwrap_or(0);
            let in_discards = raw_in_discards.saturating_sub(l3_ttl_punts) as u32;
            let in_errors = stat(backend, ffi::bcm_stat_val_e_snmpIfInErrors) as u32;
            let out_octets = stat(backend, ffi::bcm_stat_val_e_snmpIfOutOctets);
            let out_ucast = stat(backend, ffi::bcm_stat_val_e_snmpIfOutUcastPkts) as u32;
            let out_mcast = stat(backend, ffi::bcm_stat_val_e_snmpIfOutMulticastPkts) as u32;
            let out_bcast = stat(backend, ffi::bcm_stat_val_e_snmpIfOutBroadcastPkts) as u32;
            let out_discards = stat(backend, ffi::bcm_stat_val_e_snmpIfOutDiscards) as u32;
            let out_errors = stat(backend, ffi::bcm_stat_val_e_snmpIfOutErrors) as u32;

            snaps.push(PortCounterSnapshot {
                ifindex: link.ifindex as u32,
                if_speed,
                admin_up,
                oper_up,
                in_octets,
                in_ucast_pkts: in_ucast,
                in_multicast_pkts: in_mcast,
                in_broadcast_pkts: in_bcast,
                in_discards,
                in_errors,
                out_octets,
                out_ucast_pkts: out_ucast,
                out_multicast_pkts: out_mcast,
                out_broadcast_pkts: out_bcast,
                out_discards,
                out_errors,
            });
        }
        Ok(snaps)
    }
}

enum ResolvedNexthop {
    Blackhole,
    Branches(Vec<(String, Option<IpAddr>)>),
}

fn set_phy_ctrl_ignore_unavail<B: DataplaneBackend>(
    backend: &mut B,
    unit: i32,
    lp: LogicalPort,
    ctrl: u32,
    val: u32,
) -> Result<bool, SdkError> {
    match backend.port_phy_control_set(unit, lp, ctrl, val) {
        Ok(()) => Ok(true),
        Err(e) if e.code == BCM_E_UNAVAIL_CODE => Ok(false),
        Err(e) => Err(e),
    }
}

fn get_phy_ctrl_ignore_unavail<B: DataplaneBackend>(
    backend: &mut B,
    unit: i32,
    lp: LogicalPort,
    ctrl: u32,
) -> Result<Option<u32>, SdkError> {
    match backend.port_phy_control_get(unit, lp, ctrl) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.code == BCM_E_UNAVAIL_CODE => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn apply_port_fec<B: DataplaneBackend>(
    backend: &mut B,
    unit: i32,
    lp: LogicalPort,
    fec: PortFec,
) -> Result<(), SdkError> {
    match fec {
        PortFec::Off => {
            let a = set_phy_ctrl_ignore_unavail(
                backend,
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION,
                BCM_PORT_PHY_CONTROL_FEC_OFF,
            )?;
            let b = set_phy_ctrl_ignore_unavail(
                backend,
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL91,
                BCM_PORT_PHY_CONTROL_FEC_OFF,
            )?;
            let c = set_phy_ctrl_ignore_unavail(
                backend,
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL108,
                BCM_PORT_PHY_CONTROL_FEC_OFF,
            )?;
            if !a && !b && !c {
                return Err(SdkError::new(
                    "bcm_port_phy_control_set",
                    BCM_E_UNAVAIL_CODE,
                    format!("port={} FEC off unavailable", lp),
                ));
            }
            Ok(())
        }
        PortFec::BaseR => {
            let _ = set_phy_ctrl_ignore_unavail(
                backend,
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL91,
                BCM_PORT_PHY_CONTROL_FEC_OFF,
            )?;
            let _ = set_phy_ctrl_ignore_unavail(
                backend,
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL108,
                BCM_PORT_PHY_CONTROL_FEC_OFF,
            )?;
            backend.port_phy_control_set(
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION,
                BCM_PORT_PHY_CONTROL_FEC_ON,
            )
        }
        PortFec::Rs => {
            let _ = set_phy_ctrl_ignore_unavail(
                backend,
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION,
                BCM_PORT_PHY_CONTROL_FEC_OFF,
            )?;
            if set_phy_ctrl_ignore_unavail(
                backend,
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL91,
                BCM_PORT_PHY_CONTROL_FEC_ON,
            )? {
                return Ok(());
            }
            backend.port_phy_control_set(
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL108,
                BCM_PORT_PHY_CONTROL_FEC_ON,
            )
        }
        PortFec::Auto => {
            let a = set_phy_ctrl_ignore_unavail(
                backend,
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION,
                BCM_PORT_PHY_CONTROL_FEC_AUTO,
            )?;
            let b = set_phy_ctrl_ignore_unavail(
                backend,
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL91,
                BCM_PORT_PHY_CONTROL_FEC_AUTO,
            )?;
            let c = set_phy_ctrl_ignore_unavail(
                backend,
                unit,
                lp,
                BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL108,
                BCM_PORT_PHY_CONTROL_FEC_AUTO,
            )?;
            if !a && !b && !c {
                return Err(SdkError::new(
                    "bcm_port_phy_control_set",
                    BCM_E_UNAVAIL_CODE,
                    format!("port={} FEC auto unavailable", lp),
                ));
            }
            Ok(())
        }
    }
}

pub fn query_port_fec<B: DataplaneBackend>(
    backend: &mut B,
    unit: i32,
    lp: LogicalPort,
) -> Result<PortFec, SdkError> {
    let cl108 = get_phy_ctrl_ignore_unavail(
        backend,
        unit,
        lp,
        BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL108,
    )?;
    let cl91 = get_phy_ctrl_ignore_unavail(
        backend,
        unit,
        lp,
        BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL91,
    )?;
    let cl74 = get_phy_ctrl_ignore_unavail(
        backend,
        unit,
        lp,
        BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION,
    )?;
    if cl108.is_none() && cl91.is_none() && cl74.is_none() {
        return Err(SdkError::new(
            "bcm_port_phy_control_get",
            BCM_E_UNAVAIL_CODE,
            format!("port={} FEC controls unavailable", lp),
        ));
    }
    if cl108 == Some(BCM_PORT_PHY_CONTROL_FEC_AUTO)
        || cl91 == Some(BCM_PORT_PHY_CONTROL_FEC_AUTO)
        || cl74 == Some(BCM_PORT_PHY_CONTROL_FEC_AUTO)
    {
        return Ok(PortFec::Auto);
    }
    if cl108 == Some(BCM_PORT_PHY_CONTROL_FEC_ON) || cl91 == Some(BCM_PORT_PHY_CONTROL_FEC_ON) {
        return Ok(PortFec::Rs);
    }
    if cl74 == Some(BCM_PORT_PHY_CONTROL_FEC_ON) {
        return Ok(PortFec::BaseR);
    }
    Ok(PortFec::Off)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NonEmptyVec;
    use crate::config::{DatapathCmd, DatapathCmdKind, PortEntry};
    use crate::sdk::DryRunBackend;
    use crate::types::{ExternalVid, MultipathBranch, NexthopGroupMember};

    fn lp(raw: i32) -> LogicalPort {
        LogicalPort::try_new(raw).unwrap()
    }

    fn mac(bytes: [u8; 6]) -> UnicastMac {
        UnicastMac::try_new(bytes).unwrap()
    }

    fn sample_cfg() -> RefConfig {
        RefConfig {
            bcm_params: BTreeMap::from([("l3_alpm_enable".to_string(), "2".to_string())]),
            porttab: vec![
                PortEntry {
                    linux_intf: "swp30s1".to_string(),
                    sdk_intf: "xe123".to_string(),
                    unit: 0,
                    is_fabric: false,
                    logical_port: lp(123),
                    num_ganged_ports: 1,
                    is_loopback: false,
                },
                PortEntry {
                    linux_intf: "swp30s2".to_string(),
                    sdk_intf: "xe124".to_string(),
                    unit: 0,
                    is_fabric: false,
                    logical_port: lp(124),
                    num_ganged_ports: 1,
                    is_loopback: false,
                },
                PortEntry {
                    linux_intf: "swp2s0".to_string(),
                    sdk_intf: "xe72".to_string(),
                    unit: 0,
                    is_fabric: false,
                    logical_port: lp(72),
                    num_ganged_ports: 1,
                    is_loopback: false,
                },
                PortEntry {
                    linux_intf: "swp31s0".to_string(),
                    sdk_intf: "xe126".to_string(),
                    unit: 0,
                    is_fabric: false,
                    logical_port: lp(126),
                    num_ganged_ports: 1,
                    is_loopback: false,
                },
                PortEntry {
                    linux_intf: "swp31s1".to_string(),
                    sdk_intf: "xe127".to_string(),
                    unit: 0,
                    is_fabric: false,
                    logical_port: lp(127),
                    num_ganged_ports: 1,
                    is_loopback: false,
                },
            ],
            datapath_cmds: vec![DatapathCmd {
                line_no: 1,
                raw: "modreg hash_control l3_hash_select=4".to_string(),
                kind: DatapathCmdKind::Modreg,
            }],
            generated_bcm_text: None,
            port_attrs: BTreeMap::new(),
        }
    }

    #[test]
    fn reconciles_bgp_unnumbered_and_ecmp_routes() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        let events = vec![
            NetlinkEvent::VrfTable {
                name: "n3".to_string(),
                table: 1005,
            },
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 10,
                ifname: "n3".to_string(),
                mac: None,
                mtu: 65536,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1005),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 81,
                ifname: "swp30s1.20".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x50])),
                mtu: 9000,
                flags: 1,
                link_ifname: Some("swp30s1".to_string()),
                master_ifname: Some("n3".to_string()),
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(20).unwrap()),
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 87,
                ifname: "swp30s2.21".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x51])),
                mtu: 9000,
                flags: 1,
                link_ifname: Some("swp30s2".to_string()),
                master_ifname: Some("n3".to_string()),
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(21).unwrap()),
                vrf_table: None,
            }),
            NetlinkEvent::NewNeigh(NeighInfo {
                ifindex: 81,
                dev: "swp30s1.20".to_string(),
                dst: FRR_UNNUMBERED_IPV4_NH,
                lladdr: Some(mac([0xa8, 0x1e, 0x84, 0x61, 0xd3, 0x3e])),
                is_permanent: true,
                is_failed: false,
            }),
            NetlinkEvent::NewNeigh(NeighInfo {
                ifindex: 87,
                dev: "swp30s2.21".to_string(),
                dst: FRR_UNNUMBERED_IPV4_NH,
                lladdr: Some(mac([0xa8, 0x1e, 0x84, 0x61, 0xd3, 0x3f])),
                is_permanent: true,
                is_failed: false,
            }),
            NetlinkEvent::NewRoute(RouteInfo {
                table: "n3".to_string(),
                prefix: RoutePrefix::try_new("10.10.2.16".parse().unwrap(), 28).unwrap(),
                action: RouteAction::Multipath(NonEmptyVec::new(
                    MultipathBranch {
                        dev: "swp30s1.20".to_string(),
                        gateway: Some(FRR_UNNUMBERED_IPV4_NH),
                        weight: 1,
                    },
                    vec![MultipathBranch {
                        dev: "swp30s2.21".to_string(),
                        gateway: Some(FRR_UNNUMBERED_IPV4_NH),
                        weight: 1,
                    }],
                )),
                protocol: "bgp".to_string(),
            }),
        ];

        rec.apply_snapshot_events(&mut dry, events).unwrap();
        assert_eq!(rec.report.bgp_unnumbered_169_count, 2);
        assert_eq!(rec.report.ecmp_groups_count, 1);
        assert_eq!(rec.report.routes_v4_count, 1);
        assert_eq!(rec.report.unresolved_routes, 0);
        assert_eq!(rec.report.vlan_translations_count, 2);
        assert!(!dry.vlans.contains(&20));
        assert!(!dry.vlans.contains(&21));
        assert!(dry.vlans.contains(&3731));
        assert!(dry.vlans.contains(&3732));
        assert_eq!(dry.knet_vlan_xlates.get(&("swp30s1".to_string(), 3731)), Some(&20));
        assert_eq!(dry.knet_vlan_xlates.get(&("swp30s2".to_string(), 3732)), Some(&21));
        assert!(dry.l3_routes.iter().any(|r| r.target.is_multipath() && r.target.raw_id() == 200_000));
    }

    #[test]
    fn non_default_vrf_seeds_and_preserves_alpm_default_discard_pivots() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        let v4_default = RoutePrefix::DefaultV4;
        let v6_default = RoutePrefix::DefaultV6;
        let fe80_64 = RoutePrefix::try_new("fe80::".parse().unwrap(), 64).unwrap();
        let ff00_8 = RoutePrefix::try_new("ff00::".parse().unwrap(), 8).unwrap();

        // Default VRF 0 gets /0 LocalCpu root pivots (matching BCM56960 ALPM
        // alpm_util_def_check) BEFORE fe80::/64 and ff00::/8 traps.
        let vrf0_defaults: Vec<&L3RouteSpec> = dry
            .l3_routes
            .iter()
            .filter(|r| r.vrf.as_raw() == 0 && r.prefix.is_default())
            .collect();
        assert_eq!(vrf0_defaults.len(), 2);
        assert!(vrf0_defaults.iter().all(|r| r.target == RouteTarget::Trap(StaticTrapId::LocalCpu)));
        assert!(dry.l3_routes.iter().any(|r| r.vrf.as_raw() == 0 && r.prefix == fe80_64 && r.target == RouteTarget::Trap(StaticTrapId::SubnetArp)));
        assert!(dry.l3_routes.iter().any(|r| r.vrf.as_raw() == 0 && r.prefix == ff00_8 && r.target == RouteTarget::Trap(StaticTrapId::SubnetArp)));

        // Deleting /0 in VRF 0 replaces back to LocalCpu and NEVER calls l3_route_delete
        let before0 = dry.l3_routes.len();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::DelRoute {
                table: "main".to_string(),
                prefix: v4_default,
            },
        )
        .unwrap();
        assert_eq!(dry.l3_routes.len(), before0 + 1);
        assert!(dry.l3_route_deletes.is_empty());
        assert_eq!(dry.l3_routes[before0].target, RouteTarget::Trap(StaticTrapId::LocalCpu));

        rec.apply_event(
            &mut dry,
            NetlinkEvent::VrfTable {
                name: "internet".to_string(),
                table: 1002,
            },
        )
        .unwrap();
        let vrf_id = *rec.report.vrfs.get("internet").unwrap();
        assert!(vrf_id > 0);

        let vrf_defaults: Vec<&L3RouteSpec> = dry
            .l3_routes
            .iter()
            .filter(|r| r.vrf.as_raw() == vrf_id && r.prefix.is_default())
            .collect();
        assert_eq!(vrf_defaults.len(), 2);
        assert!(vrf_defaults.iter().all(|r| r.target == RouteTarget::Trap(StaticTrapId::Discard)));

        // Deleting /0 in a private VRF replaces back to Discard and NEVER calls l3_route_delete
        let before = dry.l3_routes.len();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::DelRoute {
                table: "internet".to_string(),
                prefix: v4_default,
            },
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::DelRoute {
                table: "internet".to_string(),
                prefix: v6_default,
            },
        )
        .unwrap();
        assert_eq!(dry.l3_routes.len(), before + 2);
        assert!(dry.l3_route_deletes.is_empty());
        assert_eq!(dry.l3_routes[before].target, RouteTarget::Trap(StaticTrapId::Discard));
        assert_eq!(dry.l3_routes[before + 1].target, RouteTarget::Trap(StaticTrapId::Discard));
    }

    #[test]
    fn late_neigh_and_frr8_rta_via_and_nh_id_reconcile_and_delete() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        let peer1: IpAddr = "fe80::200:5eff:fe00:5302".parse().unwrap();
        let peer2: IpAddr = "fe80::211:22ff:fe33:4455".parse().unwrap();
        let mac1 = mac([0xa8, 0x1e, 0x84, 0xa8, 0xe8, 0x78]);
        let mac1_updated = mac([0xa8, 0x1e, 0x84, 0xa8, 0xe8, 0x99]);
        let mac2 = mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);

        for ev in [
            NetlinkEvent::VrfTable {
                name: "internet".to_string(),
                table: 1002,
            },
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 10,
                ifname: "internet".to_string(),
                mac: None,
                mtu: 65536,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1002),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 81,
                ifname: "swp30s1.20".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x50])),
                mtu: 9000,
                flags: 1,
                link_ifname: Some("swp30s1".to_string()),
                master_ifname: Some("internet".to_string()),
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(20).unwrap()),
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 82,
                ifname: "swp30s2.20".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x51])),
                mtu: 9000,
                flags: 1,
                link_ifname: Some("swp30s2".to_string()),
                master_ifname: Some("internet".to_string()),
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(20).unwrap()),
                vrf_table: None,
            }),
        ] {
            rec.apply_event(&mut dry, ev).unwrap();
        }
        assert_eq!(rec.report.vlan_translations_count, 2);

        let nh1 = NexthopId::try_new(10).unwrap();
        let nh2 = NexthopId::try_new(11).unwrap();
        let nh_grp = NexthopId::try_new(20).unwrap();
        let p_single = RoutePrefix::try_new("192.0.2.2".parse().unwrap(), 32).unwrap();
        let p_ecmp = RoutePrefix::try_new("192.0.2.50".parse().unwrap(), 32).unwrap();

        // Routes arrive BEFORE neighbours resolve
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewRoute(RouteInfo {
                table: "internet".to_string(),
                prefix: p_single,
                action: RouteAction::ViaGateway {
                    dev: "swp30s1.20".to_string(),
                    gateway: peer1,
                },
                protocol: "bgp".to_string(),
            }),
        )
        .unwrap();
        assert_eq!(dry.l3_routes.last().unwrap().target, RouteTarget::Trap(StaticTrapId::SubnetArp));

        for ev in [
            NetlinkEvent::NewNexthop(NexthopInfo {
                id: nh1,
                spec: NexthopSpec::Single {
                    dev: "swp30s1.20".to_string(),
                    gateway: Some(peer1),
                },
            }),
            NetlinkEvent::NewNexthop(NexthopInfo {
                id: nh2,
                spec: NexthopSpec::Single {
                    dev: "swp30s2.20".to_string(),
                    gateway: Some(peer2),
                },
            }),
            NetlinkEvent::NewNexthop(NexthopInfo {
                id: nh_grp,
                spec: NexthopSpec::Group(NonEmptyVec::new(
                    NexthopGroupMember { id: nh1, weight: 1 },
                    vec![NexthopGroupMember { id: nh2, weight: 1 }],
                )),
            }),
            NetlinkEvent::NewRoute(RouteInfo {
                table: "internet".to_string(),
                prefix: p_ecmp,
                action: RouteAction::NexthopRef(nh_grp),
                protocol: "bgp".to_string(),
            }),
        ] {
            rec.apply_event(&mut dry, ev).unwrap();
        }
        assert_eq!(rec.report.unresolved_routes, 1);

        // Now late NDP arrives
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewNeigh(NeighInfo {
                ifindex: 81,
                dev: "swp30s1.20".to_string(),
                dst: peer1,
                lladdr: Some(mac1),
                is_permanent: false,
                is_failed: false,
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewNeigh(NeighInfo {
                ifindex: 82,
                dev: "swp30s2.20".to_string(),
                dst: peer2,
                lladdr: Some(mac2),
                is_permanent: false,
                is_failed: false,
            }),
        )
        .unwrap();

        assert_eq!(rec.report.unresolved_routes, 0);
        assert!(dry.l3_hosts.iter().any(|h| h.addr == peer1 && !h.target.copy_to_cpu()));
        assert!(dry.l3_hosts.iter().any(|h| h.addr == peer2 && !h.target.copy_to_cpu()));
        assert!(dry.l3_routes.iter().rev().any(|r| r.prefix == p_single && matches!(r.target, RouteTarget::Nexthop(_))));
        assert!(dry.l3_routes.iter().rev().any(|r| r.prefix == p_ecmp && matches!(r.target, RouteTarget::Ecmp(_))));

        // MAC change updates existing egress in place
        let old_eid = rec.adjacencies.get(&("swp30s1.20".to_string(), peer1)).unwrap().0;
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewNeigh(NeighInfo {
                ifindex: 81,
                dev: "swp30s1.20".to_string(),
                dst: peer1,
                lladdr: Some(mac1_updated),
                is_permanent: false,
                is_failed: false,
            }),
        )
        .unwrap();
        assert_eq!(rec.adjacencies.get(&("swp30s1.20".to_string(), peer1)).unwrap().0, old_eid);
        match dry.l3_egresses.get(&old_eid.as_raw()).unwrap() {
            CreatableEgress::Dynamic { mac: m, .. } => assert_eq!(*m, mac1_updated),
            other => panic!("expected Dynamic egress, got {:?}", other),
        }

        // Delete specific route + neighbour
        rec.apply_event(
            &mut dry,
            NetlinkEvent::DelRoute {
                table: "internet".to_string(),
                prefix: p_single,
            },
        )
        .unwrap();
        assert_eq!(dry.l3_route_deletes.len(), 1);
        assert!(!dry.l3_routes.iter().any(|r| r.prefix == p_single));

        rec.apply_event(
            &mut dry,
            NetlinkEvent::DelNeigh {
                dev: "swp30s1.20".to_string(),
                dst: peer1,
            },
        )
        .unwrap();
        assert!(!dry.l3_hosts.iter().any(|h| h.addr == peer1));
    }

    #[test]
    fn internal_pvid_vlan_translation_fe80_traps_and_bridge_fdb_lookup() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        let p72 = lp(72);
        let p126 = lp(126);
        let p127 = lp(127);
        assert_eq!(dry.port_untagged_vlan.get(&p72), Some(&PortPvid::Internal(p72.internal_pvid())));
        assert_eq!(dry.knet_vlan_xlates.get(&("swp2s0".to_string(), 3672)), Some(&0));

        // Seed FDB so transit-a peer MAC is learnt on swp31s1 (port 127), NOT port 126
        let peer_mac = mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]);
        let bvid_1121 = BridgeVid::try_new(1121).unwrap();
        dry.l2_fdb.insert((bvid_1121, peer_mac), p127);

        let events = vec![
            NetlinkEvent::VrfTable {
                name: "n3".to_string(),
                table: 1004,
            },
            NetlinkEvent::VrfTable {
                name: "internet".to_string(),
                table: 1002,
            },
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 10,
                ifname: "n3".to_string(),
                mac: None,
                mtu: 65536,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1004),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 11,
                ifname: "internet".to_string(),
                mac: None,
                mtu: 65536,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1002),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 20,
                ifname: "swp2s0".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x01, 0xdf])),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("n3".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 30,
                ifname: "br-wan".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x53])),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Bridge,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 31,
                ifname: "swp31s0".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x53])),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("br-wan".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 32,
                ifname: "swp31s1".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x54])),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("br-wan".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s0".to_string(),
                vlans: vec![BridgeVid::VLAN_1, bvid_1121],
                untagged_vlans: vec![BridgeVid::VLAN_1],
                pvid: Some(BridgeVid::VLAN_1),
            }),
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s1".to_string(),
                vlans: vec![bvid_1121],
                untagged_vlans: vec![],
                pvid: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 33,
                ifname: "br-wan.1121".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x53])),
                mtu: 1500,
                flags: 1,
                link_ifname: Some("br-wan".to_string()),
                master_ifname: Some("internet".to_string()),
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(1121).unwrap()),
                vrf_table: None,
            }),
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 20,
                ifname: "swp2s0".to_string(),
                addr: "fe80::b6a9:fcff:fed5:b3df".parse().unwrap(),
                prefix_len: 64,
                scope: "link".to_string(),
            }),
            NetlinkEvent::NewNeigh(NeighInfo {
                ifindex: 33,
                dev: "br-wan.1121".to_string(),
                dst: "203.0.113.32".parse().unwrap(),
                lladdr: Some(peer_mac),
                is_permanent: false,
                is_failed: false,
            }),
        ];

        rec.apply_snapshot_events(&mut dry, events).unwrap();

        // Untagged swp2s0 uses PortInternalVid 3672 and NEVER touches BridgeVid(1)
        assert!(!dry.vlan_controls.contains_key(&RifVlan::BridgeSvi(BridgeVid::VLAN_1)));
        assert!(dry.vlan_controls.contains_key(&RifVlan::UntaggedPort(p72.internal_pvid())));
        assert!(matches!(rec.port_roles.get(&p72), Some(PortRole::RoutedUntagged { .. })));
        assert!(matches!(rec.port_roles.get(&p126), Some(PortRole::BridgeMember { .. })));
        assert!(matches!(rec.port_roles.get(&p127), Some(PortRole::BridgeMember { .. })));

        // Local fe80::/128 trap installed in vrf n3
        let n3_vrf = *rec.report.vrfs.get("n3").unwrap();
        let expected_fe80 = RoutePrefix::Specific(SpecificPrefix::host_v6(
            "fe80::b6a9:fcff:fed5:b3df".parse().unwrap(),
        ));
        assert!(dry.l3_routes.iter().any(|r| r.vrf.as_raw() == n3_vrf && r.prefix == expected_fe80 && r.target == RouteTarget::Trap(StaticTrapId::LocalCpu)));

        // Bridge SVI adjacency picked FDB port 127, NOT logical_ports[0] (126)
        let peer_ip: IpAddr = "203.0.113.32".parse().unwrap();
        let (peer_eid, _, peer_port) = rec.adjacencies.get(&("br-wan.1121".to_string(), peer_ip)).unwrap();
        assert_eq!(*peer_port, p127);
        match dry.l3_egresses.get(&peer_eid.as_raw()).unwrap() {
            CreatableEgress::Dynamic { port, .. } => assert_eq!(*port, p127),
            other => panic!("expected Dynamic egress, got {:?}", other),
        }
    }

    #[test]
    fn dry_run_linkscan_sflow_stats_and_mac_inheritance() {
        let mut dry = DryRunBackend::new();
        let custom_base = [0x02, 0x11, 0x22, 0x33, 0x44, 0x50];
        let mut rec = SwitchReconciler::with_base_mac(0, custom_base, true);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        assert_eq!(dry.linkscan_interval_us, Some(250_000));
        assert_eq!(dry.linkscan_ports.len(), 5);
        assert_eq!(dry.sflow_rates.len(), 5);
        assert!(dry.sflow_rates.values().all(|&r| r > 0));
        assert_eq!(dry.sflow_filter_priority, Some(10));
        assert!(dry.knet_filters.values().all(|f| f.priority == 50));
        assert!(rec.report.sflow_rx_filter_installed);

        // Verify sFlow helper views (agent IP, ifindex map, VLAN normalisation, counters)
        let (sample_pname, sample_pport) = rec
            .port_map
            .iter()
            .next()
            .map(|(k, &v)| (k.clone(), v))
            .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 50,
                ifname: sample_pname,
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x56])),
                mtu: 1500,
                flags: 0x1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 100,
                ifname: "internet".to_string(),
                mac: None,
                mtu: 65536,
                flags: 0x1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1000),
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 100,
                ifname: "internet".to_string(),
                addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                prefix_len: 32,
                scope: "global".to_string(),
            }),
        )
        .unwrap();
        assert_eq!(
            rec.sflow_agent_ip("internet"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        );
        assert_eq!(
            rec.sflow_agent_vrf_ifindex("internet"),
            NonZeroU32::new(100)
        );
        assert_eq!(
            rec.sflow_agent_context("internet"),
            Some(SflowAgentContext {
                agent_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                vrf_ifindex: NonZeroU32::new(100),
            })
        );
        let ifmap = rec.port_ifindex_map();
        assert_eq!(ifmap.get(&sample_pport), Some(&50));
        let vacts = rec.sflow_vlan_actions();
        assert!(vacts.values().any(|v| matches!(v, VlanNormalizeAction::StripInternalPvid)));
        let snaps = rec.collect_sflow_counters(&mut dry).unwrap();
        let snap50 = snaps.iter().find(|s| s.ifindex == 50).expect("ifindex 50 snap");
        assert_eq!(snap50.if_status(), 3);
        assert_eq!(snap50.if_speed, 10_000_000_000);
        assert_eq!(dry.switch_controls.get(&ffi::bcm_switch_control_e_bcmSwitchArpRequestToCpu), Some(&1));
        assert_eq!(dry.switch_controls.get(&ffi::bcm_switch_control_e_bcmSwitchNdPktToCpu), Some(&1));
        assert_eq!(dry.port_stp.get(&lp(123)), Some(&(ffi::bcm_stg_stp_e_BCM_STG_STP_FORWARD as i32)));
        assert!(dry.knet_netifs.values().all(|k| k.mac.as_bytes()[0..3] == [0x02, 0x11, 0x22]));

        let out = std::env::temp_dir().join("lypy-switchd-test-port-stats.json");
        rec.poll_and_write_port_stats(&mut dry, &out).unwrap();
        assert_eq!(dry.stat_sync_count, 2);
        let txt = fs::read_to_string(&out).unwrap();
        assert!(txt.contains("swp30s1"));
        assert!(txt.contains("rx_packets"));
        let _ = fs::remove_file(&out);

        rec.apply_event(
            &mut dry,
            NetlinkEvent::DelLink {
                ifindex: 100,
                ifname: "internet".to_string(),
            },
        )
        .unwrap();
        assert_eq!(rec.sflow_agent_vrf_ifindex("internet"), None);
    }

    #[test]
    fn cross_vrf_loopback_route_punts_to_cpu_instead_of_blackhole() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        let events = vec![
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 54,
                ifname: "internet".into(),
                mac: None,
                mtu: 65536,
                flags: 0x1043,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1001),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 58,
                ifname: "hs".into(),
                mac: None,
                mtu: 65536,
                flags: 0x1043,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1002),
            }),
            NetlinkEvent::NewRoute(RouteInfo {
                table: "internet".into(),
                prefix: RoutePrefix::try_new("198.18.0.0".parse().unwrap(), 22).unwrap(),
                protocol: "static".into(),
                action: RouteAction::Blackhole,
            }),
            NetlinkEvent::NewRoute(RouteInfo {
                table: "internet".into(),
                prefix: RoutePrefix::try_new("198.18.0.12".parse().unwrap(), 32).unwrap(),
                protocol: "bgp".into(),
                action: RouteAction::Connected { dev: "hs".into() },
            }),
        ];

        rec.apply_snapshot_events(&mut dry, events).unwrap();
        let internet_vrf = *rec.report.vrfs.get("internet").unwrap();
        let leaked = RoutePrefix::try_new("198.18.0.12".parse().unwrap(), 32).unwrap();
        assert!(dry.l3_routes.iter().any(|r| {
            r.vrf.as_raw() == internet_vrf
                && r.prefix == leaked
                && r.target == RouteTarget::Trap(StaticTrapId::SubnetArp)
        }));
    }

    #[test]
    fn subinterface_vrf_enslavement_updates_rif_without_duplicate_vlan_xlate() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        assert!(RifId::try_new(0).is_err());

        // 1. Live netlink creates VLAN subinterface BEFORE enslaving it to vrf hs
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 100,
                ifname: "swp30s1.10".to_string(),
                kind: LinkKind::Vlan,
                flags: 1,
                mtu: 1500,
                mac: None,
                master_ifname: None,
                link_ifname: Some("swp30s1".to_string()),
                vlan_id: Some(ExternalVid::try_new(10).unwrap()),
                vrf_table: None,
            }),
        )
        .unwrap();

        let si_before = rec.switch_intfs.get("swp30s1.10").unwrap().clone();
        assert!(si_before.rif_id.as_raw() >= 1);
        assert_eq!(si_before.vrf.as_raw(), 0);
        assert_eq!(dry.vlan_translates.len(), 1);

        // Local fe80:: address arrives before enslavement
        let local_ll: IpAddr = "fe80::b6a9:fcff:fed5:b450".parse().unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 100,
                ifname: "swp30s1.10".to_string(),
                addr: local_ll,
                prefix_len: 64,
                scope: "link".to_string(),
            }),
        )
        .unwrap();

        // 2. VRF hs created and swp30s1.10 enslaved to master=hs
        rec.apply_event(
            &mut dry,
            NetlinkEvent::VrfTable {
                name: "hs".to_string(),
                table: 1003,
            },
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 99,
                ifname: "hs".to_string(),
                kind: LinkKind::Vrf,
                flags: 1,
                mtu: 65536,
                mac: None,
                master_ifname: None,
                link_ifname: None,
                vlan_id: None,
                vrf_table: Some(1003),
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 100,
                ifname: "swp30s1.10".to_string(),
                kind: LinkKind::Vlan,
                flags: 1,
                mtu: 1500,
                mac: None,
                master_ifname: Some("hs".to_string()),
                link_ifname: Some("swp30s1".to_string()),
                vlan_id: Some(ExternalVid::try_new(10).unwrap()),
                vrf_table: None,
            }),
        )
        .unwrap();

        let hs_vrf = *rec.report.vrfs.get("hs").unwrap();
        let si_after = rec.switch_intfs.get("swp30s1.10").unwrap();
        assert_eq!(si_after.rif_id, si_before.rif_id);
        assert_eq!(si_after.vlan, si_before.vlan);
        assert_eq!(si_after.vrf.as_raw(), hs_vrf);
        assert_eq!(dry.vlan_translates.len(), 1);
        assert_eq!(dry.l3_intfs.get(&si_after.rif_id).unwrap().vrf.as_raw(), hs_vrf);
        assert_eq!(dry.l3_ingresses.get(&si_after.rif_id).unwrap().vrf.as_raw(), hs_vrf);
        assert_eq!(dry.vlan_controls.get(&si_after.vlan).unwrap().0.as_raw(), hs_vrf);
        assert!(dry.l3_routes.iter().any(|r| {
            r.vrf.as_raw() == hs_vrf
                && r.prefix == RoutePrefix::try_new(local_ll, 128).unwrap()
                && r.target == RouteTarget::Trap(StaticTrapId::LocalCpu)
        }));
    }

    #[test]
    fn late_vrf_enslavement_purges_old_vrf_traps_and_hosts_before_new_vrf() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();

        // Create subinterface in default VRF 0 first
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 100,
                ifname: "swp30s1.10".to_string(),
                kind: LinkKind::Vlan,
                flags: 1,
                mtu: 1500,
                mac: None,
                master_ifname: None,
                link_ifname: Some("swp30s1".to_string()),
                vlan_id: Some(ExternalVid::try_new(10).unwrap()),
                vrf_table: None,
            }),
        )
        .unwrap();

        let local_ll_v6: Ipv6Addr = "fe80::b6a9:fcff:fed5:b450".parse().unwrap();
        let local_ll = IpAddr::V6(local_ll_v6);
        let global_ip: IpAddr = "10.10.10.1".parse().unwrap();
        let neigh_ip: IpAddr = "10.10.10.2".parse().unwrap();

        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 100,
                ifname: "swp30s1.10".to_string(),
                addr: local_ll,
                prefix_len: 64,
                scope: "link".to_string(),
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 100,
                ifname: "swp30s1.10".to_string(),
                addr: global_ip,
                prefix_len: 24,
                scope: "global".to_string(),
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewNeigh(NeighInfo {
                ifindex: 100,
                dev: "swp30s1.10".to_string(),
                dst: neigh_ip,
                lladdr: Some(mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])),
                is_permanent: false,
                is_failed: false,
            }),
        )
        .unwrap();

        let expected_fe80 = RoutePrefix::Specific(SpecificPrefix::host_v6(local_ll_v6));
        assert!(dry.l3_routes.iter().any(|r| r.vrf.as_raw() == 0 && r.prefix == expected_fe80));
        assert!(dry.l3_hosts.iter().any(|h| h.vrf.as_raw() == 0 && h.addr == global_ip));
        assert!(dry.l3_hosts.iter().any(|h| h.vrf.as_raw() == 0 && h.addr == neigh_ip));
        assert_eq!(rec.report.host_entries_count, 2);

        // Late enslavement to vrf hs
        rec.apply_event(
            &mut dry,
            NetlinkEvent::VrfTable {
                name: "hs".to_string(),
                table: 1003,
            },
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 99,
                ifname: "hs".to_string(),
                kind: LinkKind::Vrf,
                flags: 1,
                mtu: 65536,
                mac: None,
                master_ifname: None,
                link_ifname: None,
                vlan_id: None,
                vrf_table: Some(1003),
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 100,
                ifname: "swp30s1.10".to_string(),
                kind: LinkKind::Vlan,
                flags: 1,
                mtu: 1500,
                mac: None,
                master_ifname: Some("hs".to_string()),
                link_ifname: Some("swp30s1".to_string()),
                vlan_id: Some(ExternalVid::try_new(10).unwrap()),
                vrf_table: None,
            }),
        )
        .unwrap();

        let hs_vrf = *rec.report.vrfs.get("hs").unwrap();
        assert!(dry.l3_route_deletes.contains(&DeletableRoute {
            vrf: VrfId::Default,
            prefix: SpecificPrefix::host_v6(local_ll_v6),
        }));
        assert!(!dry.l3_routes.iter().any(|r| r.vrf.as_raw() == 0 && r.prefix == expected_fe80));
        assert!(dry.l3_routes.iter().any(|r| {
            r.vrf.as_raw() == hs_vrf
                && r.prefix == expected_fe80
                && r.target == RouteTarget::Trap(StaticTrapId::LocalCpu)
        }));
        assert!(dry.l3_host_deletes.iter().any(|(vrf, ip)| vrf.as_raw() == 0 && *ip == global_ip));
        assert!(dry.l3_host_deletes.iter().any(|(vrf, ip)| vrf.as_raw() == 0 && *ip == neigh_ip));
        assert!(!dry.l3_hosts.iter().any(|h| h.vrf.as_raw() == 0 && h.addr == global_ip));
        assert!(!dry.l3_hosts.iter().any(|h| h.vrf.as_raw() == 0 && h.addr == neigh_ip));
        assert!(dry.l3_hosts.iter().any(|h| {
            h.vrf.as_raw() == hs_vrf && h.addr == global_ip && h.target == HostTarget::LocalCpuTrap
        }));
        assert!(dry.l3_hosts.iter().any(|h| h.vrf.as_raw() == hs_vrf && h.addr == neigh_ip));
        assert!(!rec.local_fe80_traps.contains(&(0, local_ll_v6)));
        assert!(rec.local_fe80_traps.contains(&(hs_vrf, local_ll_v6)));
        assert_eq!(rec.report.host_entries_count, 2);
    }

    #[test]
    fn poll_and_write_port_stats_with_proc_dev_preserves_inode_and_formats_16_columns() {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;

        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();

        dry.mock_port_speeds_mbps.insert(lp(123), 25_000);
        dry.mock_port_link_up.insert(lp(123), true);
        dry.mock_port_link_up.insert(lp(124), false);

        let base = std::env::temp_dir().join(format!(
            "lypy-switchd-stats-inode-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let json_path = base.join("port-stats.json");
        let proc_dev_path = base.join("proc/net/dev");

        rec.poll_and_write_port_stats_with_proc_dev(&mut dry, &json_path, &proc_dev_path)
            .unwrap();
        #[cfg(unix)]
        let ino_first = fs::metadata(&proc_dev_path).unwrap().ino();

        dry.mock_port_speeds_mbps.insert(lp(123), 100_000);
        rec.poll_and_write_port_stats_with_proc_dev(&mut dry, &json_path, &proc_dev_path)
            .unwrap();
        #[cfg(unix)]
        {
            let ino_second = fs::metadata(&proc_dev_path).unwrap().ino();
            assert_eq!(ino_first, ino_second, "proc/net/dev inode must stay constant across polls");
        }

        let json_txt = fs::read_to_string(&json_path).unwrap();
        for key in [
            "\"rx_bytes\":",
            "\"tx_bytes\":",
            "\"rx_packets\":",
            "\"tx_packets\":",
            "\"rx_multicast\":",
            "\"tx_multicast\":",
            "\"rx_dropped\":",
            "\"tx_dropped\":",
            "\"rx_errors\":",
            "\"tx_errors\":",
            "\"rx_dot1d_discards\":",
            "\"rx_ip_discards\":",
            "\"rx_ip_hdr_errors\":",
            "\"rx_drop_events\":",
            "\"rx_drop_ripd4\":",
            "\"rx_drop_ripd6\":",
            "\"rx_drop_vlandr\":",
            "\"rx_drop_rdrop\":",
            "\"rx_drop_rfildr\":",
            "\"rx_drop_rportd_pdisc\":",
            "\"rx_l3_ttl_punts\":",
            "\"oper_up\":true",
            "\"oper_up\":false",
            "\"speed_mbps\":100000",
        ] {
            assert!(json_txt.contains(key), "missing JSON field {} in {}", key, json_txt);
        }

        let proc_txt = fs::read_to_string(&proc_dev_path).unwrap();
        let lines: Vec<&str> = proc_txt.lines().collect();
        assert!(lines.len() >= 2 + rec.port_map.len());
        assert!(lines[0].starts_with("Inter-|"));
        assert!(lines[1].contains("bytes") && lines[1].contains("multicast"));
        for row in &lines[2..] {
            let (ifname, rest) = row.split_once(':').expect("ifname: cols");
            assert!(rec.port_map.contains_key(ifname.trim()));
            let cols: Vec<&str> = rest.split_whitespace().collect();
            assert_eq!(cols.len(), 16, "expected 16 columns in row: {}", row);
            assert!(cols.iter().all(|c| c.parse::<u64>().is_ok()));
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn handle_bridge_vlan_installs_untagged_pvid_knet_mapping() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();

        let bvid_1122 = BridgeVid::try_new(1122).unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s0".to_string(),
                vlans: vec![bvid_1122],
                untagged_vlans: vec![bvid_1122],
                pvid: Some(bvid_1122),
            }),
        )
        .unwrap();

        assert_eq!(
            dry.knet_vlan_xlates.get(&("swp31s0".to_string(), 1122)),
            Some(&0)
        );
        assert!(rec
            .knet_vlan_mappings
            .get("swp31s0")
            .unwrap()
            .contains(&KnetVlanMapping::BridgeUntaggedPvid(bvid_1122)));

        // Tagged-only bridge port must not install BridgeUntaggedPvid
        rec.apply_event(
            &mut dry,
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s1".to_string(),
                vlans: vec![bvid_1122],
                untagged_vlans: vec![],
                pvid: Some(bvid_1122),
            }),
        )
        .unwrap();
        assert!(!dry.knet_vlan_xlates.contains_key(&("swp31s1".to_string(), 1122)));
    }

    #[test]
    fn tc_changed_replays_active_knet_vlan_mappings_for_port() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();

        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 50,
                ifname: "swp30s1".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x50])),
                mtu: 9000,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 81,
                ifname: "swp30s1.20".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x50])),
                mtu: 9000,
                flags: 1,
                link_ifname: Some("swp30s1".to_string()),
                master_ifname: None,
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(20).unwrap()),
                vrf_table: None,
            }),
        )
        .unwrap();

        let pvid_raw = lp(123).internal_pvid().as_u16();
        assert_eq!(dry.knet_vlan_xlates.get(&("swp30s1".to_string(), pvid_raw)), Some(&0));
        assert_eq!(dry.knet_vlan_xlates.get(&("swp30s1".to_string(), 3731)), Some(&20));

        // Simulate external tc flush and verify TcChanged self-heals all mappings
        dry.knet_vlan_xlates.clear();
        assert!(dry.knet_vlan_xlates.is_empty());

        rec.apply_event(&mut dry, NetlinkEvent::TcChanged { ifindex: 50 }).unwrap();
        assert_eq!(dry.knet_vlan_xlates.get(&("swp30s1".to_string(), pvid_raw)), Some(&0));
        assert_eq!(dry.knet_vlan_xlates.get(&("swp30s1".to_string(), 3731)), Some(&20));

        // Unknown ifindex is a harmless no-op
        rec.apply_event(&mut dry, NetlinkEvent::TcChanged { ifindex: 999 }).unwrap();
    }

    #[test]
    fn bootstrap_loads_sflow_rate_from_bcm_config_root() {
        let base = std::env::temp_dir().join(format!(
            "lypy-switchd-sflow-root-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let conf_dir = base.join("etc/lypy-switchd");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::write(
            conf_dir.join("sflow.conf"),
            "sflow {\n  sampling = 2048\n}\n",
        )
        .unwrap();

        let bcm_cfg_path = conf_dir.join("config.bcm");
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), bcm_cfg_path.to_str().unwrap())
            .unwrap();

        assert_eq!(rec.report.sflow_rate, 2048);
        assert_eq!(dry.sflow_rates.len(), 5);
        assert!(dry.sflow_rates.values().all(|&r| r == 2048));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn bootstrap_without_datapath_cmds_uses_native_sdk_and_creates_knet_before_tc_xlate() {
        let mut cfg = sample_cfg();
        cfg.datapath_cmds.clear();

        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &cfg, "/run/lypy-switchd/config.bcm")
            .unwrap();

        assert!(dry.diag_cmds.is_empty(), "expected zero sh_process_command calls");
        assert_eq!(rec.report.datapath_cmds_count, 0);
        assert_eq!(
            dry.switch_controls.get(&crate::sdk::BCM_SWITCH_HASH_L3),
            Some(&crate::sdk::BCM_HASH_CRC16L_ARG)
        );
        for p in &cfg.porttab {
            assert_eq!(dry.port_pause.get(&p.logical_port), Some(&(false, false)));
            assert_eq!(dry.port_untagged_priority.get(&p.logical_port), Some(&0));

            let netif_pos = dry
                .ops_log
                .iter()
                .position(|s| s.starts_with(&format!("knet_netif_create(ifname={},", p.linux_intf)))
                .expect("knet_netif_create logged");
            let xlate_pos = dry
                .ops_log
                .iter()
                .position(|s| s.starts_with(&format!("knet_vlan_xlate_set(ifname={},", p.linux_intf)))
                .expect("knet_vlan_xlate_set logged");
            assert!(
                netif_pos < xlate_pos,
                "knet_netif_create ({}) must precede knet_vlan_xlate_set ({}) for {}",
                netif_pos,
                xlate_pos,
                p.linux_intf
            );
        }
    }

    #[test]
    fn my_station_tcam_wildcard_arp_has_lower_priority_than_router_macs() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm")
            .unwrap();

        let wildcard = dry
            .l2_stations
            .iter()
            .find(|s| s.dst_mac == [0xff; 6] && s.dst_mac_mask == [0xff; 6])
            .cloned()
            .expect("broadcast ARP station entry installed during bootstrap");
        assert_eq!(wildcard.flags, ffi::BCM_L2_STATION_ARP_RARP);
        assert_eq!(wildcard.priority, L2_STATION_PRIO_WILDCARD_ARP);

        let router_mac = UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x01, 0xdf]).unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 10,
                ifname: "n3".to_string(),
                mac: None,
                mtu: 65536,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1005),
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 20,
                ifname: "swp2s0".to_string(),
                mac: Some(router_mac),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("n3".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
        )
        .unwrap();

        let exact_matches: Vec<_> = dry
            .l2_stations
            .iter()
            .filter(|s| s.dst_mac == router_mac.as_bytes() && s.dst_mac_mask == [0xff; 6])
            .collect();
        assert_eq!(exact_matches.len(), 1);
        let exact = exact_matches[0];
        assert_eq!(
            exact.flags,
            ffi::BCM_L2_STATION_IPV4 | ffi::BCM_L2_STATION_IPV6 | ffi::BCM_L2_STATION_ARP_RARP
        );
        assert!(
            exact.priority > wildcard.priority,
            "exact router MAC prio ({}) must exceed broadcast ARP prio ({})",
            exact.priority,
            wildcard.priority
        );
    }

    #[test]
    fn my_station_tcam_underlay_capable_board_skips_broadcast_arp_and_programs_both_tables() {
        let mut cfg = sample_cfg();
        cfg.bcm_params.insert("riot_enable".to_string(), "1".to_string());
        cfg.bcm_params.insert("l3_ecmp_levels".to_string(), "2".to_string());

        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &cfg, "/etc/lypy-switchd/config.bcm").unwrap();
        assert!(dry.l2_stations.is_empty());

        let router_mac = UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x7b]).unwrap();
        rec.ensure_station_mac(&mut dry, router_mac).unwrap();
        let base_flags =
            ffi::BCM_L2_STATION_IPV4 | ffi::BCM_L2_STATION_IPV6 | ffi::BCM_L2_STATION_ARP_RARP;
        assert_eq!(dry.l2_stations.len(), 2);
        assert_eq!(dry.l2_stations[0].flags, base_flags | ffi::BCM_L2_STATION_UNDERLAY);
        assert_eq!(dry.l2_stations[1].flags, base_flags);
    }

    #[test]
    fn local_ipv4_defip_trap_vrf_migration_deladdr_and_nexthop_ref_connected_route() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm")
            .unwrap();

        let local_v4: Ipv4Addr = "10.255.255.252".parse().unwrap();
        let host_prefix = RoutePrefix::Specific(SpecificPrefix::host_v4(local_v4));
        let subnet_prefix = RoutePrefix::Specific(SpecificPrefix::try_v4(local_v4, 31).unwrap());
        let nh78 = NexthopId::try_new(78).unwrap();

        // 1. Subinterface swp30s1.10 starts in VRF 0 with local IPv4 -> /32 L3_DEFIP LocalCpu trap installed,
        //    then moves to VRF hs -> old VRF 0 /32 trap deleted and new VRF hs /32 trap installed.
        let subif_v4: Ipv4Addr = "10.10.1.1".parse().unwrap();
        let subif_host = RoutePrefix::Specific(SpecificPrefix::host_v4(subif_v4));
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 21,
                ifname: "swp30s1.10".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x4f]).unwrap()),
                mtu: 1500,
                flags: 1,
                link_ifname: Some("swp30s1".to_string()),
                master_ifname: None,
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(10).unwrap()),
                vrf_table: None,
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 21,
                ifname: "swp30s1.10".to_string(),
                addr: IpAddr::V4(subif_v4),
                prefix_len: 24,
                scope: "global".to_string(),
            }),
        )
        .unwrap();
        assert!(rec.local_v4_traps.contains(&(0, subif_v4)));
        assert!(dry.l3_routes.iter().any(|r| {
            r.vrf.as_raw() == 0
                && r.prefix == subif_host
                && r.target == RouteTarget::Trap(StaticTrapId::LocalCpu)
        }));

        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 11,
                ifname: "hs".to_string(),
                mac: None,
                mtu: 65536,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1001),
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 21,
                ifname: "swp30s1.10".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x4f]).unwrap()),
                mtu: 1500,
                flags: 1,
                link_ifname: Some("swp30s1".to_string()),
                master_ifname: Some("hs".to_string()),
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(10).unwrap()),
                vrf_table: None,
            }),
        )
        .unwrap();
        let hs_vrf = *rec.report.vrfs.get("hs").unwrap();
        assert!(!rec.local_v4_traps.contains(&(0, subif_v4)));
        assert!(rec.local_v4_traps.contains(&(hs_vrf, subif_v4)));
        assert!(!dry.l3_routes.iter().any(|r| r.vrf.as_raw() == 0 && r.prefix == subif_host));
        assert!(dry.l3_routes.iter().any(|r| {
            r.vrf.as_raw() == hs_vrf
                && r.prefix == subif_host
                && r.target == RouteTarget::Trap(StaticTrapId::LocalCpu)
        }));

        // 2. Untagged routed swp2s0 in VRF n3 with local IPv4 10.255.255.252/31
        rec.apply_event(
            &mut dry,
            NetlinkEvent::VrfTable {
                name: "n3".to_string(),
                table: 1005,
            },
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 10,
                ifname: "n3".to_string(),
                mac: None,
                mtu: 65536,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1005),
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 20,
                ifname: "swp2s0".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x01, 0xdf]).unwrap()),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("n3".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 20,
                ifname: "swp2s0".to_string(),
                addr: IpAddr::V4(local_v4),
                prefix_len: 31,
                scope: "global".to_string(),
            }),
        )
        .unwrap();

        let n3_vrf = *rec.report.vrfs.get("n3").unwrap();
        assert!(rec.local_v4_traps.contains(&(n3_vrf, local_v4)));
        assert!(dry.l3_routes.iter().any(|r| {
            r.vrf.as_raw() == n3_vrf
                && r.prefix == host_prefix
                && r.target == RouteTarget::Trap(StaticTrapId::LocalCpu)
        }));

        // 3. FRR 8.4.4 installs connected 10.255.255.252/31 via NexthopRef(78) { dev: swp2s0, gateway: None }
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewNexthop(NexthopInfo {
                id: nh78,
                spec: NexthopSpec::Single {
                    dev: "swp2s0".to_string(),
                    gateway: None,
                },
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewRoute(RouteInfo {
                table: "n3".to_string(),
                prefix: subnet_prefix,
                action: RouteAction::NexthopRef(nh78),
                protocol: "kernel".to_string(),
            }),
        )
        .unwrap();
        assert!(dry.l3_routes.iter().any(|r| {
            r.vrf.as_raw() == n3_vrf
                && r.prefix == subnet_prefix
                && r.target == RouteTarget::Trap(StaticTrapId::SubnetArp)
        }));
        assert_eq!(rec.report.unresolved_routes, 0);

        // 4. RTM_DELADDR cleans up the /32 L3_DEFIP trap
        rec.apply_event(
            &mut dry,
            NetlinkEvent::DelAddr(AddrInfo {
                ifindex: 20,
                ifname: "swp2s0".to_string(),
                addr: IpAddr::V4(local_v4),
                prefix_len: 31,
                scope: "global".to_string(),
            }),
        )
        .unwrap();
        assert!(!rec.local_v4_traps.contains(&(n3_vrf, local_v4)));
        assert!(!dry.l3_routes.iter().any(|r| r.vrf.as_raw() == n3_vrf && r.prefix == host_prefix));
    }

    #[test]
    fn bridge_vlan_del_updates_tc_pop_filter_and_filters_svi_members_by_bvid() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm")
            .unwrap();

        let p126 = LogicalPort::try_new(126).unwrap();
        let p127 = LogicalPort::try_new(127).unwrap();
        let bvid_1 = BridgeVid::VLAN_1;
        let bvid_1121 = BridgeVid::try_new(1121).unwrap();
        let bvid_1122 = BridgeVid::try_new(1122).unwrap();

        // Initially bootstrap installed PortInternalVid pop filters (3726 on swp31s0, 3727 on swp31s1)
        assert_eq!(rec.active_tc_pop_vid.get(&p126), Some(&3726));
        assert_eq!(rec.active_tc_pop_vid.get(&p127), Some(&3727));

        // Create br-wan and enslave swp31s0 & swp31s1
        for ev in [
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 30,
                ifname: "br-wan".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x53]).unwrap()),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Bridge,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 31,
                ifname: "swp31s0".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x53]).unwrap()),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("br-wan".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 32,
                ifname: "swp31s1".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x54]).unwrap()),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("br-wan".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
        ] {
            rec.apply_event(&mut dry, ev).unwrap();
        }

        // Kernel installs default VID 1 PVID untagged on both ports
        rec.apply_event(
            &mut dry,
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s0".to_string(),
                vlans: vec![bvid_1],
                untagged_vlans: vec![bvid_1],
                pvid: Some(bvid_1),
            }),
        )
        .unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s1".to_string(),
                vlans: vec![bvid_1],
                untagged_vlans: vec![bvid_1],
                pvid: Some(bvid_1),
            }),
        )
        .unwrap();
        assert_eq!(rec.active_tc_pop_vid.get(&p127), Some(&1));
        assert!(!dry.knet_vlan_xlates.contains_key(&("swp31s1".to_string(), 3727)));

        // ifupdown2 deletes VID 1 from swp31s1 and adds access VID 1122 PVID untagged
        rec.apply_event(
            &mut dry,
            NetlinkEvent::BridgeVlanDel {
                ifname: "swp31s1".to_string(),
                vids: vec![bvid_1],
            },
        )
        .unwrap();
        assert_eq!(dry.port_untagged_vlan.get(&p127), Some(&PortPvid::Internal(p127.internal_pvid())));
        assert_eq!(rec.active_tc_pop_vid.get(&p127), Some(&3727));
        assert!(
            !dry.vlan_ports
                .get(&bvid_1.as_u16())
                .is_some_and(|(m, _)| m.contains(&p127.as_raw()))
        );

        rec.apply_event(
            &mut dry,
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s1".to_string(),
                vlans: vec![bvid_1122],
                untagged_vlans: vec![bvid_1122],
                pvid: Some(bvid_1122),
            }),
        )
        .unwrap();
        assert_eq!(rec.active_tc_pop_vid.get(&p127), Some(&1122));
        assert_eq!(dry.knet_vlan_xlates.get(&("swp31s1".to_string(), 1122)), Some(&0));
        assert!(!dry.knet_vlan_xlates.contains_key(&("swp31s1".to_string(), 3727)));
        assert!(!dry.knet_vlan_xlates.contains_key(&("swp31s1".to_string(), 1)));

        // ifupdown2 adds trunk VID 1121 tagged on swp31s0 (keeping pvid=1 untagged)
        rec.apply_event(
            &mut dry,
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s0".to_string(),
                vlans: vec![bvid_1121],
                untagged_vlans: vec![],
                pvid: None,
            }),
        )
        .unwrap();
        assert_eq!(rec.active_tc_pop_vid.get(&p126), Some(&1));

        // Create SVI br-wan.1121 -> members must ONLY contain swp31s0 (126), NOT swp31s1 (127)!
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 33,
                ifname: "br-wan.1121".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x53]).unwrap()),
                mtu: 1500,
                flags: 1,
                link_ifname: Some("br-wan".to_string()),
                master_ifname: None,
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(1121).unwrap()),
                vrf_table: None,
            }),
        )
        .unwrap();

        let svi = rec.switch_intfs.get("br-wan.1121").expect("br-wan.1121 RIF created");
        match &svi.egress {
            InterfaceEgress::BridgeSvi { vid, members } => {
                assert_eq!(*vid, bvid_1121);
                assert_eq!(members.iter().copied().collect::<Vec<_>>(), vec![p126]);
            }
            other => panic!("expected BridgeSvi, got {:?}", other),
        }

        // Create SVI br-wan.1122 -> members must ONLY contain swp31s1 (127), NOT swp31s0 (126)!
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 34,
                ifname: "br-wan.1122".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x54]).unwrap()),
                mtu: 1500,
                flags: 1,
                link_ifname: Some("br-wan".to_string()),
                master_ifname: None,
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(1122).unwrap()),
                vrf_table: None,
            }),
        )
        .unwrap();
        let svi1122 = rec.switch_intfs.get("br-wan.1122").expect("br-wan.1122 RIF created");
        match &svi1122.egress {
            InterfaceEgress::BridgeSvi { vid, members } => {
                assert_eq!(*vid, bvid_1122);
                assert_eq!(members.iter().copied().collect::<Vec<_>>(), vec![p127]);
            }
            other => panic!("expected BridgeSvi, got {:?}", other),
        }
    }

    #[test]
    fn ensure_station_mac_programs_l2_cache_router_mac_idempotently() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        let rmac1 = UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x53]).unwrap();
        let rmac2 = UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x54]).unwrap();

        rec.ensure_station_mac(&mut dry, rmac1).unwrap();
        rec.ensure_station_mac(&mut dry, rmac1).unwrap();
        rec.ensure_station_mac(&mut dry, rmac2).unwrap();

        assert_eq!(dry.l2_cache_macs, vec![rmac1, rmac2]);
        assert_eq!(rec.l2_cache_macs.get(&rmac1), Some(&0));
        assert_eq!(rec.l2_cache_macs.get(&rmac2), Some(&1));

        dry.l2_cache_delete(0, 0).unwrap();
        assert!(!dry.l2_cache_indices.contains_key(&0));
    }

    #[test]
    fn bootstrap_configures_rdbgc3_through_8_and_port_stats_emits_drop_counters() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();

        assert_eq!(
            dry.stat_custom_configs.get(&(-1, ffi::bcm_stat_val_e_snmpBcmCustomReceive3)),
            Some(&ffi::BCM_DBG_CNT_RIPD4)
        );
        assert_eq!(
            dry.stat_custom_configs.get(&(-1, ffi::bcm_stat_val_e_snmpBcmCustomReceive4)),
            Some(&ffi::BCM_DBG_CNT_RIPD6)
        );
        assert_eq!(
            dry.stat_custom_configs.get(&(-1, ffi::bcm_stat_val_e_snmpBcmCustomReceive5)),
            Some(&ffi::BCM_DBG_CNT_VLANDR)
        );
        assert_eq!(
            dry.stat_custom_configs.get(&(-1, ffi::bcm_stat_val_e_snmpBcmCustomReceive6)),
            Some(&ffi::BCM_DBG_CNT_RDROP)
        );
        assert_eq!(
            dry.stat_custom_configs.get(&(-1, ffi::bcm_stat_val_e_snmpBcmCustomReceive7)),
            Some(&ffi::BCM_DBG_CNT_RFILDR)
        );
        assert_eq!(
            dry.stat_custom_configs.get(&(-1, ffi::bcm_stat_val_e_snmpBcmCustomReceive8)),
            Some(&(ffi::BCM_DBG_CNT_RPORTD | ffi::BCM_DBG_CNT_PDISC))
        );

        let p123 = lp(123);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpDot1dPortInDiscards), 11);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpIpInDiscards), 22);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpIpInHdrErrors), 33);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpEtherStatsDropEvents), 44);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpBcmCustomReceive3), 55);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpBcmCustomReceive4), 66);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpBcmCustomReceive5), 77);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpBcmCustomReceive6), 88);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpBcmCustomReceive7), 99);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpBcmCustomReceive8), 111);

        let base = std::env::temp_dir().join(format!(
            "lypy-switchd-drop-counters-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let json_path = base.join("port-stats.json");
        let proc_dev_path = base.join("proc/net/dev");
        rec.poll_and_write_port_stats_with_proc_dev(&mut dry, &json_path, &proc_dev_path)
            .unwrap();

        let json_txt = fs::read_to_string(&json_path).unwrap();
        for expected in [
            "\"rx_dot1d_discards\":11",
            "\"rx_ip_discards\":22",
            "\"rx_ip_hdr_errors\":33",
            "\"rx_drop_events\":44",
            "\"rx_drop_ripd4\":55",
            "\"rx_drop_ripd6\":66",
            "\"rx_drop_vlandr\":77",
            "\"rx_drop_rdrop\":88",
            "\"rx_drop_rfildr\":99",
            "\"rx_drop_rportd_pdisc\":111",
        ] {
            assert!(json_txt.contains(expected), "missing {} in {}", expected, json_txt);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn del_link_tears_down_routed_subinterface_and_reuses_reclaimed_vid() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();

        let p123 = lp(123);
        let subif_link = LinkInfo {
            ifindex: 81,
            ifname: "swp30s1.20".to_string(),
            mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x50])),
            mtu: 9000,
            flags: 1,
            link_ifname: Some("swp30s1".to_string()),
            master_ifname: Some("hs".to_string()),
            kind: LinkKind::Vlan,
            vlan_id: Some(ExternalVid::try_new(20).unwrap()),
            vrf_table: None,
        };
        let events = vec![
            NetlinkEvent::VrfTable {
                name: "hs".to_string(),
                table: 1001,
            },
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 10,
                ifname: "hs".to_string(),
                mac: None,
                mtu: 65535,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1001),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 50,
                ifname: "swp30s1".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x50])),
                mtu: 9000,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(subif_link),
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 81,
                ifname: "swp30s1.20".to_string(),
                addr: "10.20.0.1".parse().unwrap(),
                prefix_len: 30,
                scope: "global".to_string(),
            }),
        ];
        rec.apply_snapshot_events(&mut dry, events).unwrap();

        let si = rec.switch_intfs.get("swp30s1.20").unwrap().clone();
        let subif_vid = match si.vlan {
            RifVlan::Subinterface(sv) => sv,
            other => panic!("expected Subinterface, got {:?}", other),
        };
        assert_eq!(subif_vid.as_u16(), 3731);
        assert_eq!(dry.vlan_translates.len(), 1);
        assert_eq!(dry.knet_vlan_xlates.get(&("swp30s1".to_string(), 3731)), Some(&20));
        assert!(dry.l3_intfs.contains_key(&si.rif_id));
        assert!(dry.l3_ingresses.contains_key(&si.rif_id));
        assert!(dry.l3_hosts.iter().any(|h| h.addr == "10.20.0.1".parse::<IpAddr>().unwrap()));

        // Delete swp30s1.20 via DelLink
        rec.apply_event(
            &mut dry,
            NetlinkEvent::DelLink {
                ifname: "swp30s1.20".to_string(),
                ifindex: 81,
            },
        )
        .unwrap();

        assert!(!rec.switch_intfs.contains_key("swp30s1.20"));
        assert!(!rec.links.contains_key("swp30s1.20"));
        assert!(!rec.addrs.contains_key("swp30s1.20"));
        assert_eq!(rec.report.l3_rifs_count, 0);
        assert!(dry.vlan_translates.is_empty());
        assert!(!dry.knet_vlan_xlates.contains_key(&("swp30s1".to_string(), 3731)));
        assert!(!dry.l3_intfs.contains_key(&si.rif_id));
        assert!(!dry.l3_ingresses.contains_key(&si.rif_id));
        assert!(!dry.l3_hosts.iter().any(|h| h.addr == "10.20.0.1".parse::<IpAddr>().unwrap()));
        assert!(rec.local_v4_traps.is_empty());
        assert!(matches!(rec.port_roles.get(&p123), Some(PortRole::Unconfigured { .. })));

        // Recreate swp30s1.25 -> must cleanly reuse reclaimed SubifInternalVid(3731)
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 82,
                ifname: "swp30s1.25".to_string(),
                mac: Some(mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x50])),
                mtu: 9000,
                flags: 1,
                link_ifname: Some("swp30s1".to_string()),
                master_ifname: Some("hs".to_string()),
                kind: LinkKind::Vlan,
                vlan_id: Some(ExternalVid::try_new(25).unwrap()),
                vrf_table: None,
            }),
        )
        .unwrap();

        let si2 = rec.switch_intfs.get("swp30s1.25").unwrap();
        assert_eq!(
            si2.vlan,
            RifVlan::Subinterface(rec.switch_intfs.get("swp30s1.25").map(|s| match s.vlan {
                RifVlan::Subinterface(v) => v,
                _ => unreachable!(),
            }).unwrap())
        );
        match si2.vlan {
            RifVlan::Subinterface(v) => assert_eq!(v.as_u16(), 3731),
            _ => unreachable!(),
        }
        assert_eq!(dry.knet_vlan_xlates.get(&("swp30s1".to_string(), 3731)), Some(&25));
        assert_eq!(dry.vlan_translates.len(), 1);
    }

    #[test]
    fn multi_bridge_flood_isolation_and_detachment() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();

        let p_wan0 = lp(126); // swp31s0
        let p_wan1 = lp(127); // swp31s1
        let p_lan0 = lp(123); // swp30s1
        let p_lan1 = lp(124); // swp30s2
        let block_flags = ffi::BCM_PORT_FLOOD_BLOCK_BCAST
            | ffi::BCM_PORT_FLOOD_BLOCK_UNKNOWN_UCAST
            | ffi::BCM_PORT_FLOOD_BLOCK_UNKNOWN_MCAST;
        let bvid_wan = BridgeVid::try_new(1121).unwrap();
        let bvid_lan = BridgeVid::try_new(1122).unwrap();

        let events = vec![
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 30,
                ifname: "br-wan".to_string(),
                mac: None,
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Bridge,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 31,
                ifname: "br-lan".to_string(),
                mac: None,
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Bridge,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 51,
                ifname: "swp31s0".to_string(),
                mac: None,
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("br-wan".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 52,
                ifname: "swp31s1".to_string(),
                mac: None,
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("br-wan".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 53,
                ifname: "swp30s1".to_string(),
                mac: None,
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("br-lan".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 54,
                ifname: "swp30s2".to_string(),
                mac: None,
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("br-lan".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s0".to_string(),
                vlans: vec![bvid_wan],
                untagged_vlans: vec![bvid_wan],
                pvid: Some(bvid_wan),
            }),
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s1".to_string(),
                vlans: vec![bvid_wan],
                untagged_vlans: vec![bvid_wan],
                pvid: Some(bvid_wan),
            }),
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp30s1".to_string(),
                vlans: vec![bvid_lan],
                untagged_vlans: vec![bvid_lan],
                pvid: Some(bvid_lan),
            }),
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp30s2".to_string(),
                vlans: vec![bvid_lan],
                untagged_vlans: vec![bvid_lan],
                pvid: Some(bvid_lan),
            }),
        ];
        rec.apply_snapshot_events(&mut dry, events).unwrap();

        // Intra-bridge flooding unblocked
        assert!(!dry.flood_blocks.contains(&(p_wan0, p_wan1, block_flags)));
        assert!(!dry.flood_blocks.contains(&(p_wan1, p_wan0, block_flags)));
        assert!(!dry.flood_blocks.contains(&(p_lan0, p_lan1, block_flags)));
        assert!(!dry.flood_blocks.contains(&(p_lan1, p_lan0, block_flags)));

        // Inter-bridge flooding strictly blocked
        for &w in &[p_wan0, p_wan1] {
            for &l in &[p_lan0, p_lan1] {
                assert!(dry.flood_blocks.contains(&(w, l, block_flags)));
                assert!(dry.flood_blocks.contains(&(l, w, block_flags)));
            }
        }

        // Detach swp31s1 via BridgeVlanDel removing its only VLAN
        rec.apply_event(
            &mut dry,
            NetlinkEvent::BridgeVlanDel {
                ifname: "swp31s1".to_string(),
                vids: vec![bvid_wan],
            },
        )
        .unwrap();
        assert!(matches!(
            rec.port_roles.get(&p_wan1),
            Some(PortRole::Unconfigured { internal_pvid }) if *internal_pvid == p_wan1.internal_pvid()
        ));
        assert!(dry.flood_blocks.contains(&(p_wan0, p_wan1, block_flags)));
        assert!(dry.flood_blocks.contains(&(p_wan1, p_wan0, block_flags)));

        // Detach swp30s2 via NewLink(master_ifname: None)
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 54,
                ifname: "swp30s2".to_string(),
                mac: None,
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
        )
        .unwrap();
        assert!(matches!(
            rec.port_roles.get(&p_lan1),
            Some(PortRole::Unconfigured { internal_pvid }) if *internal_pvid == p_lan1.internal_pvid()
        ));
        assert!(dry.flood_blocks.contains(&(p_lan0, p_lan1, block_flags)));
        assert!(dry.flood_blocks.contains(&(p_lan1, p_lan0, block_flags)));
    }

    #[test]
    fn vrf2_fe80_and_ff00_survive_del_route_for_interface_flap() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();

        let events = vec![
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 40,
                ifname: "internet".to_string(),
                mac: None,
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1001),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 41,
                ifname: "swp31s0".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x57]).unwrap()),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("internet".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
        ];
        rec.apply_snapshot_events(&mut dry, events).unwrap();
        let vrf = rec.vrf_registry.get("internet").unwrap();
        let fe80 = RoutePrefix::try_new("fe80::".parse().unwrap(), 64).unwrap();
        let ff00 = RoutePrefix::try_new("ff00::".parse().unwrap(), 8).unwrap();

        assert!(dry.l3_routes.iter().any(|r| r.vrf == vrf && r.prefix == fe80));
        assert!(dry.l3_routes.iter().any(|r| r.vrf == vrf && r.prefix == ff00));

        // Simulate kernel withdrawing fe80::/64 and ff00::/8 on interface down
        rec.apply_event(&mut dry, NetlinkEvent::DelRoute { table: "internet".to_string(), prefix: fe80 }).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::DelRoute { table: "internet".to_string(), prefix: ff00 }).unwrap();

        assert!(dry.l3_routes.iter().any(|r| r.vrf == vrf && r.prefix == fe80));
        assert!(dry.l3_routes.iter().any(|r| r.vrf == vrf && r.prefix == ff00));
        assert!(dry.l3_route_deletes.is_empty());
    }

    #[test]
    fn local_v4_and_v6_cpu_routes_install_in_defip_with_class_2() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();

        let v4_local: Ipv4Addr = "203.0.113.33".parse().unwrap();
        let v6_local: Ipv6Addr = "2001:db8:1::2".parse().unwrap();
        let v6_lo: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let events = vec![
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 40,
                ifname: "internet".to_string(),
                mac: None,
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Vrf,
                vlan_id: None,
                vrf_table: Some(1001),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 41,
                ifname: "swp31s0".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x57]).unwrap()),
                mtu: 1500,
                flags: 1,
                link_ifname: None,
                master_ifname: Some("internet".to_string()),
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 41,
                ifname: "swp31s0".to_string(),
                addr: IpAddr::V4(v4_local),
                prefix_len: 31,
                scope: "global".to_string(),
            }),
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 41,
                ifname: "swp31s0".to_string(),
                addr: IpAddr::V6(v6_local),
                prefix_len: 126,
                scope: "global".to_string(),
            }),
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 40,
                ifname: "internet".to_string(),
                addr: IpAddr::V6(v6_lo),
                prefix_len: 128,
                scope: "global".to_string(),
            }),
        ];
        rec.apply_snapshot_events(&mut dry, events).unwrap();
        let vrf = rec.vrf_registry.get("internet").unwrap();
        let p_v4 = RoutePrefix::Specific(SpecificPrefix::host_v4(v4_local));
        let p_v6 = RoutePrefix::Specific(SpecificPrefix::host_v6(v6_local));
        let p_lo = RoutePrefix::Specific(SpecificPrefix::host_v6(v6_lo));

        assert_eq!(dry.l3_route_classes.get(&(vrf.as_raw(), p_v4)), Some(&2));
        assert_eq!(dry.l3_route_classes.get(&(vrf.as_raw(), p_v6)), Some(&2));
        assert_eq!(dry.l3_route_classes.get(&(vrf.as_raw(), p_lo)), Some(&2));
        assert_eq!(dry.l3_host_classes.get(&(vrf.as_raw(), IpAddr::V4(v4_local))), Some(&2));
        assert_eq!(dry.l3_host_classes.get(&(vrf.as_raw(), IpAddr::V6(v6_local))), Some(&2));
        assert_eq!(dry.l3_host_classes.get(&(vrf.as_raw(), IpAddr::V6(v6_lo))), Some(&2));
        assert_eq!(dry.l3_route_classes.get(&(0, RoutePrefix::DefaultV6)), Some(&0));
        assert!(rec.local_v6_traps.contains(&(vrf.as_raw(), v6_local)));
        assert!(rec.local_v6_traps.contains(&(vrf.as_raw(), v6_lo)));
    }

    #[test]
    fn tc_chain100_offloads_bridge_svi_and_port_replaces_deletes_and_shows_stats() {
        use crate::types::{FieldRule, L4PortMatch, TcFlowerProto};

        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();

        let transit_a_pass = TcFlowerFilter {
            ifindex: 60,
            chain: TC_ACL_CHAIN,
            pref: 100,
            handle: 1,
            proto: TcFlowerProto::Ipv4,
            vlan_id: None,
            src_ip4: Some((Ipv4Addr::new(203, 0, 113, 32), Ipv4Addr::from(u32::MAX))),
            dst_ip4: None,
            src_ip6: None,
            dst_ip6: None,
            ip_proto: Some(6),
            l4_src_port: None,
            l4_dst_port: Some(L4PortMatch::Exact(179)),
            icmp_type_code: None,
            action: TcFlowerAction::Pass,
            unsupported_attrs: Vec::new(),
        };
        rec.apply_event(&mut dry, NetlinkEvent::TcFlowerAdd(transit_a_pass.clone())).unwrap();
        assert_eq!(rec.pending_tc_filters.len(), 1);
        assert!(rec.tc_acl_entries.is_empty());

        let events = vec![
            NetlinkEvent::VrfTable { name: "internet".to_string(), table: 1001 },
            NetlinkEvent::VrfTable { name: "n3".to_string(), table: 1002 },
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 40, ifname: "internet".to_string(), flags: 1, mtu: 65575,
                mac: None, kind: LinkKind::Vrf, master_ifname: None, link_ifname: None, vlan_id: None, vrf_table: Some(1001),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 41, ifname: "n3".to_string(), flags: 1, mtu: 65575,
                mac: None, kind: LinkKind::Vrf, master_ifname: None, link_ifname: None, vlan_id: None, vrf_table: Some(1002),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 50, ifname: "br-wan".to_string(), flags: 1, mtu: 1500,
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x53]).unwrap()),
                kind: LinkKind::Bridge, master_ifname: None, link_ifname: None, vlan_id: None, vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 51, ifname: "swp31s0".to_string(), flags: 1, mtu: 1500,
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x53]).unwrap()),
                kind: LinkKind::Physical, master_ifname: Some("br-wan".to_string()), link_ifname: None, vlan_id: None, vrf_table: None,
            }),
            NetlinkEvent::BridgeVlan(BridgeVlanInfo {
                ifname: "swp31s0".to_string(),
                vlans: vec![BridgeVid::try_new(1121).unwrap()],
                untagged_vlans: vec![],
                pvid: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 60, ifname: "br-wan.1121".to_string(), flags: 1, mtu: 1500,
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x53]).unwrap()),
                kind: LinkKind::Vlan, master_ifname: Some("internet".to_string()),
                link_ifname: Some("br-wan".to_string()), vlan_id: Some(ExternalVid::try_new(1121).unwrap()), vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 7, ifname: "swp2s0".to_string(), flags: 1, mtu: 1500,
                mac: Some(UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x20]).unwrap()),
                kind: LinkKind::Physical, master_ifname: Some("n3".to_string()), link_ifname: None, vlan_id: None, vrf_table: None,
            }),
        ];
        rec.apply_snapshot_events(&mut dry, events).unwrap();

        assert!(rec.pending_tc_filters.is_empty());
        assert_eq!(rec.tc_acl_entries.len(), 1);
        let old_eid = rec.tc_acl_entries.get(&(60, 100, 1)).unwrap().eid;
        let hw_entry = dry.field_entries.iter().find(|e| e.entry_id == old_eid).unwrap();
        assert!(matches!(
            hw_entry.rule,
            FieldRule::Ipv4Sec {
                in_port: None,
                forwarding_vlan: Some(1121),
                ip_proto: Some(6),
                l4_dst_port: Some(L4PortMatch::Exact(179)),
                action: crate::types::FieldActionKind::Accept,
                ..
            }
        ));

        rec.apply_event(&mut dry, NetlinkEvent::TcFlowerAdd(transit_a_pass)).unwrap();
        let new_eid = rec.tc_acl_entries.get(&(60, 100, 1)).unwrap().eid;
        assert_ne!(old_eid, new_eid);
        assert!(dry.ops_log.iter().any(|s| s == &format!("field_entry_destroy(eid={})", old_eid)));

        let uplink_drop = TcFlowerFilter {
            ifindex: 7,
            chain: TC_ACL_CHAIN,
            pref: 110,
            handle: 1,
            proto: TcFlowerProto::Ipv4,
            vlan_id: None,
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
        rec.apply_event(&mut dry, NetlinkEvent::TcFlowerAdd(uplink_drop)).unwrap();
        let wn_eid = rec.tc_acl_entries.get(&(7, 110, 1)).unwrap().eid;
        let wn_hw = dry.field_entries.iter().find(|e| e.entry_id == wn_eid).unwrap();
        assert!(matches!(
            wn_hw.rule,
            FieldRule::Ipv4Sec {
                in_port: Some(lp),
                forwarding_vlan: None,
                action: crate::types::FieldActionKind::Drop,
                ..
            } if lp.as_raw() == 72
        ));

        dry.mock_field_entry_stats.insert(wn_eid, (42, 3360));
        let show = rec.format_tc_acl_show(&mut dry);
        assert!(show.contains("br-wan.1121"));
        assert!(show.contains("swp2s0"));
        assert!(show.contains("42"));
        assert!(show.contains("3360"));

        let bad = TcFlowerFilter {
            ifindex: 7,
            chain: TC_ACL_CHAIN,
            pref: 120,
            handle: 1,
            proto: TcFlowerProto::Ipv4,
            vlan_id: None,
            src_ip4: None,
            dst_ip4: None,
            src_ip6: None,
            dst_ip6: None,
            ip_proto: Some(6),
            l4_src_port: None,
            l4_dst_port: None,
            icmp_type_code: None,
            action: TcFlowerAction::Drop,
            unsupported_attrs: vec!["flower_attr=99".to_string()],
        };
        rec.apply_event(&mut dry, NetlinkEvent::TcFlowerAdd(bad)).unwrap();
        assert!(!rec.tc_acl_entries.contains_key(&(7, 120, 1)));

        rec.apply_event(&mut dry, NetlinkEvent::TcFlowerDel {
            ifindex: 7, chain: TC_ACL_CHAIN, pref: 110, handle: 0,
        }).unwrap();
        assert!(!rec.tc_acl_entries.contains_key(&(7, 110, 1)));
        assert!(rec.tc_acl_entries.contains_key(&(60, 100, 1)));

        rec.apply_event(&mut dry, NetlinkEvent::DelLink {
            ifindex: 60, ifname: "br-wan.1121".to_string(),
        }).unwrap();
        assert!(rec.tc_acl_entries.is_empty());
    }

    #[test]
    fn handle_del_route_preserves_owned_vrf_local_v4_and_v6_traps() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();
        let v4 = Ipv4Addr::new(203, 0, 113, 33);
        let v6 = Ipv6Addr::new(0x2001, 0x0668, 0, 3, 0xffff, 1, 0, 0x3b0e);
        let events = vec![
            NetlinkEvent::VrfTable { name: "internet".to_string(), table: 1001 },
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 40, ifname: "internet".to_string(), flags: 1, mtu: 65575,
                mac: None, kind: LinkKind::Vrf, master_ifname: None, link_ifname: None, vlan_id: None, vrf_table: Some(1001),
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 7, ifname: "swp2s0".to_string(), flags: 1, mtu: 1500,
                mac: Some(UnicastMac::try_new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]).unwrap()),
                kind: LinkKind::Physical, master_ifname: Some("internet".to_string()), link_ifname: None, vlan_id: None, vrf_table: None,
            }),
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 7, ifname: "swp2s0".to_string(), addr: IpAddr::V4(v4), prefix_len: 30, scope: "global".to_string(),
            }),
            NetlinkEvent::NewAddr(AddrInfo {
                ifindex: 7, ifname: "swp2s0".to_string(), addr: IpAddr::V6(v6), prefix_len: 126, scope: "global".to_string(),
            }),
        ];
        rec.apply_snapshot_events(&mut dry, events).unwrap();

        let vrf_id = rec.vrf_registry.get("internet").unwrap().as_raw();
        assert!(rec.local_v4_traps.contains(&(vrf_id, v4)));
        assert!(rec.local_v6_traps.contains(&(vrf_id, v6)));
        let ops_before = dry.ops_log.len();

        rec.apply_event(&mut dry, NetlinkEvent::DelRoute {
            table: "internet".to_string(),
            prefix: RoutePrefix::from_netlink(false, Some(IpAddr::V4(v4)), 32).unwrap(),
        }).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::DelRoute {
            table: "internet".to_string(),
            prefix: RoutePrefix::from_netlink(true, Some(IpAddr::V6(v6)), 128).unwrap(),
        }).unwrap();

        let del_ops: Vec<_> = dry.ops_log[ops_before..]
            .iter()
            .filter(|op| op.contains("l3_route_delete"))
            .collect();
        assert!(del_ops.is_empty(), "owned local traps must not be deleted by DelRoute: {:?}", del_ops);
    }

    #[test]
    fn tc_flower_8021q_on_routed_trunk_translates_ext_vid_to_internal_vid_or_rejects() {
        use crate::types::{FieldRule, L4PortMatch, TcFlowerProto};

        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();
        let events = vec![
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 7, ifname: "swp2s0".to_string(), flags: 1, mtu: 1500,
                mac: Some(UnicastMac::try_new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]).unwrap()),
                kind: LinkKind::Physical, master_ifname: None, link_ifname: None, vlan_id: None, vrf_table: None,
            }),
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 70, ifname: "swp2s0.20".to_string(), flags: 1, mtu: 1500,
                mac: Some(UnicastMac::try_new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]).unwrap()),
                kind: LinkKind::Vlan, master_ifname: None, link_ifname: Some("swp2s0".to_string()),
                vlan_id: Some(ExternalVid::try_new(20).unwrap()), vrf_table: None,
            }),
        ];
        rec.apply_snapshot_events(&mut dry, events).unwrap();

        let expected_int_vid = rec.switch_intfs.get("swp2s0.20").unwrap().vlan.as_u16();
        assert_ne!(expected_int_vid, 20);

        // Valid external VID 20 on RoutedTrunk physical port -> translated to SubifInternalVid
        let f_ok = TcFlowerFilter {
            ifindex: 7, chain: TC_ACL_CHAIN, pref: 100, handle: 1,
            proto: TcFlowerProto::Ipv4, vlan_id: Some(20),
            src_ip4: None, dst_ip4: None, src_ip6: None, dst_ip6: None,
            ip_proto: Some(6), l4_src_port: None, l4_dst_port: Some(L4PortMatch::Exact(179)),
            icmp_type_code: None, action: TcFlowerAction::Drop, unsupported_attrs: Vec::new(),
        };
        rec.apply_event(&mut dry, NetlinkEvent::TcFlowerAdd(f_ok)).unwrap();
        let installed = rec.tc_acl_entries.get(&(7, 100, 1)).expect("translated filter must install");
        let spec = dry.field_entries.iter().find(|e| e.entry_id == installed.eid).unwrap();
        match &spec.rule {
            FieldRule::Ipv4Sec { forwarding_vlan, .. } => assert_eq!(*forwarding_vlan, Some(expected_int_vid)),
            other => panic!("expected Ipv4Sec, got {:?}", other),
        }

        // Non-existent external VID 99 on RoutedTrunk physical port -> fails closed
        let f_bad = TcFlowerFilter {
            ifindex: 7, chain: TC_ACL_CHAIN, pref: 101, handle: 1,
            proto: TcFlowerProto::Ipv4, vlan_id: Some(99),
            src_ip4: None, dst_ip4: None, src_ip6: None, dst_ip6: None,
            ip_proto: Some(6), l4_src_port: None, l4_dst_port: Some(L4PortMatch::Exact(179)),
            icmp_type_code: None, action: TcFlowerAction::Drop, unsupported_attrs: Vec::new(),
        };
        rec.apply_event(&mut dry, NetlinkEvent::TcFlowerAdd(f_bad)).unwrap();
        assert!(!rec.tc_acl_entries.contains_key(&(7, 101, 1)));
    }

    #[test]
    fn adjust_l3_ttl_punt_drops_handles_zero_exact_split_and_poll_races() {
        assert_eq!(
            adjust_l3_ttl_punt_drops(100, 100, 30, 30, 30, 40, 0),
            (100, 100, 30, 30, 30, 40)
        );
        assert_eq!(
            adjust_l3_ttl_punt_drops(50, 50, 10, 10, 0, 0, 12),
            (38, 38, 10, 10, 0, 0)
        );
        assert_eq!(
            adjust_l3_ttl_punt_drops(150, 150, 40, 40, 40, 60, 100),
            (50, 50, 0, 0, 0, 0)
        );
        assert_eq!(
            adjust_l3_ttl_punt_drops(100, 100, 100, 100, 100, 0, 40),
            (60, 60, 60, 60, 60, 0)
        );
        assert_eq!(
            adjust_l3_ttl_punt_drops(100, 100, 5, 5, 0, 100, 40),
            (60, 60, 5, 5, 0, 60)
        );
        for (r4, r6, punts) in [(100, 50, 90), (7, 11, 13), (1, 10, 10), (10, 1, 10), (13, 17, 1)] {
            let (d, d1d, ipd, iph, a4, a6) =
                adjust_l3_ttl_punt_drops(200, 200, 150, 150, r4, r6, punts);
            assert_eq!(d, 200 - punts);
            assert_eq!(d1d, 200 - punts);
            assert_eq!(a4 + a6, (r4 + r6) - punts, "sum invariant failed for ({}, {}, {})", r4, r6, punts);
            assert!(a4 <= r4 && a6 <= r6);
            let ttl_v4 = r4 - a4;
            assert_eq!(ipd, 150 - ttl_v4);
            assert_eq!(iph, 150 - ttl_v4);
        }
        assert_eq!(
            adjust_l3_ttl_punt_drops(8, 8, 2, 2, 3, 4, 10),
            (0, 0, 0, 0, 0, 0)
        );
    }

    #[test]
    fn poll_port_stats_and_sflow_subtract_l3_ttl_punts_when_board_exposes_counter() {
        use crate::boards::{BoardCageWiring, ChassisHwState, EcmpAllocatorParams, SdkInitOps, SdkStatOps};
        use crate::config::{DevlinkConfig, PortEntry};
        use std::path::PathBuf;

        struct CustomTtlPuntBoard;
        impl SwitchBoard for CustomTtlPuntBoard {
            fn id(&self) -> &'static str { ALL_BOARDS[0].id() }
            fn name(&self) -> &'static str { ALL_BOARDS[0].name() }
            fn pci_device_id(&self) -> u16 { ALL_BOARDS[0].pci_device_id() }
            fn matches_sysfs_at(&self, sysfs_root: &Path) -> bool { ALL_BOARDS[0].matches_sysfs_at(sysfs_root) }
            fn matches_config_bcm(&self, raw: &str) -> bool { ALL_BOARDS[0].matches_config_bcm(raw) }
            fn cages(&self) -> &'static [BoardCageWiring] { ALL_BOARDS[0].cages() }
            fn non_port_valid_bits(&self) -> &'static [u16] { ALL_BOARDS[0].non_port_valid_bits() }
            fn render_bcm_config(&self, base_bcm: &str, devlink: &DevlinkConfig) -> Result<String, String> {
                ALL_BOARDS[0].render_bcm_config(base_bcm, devlink)
            }
            fn render_bcm_config_and_porttab(
                &self,
                base_bcm: &str,
                devlink: &DevlinkConfig,
            ) -> Result<(String, Vec<PortEntry>), String> {
                ALL_BOARDS[0].render_bcm_config_and_porttab(base_bcm, devlink)
            }
            fn init_asic(&self, unit: i32, ops: &mut dyn SdkInitOps) -> Result<(), SdkError> {
                ALL_BOARDS[0].init_asic(unit, ops)
            }
            fn configure_drop_counters(&self, unit: i32, ops: &mut dyn SdkStatOps) -> Result<(), SdkError> {
                ALL_BOARDS[0].configure_drop_counters(unit, ops)
            }
            fn l3_ttl_punt_stat_id(&self) -> Option<u32> {
                Some(ffi::bcm_stat_val_e_snmpBcmCustomReceive9)
            }
            fn ecmp_allocator_params(&self) -> EcmpAllocatorParams { ALL_BOARDS[0].ecmp_allocator_params() }
            fn onie_eeprom_paths(&self) -> &'static [&'static str] { ALL_BOARDS[0].onie_eeprom_paths() }
            fn qsfp_eeprom_path_at(&self, sysfs_root: &Path, runtime_dir: Option<&Path>, cage: u8) -> PathBuf {
                ALL_BOARDS[0].qsfp_eeprom_path_at(sysfs_root, runtime_dir, cage)
            }
            fn init_chassis_hw(&self, state: &mut ChassisHwState) -> Result<(), String> {
                ALL_BOARDS[0].init_chassis_hw(state)
            }
            fn poll_chassis_hw(&self, state: &mut ChassisHwState) -> Result<(), String> {
                ALL_BOARDS[0].poll_chassis_hw(state)
            }
        }
        static TEST_TTL_BOARD: CustomTtlPuntBoard = CustomTtlPuntBoard;

        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/lypy-switchd/config.bcm").unwrap();
        rec.apply_event(
            &mut dry,
            NetlinkEvent::NewLink(LinkInfo {
                ifindex: 50,
                ifname: "swp30s1".to_string(),
                mac: Some(UnicastMac::try_new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]).unwrap()),
                mtu: 9000,
                flags: 1,
                link_ifname: None,
                master_ifname: None,
                kind: LinkKind::Physical,
                vlan_id: None,
                vrf_table: None,
            }),
        )
        .unwrap();

        let p123 = lp(123);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpIfInDiscards), 150);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpDot1dPortInDiscards), 150);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpIpInDiscards), 80);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpIpInHdrErrors), 80);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpBcmCustomReceive3), 80);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpBcmCustomReceive4), 40);
        dry.mock_stats.insert((p123, ffi::bcm_stat_val_e_snmpBcmCustomReceive9), 90);

        let base_default = std::env::temp_dir().join(format!(
            "lypy-switchd-ttl-default-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base_default);
        let json_def = base_default.join("port-stats.json");
        let proc_def = base_default.join("proc/net/dev");
        rec.poll_and_write_port_stats_with_proc_dev(&mut dry, &json_def, &proc_def)
            .unwrap();
        let def_txt = fs::read_to_string(&json_def).unwrap();
        assert!(def_txt.contains(r#""rx_dropped":150"#));
        assert!(def_txt.contains(r#""rx_l3_ttl_punts":0"#));
        let snaps_def = rec.collect_sflow_counters(&mut dry).unwrap();
        let snap_def = snaps_def.iter().find(|s| s.ifindex == 50).unwrap();
        assert_eq!(snap_def.in_discards, 150);
        let _ = fs::remove_dir_all(&base_default);

        rec.board = &TEST_TTL_BOARD;
        let base_adj = std::env::temp_dir().join(format!(
            "lypy-switchd-ttl-adj-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base_adj);
        let json_adj = base_adj.join("port-stats.json");
        let proc_adj = base_adj.join("proc/net/dev");
        rec.poll_and_write_port_stats_with_proc_dev(&mut dry, &json_adj, &proc_adj)
            .unwrap();
        let adj_txt = fs::read_to_string(&json_adj).unwrap();
        for expected in [
            r#""rx_dropped":60"#,
            r#""rx_dot1d_discards":60"#,
            r#""rx_ip_discards":20"#,
            r#""rx_ip_hdr_errors":20"#,
            r#""rx_drop_ripd4":20"#,
            r#""rx_drop_ripd6":10"#,
            r#""rx_l3_ttl_punts":90"#,
        ] {
            assert!(adj_txt.contains(expected), "missing {} in {}", expected, adj_txt);
        }
        let proc_txt = fs::read_to_string(&proc_adj).unwrap();
        let row = proc_txt.lines().find(|l| l.contains("swp30s1:")).unwrap();
        let cols: Vec<&str> = row.split_once(':').unwrap().1.split_whitespace().collect();
        assert_eq!(cols[3], "60", "proc/net/dev rx drop column must be adjusted: {:?}", cols);

        let snaps_adj = rec.collect_sflow_counters(&mut dry).unwrap();
        let snap_adj = snaps_adj.iter().find(|s| s.ifindex == 50).unwrap();
        assert_eq!(snap_adj.in_discards, 60);
        let _ = fs::remove_dir_all(&base_adj);
    }

    #[test]
    fn live_mtu_updates_l3_rif_and_tracks_port_frame_max_floor_and_ceiling() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        let p123 = lp(123);
        let p126 = lp(126);

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 40, ifname: "hs".to_string(), mac: None, mtu: 65575, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Vrf, vlan_id: None, vrf_table: Some(1001),
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 10, ifname: "swp30s1".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        assert_eq!(dry.port_frame_max.get(&p123), Some(&9412));

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 11, ifname: "swp30s1.10".to_string(), mac: None, mtu: 9000, flags: 1,
            link_ifname: Some("swp30s1".to_string()), master_ifname: Some("hs".to_string()),
            kind: LinkKind::Vlan, vlan_id: Some(ExternalVid::try_new(10).unwrap()), vrf_table: None,
        })).unwrap();
        let rif_id = rec.switch_intfs.get("swp30s1.10").unwrap().rif_id;
        assert_eq!(dry.l3_intfs.get(&rif_id).unwrap().mtu, 9000);
        assert_eq!(dry.port_frame_max.get(&p123), Some(&9412));

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 11, ifname: "swp30s1.10".to_string(), mac: None, mtu: 9600, flags: 1,
            link_ifname: Some("swp30s1".to_string()), master_ifname: Some("hs".to_string()),
            kind: LinkKind::Vlan, vlan_id: Some(ExternalVid::try_new(10).unwrap()), vrf_table: None,
        })).unwrap();
        assert_eq!(rec.switch_intfs.get("swp30s1.10").unwrap().mtu, 9600);
        assert_eq!(dry.l3_intfs.get(&rif_id).unwrap().mtu, 9600);
        assert_eq!(dry.port_frame_max.get(&p123), Some(&9622));

        rec.apply_event(&mut dry, NetlinkEvent::DelLink { ifindex: 11, ifname: "swp30s1.10".to_string() }).unwrap();
        assert_eq!(dry.port_frame_max.get(&p123), Some(&9412));

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 50, ifname: "br-wan".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Bridge, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 51, ifname: "swp31s0".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: Some("br-wan".to_string()), kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 52, ifname: "br-wan.1121".to_string(), mac: None, mtu: 9500, flags: 1,
            link_ifname: Some("br-wan".to_string()), master_ifname: None, kind: LinkKind::Vlan,
            vlan_id: Some(ExternalVid::try_new(1121).unwrap()), vrf_table: None,
        })).unwrap();
        assert_eq!(dry.port_frame_max.get(&p126), Some(&9522));
    }

    #[test]
    fn bridge_cycling_flushes_fdb_handles_empty_svi_and_reclaims_rif_id() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        let p126 = lp(126);
        let p127 = lp(127);
        let bvid = BridgeVid::try_new(1121).unwrap();

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 50, ifname: "br-wan".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Bridge, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 51, ifname: "swp31s0".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: Some("br-wan".to_string()), kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 52, ifname: "swp31s1".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: Some("br-wan".to_string()), kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::BridgeVlan(BridgeVlanInfo {
            ifname: "swp31s0".to_string(), vlans: vec![bvid], untagged_vlans: vec![], pvid: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::BridgeVlan(BridgeVlanInfo {
            ifname: "swp31s1".to_string(), vlans: vec![bvid], untagged_vlans: vec![], pvid: None,
        })).unwrap();
        assert_eq!(rec.report.bridge_vlans_count, 2);

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 53, ifname: "br-wan.1121".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: Some("br-wan".to_string()), master_ifname: None, kind: LinkKind::Vlan,
            vlan_id: Some(ExternalVid::try_new(1121).unwrap()), vrf_table: None,
        })).unwrap();
        let first_rif = rec.switch_intfs.get("br-wan.1121").unwrap().rif_id;

        let m1 = mac([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
        let m2 = mac([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02]);
        dry.l2_fdb.insert((bvid, m1), p126);
        dry.l2_fdb.insert((bvid, m2), p127);

        rec.apply_event(&mut dry, NetlinkEvent::BridgeVlanDel {
            ifname: "swp31s0".to_string(), vids: vec![bvid],
        }).unwrap();
        assert!(!dry.l2_fdb.contains_key(&(bvid, m1)));
        assert!(dry.l2_fdb.contains_key(&(bvid, m2)));
        assert_eq!(rec.report.bridge_vlans_count, 1);

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 52, ifname: "swp31s1".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        assert!(dry.l2_fdb.is_empty());
        assert_eq!(rec.report.bridge_vlans_count, 0);
        match &rec.switch_intfs.get("br-wan.1121").unwrap().egress {
            InterfaceEgress::BridgeSvi { members, .. } => assert!(members.is_empty()),
            other => panic!("expected empty BridgeSvi, got {:?}", other),
        }

        rec.apply_event(&mut dry, NetlinkEvent::DelLink { ifindex: 53, ifname: "br-wan.1121".to_string() }).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::DelLink { ifindex: 50, ifname: "br-wan".to_string() }).unwrap();
        assert!(!dry.vlan_controls.contains_key(&RifVlan::BridgeSvi(bvid)));
        assert!(!dry.vlan_ports.get(&bvid.as_u16()).is_some_and(|(ports, _)| ports.contains(&0)));

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 54, ifname: "br-wan".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Bridge, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 51, ifname: "swp31s0".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: Some("br-wan".to_string()), kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::BridgeVlan(BridgeVlanInfo {
            ifname: "swp31s0".to_string(), vlans: vec![bvid], untagged_vlans: vec![], pvid: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 55, ifname: "br-wan.1121".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: Some("br-wan".to_string()), master_ifname: None, kind: LinkKind::Vlan,
            vlan_id: Some(ExternalVid::try_new(1121).unwrap()), vrf_table: None,
        })).unwrap();
        let reused_rif = rec.switch_intfs.get("br-wan.1121").unwrap().rif_id;
        assert_eq!(reused_rif, first_rif, "reclaimed RifId must be reused");
    }

    #[test]
    fn stp_transitions_and_iff_up_toggle_control_hardware_and_flush_fdb() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        let p126 = lp(126);
        let bvid = BridgeVid::try_new(1121).unwrap();
        let m = mac([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 50, ifname: "br-wan".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Bridge, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 51, ifname: "swp31s0".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: Some("br-wan".to_string()), kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::BridgeVlan(BridgeVlanInfo {
            ifname: "swp31s0".to_string(), vlans: vec![bvid], untagged_vlans: vec![], pvid: None,
        })).unwrap();

        dry.l2_fdb.insert((bvid, m), p126);
        rec.apply_event(&mut dry, NetlinkEvent::BridgePortStp { ifname: "swp31s0".to_string(), state: 4 }).unwrap();
        assert_eq!(dry.port_stp.get(&p126), Some(&BCM_STG_STP_BLOCK));
        assert!(dry.l2_fdb.is_empty());

        rec.apply_event(&mut dry, NetlinkEvent::BridgePortStp { ifname: "swp31s0".to_string(), state: 3 }).unwrap();
        assert_eq!(dry.port_stp.get(&p126), Some(&BCM_STG_STP_FORWARD));

        rec.apply_event(&mut dry, NetlinkEvent::BridgePortStp { ifname: "swp31s0".to_string(), state: 4 }).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 51, ifname: "swp31s0".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        assert_eq!(dry.port_stp.get(&p126), Some(&BCM_STG_STP_FORWARD));

        dry.l2_fdb.insert((bvid, m), p126);
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 51, ifname: "swp31s0".to_string(), mac: None, mtu: 1500, flags: 0,
            link_ifname: None, master_ifname: None, kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        assert_eq!(dry.port_enables.get(&p126), Some(&false));
        assert!(dry.l2_fdb.is_empty());

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 51, ifname: "swp31s0".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        assert_eq!(dry.port_enables.get(&p126), Some(&true));
    }

    #[test]
    fn physical_vrf_detach_default_vrf_routed_port_and_lo_dummy_traps() {
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &sample_cfg(), "/etc/bcm.d/config.bcm").unwrap();

        let p72 = lp(72);
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 40, ifname: "hs".to_string(), mac: None, mtu: 65575, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Vrf, vlan_id: None, vrf_table: Some(1001),
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 7, ifname: "swp2s0".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: Some("hs".to_string()), kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        let first_rif = rec.switch_intfs.get("swp2s0").unwrap().rif_id;
        assert!(matches!(rec.port_roles.get(&p72), Some(PortRole::RoutedUntagged { .. })));

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 7, ifname: "swp2s0".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: None, kind: LinkKind::Physical, vlan_id: None, vrf_table: None,
        })).unwrap();
        assert!(!rec.switch_intfs.contains_key("swp2s0"));
        assert!(matches!(rec.port_roles.get(&p72), Some(PortRole::Unconfigured { .. })));
        assert!(!dry.vlan_controls.contains_key(&RifVlan::UntaggedPort(p72.internal_pvid())));

        rec.apply_event(&mut dry, NetlinkEvent::NewAddr(AddrInfo {
            ifindex: 7, ifname: "swp2s0".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), prefix_len: 30, scope: "global".to_string(),
        })).unwrap();
        let default_rif = rec.switch_intfs.get("swp2s0").expect("VRF 0 RIF created");
        assert_eq!(default_rif.rif_id, first_rif);
        assert_eq!(default_rif.vrf.as_raw(), 0);
        assert!(rec.local_v4_traps.contains(&(0, Ipv4Addr::new(192, 0, 2, 1))));

        rec.apply_event(&mut dry, NetlinkEvent::DelAddr(AddrInfo {
            ifindex: 7, ifname: "swp2s0".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), prefix_len: 30, scope: "global".to_string(),
        })).unwrap();
        assert!(!rec.switch_intfs.contains_key("swp2s0"));
        assert!(!rec.local_v4_traps.contains(&(0, Ipv4Addr::new(192, 0, 2, 1))));

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 1, ifname: "lo".to_string(), mac: None, mtu: 65536, flags: 9,
            link_ifname: None, master_ifname: None, kind: LinkKind::Loopback, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewAddr(AddrInfo {
            ifindex: 1, ifname: "lo".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), prefix_len: 8, scope: "host".to_string(),
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewAddr(AddrInfo {
            ifindex: 1, ifname: "lo".to_string(),
            addr: IpAddr::V6(Ipv6Addr::new(0x2a0a, 0x7700, 0, 0, 0, 0, 0, 0x12)), prefix_len: 128, scope: "global".to_string(),
        })).unwrap();
        assert!(!rec.local_v4_traps.contains(&(0, Ipv4Addr::new(127, 0, 0, 1))));
        assert!(rec.local_v6_traps.contains(&(0, Ipv6Addr::new(0x2a0a, 0x7700, 0, 0, 0, 0, 0, 0x12))));

        rec.apply_event(&mut dry, NetlinkEvent::NewLink(LinkInfo {
            ifindex: 80, ifname: "dummy0".to_string(), mac: None, mtu: 1500, flags: 1,
            link_ifname: None, master_ifname: Some("hs".to_string()), kind: LinkKind::Dummy, vlan_id: None, vrf_table: None,
        })).unwrap();
        rec.apply_event(&mut dry, NetlinkEvent::NewAddr(AddrInfo {
            ifindex: 80, ifname: "dummy0".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), prefix_len: 32, scope: "global".to_string(),
        })).unwrap();
        let hs_vrf = rec.report.vrfs.get("hs").copied().unwrap();
        assert!(rec.local_v4_traps.contains(&(hs_vrf, Ipv4Addr::new(198, 51, 100, 1))));
    }

    #[test]
    fn bootstrap_and_diag_port_get_set_handle_fec_pause_autoneg_duplex_and_unavail() {
        let mut cfg = sample_cfg();
        cfg.port_attrs.insert("swp30s1".to_string(), crate::config::PortLinkAttrs {
            speed_mbps: None,
            autoneg: Some(true),
            duplex_full: Some(true),
            fec: Some(PortFec::Rs),
            pause: Some((true, false)),
        });
        cfg.port_attrs.insert("swp2s0".to_string(), crate::config::PortLinkAttrs {
            speed_mbps: None,
            autoneg: None,
            duplex_full: None,
            fec: Some(PortFec::BaseR),
            pause: None,
        });

        let mut dry = DryRunBackend::new();
        dry.mock_phy_unavail.insert((lp(72), BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION));
        let mut rec = SwitchReconciler::new(0);
        rec.bootstrap(&mut dry, &cfg, "/etc/bcm.d/config.bcm").unwrap();

        assert_eq!(dry.port_pause.get(&lp(123)), Some(&(true, false)));
        assert_eq!(
            dry.port_phy_controls.get(&(lp(123), BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL91)),
            Some(&BCM_PORT_PHY_CONTROL_FEC_ON)
        );

        let r_set = rec.handle_diag_cmd(&mut dry, "port-set swp30s1 autoneg on duplex half pause-rx on fec baser").unwrap();
        assert_eq!(r_set, "OK\n");
        let r_get = rec.handle_diag_cmd(&mut dry, "port-get swp30s1").unwrap();
        assert_eq!(
            r_get,
            "port=swp30s1 lp=123 autoneg=on duplex=half pause_tx=on pause_rx=on fec=baser\n"
        );

        let r_err = rec.handle_diag_cmd(&mut dry, "port-set swp2s0 fec baser").unwrap();
        assert!(r_err.starts_with("ERROR:"), "expected BCM_E_UNAVAIL error, got: {}", r_err);
    }
}

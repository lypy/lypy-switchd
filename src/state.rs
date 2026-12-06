use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::config::RefConfig;
use crate::netlink::{
    AddrInfo, BridgeVlanInfo, LinkInfo, LinkKind, NeighInfo, NetlinkEvent, NexthopInfo, RouteInfo,
};
use crate::platform::derive_port_mac;
use crate::sflow::{PortCounterSnapshot, SflowConfig, VlanNormalizeAction};

const FALLBACK_BASE_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0xd9];
use crate::sdk::{
    ffi, DataplaneBackend, FieldGroupSpec, KnetFilterSpec, KnetNetifSpec,
    L2StationSpec, L3EcmpSpec, L3HostSpec, L3IngressSpec, L3IntfSpec, L3RouteSpec, SdkError,
    VlanTranslateSpec,
};
use crate::types::{
    classify_ip, BridgeVid, CreatableEgress, DynamicEgressAllocator, DynamicEgressId,
    EcmpGroupAllocator, EcmpGroupId, EcmpPaths, FieldGroupId, HostTarget, HwVlan,
    InterfaceEgress, IpClass, KnetVlanMapping, LogicalPort, NexthopId, NexthopSpec, NonEmptyVec,
    PortOrCpu, PortPvid, PortRole, PrivateVrfId, RifId, RifVlan, RouteAction, RoutePrefix,
    RouteTarget, RouteWithdrawal, SeededVrf, SpecificPrefix, StaticTrapId, SubifVidAllocator,
    TrapVid, UnicastMac, VrfId, VtPortGroupId,
};

/// FRR zebra synthetic IPv4 next-hop placeholder (`ipv4_ll_buf = "169.254.0.1"`)
/// installed for RFC 5549 BGP unnumbered IPv4 routes over IPv6 link-local peers.
const FRR_UNNUMBERED_IPV4_NH: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1));

#[derive(Debug, Clone)]
pub struct SwitchIntfState {
    pub vrf: SeededVrf,
    pub rif_id: RifId,
    pub vlan: RifVlan,
    pub egress: InterfaceEgress,
    pub mac: UnicastMac,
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

pub struct SwitchReconciler {
    pub unit: i32,
    pub base_mac: UnicastMac,
    pub override_base_mac: bool,
    pub port_map: BTreeMap<String, LogicalPort>,
    pub port_macs: BTreeMap<String, UnicastMac>,
    pub port_roles: BTreeMap<LogicalPort, PortRole>,
    pub links: BTreeMap<String, LinkInfo>,
    pub bridge_vlans: BTreeMap<String, BridgeVlanInfo>,
    pub addrs: BTreeMap<String, Vec<AddrInfo>>,
    pub neigh_cache: BTreeMap<(String, IpAddr), NeighInfo>,
    pub nexthop_objs: BTreeMap<NexthopId, NexthopInfo>,
    pub routes: BTreeMap<(String, RoutePrefix), RouteInfo>,
    pub programmed_route_keys: BTreeSet<(i32, RoutePrefix)>,
    pub unresolved_route_keys: BTreeSet<(String, RoutePrefix)>,
    pub local_fe80_traps: BTreeSet<(i32, Ipv6Addr)>,
    pub switch_intfs: BTreeMap<String, SwitchIntfState>,
    pub adjacencies: BTreeMap<(String, IpAddr), (DynamicEgressId, UnicastMac, LogicalPort)>,
    pub ecmp_groups: BTreeMap<EcmpPaths, EcmpGroupId>,
    pub station_macs: BTreeSet<UnicastMac>,
    pub report: ReconcileReport,

    vrf_registry: VrfRegistry,
    created_vlans: BTreeSet<u16>,
    port_vt_groups: BTreeMap<LogicalPort, VtPortGroupId>,
    next_vt_group_id: u32,
    subif_vid_alloc: SubifVidAllocator,
    next_rif_id: i32,
    egress_alloc: DynamicEgressAllocator,
    ecmp_alloc: EcmpGroupAllocator,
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
            links: BTreeMap::new(),
            bridge_vlans: BTreeMap::new(),
            addrs: BTreeMap::new(),
            neigh_cache: BTreeMap::new(),
            nexthop_objs: BTreeMap::new(),
            routes: BTreeMap::new(),
            programmed_route_keys: BTreeSet::new(),
            unresolved_route_keys: BTreeSet::new(),
            local_fe80_traps: BTreeSet::new(),
            switch_intfs: BTreeMap::new(),
            adjacencies: BTreeMap::new(),
            ecmp_groups: BTreeMap::new(),
            station_macs: BTreeSet::new(),
            report: ReconcileReport::default(),
            vrf_registry: VrfRegistry::new(),
            created_vlans: BTreeSet::new(),
            port_vt_groups: BTreeMap::new(),
            next_vt_group_id: 1,
            subif_vid_alloc: SubifVidAllocator::new(),
            next_rif_id: 1,
            egress_alloc: DynamicEgressAllocator::new(),
            ecmp_alloc: EcmpGroupAllocator::new(),
        }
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

    fn ensure_station_mac<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        mac: UnicastMac,
    ) -> Result<(), SdkError> {
        if !self.station_macs.insert(mac) {
            return Ok(());
        }
        backend.l2_station_add(&L2StationSpec {
            unit: self.unit,
            mac,
            vlan: 0,
            vlan_mask: 0,
            flags: ffi::BCM_L2_STATION_IPV4 | ffi::BCM_L2_STATION_IPV6 | ffi::BCM_L2_STATION_ARP_RARP,
        })?;
        Ok(())
    }

    fn alloc_rif_id(&mut self) -> Result<RifId, SdkError> {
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
        backend.init_asic(self.unit, bcm_config_path)?;
        backend.rx_start(self.unit)?;

        for cmd in &cfg.datapath_cmds {
            backend.run_diag_cmd(self.unit, &cmd.raw)?;
            self.report.datapath_cmds_count += 1;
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
                eprintln!("INFO: switch_control {} unavailable on TH1 (skipped)", name);
            }
        }

        // Static egress trap objects 100002..100003 on TrapVid (3600)
        self.ensure_vlan(backend, HwVlan::Trap(TrapVid))?;
        self.create_static_egress_traps(backend)?;

        // Seed global default VRF 0 (with fe80::/64 and ff00::/8 CPU traps)
        self.vrf_registry.seed_default(backend, self.unit, &mut self.report)?;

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
            backend.knet_vlan_xlate_set(&p.linux_intf, KnetVlanMapping::UntaggedPort(internal_pvid))?;

            backend.port_stp_set(self.unit, lp, ffi::bcm_stg_stp_e_BCM_STG_STP_FORWARD as i32)?;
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

        let sflow_rate = Self::load_sflow_rate_from_root(Path::new("/"));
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
            };
            backend.field_group_create(&FieldGroupSpec {
                unit: self.unit,
                group_id: gid,
                priority: gid.priority(),
                name: name.to_string(),
            })?;
            self.report.field_groups_count += 1;
        }
        let entries = cfg.to_field_entries(&self.port_map);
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

        for ev in events {
            match ev {
                NetlinkEvent::VrfTable { .. } => vrfs.push(ev),
                NetlinkEvent::NewLink(_) | NetlinkEvent::DelLink { .. } => links.push(ev),
                NetlinkEvent::BridgeVlan(_) => bvlans.push(ev),
                NetlinkEvent::NewAddr(_) | NetlinkEvent::DelAddr(_) => addrs.push(ev),
                NetlinkEvent::NewNeigh(_) | NetlinkEvent::DelNeigh { .. } => neighs.push(ev),
                NetlinkEvent::NewNexthop(_) | NetlinkEvent::DelNexthop { .. } => nexthops.push(ev),
                NetlinkEvent::NewRoute(_) | NetlinkEvent::DelRoute { .. } => routes.push(ev),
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
                self.links.insert(li.ifname.clone(), li);
                self.reconcile_l3_interfaces(backend)?;
            }
            NetlinkEvent::DelLink { ifname, .. } => {
                self.links.remove(&ifname);
                self.switch_intfs.remove(&ifname);
                self.report.l3_rifs_count = self.switch_intfs.len();
            }
            NetlinkEvent::BridgeVlan(bv) => {
                self.handle_bridge_vlan(backend, bv)?;
            }
            NetlinkEvent::NewAddr(a) => {
                self.handle_new_addr(backend, a)?;
            }
            NetlinkEvent::DelAddr(a) => {
                if let Some(list) = self.addrs.get_mut(&a.ifname) {
                    list.retain(|x| !(x.addr == a.addr && x.prefix_len == a.prefix_len));
                }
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
        }
        Ok(())
    }

    fn handle_bridge_vlan<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        bv: BridgeVlanInfo,
    ) -> Result<(), SdkError> {
        let Some(&lp) = self.port_map.get(&bv.ifname) else {
            self.bridge_vlans.insert(bv.ifname.clone(), bv);
            return Ok(());
        };

        let bridge_name = self
            .links
            .get(&bv.ifname)
            .and_then(|l| l.master_ifname.clone())
            .unwrap_or_else(|| "bridge".to_string());

        // Transition port role into BridgeMember (mutually exclusive with routed roles)
        let role_vlans: BTreeSet<BridgeVid> = bv.vlans.iter().copied().collect();
        let role_untagged: BTreeSet<BridgeVid> = bv.untagged_vlans.iter().copied().collect();
        self.port_roles.insert(
            lp,
            PortRole::BridgeMember {
                bridge: bridge_name,
                pvid: bv.pvid,
                vlans: role_vlans,
                untagged: role_untagged,
            },
        );

        // Unblock flooding between all BridgeMember ports
        let bridge_members: Vec<LogicalPort> = self
            .port_roles
            .iter()
            .filter_map(|(&p, role)| matches!(role, PortRole::BridgeMember { .. }).then_some(p))
            .collect();
        for &peer in &bridge_members {
            if peer != lp {
                backend.port_flood_block_set(self.unit, lp, peer, 0)?;
                backend.port_flood_block_set(self.unit, peer, lp, 0)?;
            }
        }
        backend.port_learn_set(self.unit, lp, ffi::BCM_PORT_LEARN_ARL | ffi::BCM_PORT_LEARN_FWD)?;

        if let Some(pvid) = bv.pvid {
            backend.port_untagged_vlan_set(self.unit, lp, PortPvid::Bridge(pvid))?;
        }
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
            self.report.bridge_vlans_count += 1;
        }
        self.bridge_vlans.insert(bv.ifname.clone(), bv);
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

    fn reconcile_l3_interfaces<B: DataplaneBackend>(&mut self, backend: &mut B) -> Result<(), SdkError> {
        let link_list: Vec<LinkInfo> = self.links.values().cloned().collect();
        let mut changed_intfs: Vec<String> = Vec::new();

        for li in link_list {
            if let Some(existing) = self.switch_intfs.get(&li.ifname).cloned() {
                // Re-programme RIF/ingress/VLAN-control in place if VRF or MAC changed
                // (e.g. live netlink creates swp30s1.10 in VRF 0 before enslaving it to vrf hs).
                let new_vrf = self.resolve_vrf_for_link(backend, &li)?;
                let port_key = match &existing.egress {
                    InterfaceEgress::BridgeSvi { members, .. } => self
                        .port_map
                        .iter()
                        .find_map(|(name, &p)| (p == *members.first()).then(|| name.clone()))
                        .unwrap_or_default(),
                    InterfaceEgress::Direct(_) => li
                        .link_ifname
                        .clone()
                        .unwrap_or_else(|| li.ifname.clone()),
                };
                let new_mac = self.resolve_intf_mac(&li, &port_key);
                if existing.vrf != new_vrf || existing.mac != new_mac {
                    self.ensure_station_mac(backend, new_mac)?;
                    backend.l3_intf_create(&L3IntfSpec {
                        unit: self.unit,
                        intf_id: existing.rif_id,
                        vid: existing.vlan,
                        vrf: new_vrf,
                        mac: new_mac,
                        mtu: li.mtu as i32,
                        with_id: true,
                    })?;
                    backend.l3_ingress_create(&L3IngressSpec {
                        unit: self.unit,
                        ingress_intf_id: existing.rif_id,
                        vrf: new_vrf,
                        with_id: true,
                    })?;
                    backend.vlan_control_vlan_set(self.unit, existing.vlan, new_vrf, existing.rif_id)?;

                    if let Some(si) = self.switch_intfs.get_mut(&li.ifname) {
                        si.vrf = new_vrf;
                        si.mac = new_mac;
                    }
                    if let InterfaceEgress::Direct(lp) = existing.egress {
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
                    changed_intfs.push(li.ifname.clone());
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
                        let mut members: Vec<LogicalPort> = self
                            .links
                            .values()
                            .filter(|l| l.master_ifname.as_deref() == Some(parent.as_str()))
                            .filter_map(|l| self.port_map.get(&l.ifname).copied())
                            .collect();
                        members.sort();
                        members.dedup();
                        let Some(non_empty_members) = NonEmptyVec::from_vec(members) else {
                            continue;
                        };
                        let first_port_name = self
                            .port_map
                            .iter()
                            .find_map(|(name, &p)| (p == *non_empty_members.first()).then(|| name.clone()))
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
                                    members: non_empty_members,
                                },
                                mac,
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
                    backend.knet_vlan_xlate_set(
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
                        },
                    );
                    changed_intfs.push(li.ifname.clone());
                }
                LinkKind::Physical => {
                    let Some(&lp) = self.port_map.get(&li.ifname) else {
                        continue;
                    };
                    let Some(master) = &li.master_ifname else {
                        continue;
                    };
                    let Some(mlink) = self.links.get(master) else {
                        continue;
                    };
                    if mlink.kind != LinkKind::Vrf {
                        continue;
                    }
                    if matches!(self.port_roles.get(&lp), Some(PortRole::BridgeMember { .. })) {
                        continue;
                    }
                    let vrf = self
                        .vrf_registry
                        .ensure_named(backend, self.unit, master, &mut self.report)?;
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
                        },
                    );
                    changed_intfs.push(li.ifname.clone());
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
        Ok(())
    }

    fn handle_new_addr<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        a: AddrInfo,
    ) -> Result<(), SdkError> {
        self.addrs.entry(a.ifname.clone()).or_default().push(a.clone());
        self.program_addr(backend, &a)
    }

    fn program_addr<B: DataplaneBackend>(
        &mut self,
        backend: &mut B,
        a: &AddrInfo,
    ) -> Result<(), SdkError> {
        let vrf = if let Some(si) = self.switch_intfs.get(&a.ifname) {
            si.vrf
        } else if let Some(vrf) = self.vrf_registry.get(&a.ifname) {
            vrf
        } else {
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
                backend.l3_host_add(&L3HostSpec {
                    unit: self.unit,
                    vrf,
                    addr: a.addr,
                    target: HostTarget::LocalCpuTrap,
                })?;
                self.report.host_entries_count += 1;
                Ok(())
            }
        }
    }

    fn resolve_egress_port<B: DataplaneBackend>(
        &self,
        backend: &mut B,
        egress: &InterfaceEgress,
        mac: UnicastMac,
    ) -> Result<LogicalPort, SdkError> {
        match egress {
            InterfaceEgress::Direct(lp) => Ok(*lp),
            InterfaceEgress::BridgeSvi { vid, members } => {
                if let Some(learned) = backend.l2_addr_port_get(self.unit, mac, *vid)?
                    && members.contains(&learned)
                {
                    return Ok(learned);
                }
                Ok(*members.first())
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
        let port = self.resolve_egress_port(backend, &si.egress, mac)?;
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

    fn ensure_ecmp_group<B: DataplaneBackend>(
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
                            if branches.len() == 1 && branches[0].1.is_none() {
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

        let vrf_key = if table == "main" || table.is_empty() {
            "default"
        } else {
            table
        };
        let Some(vrf) = self.vrf_registry.get(vrf_key) else {
            return Ok(());
        };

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
        backend.stat_sync().map_err(|e| e.to_string())?;
        let mut json = String::from("{\n");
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
            let tx_ucast = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfOutUcastPkts)
                .unwrap_or(0);
            let tx_nucast = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfOutNUcastPkts)
                .unwrap_or(0);
            let rx_errors = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfInErrors)
                .unwrap_or(0);
            let tx_errors = backend
                .stat_get(self.unit, port, ffi::bcm_stat_val_e_snmpIfOutErrors)
                .unwrap_or(0);
            let rx_packets = rx_ucast.saturating_add(rx_nucast);
            let tx_packets = tx_ucast.saturating_add(tx_nucast);
            let comma = if idx + 1 < total { "," } else { "" };
            json.push_str(&format!(
                "  \"{}\": {{\"rx_bytes\":{},\"tx_bytes\":{},\"rx_packets\":{},\"tx_packets\":{},\"rx_errors\":{},\"tx_errors\":{}}}{}\n",
                ifname, rx_bytes, tx_bytes, rx_packets, tx_packets, rx_errors, tx_errors, comma
            ));
        }
        json.push_str("}\n");
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
        }
        let tmp = out_path.with_extension("json.tmp");
        fs::write(&tmp, json.as_bytes()).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
        fs::rename(&tmp, out_path).map_err(|e| format!("rename {}: {}", out_path.display(), e))?;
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
            let in_discards = stat(backend, ffi::bcm_stat_val_e_snmpIfInDiscards) as u32;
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

#[cfg(test)]
mod tests {
    use super::*;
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
            acl_rules: vec![],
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
}

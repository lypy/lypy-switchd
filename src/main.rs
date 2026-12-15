#![cfg_attr(not(feature = "openbcm"), allow(dead_code))]

use lypy_switchd::{config, netlink, platform, replay, sdk, state};

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
#[cfg(feature = "openbcm")]
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(feature = "openbcm")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "openbcm")]
use std::mem::{size_of, MaybeUninit};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, Instant};

use config::RefConfig;
use netlink::{
    NetlinkSocket, AF_BRIDGE, AF_INET, AF_INET6, RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE,
    RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK, RTMGRP_NEIGH, RTMGRP_NEXTHOP, RTMGRP_TC, RTM_GETADDR,
    RTM_GETLINK, RTM_GETNEIGH, RTM_GETNEXTHOP, RTM_GETROUTE,
};
#[cfg(feature = "openbcm")]
use platform::PlatformManager;
use platform::{discover_base_mac, format_mac, parse_mac_str};
use replay::load_snapshot_events;
#[cfg(feature = "openbcm")]
use sdk::{ffi, BcmBackend};
use sdk::DryRunBackend;
use state::SwitchReconciler;

#[cfg(not(feature = "openbcm"))]
fn print_sizes() {
    eprintln!("--print-sizes requires building with --features openbcm");
    process::exit(2);
}

#[cfg(feature = "openbcm")]
fn print_sizes() {
    unsafe {
        let mut l3_route = MaybeUninit::<ffi::bcm_l3_route_t>::zeroed();
        ffi::bcm_l3_route_t_init(l3_route.as_mut_ptr());
        let mut l3_egress = MaybeUninit::<ffi::bcm_l3_egress_t>::zeroed();
        ffi::bcm_l3_egress_t_init(l3_egress.as_mut_ptr());
        let mut l3_intf = MaybeUninit::<ffi::bcm_l3_intf_t>::zeroed();
        ffi::bcm_l3_intf_t_init(l3_intf.as_mut_ptr());
        let mut l3_ingress = MaybeUninit::<ffi::bcm_l3_ingress_t>::zeroed();
        ffi::bcm_l3_ingress_t_init(l3_ingress.as_mut_ptr());
        let mut l3_ecmp = MaybeUninit::<ffi::bcm_l3_egress_ecmp_t>::zeroed();
        ffi::bcm_l3_egress_ecmp_t_init(l3_ecmp.as_mut_ptr());
        let mut l3_host = MaybeUninit::<ffi::bcm_l3_host_t>::zeroed();
        ffi::bcm_l3_host_t_init(l3_host.as_mut_ptr());
        let mut knet_netif = MaybeUninit::<ffi::bcm_knet_netif_t>::zeroed();
        ffi::bcm_knet_netif_t_init(knet_netif.as_mut_ptr());
        let mut knet_filter = MaybeUninit::<ffi::bcm_knet_filter_t>::zeroed();
        ffi::bcm_knet_filter_t_init(knet_filter.as_mut_ptr());
        let mut fg_cfg = MaybeUninit::<ffi::bcm_field_group_config_t>::zeroed();
        ffi::bcm_field_group_config_t_init(fg_cfg.as_mut_ptr());
        let mut port_info = MaybeUninit::<ffi::bcm_port_info_t>::zeroed();
        ffi::bcm_port_info_t_init(port_info.as_mut_ptr());

        println!("=== OpenBCM SDK Struct Sizes ===");
        println!("bcm_l3_route_t: {}", size_of::<ffi::bcm_l3_route_t>());
        println!("bcm_l3_egress_t: {}", size_of::<ffi::bcm_l3_egress_t>());
        println!("bcm_l3_intf_t: {}", size_of::<ffi::bcm_l3_intf_t>());
        println!("bcm_l3_ingress_t: {}", size_of::<ffi::bcm_l3_ingress_t>());
        println!("bcm_l3_egress_ecmp_t: {}", size_of::<ffi::bcm_l3_egress_ecmp_t>());
        println!("bcm_l3_host_t: {}", size_of::<ffi::bcm_l3_host_t>());
        println!("bcm_knet_netif_t: {}", size_of::<ffi::bcm_knet_netif_t>());
        println!("bcm_knet_filter_t: {}", size_of::<ffi::bcm_knet_filter_t>());
        println!("bcm_field_group_config_t: {}", size_of::<ffi::bcm_field_group_config_t>());
        println!("bcm_port_info_t: {}", size_of::<ffi::bcm_port_info_t>());
    }
    println!("=== Linked OpenBCM SDK Symbols ({}) ===", BcmBackend::symbol_table().len());
    for (name, addr) in BcmBackend::symbol_table() {
        println!("  {}=0x{:x}", name, addr);
    }
}

#[cfg(feature = "openbcm")]
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "openbcm")]
extern "C" fn handle_shutdown_signal(_sig: c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

#[cfg(feature = "openbcm")]
unsafe extern "C" {
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
}

fn run_check_drift(
    running_bcm: &Path,
    devlink_conf: &Path,
    interfaces: &Path,
) -> i32 {
    match config::check_breakout_drift(running_bcm, devlink_conf, interfaces) {
        Ok(drifts) if drifts.is_empty() => {
            println!(
                "check-drift: OK ({} matches {} and {})",
                running_bcm.display(),
                devlink_conf.display(),
                interfaces.display()
            );
            0
        }
        Ok(drifts) => {
            eprintln!(
                "ERROR: breakout/speed drift detected between {} and {}/{}:",
                running_bcm.display(),
                devlink_conf.display(),
                interfaces.display()
            );
            for d in &drifts {
                eprintln!(
                    "  cage {:>2}: running=({}, {}G) desired=({}, {}G)",
                    d.cage, d.running.0, d.running.1, d.desired.0, d.desired.1
                );
            }
            10
        }
        Err(e) => {
            eprintln!("ERROR: --check-drift validation failed: {}", e);
            10
        }
    }
}

fn run_dry_run(ref_dir: &Path, override_base_mac: Option<[u8; 6]>) -> Result<(), String> {
    let cfg = RefConfig::load_from_dir(ref_dir)?;
    let events = load_snapshot_events(&ref_dir.join("net-snapshot"))?;
    let base_mac = discover_base_mac(override_base_mac);

    let mut dry = DryRunBackend::new();
    let mut rec = SwitchReconciler::with_base_mac(0, base_mac, override_base_mac.is_some());
    let bcm_cfg_path = ref_dir.join("etc/lypy-switchd/config.bcm");
    rec.bootstrap(&mut dry, &cfg, &bcm_cfg_path.to_string_lossy())
        .map_err(|e| e.to_string())?;
    rec.apply_snapshot_events(&mut dry, events)
        .map_err(|e| e.to_string())?;

    let knet_prefix_ok = dry
        .knet_netifs
        .values()
        .filter(|k| k.mac.as_bytes()[0..3] == base_mac[0..3])
        .count();
    let rif_prefix_ok = dry
        .l3_intfs
        .values()
        .filter(|i| i.mac.as_bytes()[0..3] == base_mac[0..3])
        .count();
    let first_knet_mac = dry.knet_netifs.values().next().map(|k| format_mac(&k.mac.as_bytes())).unwrap_or_default();
    let last_knet_mac = dry.knet_netifs.values().last().map(|k| format_mac(&k.mac.as_bytes())).unwrap_or_default();

    let r = &rec.report;
    println!("=== lypy-switchd --dry-run Report ===");
    println!("Platform:                 {} ({})", cfg.board().name(), cfg.board().id());
    println!("Base MAC:                 {} (override={})", format_mac(&base_mac), override_base_mac.is_some());
    println!("config.bcm params:        {}", r.config_bcm_count);
    println!("rc.datapath_0 cmds:       {}", r.datapath_cmds_count);
    println!(
        "KNET netifs / filters:    {} / {} (prefix-matched={}, range={}..{})",
        r.knet_netifs_count, r.knet_filters_count, knet_prefix_ok, first_knet_mac, last_knet_mac
    );
    println!("Linkscan ports:           {}", r.linkscan_ports_count);
    println!(
        "sFlow ingress rate:       {} on {} ports (rx_filter={})",
        r.sflow_rate, r.sflow_ports_count, r.sflow_rx_filter_installed
    );
    println!("VRFs ({}):                 {:?}", r.vrf_count, r.vrfs);
    println!("VLAN translations:        {}", r.vlan_translations_count);
    println!("Bridge VLAN memberships:  {}", r.bridge_vlans_count);
    println!(
        "L3 RIFs (intf+ingress):   {} (prefix-matched={})",
        r.l3_rifs_count, rif_prefix_ok
    );
    println!("Static egress traps:      {} (100000..100001 SDK, 100002..100003 created)", r.static_traps_count);
    println!(
        "Dynamic adjacencies:      {} (100004+, incl. {} x 169.254.0.1 BGP unnumbered)",
        r.adjacencies_count, r.bgp_unnumbered_169_count
    );
    println!("Non-switch neigh skipped: {}", r.skipped_non_switch_neigh);
    println!("ECMP groups (200000+):    {}", r.ecmp_groups_count);
    println!(
        "Routes v4 / v6:           {} / {} (unresolved={})",
        r.routes_v4_count, r.routes_v6_count, r.unresolved_routes
    );
    println!("Routes v4 by VRF:         {:?}", r.routes_v4_by_vrf);
    println!("Routes v6 by VRF:         {:?}", r.routes_v6_by_vrf);
    println!("L3 host trap entries:     {}", r.host_entries_count);
    println!(
        "Field Processor groups:   {} (entries by GID: {:?})",
        r.field_groups_count, r.field_entries_by_gid
    );

    if r.knet_netifs_count != 47 || r.knet_filters_count != 47 {
        return Err(format!("expected 47 KNET netifs/filters, got {}/{}", r.knet_netifs_count, r.knet_filters_count));
    }
    if knet_prefix_ok != 47 {
        return Err(format!("expected 47 KNET netifs inheriting base MAC prefix, got {}", knet_prefix_ok));
    }
    if override_base_mac.is_some() && rif_prefix_ok != r.l3_rifs_count {
        return Err(format!("expected {} L3 RIFs inheriting base MAC prefix, got {}", r.l3_rifs_count, rif_prefix_ok));
    }
    if r.linkscan_ports_count != 47 {
        return Err(format!("expected 47 linkscan ports, got {}", r.linkscan_ports_count));
    }
    if r.sflow_ports_count != 47 {
        return Err(format!("expected 47 sFlow ports, got {}", r.sflow_ports_count));
    }
    if r.vrf_count < 4 {
        return Err(format!("expected >=4 VRFs, got {}", r.vrf_count));
    }
    if r.static_traps_count != 4 {
        return Err(format!("expected 4 static egress traps, got {}", r.static_traps_count));
    }
    if r.bgp_unnumbered_169_count == 0 {
        return Err("expected >=1 x 169.254.0.1 neighbour".to_string());
    }
    if r.unresolved_routes != 0 {
        return Err(format!("expected 0 unresolved routes, got {}", r.unresolved_routes));
    }
    if r.vlan_translations_count < 10 {
        return Err(format!("expected >=10 VLAN translations, got {}", r.vlan_translations_count));
    }
    if r.ecmp_groups_count == 0 {
        return Err("expected >=1 ECMP group".to_string());
    }
    for gid in 2..=6 {
        if !r.field_entries_by_gid.contains_key(&gid) {
            return Err(format!("expected Field Processor entries in GID {}", gid));
        }
    }
    println!("VALIDATION: PASS");
    Ok(())
}

fn run_live_dry_run(ref_dir: &Path, override_base_mac: Option<[u8; 6]>, duration_secs: u64) -> Result<(), String> {
    let cfg = RefConfig::load_from_dir(ref_dir)?;
    let base_mac = discover_base_mac(override_base_mac);
    let mut dry = DryRunBackend::new();
    let mut rec = SwitchReconciler::with_base_mac(0, base_mac, override_base_mac.is_some());
    let bcm_cfg_path = ref_dir.join("etc/lypy-switchd/config.bcm");
    rec.bootstrap(&mut dry, &cfg, &bcm_cfg_path.to_string_lossy())
        .map_err(|e| e.to_string())?;

    let groups = RTMGRP_LINK
        | RTMGRP_NEIGH
        | RTMGRP_TC
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV6_ROUTE
        | RTMGRP_NEXTHOP;
    let mut nl = NetlinkSocket::open(groups)?;
    let mut dump_events = Vec::new();
    dump_events.extend(nl.dump_all(RTM_GETLINK, 0)?);
    if let Ok(bv_evs) = nl.dump_all(RTM_GETLINK, AF_BRIDGE) {
        dump_events.extend(bv_evs);
    }
    dump_events.extend(nl.dump_all(RTM_GETADDR, 0)?);
    dump_events.extend(nl.dump_all(RTM_GETNEIGH, 0)?);
    if let Ok(nh_evs) = nl.dump_all(RTM_GETNEXTHOP, 0) {
        dump_events.extend(nh_evs);
    }
    dump_events.extend(nl.dump_all(RTM_GETROUTE, AF_INET)?);
    dump_events.extend(nl.dump_all(RTM_GETROUTE, AF_INET6)?);
    rec.apply_snapshot_events(&mut dry, dump_events)
        .map_err(|e| e.to_string())?;

    let start = Instant::now();
    let mut live_events = 0usize;
    let mut event_errors = 0usize;
    while start.elapsed() < Duration::from_secs(duration_secs) {
        match nl.poll_events(250) {
            Ok(evs) => {
                for ev in evs {
                    live_events += 1;
                    if let Err(e) = rec.apply_event(&mut dry, ev) {
                        event_errors += 1;
                        eprintln!("WARN: netlink apply_event error: {}", e);
                    }
                }
            }
            Err(e) => {
                event_errors += 1;
                eprintln!("WARN: netlink poll error: {}", e);
            }
        }
    }

    let r = &rec.report;
    println!("=== lypy-switchd --live-dry-run Report ({}s, {} live events, {} errors) ===", duration_secs, live_events, event_errors);
    println!("VRFs ({}):                 {:?}", r.vrf_count, r.vrfs);
    println!("VLAN translations:        {}", r.vlan_translations_count);
    println!("L3 RIFs:                  {}", r.l3_rifs_count);
    println!("Dynamic adjacencies:      {}", r.adjacencies_count);
    println!("Nexthop objects:          {}", rec.nexthop_objs.len());
    println!("ECMP groups:              {}", r.ecmp_groups_count);
    println!("Routes v4 / v6:           {} / {} (unresolved={})", r.routes_v4_count, r.routes_v6_count, r.unresolved_routes);
    println!("Routes v4 by VRF:         {:?}", r.routes_v4_by_vrf);
    println!("Routes v6 by VRF:         {:?}", r.routes_v6_by_vrf);
    println!("L3 hosts (DryRun):        {}", dry.l3_hosts.len());
    println!("L3 route deletes:         {}", dry.l3_route_deletes.len());
    if event_errors > 0 {
        return Err(format!("encountered {} netlink apply_event errors", event_errors));
    }
    if r.unresolved_routes != 0 {
        return Err(format!("expected 0 unresolved routes, got {}", r.unresolved_routes));
    }
    println!("LIVE_DRY_RUN_VALIDATION: PASS");
    Ok(())
}

#[cfg(not(feature = "openbcm"))]
fn run_live(_ref_dir: &Path, _override_base_mac: Option<[u8; 6]>) -> Result<(), String> {
    Err("--live requires building with --features openbcm".to_string())
}

#[cfg(feature = "openbcm")]
fn write_active_bcm_config(ref_dir: &Path, cfg: &RefConfig) -> Result<PathBuf, String> {
    let run_dir = Path::new("/run/lypy-switchd");
    fs::create_dir_all(run_dir)
        .map_err(|e| format!("create {}: {}", run_dir.display(), e))?;
    let active_text = match &cfg.generated_bcm_text {
        Some(gen_text) => gen_text.clone(),
        None => {
            let src_path = ref_dir.join("etc/lypy-switchd/config.bcm");
            fs::read_to_string(&src_path)
                .map_err(|e| format!("read {}: {}", src_path.display(), e))?
        }
    };
    let tmp_path = run_dir.join("config.bcm.tmp");
    let dst_path = run_dir.join("config.bcm");
    fs::write(&tmp_path, active_text.as_bytes())
        .map_err(|e| format!("write {}: {}", tmp_path.display(), e))?;
    fs::rename(&tmp_path, &dst_path)
        .map_err(|e| format!("rename {} -> {}: {}", tmp_path.display(), dst_path.display(), e))?;
    Ok(dst_path)
}

#[cfg(feature = "openbcm")]
mod readiness {
    use std::path::Path;
    use std::sync::mpsc::Receiver;
    use std::time::{Duration, Instant};

    use lypy_switchd::config::RefConfig;
    use lypy_switchd::netlink::{
        NetlinkSocket, AF_BRIDGE, AF_INET, AF_INET6, RTM_GETADDR, RTM_GETLINK,
        RTM_GETNEIGH, RTM_GETNEXTHOP, RTM_GETROUTE,
    };
    use lypy_switchd::platform;
    use lypy_switchd::sdk::DataplaneBackend;
    use lypy_switchd::sflow::{RawSampledPacket, SflowConfig, SflowExporter};
    use lypy_switchd::state::SwitchReconciler;

    pub struct LiveReadinessGate {
        _private: (),
    }

    pub struct BootstrappedGate {
        _private: (),
    }

    pub struct SnapshotAppliedGate {
        _private: (),
    }

    pub struct StatsSyncedGate {
        _private: (),
    }

    pub struct LiveReadyToken {
        _private: (),
    }

    pub struct SflowRuntime {
        pub rx: Option<Receiver<RawSampledPacket>>,
        pub exporter: SflowExporter,
        pub poll_interval: Duration,
        pub last_cntr: Instant,
    }

    impl LiveReadinessGate {
        pub fn start() -> Self {
            Self { _private: () }
        }

        pub fn bootstrap<B: DataplaneBackend>(
            self,
            rec: &mut SwitchReconciler,
            backend: &mut B,
            cfg: &RefConfig,
            active_bcm_path: &Path,
        ) -> Result<BootstrappedGate, String> {
            rec.bootstrap(backend, cfg, &active_bcm_path.to_string_lossy())
                .map_err(|e| e.to_string())?;
            Ok(BootstrappedGate { _private: () })
        }
    }

    impl BootstrappedGate {
        pub fn open_netlink_and_apply_snapshot<B: DataplaneBackend>(
            self,
            rec: &mut SwitchReconciler,
            backend: &mut B,
            groups: u32,
        ) -> Result<(SnapshotAppliedGate, NetlinkSocket), String> {
            let mut nl = NetlinkSocket::open(groups)?;
            let mut dump_events = Vec::new();
            dump_events.extend(nl.dump_all(RTM_GETLINK, 0)?);
            if let Ok(bv_evs) = nl.dump_all(RTM_GETLINK, AF_BRIDGE) {
                dump_events.extend(bv_evs);
            }
            dump_events.extend(nl.dump_all(RTM_GETADDR, 0)?);
            dump_events.extend(nl.dump_all(RTM_GETNEIGH, 0)?);
            if let Ok(nh_evs) = nl.dump_all(RTM_GETNEXTHOP, 0) {
                dump_events.extend(nh_evs);
            }
            dump_events.extend(nl.dump_all(RTM_GETROUTE, AF_INET)?);
            dump_events.extend(nl.dump_all(RTM_GETROUTE, AF_INET6)?);
            rec.apply_snapshot_events(backend, dump_events)
                .map_err(|e| e.to_string())?;
            // Reconcile any pre-existing tc chain 100 ingress filters across all known interfaces
            // using a dedicated command socket so NLMSG_ERROR on non-clsact devices cannot drop
            // multicast events queued on the main event socket.
            let mut tc_nl = NetlinkSocket::open_command()?;
            let mut ifindexes: Vec<i32> = rec.links.values().map(|l| l.ifindex).filter(|&i| i > 0).collect();
            ifindexes.sort_unstable();
            ifindexes.dedup();
            for ifindex in ifindexes {
                if let Ok(tc_evs) = tc_nl.dump_tfilters_ingress(ifindex) {
                    for ev in tc_evs {
                        if let Err(e) = rec.apply_event(backend, ev) {
                            eprintln!("WARN: startup tc filter apply error (ifindex={}): {}", ifindex, e);
                        }
                    }
                }
            }
            Ok((SnapshotAppliedGate { _private: () }, nl))
        }

        #[cfg(test)]
        pub fn apply_snapshot_for_test<B: DataplaneBackend>(
            self,
            rec: &mut SwitchReconciler,
            backend: &mut B,
            events: Vec<lypy_switchd::netlink::NetlinkEvent>,
        ) -> Result<SnapshotAppliedGate, String> {
            rec.apply_snapshot_events(backend, events)
                .map_err(|e| e.to_string())?;
            Ok(SnapshotAppliedGate { _private: () })
        }
    }

    impl SnapshotAppliedGate {
        pub fn sync_links_and_stats<B: DataplaneBackend>(
            self,
            rec: &mut SwitchReconciler,
            backend: &mut B,
            stats_path: &Path,
        ) -> Result<StatsSyncedGate, String> {
            rec.sync_port_links(backend).map_err(|e| e.to_string())?;
            rec.poll_and_write_port_stats(backend, stats_path)?;
            Ok(StatsSyncedGate { _private: () })
        }
    }

    impl StatsSyncedGate {
        pub fn init_sflow<B: DataplaneBackend>(
            self,
            ref_dir: &Path,
            backend: &mut B,
        ) -> Result<(LiveReadyToken, SflowRuntime), String> {
            let sflow_cfg = SflowConfig::load_default_from_root(ref_dir);
            println!(
                "Native sFlow v5: agent={} collectors={:?} sampling={} polling={}s header={}B",
                sflow_cfg.agent,
                sflow_cfg.collectors,
                sflow_cfg.sampling_rate,
                sflow_cfg.polling_secs,
                sflow_cfg.header_bytes
            );
            let rx = if sflow_cfg.has_collectors() && sflow_cfg.sampling_rate > 0 {
                let (tx, rx) = std::sync::mpsc::sync_channel::<RawSampledPacket>(4096);
                backend.register_sflow_rx(0, tx).map_err(|e| e.to_string())?;
                Some(rx)
            } else {
                None
            };
            let poll_interval = Duration::from_secs(sflow_cfg.polling_secs.max(1) as u64);
            let exporter = SflowExporter::new(sflow_cfg);
            let last_cntr = Instant::now()
                .checked_sub(poll_interval.saturating_sub(Duration::from_secs(5)))
                .unwrap_or_else(Instant::now);
            Ok((
                LiveReadyToken { _private: () },
                SflowRuntime {
                    rx,
                    exporter,
                    poll_interval,
                    last_cntr,
                },
            ))
        }
    }

    impl LiveReadyToken {
        pub fn notify_ready(self) {
            platform::sd_notify_ready();
        }
    }
}

struct DiagSocket {
    path: PathBuf,
    listener: UnixListener,
}

impl DiagSocket {
    fn bind(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create {}: {}", parent.display(), e))?;
            }
        }
        let _ = fs::remove_file(path);
        let listener = UnixListener::bind(path)
            .map_err(|e| format!("bind {}: {}", path.display(), e))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 {}: {}", path.display(), e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking {}: {}", path.display(), e))?;
        Ok(Self {
            path: path.to_path_buf(),
            listener,
        })
    }

    fn poll_once<B: sdk::DataplaneBackend>(&self, rec: &mut SwitchReconciler, backend: &mut B, unit: i32) {
        const MAX_CMDS_PER_TICK: usize = 16;
        for _ in 0..MAX_CMDS_PER_TICK {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    Self::handle_client(&mut stream, rec, backend, unit);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!("WARN: diag.sock accept error: {}", e);
                    break;
                }
            }
        }
    }

    fn handle_client<B: sdk::DataplaneBackend>(
        stream: &mut UnixStream,
        rec: &mut SwitchReconciler,
        backend: &mut B,
        unit: i32,
    ) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let mut buf: Vec<u8> = Vec::with_capacity(514);
        let mut chunk = [0u8; 513];
        let mut too_long = false;
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let slice = &chunk[..n];
                    if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                        if buf.len() + nl_pos > 512 {
                            too_long = true;
                        } else {
                            buf.extend_from_slice(&slice[..nl_pos]);
                        }
                        break;
                    }
                    if buf.len() + n > 512 {
                        too_long = true;
                        break;
                    }
                    buf.extend_from_slice(slice);
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if buf.is_empty() {
                        let _ = stream.write_all(b"ERROR: read timeout\n");
                        let _ = stream.flush();
                        let _ = stream.shutdown(Shutdown::Both);
                        return;
                    }
                    break;
                }
                Err(e) => {
                    let _ = stream.write_all(format!("ERROR: read failed: {}\n", e).as_bytes());
                    let _ = stream.flush();
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
            }
        }

        if too_long {
            let _ = stream.set_nonblocking(true);
            let mut drain = [0u8; 256];
            for _ in 0..16 {
                match stream.read(&mut drain) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = stream.set_nonblocking(false);
            let _ = stream.write_all(b"ERROR: command exceeds 512 bytes\n");
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }

        let raw = match std::str::from_utf8(&buf) {
            Ok(s) => s,
            Err(_) => {
                let _ = stream.write_all(b"ERROR: command is not valid UTF-8\n");
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
        };
        let cmd = raw.trim();
        if cmd.is_empty() {
            let _ = stream.write_all(b"ERROR: empty command\n");
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        if cmd.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
            let _ = stream.write_all(b"ERROR: invalid control character in command\n");
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }

        if let Some(output) = rec.handle_diag_cmd(backend, cmd) {
            let _ = stream.write_all(output.as_bytes());
        } else {
            match backend.run_diag_cmd_capture(unit, cmd) {
                Ok(output) => {
                    let _ = stream.write_all(output.as_bytes());
                }
                Err(e) => {
                    let _ = stream.write_all(format!("ERROR: {}\n", e).as_bytes());
                }
            }
        }
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Both);
    }
}

impl Drop for DiagSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(feature = "openbcm")]
fn run_live(ref_dir: &Path, override_base_mac: Option<[u8; 6]>) -> Result<(), String> {
    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;
    unsafe {
        signal(SIGINT, handle_shutdown_signal);
        signal(SIGTERM, handle_shutdown_signal);
    }

    let cfg = RefConfig::load_from_dir(ref_dir)?;
    let active_bcm_path = write_active_bcm_config(ref_dir, &cfg)?;
    let plat = PlatformManager::new("/sys");
    let pstat = plat.init_board()?;
    let watchdog = plat.arm_watchdog();
    println!("Platform init: {:?}", pstat);

    let base_mac = discover_base_mac(override_base_mac);
    println!("Base MAC: {}", format_mac(&base_mac));

    let mut bcm = BcmBackend::new();
    let mut rec = SwitchReconciler::with_base_mac(0, base_mac, override_base_mac.is_some());

    let gate = readiness::LiveReadinessGate::start();
    let gate = gate.bootstrap(&mut rec, &mut bcm, &cfg, &active_bcm_path)?;

    let groups = RTMGRP_LINK
        | RTMGRP_NEIGH
        | RTMGRP_TC
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV6_ROUTE
        | RTMGRP_NEXTHOP;
    let (gate, mut nl) = gate.open_netlink_and_apply_snapshot(&mut rec, &mut bcm, groups)?;

    let stats_path = Path::new("/run/lypy-switchd/port-stats.json");
    let gate = gate.sync_links_and_stats(&mut rec, &mut bcm, stats_path)?;
    let (ready_token, sflow_rt) = gate.init_sflow(ref_dir, &mut bcm)?;

    let sflow_rx = sflow_rt.rx;
    let sflow_poll_interval = sflow_rt.poll_interval;
    let mut sflow_exporter = sflow_rt.exporter;
    let mut last_sflow_cntr = sflow_rt.last_cntr;

    let diag_sock = DiagSocket::bind(Path::new("/run/lypy-switchd/diag.sock"))?;
    ready_token.notify_ready();

    let mut last_tick = Instant::now();
    while !SHUTDOWN.load(Ordering::Relaxed) {
        match nl.poll_events(200) {
            Ok(evs) => {
                for ev in evs {
                    if let Err(e) = rec.apply_event(&mut bcm, ev) {
                        eprintln!("WARN: netlink apply_event error: {}", e);
                    }
                }
            }
            Err(e) => {
                eprintln!("WARN: netlink poll error: {}", e);
            }
        }
        diag_sock.poll_once(&mut rec, &mut bcm, 0);
        if let Some(ref rx) = sflow_rx {
            let mut batch = Vec::new();
            while batch.len() < 512 {
                match rx.try_recv() {
                    Ok(pkt) => batch.push(pkt),
                    Err(_) => break,
                }
            }
            if !batch.is_empty() {
                if let Some(agent_ctx) = rec.sflow_agent_context(&sflow_exporter.config().agent) {
                    let ifmap = rec.port_ifindex_map();
                    let vlan_actions = rec.sflow_vlan_actions();
                    let drops = sdk::take_sflow_rx_drops();
                    if let Err(e) = sflow_exporter.export_flow_samples(
                        agent_ctx,
                        batch,
                        &ifmap,
                        &vlan_actions,
                        drops,
                    ) {
                        eprintln!("WARN: sFlow flow export error: {}", e);
                    }
                } else if !sflow_exporter.config().agent.is_empty()
                    && rec
                        .sflow_agent_vrf_ifindex(&sflow_exporter.config().agent)
                        .is_none()
                {
                    let _ = sflow_exporter.ensure_sockets(None);
                }
            }
        }
        if sflow_exporter.config().has_collectors()
            && sflow_exporter.config().polling_secs > 0
            && last_sflow_cntr.elapsed() >= sflow_poll_interval
        {
            if let Some(agent_ctx) = rec.sflow_agent_context(&sflow_exporter.config().agent) {
                match rec.collect_sflow_counters(&mut bcm) {
                    Ok(snaps) => {
                        if let Err(e) = sflow_exporter.export_counter_samples(agent_ctx, &snaps) {
                            eprintln!("WARN: sFlow counter export error: {}", e);
                        }
                    }
                    Err(e) => eprintln!("WARN: sFlow counter collect error: {}", e),
                }
            } else if !sflow_exporter.config().agent.is_empty()
                && rec
                    .sflow_agent_vrf_ifindex(&sflow_exporter.config().agent)
                    .is_none()
            {
                let _ = sflow_exporter.ensure_sockets(None);
            }
            last_sflow_cntr = Instant::now();
        }
        if last_tick.elapsed() >= Duration::from_secs(5) {
            let _ = plat.poll_hw();
            let _ = rec.sync_port_links(&mut bcm);
            if let Err(e) = rec.poll_and_write_port_stats(&mut bcm, stats_path) {
                eprintln!("port stats poll error: {}", e);
            }
            last_tick = Instant::now();
        }
    }

    println!("Received shutdown signal; disarming watchdog, detaching linkscan/RX and destroying KNET netifs...");
    drop(diag_sock);
    let _ = fs::remove_file("/run/lypy-switchd/.diag.tmp");
    if let Err(e) = watchdog.disarm() {
        eprintln!("WARN: failed to disarm CPLD watchdog: {}", e);
    }
    bcm.shutdown(0);
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--print-sizes") {
        print_sizes();
        return;
    }

    let mut ref_dir = PathBuf::from("/");
    let mut override_base_mac: Option<[u8; 6]> = None;
    let mut duration_secs: u64 = 10;
    let mut running_bcm_opt: Option<PathBuf> = None;
    let mut devlink_conf_opt: Option<PathBuf> = None;
    let mut interfaces_opt: Option<PathBuf> = None;
    let mut check_tc_opt: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        if (args[i] == "--ref-dir" || args[i] == "--dry-run")
            && i + 1 < args.len()
            && !args[i + 1].starts_with('-')
        {
            ref_dir = PathBuf::from(&args[i + 1]);
            i += 2;
            continue;
        }
        if args[i] == "--running-bcm" && i + 1 < args.len() {
            running_bcm_opt = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        if args[i] == "--devlink-conf" && i + 1 < args.len() {
            devlink_conf_opt = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        if args[i] == "--interfaces" && i + 1 < args.len() {
            interfaces_opt = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        if args[i] == "--check-tc" && i + 1 < args.len() {
            check_tc_opt = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        if args[i] == "--base-mac" && i + 1 < args.len() {
            match parse_mac_str(&args[i + 1]) {
                Some(m) => override_base_mac = Some(m),
                None => {
                    eprintln!("invalid --base-mac: {}", args[i + 1]);
                    process::exit(2);
                }
            }
            i += 2;
            continue;
        }
        if args[i] == "--duration" && i + 1 < args.len() {
            duration_secs = args[i + 1].parse().unwrap_or(10);
            i += 2;
            continue;
        }
        i += 1;
    }

    if let Some(tc_path) = check_tc_opt {
        match lypy_switchd::copp::validate_tc_batch_file(&tc_path) {
            Ok(count) => {
                println!("TC_BATCH_OK path={} filters={}", tc_path.display(), count);
                process::exit(0);
            }
            Err(e) => {
                eprintln!("TC_BATCH_ERROR path={}: {}", tc_path.display(), e);
                process::exit(1);
            }
        }
    }

    if args.iter().any(|a| a == "--check-drift") {
        let running_bcm = running_bcm_opt
            .unwrap_or_else(|| ref_dir.join("run/lypy-switchd/config.bcm"));
        let devlink_conf = devlink_conf_opt
            .unwrap_or_else(|| ref_dir.join("etc/devlink.conf"));
        let interfaces = interfaces_opt
            .unwrap_or_else(|| ref_dir.join("etc/network/interfaces"));
        let code = run_check_drift(&running_bcm, &devlink_conf, &interfaces);
        process::exit(code);
    }

    if args.iter().any(|a| a == "--dry-run") {
        if let Err(e) = run_dry_run(&ref_dir, override_base_mac) {
            eprintln!("dry-run error: {}", e);
            process::exit(1);
        }
        return;
    }

    if args.iter().any(|a| a == "--live-dry-run") {
        if let Err(e) = run_live_dry_run(&ref_dir, override_base_mac, duration_secs) {
            eprintln!("live-dry-run error: {}", e);
            process::exit(1);
        }
        return;
    }

    if args.iter().any(|a| a == "--live") {
        if let Err(e) = run_live(&ref_dir, override_base_mac) {
            eprintln!("live error: {}", e);
            process::exit(1);
        }
        return;
    }

    eprintln!(
        "Usage: lypy-switchd [--print-sizes | --check-drift [--ref-dir <dir>] [--running-bcm <path>] [--devlink-conf <path>] [--interfaces <path>] | --dry-run --ref-dir <dir> [--base-mac <mac>] | --live --ref-dir <dir> [--base-mac <mac>]]"
    );
    process::exit(2);
}

#[cfg(all(test, feature = "openbcm"))]
mod tests {
    use super::*;

    #[test]
    fn readiness_gate_creates_stats_and_proc_dev_before_minting_token() {
        let tmp = std::env::temp_dir().join(format!("lypy-readiness-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("etc/lypy-switchd")).unwrap();
        fs::create_dir_all(tmp.join("etc/iptables")).unwrap();
        fs::write(
            tmp.join("etc/lypy-switchd/config.bcm"),
            "portmap_68=1:10\n",
        )
        .unwrap();
        fs::write(tmp.join("etc/iptables/rules.v4"), "*filter\nCOMMIT\n").unwrap();
        fs::write(tmp.join("etc/iptables/rules.v6"), "*filter\nCOMMIT\n").unwrap();

        let cfg = RefConfig::load_from_dir(&tmp).unwrap();
        let mut dry = DryRunBackend::new();
        let mut rec = SwitchReconciler::new(0);
        let stats_path = tmp.join("run/port-stats.json");
        let proc_dev_path = tmp.join("run/proc/net/dev");
        assert!(!stats_path.exists());
        assert!(!proc_dev_path.exists());

        let gate = readiness::LiveReadinessGate::start();
        let gate = gate
            .bootstrap(&mut rec, &mut dry, &cfg, &tmp.join("etc/lypy-switchd/config.bcm"))
            .unwrap();
        let gate = gate.apply_snapshot_for_test(&mut rec, &mut dry, Vec::new()).unwrap();
        let gate = gate.sync_links_and_stats(&mut rec, &mut dry, &stats_path).unwrap();
        assert!(stats_path.exists(), "port-stats.json must exist before READY=1");
        assert!(proc_dev_path.exists(), "proc/net/dev must exist before READY=1");
        let (_token, _sflow_rt) = gate.init_sflow(&tmp, &mut dry).unwrap();

        let _ = fs::remove_dir_all(&tmp);
    }
}


#[cfg(test)]
mod diag_socket_tests {
    use super::*;

    #[test]
    fn diag_socket_enforces_0600_and_runs_commands() {
        let tmp = std::env::temp_dir().join(format!("lypy-diag-sock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let sock_path = tmp.join("diag.sock");

        let sock = DiagSocket::bind(&sock_path).unwrap();
        let mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "diag.sock mode must be 0600");

        let mut rec = SwitchReconciler::new(0);
        rec.port_map
            .insert("swp32".to_string(), lypy_switchd::types::LogicalPort::try_new(128).unwrap());
        let mut dry = DryRunBackend::new();
        dry.diag_responses
            .insert("fp show".to_string(), "FP table output\n".to_string());

        let mut c1 = UnixStream::connect(&sock_path).unwrap();
        c1.write_all(b"  fp show  \n").unwrap();
        c1.flush().unwrap();
        sock.poll_once(&mut rec, &mut dry, 0);
        let mut resp1 = String::new();
        c1.read_to_string(&mut resp1).unwrap();
        assert_eq!(resp1, "FP table output\n");
        assert_eq!(dry.diag_cmds, vec!["fp show".to_string()]);

        let mut c_tc = UnixStream::connect(&sock_path).unwrap();
        c_tc.write_all(b"tc-acl show\n").unwrap();
        c_tc.flush().unwrap();
        sock.poll_once(&mut rec, &mut dry, 0);
        let mut resp_tc = String::new();
        c_tc.read_to_string(&mut resp_tc).unwrap();
        assert!(resp_tc.contains("No tc chain 100 hardware ACLs installed"), "got: {}", resp_tc);

        let mut c_pset = UnixStream::connect(&sock_path).unwrap();
        c_pset.write_all(b"port-set swp32 autoneg on duplex half pause-tx on pause-rx off fec rs\n").unwrap();
        c_pset.flush().unwrap();
        sock.poll_once(&mut rec, &mut dry, 0);
        let mut resp_pset = String::new();
        c_pset.read_to_string(&mut resp_pset).unwrap();
        assert_eq!(resp_pset, "OK\n");

        let mut c_pget = UnixStream::connect(&sock_path).unwrap();
        c_pget.write_all(b"port-get swp32\n").unwrap();
        c_pget.flush().unwrap();
        sock.poll_once(&mut rec, &mut dry, 0);
        let mut resp_pget = String::new();
        c_pget.read_to_string(&mut resp_pget).unwrap();
        assert_eq!(
            resp_pget,
            "port=swp32 lp=128 autoneg=on duplex=half pause_tx=on pause_rx=off fec=rs\n"
        );

        let mut c2 = UnixStream::connect(&sock_path).unwrap();
        c2.write_all(b"   \n").unwrap();
        c2.flush().unwrap();
        sock.poll_once(&mut rec, &mut dry, 0);
        let mut resp2 = String::new();
        c2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("ERROR: empty command"), "got: {}", resp2);

        let mut c3 = UnixStream::connect(&sock_path).unwrap();
        let long_cmd = format!("{}\n", "a".repeat(513));
        c3.write_all(long_cmd.as_bytes()).unwrap();
        c3.flush().unwrap();
        sock.poll_once(&mut rec, &mut dry, 0);
        let mut resp3 = String::new();
        c3.read_to_string(&mut resp3).unwrap();
        assert!(resp3.starts_with("ERROR: command exceeds 512 bytes"), "got: {}", resp3);

        drop(sock);
        assert!(!sock_path.exists(), "diag.sock must be removed on Drop");
        let _ = fs::remove_dir_all(&tmp);
    }
}

#![cfg_attr(not(feature = "openbcm"), allow(dead_code))]

use lypy_switchd::{config, mvrp, netlink, platform, replay, sdk, state};

#[cfg(feature = "openbcm")]
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
#[cfg(feature = "openbcm")]
use std::mem::{MaybeUninit, size_of};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process;
#[cfg(feature = "openbcm")]
use std::sync::RwLock;
#[cfg(feature = "openbcm")]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use config::RefConfig;
use netlink::{
    AF_BRIDGE, AF_INET, AF_INET6, NetlinkSocket, RTM_GETADDR, RTM_GETLINK, RTM_GETNEIGH,
    RTM_GETNEXTHOP, RTM_GETROUTE, RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR,
    RTMGRP_IPV6_ROUTE, RTMGRP_LINK, RTMGRP_NEIGH, RTMGRP_NEXTHOP, RTMGRP_TC,
};
use platform::{discover_base_mac, format_mac, parse_mac_str};
use replay::load_snapshot_events;
use sdk::DryRunBackend;
#[cfg(feature = "openbcm")]
use sdk::{BcmBackend, ffi};
use state::SwitchReconciler;

const DEFAULT_DIAG_SOCK_PATH: &str = "/run/lypy-switchd/diag.sock";
const DEFAULT_STATUS_SOCK_PATH: &str = "/run/lypy-switchd/status.sock";
const MAX_DIAG_CMD_BYTES: usize = 512;
const MAX_DIAG_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_DIAG_READ_DEADLINE: Duration = Duration::from_millis(500);
const DEFAULT_DIAG_WRITE_DEADLINE: Duration = Duration::from_secs(2);
const RAW_BCM_SHELL_DISABLED_ERR: &str = "ERROR: raw BCM shell disabled (restart with --allow-unsafe-bcm-shell or use allowlisted commands: port-get, port-set, copp-stats, tc-acl show, mirror, route-lookup, summary, qsfp-reset)\n";

#[cfg(target_os = "linux")]
type ModeT = u32;
#[cfg(not(target_os = "linux"))]
type ModeT = u16;

#[cfg(target_os = "linux")]
type NfdsT = std::os::raw::c_ulong;
#[cfg(not(target_os = "linux"))]
type NfdsT = std::os::raw::c_uint;

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[repr(C)]
struct SigAction {
    sa_handler: usize,
    sa_mask: [u64; 16],
    sa_flags: c_int,
    sa_restorer: Option<extern "C" fn()>,
}

#[cfg(all(target_os = "linux", target_pointer_width = "32"))]
#[repr(C)]
struct SigAction {
    sa_handler: usize,
    sa_mask: [u32; 32],
    sa_flags: c_int,
    sa_restorer: Option<extern "C" fn()>,
}

#[cfg(not(target_os = "linux"))]
#[repr(C)]
struct SigAction {
    sa_handler: usize,
    sa_mask: u32,
    sa_flags: c_int,
}

unsafe extern "C" {
    fn umask(mask: ModeT) -> ModeT;
    fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: c_int) -> c_int;
    fn sigaction(sig: c_int, act: *const SigAction, oldact: *mut SigAction) -> c_int;
}

static UMASK_LOCK: Mutex<()> = Mutex::new(());
static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static SIGHUP_RECEIVED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

extern "C" fn handle_sighup_signal(_sig: c_int) {
    SIGHUP_RECEIVED.store(true, Ordering::Relaxed);
}

fn make_sigaction(handler: usize) -> SigAction {
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    {
        SigAction {
            sa_handler: handler,
            sa_mask: [0u64; 16],
            sa_flags: 0, // Explicitly NO SA_RESTART so poll()/syscalls wake promptly on signals
            sa_restorer: None,
        }
    }
    #[cfg(all(target_os = "linux", target_pointer_width = "32"))]
    {
        SigAction {
            sa_handler: handler,
            sa_mask: [0u32; 32],
            sa_flags: 0,
            sa_restorer: None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        SigAction {
            sa_handler: handler,
            sa_mask: 0,
            sa_flags: 0,
        }
    }
}

fn install_signal_handlers() -> Result<(), String> {
    const SIGHUP: c_int = 1;
    const SIGINT: c_int = 2;
    const SIGPIPE: c_int = 13;
    const SIGTERM: c_int = 15;
    const SIG_IGN: usize = 1;

    let specs = [
        (SIGINT, handle_shutdown_signal as *const () as usize, "SIGINT"),
        (SIGTERM, handle_shutdown_signal as *const () as usize, "SIGTERM"),
        (SIGHUP, handle_sighup_signal as *const () as usize, "SIGHUP"),
        (SIGPIPE, SIG_IGN, "SIGPIPE"),
    ];
    for (sig, handler, name) in specs {
        let act = make_sigaction(handler);
        let rc = unsafe { sigaction(sig, &act as *const SigAction, std::ptr::null_mut()) };
        if rc != 0 {
            return Err(format!(
                "sigaction({}) failed: {}",
                name,
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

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
    let mut cmd_nl = NetlinkSocket::open_command()?;
    let mut dump_events = Vec::new();
    dump_events.extend(cmd_nl.dump_all(RTM_GETLINK, 0)?);
    if let Ok(bv_evs) = cmd_nl.dump_all(RTM_GETLINK, AF_BRIDGE) {
        dump_events.extend(bv_evs);
    }
    dump_events.extend(cmd_nl.dump_all(RTM_GETADDR, 0)?);
    dump_events.extend(cmd_nl.dump_all(RTM_GETNEIGH, 0)?);
    if let Ok(fdb_evs) = cmd_nl.dump_all(RTM_GETNEIGH, AF_BRIDGE) {
        dump_events.extend(fdb_evs);
    }
    if let Ok(nh_evs) = cmd_nl.dump_all(RTM_GETNEXTHOP, 0) {
        dump_events.extend(nh_evs);
    }
    dump_events.extend(cmd_nl.dump_all(RTM_GETROUTE, AF_INET)?);
    dump_events.extend(cmd_nl.dump_all(RTM_GETROUTE, AF_INET6)?);
    for ifindex in cmd_nl.ifindex_to_name_snapshot().into_keys().filter(|&i| i > 0) {
        if let Ok(tc_evs) = cmd_nl.dump_tfilters_ingress(ifindex) {
            dump_events.extend(tc_evs);
        }
    }
    nl.adopt_maps_from(&cmd_nl);
    rec.apply_snapshot_events(&mut dry, dump_events)
        .map_err(|e| e.to_string())?;

    let start = Instant::now();
    let mut live_events = 0usize;
    let mut event_errors = 0usize;
    while start.elapsed() < Duration::from_secs(duration_secs) {
        match nl.poll_events(250) {
            Ok(outcome) => {
                if outcome.overflowed {
                    rec.report.netlink_overflows += 1;
                    eprintln!("WARN: live-dry-run netlink ENOBUFS overflow");
                }
                for ev in outcome.events {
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
fn run_live(
    _ref_dir: &Path,
    _override_base_mac: Option<[u8; 6]>,
    _allow_unsafe_bcm_shell: bool,
) -> Result<(), String> {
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
        AF_BRIDGE, AF_INET, AF_INET6, NetlinkSocket, RTM_GETADDR, RTM_GETLINK, RTM_GETNEIGH,
        RTM_GETNEXTHOP, RTM_GETROUTE,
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

    fn load_sflow_config_fail_closed(ref_dir: &Path) -> SflowConfig {
        let native_path = ref_dir.join("etc/lypy-switchd/sflow.conf");
        let legacy_path = ref_dir.join("etc/hsflowd.conf");
        let disabled = || SflowConfig {
            collectors: Vec::new(),
            sampling_rate: 0,
            polling_secs: 0,
            ..SflowConfig::default()
        };
        match SflowConfig::try_load_from_disk(&native_path) {
            Ok(Some(cfg)) => cfg,
            Ok(None) => match SflowConfig::try_load_from_disk(&legacy_path) {
                Ok(Some(cfg)) => cfg,
                Ok(None) => SflowConfig::default(),
                Err(e) => {
                    eprintln!(
                        "ERROR: malformed sFlow config {}: {}; disabling sFlow export (fail closed)",
                        legacy_path.display(),
                        e
                    );
                    disabled()
                }
            },
            Err(e) => {
                eprintln!(
                    "ERROR: malformed sFlow config {}: {}; disabling sFlow export (fail closed)",
                    native_path.display(),
                    e
                );
                disabled()
            }
        }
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
            // Open the subscribed live event socket FIRST so no kernel events are missed while
            // running RTM_GET* dumps on a dedicated unsubscribed command socket.
            let mut nl = NetlinkSocket::open(groups)?;
            let mut cmd_nl = NetlinkSocket::open_command()?;
            let mut dump_events = Vec::new();
            dump_events.extend(cmd_nl.dump_all(RTM_GETLINK, 0)?);
            if let Ok(bv_evs) = cmd_nl.dump_all(RTM_GETLINK, AF_BRIDGE) {
                dump_events.extend(bv_evs);
            }
            dump_events.extend(cmd_nl.dump_all(RTM_GETADDR, 0)?);
            dump_events.extend(cmd_nl.dump_all(RTM_GETNEIGH, 0)?);
            if let Ok(fdb_evs) = cmd_nl.dump_all(RTM_GETNEIGH, AF_BRIDGE) {
                dump_events.extend(fdb_evs);
            }
            if let Ok(nh_evs) = cmd_nl.dump_all(RTM_GETNEXTHOP, 0) {
                dump_events.extend(nh_evs);
            }
            dump_events.extend(cmd_nl.dump_all(RTM_GETROUTE, AF_INET)?);
            dump_events.extend(cmd_nl.dump_all(RTM_GETROUTE, AF_INET6)?);
            for ifindex in cmd_nl.ifindex_to_name_snapshot().into_keys().filter(|&i| i > 0) {
                if let Ok(tc_evs) = cmd_nl.dump_tfilters_ingress(ifindex) {
                    dump_events.extend(tc_evs);
                }
            }
            nl.adopt_maps_from(&cmd_nl);
            rec.apply_snapshot_events(backend, dump_events)
                .map_err(|e| e.to_string())?;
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
            if let Err(e) = backend.stat_sync() {
                eprintln!("WARN: initial boot stat_sync failed (non-fatal): {}", e);
            }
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
            let sflow_cfg = load_sflow_config_fail_closed(ref_dir);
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

struct QsfpResetReq {
    cage: u8,
    reply_tx: mpsc::SyncSender<String>,
}

struct DiagRequest {
    is_readonly: bool,
    cmd: String,
    reply_tx: mpsc::SyncSender<String>,
}

fn bind_unix_listener_secure(path: &Path, mode: u32) -> Result<UnixListener, String> {
    // Only mask group/other permission bits (never owner bits 0o700) so concurrent
    // directory creation in other threads cannot lose owner +x while still guaranteeing
    // zero group/other TOCTOU exposure before chmod.
    let desired_umask = ((!mode) & 0o077) as ModeT;
    let listener = {
        let _guard = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {}", parent.display(), e))?;
        }
        let _ = fs::remove_file(path);
        let old_mask = unsafe { umask(desired_umask) };
        let res = UnixListener::bind(path);
        unsafe { umask(old_mask) };
        res.map_err(|e| format!("bind {}: {}", path.display(), e))?
    };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {:04o} {}: {}", mode, path.display(), e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking {}: {}", path.display(), e))?;
    Ok(listener)
}

fn write_all_with_deadline(stream: &mut UnixStream, mut data: &[u8], write_deadline: Duration) {
    let deadline = Instant::now() + write_deadline;
    while !data.is_empty() {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining < Duration::from_millis(1) {
            break;
        }
        let _ = stream.set_write_timeout(Some(remaining));
        match stream.write(data) {
            Ok(0) => break,
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = stream.flush();
}

fn send_diag_reply(stream: &mut UnixStream, body: &str, write_deadline: Duration) {
    if body.len() <= MAX_DIAG_RESPONSE_BYTES {
        write_all_with_deadline(stream, body.as_bytes(), write_deadline);
    } else {
        let mut cut = MAX_DIAG_RESPONSE_BYTES;
        while cut > 0 && !body.is_char_boundary(cut) {
            cut -= 1;
        }
        write_all_with_deadline(stream, &body.as_bytes()[..cut], write_deadline);
        write_all_with_deadline(
            stream,
            b"\n[output truncated at 2 MiB]\n",
            Duration::from_millis(200),
        );
    }
    let _ = stream.shutdown(Shutdown::Both);
}

fn read_diag_command(stream: &mut UnixStream, read_deadline: Duration) -> Result<String, String> {
    let _ = stream.set_nonblocking(false);
    let deadline = Instant::now() + read_deadline;
    let mut buf: Vec<u8> = Vec::with_capacity(MAX_DIAG_CMD_BYTES + 2);
    let mut chunk = [0u8; MAX_DIAG_CMD_BYTES + 1];
    let mut too_long = false;

    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err("ERROR: read timeout\n".to_string());
        };
        if remaining < Duration::from_millis(1) {
            return Err("ERROR: read timeout\n".to_string());
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &chunk[..n];
                if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                    if buf.len() + nl_pos > MAX_DIAG_CMD_BYTES {
                        too_long = true;
                    } else {
                        buf.extend_from_slice(&slice[..nl_pos]);
                    }
                    break;
                }
                if buf.len() + n > MAX_DIAG_CMD_BYTES {
                    too_long = true;
                    break;
                }
                buf.extend_from_slice(slice);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Err("ERROR: read timeout\n".to_string());
            }
            Err(e) => {
                return Err(format!("ERROR: read failed: {}\n", e));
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
        return Err("ERROR: command exceeds 512 bytes\n".to_string());
    }

    let raw = std::str::from_utf8(&buf)
        .map_err(|_| "ERROR: command is not valid UTF-8\n".to_string())?;
    let cmd = raw.trim();
    if cmd.is_empty() {
        return Err("ERROR: empty command\n".to_string());
    }
    if cmd.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err("ERROR: invalid control character in command\n".to_string());
    }
    Ok(cmd.to_string())
}

fn readonly_denied_err(cmd: &str) -> String {
    let verb = cmd.split_whitespace().next().unwrap_or(cmd);
    format!(
        "ERROR: command '{}' is not permitted on read-only status.sock (allowed: port-get, copp-stats, tc-acl show, mirror show, route-lookup, summary)\n",
        verb
    )
}

fn execute_diag_request<B: sdk::DataplaneBackend>(
    rec: &mut SwitchReconciler,
    backend: &mut B,
    unit: i32,
    is_readonly: bool,
    cmd: &str,
    allow_unsafe_bcm_shell: bool,
) -> String {
    if is_readonly {
        return match rec.handle_readonly_diag_cmd(backend, cmd) {
            Some(output) => output,
            None => readonly_denied_err(cmd),
        };
    }
    if let Some(output) = rec.handle_diag_cmd(backend, cmd) {
        return output;
    }
    if !allow_unsafe_bcm_shell {
        return RAW_BCM_SHELL_DISABLED_ERR.to_string();
    }
    match backend.run_diag_cmd_capture(unit, cmd) {
        Ok(output) => output,
        Err(e) => format!("ERROR: {}\n", e),
    }
}

fn handle_diag_connection(
    stream: &mut UnixStream,
    is_readonly: bool,
    req_tx: &mpsc::SyncSender<DiagRequest>,
    qsfp_tx: Option<&mpsc::SyncSender<QsfpResetReq>>,
    mvrp_observer: &mvrp::MvrpObserver,
    read_deadline: Duration,
    write_deadline: Duration,
) {
    let cmd = match read_diag_command(stream, read_deadline) {
        Ok(c) => c,
        Err(err_msg) => {
            send_diag_reply(stream, &err_msg, write_deadline);
            return;
        }
    };

    let cmd_tokens: Vec<&str> = cmd.split_whitespace().collect();
    if matches!(cmd_tokens.as_slice(), ["mvrp", "show"]) {
        send_diag_reply(stream, &mvrp_observer.format_show(), write_deadline);
        return;
    }

    if cmd == "qsfp-reset" || cmd.starts_with("qsfp-reset ") {
        if is_readonly {
            send_diag_reply(stream, &readonly_denied_err(&cmd), write_deadline);
            return;
        }
        let mut parts = cmd.split_whitespace();
        let _ = parts.next();
        let resp = match (parts.next(), parts.next()) {
            (Some(cage_str), None) => match cage_str.parse::<u8>() {
                Ok(cage) => match qsfp_tx {
                    Some(tx) => {
                        let (reply_tx, reply_rx) = mpsc::sync_channel::<String>(1);
                        match tx.try_send(QsfpResetReq { cage, reply_tx }) {
                            Ok(()) => match reply_rx.recv_timeout(Duration::from_secs(5)) {
                                Ok(msg) => msg,
                                Err(_) => {
                                    "ERROR: qsfp-reset timed out waiting for platform thread\n"
                                        .to_string()
                                }
                            },
                            Err(mpsc::TrySendError::Full(_)) => {
                                "ERROR: platform thread busy; retry later\n".to_string()
                            }
                            Err(mpsc::TrySendError::Disconnected(_)) => {
                                "ERROR: platform thread unavailable\n".to_string()
                            }
                        }
                    }
                    None => "ERROR: platform manager unavailable\n".to_string(),
                },
                Err(_) => format!("ERROR: invalid cage '{}': expected 1..=32\n", cage_str),
            },
            _ => "ERROR: usage: qsfp-reset <cage>\n".to_string(),
        };
        send_diag_reply(stream, &resp, write_deadline);
        return;
    }

    let (reply_tx, reply_rx) = mpsc::sync_channel::<String>(1);
    let resp = match req_tx.try_send(DiagRequest {
        is_readonly,
        cmd,
        reply_tx,
    }) {
        Ok(()) => match reply_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(out) => out,
            Err(_) => "ERROR: diag command timed out waiting for main loop\n".to_string(),
        },
        Err(mpsc::TrySendError::Full(_)) => {
            "ERROR: diag request queue full; retry later\n".to_string()
        }
        Err(mpsc::TrySendError::Disconnected(_)) => {
            "ERROR: daemon shutting down\n".to_string()
        }
    };
    send_diag_reply(stream, &resp, write_deadline);
}

struct DiagServer {
    diag_path: PathBuf,
    status_path: Option<PathBuf>,
    req_rx: mpsc::Receiver<DiagRequest>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DiagServer {
    fn start(
        diag_path: &Path,
        status_path: Option<&Path>,
        qsfp_tx: Option<mpsc::SyncSender<QsfpResetReq>>,
    ) -> Result<Self, String> {
        Self::start_with_deadlines(
            diag_path,
            status_path,
            qsfp_tx,
            DEFAULT_DIAG_READ_DEADLINE,
            DEFAULT_DIAG_WRITE_DEADLINE,
        )
    }

    fn start_with_deadlines(
        diag_path: &Path,
        status_path: Option<&Path>,
        qsfp_tx: Option<mpsc::SyncSender<QsfpResetReq>>,
        read_deadline: Duration,
        write_deadline: Duration,
    ) -> Result<Self, String> {
        let mvrp_sock = mvrp::open_mvrp_packet_socket().ok();
        let mvrp_enabled = mvrp_sock.is_some();
        if mvrp_enabled {
            eprintln!("INFO: mvrp dry-run observer listening on AF_PACKET ethertype=0x88f5");
        }
        let mvrp_observer = mvrp::MvrpObserver::new(mvrp_enabled);
        Self::start_with_deadlines_and_mvrp(
            diag_path,
            status_path,
            qsfp_tx,
            read_deadline,
            write_deadline,
            mvrp_sock,
            mvrp_observer,
        )
    }

    fn start_with_deadlines_and_mvrp(
        diag_path: &Path,
        status_path: Option<&Path>,
        qsfp_tx: Option<mpsc::SyncSender<QsfpResetReq>>,
        read_deadline: Duration,
        write_deadline: Duration,
        mvrp_sock: Option<std::os::fd::OwnedFd>,
        mut mvrp_observer: mvrp::MvrpObserver,
    ) -> Result<Self, String> {
        let diag_listener = bind_unix_listener_secure(diag_path, 0o600)?;
        let status_listener = match status_path {
            Some(p) => Some(bind_unix_listener_secure(p, 0o640)?),
            None => None,
        };
        let (req_tx, req_rx) = mpsc::sync_channel::<DiagRequest>(16);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let thread = std::thread::Builder::new()
            .name("lypy-diag".to_string())
            .spawn(move || {
                while !stop_bg.load(Ordering::Acquire) {
                    let mut pfds = Vec::with_capacity(3);
                    pfds.push(PollFd {
                        fd: diag_listener.as_raw_fd(),
                        events: POLLIN,
                        revents: 0,
                    });
                    let status_pfd_idx = if let Some(ref sl) = status_listener {
                        let idx = pfds.len();
                        pfds.push(PollFd {
                            fd: sl.as_raw_fd(),
                            events: POLLIN,
                            revents: 0,
                        });
                        Some(idx)
                    } else {
                        None
                    };
                    let mvrp_pfd_idx = if let Some(ref ms) = mvrp_sock {
                        let idx = pfds.len();
                        pfds.push(PollFd {
                            fd: ms.as_raw_fd(),
                            events: POLLIN,
                            revents: 0,
                        });
                        Some(idx)
                    } else {
                        None
                    };
                    let rc = unsafe { poll(pfds.as_mut_ptr(), pfds.len() as NfdsT, 50) };
                    if rc > 0 {
                        if (pfds[0].revents & POLLIN) != 0 {
                            for _ in 0..8 {
                                if stop_bg.load(Ordering::Acquire) {
                                    break;
                                }
                                match diag_listener.accept() {
                                    Ok((mut stream, _)) => {
                                        handle_diag_connection(
                                            &mut stream,
                                            false,
                                            &req_tx,
                                            qsfp_tx.as_ref(),
                                            &mvrp_observer,
                                            read_deadline,
                                            write_deadline,
                                        );
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(e) => {
                                        eprintln!("WARN: diag.sock accept error: {}", e);
                                        break;
                                    }
                                }
                            }
                        }
                        if let (Some(sl), Some(idx)) = (&status_listener, status_pfd_idx)
                            && (pfds[idx].revents & POLLIN) != 0
                        {
                            for _ in 0..8 {
                                if stop_bg.load(Ordering::Acquire) {
                                    break;
                                }
                                match sl.accept() {
                                    Ok((mut stream, _)) => {
                                        handle_diag_connection(
                                            &mut stream,
                                            true,
                                            &req_tx,
                                            None,
                                            &mvrp_observer,
                                            read_deadline,
                                            write_deadline,
                                        );
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(e) => {
                                        eprintln!("WARN: status.sock accept error: {}", e);
                                        break;
                                    }
                                }
                            }
                        }
                        if let (Some(ms), Some(idx)) = (&mvrp_sock, mvrp_pfd_idx)
                            && (pfds[idx].revents & POLLIN) != 0
                        {
                            mvrp::drain_mvrp_socket(ms.as_raw_fd(), &mut mvrp_observer);
                        }
                    }
                    mvrp_observer.maybe_audit(Instant::now());
                }
            })
            .map_err(|e| format!("spawn diag server thread: {}", e))?;

        Ok(Self {
            diag_path: diag_path.to_path_buf(),
            status_path: status_path.map(Path::to_path_buf),
            req_rx,
            stop,
            thread: Some(thread),
        })
    }

    fn poll_once<B: sdk::DataplaneBackend>(
        &self,
        rec: &mut SwitchReconciler,
        backend: &mut B,
        unit: i32,
        allow_unsafe_bcm_shell: bool,
    ) {
        const MAX_CMDS_PER_TICK: usize = 8;
        for _ in 0..MAX_CMDS_PER_TICK {
            match self.req_rx.try_recv() {
                Ok(req) => {
                    let resp = execute_diag_request(
                        rec,
                        backend,
                        unit,
                        req.is_readonly,
                        &req.cmd,
                        allow_unsafe_bcm_shell,
                    );
                    let _ = req.reply_tx.send(resp);
                }
                Err(_) => break,
            }
        }
    }

    #[cfg(test)]
    fn poll_wait_one<B: sdk::DataplaneBackend>(
        &self,
        rec: &mut SwitchReconciler,
        backend: &mut B,
        unit: i32,
        allow_unsafe_bcm_shell: bool,
        timeout: Duration,
    ) -> bool {
        match self.req_rx.recv_timeout(timeout) {
            Ok(req) => {
                let resp = execute_diag_request(
                    rec,
                    backend,
                    unit,
                    req.is_readonly,
                    &req.cmd,
                    allow_unsafe_bcm_shell,
                );
                let _ = req.reply_tx.send(resp);
                true
            }
            Err(_) => false,
        }
    }
}

impl Drop for DiagServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.diag_path);
        if let Some(ref p) = self.status_path {
            let _ = fs::remove_file(p);
        }
    }
}

fn is_readonly_diag_cmd(cmd: &str) -> bool {
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    match tokens.as_slice() {
        ["summary"]
        | ["copp-stats"]
        | ["tc-acl", "show"]
        | ["mirror", "show"]
        | ["mvrp", "show"] => true,
        ["port-get", ..] | ["route-lookup", ..] => true,
        _ => false,
    }
}

fn send_diag_client_request(sock_path: &Path, cmd: &str) -> Result<String, io::Error> {
    let mut stream = UnixStream::connect(sock_path)?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    stream.write_all(format!("{}\n", cmd.trim()).as_bytes())?;
    stream.flush()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

fn run_diag_client_with_paths(
    cmd: &str,
    explicit_sock: Option<&Path>,
    status_path: &Path,
    diag_path: &Path,
) -> Result<String, String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err("ERROR: empty command".to_string());
    }
    let resp = if let Some(path) = explicit_sock {
        send_diag_client_request(path, trimmed)
            .map_err(|e| format!("ERROR: connect/communicate {}: {}", path.display(), e))?
    } else if is_readonly_diag_cmd(trimmed) {
        match send_diag_client_request(status_path, trimmed) {
            Ok(out) => out,
            Err(status_err) => match send_diag_client_request(diag_path, trimmed) {
                Ok(out) => out,
                Err(diag_err) => {
                    return Err(format!(
                        "ERROR: failed connecting to {} ({}) and {} ({})",
                        status_path.display(),
                        status_err,
                        diag_path.display(),
                        diag_err
                    ));
                }
            },
        }
    } else {
        send_diag_client_request(diag_path, trimmed)
            .map_err(|e| format!("ERROR: connect/communicate {}: {}", diag_path.display(), e))?
    };

    if resp.trim_start().starts_with("ERROR:") {
        return Err(resp.trim_end().to_string());
    }
    Ok(resp)
}

#[cfg(feature = "openbcm")]
struct LiveWatchdogGuard {
    plat: Arc<platform::PlatformManager>,
    armed: bool,
}

#[cfg(feature = "openbcm")]
impl LiveWatchdogGuard {
    fn unarmed(plat: Arc<platform::PlatformManager>) -> Self {
        Self { plat, armed: false }
    }

    fn mark_armed(&mut self) {
        self.armed = true;
    }

    fn disarm(mut self) -> Result<(), String> {
        if self.armed {
            self.armed = false;
            self.plat.disarm_watchdog()?;
        }
        Ok(())
    }
}

#[cfg(feature = "openbcm")]
impl Drop for LiveWatchdogGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            if let Err(e) = self.plat.disarm_watchdog() {
                eprintln!("WARN: failed to disarm chassis watchdog on drop: {}", e);
            }
        }
    }
}

#[cfg(feature = "openbcm")]
struct ShutdownOnDrop;

#[cfg(feature = "openbcm")]
impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        SHUTDOWN.store(true, Ordering::Release);
    }
}

#[cfg(feature = "openbcm")]
#[derive(Debug, Default, Clone, Copy)]
struct PlatformTelemetrySnapshot {
    max_temp_mc: Option<i32>,
    fan_pwm_pct: Option<u8>,
}

#[cfg(feature = "openbcm")]
fn sync_platform_telemetry_to_rec(
    rec: &mut SwitchReconciler,
    telemetry: &Arc<Mutex<PlatformTelemetrySnapshot>>,
    wdt_kicked: &Arc<AtomicBool>,
) {
    let (max_temp_mc, fan_pwm_pct) = telemetry
        .lock()
        .map(|t| (t.max_temp_mc, t.fan_pwm_pct))
        .unwrap_or((None, None));
    rec.update_platform_telemetry(
        max_temp_mc,
        fan_pwm_pct,
        wdt_kicked.load(Ordering::Acquire),
    );
}

#[cfg(feature = "openbcm")]
#[derive(Debug, Default)]
struct SflowRuntimeSnapshot {
    agent_ctx: Option<lypy_switchd::sflow::SflowAgentContext>,
    agent_vrf_present: bool,
    port_ifindex: BTreeMap<lypy_switchd::types::LogicalPort, u32>,
    vlan_actions: BTreeMap<(lypy_switchd::types::LogicalPort, u16), lypy_switchd::sflow::VlanNormalizeAction>,
}

#[cfg(feature = "openbcm")]
fn build_sflow_snapshot(rec: &SwitchReconciler, agent_name: &str) -> Arc<SflowRuntimeSnapshot> {
    Arc::new(SflowRuntimeSnapshot {
        agent_ctx: rec.sflow_agent_context(agent_name),
        agent_vrf_present: rec.sflow_agent_vrf_ifindex(agent_name).is_some(),
        port_ifindex: rec.port_ifindex_map(),
        vlan_actions: rec.sflow_vlan_actions(),
    })
}

#[cfg(feature = "openbcm")]
fn publish_sflow_snapshot(
    rec: &SwitchReconciler,
    agent_name: &str,
    shared: &Arc<RwLock<Arc<SflowRuntimeSnapshot>>>,
) {
    let next = build_sflow_snapshot(rec, agent_name);
    if let Ok(mut guard) = shared.write() {
        *guard = next;
    }
}

#[cfg(feature = "openbcm")]
fn export_sflow_counters_with_snap(
    exporter: &mut lypy_switchd::sflow::SflowExporter,
    snapshot: &Arc<RwLock<Arc<SflowRuntimeSnapshot>>>,
    snaps: &[lypy_switchd::sflow::PortCounterSnapshot],
) {
    let snap = snapshot
        .read()
        .map(|g| Arc::clone(&*g))
        .unwrap_or_else(|e| Arc::clone(&*e.into_inner()));
    if let Some(agent_ctx) = snap.agent_ctx {
        if let Err(e) = exporter.export_counter_samples(agent_ctx, snaps) {
            eprintln!("WARN: sFlow counter export error: {}", e);
        }
    } else if !exporter.config().agent.is_empty() && !snap.agent_vrf_present {
        let _ = exporter.ensure_sockets(None);
    }
}

#[cfg(feature = "openbcm")]
fn run_sflow_thread(
    rx: Option<mpsc::Receiver<lypy_switchd::sflow::RawSampledPacket>>,
    cntr_rx: mpsc::Receiver<Vec<lypy_switchd::sflow::PortCounterSnapshot>>,
    mut exporter: lypy_switchd::sflow::SflowExporter,
    snapshot: Arc<RwLock<Arc<SflowRuntimeSnapshot>>>,
) {
    const MAX_FLOW_BATCH: usize = 512;
    let mut batch: Vec<lypy_switchd::sflow::RawSampledPacket> = Vec::with_capacity(MAX_FLOW_BATCH);

    while !SHUTDOWN.load(Ordering::Relaxed) {
        batch.clear();
        if let Some(ref flow_rx) = rx {
            match flow_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(first) => {
                    batch.push(first);
                    while batch.len() < MAX_FLOW_BATCH {
                        match flow_rx.try_recv() {
                            Ok(pkt) => batch.push(pkt),
                            Err(_) => break,
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    while let Ok(snaps) = cntr_rx.try_recv() {
                        export_sflow_counters_with_snap(&mut exporter, &snapshot, &snaps);
                    }
                    break;
                }
            }
        } else {
            match cntr_rx.recv_timeout(Duration::from_millis(200)) {
                Ok(snaps) => {
                    export_sflow_counters_with_snap(&mut exporter, &snapshot, &snaps);
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        if !batch.is_empty() {
            let snap = snapshot
                .read()
                .map(|g| Arc::clone(&*g))
                .unwrap_or_else(|e| Arc::clone(&*e.into_inner()));
            if let Some(agent_ctx) = snap.agent_ctx {
                let drops = sdk::take_sflow_rx_drops();
                let to_send = std::mem::take(&mut batch);
                if let Err(e) = exporter.export_flow_samples(
                    agent_ctx,
                    to_send,
                    &snap.port_ifindex,
                    &snap.vlan_actions,
                    drops,
                ) {
                    eprintln!("WARN: sFlow flow export error: {}", e);
                }
            } else if !exporter.config().agent.is_empty() && !snap.agent_vrf_present {
                let _ = exporter.ensure_sockets(None);
            }
        }

        while let Ok(snaps) = cntr_rx.try_recv() {
            export_sflow_counters_with_snap(&mut exporter, &snapshot, &snaps);
        }
    }
}

#[cfg(feature = "openbcm")]
fn dump_resync_snapshot(
    known_ifindexes: &[i32],
) -> Result<(Vec<netlink::NetlinkEvent>, NetlinkSocket), String> {
    let mut cmd_nl = NetlinkSocket::open_command()?;
    let mut dump_events = Vec::new();
    dump_events.extend(cmd_nl.dump_all(RTM_GETLINK, 0)?);
    if let Ok(bv_evs) = cmd_nl.dump_all(RTM_GETLINK, AF_BRIDGE) {
        dump_events.extend(bv_evs);
    }
    dump_events.extend(cmd_nl.dump_all(RTM_GETADDR, 0)?);
    dump_events.extend(cmd_nl.dump_all(RTM_GETNEIGH, 0)?);
    if let Ok(fdb_evs) = cmd_nl.dump_all(RTM_GETNEIGH, AF_BRIDGE) {
        dump_events.extend(fdb_evs);
    }
    if let Ok(nh_evs) = cmd_nl.dump_all(RTM_GETNEXTHOP, 0) {
        dump_events.extend(nh_evs);
    }
    dump_events.extend(cmd_nl.dump_all(RTM_GETROUTE, AF_INET)?);
    dump_events.extend(cmd_nl.dump_all(RTM_GETROUTE, AF_INET6)?);

    let mut tc_ifindexes: BTreeSet<i32> = cmd_nl
        .ifindex_to_name_snapshot()
        .into_keys()
        .filter(|&i| i > 0)
        .collect();
    for &idx in known_ifindexes {
        if idx > 0 {
            tc_ifindexes.insert(idx);
        }
    }
    for ifindex in tc_ifindexes {
        if let Ok(tc_evs) = cmd_nl.dump_tfilters_ingress(ifindex) {
            dump_events.extend(tc_evs);
        }
    }
    // Always signal that a complete tc chain 100 dump occurred so apply_resync_snapshot
    // prunes vanished chain 100 entries even when zero filters remain on any interface.
    dump_events.push(netlink::NetlinkEvent::TcChanged { ifindex: 0 });
    Ok((dump_events, cmd_nl))
}

#[cfg(feature = "openbcm")]
fn run_live(
    ref_dir: &Path,
    override_base_mac: Option<[u8; 6]>,
    allow_unsafe_bcm_shell: bool,
) -> Result<(), String> {
    install_signal_handlers()?;
    SHUTDOWN.store(false, Ordering::Release);
    SIGHUP_RECEIVED.store(false, Ordering::Release);
    let _shutdown_guard = ShutdownOnDrop;

    let cfg = RefConfig::load_from_dir(ref_dir)?;
    let sysfs_board = lypy_switchd::boards::detect_board_from_sysfs();
    if sysfs_board.name() != cfg.board().name() {
        return Err(format!(
            "board mismatch: sysfs hardware is '{}' ({}) but config.bcm targets '{}' ({}); refusing to boot mismatched ASIC config",
            sysfs_board.name(),
            sysfs_board.id(),
            cfg.board().name(),
            cfg.board().id()
        ));
    }

    let active_bcm_path = write_active_bcm_config(ref_dir, &cfg)?;
    let plat = Arc::new(platform::PlatformManager::new("/sys"));
    {
        let panic_plat = Arc::clone(&plat);
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = panic_plat.disarm_watchdog();
            prev_hook(info);
        }));
    }
    let pstat = plat.init_board_deferred_wdt()?;
    let mut watchdog = LiveWatchdogGuard::unarmed(Arc::clone(&plat));
    println!("Platform init (deferred WDT): {:?}", pstat);

    let base_mac = discover_base_mac(override_base_mac);
    println!("Base MAC: {}", format_mac(&base_mac));

    let mut bcm = BcmBackend::new();
    let mut rec = SwitchReconciler::with_base_mac(0, base_mac, override_base_mac.is_some());

    let epoch = Instant::now();
    let heartbeat_ms = Arc::new(AtomicU64::new(0));
    let wdt_kicked_flag = Arc::new(AtomicBool::new(false));
    let plat_telemetry = Arc::new(Mutex::new(PlatformTelemetrySnapshot {
        max_temp_mc: (pstat.max_temp_mc > 0).then_some(pstat.max_temp_mc),
        fan_pwm_pct: (pstat.fan_pwm_pct > 0).then_some(pstat.fan_pwm_pct),
    }));

    let gate = readiness::LiveReadinessGate::start();
    let gate = gate.bootstrap(&mut rec, &mut bcm, &cfg, &active_bcm_path)?;
    heartbeat_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Release);

    if sysfs_board.name() != rec.board_name() {
        return Err(format!(
            "board mismatch after bootstrap: sysfs hardware is '{}' but reconciler initialised '{}'",
            sysfs_board.name(),
            rec.board_name()
        ));
    }

    // Arm/kick hardware WDT only AFTER ASIC bootstrap succeeds so slow cold-init cannot trigger
    // a premature chassis watchdog reboot. Mark the guard armed before starting `lypy-wdt` so any
    // subsequent kick is always disarmed cleanly on shutdown or drop.
    watchdog.mark_armed();
    match plat.kick_watchdog() {
        Ok(kicked) => {
            wdt_kicked_flag.store(kicked, Ordering::Release);
        }
        Err(e) => {
            eprintln!("WARN: post-bootstrap watchdog kick error: {}", e);
        }
    }
    platform::sd_notify_watchdog();

    let wd_plat = Arc::clone(&plat);
    let wd_hb = Arc::clone(&heartbeat_ms);
    let wd_kicked = Arc::clone(&wdt_kicked_flag);
    let wd_thread = std::thread::Builder::new()
        .name("lypy-wdt".to_string())
        .spawn(move || {
            while !SHUTDOWN.load(Ordering::Relaxed) {
                for _ in 0..12 {
                    if SHUTDOWN.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break;
                }
                let now_ms = epoch.elapsed().as_millis() as u64;
                let last_ms = wd_hb.load(Ordering::Acquire);
                if now_ms.saturating_sub(last_ms) <= 15_000 {
                    match wd_plat.kick_watchdog() {
                        Ok(kicked) => {
                            wd_kicked.store(kicked, Ordering::Release);
                        }
                        Err(e) => {
                            wd_kicked.store(false, Ordering::Release);
                            eprintln!("WARN: watchdog kick error: {}", e);
                        }
                    }
                    platform::sd_notify_watchdog();
                } else {
                    wd_kicked.store(false, Ordering::Release);
                    eprintln!(
                        "WARN: main loop heartbeat stale ({}ms); withholding watchdog kick",
                        now_ms.saturating_sub(last_ms)
                    );
                }
            }
        })
        .map_err(|e| format!("spawn watchdog thread: {}", e))?;

    let (qsfp_tx, qsfp_rx) = mpsc::sync_channel::<QsfpResetReq>(8);
    let plat_bg = Arc::clone(&plat);
    let tel_bg = Arc::clone(&plat_telemetry);
    let plat_thread = std::thread::Builder::new()
        .name("lypy-plat".to_string())
        .spawn(move || {
            const PLAT_POLL_INTERVAL: Duration = Duration::from_secs(5);
            let mut last_poll = Instant::now();
            while !SHUTDOWN.load(Ordering::Relaxed) {
                let wait = PLAT_POLL_INTERVAL
                    .saturating_sub(last_poll.elapsed())
                    .min(Duration::from_millis(250));
                match qsfp_rx.recv_timeout(wait) {
                    Ok(req) => {
                        let resp = match plat_bg.reset_qsfp_cage(req.cage) {
                            Ok(msg) => format!("OK: {}\n", msg),
                            Err(e) => format!("ERROR: {}\n", e),
                        };
                        let _ = req.reply_tx.send(resp);
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break;
                }
                if last_poll.elapsed() >= PLAT_POLL_INTERVAL {
                    if let Err(e) = plat_bg.poll_hw() {
                        eprintln!("WARN: platform poll_hw error: {}", e);
                    } else {
                        let st = plat_bg.status();
                        if let Ok(mut guard) = tel_bg.lock() {
                            guard.max_temp_mc = (st.max_temp_mc > 0).then_some(st.max_temp_mc);
                            guard.fan_pwm_pct = (st.fan_pwm_pct > 0).then_some(st.fan_pwm_pct);
                        }
                    }
                    last_poll = Instant::now();
                }
            }
        })
        .map_err(|e| format!("spawn platform thread: {}", e))?;

    let groups = RTMGRP_LINK
        | RTMGRP_NEIGH
        | RTMGRP_TC
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV6_ROUTE
        | RTMGRP_NEXTHOP;
    let (gate, mut nl) = gate.open_netlink_and_apply_snapshot(&mut rec, &mut bcm, groups)?;
    heartbeat_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Release);

    sync_platform_telemetry_to_rec(&mut rec, &plat_telemetry, &wdt_kicked_flag);
    let stats_path = Path::new("/run/lypy-switchd/port-stats.json");
    let switchd_stats_path = Path::new("/run/lypy-switchd/switchd-stats.json");
    let gate = gate.sync_links_and_stats(&mut rec, &mut bcm, stats_path)?;
    heartbeat_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Release);
    if let Err(e) = rec.write_switchd_stats_json(&mut bcm, switchd_stats_path) {
        eprintln!("WARN: initial switchd stats write error: {}", e);
    }

    let (ready_token, sflow_rt) = gate.init_sflow(ref_dir, &mut bcm)?;
    heartbeat_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Release);

    let sflow_has_collectors = sflow_rt.exporter.config().has_collectors();
    let sflow_polling_enabled =
        sflow_has_collectors && sflow_rt.exporter.config().polling_secs > 0;
    let sflow_agent_name = sflow_rt.exporter.config().agent.clone();
    let sflow_poll_interval = sflow_rt.poll_interval;
    let mut last_sflow_cntr = sflow_rt.last_cntr;
    let sflow_snapshot = Arc::new(RwLock::new(build_sflow_snapshot(&rec, &sflow_agent_name)));
    let (sflow_cntr_tx, sflow_cntr_rx) =
        mpsc::sync_channel::<Vec<lypy_switchd::sflow::PortCounterSnapshot>>(4);
    let sflow_thread = if sflow_has_collectors {
        let snap_bg = Arc::clone(&sflow_snapshot);
        let rx_bg = sflow_rt.rx;
        let exp_bg = sflow_rt.exporter;
        Some(
            std::thread::Builder::new()
                .name("lypy-sflow".to_string())
                .spawn(move || run_sflow_thread(rx_bg, sflow_cntr_rx, exp_bg, snap_bg))
                .map_err(|e| format!("spawn sflow thread: {}", e))?,
        )
    } else {
        drop(sflow_cntr_rx);
        None
    };

    let diag_server = DiagServer::start(
        Path::new(DEFAULT_DIAG_SOCK_PATH),
        Some(Path::new(DEFAULT_STATUS_SOCK_PATH)),
        Some(qsfp_tx),
    )?;
    println!(
        "Diagnostic sockets ready: {} (0600, allow_unsafe_bcm_shell={}), {} (0640, read-only)",
        DEFAULT_DIAG_SOCK_PATH, allow_unsafe_bcm_shell, DEFAULT_STATUS_SOCK_PATH
    );
    ready_token.notify_ready();

    const STATS_TICK_INTERVAL: Duration = Duration::from_secs(10);
    const LINK_SAFETY_SYNC_INTERVAL: Duration = Duration::from_secs(60);
    let mut last_tick = Instant::now();
    let mut last_link_safety_sync = Instant::now();
    while !SHUTDOWN.load(Ordering::Relaxed) {
        heartbeat_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Release);
        if SIGHUP_RECEIVED.swap(false, Ordering::AcqRel) {
            println!("INFO: SIGHUP ignored (hot reload not supported; use ifreload/lypy-tc-reload)");
        }
        if let Err(e) = rec.handle_linkscan_transitions(&mut bcm) {
            rec.report.sdk_apply_errors += 1;
            eprintln!("WARN: linkscan transition error: {}", e);
        }

        let mut netlink_changed = false;
        match nl.poll_events(50) {
            Ok(outcome) => {
                if outcome.overflowed {
                    const MAX_RESYNC_ATTEMPTS: usize = 3;
                    rec.report.netlink_overflows += 1;
                    eprintln!("WARN: netlink ENOBUFS overflow; running full RTM_GET* resync");
                    for attempt in 1..=MAX_RESYNC_ATTEMPTS {
                        heartbeat_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Release);
                        let drain_overflowed = nl.drain_pending();
                        if drain_overflowed {
                            rec.report.netlink_overflows += 1;
                            eprintln!(
                                "WARN: netlink ENOBUFS persisted during drain (attempt {}/{})",
                                attempt, MAX_RESYNC_ATTEMPTS
                            );
                        }
                        let known_ifindexes = rec.active_ifindexes_for_tc_resync();
                        match dump_resync_snapshot(&known_ifindexes) {
                            Ok((snap, cmd_nl)) => {
                                heartbeat_ms
                                    .store(epoch.elapsed().as_millis() as u64, Ordering::Release);
                                nl.adopt_maps_from(&cmd_nl);
                                if let Err(e) = rec.apply_resync_snapshot(&mut bcm, snap) {
                                    rec.report.sdk_apply_errors += 1;
                                    eprintln!("WARN: ENOBUFS resync apply error: {}", e);
                                }
                                netlink_changed = true;
                                heartbeat_ms
                                    .store(epoch.elapsed().as_millis() as u64, Ordering::Release);
                            }
                            Err(e) => {
                                rec.report.sdk_apply_errors += 1;
                                eprintln!("WARN: ENOBUFS resync dump error: {}", e);
                                break;
                            }
                        }
                        match nl.poll_events(0) {
                            Ok(post) if post.overflowed => {
                                rec.report.netlink_overflows += 1;
                                eprintln!(
                                    "WARN: netlink ENOBUFS recurred during resync (attempt {}/{})",
                                    attempt, MAX_RESYNC_ATTEMPTS
                                );
                                continue;
                            }
                            Ok(post) => {
                                for ev in post.events {
                                    let is_new_route =
                                        matches!(ev, netlink::NetlinkEvent::NewRoute(_));
                                    if let Err(e) = rec.apply_event(&mut bcm, ev) {
                                        if !is_new_route {
                                            rec.report.sdk_apply_errors += 1;
                                        }
                                        eprintln!("WARN: post-resync apply_event error: {}", e);
                                    }
                                }
                                break;
                            }
                            Err(e) => {
                                eprintln!("WARN: post-resync netlink poll error: {}", e);
                                break;
                            }
                        }
                    }
                } else if !outcome.events.is_empty() {
                    netlink_changed = true;
                    for ev in outcome.events {
                        let is_new_route = matches!(ev, netlink::NetlinkEvent::NewRoute(_));
                        if let Err(e) = rec.apply_event(&mut bcm, ev) {
                            if !is_new_route {
                                rec.report.sdk_apply_errors += 1;
                            }
                            eprintln!("WARN: netlink apply_event error: {}", e);
                        }
                    }
                }
                heartbeat_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Release);
            }
            Err(e) => {
                eprintln!("WARN: netlink poll error: {}", e);
            }
        }

        if let Err(e) = rec.handle_linkscan_transitions(&mut bcm) {
            rec.report.sdk_apply_errors += 1;
            eprintln!("WARN: linkscan transition error: {}", e);
        }

        if sflow_has_collectors && netlink_changed {
            publish_sflow_snapshot(&rec, &sflow_agent_name, &sflow_snapshot);
        }

        diag_server.poll_once(&mut rec, &mut bcm, 0, allow_unsafe_bcm_shell);

        if sflow_polling_enabled && last_sflow_cntr.elapsed() >= sflow_poll_interval {
            publish_sflow_snapshot(&rec, &sflow_agent_name, &sflow_snapshot);
            match rec.collect_sflow_counters(&mut bcm) {
                Ok(snaps) => {
                    if let Err(e) = sflow_cntr_tx.try_send(snaps) {
                        eprintln!("WARN: sFlow counter queue send error: {}", e);
                    }
                }
                Err(e) => eprintln!("WARN: sFlow counter collect error: {}", e),
            }
            last_sflow_cntr = Instant::now();
        }

        if last_tick.elapsed() >= STATS_TICK_INTERVAL {
            sync_platform_telemetry_to_rec(&mut rec, &plat_telemetry, &wdt_kicked_flag);
            if let Err(e) = rec.reconcile_bridge_svi_adjacencies(&mut bcm) {
                eprintln!("WARN: reconcile_bridge_svi_adjacencies error: {}", e);
            }
            if let Err(e) = rec.poll_and_write_port_stats(&mut bcm, stats_path) {
                eprintln!("port stats poll error: {}", e);
            }
            if let Err(e) = rec.write_switchd_stats_json(&mut bcm, switchd_stats_path) {
                eprintln!("switchd stats write error: {}", e);
            }
            if sflow_has_collectors {
                publish_sflow_snapshot(&rec, &sflow_agent_name, &sflow_snapshot);
            }
            last_tick = Instant::now();
        }

        if last_link_safety_sync.elapsed() >= LINK_SAFETY_SYNC_INTERVAL {
            let _ = rec.sync_port_links(&mut bcm);
            last_link_safety_sync = Instant::now();
        }
    }

    println!("Received shutdown signal; disarming watchdog, detaching linkscan/RX and destroying KNET netifs...");
    SHUTDOWN.store(true, Ordering::Release);
    drop(diag_server);
    let _ = fs::remove_file("/run/lypy-switchd/.diag.tmp");
    drop(sflow_cntr_tx);
    if let Some(t) = sflow_thread
        && let Err(e) = t.join()
    {
        eprintln!("WARN: sFlow thread join error: {:?}", e);
    }
    if let Err(e) = plat_thread.join() {
        eprintln!("WARN: platform thread join error: {:?}", e);
    }
    if let Err(e) = wd_thread.join() {
        eprintln!("WARN: watchdog thread join error: {:?}", e);
    }
    if let Err(e) = rec.clear_all_mirrors(&mut bcm) {
        eprintln!("WARN: failed to clear active mirrors on shutdown: {}", e);
    }
    if let Err(e) = watchdog.disarm() {
        eprintln!("WARN: failed to disarm chassis watchdog: {}", e);
    }
    bcm.shutdown(0);
    Ok(())
}

fn usage_text() -> &'static str {
    "Usage: lypy-switchd <mode> [options]

Modes:
  -h, --help
      Show this help message and exit 0.
  --print-sizes
      Print linked OpenBCM SDK struct sizes and symbol addresses (requires openbcm feature).
  --check-tc <tc.batch>
      Validate a tc chain 100 batch file against hardware ACL capabilities.
  --check-drift [--ref-dir <dir>] [--running-bcm <path>] [--devlink-conf <path>] [--interfaces <path>]
      Check breakout/speed drift between running config.bcm and devlink.conf/interfaces.
  --diag [--socket <path>] <cmd...>
      Send a diagnostic command to /run/lypy-switchd/status.sock (read-only) or diag.sock.
  --dry-run [--ref-dir <dir>] [--base-mac <mac>]
      Replay an offline net-snapshot against DryRunBackend and validate dataplane state.
  --live-dry-run [--ref-dir <dir>] [--base-mac <mac>] [--duration <secs>]
      Observe live Linux Netlink events against DryRunBackend for <secs> seconds (default: 10).
  --live [--ref-dir <dir>] [--base-mac <mac>] [--allow-unsafe-bcm-shell]
      Run the production switch daemon against the Broadcom OpenBCM ASIC.

Options:
  --ref-dir <dir>              Root directory for /etc and /run paths (default: /).
  --base-mac <mac>             Override discovered chassis base MAC (xx:xx:xx:xx:xx:xx).
  --duration <secs>            Duration for --live-dry-run in seconds (default: 10).
  --socket <path>              Explicit Unix socket path for --diag.
  --allow-unsafe-bcm-shell     Allow raw OpenBCM sh_process_command fallback on diag.sock (default: disabled).
"
}

fn parse_diag_cli_args(args: &[String]) -> Option<Result<(Option<PathBuf>, String), String>> {
    let mut socket_opt: Option<PathBuf> = None;
    let mut diag_idx: Option<usize> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--help" || args[i] == "-h" {
            return None;
        }
        if args[i] == "--socket" {
            if i + 1 >= args.len() {
                return Some(Err("ERROR: --socket requires a path".to_string()));
            }
            socket_opt = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        if args[i] == "--diag" {
            diag_idx = Some(i);
            break;
        }
        i += 1;
    }
    let start = diag_idx? + 1;
    let mut cmd_parts: Vec<&str> = Vec::new();
    let mut j = start;
    while j < args.len() {
        if args[j] == "--socket" {
            if j + 1 >= args.len() {
                return Some(Err("ERROR: --socket requires a path".to_string()));
            }
            socket_opt = Some(PathBuf::from(&args[j + 1]));
            j += 2;
            continue;
        }
        cmd_parts.push(args[j].as_str());
        j += 1;
    }
    let cmd = cmd_parts.join(" ").trim().to_string();
    if cmd.is_empty() {
        return Some(Err("ERROR: --diag requires a command (e.g. --diag summary)".to_string()));
    }
    Some(Ok((socket_opt, cmd)))
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if let Some(diag_res) = parse_diag_cli_args(&args) {
        match diag_res {
            Ok((socket_opt, cmd)) => {
                match run_diag_client_with_paths(
                    &cmd,
                    socket_opt.as_deref(),
                    Path::new(DEFAULT_STATUS_SOCK_PATH),
                    Path::new(DEFAULT_DIAG_SOCK_PATH),
                ) {
                    Ok(out) => {
                        print!("{}", out);
                        if !out.is_empty() && !out.ends_with('\n') {
                            println!();
                        }
                        return;
                    }
                    Err(err) => {
                        eprintln!("{}", err);
                        process::exit(1);
                    }
                }
            }
            Err(err) => {
                eprintln!("{}", err);
                process::exit(2);
            }
        }
    }

    if args.iter().skip(1).any(|a| a == "--help" || a == "-h") {
        print!("{}", usage_text());
        process::exit(0);
    }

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
    let mut allow_unsafe_bcm_shell = false;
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
        if args[i] == "--allow-unsafe-bcm-shell" {
            allow_unsafe_bcm_shell = true;
            i += 1;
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
        if let Err(e) = run_live(&ref_dir, override_base_mac, allow_unsafe_bcm_shell) {
            eprintln!("live error: {}", e);
            process::exit(1);
        }
        return;
    }

    eprint!("{}", usage_text());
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
    use std::sync::atomic::AtomicUsize;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn unique_tmp_dir(prefix: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), id));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn spawn_qsfp_worker(plat: Arc<platform::PlatformManager>) -> (mpsc::SyncSender<QsfpResetReq>, std::thread::JoinHandle<()>) {
        let (tx, rx) = mpsc::sync_channel::<QsfpResetReq>(8);
        let handle = std::thread::spawn(move || {
            while let Ok(req) = rx.recv() {
                let resp = match plat.reset_qsfp_cage(req.cage) {
                    Ok(msg) => format!("OK: {}\n", msg),
                    Err(e) => format!("ERROR: {}\n", e),
                };
                let _ = req.reply_tx.send(resp);
            }
        });
        (tx, handle)
    }

    fn send_and_pump(
        sock_path: &Path,
        cmd: &str,
        server: &DiagServer,
        rec: &mut SwitchReconciler,
        dry: &mut DryRunBackend,
        allow_unsafe_bcm_shell: bool,
    ) -> String {
        let mut client = UnixStream::connect(sock_path).unwrap();
        client.write_all(cmd.as_bytes()).unwrap();
        client.flush().unwrap();
        assert!(
            server.poll_wait_one(rec, dry, 0, allow_unsafe_bcm_shell, Duration::from_secs(2)),
            "timed out waiting for diag request '{}'",
            cmd.trim()
        );
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        resp
    }

    #[test]
    fn diag_socket_blocks_raw_bcm_shell_by_default_and_allows_when_enabled() {
        let tmp = unique_tmp_dir("lypy-diag-shell-gate");
        let diag_path = tmp.join("diag.sock");
        let status_path = tmp.join("status.sock");

        let plat = Arc::new(platform::PlatformManager::new(&tmp));
        let (qsfp_tx, qsfp_handle) = spawn_qsfp_worker(plat);
        let server = DiagServer::start(&diag_path, Some(&status_path), Some(qsfp_tx)).unwrap();

        let diag_mode = fs::metadata(&diag_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(diag_mode, 0o600, "diag.sock mode must be 0600");
        let status_mode = fs::metadata(&status_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(status_mode, 0o640, "status.sock mode must be 0640");

        let mut rec = SwitchReconciler::new(0);
        rec.port_map
            .insert("swp32".to_string(), lypy_switchd::types::LogicalPort::try_new(128).unwrap());
        let mut dry = DryRunBackend::new();
        dry.diag_responses
            .insert("fp show".to_string(), "FP table output\n".to_string());

        // Raw BCM shell is blocked by default when allow_unsafe_bcm_shell == false
        let resp_blocked = send_and_pump(&diag_path, "  fp show  \n", &server, &mut rec, &mut dry, false);
        assert_eq!(resp_blocked, RAW_BCM_SHELL_DISABLED_ERR);
        assert!(dry.diag_cmds.is_empty(), "blocked raw command must not invoke backend");

        // Explicit opt-in allows raw BCM shell fallback
        let resp_allowed = send_and_pump(&diag_path, "  fp show  \n", &server, &mut rec, &mut dry, true);
        assert_eq!(resp_allowed, "FP table output\n");
        assert_eq!(dry.diag_cmds, vec!["fp show".to_string()]);

        // Allowlisted commands work without --allow-unsafe-bcm-shell
        let resp_tc = send_and_pump(&diag_path, "tc-acl show\n", &server, &mut rec, &mut dry, false);
        assert!(resp_tc.contains("No tc chain 100 hardware ACLs installed"), "got: {}", resp_tc);

        let resp_pset = send_and_pump(
            &diag_path,
            "port-set swp32 autoneg on duplex half pause-tx on pause-rx off fec rs\n",
            &server,
            &mut rec,
            &mut dry,
            false,
        );
        assert_eq!(resp_pset, "OK\n");

        let resp_pget = send_and_pump(&diag_path, "port-get swp32\n", &server, &mut rec, &mut dry, false);
        assert!(
            resp_pget.starts_with("port=swp32 lp=128 autoneg=on duplex=half pause_tx=on pause_rx=off fec=rs"),
            "got: {}",
            resp_pget
        );

        let resp_copp = send_and_pump(&diag_path, "copp-stats\n", &server, &mut rec, &mut dry, false);
        assert!(resp_copp.contains("cpu0 CoS queues"), "got: {}", resp_copp);

        let resp_mir = send_and_pump(&diag_path, "mirror set swp32 cpu0 rx\n", &server, &mut rec, &mut dry, false);
        assert!(resp_mir.starts_with("OK: mirror swp32 -> cpu0 (rx)"), "got: {}", resp_mir);

        let resp_mir_clr = send_and_pump(&diag_path, "mirror clear\n", &server, &mut rec, &mut dry, false);
        assert_eq!(resp_mir_clr, "OK: cleared 1 mirror(s)\n");

        // qsfp-reset is serviced directly by the platform worker without touching main-loop req_rx
        let mut c_qsfp = UnixStream::connect(&diag_path).unwrap();
        c_qsfp.write_all(b"qsfp-reset 99\n").unwrap();
        c_qsfp.flush().unwrap();
        let mut resp_qsfp = String::new();
        c_qsfp.read_to_string(&mut resp_qsfp).unwrap();
        assert!(resp_qsfp.starts_with("ERROR: invalid QSFP cage 99"), "got: {}", resp_qsfp);

        // Input validation runs on lypy-diag thread without touching main-loop req_rx
        let mut c2 = UnixStream::connect(&diag_path).unwrap();
        c2.write_all(b"   \n").unwrap();
        c2.flush().unwrap();
        let mut resp2 = String::new();
        c2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("ERROR: empty command"), "got: {}", resp2);

        let mut c3 = UnixStream::connect(&diag_path).unwrap();
        let long_cmd = format!("{}\n", "a".repeat(513));
        c3.write_all(long_cmd.as_bytes()).unwrap();
        c3.flush().unwrap();
        let mut resp3 = String::new();
        c3.read_to_string(&mut resp3).unwrap();
        assert!(resp3.starts_with("ERROR: command exceeds 512 bytes"), "got: {}", resp3);

        drop(server);
        qsfp_handle.join().unwrap();
        assert!(!diag_path.exists(), "diag.sock must be removed on Drop");
        assert!(!status_path.exists(), "status.sock must be removed on Drop");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn status_socket_enforces_strict_readonly_access() {
        let tmp = unique_tmp_dir("lypy-status-ro");
        let diag_path = tmp.join("diag.sock");
        let status_path = tmp.join("status.sock");

        let plat = Arc::new(platform::PlatformManager::new(&tmp));
        let (qsfp_tx, qsfp_handle) = spawn_qsfp_worker(plat);
        let server = DiagServer::start(&diag_path, Some(&status_path), Some(qsfp_tx)).unwrap();

        let mut rec = SwitchReconciler::new(0);
        rec.port_map
            .insert("swp32".to_string(), lypy_switchd::types::LogicalPort::try_new(128).unwrap());
        let mut dry = DryRunBackend::new();
        dry.diag_responses
            .insert("fp show".to_string(), "SHOULD NOT RUN\n".to_string());

        // Read-only commands succeed on status.sock
        let resp_pget = send_and_pump(&status_path, "port-get swp32\n", &server, &mut rec, &mut dry, true);
        assert!(resp_pget.starts_with("port=swp32 "), "got: {}", resp_pget);

        let resp_copp = send_and_pump(&status_path, "copp-stats\n", &server, &mut rec, &mut dry, true);
        assert!(resp_copp.contains("cpu0 CoS queues"), "got: {}", resp_copp);

        let resp_tc = send_and_pump(&status_path, "tc-acl show\n", &server, &mut rec, &mut dry, true);
        assert!(resp_tc.contains("No tc chain 100 hardware ACLs installed"), "got: {}", resp_tc);

        let resp_mirror_show = send_and_pump(&status_path, "mirror show\n", &server, &mut rec, &mut dry, true);
        assert_eq!(resp_mirror_show, "No active mirrors\n");

        // Mutating commands and raw BCM shell are rejected on status.sock EVEN IF allow_unsafe_bcm_shell == true
        let resp_pset = send_and_pump(
            &status_path,
            "port-set swp32 fec rs\n",
            &server,
            &mut rec,
            &mut dry,
            true,
        );
        assert!(
            resp_pset.starts_with("ERROR:") && resp_pset.contains("read-only"),
            "status.sock must reject port-set, got: {}",
            resp_pset
        );

        let resp_mset = send_and_pump(
            &status_path,
            "mirror set swp32 cpu0 rx\n",
            &server,
            &mut rec,
            &mut dry,
            true,
        );
        assert!(
            resp_mset.starts_with("ERROR:") && resp_mset.contains("read-only"),
            "status.sock must reject mirror set, got: {}",
            resp_mset
        );

        let resp_raw = send_and_pump(&status_path, "fp show\n", &server, &mut rec, &mut dry, true);
        assert!(
            resp_raw.starts_with("ERROR:") && resp_raw.contains("read-only"),
            "status.sock must reject raw BCM shell, got: {}",
            resp_raw
        );
        assert!(dry.diag_cmds.is_empty());

        // qsfp-reset is rejected directly on status.sock
        let mut c_qsfp = UnixStream::connect(&status_path).unwrap();
        c_qsfp.write_all(b"qsfp-reset 1\n").unwrap();
        c_qsfp.flush().unwrap();
        let mut resp_qsfp = String::new();
        c_qsfp.read_to_string(&mut resp_qsfp).unwrap();
        assert!(
            resp_qsfp.starts_with("ERROR:") && resp_qsfp.contains("read-only"),
            "status.sock must reject qsfp-reset, got: {}",
            resp_qsfp
        );

        drop(server);
        qsfp_handle.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diag_socket_enforces_total_wall_clock_read_deadline_against_slowloris() {
        let tmp = unique_tmp_dir("lypy-diag-slowloris");
        let diag_path = tmp.join("diag.sock");
        let server = DiagServer::start_with_deadlines(
            &diag_path,
            None,
            None,
            Duration::from_millis(180),
            Duration::from_secs(1),
        )
        .unwrap();

        let started = Instant::now();
        let mut client = UnixStream::connect(&diag_path).unwrap();
        let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
        // Dribble 1 byte every 40ms without sending '\n'; a per-read timeout would keep resetting,
        // whereas our total wall-clock deadline must terminate the client at ~180ms.
        for _ in 0..8 {
            if client.write_all(b"a").is_err() {
                break;
            }
            let _ = client.flush();
            std::thread::sleep(Duration::from_millis(40));
        }
        let mut resp = String::new();
        let _ = client.read_to_string(&mut resp);
        let elapsed = started.elapsed();

        assert_eq!(resp, "ERROR: read timeout\n");
        assert!(
            elapsed < Duration::from_secs(1),
            "slowloris client was not cut off within total wall-clock deadline (elapsed={:?})",
            elapsed
        );

        drop(server);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diag_client_routes_readonly_mutating_fallback_and_cli_parsing() {
        let args = |items: &[&str]| -> Vec<String> {
            items.iter().map(|s| (*s).to_string()).collect()
        };

        assert_eq!(
            parse_diag_cli_args(&args(&["lypy-switchd", "--diag", "port-get", "swp32"])),
            Some(Ok((None, "port-get swp32".to_string())))
        );
        assert_eq!(
            parse_diag_cli_args(&args(&[
                "lypy-switchd",
                "--socket",
                "/tmp/a.sock",
                "--diag",
                "summary"
            ])),
            Some(Ok((Some(PathBuf::from("/tmp/a.sock")), "summary".to_string())))
        );
        assert_eq!(
            parse_diag_cli_args(&args(&[
                "lypy-switchd",
                "--diag",
                "--socket",
                "/tmp/b.sock",
                "tc-acl",
                "show"
            ])),
            Some(Ok((Some(PathBuf::from("/tmp/b.sock")), "tc-acl show".to_string())))
        );
        assert!(matches!(
            parse_diag_cli_args(&args(&["lypy-switchd", "--diag"])),
            Some(Err(_))
        ));
        assert_eq!(
            parse_diag_cli_args(&args(&["lypy-switchd", "--help"])),
            None
        );

        assert!(is_readonly_diag_cmd("summary"));
        assert!(is_readonly_diag_cmd("copp-stats"));
        assert!(is_readonly_diag_cmd("tc-acl show"));
        assert!(is_readonly_diag_cmd("mirror show"));
        assert!(is_readonly_diag_cmd("mvrp show"));
        assert!(!is_readonly_diag_cmd("mvrp set"));
        assert!(is_readonly_diag_cmd("port-get swp32"));
        assert!(is_readonly_diag_cmd("route-lookup default 1.1.1.1"));
        assert!(!is_readonly_diag_cmd("port-set swp32 fec rs"));
        assert!(!is_readonly_diag_cmd("qsfp-reset 1"));
        assert!(!is_readonly_diag_cmd("mirror set swp32 cpu0 rx"));
        assert!(!is_readonly_diag_cmd("fp show"));

        // Verify live routing: status.sock for read-only, diag.sock for mutating, fallback when status.sock missing
        let tmp = unique_tmp_dir("lypy-diag-client");
        let diag_path = tmp.join("diag.sock");
        let status_path = tmp.join("status.sock");
        let missing_status_path = tmp.join("missing-status.sock");

        let server = DiagServer::start(&diag_path, Some(&status_path), None).unwrap();
        let mut rec = SwitchReconciler::new(0);
        rec.port_map
            .insert("swp32".to_string(), lypy_switchd::types::LogicalPort::try_new(128).unwrap());
        let mut dry = DryRunBackend::new();

        // Read-only via status.sock
        let sp = status_path.clone();
        let dp = diag_path.clone();
        let client_thread = std::thread::spawn(move || {
            run_diag_client_with_paths("port-get swp32", None, &sp, &dp)
        });
        assert!(server.poll_wait_one(&mut rec, &mut dry, 0, false, Duration::from_secs(2)));
        let out = client_thread.join().unwrap().unwrap();
        assert!(out.starts_with("port=swp32 "), "got: {}", out);

        // Read-only falls back to diag.sock when status.sock does not exist
        let msp = missing_status_path.clone();
        let dp = diag_path.clone();
        let client_thread = std::thread::spawn(move || {
            run_diag_client_with_paths("port-get swp32", None, &msp, &dp)
        });
        assert!(server.poll_wait_one(&mut rec, &mut dry, 0, false, Duration::from_secs(2)));
        let out = client_thread.join().unwrap().unwrap();
        assert!(out.starts_with("port=swp32 "), "got: {}", out);

        // Mutating routes directly to diag.sock
        let sp = status_path.clone();
        let dp = diag_path.clone();
        let client_thread = std::thread::spawn(move || {
            run_diag_client_with_paths("port-set swp32 fec rs", None, &sp, &dp)
        });
        assert!(server.poll_wait_one(&mut rec, &mut dry, 0, false, Duration::from_secs(2)));
        let out = client_thread.join().unwrap().unwrap();
        assert_eq!(out, "OK\n");

        // ERROR: response maps to Err(...)
        let sp = status_path.clone();
        let dp = diag_path.clone();
        let client_thread = std::thread::spawn(move || {
            run_diag_client_with_paths("port-get swp999", None, &sp, &dp)
        });
        assert!(server.poll_wait_one(&mut rec, &mut dry, 0, false, Duration::from_secs(2)));
        let err = client_thread.join().unwrap().unwrap_err();
        assert!(err.starts_with("ERROR:"), "got: {}", err);

        // Explicit --socket targeting status.sock rejects mutating command
        let sp = status_path.clone();
        let dp = diag_path.clone();
        let client_thread = std::thread::spawn(move || {
            run_diag_client_with_paths("port-set swp32 fec off", Some(&sp), &sp, &dp)
        });
        assert!(server.poll_wait_one(&mut rec, &mut dry, 0, false, Duration::from_secs(2)));
        let err = client_thread.join().unwrap().unwrap_err();
        assert!(err.contains("read-only"), "got: {}", err);

        // Help output contains all required flags
        let help = usage_text();
        for flag in [
            "--check-tc",
            "--check-drift",
            "--diag",
            "--live-dry-run",
            "--duration",
            "--allow-unsafe-bcm-shell",
        ] {
            assert!(help.contains(flag), "usage missing {}", flag);
        }

        drop(server);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mvrp_show_served_directly_on_status_and_diag_sockets() {
        let tmp = unique_tmp_dir("lypy-diag-mvrp");
        let diag_path = tmp.join("diag.sock");
        let status_path = tmp.join("status.sock");
        let vty_path = tmp.join("bgpd.vty");
        let sys_net = tmp.join("net");
        fs::create_dir_all(sys_net.join("swp30s1.10")).unwrap();

        let listener = UnixListener::bind(&vty_path).unwrap();
        let bgpd_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while stream.read(&mut b).unwrap() == 1 {
                if b[0] == 0 {
                    break;
                }
                req.push(b[0]);
            }
            let mut resp = br#"{"hs":{"ipv6Unicast":{"peers":{"swp30s1.10":{"idType":"interface"}}}}}"#.to_vec();
            resp.extend_from_slice(&[0, 0, 0, 0]);
            stream.write_all(&resp).unwrap();
            stream.flush().unwrap();
        });

        let mut obs = mvrp::MvrpObserver::with_paths(
            true,
            vty_path,
            sys_net,
            Duration::from_secs(1),
            Duration::from_secs(60),
        );
        let frame = mvrp::decode_mvrp_frame(&mvrp::encode_mvrp_frame(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            &[(10, mvrp::MvrpEvent::JoinIn)],
        ))
        .unwrap();
        obs.record_frame(42, "swp30s1", &frame, Instant::now());
        bgpd_thread.join().unwrap();

        let server = DiagServer::start_with_deadlines_and_mvrp(
            &diag_path,
            Some(&status_path),
            None,
            DEFAULT_DIAG_READ_DEADLINE,
            DEFAULT_DIAG_WRITE_DEADLINE,
            None,
            obs,
        )
        .unwrap();

        let out_status =
            run_diag_client_with_paths("mvrp show", None, &status_path, &diag_path).unwrap();
        assert!(out_status.contains("mvrp_observer enabled=true"), "got: {}", out_status);
        assert!(
            out_status.contains("port=swp30s1 ifindex=42 status=MATCH declared=[10] missing_bgp=[] missing_linux=[]"),
            "got: {}",
            out_status
        );
        assert!(server.req_rx.try_recv().is_err());

        let out_diag =
            run_diag_client_with_paths("mvrp show", Some(&diag_path), &status_path, &diag_path)
                .unwrap();
        assert_eq!(out_diag, out_status);
        assert!(server.req_rx.try_recv().is_err());

        drop(server);
        let _ = fs::remove_dir_all(&tmp);
    }
}

#![cfg_attr(not(feature = "openbcm"), allow(dead_code))]

use lypy_switchd::{config, netlink, platform, replay, sdk, state};
#[cfg(feature = "openbcm")]
use lypy_switchd::sflow;

use std::env;
#[cfg(feature = "openbcm")]
use std::mem::{size_of, MaybeUninit};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, Instant};

use config::RefConfig;
use netlink::{
    NetlinkSocket, AF_BRIDGE, AF_INET, AF_INET6, RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE,
    RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK, RTMGRP_NEIGH, RTMGRP_NEXTHOP, RTM_GETADDR,
    RTM_GETLINK, RTM_GETNEIGH, RTM_GETNEXTHOP, RTM_GETROUTE,
};
#[cfg(feature = "openbcm")]
use platform::PlatformManager;
use platform::{discover_base_mac, format_mac, parse_mac_str};
use replay::load_snapshot_events;
#[cfg(feature = "openbcm")]
use sdk::{ffi, BcmBackend, DataplaneBackend};
#[cfg(feature = "openbcm")]
use sflow::{RawSampledPacket, SflowConfig, SflowExporter};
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
    if r.vrf_count != 5 {
        return Err(format!("expected 5 VRFs, got {}", r.vrf_count));
    }
    if r.static_traps_count != 4 {
        return Err(format!("expected 4 static egress traps, got {}", r.static_traps_count));
    }
    if r.bgp_unnumbered_169_count != 13 {
        return Err(format!("expected 13 x 169.254.0.1 neighbours, got {}", r.bgp_unnumbered_169_count));
    }
    if r.unresolved_routes != 0 {
        return Err(format!("expected 0 unresolved routes, got {}", r.unresolved_routes));
    }
    if r.vlan_translations_count < 20 {
        return Err(format!("expected >=20 VLAN translations, got {}", r.vlan_translations_count));
    }
    if r.ecmp_groups_count == 0 {
        return Err("expected >=1 ECMP group".to_string());
    }
    for gid in 2..=5 {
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
fn run_live(ref_dir: &Path, override_base_mac: Option<[u8; 6]>) -> Result<(), String> {
    let cfg = RefConfig::load_from_dir(ref_dir)?;
    let plat = PlatformManager::new("/sys");
    let pstat = plat.init_board()?;
    println!("Platform init: {:?}", pstat);

    let base_mac = discover_base_mac(override_base_mac);
    println!("Base MAC: {}", format_mac(&base_mac));

    let mut bcm = BcmBackend::new();
    let mut rec = SwitchReconciler::with_base_mac(0, base_mac, override_base_mac.is_some());
    let bcm_cfg_path = ref_dir.join("etc/lypy-switchd/config.bcm");
    rec.bootstrap(&mut bcm, &cfg, &bcm_cfg_path.to_string_lossy())
        .map_err(|e| e.to_string())?;

    let groups = RTMGRP_LINK
        | RTMGRP_NEIGH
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
    rec.apply_snapshot_events(&mut bcm, dump_events)
        .map_err(|e| e.to_string())?;

    let sflow_cfg = SflowConfig::load_default_from_root(ref_dir);
    println!(
        "Native sFlow v5: agent={} collectors={:?} sampling={} polling={}s header={}B",
        sflow_cfg.agent,
        sflow_cfg.collectors,
        sflow_cfg.sampling_rate,
        sflow_cfg.polling_secs,
        sflow_cfg.header_bytes
    );
    let sflow_rx = if sflow_cfg.has_collectors() && sflow_cfg.sampling_rate > 0 {
        let (tx, rx) = std::sync::mpsc::sync_channel::<RawSampledPacket>(4096);
        bcm.register_sflow_rx(0, tx).map_err(|e| e.to_string())?;
        Some(rx)
    } else {
        None
    };
    let sflow_poll_interval = Duration::from_secs(sflow_cfg.polling_secs.max(1) as u64);
    let mut sflow_exporter = SflowExporter::new(sflow_cfg);
    let mut last_sflow_cntr = Instant::now()
        .checked_sub(sflow_poll_interval.saturating_sub(Duration::from_secs(5)))
        .unwrap_or_else(Instant::now);

    let stats_path = Path::new("/run/lypy-switchd/port-stats.json");
    let mut last_tick = Instant::now();
    loop {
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
        if let Some(ref rx) = sflow_rx {
            let mut batch = Vec::new();
            while batch.len() < 512 {
                match rx.try_recv() {
                    Ok(pkt) => batch.push(pkt),
                    Err(_) => break,
                }
            }
            if !batch.is_empty()
                && let Some(agent_ip) = rec.sflow_agent_ip(&sflow_exporter.config().agent)
            {
                let ifmap = rec.port_ifindex_map();
                let vlan_actions = rec.sflow_vlan_actions();
                let drops = sdk::take_sflow_rx_drops();
                if let Err(e) = sflow_exporter.export_flow_samples(
                    agent_ip,
                    batch,
                    &ifmap,
                    &vlan_actions,
                    drops,
                ) {
                    eprintln!("WARN: sFlow flow export error: {}", e);
                }
            }
        }
        if sflow_exporter.config().has_collectors()
            && sflow_exporter.config().polling_secs > 0
            && last_sflow_cntr.elapsed() >= sflow_poll_interval
        {
            if let Some(agent_ip) = rec.sflow_agent_ip(&sflow_exporter.config().agent) {
                match rec.collect_sflow_counters(&mut bcm) {
                    Ok(snaps) => {
                        if let Err(e) = sflow_exporter.export_counter_samples(agent_ip, &snaps) {
                            eprintln!("WARN: sFlow counter export error: {}", e);
                        }
                    }
                    Err(e) => eprintln!("WARN: sFlow counter collect error: {}", e),
                }
            }
            last_sflow_cntr = Instant::now();
        }
        if last_tick.elapsed() >= Duration::from_secs(5) {
            let _ = plat.update_thermal_fans();
            let _ = plat.kick_watchdog();
            let _ = rec.sync_port_links(&mut bcm);
            if let Err(e) = rec.poll_and_write_port_stats(&mut bcm, stats_path) {
                eprintln!("port stats poll error: {}", e);
            }
            last_tick = Instant::now();
        }
    }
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
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--ref-dir" && i + 1 < args.len() {
            ref_dir = PathBuf::from(&args[i + 1]);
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
        "Usage: lypy-switchd [--print-sizes | --dry-run --ref-dir <dir> [--base-mac <mac>] | --live --ref-dir <dir> [--base-mac <mac>]]"
    );
    process::exit(2);
}

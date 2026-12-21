#![allow(non_upper_case_globals, non_camel_case_types, non_snake_case, dead_code, unused_imports, suspicious_runtime_symbol_definitions)]

#[cfg(feature = "openbcm")]
pub mod ffi {
    #![allow(non_upper_case_globals, non_camel_case_types, non_snake_case, dead_code, unused_imports, suspicious_runtime_symbol_definitions)]
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

#[cfg(not(feature = "openbcm"))]
pub mod ffi {
    #![allow(non_upper_case_globals, non_camel_case_types, non_snake_case, dead_code)]
    pub type bcm_stat_val_e = u32;
    pub type bcm_stg_stp_e = u32;
    pub type bcm_switch_control_e = u32;

    pub const BCM_IF_INVALID: i32 = -1;
    pub const BCM_L2_STATION_ARP_RARP: u32 = 16;
    pub const BCM_L2_STATION_IPV4: u32 = 4;
    pub const BCM_L2_STATION_IPV6: u32 = 8;
    pub const BCM_L2_STATION_UNDERLAY: u32 = 32768;
    pub const BCM_L3_DST_DISCARD: u32 = 1048576;
    pub const BCM_L3_L2TOCPU: u32 = 4096;
    pub const BCM_PORT_FLOOD_BLOCK_BCAST: u32 = 1;
    pub const BCM_PORT_FLOOD_BLOCK_UNKNOWN_MCAST: u32 = 4;
    pub const BCM_PORT_FLOOD_BLOCK_UNKNOWN_UCAST: u32 = 2;
    pub const BCM_PORT_LEARN_ARL: u32 = 1;
    pub const BCM_PORT_LEARN_FWD: u32 = 4;
    pub const bcm_stat_val_e_snmpIfInOctets: bcm_stat_val_e = 0;
    pub const bcm_stat_val_e_snmpIfInUcastPkts: bcm_stat_val_e = 1;
    pub const bcm_stat_val_e_snmpIfInNUcastPkts: bcm_stat_val_e = 2;
    pub const bcm_stat_val_e_snmpIfInDiscards: bcm_stat_val_e = 3;
    pub const bcm_stat_val_e_snmpIfInErrors: bcm_stat_val_e = 4;
    pub const bcm_stat_val_e_snmpIfOutOctets: bcm_stat_val_e = 6;
    pub const bcm_stat_val_e_snmpIfOutUcastPkts: bcm_stat_val_e = 7;
    pub const bcm_stat_val_e_snmpIfOutNUcastPkts: bcm_stat_val_e = 8;
    pub const bcm_stat_val_e_snmpIfOutDiscards: bcm_stat_val_e = 9;
    pub const bcm_stat_val_e_snmpIfOutErrors: bcm_stat_val_e = 10;
    pub const bcm_stat_val_e_snmpIfInBroadcastPkts: bcm_stat_val_e = 74;
    pub const bcm_stat_val_e_snmpIfInMulticastPkts: bcm_stat_val_e = 75;
    pub const bcm_stat_val_e_snmpIfOutBroadcastPkts: bcm_stat_val_e = 76;
    pub const bcm_stat_val_e_snmpIfOutMulticastPkts: bcm_stat_val_e = 77;
    pub const bcm_stat_val_e_snmpIpInHdrErrors: bcm_stat_val_e = 13;
    pub const bcm_stat_val_e_snmpIpInDiscards: bcm_stat_val_e = 15;
    pub const bcm_stat_val_e_snmpDot1dPortInDiscards: bcm_stat_val_e = 20;
    pub const bcm_stat_val_e_snmpEtherStatsDropEvents: bcm_stat_val_e = 21;
    pub const bcm_stat_val_e_snmpBcmCustomReceive3: bcm_stat_val_e = 133;
    pub const bcm_stat_val_e_snmpBcmCustomReceive4: bcm_stat_val_e = 134;
    pub const bcm_stat_val_e_snmpBcmCustomReceive5: bcm_stat_val_e = 135;
    pub const bcm_stat_val_e_snmpBcmCustomReceive6: bcm_stat_val_e = 136;
    pub const bcm_stat_val_e_snmpBcmCustomReceive7: bcm_stat_val_e = 137;
    pub const bcm_stat_val_e_snmpBcmCustomReceive8: bcm_stat_val_e = 138;
    pub const bcm_stat_val_e_snmpBcmCustomReceive9: bcm_stat_val_e = 281;
    pub const BCM_VLAN_CONTROL_VLAN_PROTOCOL_PKT_MASK: u32 = 0x0008_0000;
    pub const BCM_VLAN_PROTO_PKT_TOCPU_ENABLE: u32 = 0x0000_0001;
    pub const BCM_DBG_CNT_RIPD4: u32 = 0x0000_0001;
    pub const BCM_DBG_CNT_RIPHE4: u32 = 0x0000_0004;
    pub const BCM_DBG_CNT_RIPD6: u32 = 0x0000_0010;
    pub const BCM_DBG_CNT_RDISC: u32 = 0x0000_0100;
    pub const BCM_DBG_CNT_RPORTD: u32 = 0x0000_0400;
    pub const BCM_DBG_CNT_PDISC: u32 = 0x0000_0800;
    pub const BCM_DBG_CNT_RFILDR: u32 = 0x0000_2000;
    pub const BCM_DBG_CNT_RDROP: u32 = 0x0000_8000;
    pub const BCM_DBG_CNT_VLANDR: u32 = 0x0400_0000;
    pub const bcm_stg_stp_e_BCM_STG_STP_FORWARD: bcm_stg_stp_e = 4;
    pub const bcm_switch_control_e_bcmSwitchArpReplyToCpu: bcm_switch_control_e = 84;
    pub const bcm_switch_control_e_bcmSwitchArpRequestToCpu: bcm_switch_control_e = 86;
    pub const bcm_switch_control_e_bcmSwitchDhcpPktToCpu: bcm_switch_control_e = 94;
    pub const bcm_switch_control_e_bcmSwitchIgmpPktToCpu: bcm_switch_control_e = 92;
    pub const bcm_switch_control_e_bcmSwitchL3EgressMode: bcm_switch_control_e = 230;
    pub const bcm_switch_control_e_bcmSwitchL3HeaderErrToCpu: bcm_switch_control_e = 23;
    pub const bcm_switch_control_e_bcmSwitchL3IngressInterfaceMapSet: bcm_switch_control_e = 639;
    pub const bcm_switch_control_e_bcmSwitchL3IngressMode: bcm_switch_control_e = 232;
    pub const bcm_switch_control_e_bcmSwitchL3MtuFailToCpu: bcm_switch_control_e = 129;
    pub const bcm_switch_control_e_bcmSwitchL3SlowpathToCpu: bcm_switch_control_e = 48;
    pub const bcm_switch_control_e_bcmSwitchL3UcTtlErrToCpu: bcm_switch_control_e = 47;
    pub const bcm_switch_control_e_bcmSwitchL3UcastTtl1ToCpu: bcm_switch_control_e = 250;
    pub const bcm_switch_control_e_bcmSwitchMldPktToCpu: bcm_switch_control_e = 96;
    pub const bcm_switch_control_e_bcmSwitchNdPktToCpu: bcm_switch_control_e = 89;
    pub const bcm_switch_control_e_bcmSwitchNonIpL3ErrToCpu: bcm_switch_control_e = 22;
    pub const bcm_switch_control_e_bcmSwitchUnknownIpmcToCpu: bcm_switch_control_e = 19;
    pub const bcm_switch_control_e_bcmSwitchUnknownL3DestToCpu: bcm_switch_control_e = 26;
    pub const bcm_switch_control_e_bcmSwitchV4L3DstMissToCpu: bcm_switch_control_e = 43;
    pub const bcm_switch_control_e_bcmSwitchV4ResvdMcPktToCpu: bcm_switch_control_e = 98;
    pub const bcm_switch_control_e_bcmSwitchV6L3DstMissToCpu: bcm_switch_control_e = 40;
    pub const bcm_switch_control_e_bcmSwitchHashL3: bcm_switch_control_e = 134;
    pub const bcm_switch_control_e_bcmSwitchV6ResvdMcPktToCpu: bcm_switch_control_e = 101;
    pub const BCM_HASH_CRC16L: i32 = 3;
}

pub const BCM_SWITCH_HASH_L3: u32 = 134;
pub const BCM_HASH_CRC16L_ARG: i32 = 3;
pub const BCM_LINKSCAN_MODE_SW: i32 = 1;
pub const BCM_E_INTERNAL_CODE: i32 = -1;
pub const BCM_E_PARAM_CODE: i32 = -4;
pub const BCM_E_NOT_FOUND_CODE: i32 = -7;
pub const BCM_E_UNAVAIL_CODE: i32 = -16;
#[cfg(feature = "openbcm")]
const BCM_IF_INVALID: c_int = -1;
pub const BCM_MIRROR_PORT_INGRESS: u32 = 0x0000_0002;
pub const BCM_MIRROR_PORT_EGRESS: u32 = 0x0000_0004;
pub const HW_FRAME_MAX_BYTES: i32 = 16_383;
pub const SFLOW_RX_COSQ: c_int = 8;
const DIAG_CAPTURE_MAX_BYTES: usize = 2 * 1024 * 1024;
const DIAG_TRUNCATED_SUFFIX: &str = "\n[TRUNCATED at 2 MiB]\n";
const RX_REASON_SAMPLE_SOURCE: usize = 60;
const CMIC_PORT: c_int = 0;

pub const BCM_STG_STP_DISABLE: i32 = 0;
pub const BCM_STG_STP_BLOCK: i32 = 1;
pub const BCM_STG_STP_LISTEN: i32 = 2;
pub const BCM_STG_STP_LEARN: i32 = 3;
pub const BCM_STG_STP_FORWARD: i32 = 4;
pub const BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION: u32 = 74;
pub const BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL91: u32 = 319;
pub const BCM_PORT_PHY_CONTROL_FORWARD_ERROR_CORRECTION_CL108: u32 = 353;
pub const BCM_PORT_PHY_CONTROL_FEC_OFF: u32 = 0;
pub const BCM_PORT_PHY_CONTROL_FEC_ON: u32 = 1;
pub const BCM_PORT_PHY_CONTROL_FEC_AUTO: u32 = 2;

#[repr(C)]
pub struct kcom_chan_t {
    pub open: unsafe extern "C" fn(name: *mut c_char) -> *mut c_void,
    pub close: unsafe extern "C" fn(handle: *mut c_void) -> c_int,
    pub send: unsafe extern "C" fn(handle: *mut c_void, msg: *mut c_void, len: c_uint, bufsz: c_uint) -> c_int,
    pub recv: unsafe extern "C" fn(handle: *mut c_void, msg: *mut c_void, bufsz: c_uint) -> c_int,
}

#[repr(C)]
pub struct soc_knet_vectors_t {
    pub kcom: kcom_chan_t,
    pub irq_mask_set: unsafe extern "C" fn(unit: c_int, addr: u32, mask: u32) -> c_int,
    pub hw_unit_get: unsafe extern "C" fn(unit: c_int, inverse: c_int) -> c_int,
}

#[cfg(feature = "openbcm")]
unsafe extern "C" {
    fn bslmgmt_init() -> c_int;
    fn bslcons_enable(enable: c_int) -> c_int;
    fn diag_init();
    fn cmdlist_init();
    fn system_init(unit: c_int) -> c_int;
    fn soc_knet_config(vect: *mut soc_knet_vectors_t) -> c_int;
    fn bcm_knet_kcom_open(name: *mut c_char) -> *mut c_void;
    fn bcm_knet_kcom_close(handle: *mut c_void) -> c_int;
    fn bcm_knet_kcom_msg_send(handle: *mut c_void, msg: *mut c_void, len: c_uint, bufsz: c_uint) -> c_int;
    fn bcm_knet_kcom_msg_recv(handle: *mut c_void, msg: *mut c_void, bufsz: c_uint) -> c_int;
    fn bde_irq_mask_set(unit: c_int, addr: u32, mask: u32) -> c_int;
    fn bde_hw_unit_get(unit: c_int, inverse: c_int) -> c_int;
    fn bcm_linkscan_mode_set(unit: c_int, port: ffi::bcm_port_t, mode: c_int) -> c_int;
    fn bcm_linkscan_enable_set(unit: c_int, us: c_int) -> c_int;
    fn bcm_l2_age_timer_set(unit: c_int, age_seconds: c_int) -> c_int;
    fn bcm_linkscan_register(
        unit: c_int,
        f: Option<unsafe extern "C" fn(c_int, ffi::bcm_port_t, *mut ffi::bcm_port_info_t)>,
    ) -> c_int;
    fn bcm_stat_sync(unit: c_int) -> c_int;
    fn bcm_port_sample_rate_set(
        unit: c_int,
        port: ffi::bcm_port_t,
        ingress_rate: c_int,
        egress_rate: c_int,
    ) -> c_int;
    fn bcm_knet_netif_traverse(
        unit: c_int,
        trav_fn: Option<unsafe extern "C" fn(c_int, *mut ffi::bcm_knet_netif_t, *mut c_void) -> c_int>,
        user_data: *mut c_void,
    ) -> c_int;
    fn bcm_knet_netif_destroy(unit: c_int, netif_id: c_int) -> c_int;
    fn bcm_knet_filter_traverse(
        unit: c_int,
        trav_fn: Option<unsafe extern "C" fn(c_int, *mut ffi::bcm_knet_filter_t, *mut c_void) -> c_int>,
        user_data: *mut c_void,
    ) -> c_int;
    fn bcm_knet_filter_destroy(unit: c_int, filter_id: c_int) -> c_int;
    fn bcm_rx_register(
        unit: c_int,
        name: *const c_char,
        callback: Option<unsafe extern "C" fn(c_int, *mut ffi::bcm_pkt_t, *mut c_void) -> ffi::bcm_rx_t>,
        priority: u8,
        cookie: *mut c_void,
        flags: u32,
    ) -> c_int;
    fn bcm_rx_cosq_mapping_set(
        unit: c_int,
        index: c_int,
        reasons: ffi::bcm_rx_reasons_t,
        reasons_mask: ffi::bcm_rx_reasons_t,
        int_prio: u8,
        int_prio_mask: u8,
        packet_type: u32,
        packet_type_mask: u32,
        cosq: c_int,
    ) -> c_int;
    fn bcm_l2_station_delete(unit: c_int, station_id: c_int) -> c_int;
    fn bcm_port_speed_get(unit: c_int, port: ffi::bcm_port_t, speed: *mut c_int) -> c_int;
    fn bcm_port_pause_set(unit: c_int, port: ffi::bcm_port_t, pause_tx: c_int, pause_rx: c_int) -> c_int;
    fn bcm_port_pause_get(unit: c_int, port: ffi::bcm_port_t, pause_tx: *mut c_int, pause_rx: *mut c_int) -> c_int;
    fn bcm_port_frame_max_set(unit: c_int, port: ffi::bcm_port_t, size: c_int) -> c_int;
    fn bcm_port_autoneg_set(unit: c_int, port: ffi::bcm_port_t, autoneg: c_int) -> c_int;
    fn bcm_port_autoneg_get(unit: c_int, port: ffi::bcm_port_t, autoneg: *mut c_int) -> c_int;
    fn bcm_port_duplex_set(unit: c_int, port: ffi::bcm_port_t, duplex: c_int) -> c_int;
    fn bcm_port_duplex_get(unit: c_int, port: ffi::bcm_port_t, duplex: *mut c_int) -> c_int;
    fn bcm_port_phy_control_set(unit: c_int, port: ffi::bcm_port_t, ctrl_type: u32, value: u32) -> c_int;
    fn bcm_port_phy_control_get(unit: c_int, port: ffi::bcm_port_t, ctrl_type: u32, value: *mut u32) -> c_int;
    fn bcm_l2_addr_delete_by_port(unit: c_int, modid: c_int, port: ffi::bcm_port_t, flags: u32) -> c_int;
    fn bcm_l2_addr_delete_by_vlan(unit: c_int, vid: ffi::bcm_vlan_t, flags: u32) -> c_int;
    fn bcm_l2_addr_delete_by_vlan_port(unit: c_int, vid: ffi::bcm_vlan_t, modid: c_int, port: ffi::bcm_port_t, flags: u32) -> c_int;
    fn bcm_port_untagged_priority_set(unit: c_int, port: ffi::bcm_port_t, priority: c_int) -> c_int;
    fn bcm_stat_custom_add(
        unit: c_int,
        port: ffi::bcm_port_t,
        stat_type: u32,
        trigger: u32,
    ) -> c_int;
    fn bcm_stat_custom_delete_all(
        unit: c_int,
        port: ffi::bcm_port_t,
        stat_type: u32,
    ) -> c_int;
    fn bcm_mirror_init(unit: c_int) -> c_int;
    fn bcm_mirror_destination_destroy(unit: c_int, mirror_dest_id: c_int) -> c_int;
    fn bcm_mirror_port_dest_add(
        unit: c_int,
        port: ffi::bcm_port_t,
        flags: u32,
        mirror_dest_id: c_int,
    ) -> c_int;
    fn bcm_mirror_port_dest_delete(
        unit: c_int,
        port: ffi::bcm_port_t,
        flags: u32,
        mirror_dest_id: c_int,
    ) -> c_int;
    fn bcm_mirror_port_dest_delete_all(
        unit: c_int,
        port: ffi::bcm_port_t,
        flags: u32,
    ) -> c_int;
}

#[cfg(feature = "openbcm")]
static mut KNET_VECTORS: soc_knet_vectors_t = soc_knet_vectors_t {
    kcom: kcom_chan_t {
        open: bcm_knet_kcom_open,
        close: bcm_knet_kcom_close,
        send: bcm_knet_kcom_msg_send,
        recv: bcm_knet_kcom_msg_recv,
    },
    irq_mask_set: bde_irq_mask_set,
    hw_unit_get: bde_hw_unit_get,
};

#[cfg(feature = "openbcm")]
unsafe extern "C" fn collect_knet_filter_id(
    _unit: c_int,
    filter: *mut ffi::bcm_knet_filter_t,
    user_data: *mut c_void,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !filter.is_null() && !user_data.is_null() {
            unsafe {
                let ids = &mut *(user_data as *mut Vec<c_int>);
                let id = (*filter).id;
                if id > 1 {
                    ids.push(id);
                }
            }
        }
        0
    }))
    .unwrap_or(0)
}

#[cfg(feature = "openbcm")]
static SFLOW_RX_SENDER: Mutex<Option<mpsc::SyncSender<RawSampledPacket>>> = Mutex::new(None);
static SFLOW_RX_DROPS: AtomicU32 = AtomicU32::new(0);

/// Cumulative wrapping count of dropped sFlow RX samples (RFC 3176 `drops` semantics).
pub fn sflow_rx_drops_total() -> u32 {
    SFLOW_RX_DROPS.load(Ordering::Relaxed)
}

/// Returns cumulative wrapping sFlow RX drops (does not reset the counter).
pub fn take_sflow_rx_drops() -> u32 {
    sflow_rx_drops_total()
}

pub fn rx_reasons_has_sample_source(pbits: &[u32]) -> bool {
    let word = RX_REASON_SAMPLE_SOURCE / 32;
    let bit = RX_REASON_SAMPLE_SOURCE % 32;
    word < pbits.len() && (pbits[word] & (1u32 << bit)) != 0
}

pub fn rx_reasons_has_only_sample_source(pbits: &[u32]) -> bool {
    let word = RX_REASON_SAMPLE_SOURCE / 32;
    let bit_mask = 1u32 << (RX_REASON_SAMPLE_SOURCE % 32);
    if word >= pbits.len() || (pbits[word] & bit_mask) == 0 {
        return false;
    }
    for (idx, &w) in pbits.iter().enumerate() {
        let rem = if idx == word { w & !bit_mask } else { w };
        if rem != 0 {
            return false;
        }
    }
    true
}

#[cfg(feature = "openbcm")]
const BCM_RCO_F_ALL_COS: u32 = 0x4000_0000;
#[cfg(feature = "openbcm")]
const BCM_RX_NOT_HANDLED_VAL: ffi::bcm_rx_t = 1;
#[cfg(feature = "openbcm")]
const BCM_RX_HANDLED_VAL: ffi::bcm_rx_t = 2;

#[cfg(feature = "openbcm")]
unsafe extern "C" fn sflow_rx_trampoline(
    _unit: c_int,
    pkt: *mut ffi::bcm_pkt_t,
    _cookie: *mut c_void,
) -> ffi::bcm_rx_t {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if pkt.is_null() {
            return BCM_RX_NOT_HANDLED_VAL;
        }
        let pkt_ref = unsafe { &*pkt };
        if !rx_reasons_has_sample_source(&pkt_ref.rx_reasons.pbits) {
            return BCM_RX_NOT_HANDLED_VAL;
        }
        // Do not swallow dual-reason control-plane packets that also happened to be sFlow-sampled.
        if !rx_reasons_has_only_sample_source(&pkt_ref.rx_reasons.pbits) {
            return BCM_RX_NOT_HANDLED_VAL;
        }
        let Ok(rx_port) = LogicalPort::try_new(pkt_ref.rx_port as i32) else {
            return BCM_RX_HANDLED_VAL;
        };
        // Copy 260B so stripping a 4B internal VLAN tag still preserves a full 256B header.
        let max_copy: usize = 260;
        let mut header = Vec::with_capacity(max_copy.min(pkt_ref.pkt_len as usize));
        if !pkt_ref.pkt_data.is_null() && pkt_ref.blk_count > 0 {
            let blks = unsafe { std::slice::from_raw_parts(pkt_ref.pkt_data, pkt_ref.blk_count as usize) };
            for blk in blks {
                if header.len() >= max_copy {
                    break;
                }
                if !blk.data.is_null() && blk.len > 0 {
                    let take = (blk.len as usize).min(max_copy - header.len());
                    let slice = unsafe { std::slice::from_raw_parts(blk.data, take) };
                    header.extend_from_slice(slice);
                }
            }
        }
        let wire_len = pkt_ref.pkt_len as u32;
        let payload_max = wire_len.saturating_sub(4) as usize;
        if header.len() > payload_max && payload_max >= 14 {
            header.truncate(payload_max);
        }
        if header.len() >= 14 {
            match SFLOW_RX_SENDER.try_lock() {
                Ok(guard) => {
                    if let Some(ref tx) = *guard
                        && tx.try_send(RawSampledPacket { rx_port, wire_len, header }).is_err()
                    {
                        SFLOW_RX_DROPS.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    SFLOW_RX_DROPS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        BCM_RX_HANDLED_VAL
    }))
    .unwrap_or(BCM_RX_NOT_HANDLED_VAL)
}

#[cfg(feature = "openbcm")]
unsafe extern "C" fn collect_knet_netif_id(
    _unit: c_int,
    netif: *mut ffi::bcm_knet_netif_t,
    user_data: *mut c_void,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !netif.is_null() && !user_data.is_null() {
            unsafe {
                let ids = &mut *(user_data as *mut Vec<c_int>);
                ids.push((*netif).id);
            }
        }
        0
    }))
    .unwrap_or(0)
}

#[cfg(feature = "openbcm")]
const LINKSCAN_EVENT_QUEUE_CAP: usize = 1024;
#[cfg(feature = "openbcm")]
static LINKSCAN_EVENTS: Mutex<std::collections::VecDeque<(LogicalPort, bool)>> =
    Mutex::new(std::collections::VecDeque::new());

#[cfg(feature = "openbcm")]
unsafe extern "C" fn linkscan_trampoline(
    _unit: c_int,
    port: ffi::bcm_port_t,
    info: *mut ffi::bcm_port_info_t,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if info.is_null() {
            return;
        }
        let Ok(lp) = LogicalPort::try_new(port as i32) else {
            return;
        };
        let link_up = unsafe { (*info).linkstatus != 0 };
        if let Ok(mut q) = LINKSCAN_EVENTS.lock() {
            if q.len() >= LINKSCAN_EVENT_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back((lp, link_up));
        }
    }));
}

fn create_diag_tmp_file_0600(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let _ = std::fs::remove_file(path);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    Ok(())
}

fn read_bounded_diag_file(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        let mut s = String::from_utf8_lossy(&buf).into_owned();
        s.push_str(DIAG_TRUNCATED_SUFFIX);
        Ok(s)
    } else {
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "openbcm")]
use std::ffi::CString;
use std::fmt;
#[cfg(feature = "openbcm")]
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::boards::{SdkInitOps, SdkStatOps, detect_board_from_sysfs};

use crate::sflow::RawSampledPacket;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;

use crate::types::{
    BridgeVid, CreatableEgress, DeletableRoute, DynamicEgressId, EcmpGroupId, EcmpPaths,
    ExternalVid, FieldActionKind, FieldGroupId, FieldIpType, FieldRule, HostTarget, HwVlan,
    KnetVlanMapping, L4PortMatch, LogicalPort, PolicerSpec, PortOrCpu, PortPvid, RifId, RifVlan,
    RoutePrefix, RouteTarget, SeededVrf, SpecificPrefix, StaticTrapId, SubifInternalVid, TrapVid,
    UnicastMac, VtPortGroupId,
};
use std::os::raw::{c_char, c_int, c_uint, c_void};
#[cfg(feature = "openbcm")]
use std::sync::Mutex;

const BCM_E_PARAM: c_int = -4;
const BCM_E_NOT_FOUND: c_int = -7;
const BCM_E_EXISTS: c_int = -8;
const BCM_E_BUSY: c_int = -10;
const BCM_E_UNAVAIL: c_int = -16;

// bcm_custom_stat_trigger_e enum values from OpenBCM sdk-6.5.27/include/bcm/stat.h
pub const BCM_DBG_CNT_TRIG_RIPD4: u32 = 0;
pub const BCM_DBG_CNT_TRIG_RIPD6: u32 = 4;
pub const BCM_DBG_CNT_TRIG_RPORTD: u32 = 10;
pub const BCM_DBG_CNT_TRIG_PDISC: u32 = 11;
pub const BCM_DBG_CNT_TRIG_RFILDR: u32 = 13;
pub const BCM_DBG_CNT_TRIG_RDROP: u32 = 15;
pub const BCM_DBG_CNT_TRIG_RX_VLAN_MISMATCH: u32 = 115;
pub const BCM_DBG_CNT_TRIG_RX_VLAN_MEMBER_MISMATCH: u32 = 116;
pub const BCM_DBG_CNT_TRIG_RX_TPID_MISMATCH: u32 = 117;
pub const BCM_DBG_CNT_TRIG_RX_PRIVATE_VLAN_MISMATCH: u32 = 118;
pub const BCM_DBG_CNT_TRIG_RX_L3_TTL_ERROR: u32 = 148;

#[cfg(feature = "openbcm")]
#[unsafe(no_mangle)]
pub static mut bde: *mut ffi::ibde_t = std::ptr::null_mut();

#[cfg(feature = "openbcm")]
#[unsafe(no_mangle)]
pub extern "C" fn bde_create() -> c_int {
    let mut bus = ffi::linux_bde_bus_t {
        be_pio: 0,
        be_packet: 0,
        be_other: 0,
    };
    unsafe { ffi::linux_bde_create(&mut bus, &raw mut bde) }
}

#[cfg(feature = "openbcm")]
#[unsafe(no_mangle)]
pub extern "C" fn pci_config_getw(_dev: *mut c_void, _addr: u32) -> u32 {
    0xffff_ffff
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkError {
    pub op: &'static str,
    pub code: i32,
    pub detail: String,
}

impl SdkError {
    pub fn new(op: &'static str, code: i32, detail: impl Into<String>) -> Self {
        Self {
            op,
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed (rv={}): {}", self.op, self.code, self.detail)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlanTranslateSpec {
    pub unit: i32,
    pub logical_port: LogicalPort,
    pub port_group_id: VtPortGroupId,
    pub outer_vid: ExternalVid,
    pub internal_vid: SubifInternalVid,
    pub prio: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3IntfSpec {
    pub unit: i32,
    pub intf_id: RifId,
    pub vid: RifVlan,
    pub vrf: SeededVrf,
    pub mac: UnicastMac,
    pub mtu: i32,
    pub with_id: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3IngressSpec {
    pub unit: i32,
    pub ingress_intf_id: RifId,
    pub vrf: SeededVrf,
    pub with_id: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3EcmpSpec {
    pub unit: i32,
    pub ecmp_id: EcmpGroupId,
    pub with_id: bool,
    pub paths: EcmpPaths,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3RouteSpec {
    pub unit: i32,
    pub vrf: SeededVrf,
    pub prefix: RoutePrefix,
    pub target: RouteTarget,
}

impl L3RouteSpec {
    pub const fn lookup_class(&self) -> u32 {
        match (self.target, self.prefix) {
            (RouteTarget::Trap(StaticTrapId::LocalCpu), RoutePrefix::Specific(sp))
                if (sp.is_v6() && sp.prefix_len() == 128)
                    || (!sp.is_v6() && sp.prefix_len() == 32) => 2,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3HostSpec {
    pub unit: i32,
    pub vrf: SeededVrf,
    pub addr: IpAddr,
    pub target: HostTarget,
}

impl L3HostSpec {
    pub const fn lookup_class(&self) -> u32 {
        match self.target {
            HostTarget::LocalCpuTrap => 2,
            HostTarget::Nexthop(_) => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnetNetifSpec {
    pub unit: i32,
    pub id: i32,
    pub name: String,
    pub port: LogicalPort,
    pub vlan: u16,
    pub mac: UnicastMac,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnetFilterSpec {
    pub unit: i32,
    pub id: i32,
    pub desc: String,
    pub priority: i32,
    pub ing_port: LogicalPort,
    pub dest_netif_id: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldGroupSpec {
    pub unit: i32,
    pub group_id: FieldGroupId,
    pub priority: i32,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldEntrySpec {
    pub unit: i32,
    pub entry_id: i32,
    pub priority: i32,
    pub rule: FieldRule,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L2StationSpec {
    pub unit: i32,
    pub dst_mac: [u8; 6],
    pub dst_mac_mask: [u8; 6],
    pub vlan: u16,
    pub vlan_mask: u16,
    pub flags: u32,
    pub priority: i32,
}

impl L2StationSpec {
    pub fn exact(unit: i32, mac: UnicastMac, flags: u32, priority: i32) -> Self {
        Self {
            unit,
            dst_mac: mac.as_bytes(),
            dst_mac_mask: [0xff; 6],
            vlan: 0,
            vlan_mask: 0,
            flags,
            priority,
        }
    }

    pub fn wildcard_arp(unit: i32, priority: i32) -> Self {
        Self {
            unit,
            dst_mac: [0xff; 6],
            dst_mac_mask: [0xff; 6],
            vlan: 0,
            vlan_mask: 0,
            flags: ffi::BCM_L2_STATION_ARP_RARP,
            priority,
        }
    }
}

pub trait DataplaneBackend {
    fn init_asic(&mut self, unit: i32, config_file: &str) -> Result<(), SdkError>;
    fn run_diag_cmd(&mut self, unit: i32, cmd: &str) -> Result<(), SdkError>;
    fn run_diag_cmd_capture(&mut self, unit: i32, cmd: &str) -> Result<String, SdkError>;
    fn rx_start(&mut self, unit: i32) -> Result<(), SdkError>;
    fn switch_control_set(&mut self, unit: i32, ctrl: u32, arg: i32) -> Result<bool, SdkError>;
    fn vlan_create(&mut self, unit: i32, vid: HwVlan) -> Result<(), SdkError>;
    fn vlan_port_add(
        &mut self,
        unit: i32,
        vid: HwVlan,
        ports: &[PortOrCpu],
        untagged_ports: &[PortOrCpu],
    ) -> Result<(), SdkError>;
    fn vlan_port_remove(&mut self, unit: i32, vid: HwVlan, ports: &[PortOrCpu]) -> Result<(), SdkError>;
    fn vlan_control_vlan_set(
        &mut self,
        unit: i32,
        vid: RifVlan,
        vrf: SeededVrf,
        ingress_if: RifId,
    ) -> Result<(), SdkError>;
    fn vlan_control_vlan_clear_ingress_if(
        &mut self,
        unit: i32,
        vid: RifVlan,
    ) -> Result<(), SdkError>;
    fn port_stp_set(&mut self, unit: i32, port: LogicalPort, state: i32) -> Result<(), SdkError>;
    fn port_untagged_vlan_set(&mut self, unit: i32, port: LogicalPort, pvid: PortPvid) -> Result<(), SdkError>;
    fn port_frame_max_set(&mut self, unit: i32, port: LogicalPort, size: i32) -> Result<(), SdkError>;
    fn port_pause_set(&mut self, unit: i32, port: LogicalPort, pause_tx: bool, pause_rx: bool) -> Result<(), SdkError>;
    fn port_pause_get(&mut self, unit: i32, port: LogicalPort) -> Result<(bool, bool), SdkError>;
    fn port_autoneg_set(&mut self, unit: i32, port: LogicalPort, enable: bool) -> Result<(), SdkError>;
    fn port_autoneg_get(&mut self, unit: i32, port: LogicalPort) -> Result<bool, SdkError>;
    fn port_duplex_set(&mut self, unit: i32, port: LogicalPort, full: bool) -> Result<(), SdkError>;
    fn port_duplex_get(&mut self, unit: i32, port: LogicalPort) -> Result<bool, SdkError>;
    fn port_phy_control_set(&mut self, unit: i32, port: LogicalPort, ctrl_type: u32, value: u32) -> Result<(), SdkError>;
    fn port_phy_control_get(&mut self, unit: i32, port: LogicalPort, ctrl_type: u32) -> Result<u32, SdkError>;
    fn port_untagged_priority_set(&mut self, unit: i32, port: LogicalPort, priority: i32) -> Result<(), SdkError>;
    fn port_learn_set(&mut self, unit: i32, port: LogicalPort, flags: u32) -> Result<(), SdkError>;
    fn port_flood_block_set(
        &mut self,
        unit: i32,
        ing_port: LogicalPort,
        egr_port: LogicalPort,
        flags: u32,
    ) -> Result<(), SdkError>;
    fn port_vlan_translate_enable(
        &mut self,
        unit: i32,
        port: LogicalPort,
        port_group_id: VtPortGroupId,
    ) -> Result<(), SdkError>;
    fn knet_vlan_xlate_set(&mut self, ifname: &str, mapping: KnetVlanMapping) -> Result<(), SdkError>;
    fn knet_vlan_xlate_del(&mut self, ifname: &str, internal_vid: u16) -> Result<(), SdkError>;
    fn l2_station_add(&mut self, spec: &L2StationSpec) -> Result<i32, SdkError>;
    fn l2_station_delete(&mut self, _unit: i32, _station_id: i32) -> Result<(), SdkError> {
        Ok(())
    }
    fn l2_cache_router_mac_add(&mut self, unit: i32, mac: UnicastMac) -> Result<i32, SdkError>;
    fn l2_cache_delete(&mut self, unit: i32, index: i32) -> Result<(), SdkError>;
    fn l2_addr_port_get(
        &mut self,
        unit: i32,
        mac: UnicastMac,
        vid: BridgeVid,
    ) -> Result<Option<LogicalPort>, SdkError>;
    fn l2_addr_delete_by_port(&mut self, unit: i32, port: LogicalPort) -> Result<(), SdkError>;
    fn l2_addr_delete_by_vlan(&mut self, unit: i32, vid: HwVlan) -> Result<(), SdkError>;
    fn l2_addr_delete_by_vlan_port(&mut self, unit: i32, vid: HwVlan, port: LogicalPort) -> Result<(), SdkError>;
    fn vlan_translate_add(&mut self, spec: &VlanTranslateSpec) -> Result<(), SdkError>;
    fn vlan_translate_delete(
        &mut self,
        unit: i32,
        port: LogicalPort,
        port_group_id: VtPortGroupId,
        outer_vid: ExternalVid,
        internal_vid: SubifInternalVid,
    ) -> Result<(), SdkError>;
    fn l3_intf_create(&mut self, spec: &L3IntfSpec) -> Result<RifId, SdkError>;
    fn l3_intf_delete(&mut self, unit: i32, rif_id: RifId) -> Result<(), SdkError>;
    fn l3_ingress_create(&mut self, spec: &L3IngressSpec) -> Result<RifId, SdkError>;
    fn l3_ingress_destroy(&mut self, unit: i32, rif_id: RifId) -> Result<(), SdkError>;
    fn l3_egress_create(&mut self, unit: i32, spec: &CreatableEgress) -> Result<i32, SdkError>;
    fn l3_egress_destroy(&mut self, unit: i32, id: DynamicEgressId) -> Result<(), SdkError>;
    fn l3_egress_ecmp_create(&mut self, spec: &L3EcmpSpec) -> Result<EcmpGroupId, SdkError>;
    fn l3_egress_ecmp_destroy(&mut self, unit: i32, id: EcmpGroupId) -> Result<(), SdkError>;
    fn l3_route_add(&mut self, spec: &L3RouteSpec) -> Result<(), SdkError>;
    fn l3_route_delete(&mut self, unit: i32, route: DeletableRoute) -> Result<(), SdkError>;
    fn l3_host_add(&mut self, spec: &L3HostSpec) -> Result<(), SdkError>;
    fn l3_host_delete(&mut self, unit: i32, vrf: SeededVrf, addr: IpAddr) -> Result<(), SdkError>;
    fn knet_netif_create(&mut self, spec: &KnetNetifSpec) -> Result<i32, SdkError>;
    fn knet_filter_create(&mut self, spec: &KnetFilterSpec) -> Result<i32, SdkError>;
    fn knet_sflow_filter_create(&mut self, unit: i32, priority: i32) -> Result<i32, SdkError>;
    fn register_sflow_rx(
        &mut self,
        unit: i32,
        sender: mpsc::SyncSender<RawSampledPacket>,
    ) -> Result<(), SdkError>;
    fn field_group_create(&mut self, spec: &FieldGroupSpec) -> Result<FieldGroupId, SdkError>;
    fn field_entry_create_and_install(&mut self, spec: &FieldEntrySpec) -> Result<i32, SdkError>;
    fn field_entry_destroy(&mut self, unit: i32, eid: i32) -> Result<(), SdkError>;
    fn field_entry_stat_get(&mut self, unit: i32, eid: i32) -> Result<(u64, u64), SdkError>;
    fn field_entry_policer_stat_get(&mut self, unit: i32, eid: i32) -> Result<(u64, u64, u64, u64), SdkError>;
    fn cpu_cosq_stat_get(&mut self, unit: i32, cosq: i32) -> Result<(u64, u64), SdkError>;
    fn mirror_init(&mut self, unit: i32) -> Result<(), SdkError>;
    fn mirror_session_create(
        &mut self,
        unit: i32,
        src: LogicalPort,
        dst: PortOrCpu,
        rx: bool,
        tx: bool,
    ) -> Result<i32, SdkError>;
    fn mirror_session_destroy(
        &mut self,
        unit: i32,
        src: LogicalPort,
        dest_id: i32,
        rx: bool,
        tx: bool,
    ) -> Result<(), SdkError>;
    fn port_enable_set(&mut self, unit: i32, port: LogicalPort, enable: bool) -> Result<(), SdkError>;
    fn stat_get(&mut self, unit: i32, port: LogicalPort, stat_id: u32) -> Result<u64, SdkError>;
    fn stat_custom_set(&mut self, unit: i32, port: i32, stat_id: u32, flags: u32) -> Result<bool, SdkError>;
    fn stat_custom_delete_all(&mut self, unit: i32, port: i32, stat_id: u32) -> Result<bool, SdkError>;
    fn stat_custom_add(&mut self, unit: i32, port: i32, stat_id: u32, trigger: u32) -> Result<bool, SdkError>;
    fn port_speed_mbps(&mut self, unit: i32, port: LogicalPort) -> Result<u32, SdkError>;
    fn port_link_up(&mut self, unit: i32, port: LogicalPort) -> Result<bool, SdkError>;
    fn cached_port_link(&self, _port: LogicalPort) -> Option<(bool, u32)> {
        None
    }
    fn enable_linkscan(&mut self, interval_us: i32, port_map: &[(LogicalPort, String)]) -> Result<(), SdkError>;
    fn l2_age_timer_set(&mut self, unit: i32, age_seconds: i32) -> Result<(), SdkError>;
    fn drain_linkscan_events(&mut self) -> Vec<(LogicalPort, bool)> {
        Vec::new()
    }
    fn port_link_status_apply(
        &mut self,
        _unit: i32,
        _port: LogicalPort,
        _ifname: &str,
        _link_up: bool,
    ) -> Result<(), SdkError> {
        Ok(())
    }
    fn sync_linkscan_ports(&mut self, unit: i32, port_map: &[(LogicalPort, String)]) -> Result<Vec<LogicalPort>, SdkError>;
    fn stat_sync(&mut self) -> Result<(), SdkError>;
    fn set_port_sflow(&mut self, port: LogicalPort, ingress_rate: i32) -> Result<(), SdkError>;
}

impl<T: DataplaneBackend + ?Sized> SdkStatOps for T {
    fn stat_custom_set(
        &mut self,
        unit: i32,
        port: i32,
        stat_id: u32,
        flags: u32,
    ) -> Result<bool, SdkError> {
        DataplaneBackend::stat_custom_set(self, unit, port, stat_id, flags)
    }

    fn stat_custom_delete_all(
        &mut self,
        unit: i32,
        port: i32,
        stat_id: u32,
    ) -> Result<bool, SdkError> {
        DataplaneBackend::stat_custom_delete_all(self, unit, port, stat_id)
    }

    fn stat_custom_add(
        &mut self,
        unit: i32,
        port: i32,
        stat_id: u32,
        trigger: u32,
    ) -> Result<bool, SdkError> {
        DataplaneBackend::stat_custom_add(self, unit, port, stat_id, trigger)
    }
}

/// Target hardware counter DMA thread interval (3 s) to reduce bcmCNTR.0 CPU overhead.
pub const COUNTER_DMA_INTERVAL_US: i32 = 3_000_000;

/// Target L2 hardware MAC ageing timer (seconds) matching the Linux bridge default.
pub const L2_AGE_TIMER_SECS: i32 = 300;

/// Apply the steady-state counter DMA interval via diag shell (`cmd_esw_counter`),
/// which pre-loads `soc->counter_flags` (preserving `SOC_COUNTER_F_DMA`) and
/// `soc->counter_pbmp` before invoking `soc_counter_start`.
pub fn configure_counter_dma_interval(ops: &mut dyn SdkInitOps, unit: i32) {
    let cmd = format!("counter Interval={}", COUNTER_DMA_INTERVAL_US);
    match ops.run_diag_cmd(unit, &cmd) {
        Ok(()) => eprintln!(
            "INFO: configured counter DMA interval={}us",
            COUNTER_DMA_INTERVAL_US
        ),
        Err(e) => eprintln!(
            "WARN: failed to configure counter DMA interval={}us (non-fatal): {}",
            COUNTER_DMA_INTERVAL_US, e
        ),
    }
}

/// Cached per-port link state so linkscan skips redundant sysfs/ethtool syscalls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachedPortLink {
    Down,
    Up { speed_mbps: u32, autoneg: bool, duplex_full: bool },
}

pub fn update_port_link_cache(
    cache: &mut BTreeMap<LogicalPort, CachedPortLink>,
    port: LogicalPort,
    next: CachedPortLink,
) -> bool {
    if cache.get(&port) == Some(&next) {
        return false;
    }
    cache.insert(port, next);
    true
}

/// True when the cached link entry already reflects the polled link-up boolean.
pub fn link_cache_matches_status(cached: Option<&CachedPortLink>, link_up: bool) -> bool {
    matches!(
        (cached, link_up),
        (Some(CachedPortLink::Up { .. }), true) | (Some(CachedPortLink::Down), false)
    )
}

#[cfg(feature = "openbcm")]
pub struct BcmBackend {
    unit: i32,
    tc_sock: Option<crate::netlink::NetlinkSocket>,
    active_ports: BTreeSet<LogicalPort>,
    link_cache: BTreeMap<LogicalPort, CachedPortLink>,
    link_cache_dirty: BTreeSet<LogicalPort>,
    field_ranges: BTreeMap<(bool, u16, u16), ffi::bcm_field_range_t>,
    field_range_refs: BTreeMap<(bool, u16, u16), usize>,
    field_entry_ranges: BTreeMap<i32, Vec<(bool, u16, u16)>>,
    field_entries_meta: BTreeMap<i32, (c_int, Option<ffi::bcm_policer_t>)>,
}

#[cfg(feature = "openbcm")]
impl Default for BcmBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "openbcm")]
impl BcmBackend {
    pub fn new() -> Self {
        Self {
            unit: 0,
            tc_sock: None,
            active_ports: BTreeSet::new(),
            link_cache: BTreeMap::new(),
            link_cache_dirty: BTreeSet::new(),
            field_ranges: BTreeMap::new(),
            field_range_refs: BTreeMap::new(),
            field_entry_ranges: BTreeMap::new(),
            field_entries_meta: BTreeMap::new(),
        }
    }

    fn purge_stale_knet(unit: i32, fail_on_busy: bool) -> Result<(), SdkError> {
        unsafe {
            let mut stale_filters: Vec<c_int> = Vec::new();
            let ftrav_rv = bcm_knet_filter_traverse(
                unit,
                Some(collect_knet_filter_id),
                &mut stale_filters as *mut Vec<c_int> as *mut c_void,
            );
            if ftrav_rv == 0 && !stale_filters.is_empty() {
                let mut fpurged = 0usize;
                for &fid in &stale_filters {
                    let drv = bcm_knet_filter_destroy(unit, fid);
                    if drv == 0 {
                        fpurged += 1;
                    } else if drv == BCM_E_BUSY {
                        eprintln!(
                            "WARN: bcm_knet_filter_destroy(unit={}, id={}) returned BCM_E_BUSY",
                            unit, fid
                        );
                        if fail_on_busy {
                            return Err(SdkError::new(
                                "bcm_knet_filter_destroy",
                                drv,
                                format!("unit={} id={} busy", unit, fid),
                            ));
                        }
                    } else {
                        eprintln!(
                            "WARN: bcm_knet_filter_destroy(unit={}, id={}) returned {}",
                            unit, fid, drv
                        );
                    }
                }
                if fpurged > 0 {
                    eprintln!("INFO: purged {} stale KNET filter(s) on unit {}", fpurged, unit);
                }
            }
            let mut stale_netifs: Vec<c_int> = Vec::new();
            let trav_rv = bcm_knet_netif_traverse(
                unit,
                Some(collect_knet_netif_id),
                &mut stale_netifs as *mut Vec<c_int> as *mut c_void,
            );
            if trav_rv != 0 {
                if fail_on_busy {
                    eprintln!(
                        "WARN: bcm_knet_netif_traverse(unit={}) returned {}",
                        unit, trav_rv
                    );
                }
            } else if !stale_netifs.is_empty() {
                let mut purged = 0usize;
                for &nid in &stale_netifs {
                    let drv = bcm_knet_netif_destroy(unit, nid);
                    if drv == 0 {
                        purged += 1;
                    } else if drv == BCM_E_BUSY {
                        eprintln!(
                            "WARN: bcm_knet_netif_destroy(unit={}, id={}) returned BCM_E_BUSY",
                            unit, nid
                        );
                        if fail_on_busy {
                            return Err(SdkError::new(
                                "bcm_knet_netif_destroy",
                                drv,
                                format!("unit={} id={} busy", unit, nid),
                            ));
                        }
                    } else {
                        eprintln!(
                            "WARN: bcm_knet_netif_destroy(unit={}, id={}) returned {}",
                            unit, nid, drv
                        );
                    }
                }
                if purged > 0 {
                    eprintln!(
                        "INFO: purged {} stale KNET netif(s) on unit {} ({:?})",
                        purged, unit, stale_netifs
                    );
                }
            }
        }
        Ok(())
    }

    fn ensure_field_range(
        &mut self,
        unit: i32,
        is_src: bool,
        min: u16,
        max: u16,
    ) -> Result<ffi::bcm_field_range_t, SdkError> {
        let key = (is_src, min, max);
        if let Some(&rid) = self.field_ranges.get(&key) {
            *self.field_range_refs.entry(key).or_insert(0) += 1;
            return Ok(rid);
        }
        let flags = if is_src {
            ffi::BCM_FIELD_RANGE_SRCPORT
        } else {
            ffi::BCM_FIELD_RANGE_DSTPORT
        };
        let mut rid: ffi::bcm_field_range_t = 0;
        let rv = unsafe { ffi::bcm_field_range_create(unit, &mut rid, flags, min as c_int, max as c_int) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_field_range_create",
                rv,
                format!("src={} {}..={}", is_src, min, max),
            ));
        }
        self.field_ranges.insert(key, rid);
        self.field_range_refs.insert(key, 1);
        Ok(rid)
    }

    fn release_field_ranges(&mut self, unit: i32, ranges: &[(bool, u16, u16)]) {
        for &key in ranges {
            if let Some(cnt) = self.field_range_refs.get_mut(&key) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.field_range_refs.remove(&key);
                    if let Some(rid) = self.field_ranges.remove(&key) {
                        let rv = unsafe { ffi::bcm_field_range_destroy(unit, rid) };
                        if rv < 0 && rv != BCM_E_NOT_FOUND {
                            eprintln!(
                                "WARN: bcm_field_range_destroy(unit={}, rid={}) returned {}",
                                unit, rid, rv
                            );
                        }
                    }
                }
            }
        }
    }

    fn tc_socket_mut(&mut self) -> Result<&mut crate::netlink::NetlinkSocket, String> {
        if self.tc_sock.is_none() {
            self.tc_sock = Some(crate::netlink::NetlinkSocket::open_command()?);
        }
        Ok(self.tc_sock.as_mut().expect("just initialised"))
    }

    pub fn symbol_table() -> Vec<(&'static str, usize)> {
        vec![
            ("sal_config_file_set", ffi::sal_config_file_set as *const () as usize),
            ("sal_core_init", ffi::sal_core_init as *const () as usize),
            ("sal_appl_init", ffi::sal_appl_init as *const () as usize),
            ("linux_bde_create", ffi::linux_bde_create as *const () as usize),
            ("sysconf_init", ffi::sysconf_init as *const () as usize),
            ("sysconf_probe", ffi::sysconf_probe as *const () as usize),
            ("sysconf_attach", ffi::sysconf_attach as *const () as usize),
            ("bslmgmt_init", bslmgmt_init as *const () as usize),
            ("bslcons_enable", bslcons_enable as *const () as usize),
            ("diag_init", diag_init as *const () as usize),
            ("cmdlist_init", cmdlist_init as *const () as usize),
            ("system_init", system_init as *const () as usize),
            ("sh_process_command", ffi::sh_process_command as *const () as usize),
            ("bcm_rx_active", ffi::bcm_rx_active as *const () as usize),
            ("bcm_rx_start", ffi::bcm_rx_start as *const () as usize),
            ("bcm_rx_queue_channel_set", ffi::bcm_rx_queue_channel_set as *const () as usize),
            ("bcm_switch_control_set", ffi::bcm_switch_control_set as *const () as usize),
            ("bcm_vlan_create", ffi::bcm_vlan_create as *const () as usize),
            ("bcm_vlan_port_add", ffi::bcm_vlan_port_add as *const () as usize),
            ("bcm_vlan_port_remove", ffi::bcm_vlan_port_remove as *const () as usize),
            ("bcm_vlan_control_vlan_get", ffi::bcm_vlan_control_vlan_get as *const () as usize),
            ("bcm_vlan_control_vlan_selective_set", ffi::bcm_vlan_control_vlan_selective_set as *const () as usize),
            ("bcm_vlan_control_port_set", ffi::bcm_vlan_control_port_set as *const () as usize),
            ("bcm_port_gport_get", ffi::bcm_port_gport_get as *const () as usize),
            ("bcm_port_class_set", ffi::bcm_port_class_set as *const () as usize),
            ("bcm_port_stp_set", ffi::bcm_port_stp_set as *const () as usize),
            ("bcm_port_untagged_vlan_set", ffi::bcm_port_untagged_vlan_set as *const () as usize),
            ("bcm_port_learn_set", ffi::bcm_port_learn_set as *const () as usize),
            ("bcm_port_flood_block_set", ffi::bcm_port_flood_block_set as *const () as usize),
            ("bcm_port_link_status_get", ffi::bcm_port_link_status_get as *const () as usize),
            ("bcm_l2_station_add", ffi::bcm_l2_station_add as *const () as usize),
            ("bcm_l2_station_delete", bcm_l2_station_delete as *const () as usize),
            ("bcm_l2_cache_addr_t_init", ffi::bcm_l2_cache_addr_t_init as *const () as usize),
            ("bcm_l2_cache_set", ffi::bcm_l2_cache_set as *const () as usize),
            ("bcm_l2_cache_delete", ffi::bcm_l2_cache_delete as *const () as usize),
            ("bcm_l2_addr_get", ffi::bcm_l2_addr_get as *const () as usize),
            ("bcm_vlan_translate_add", ffi::bcm_vlan_translate_add as *const () as usize),
            ("bcm_vlan_translate_action_add", ffi::bcm_vlan_translate_action_add as *const () as usize),
            ("bcm_vlan_translate_egress_action_add", ffi::bcm_vlan_translate_egress_action_add as *const () as usize),
            ("bcm_l3_intf_create", ffi::bcm_l3_intf_create as *const () as usize),
            ("bcm_l3_ingress_create", ffi::bcm_l3_ingress_create as *const () as usize),
            ("bcm_l3_egress_create", ffi::bcm_l3_egress_create as *const () as usize),
            ("bcm_l3_egress_destroy", ffi::bcm_l3_egress_destroy as *const () as usize),
            ("bcm_l3_egress_ecmp_create", ffi::bcm_l3_egress_ecmp_create as *const () as usize),
            ("bcm_l3_egress_ecmp_destroy", ffi::bcm_l3_egress_ecmp_destroy as *const () as usize),
            ("bcm_l3_route_add", ffi::bcm_l3_route_add as *const () as usize),
            ("bcm_l3_route_delete", ffi::bcm_l3_route_delete as *const () as usize),
            ("bcm_l3_host_add", ffi::bcm_l3_host_add as *const () as usize),
            ("bcm_l3_host_delete", ffi::bcm_l3_host_delete as *const () as usize),
            ("bcm_knet_netif_create", ffi::bcm_knet_netif_create as *const () as usize),
            ("bcm_knet_netif_traverse", bcm_knet_netif_traverse as *const () as usize),
            ("bcm_knet_netif_destroy", bcm_knet_netif_destroy as *const () as usize),
            ("bcm_knet_filter_create", ffi::bcm_knet_filter_create as *const () as usize),
            ("bcm_knet_filter_traverse", bcm_knet_filter_traverse as *const () as usize),
            ("bcm_knet_filter_destroy", bcm_knet_filter_destroy as *const () as usize),
            ("bcm_rx_register", bcm_rx_register as *const () as usize),
            ("bcm_rx_cosq_mapping_set", bcm_rx_cosq_mapping_set as *const () as usize),
            ("bcm_port_speed_get", bcm_port_speed_get as *const () as usize),
            ("bcm_field_group_config_create", ffi::bcm_field_group_config_create as *const () as usize),
            ("bcm_field_entry_create", ffi::bcm_field_entry_create as *const () as usize),
            ("bcm_field_entry_prio_set", ffi::bcm_field_entry_prio_set as *const () as usize),
            ("bcm_field_qualify_InPort", ffi::bcm_field_qualify_InPort as *const () as usize),
            ("bcm_port_enable_set", ffi::bcm_port_enable_set as *const () as usize),
            ("bcm_stat_get", ffi::bcm_stat_get as *const () as usize),
            ("bcm_stat_custom_set", ffi::bcm_stat_custom_set as *const () as usize),
            ("bcm_stat_custom_add", bcm_stat_custom_add as *const () as usize),
            ("bcm_stat_custom_delete_all", bcm_stat_custom_delete_all as *const () as usize),
            ("bcm_linkscan_mode_set", bcm_linkscan_mode_set as *const () as usize),
            ("bcm_linkscan_enable_set", bcm_linkscan_enable_set as *const () as usize),
            ("bcm_l2_age_timer_set", bcm_l2_age_timer_set as *const () as usize),
            ("bcm_linkscan_register", bcm_linkscan_register as *const () as usize),
            ("bcm_stat_sync", bcm_stat_sync as *const () as usize),
            ("bcm_port_sample_rate_set", bcm_port_sample_rate_set as *const () as usize),
            ("soc_knet_config", soc_knet_config as *const () as usize),
            ("bcm_knet_kcom_open", bcm_knet_kcom_open as *const () as usize),
            ("bcm_knet_kcom_close", bcm_knet_kcom_close as *const () as usize),
            ("bcm_knet_kcom_msg_send", bcm_knet_kcom_msg_send as *const () as usize),
            ("bcm_knet_kcom_msg_recv", bcm_knet_kcom_msg_recv as *const () as usize),
            ("bde_irq_mask_set", bde_irq_mask_set as *const () as usize),
            ("bde_hw_unit_get", bde_hw_unit_get as *const () as usize),
            ("bcm_port_pause_set", bcm_port_pause_set as *const () as usize),
            ("bcm_port_pause_get", bcm_port_pause_get as *const () as usize),
            ("bcm_port_frame_max_set", bcm_port_frame_max_set as *const () as usize),
            ("bcm_port_autoneg_set", bcm_port_autoneg_set as *const () as usize),
            ("bcm_port_autoneg_get", bcm_port_autoneg_get as *const () as usize),
            ("bcm_port_duplex_set", bcm_port_duplex_set as *const () as usize),
            ("bcm_port_duplex_get", bcm_port_duplex_get as *const () as usize),
            ("bcm_port_phy_control_set", bcm_port_phy_control_set as *const () as usize),
            ("bcm_port_phy_control_get", bcm_port_phy_control_get as *const () as usize),
            ("bcm_l2_addr_delete_by_port", bcm_l2_addr_delete_by_port as *const () as usize),
            ("bcm_l2_addr_delete_by_vlan", bcm_l2_addr_delete_by_vlan as *const () as usize),
            ("bcm_l2_addr_delete_by_vlan_port", bcm_l2_addr_delete_by_vlan_port as *const () as usize),
            ("bcm_port_untagged_priority_set", bcm_port_untagged_priority_set as *const () as usize),
            ("bcm_rx_stop", ffi::bcm_rx_stop as *const () as usize),
            ("bcm_policer_config_t_init", ffi::bcm_policer_config_t_init as *const () as usize),
            ("bcm_policer_create", ffi::bcm_policer_create as *const () as usize),
            ("bcm_policer_destroy", ffi::bcm_policer_destroy as *const () as usize),
            ("bcm_field_entry_policer_attach", ffi::bcm_field_entry_policer_attach as *const () as usize),
            ("bcm_vlan_translate_action_delete", ffi::bcm_vlan_translate_action_delete as *const () as usize),
            ("bcm_vlan_translate_egress_action_delete", ffi::bcm_vlan_translate_egress_action_delete as *const () as usize),
            ("bcm_l3_intf_delete", ffi::bcm_l3_intf_delete as *const () as usize),
            ("bcm_l3_ingress_destroy", ffi::bcm_l3_ingress_destroy as *const () as usize),
            ("bcm_field_range_destroy", ffi::bcm_field_range_destroy as *const () as usize),
            ("bcm_cosq_stat_get", ffi::bcm_cosq_stat_get as *const () as usize),
            ("bcm_mirror_init", bcm_mirror_init as *const () as usize),
            ("bcm_mirror_destination_t_init", ffi::bcm_mirror_destination_t_init as *const () as usize),
            ("bcm_mirror_destination_create", ffi::bcm_mirror_destination_create as *const () as usize),
            ("bcm_mirror_destination_destroy", bcm_mirror_destination_destroy as *const () as usize),
            ("bcm_mirror_port_dest_add", bcm_mirror_port_dest_add as *const () as usize),
            ("bcm_mirror_port_dest_delete", bcm_mirror_port_dest_delete as *const () as usize),
            ("bcm_mirror_port_dest_delete_all", bcm_mirror_port_dest_delete_all as *const () as usize),
        ]
    }

    pub fn shutdown(&mut self, unit: i32) {
        unsafe {
            let rv_ls = bcm_linkscan_enable_set(unit, 0);
            if rv_ls < 0 {
                eprintln!("WARN: shutdown bcm_linkscan_enable_set(unit={}, 0) returned {}", unit, rv_ls);
            }
            let mut disabled_ports = 0usize;
            for &port in &self.active_ports {
                let rv_en = ffi::bcm_port_enable_set(unit, port.as_raw(), 0);
                if rv_en < 0 {
                    eprintln!(
                        "WARN: shutdown bcm_port_enable_set(unit={}, port={}, 0) returned {}",
                        unit, port, rv_en
                    );
                } else {
                    disabled_ports += 1;
                }
            }
            if disabled_ports > 0 {
                eprintln!(
                    "INFO: shutdown administratively disabled {} front-panel port(s) on unit {}",
                    disabled_ports, unit
                );
            }
            let rv_rx = ffi::bcm_rx_stop(unit, std::ptr::null_mut());
            if rv_rx < 0 {
                eprintln!("WARN: shutdown bcm_rx_stop(unit={}) returned {}", unit, rv_rx);
            }
            let mut filters: Vec<c_int> = Vec::new();
            let ftrav_rv = bcm_knet_filter_traverse(
                unit,
                Some(collect_knet_filter_id),
                &mut filters as *mut Vec<c_int> as *mut c_void,
            );
            if ftrav_rv == 0 {
                for &fid in &filters {
                    let _ = bcm_knet_filter_destroy(unit, fid);
                }
            }
            let mut netifs: Vec<c_int> = Vec::new();
            let trav_rv = bcm_knet_netif_traverse(
                unit,
                Some(collect_knet_netif_id),
                &mut netifs as *mut Vec<c_int> as *mut c_void,
            );
            if trav_rv == 0 {
                for &nid in &netifs {
                    let _ = bcm_knet_netif_destroy(unit, nid);
                }
            }
            eprintln!(
                "INFO: shutdown cleaned up {} KNET filter(s) and {} KNET netif(s) on unit {}",
                filters.len(),
                netifs.len(),
                unit
            );
        }
    }
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        0xffff_ffff
    } else {
        (!0u32) << (32 - prefix_len)
    }
}

fn ipv6_mask(prefix_len: u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut rem = prefix_len.min(128);
    for byte in &mut out {
        if rem >= 8 {
            *byte = 0xff;
            rem -= 8;
        } else if rem > 0 {
            *byte = 0xffu8 << (8 - rem);
            rem = 0;
        }
    }
    out
}

#[cfg(feature = "openbcm")]
fn build_pbmp(ports: &[PortOrCpu]) -> ffi::bcm_pbmp_t {
    let mut pbmp = unsafe { MaybeUninit::<ffi::bcm_pbmp_t>::zeroed().assume_init() };
    let word_bits = std::mem::size_of_val(&pbmp.pbits[0]) * 8;
    for &p in ports {
        let raw = p.as_raw();
        let idx = (raw as usize) / word_bits;
        let bit = (raw as usize) % word_bits;
        if idx < pbmp.pbits.len() {
            pbmp.pbits[idx] |= 1u32 << bit;
        }
    }
    pbmp
}

#[cfg(feature = "openbcm")]
fn qset_add(qset: &mut ffi::bcm_field_qset_t, q: u32) {
    let word_bits = std::mem::size_of_val(&qset.w[0]) * 8;
    let idx = (q as usize) / word_bits;
    let bit = (q as usize) % word_bits;
    if idx < qset.w.len() {
        qset.w[idx] |= 1u32 << bit;
    }
}

#[cfg(feature = "openbcm")]
fn aset_add(aset: &mut ffi::bcm_field_aset_t, a: u32) {
    let word_bits = std::mem::size_of_val(&aset.w[0]) * 8;
    let idx = (a as usize) / word_bits;
    let bit = (a as usize) % word_bits;
    if idx < aset.w.len() {
        aset.w[idx] |= 1u32 << bit;
    }
}

#[cfg(feature = "openbcm")]
impl DataplaneBackend for BcmBackend {
    fn init_asic(&mut self, unit: i32, config_file: &str) -> Result<(), SdkError> {
        self.unit = unit;
        let _ = std::fs::create_dir_all("/run/lypy-switchd");
        let c_cfg = CString::new(config_file).map_err(|_| SdkError::new("sal_config_file_set", -4, "interior NUL"))?;
        let c_tmp = c"/run/lypy-switchd/.config.bcm.tmp";
        unsafe {
            let rv = ffi::sal_config_file_set(c_cfg.as_ptr(), c_tmp.as_ptr());
            if rv < 0 {
                return Err(SdkError::new("sal_config_file_set", rv, config_file));
            }
            let rv = ffi::sal_core_init();
            if rv < 0 {
                return Err(SdkError::new("sal_core_init", rv, ""));
            }
            let rv = ffi::sal_appl_init();
            if rv < 0 {
                return Err(SdkError::new("sal_appl_init", rv, ""));
            }
            let rv = soc_knet_config(&raw mut KNET_VECTORS);
            if rv < 0 {
                return Err(SdkError::new("soc_knet_config", rv, ""));
            }
            let rv = bde_create();
            if rv < 0 {
                return Err(SdkError::new("linux_bde_create", rv, ""));
            }
            let rv = ffi::sysconf_init();
            if rv < 0 {
                return Err(SdkError::new("sysconf_init", rv, ""));
            }
            let rv = ffi::sysconf_probe();
            if rv < 0 {
                return Err(SdkError::new("sysconf_probe", rv, ""));
            }
            let rv = ffi::sysconf_attach(unit);
            if rv < 0 {
                return Err(SdkError::new("sysconf_attach", rv, format!("unit {}", unit)));
            }
            let bsl_rv = bslmgmt_init();
            if bsl_rv < 0 {
                return Err(SdkError::new("bslmgmt_init", bsl_rv, ""));
            }
            diag_init();
            cmdlist_init();
        }
        // Purge any stale KNET filters/netifs left by a previous daemon crash BEFORE board.init_asic()
        // so DMA/KNET rings are clean during ASIC init; warn-only here and verify post-init as well.
        let _ = Self::purge_stale_knet(unit, false);
        struct BcmSdkInitOps<'a> {
            backend: &'a mut BcmBackend,
            config_file: &'a str,
        }
        impl SdkInitOps for BcmSdkInitOps<'_> {
            fn config_file(&self) -> &str {
                self.config_file
            }
            fn system_init(&mut self, unit: i32) -> Result<(), SdkError> {
                let rv = unsafe { system_init(unit) };
                if rv < 0 {
                    return Err(SdkError::new("system_init", rv, format!("unit {}", unit)));
                }
                Ok(())
            }
            fn run_diag_cmd(&mut self, unit: i32, cmd: &str) -> Result<(), SdkError> {
                self.backend.run_diag_cmd(unit, cmd)
            }
        }
        let board = detect_board_from_sysfs();
        let mut init_ops = BcmSdkInitOps {
            backend: self,
            config_file,
        };
        board.init_asic(unit, &mut init_ops)?;
        configure_counter_dma_interval(&mut init_ops, unit);
        Self::purge_stale_knet(unit, true)?;
        Ok(())
    }

    fn run_diag_cmd(&mut self, unit: i32, cmd: &str) -> Result<(), SdkError> {
        if cmd.as_bytes().contains(&0) {
            return Err(SdkError::new("sh_process_command", -4, "interior NUL"));
        }
        let mut buf = cmd.as_bytes().to_vec();
        buf.push(0);
        let rv = unsafe { ffi::sh_process_command(unit, buf.as_mut_ptr() as *mut c_char) };
        if rv < 0 {
            return Err(SdkError::new("sh_process_command", rv, cmd));
        }
        Ok(())
    }

    fn run_diag_cmd_capture(&mut self, unit: i32, cmd: &str) -> Result<String, SdkError> {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            return Err(SdkError::new("run_diag_cmd_capture", -4, "empty command"));
        }
        if trimmed.len() > 512 {
            return Err(SdkError::new(
                "run_diag_cmd_capture",
                -4,
                "command exceeds 512 bytes",
            ));
        }
        if trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
            return Err(SdkError::new(
                "run_diag_cmd_capture",
                -4,
                "control character in command",
            ));
        }

        let tmp_path = std::path::Path::new("/run/lypy-switchd/.diag.tmp");
        if let Some(parent) = tmp_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| SdkError::new("diag_tmp_mkdir", -1, e.to_string()))?;
        }
        create_diag_tmp_file_0600(tmp_path)
            .map_err(|e| SdkError::new("diag_tmp_create", -1, e.to_string()))?;

        let prev_cons = unsafe { bslcons_enable(0) };
        let log_on_cmd = format!("log file={} append=no quiet=yes on", tmp_path.display());
        let cmd_res = match self.run_diag_cmd(unit, &log_on_cmd) {
            Ok(()) => self.run_diag_cmd(unit, trimmed),
            Err(e) => {
                unsafe {
                    let _ = bslcons_enable(prev_cons);
                }
                let _ = std::fs::remove_file(tmp_path);
                return Err(e);
            }
        };
        let off_res = self.run_diag_cmd(unit, "log quiet=yes off");
        unsafe {
            let _ = bslcons_enable(prev_cons);
        }

        let captured = match read_bounded_diag_file(tmp_path, DIAG_CAPTURE_MAX_BYTES) {
            Ok(text) => text,
            Err(e) => {
                let _ = std::fs::remove_file(tmp_path);
                cmd_res?;
                return Err(SdkError::new("diag_tmp_read", -1, e.to_string()));
            }
        };
        let _ = std::fs::remove_file(tmp_path);

        cmd_res?;
        off_res?;
        Ok(captured)
    }

    fn rx_start(&mut self, unit: i32) -> Result<(), SdkError> {
        unsafe {
            let rv = ffi::bcm_rx_queue_channel_set(unit, -1, 1);
            if rv < 0 && rv != BCM_E_UNAVAIL {
                return Err(SdkError::new("bcm_rx_queue_channel_set", rv, "chan=1"));
            }
            if ffi::bcm_rx_active(unit) == 0 {
                let rv = ffi::bcm_rx_start(unit, std::ptr::null_mut());
                if rv < 0 && rv != BCM_E_BUSY {
                    return Err(SdkError::new("bcm_rx_start", rv, format!("unit={}", unit)));
                }
            }
        }
        Ok(())
    }

    fn switch_control_set(&mut self, unit: i32, ctrl: u32, arg: i32) -> Result<bool, SdkError> {
        let rv = unsafe { ffi::bcm_switch_control_set(unit, ctrl, arg) };
        if rv == BCM_E_UNAVAIL {
            return Ok(false);
        }
        if rv < 0 {
            return Err(SdkError::new("bcm_switch_control_set", rv, format!("ctrl={} arg={}", ctrl, arg)));
        }
        Ok(true)
    }

    fn vlan_create(&mut self, unit: i32, vid: HwVlan) -> Result<(), SdkError> {
        let raw = vid.as_u16();
        let rv = unsafe { ffi::bcm_vlan_create(unit, raw) };
        if rv < 0 && rv != BCM_E_EXISTS {
            return Err(SdkError::new("bcm_vlan_create", rv, format!("vid={}", raw)));
        }
        Ok(())
    }

    fn vlan_port_add(
        &mut self,
        unit: i32,
        vid: HwVlan,
        ports: &[PortOrCpu],
        untagged_ports: &[PortOrCpu],
    ) -> Result<(), SdkError> {
        let raw = vid.as_u16();
        let pbmp = build_pbmp(ports);
        let ubmp = build_pbmp(untagged_ports);
        let rv = unsafe { ffi::bcm_vlan_port_add(unit, raw, pbmp, ubmp) };
        if rv < 0 {
            return Err(SdkError::new("bcm_vlan_port_add", rv, format!("vid={}", raw)));
        }
        Ok(())
    }

    fn vlan_port_remove(&mut self, unit: i32, vid: HwVlan, ports: &[PortOrCpu]) -> Result<(), SdkError> {
        let raw = vid.as_u16();
        let pbmp = build_pbmp(ports);
        let rv = unsafe { ffi::bcm_vlan_port_remove(unit, raw, pbmp) };
        if rv < 0 && rv != BCM_E_NOT_FOUND {
            return Err(SdkError::new("bcm_vlan_port_remove", rv, format!("vid={}", raw)));
        }
        Ok(())
    }

    fn vlan_control_vlan_set(
        &mut self,
        unit: i32,
        vid: RifVlan,
        vrf: SeededVrf,
        ingress_if: RifId,
    ) -> Result<(), SdkError> {
        unsafe {
            let mut ctrl = MaybeUninit::<ffi::bcm_vlan_control_vlan_t>::zeroed();
            ffi::bcm_vlan_control_vlan_t_init(ctrl.as_mut_ptr());
            let mut ctrl = ctrl.assume_init();
            let rv_get = ffi::bcm_vlan_control_vlan_get(unit, vid.as_u16(), &mut ctrl);
            if rv_get < 0 && rv_get != BCM_E_NOT_FOUND {
                return Err(SdkError::new(
                    "bcm_vlan_control_vlan_get",
                    rv_get,
                    format!("vid={}", vid.as_u16()),
                ));
            }
            ctrl.vrf = vrf.as_raw();
            ctrl.ingress_if = ingress_if.as_raw();
            ctrl.protocol_pkt.arp_reply_action |= ffi::BCM_VLAN_PROTO_PKT_TOCPU_ENABLE as c_int;
            ctrl.protocol_pkt.arp_request_action |= ffi::BCM_VLAN_PROTO_PKT_TOCPU_ENABLE as c_int;
            let mask = ffi::BCM_VLAN_CONTROL_VLAN_VRF_MASK
                | ffi::BCM_VLAN_CONTROL_VLAN_INGRESS_IF_MASK
                | ffi::BCM_VLAN_CONTROL_VLAN_PROTOCOL_PKT_MASK;
            let rv = ffi::bcm_vlan_control_vlan_selective_set(unit, vid.as_u16(), mask, &mut ctrl);
            if rv < 0 {
                return Err(SdkError::new(
                    "bcm_vlan_control_vlan_selective_set",
                    rv,
                    format!("vid={} vrf={} iif={}", vid.as_u16(), vrf.as_raw(), ingress_if.as_raw()),
                ));
            }
        }
        Ok(())
    }

    fn vlan_control_vlan_clear_ingress_if(
        &mut self,
        unit: i32,
        vid: RifVlan,
    ) -> Result<(), SdkError> {
        unsafe {
            let mut ctrl = MaybeUninit::<ffi::bcm_vlan_control_vlan_t>::zeroed();
            ffi::bcm_vlan_control_vlan_t_init(ctrl.as_mut_ptr());
            let mut ctrl = ctrl.assume_init();
            let rv_get = ffi::bcm_vlan_control_vlan_get(unit, vid.as_u16(), &mut ctrl);
            if rv_get == BCM_E_NOT_FOUND {
                return Ok(());
            }
            if rv_get < 0 {
                return Err(SdkError::new(
                    "bcm_vlan_control_vlan_get",
                    rv_get,
                    format!("vid={}", vid.as_u16()),
                ));
            }
            ctrl.vrf = 0;
            ctrl.ingress_if = BCM_IF_INVALID;
            ctrl.protocol_pkt.arp_reply_action &= !(ffi::BCM_VLAN_PROTO_PKT_TOCPU_ENABLE as c_int);
            ctrl.protocol_pkt.arp_request_action &= !(ffi::BCM_VLAN_PROTO_PKT_TOCPU_ENABLE as c_int);
            let mask = ffi::BCM_VLAN_CONTROL_VLAN_VRF_MASK
                | ffi::BCM_VLAN_CONTROL_VLAN_INGRESS_IF_MASK
                | ffi::BCM_VLAN_CONTROL_VLAN_PROTOCOL_PKT_MASK;
            let mut rv = ffi::bcm_vlan_control_vlan_selective_set(unit, vid.as_u16(), mask, &mut ctrl);
            if rv == BCM_E_PARAM {
                ctrl.ingress_if = 0;
                rv = ffi::bcm_vlan_control_vlan_selective_set(unit, vid.as_u16(), mask, &mut ctrl);
            }
            if rv < 0 && rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new(
                    "bcm_vlan_control_vlan_selective_set",
                    rv,
                    format!("clear vid={}", vid.as_u16()),
                ));
            }
        }
        Ok(())
    }

    fn port_stp_set(&mut self, unit: i32, port: LogicalPort, state: i32) -> Result<(), SdkError> {
        let rv = unsafe { ffi::bcm_port_stp_set(unit, port.as_raw(), state) };
        if rv < 0 {
            return Err(SdkError::new("bcm_port_stp_set", rv, format!("port={} state={}", port, state)));
        }
        Ok(())
    }

    fn port_untagged_vlan_set(&mut self, unit: i32, port: LogicalPort, pvid: PortPvid) -> Result<(), SdkError> {
        let rv = unsafe { ffi::bcm_port_untagged_vlan_set(unit, port.as_raw(), pvid.as_u16()) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_port_untagged_vlan_set",
                rv,
                format!("port={} vid={}", port, pvid.as_u16()),
            ));
        }
        Ok(())
    }
    fn port_frame_max_set(&mut self, unit: i32, port: LogicalPort, size: i32) -> Result<(), SdkError> {
        let clamped = size.clamp(0, HW_FRAME_MAX_BYTES);
        let rv = unsafe { bcm_port_frame_max_set(unit, port.as_raw(), clamped) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_port_frame_max_set",
                rv,
                format!("port={} size={}", port, clamped),
            ));
        }
        Ok(())
    }

    fn port_pause_set(&mut self, unit: i32, port: LogicalPort, pause_tx: bool, pause_rx: bool) -> Result<(), SdkError> {
        let rv = unsafe { bcm_port_pause_set(unit, port.as_raw(), i32::from(pause_tx), i32::from(pause_rx)) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_port_pause_set",
                rv,
                format!("port={} tx={} rx={}", port, pause_tx, pause_rx),
            ));
        }
        Ok(())
    }

    fn port_pause_get(&mut self, unit: i32, port: LogicalPort) -> Result<(bool, bool), SdkError> {
        let mut pause_tx: c_int = 0;
        let mut pause_rx: c_int = 0;
        let rv = unsafe { bcm_port_pause_get(unit, port.as_raw(), &mut pause_tx, &mut pause_rx) };
        if rv < 0 {
            return Err(SdkError::new("bcm_port_pause_get", rv, format!("port={}", port)));
        }
        Ok((pause_tx != 0, pause_rx != 0))
    }

    fn port_autoneg_set(&mut self, unit: i32, port: LogicalPort, enable: bool) -> Result<(), SdkError> {
        let rv = unsafe { bcm_port_autoneg_set(unit, port.as_raw(), i32::from(enable)) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_port_autoneg_set",
                rv,
                format!("port={} enable={}", port, enable),
            ));
        }
        self.link_cache_dirty.insert(port);
        Ok(())
    }

    fn port_autoneg_get(&mut self, unit: i32, port: LogicalPort) -> Result<bool, SdkError> {
        let mut enable: c_int = 0;
        let rv = unsafe { bcm_port_autoneg_get(unit, port.as_raw(), &mut enable) };
        if rv < 0 {
            return Err(SdkError::new("bcm_port_autoneg_get", rv, format!("port={}", port)));
        }
        Ok(enable != 0)
    }

    fn port_duplex_set(&mut self, unit: i32, port: LogicalPort, full: bool) -> Result<(), SdkError> {
        let rv = unsafe { bcm_port_duplex_set(unit, port.as_raw(), i32::from(full)) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_port_duplex_set",
                rv,
                format!("port={} full={}", port, full),
            ));
        }
        self.link_cache_dirty.insert(port);
        Ok(())
    }

    fn port_duplex_get(&mut self, unit: i32, port: LogicalPort) -> Result<bool, SdkError> {
        let mut full: c_int = 0;
        let rv = unsafe { bcm_port_duplex_get(unit, port.as_raw(), &mut full) };
        if rv < 0 {
            return Err(SdkError::new("bcm_port_duplex_get", rv, format!("port={}", port)));
        }
        Ok(full != 0)
    }

    fn port_phy_control_set(&mut self, unit: i32, port: LogicalPort, ctrl_type: u32, value: u32) -> Result<(), SdkError> {
        let rv = unsafe { bcm_port_phy_control_set(unit, port.as_raw(), ctrl_type, value) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_port_phy_control_set",
                rv,
                format!("port={} type={} val={}", port, ctrl_type, value),
            ));
        }
        self.link_cache_dirty.insert(port);
        Ok(())
    }

    fn port_phy_control_get(&mut self, unit: i32, port: LogicalPort, ctrl_type: u32) -> Result<u32, SdkError> {
        let mut val: u32 = 0;
        let rv = unsafe { bcm_port_phy_control_get(unit, port.as_raw(), ctrl_type, &mut val) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_port_phy_control_get",
                rv,
                format!("port={} type={}", port, ctrl_type),
            ));
        }
        Ok(val)
    }

    fn port_untagged_priority_set(&mut self, unit: i32, port: LogicalPort, priority: i32) -> Result<(), SdkError> {
        let rv = unsafe { bcm_port_untagged_priority_set(unit, port.as_raw(), priority) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_port_untagged_priority_set",
                rv,
                format!("port={} prio={}", port, priority),
            ));
        }
        Ok(())
    }

    fn port_learn_set(&mut self, unit: i32, port: LogicalPort, flags: u32) -> Result<(), SdkError> {
        let rv = unsafe { ffi::bcm_port_learn_set(unit, port.as_raw(), flags) };
        if rv < 0 {
            return Err(SdkError::new("bcm_port_learn_set", rv, format!("port={} flags=0x{:x}", port, flags)));
        }
        Ok(())
    }

    fn port_flood_block_set(
        &mut self,
        unit: i32,
        ing_port: LogicalPort,
        egr_port: LogicalPort,
        flags: u32,
    ) -> Result<(), SdkError> {
        let rv = unsafe { ffi::bcm_port_flood_block_set(unit, ing_port.as_raw(), egr_port.as_raw(), flags) };
        if rv < 0 && rv != BCM_E_UNAVAIL {
            return Err(SdkError::new("bcm_port_flood_block_set", rv, format!("{}->{}", ing_port, egr_port)));
        }
        Ok(())
    }

    fn port_vlan_translate_enable(
        &mut self,
        unit: i32,
        port: LogicalPort,
        port_group_id: VtPortGroupId,
    ) -> Result<(), SdkError> {
        let lp = port.as_raw();
        unsafe {
            let rv = ffi::bcm_vlan_control_port_set(
                unit,
                lp,
                ffi::bcm_vlan_control_port_e_bcmVlanTranslateIngressEnable,
                1,
            );
            if rv < 0 {
                return Err(SdkError::new("bcm_vlan_control_port_set", rv, format!("ing_enable port={}", port)));
            }
            let rv = ffi::bcm_vlan_control_port_set(
                unit,
                lp,
                ffi::bcm_vlan_control_port_e_bcmVlanTranslateEgressEnable,
                1,
            );
            if rv < 0 && rv != BCM_E_UNAVAIL {
                return Err(SdkError::new("bcm_vlan_control_port_set", rv, format!("egr_enable port={}", port)));
            }
            let rv = ffi::bcm_vlan_control_port_set(
                unit,
                lp,
                ffi::bcm_vlan_control_port_e_bcmVlanPortTranslateKeyFirst,
                ffi::bcm_vlan_translate_key_e_bcmVlanTranslateKeyPortOuter as c_int,
            );
            if rv < 0 {
                return Err(SdkError::new("bcm_vlan_control_port_set", rv, format!("key_first port={}", port)));
            }
            let rv = ffi::bcm_vlan_control_port_set(
                unit,
                lp,
                ffi::bcm_vlan_control_port_e_bcmVlanPortTranslateKeySecond,
                ffi::bcm_vlan_translate_key_e_bcmVlanTranslateKeyPortDouble as c_int,
            );
            if rv < 0 {
                return Err(SdkError::new("bcm_vlan_control_port_set", rv, format!("key_second port={}", port)));
            }
            let rv = ffi::bcm_port_class_set(
                unit,
                lp,
                ffi::bcm_port_class_e_bcmPortClassVlanTranslateEgress,
                port_group_id.as_u32(),
            );
            if rv < 0 {
                return Err(SdkError::new(
                    "bcm_port_class_set",
                    rv,
                    format!("port={} group={}", port, port_group_id.as_u32()),
                ));
            }
        }
        Ok(())
    }

    fn knet_vlan_xlate_set(&mut self, ifname: &str, mapping: KnetVlanMapping) -> Result<(), SdkError> {
        let mut last_err = String::new();
        for attempt in 0..4 {
            let res = self.tc_socket_mut().and_then(|sock| {
                sock.install_tc_vlan_xlate_on(ifname, mapping.internal_vid(), mapping.external_vid())
            });
            match res {
                Ok(()) => return Ok(()),
                Err(e) => {
                    self.tc_sock = None;
                    let transient = e.contains("if_nametoindex")
                        || e.contains("ENODEV")
                        || e.contains("No such device");
                    last_err = e;
                    if transient && attempt < 3 {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        continue;
                    }
                    break;
                }
            }
        }
        Err(SdkError::new(
            "knet_vlan_xlate_set",
            BCM_E_INTERNAL_CODE,
            format!(
                "ifname={} {}->{}: {}",
                ifname,
                mapping.internal_vid(),
                mapping.external_vid(),
                last_err
            ),
        ))
    }

    fn knet_vlan_xlate_del(&mut self, ifname: &str, internal_vid: u16) -> Result<(), SdkError> {
        let res = self
            .tc_socket_mut()
            .and_then(|sock| sock.delete_tc_vlan_xlate_on(ifname, internal_vid));
        if let Err(e) = res {
            self.tc_sock = None;
            eprintln!(
                "WARN: tc vlan_xlate del ({} vid={}): {}",
                ifname,
                internal_vid,
                e
            );
        }
        Ok(())
    }

    fn l2_station_add(&mut self, spec: &L2StationSpec) -> Result<i32, SdkError> {
        unsafe {
            let mut st = MaybeUninit::<ffi::bcm_l2_station_t>::zeroed();
            ffi::bcm_l2_station_t_init(st.as_mut_ptr());
            let mut st = st.assume_init();
            st.flags = spec.flags;
            st.dst_mac = spec.dst_mac;
            st.dst_mac_mask = spec.dst_mac_mask;
            st.vlan = spec.vlan;
            st.vlan_mask = spec.vlan_mask;
            st.priority = spec.priority;
            let mut sid: c_int = -1;
            let rv = ffi::bcm_l2_station_add(spec.unit, &mut sid, &mut st);
            if rv < 0 && rv != BCM_E_EXISTS {
                return Err(SdkError::new("bcm_l2_station_add", rv, format!("vid={}", spec.vlan)));
            }
            Ok(sid)
        }
    }

    fn l2_station_delete(&mut self, unit: i32, station_id: i32) -> Result<(), SdkError> {
        let rv = unsafe { bcm_l2_station_delete(unit, station_id) };
        if rv < 0 && rv != BCM_E_NOT_FOUND {
            return Err(SdkError::new(
                "bcm_l2_station_delete",
                rv,
                format!("station_id={}", station_id),
            ));
        }
        Ok(())
    }

    fn l2_cache_router_mac_add(&mut self, unit: i32, mac: UnicastMac) -> Result<i32, SdkError> {
        unsafe {
            let mut addr = MaybeUninit::<ffi::bcm_l2_cache_addr_t>::zeroed();
            ffi::bcm_l2_cache_addr_t_init(addr.as_mut_ptr());
            let mut addr = addr.assume_init();
            addr.flags = 0;
            addr.mac = mac.as_bytes();
            addr.mac_mask = [0xff; 6];
            addr.vlan = 0;
            addr.vlan_mask = 0;
            addr.dest_modid = 0;
            addr.dest_port = 0;
            let mut index_used: c_int = -1;
            let rv = ffi::bcm_l2_cache_set(unit, -1, &mut addr, &mut index_used);
            if rv < 0 {
                return Err(SdkError::new("bcm_l2_cache_set", rv, format!("mac={}", mac)));
            }
            if index_used < 0 {
                return Err(SdkError::new(
                    "bcm_l2_cache_set",
                    BCM_E_INTERNAL_CODE,
                    format!("invalid index_used={} for mac={}", index_used, mac),
                ));
            }
            Ok(index_used)
        }
    }

    fn l2_cache_delete(&mut self, unit: i32, index: i32) -> Result<(), SdkError> {
        let rv = unsafe { ffi::bcm_l2_cache_delete(unit, index) };
        if rv < 0 && rv != BCM_E_NOT_FOUND {
            return Err(SdkError::new("bcm_l2_cache_delete", rv, format!("index={}", index)));
        }
        Ok(())
    }

    fn l2_addr_port_get(
        &mut self,
        unit: i32,
        mac: UnicastMac,
        vid: BridgeVid,
    ) -> Result<Option<LogicalPort>, SdkError> {
        unsafe {
            let mut raw_mac = mac.as_bytes();
            let mut l2addr = MaybeUninit::<ffi::bcm_l2_addr_t>::zeroed().assume_init();
            let rv = ffi::bcm_l2_addr_get(unit, raw_mac.as_mut_ptr(), vid.as_u16(), &mut l2addr);
            if rv == BCM_E_NOT_FOUND {
                return Ok(None);
            }
            if rv < 0 {
                return Err(SdkError::new("bcm_l2_addr_get", rv, format!("vid={}", vid.as_u16())));
            }
            Ok(LogicalPort::try_new(l2addr.port).ok())
        }
    }

    fn l2_addr_delete_by_port(&mut self, unit: i32, port: LogicalPort) -> Result<(), SdkError> {
        let rv = unsafe { bcm_l2_addr_delete_by_port(unit, -1, port.as_raw(), 0) };
        if rv < 0 && rv != BCM_E_NOT_FOUND {
            return Err(SdkError::new("bcm_l2_addr_delete_by_port", rv, format!("port={}", port)));
        }
        Ok(())
    }

    fn l2_addr_delete_by_vlan(&mut self, unit: i32, vid: HwVlan) -> Result<(), SdkError> {
        let rv = unsafe { bcm_l2_addr_delete_by_vlan(unit, vid.as_u16(), 0) };
        if rv < 0 && rv != BCM_E_NOT_FOUND {
            return Err(SdkError::new("bcm_l2_addr_delete_by_vlan", rv, format!("vid={}", vid.as_u16())));
        }
        Ok(())
    }

    fn l2_addr_delete_by_vlan_port(&mut self, unit: i32, vid: HwVlan, port: LogicalPort) -> Result<(), SdkError> {
        let rv = unsafe { bcm_l2_addr_delete_by_vlan_port(unit, vid.as_u16(), -1, port.as_raw(), 0) };
        if rv < 0 && rv != BCM_E_NOT_FOUND {
            return Err(SdkError::new(
                "bcm_l2_addr_delete_by_vlan_port",
                rv,
                format!("vid={} port={}", vid.as_u16(), port),
            ));
        }
        Ok(())
    }

    fn vlan_translate_add(&mut self, spec: &VlanTranslateSpec) -> Result<(), SdkError> {
        unsafe {
            let mut gport: ffi::bcm_gport_t = 0;
            let rv = ffi::bcm_port_gport_get(spec.unit, spec.logical_port.as_raw(), &mut gport);
            if rv < 0 {
                return Err(SdkError::new("bcm_port_gport_get", rv, format!("port={}", spec.logical_port)));
            }
            let mut ing_act = MaybeUninit::<ffi::bcm_vlan_action_set_t>::zeroed();
            ffi::bcm_vlan_action_set_t_init(ing_act.as_mut_ptr());
            let mut ing_act = ing_act.assume_init();
            ing_act.ot_outer = ffi::bcm_vlan_action_e_bcmVlanActionReplace;
            ing_act.dt_outer = ffi::bcm_vlan_action_e_bcmVlanActionReplace;
            ing_act.new_outer_vlan = spec.internal_vid.as_u16();
            let ing_rv = ffi::bcm_vlan_translate_action_add(
                spec.unit,
                gport,
                ffi::bcm_vlan_translate_key_e_bcmVlanTranslateKeyPortOuter,
                spec.outer_vid.as_u16(),
                0,
                &mut ing_act,
            );
            if ing_rv < 0 && ing_rv != BCM_E_EXISTS {
                return Err(SdkError::new(
                    "bcm_vlan_translate_action_add",
                    ing_rv,
                    format!("port={} {}->{}", spec.logical_port, spec.outer_vid.as_u16(), spec.internal_vid.as_u16()),
                ));
            }
            let created_ing = ing_rv >= 0;
            let mut egr_act = MaybeUninit::<ffi::bcm_vlan_action_set_t>::zeroed();
            ffi::bcm_vlan_action_set_t_init(egr_act.as_mut_ptr());
            let mut egr_act = egr_act.assume_init();
            egr_act.ot_outer = ffi::bcm_vlan_action_e_bcmVlanActionReplace;
            egr_act.dt_outer = ffi::bcm_vlan_action_e_bcmVlanActionReplace;
            egr_act.new_outer_vlan = spec.outer_vid.as_u16();
            let rv = ffi::bcm_vlan_translate_egress_action_add(
                spec.unit,
                spec.port_group_id.as_raw(),
                spec.internal_vid.as_u16(),
                0,
                &mut egr_act,
            );
            if rv < 0 && rv != BCM_E_EXISTS {
                if created_ing {
                    let _ = ffi::bcm_vlan_translate_action_delete(
                        spec.unit,
                        gport,
                        ffi::bcm_vlan_translate_key_e_bcmVlanTranslateKeyPortOuter,
                        spec.outer_vid.as_u16(),
                        0,
                    );
                }
                return Err(SdkError::new(
                    "bcm_vlan_translate_egress_action_add",
                    rv,
                    format!(
                        "group={} {}->{}",
                        spec.port_group_id.as_u32(),
                        spec.internal_vid.as_u16(),
                        spec.outer_vid.as_u16()
                    ),
                ));
            }
        }
        Ok(())
    }

    fn vlan_translate_delete(
        &mut self,
        unit: i32,
        port: LogicalPort,
        port_group_id: VtPortGroupId,
        outer_vid: ExternalVid,
        internal_vid: SubifInternalVid,
    ) -> Result<(), SdkError> {
        unsafe {
            let mut gport: ffi::bcm_gport_t = 0;
            let rv = ffi::bcm_port_gport_get(unit, port.as_raw(), &mut gport);
            if rv < 0 && rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new("bcm_port_gport_get", rv, format!("port={}", port)));
            }
            if rv >= 0 {
                let rv = ffi::bcm_vlan_translate_action_delete(
                    unit,
                    gport,
                    ffi::bcm_vlan_translate_key_e_bcmVlanTranslateKeyPortOuter,
                    outer_vid.as_u16(),
                    0,
                );
                if rv < 0 && rv != BCM_E_NOT_FOUND {
                    return Err(SdkError::new(
                        "bcm_vlan_translate_action_delete",
                        rv,
                        format!("port={} outer={}", port, outer_vid.as_u16()),
                    ));
                }
            }
            let rv = ffi::bcm_vlan_translate_egress_action_delete(
                unit,
                port_group_id.as_raw(),
                internal_vid.as_u16(),
                0,
            );
            if rv < 0 && rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new(
                    "bcm_vlan_translate_egress_action_delete",
                    rv,
                    format!("group={} int={}", port_group_id.as_u32(), internal_vid.as_u16()),
                ));
            }
        }
        Ok(())
    }

    fn l3_intf_create(&mut self, spec: &L3IntfSpec) -> Result<RifId, SdkError> {
        unsafe {
            let mut intf = MaybeUninit::<ffi::bcm_l3_intf_t>::zeroed();
            ffi::bcm_l3_intf_t_init(intf.as_mut_ptr());
            let mut intf = intf.assume_init();
            if spec.with_id {
                intf.l3a_flags |= ffi::BCM_L3_WITH_ID | ffi::BCM_L3_REPLACE;
                intf.l3a_intf_id = spec.intf_id.as_raw();
            }
            intf.l3a_vid = spec.vid.as_u16();
            intf.l3a_vrf = spec.vrf.as_raw();
            intf.l3a_mac_addr = spec.mac.as_bytes();
            intf.l3a_mtu = spec.mtu.clamp(0, HW_FRAME_MAX_BYTES);
            let rv = ffi::bcm_l3_intf_create(spec.unit, &mut intf);
            if rv < 0 && rv != BCM_E_EXISTS {
                return Err(SdkError::new(
                    "bcm_l3_intf_create",
                    rv,
                    format!("id={} vid={} vrf={}", spec.intf_id.as_raw(), spec.vid.as_u16(), spec.vrf.as_raw()),
                ));
            }
            RifId::try_new(intf.l3a_intf_id).map_err(|e| SdkError::new("bcm_l3_intf_create", -4, e))
        }
    }

    fn l3_intf_delete(&mut self, unit: i32, rif_id: RifId) -> Result<(), SdkError> {
        unsafe {
            let mut intf = MaybeUninit::<ffi::bcm_l3_intf_t>::zeroed();
            ffi::bcm_l3_intf_t_init(intf.as_mut_ptr());
            let mut intf = intf.assume_init();
            intf.l3a_intf_id = rif_id.as_raw();
            let rv = ffi::bcm_l3_intf_delete(unit, &mut intf);
            if rv < 0 && rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new("bcm_l3_intf_delete", rv, format!("id={}", rif_id.as_raw())));
            }
        }
        Ok(())
    }

    fn l3_ingress_create(&mut self, spec: &L3IngressSpec) -> Result<RifId, SdkError> {
        unsafe {
            let mut ing = MaybeUninit::<ffi::bcm_l3_ingress_t>::zeroed();
            ffi::bcm_l3_ingress_t_init(ing.as_mut_ptr());
            let mut ing = ing.assume_init();
            if spec.with_id {
                ing.flags |= ffi::BCM_L3_INGRESS_WITH_ID | ffi::BCM_L3_INGRESS_REPLACE;
            }
            ing.vrf = spec.vrf.as_raw();
            if spec.vrf.as_raw() == 0 {
                ing.flags |= ffi::BCM_L3_INGRESS_GLOBAL_ROUTE;
            }
            let mut id = spec.ingress_intf_id.as_raw();
            let rv = ffi::bcm_l3_ingress_create(spec.unit, &mut ing, &mut id);
            if rv < 0 && rv != BCM_E_EXISTS {
                return Err(SdkError::new("bcm_l3_ingress_create", rv, format!("id={} vrf={}", id, spec.vrf.as_raw())));
            }
            RifId::try_new(id).map_err(|e| SdkError::new("bcm_l3_ingress_create", -4, e))
        }
    }

    fn l3_ingress_destroy(&mut self, unit: i32, rif_id: RifId) -> Result<(), SdkError> {
        let rv = unsafe { ffi::bcm_l3_ingress_destroy(unit, rif_id.as_raw()) };
        if rv < 0 && rv != BCM_E_NOT_FOUND {
            return Err(SdkError::new("bcm_l3_ingress_destroy", rv, format!("id={}", rif_id.as_raw())));
        }
        Ok(())
    }

    fn l3_egress_create(&mut self, unit: i32, spec: &CreatableEgress) -> Result<i32, SdkError> {
        unsafe {
            let mut egr = MaybeUninit::<ffi::bcm_l3_egress_t>::zeroed();
            ffi::bcm_l3_egress_t_init(egr.as_mut_ptr());
            let mut egr = egr.assume_init();
            let (mut id, create_flags) = match spec {
                CreatableEgress::LocalCpuTrap => {
                    egr.flags = ffi::BCM_L3_L2TOCPU;
                    egr.intf = ffi::BCM_IF_INVALID;
                    egr.port = 0;
                    egr.vlan = TrapVid::VID;
                    (StaticTrapId::LocalCpu.as_raw(), ffi::BCM_L3_WITH_ID | ffi::BCM_L3_REPLACE)
                }
                CreatableEgress::SubnetArpTrap => {
                    egr.flags = ffi::BCM_L3_L2TOCPU;
                    egr.intf = ffi::BCM_IF_INVALID;
                    egr.port = 0;
                    egr.vlan = TrapVid::VID;
                    (StaticTrapId::SubnetArp.as_raw(), ffi::BCM_L3_WITH_ID | ffi::BCM_L3_REPLACE)
                }
                CreatableEgress::Dynamic {
                    id,
                    replace: _,
                    rif,
                    port,
                    vlan,
                    mac,
                    class_id,
                } => {
                    egr.intf = rif.as_raw();
                    egr.port = port.as_raw();
                    egr.vlan = vlan.as_u16();
                    egr.mac_addr = mac.as_bytes();
                    egr.intf_class = *class_id;
                    (id.as_raw(), ffi::BCM_L3_WITH_ID | ffi::BCM_L3_REPLACE)
                }
            };
            let rv = ffi::bcm_l3_egress_create(unit, create_flags, &mut egr, &mut id);
            if rv < 0 && rv != BCM_E_EXISTS {
                return Err(SdkError::new("bcm_l3_egress_create", rv, format!("id={}", spec.raw_id())));
            }
            Ok(id)
        }
    }

    fn l3_egress_ecmp_create(&mut self, spec: &L3EcmpSpec) -> Result<EcmpGroupId, SdkError> {
        unsafe {
            let mut ecmp = MaybeUninit::<ffi::bcm_l3_egress_ecmp_t>::zeroed();
            ffi::bcm_l3_egress_ecmp_t_init(ecmp.as_mut_ptr());
            let mut ecmp = ecmp.assume_init();
            if spec.with_id {
                ecmp.flags |= ffi::BCM_L3_WITH_ID;
                ecmp.ecmp_intf = spec.ecmp_id.as_raw();
            }
            let mut paths = spec.paths.to_raw_vec();
            ecmp.max_paths = paths.len() as c_int;
            let mut rv = ffi::bcm_l3_egress_ecmp_create(
                spec.unit,
                &mut ecmp,
                paths.len() as c_int,
                paths.as_mut_ptr(),
            );
            if rv == BCM_E_EXISTS && spec.with_id {
                ecmp.flags |= ffi::BCM_L3_REPLACE;
                rv = ffi::bcm_l3_egress_ecmp_create(
                    spec.unit,
                    &mut ecmp,
                    paths.len() as c_int,
                    paths.as_mut_ptr(),
                );
                if rv == BCM_E_PARAM {
                    // ECMP group growth exceeds existing max_paths; destroy and recreate cleanly.
                    let mut del_ecmp = MaybeUninit::<ffi::bcm_l3_egress_ecmp_t>::zeroed();
                    ffi::bcm_l3_egress_ecmp_t_init(del_ecmp.as_mut_ptr());
                    let mut del_ecmp = del_ecmp.assume_init();
                    del_ecmp.ecmp_intf = spec.ecmp_id.as_raw();
                    let _ = ffi::bcm_l3_egress_ecmp_destroy(spec.unit, &mut del_ecmp);
                    ecmp.flags &= !ffi::BCM_L3_REPLACE;
                    rv = ffi::bcm_l3_egress_ecmp_create(
                        spec.unit,
                        &mut ecmp,
                        paths.len() as c_int,
                        paths.as_mut_ptr(),
                    );
                }
            }
            if rv < 0 {
                return Err(SdkError::new("bcm_l3_egress_ecmp_create", rv, format!("id={}", spec.ecmp_id.as_raw())));
            }
            EcmpGroupId::try_new(ecmp.ecmp_intf).map_err(|e| SdkError::new("bcm_l3_egress_ecmp_create", -4, e))
        }
    }

    fn l3_egress_destroy(&mut self, unit: i32, id: DynamicEgressId) -> Result<(), SdkError> {
        unsafe {
            let rv = ffi::bcm_l3_egress_destroy(unit, id.as_raw());
            if rv < 0 && rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new(
                    "bcm_l3_egress_destroy",
                    rv,
                    format!("id={}", id.as_raw()),
                ));
            }
            Ok(())
        }
    }

    fn l3_egress_ecmp_destroy(&mut self, unit: i32, id: EcmpGroupId) -> Result<(), SdkError> {
        unsafe {
            let mut ecmp = MaybeUninit::<ffi::bcm_l3_egress_ecmp_t>::zeroed();
            ffi::bcm_l3_egress_ecmp_t_init(ecmp.as_mut_ptr());
            let mut ecmp = ecmp.assume_init();
            ecmp.ecmp_intf = id.as_raw();
            let rv = ffi::bcm_l3_egress_ecmp_destroy(unit, &mut ecmp);
            if rv < 0 && rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new(
                    "bcm_l3_egress_ecmp_destroy",
                    rv,
                    format!("id={}", id.as_raw()),
                ));
            }
            Ok(())
        }
    }

    fn l3_route_add(&mut self, spec: &L3RouteSpec) -> Result<(), SdkError> {
        unsafe {
            let mut route = MaybeUninit::<ffi::bcm_l3_route_t>::zeroed();
            ffi::bcm_l3_route_t_init(route.as_mut_ptr());
            let mut route = route.assume_init();
            route.l3a_flags |= ffi::BCM_L3_REPLACE;
            route.l3a_vrf = spec.vrf.as_raw();
            route.l3a_lookup_class = spec.lookup_class() as c_int;
            match spec.target {
                RouteTarget::Trap(StaticTrapId::Discard) => {
                    const BCM_GPORT_BLACK_HOLE: i32 = (4u32 << 26) as i32;
                    route.l3a_port_tgid = BCM_GPORT_BLACK_HOLE;
                    route.l3a_flags |= ffi::BCM_L3_DST_DISCARD;
                }
                RouteTarget::Trap(other) => {
                    route.l3a_intf = other.as_raw();
                }
                RouteTarget::Nexthop(eid) => {
                    route.l3a_intf = eid.as_raw();
                }
                RouteTarget::Ecmp(ecmp_id) => {
                    route.l3a_intf = ecmp_id.as_raw();
                    route.l3a_flags |= ffi::BCM_L3_MULTIPATH;
                }
            }
            match spec.prefix {
                RoutePrefix::DefaultV4 => {
                    route.l3a_subnet = 0;
                    route.l3a_ip_mask = 0;
                }
                RoutePrefix::DefaultV6 => {
                    route.l3a_flags |= ffi::BCM_L3_IP6;
                    route.l3a_ip6_net = [0; 16];
                    route.l3a_ip6_mask = [0; 16];
                }
                RoutePrefix::Specific(SpecificPrefix::V4 { addr, prefix_len }) => {
                    route.l3a_subnet = u32::from(addr);
                    route.l3a_ip_mask = ipv4_mask(prefix_len.get());
                }
                RoutePrefix::Specific(SpecificPrefix::V6 { addr, prefix_len }) => {
                    route.l3a_flags |= ffi::BCM_L3_IP6;
                    route.l3a_ip6_net = addr.octets();
                    route.l3a_ip6_mask = ipv6_mask(prefix_len.get());
                }
            }
            let rv = ffi::bcm_l3_route_add(spec.unit, &mut route);
            if rv < 0 && rv != BCM_E_EXISTS {
                return Err(SdkError::new(
                    "bcm_l3_route_add",
                    rv,
                    format!("vrf={} target={:?} prefix={:?}", spec.vrf.as_raw(), spec.target, spec.prefix),
                ));
            }
            Ok(())
        }
    }

    fn l3_route_delete(&mut self, unit: i32, del: DeletableRoute) -> Result<(), SdkError> {
        unsafe {
            let mut route = MaybeUninit::<ffi::bcm_l3_route_t>::zeroed();
            ffi::bcm_l3_route_t_init(route.as_mut_ptr());
            let mut route = route.assume_init();
            route.l3a_vrf = del.vrf_raw();
            match del.prefix() {
                RoutePrefix::DefaultV4 => {
                    route.l3a_subnet = 0;
                    route.l3a_ip_mask = 0;
                }
                RoutePrefix::DefaultV6 => {
                    route.l3a_flags |= ffi::BCM_L3_IP6;
                    route.l3a_ip6_net = [0; 16];
                    route.l3a_ip6_mask = [0; 16];
                }
                RoutePrefix::Specific(SpecificPrefix::V4 { addr, prefix_len }) => {
                    route.l3a_subnet = u32::from(addr);
                    route.l3a_ip_mask = ipv4_mask(prefix_len.get());
                }
                RoutePrefix::Specific(SpecificPrefix::V6 { addr, prefix_len }) => {
                    route.l3a_flags |= ffi::BCM_L3_IP6;
                    route.l3a_ip6_net = addr.octets();
                    route.l3a_ip6_mask = ipv6_mask(prefix_len.get());
                }
            }
            let rv = ffi::bcm_l3_route_delete(unit, &mut route);
            if rv < 0 && rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new(
                    "bcm_l3_route_delete",
                    rv,
                    format!("vrf={} prefix={:?}", del.vrf_raw(), del.prefix()),
                ));
            }
            Ok(())
        }
    }

    fn l3_host_add(&mut self, spec: &L3HostSpec) -> Result<(), SdkError> {
        unsafe {
            let mut host = MaybeUninit::<ffi::bcm_l3_host_t>::zeroed();
            ffi::bcm_l3_host_t_init(host.as_mut_ptr());
            let mut host = host.assume_init();
            host.l3a_flags |= ffi::BCM_L3_REPLACE;
            host.l3a_vrf = spec.vrf.as_raw();
            host.l3a_intf = spec.target.raw_id();
            host.l3a_lookup_class = spec.lookup_class() as c_int;
            if spec.target.copy_to_cpu() {
                host.l3a_flags |= ffi::BCM_L3_COPY_TO_CPU;
            }
            match spec.addr {
                IpAddr::V4(addr) => {
                    host.l3a_ip_addr = u32::from(addr);
                }
                IpAddr::V6(addr) => {
                    host.l3a_flags |= ffi::BCM_L3_IP6;
                    host.l3a_ip6_addr = addr.octets();
                }
            }
            let rv = ffi::bcm_l3_host_add(spec.unit, &mut host);
            if rv < 0 && rv != BCM_E_EXISTS {
                return Err(SdkError::new("bcm_l3_host_add", rv, format!("vrf={}", spec.vrf.as_raw())));
            }
            Ok(())
        }
    }

    fn l3_host_delete(&mut self, unit: i32, vrf: SeededVrf, addr: IpAddr) -> Result<(), SdkError> {
        unsafe {
            let mut host = MaybeUninit::<ffi::bcm_l3_host_t>::zeroed();
            ffi::bcm_l3_host_t_init(host.as_mut_ptr());
            let mut host = host.assume_init();
            host.l3a_vrf = vrf.as_raw();
            match addr {
                IpAddr::V4(v4) => {
                    host.l3a_ip_addr = u32::from(v4);
                }
                IpAddr::V6(v6) => {
                    host.l3a_flags |= ffi::BCM_L3_IP6;
                    host.l3a_ip6_addr = v6.octets();
                }
            }
            let rv = ffi::bcm_l3_host_delete(unit, &mut host);
            if rv < 0 && rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new(
                    "bcm_l3_host_delete",
                    rv,
                    format!("vrf={} addr={}", vrf.as_raw(), addr),
                ));
            }
            Ok(())
        }
    }

    fn knet_netif_create(&mut self, spec: &KnetNetifSpec) -> Result<i32, SdkError> {
        unsafe {
            let mut netif = MaybeUninit::<ffi::bcm_knet_netif_t>::zeroed();
            ffi::bcm_knet_netif_t_init(netif.as_mut_ptr());
            let mut netif = netif.assume_init();
            netif.type_ = ffi::BCM_KNET_NETIF_T_TX_LOCAL_PORT as c_int;
            netif.flags = ffi::BCM_KNET_NETIF_F_KEEP_RX_TAG;
            netif.port = spec.port.as_raw();
            netif.vlan = spec.vlan;
            netif.mac_addr = spec.mac.as_bytes();
            let bytes = spec.name.as_bytes();
            let n = bytes.len().min(netif.name.len() - 1);
            for i in 0..n {
                netif.name[i] = bytes[i] as c_char;
            }
            let rv = ffi::bcm_knet_netif_create(spec.unit, &mut netif);
            if rv < 0 {
                return Err(SdkError::new("bcm_knet_netif_create", rv, &spec.name));
            }
            self.active_ports.insert(spec.port);
            Ok(netif.id)
        }
    }

    fn knet_filter_create(&mut self, spec: &KnetFilterSpec) -> Result<i32, SdkError> {
        unsafe {
            let mut filter = MaybeUninit::<ffi::bcm_knet_filter_t>::zeroed();
            ffi::bcm_knet_filter_t_init(filter.as_mut_ptr());
            let mut filter = filter.assume_init();
            filter.type_ = ffi::BCM_KNET_FILTER_T_RX_PKT as c_int;
            filter.priority = spec.priority;
            filter.dest_type = ffi::BCM_KNET_DEST_T_NETIF as c_int;
            filter.dest_id = spec.dest_netif_id;
            filter.match_flags = ffi::BCM_KNET_FILTER_M_INGPORT;
            filter.m_ingport = spec.ing_port.as_raw();
            let bytes = spec.desc.as_bytes();
            let n = bytes.len().min(filter.desc.len() - 1);
            for i in 0..n {
                filter.desc[i] = bytes[i] as c_char;
            }
            let rv = ffi::bcm_knet_filter_create(spec.unit, &mut filter);
            if rv < 0 {
                return Err(SdkError::new("bcm_knet_filter_create", rv, &spec.desc));
            }
            Ok(filter.id)
        }
    }

    fn knet_sflow_filter_create(&mut self, unit: i32, priority: i32) -> Result<i32, SdkError> {
        unsafe {
            // Map bcmRxReasonSampleSource off CPU CoS 0 onto dedicated CPU CoS queue 8.
            let word = RX_REASON_SAMPLE_SOURCE / 32;
            let bit = RX_REASON_SAMPLE_SOURCE % 32;
            let mut reasons = MaybeUninit::<ffi::bcm_rx_reasons_t>::zeroed().assume_init();
            let mut reasons_mask = MaybeUninit::<ffi::bcm_rx_reasons_t>::zeroed().assume_init();
            if word < reasons.pbits.len() {
                reasons.pbits[word] |= 1u32 << bit;
                reasons_mask.pbits[word] |= 1u32 << bit;
            }
            let cos_rv = bcm_rx_cosq_mapping_set(
                unit,
                0,
                reasons,
                reasons_mask,
                0,
                0,
                0,
                0,
                SFLOW_RX_COSQ,
            );
            if cos_rv < 0 && cos_rv != BCM_E_UNAVAIL {
                eprintln!(
                    "WARN: bcm_rx_cosq_mapping_set(unit={}, sample_source->cosq={}) returned {}",
                    unit, SFLOW_RX_COSQ, cos_rv
                );
            }

            let mut filter = MaybeUninit::<ffi::bcm_knet_filter_t>::zeroed();
            ffi::bcm_knet_filter_t_init(filter.as_mut_ptr());
            let mut filter = filter.assume_init();
            filter.type_ = ffi::BCM_KNET_FILTER_T_RX_PKT as c_int;
            filter.priority = priority;
            filter.dest_type = ffi::BCM_KNET_DEST_T_BCM_RX_API as c_int;
            filter.match_flags = ffi::BCM_KNET_FILTER_M_REASON;
            if word < filter.m_reason.pbits.len() {
                filter.m_reason.pbits[word] |= 1u32 << bit;
            }
            let desc = b"rx-sflow-sample";
            let n = desc.len().min(filter.desc.len() - 1);
            for i in 0..n {
                filter.desc[i] = desc[i] as c_char;
            }
            let rv = ffi::bcm_knet_filter_create(unit, &mut filter);
            if rv < 0 {
                return Err(SdkError::new("bcm_knet_filter_create", rv, "rx-sflow-sample"));
            }
            Ok(filter.id)
        }
    }

    fn register_sflow_rx(
        &mut self,
        unit: i32,
        sender: mpsc::SyncSender<RawSampledPacket>,
    ) -> Result<(), SdkError> {
        {
            let mut guard = SFLOW_RX_SENDER
                .lock()
                .map_err(|_| SdkError::new("register_sflow_rx", -1, "mutex poisoned"))?;
            *guard = Some(sender);
        }
        let rv = unsafe {
            bcm_rx_register(
                unit,
                c"lypy-sflow".as_ptr(),
                Some(sflow_rx_trampoline),
                100,
                std::ptr::null_mut(),
                BCM_RCO_F_ALL_COS,
            )
        };
        if rv < 0 {
            return Err(SdkError::new("bcm_rx_register", rv, "lypy-sflow"));
        }
        Ok(())
    }

    fn field_group_create(&mut self, spec: &FieldGroupSpec) -> Result<FieldGroupId, SdkError> {
        unsafe {
            let mut cfg = MaybeUninit::<ffi::bcm_field_group_config_t>::zeroed();
            ffi::bcm_field_group_config_t_init(cfg.as_mut_ptr());
            let mut cfg = cfg.assume_init();
            cfg.flags = ffi::BCM_FIELD_GROUP_CREATE_WITH_ID
                | ffi::BCM_FIELD_GROUP_CREATE_WITH_MODE
                | ffi::BCM_FIELD_GROUP_CREATE_WITH_ASET;
            cfg.group = spec.group_id.as_raw();
            cfg.priority = spec.priority;
            cfg.mode = ffi::bcm_field_group_mode_e_bcmFieldGroupModeAuto;

            match spec.group_id {
                FieldGroupId::Ipv4Sec => {
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyStageIngress);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyInPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyOuterVlanId);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyIpType);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifySrcIp);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyDstIp);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyIpProtocol);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyL4SrcPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyL4DstPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyIcmpTypeCode);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyRangeCheck);
                }
                FieldGroupId::Ipv6Sec => {
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyStageIngress);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyInPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyOuterVlanId);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyIpType);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifySrcIp6);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyDstIp6);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyIpProtocol);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyL4SrcPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyL4DstPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyIcmpTypeCode);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyRangeCheck);
                }
                FieldGroupId::ControlPlane => {
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyStageIngress);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyInPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyIpType);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyDstPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyDstTrunk);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyDstClassL3);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyMyStationHit);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyDstIp);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyIpProtocol);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyL4SrcPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyL4DstPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyIcmpTypeCode);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyRangeCheck);
                }
                FieldGroupId::L2Ebtables => {
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyStageIngress);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyInPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyIpType);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyDstPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyDstTrunk);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyMyStationHit);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyEtherType);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyDstMac);
                }
                FieldGroupId::EgressCpuCopp => {
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyStageEgress);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyOutPort);
                    qset_add(&mut cfg.qset, ffi::bcm_field_qualify_e_bcmFieldQualifyCpuQueue);
                }
            }

            if spec.group_id == FieldGroupId::EgressCpuCopp {
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionRpDrop);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionPolicerGroup);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionStatGroup);
            } else {
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionDrop);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionCopyToCpu);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionCopyToCpuCancel);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionSwitchToCpuCancel);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionPrioIntNew);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionCosQCpuNew);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionRpDrop);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionRpCopyToCpuCancel);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionRpSwitchToCpuCancel);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionPolicerGroup);
                aset_add(&mut cfg.aset, ffi::bcm_field_action_e_bcmFieldActionStatGroup);
            }

            let bytes = spec.name.as_bytes();
            let n = bytes.len().min(cfg.name.len() - 1);
            cfg.name[..n].copy_from_slice(&bytes[..n]);
            let rv = ffi::bcm_field_group_config_create(spec.unit, &mut cfg);
            if rv < 0 {
                return Err(SdkError::new(
                    "bcm_field_group_config_create",
                    rv,
                    format!("gid={}", spec.group_id.as_raw()),
                ));
            }
            Ok(spec.group_id)
        }
    }

    fn field_entry_create_and_install(&mut self, spec: &FieldEntrySpec) -> Result<i32, SdkError> {
        let mut used_ranges: Vec<(bool, u16, u16)> = Vec::new();
        let mut pre_ranges: (Option<ffi::bcm_field_range_t>, Option<ffi::bcm_field_range_t>) = (None, None);
        match &spec.rule {
            FieldRule::Ipv4Sec { l4_src_port, l4_dst_port, .. }
            | FieldRule::Ipv6Sec { l4_src_port, l4_dst_port, .. }
            | FieldRule::ControlPlane { l4_src_port, l4_dst_port, .. } => {
                if let Some(L4PortMatch::Range { min, max }) = l4_src_port {
                    match self.ensure_field_range(spec.unit, true, *min, *max) {
                        Ok(rid) => {
                            pre_ranges.0 = Some(rid);
                            used_ranges.push((true, *min, *max));
                        }
                        Err(e) => {
                            self.release_field_ranges(spec.unit, &used_ranges);
                            return Err(e);
                        }
                    }
                }
                if let Some(L4PortMatch::Range { min, max }) = l4_dst_port {
                    match self.ensure_field_range(spec.unit, false, *min, *max) {
                        Ok(rid) => {
                            pre_ranges.1 = Some(rid);
                            used_ranges.push((false, *min, *max));
                        }
                        Err(e) => {
                            self.release_field_ranges(spec.unit, &used_ranges);
                            return Err(e);
                        }
                    }
                }
            }
            FieldRule::L2Ebtables { .. } | FieldRule::EgressCpuCopp { .. } => {}
        }

        let gid = spec.rule.group_id();
        let mut created_eid: Option<ffi::bcm_field_entry_t> = None;
        let mut created_policer: Option<ffi::bcm_policer_t> = None;
        let mut policer_attached = false;
        let mut created_stat: Option<c_int> = None;
        let mut stat_attached = false;

        let res: Result<i32, SdkError> = (|| {
            unsafe {
            let mut eid: ffi::bcm_field_entry_t = spec.entry_id;
            let rv = ffi::bcm_field_entry_create(spec.unit, gid.as_raw(), &mut eid);
            if rv < 0 {
                return Err(SdkError::new("bcm_field_entry_create", rv, format!("gid={}", gid.as_raw())));
            }
            created_eid = Some(eid);
            let rv = ffi::bcm_field_entry_prio_set(spec.unit, eid, spec.priority);
            if rv < 0 {
                return Err(SdkError::new("bcm_field_entry_prio_set", rv, format!("eid={}", eid)));
            }

            let qualify_ip_type = |ip_type: FieldIpType| -> Result<(), SdkError> {
                let bcm_ty = match ip_type {
                    FieldIpType::Ipv4Any => ffi::bcm_field_IpType_e_bcmFieldIpTypeIpv4Any,
                    FieldIpType::Ipv6 => ffi::bcm_field_IpType_e_bcmFieldIpTypeIpv6,
                    FieldIpType::NonIp => ffi::bcm_field_IpType_e_bcmFieldIpTypeNonIp,
                };
                let rv = ffi::bcm_field_qualify_IpType(spec.unit, eid, bcm_ty);
                if rv < 0 {
                    return Err(SdkError::new("bcm_field_qualify_IpType", rv, ""));
                }
                Ok(())
            };

            let qualify_cpu_dst_port = || -> Result<(), SdkError> {
                let exact = -1i32;
                let rv = ffi::bcm_field_qualify_DstPort(spec.unit, eid, 0, exact, 0, exact);
                if rv < 0 {
                    return Err(SdkError::new("bcm_field_qualify_DstPort", rv, "cpu_port=0"));
                }
                Ok(())
            };

            let qualify_l4_ports = |src: &Option<L4PortMatch>, dst: &Option<L4PortMatch>| -> Result<(), SdkError> {
                if let Some(m) = src {
                    match m {
                        L4PortMatch::Exact(port) => {
                            let rv = ffi::bcm_field_qualify_L4SrcPort(spec.unit, eid, *port as c_int, 0xffff);
                            if rv < 0 {
                                return Err(SdkError::new("bcm_field_qualify_L4SrcPort", rv, ""));
                            }
                        }
                        L4PortMatch::Range { .. } => {
                            if let Some(rid) = pre_ranges.0 {
                                let rv = ffi::bcm_field_qualify_RangeCheck(spec.unit, eid, rid, 0);
                                if rv < 0 {
                                    return Err(SdkError::new("bcm_field_qualify_RangeCheck", rv, "src"));
                                }
                            }
                        }
                    }
                }
                if let Some(m) = dst {
                    match m {
                        L4PortMatch::Exact(port) => {
                            let rv = ffi::bcm_field_qualify_L4DstPort(spec.unit, eid, *port as c_int, 0xffff);
                            if rv < 0 {
                                return Err(SdkError::new("bcm_field_qualify_L4DstPort", rv, ""));
                            }
                        }
                        L4PortMatch::Range { .. } => {
                            if let Some(rid) = pre_ranges.1 {
                                let rv = ffi::bcm_field_qualify_RangeCheck(spec.unit, eid, rid, 0);
                                if rv < 0 {
                                    return Err(SdkError::new("bcm_field_qualify_RangeCheck", rv, "dst"));
                                }
                            }
                        }
                    }
                }
                Ok(())
            };

            match &spec.rule {
                FieldRule::Ipv4Sec {
                    in_port,
                    forwarding_vlan,
                    cpu_dest_only,
                    src_ip,
                    dst_ip,
                    ip_proto,
                    l4_src_port,
                    l4_dst_port,
                    icmp_type_code,
                    ..
                } => {
                    qualify_ip_type(FieldIpType::Ipv4Any)?;
                    if *cpu_dest_only {
                        return Err(SdkError::new(
                            "bcm_field_qualify_DstPort",
                            BCM_E_PARAM,
                            "cpu_dest_only not in Ipv4Sec QSET",
                        ));
                    }
                    if let Some(p) = in_port {
                        let rv = ffi::bcm_field_qualify_InPort(spec.unit, eid, p.as_raw(), -1);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_InPort", rv, format!("port={}", p)));
                        }
                    }
                    if let Some(vid) = forwarding_vlan {
                        let rv = ffi::bcm_field_qualify_OuterVlanId(spec.unit, eid, *vid, 0xfff);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_OuterVlanId", rv, format!("vid={}", vid)));
                        }
                    }
                    if let Some((ip, mask)) = src_ip {
                        let rv = ffi::bcm_field_qualify_SrcIp(spec.unit, eid, u32::from(*ip), u32::from(*mask));
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_SrcIp", rv, ""));
                        }
                    }
                    if let Some((ip, mask)) = dst_ip {
                        let rv = ffi::bcm_field_qualify_DstIp(spec.unit, eid, u32::from(*ip), u32::from(*mask));
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_DstIp", rv, ""));
                        }
                    }
                    if let Some(proto) = ip_proto {
                        let rv = ffi::bcm_field_qualify_IpProtocol(spec.unit, eid, *proto, 0xff);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_IpProtocol", rv, ""));
                        }
                    }
                    qualify_l4_ports(l4_src_port, l4_dst_port)?;
                    if let Some((data, mask)) = icmp_type_code {
                        let rv = ffi::bcm_field_qualify_IcmpTypeCode(spec.unit, eid, *data, *mask);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_IcmpTypeCode", rv, ""));
                        }
                    }
                }
                FieldRule::Ipv6Sec {
                    in_port,
                    forwarding_vlan,
                    cpu_dest_only,
                    src_ip6,
                    dst_ip6,
                    ip_proto,
                    l4_src_port,
                    l4_dst_port,
                    icmp_type_code,
                    ..
                } => {
                    qualify_ip_type(FieldIpType::Ipv6)?;
                    if *cpu_dest_only {
                        return Err(SdkError::new(
                            "bcm_field_qualify_DstPort",
                            BCM_E_PARAM,
                            "cpu_dest_only not in Ipv6Sec QSET",
                        ));
                    }
                    if let Some(p) = in_port {
                        let rv = ffi::bcm_field_qualify_InPort(spec.unit, eid, p.as_raw(), -1);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_InPort", rv, format!("port={}", p)));
                        }
                    }
                    if let Some(vid) = forwarding_vlan {
                        let rv = ffi::bcm_field_qualify_OuterVlanId(spec.unit, eid, *vid, 0xfff);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_OuterVlanId", rv, format!("vid={}", vid)));
                        }
                    }
                    if let Some((ip, mask)) = src_ip6 {
                        let mut ip_b = ip.octets();
                        let mut mask_b = mask.octets();
                        let rv = ffi::bcm_field_qualify_SrcIp6(spec.unit, eid, ip_b.as_mut_ptr(), mask_b.as_mut_ptr());
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_SrcIp6", rv, ""));
                        }
                    }
                    if let Some((ip, mask)) = dst_ip6 {
                        let mut ip_b = ip.octets();
                        let mut mask_b = mask.octets();
                        let rv = ffi::bcm_field_qualify_DstIp6(spec.unit, eid, ip_b.as_mut_ptr(), mask_b.as_mut_ptr());
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_DstIp6", rv, ""));
                        }
                    }
                    if let Some(proto) = ip_proto {
                        let rv = ffi::bcm_field_qualify_IpProtocol(spec.unit, eid, *proto, 0xff);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_IpProtocol", rv, ""));
                        }
                    }
                    qualify_l4_ports(l4_src_port, l4_dst_port)?;
                    if let Some((data, mask)) = icmp_type_code {
                        let rv = ffi::bcm_field_qualify_IcmpTypeCode(spec.unit, eid, *data, *mask);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_IcmpTypeCode", rv, ""));
                        }
                    }
                }
                FieldRule::ControlPlane {
                    in_port,
                    ip_type,
                    cpu_dest_only,
                    dst_class_l3,
                    my_station_hit,
                    dst_ip,
                    ip_proto,
                    l4_src_port,
                    l4_dst_port,
                    icmp_type_code,
                    ..
                } => {
                    if let Some(it) = ip_type {
                        qualify_ip_type(*it)?;
                    }
                    if *cpu_dest_only {
                        qualify_cpu_dst_port()?;
                    }
                    if let Some((data, mask)) = dst_class_l3 {
                        let rv = ffi::bcm_field_qualify_DstClassL3(spec.unit, eid, *data, *mask);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_DstClassL3", rv, ""));
                        }
                    }
                    if let Some(hit) = my_station_hit {
                        let rv = ffi::bcm_field_qualify_MyStationHit(spec.unit, eid, u8::from(*hit), 1);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_MyStationHit", rv, ""));
                        }
                    }
                    if let Some((ip, mask)) = dst_ip {
                        let rv = ffi::bcm_field_qualify_DstIp(spec.unit, eid, u32::from(*ip), u32::from(*mask));
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_DstIp", rv, ""));
                        }
                    }
                    if let Some(p) = in_port {
                        let rv = ffi::bcm_field_qualify_InPort(spec.unit, eid, p.as_raw(), -1);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_InPort", rv, format!("port={}", p)));
                        }
                    }
                    if let Some(proto) = ip_proto {
                        let rv = ffi::bcm_field_qualify_IpProtocol(spec.unit, eid, *proto, 0xff);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_IpProtocol", rv, ""));
                        }
                    }
                    qualify_l4_ports(l4_src_port, l4_dst_port)?;
                    if let Some((data, mask)) = icmp_type_code {
                        let rv = ffi::bcm_field_qualify_IcmpTypeCode(spec.unit, eid, *data, *mask);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_IcmpTypeCode", rv, ""));
                        }
                    }
                }
                FieldRule::L2Ebtables {
                    in_port,
                    ip_type,
                    cpu_dest_only,
                    my_station_hit,
                    ether_type,
                    dst_mac,
                    ..
                } => {
                    if let Some(it) = ip_type {
                        qualify_ip_type(*it)?;
                    }
                    if *cpu_dest_only {
                        qualify_cpu_dst_port()?;
                    }
                    if let Some(hit) = my_station_hit {
                        let rv = ffi::bcm_field_qualify_MyStationHit(spec.unit, eid, u8::from(*hit), 1);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_MyStationHit", rv, ""));
                        }
                    }
                    if let Some(p) = in_port {
                        let rv = ffi::bcm_field_qualify_InPort(spec.unit, eid, p.as_raw(), -1);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_InPort", rv, format!("port={}", p)));
                        }
                    }
                    if let Some(etype) = ether_type {
                        let rv = ffi::bcm_field_qualify_EtherType(spec.unit, eid, *etype, 0xffff);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_EtherType", rv, ""));
                        }
                    }
                    if let Some((mac, mask)) = dst_mac {
                        let mut m = *mac;
                        let mut mk = *mask;
                        let rv = ffi::bcm_field_qualify_DstMac(spec.unit, eid, m.as_mut_ptr(), mk.as_mut_ptr());
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_DstMac", rv, ""));
                        }
                    }
                }
                FieldRule::EgressCpuCopp { cpu_queue, .. } => {
                    let rv = ffi::bcm_field_qualify_OutPort(spec.unit, eid, 0, 0xff);
                    if rv < 0 {
                        return Err(SdkError::new("bcm_field_qualify_OutPort", rv, "cpu_port=0"));
                    }
                    if let Some(q) = cpu_queue {
                        let rv = ffi::bcm_field_qualify_CpuQueue(spec.unit, eid, *q, 0x3f);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_qualify_CpuQueue", rv, format!("cos={}", q)));
                        }
                    }
                }
            }

            let is_egress = gid == FieldGroupId::EgressCpuCopp;
            let mut is_policed = false;
            match spec.rule.action() {
                FieldActionKind::Drop => {
                    let rv = ffi::bcm_field_action_add(spec.unit, eid, ffi::bcm_field_action_e_bcmFieldActionDrop, 0, 0);
                    if rv < 0 {
                        return Err(SdkError::new("bcm_field_action_add", rv, "Drop"));
                    }
                    let rv = ffi::bcm_field_action_add(
                        spec.unit,
                        eid,
                        ffi::bcm_field_action_e_bcmFieldActionSwitchToCpuCancel,
                        0,
                        0,
                    );
                    if rv < 0 {
                        return Err(SdkError::new("bcm_field_action_add", rv, "SwitchToCpuCancel"));
                    }
                    let rv = ffi::bcm_field_action_add(
                        spec.unit,
                        eid,
                        ffi::bcm_field_action_e_bcmFieldActionCopyToCpuCancel,
                        0,
                        0,
                    );
                    if rv < 0 {
                        return Err(SdkError::new("bcm_field_action_add", rv, "CopyToCpuCancel"));
                    }
                }
                FieldActionKind::CopyToCpu => {
                    let rv = ffi::bcm_field_action_add(spec.unit, eid, ffi::bcm_field_action_e_bcmFieldActionCopyToCpu, 0, 0);
                    if rv < 0 {
                        return Err(SdkError::new("bcm_field_action_add", rv, "CopyToCpu"));
                    }
                }
                FieldActionKind::SetClass(cls) => {
                    let rv = ffi::bcm_field_action_add(spec.unit, eid, ffi::bcm_field_action_e_bcmFieldActionPrioIntNew, *cls, 0);
                    if rv < 0 {
                        return Err(SdkError::new("bcm_field_action_add", rv, "PrioIntNew"));
                    }
                    let rv = ffi::bcm_field_action_add(spec.unit, eid, ffi::bcm_field_action_e_bcmFieldActionCosQCpuNew, *cls, 0);
                    if rv < 0 {
                        return Err(SdkError::new("bcm_field_action_add", rv, "CosQCpuNew"));
                    }
                }
                FieldActionKind::Police { policer, class_id } => {
                    if !is_egress {
                        let cls = class_id.unwrap_or(0);
                        let rv = ffi::bcm_field_action_add(spec.unit, eid, ffi::bcm_field_action_e_bcmFieldActionPrioIntNew, cls, 0);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_action_add", rv, "PolicePrioInt"));
                        }
                        let rv = ffi::bcm_field_action_add(spec.unit, eid, ffi::bcm_field_action_e_bcmFieldActionCosQCpuNew, cls, 0);
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_action_add", rv, "PoliceCosQ"));
                        }
                    }
                    is_policed = true;
                    let mut pcfg = MaybeUninit::<ffi::bcm_policer_config_t>::zeroed();
                    ffi::bcm_policer_config_t_init(pcfg.as_mut_ptr());
                    let mut pcfg = pcfg.assume_init();
                    pcfg.flags = ffi::BCM_POLICER_MODE_PACKETS | ffi::BCM_POLICER_COLOR_BLIND;
                    pcfg.mode = ffi::bcm_policer_mode_e_bcmPolicerModeCommitted;
                    pcfg.ckbits_sec = policer.rate_pps().get();
                    pcfg.ckbits_burst = policer.burst_pps().get();
                    let mut policer_id: ffi::bcm_policer_t = 0;
                    let rv = ffi::bcm_policer_create(spec.unit, &mut pcfg, &mut policer_id);
                    if rv < 0 {
                        return Err(SdkError::new(
                            "bcm_policer_create",
                            rv,
                            format!("rate={} burst={}", policer.rate_pps(), policer.burst_pps()),
                        ));
                    }
                    created_policer = Some(policer_id);
                    let rv = ffi::bcm_field_entry_policer_attach(spec.unit, eid, 0, policer_id);
                    if rv < 0 {
                        return Err(SdkError::new(
                            "bcm_field_entry_policer_attach",
                            rv,
                            format!("eid={} policer={}", eid, policer_id),
                        ));
                    }
                    policer_attached = true;
                    let rv = ffi::bcm_field_action_add(
                        spec.unit,
                        eid,
                        ffi::bcm_field_action_e_bcmFieldActionRpDrop,
                        0,
                        0,
                    );
                    if rv < 0 {
                        return Err(SdkError::new("bcm_field_action_add", rv, "RpDrop"));
                    }
                    if !is_egress {
                        let rv = ffi::bcm_field_action_add(
                            spec.unit,
                            eid,
                            ffi::bcm_field_action_e_bcmFieldActionRpSwitchToCpuCancel,
                            0,
                            0,
                        );
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_action_add", rv, "RpSwitchToCpuCancel"));
                        }
                        let rv = ffi::bcm_field_action_add(
                            spec.unit,
                            eid,
                            ffi::bcm_field_action_e_bcmFieldActionRpCopyToCpuCancel,
                            0,
                            0,
                        );
                        if rv < 0 {
                            return Err(SdkError::new("bcm_field_action_add", rv, "RpCopyToCpuCancel"));
                        }
                    }
                }
                FieldActionKind::Accept => {}
            }

            let mut stat_id: c_int = 0;
            let mut policed_stats = [
                ffi::bcm_field_stat_e_bcmFieldStatGreenBytes,
                ffi::bcm_field_stat_e_bcmFieldStatGreenPackets,
                ffi::bcm_field_stat_e_bcmFieldStatNotGreenBytes,
                ffi::bcm_field_stat_e_bcmFieldStatNotGreenPackets,
            ];
            let mut unpoliced_stats = [
                ffi::bcm_field_stat_e_bcmFieldStatBytes,
                ffi::bcm_field_stat_e_bcmFieldStatPackets,
            ];
            let stat_slice: &mut [ffi::bcm_field_stat_t] = if is_policed {
                &mut policed_stats
            } else {
                &mut unpoliced_stats
            };
            let rv = ffi::bcm_field_stat_create(
                spec.unit,
                gid.as_raw(),
                stat_slice.len() as c_int,
                stat_slice.as_mut_ptr(),
                &mut stat_id,
            );
            if rv < 0 {
                return Err(SdkError::new("bcm_field_stat_create", rv, format!("gid={}", gid.as_raw())));
            }
            created_stat = Some(stat_id);
            let rv = ffi::bcm_field_entry_stat_attach(spec.unit, eid, stat_id);
            if rv < 0 {
                return Err(SdkError::new("bcm_field_entry_stat_attach", rv, format!("eid={} stat={}", eid, stat_id)));
            }
            stat_attached = true;

            let rv = ffi::bcm_field_entry_install(spec.unit, eid);
            if rv < 0 {
                return Err(SdkError::new("bcm_field_entry_install", rv, format!("eid={}", eid)));
            }
            self.field_entries_meta.insert(eid, (stat_id, created_policer));
            Ok(eid)
            }
        })();
        match res {
            Ok(eid) => {
                if !used_ranges.is_empty() {
                    self.field_entry_ranges.insert(eid, used_ranges);
                }
                Ok(eid)
            }
            Err(e) => {
                unsafe {
                    if let Some(eid) = created_eid {
                        if stat_attached
                            && let Some(stat_id) = created_stat
                        {
                            let _ = ffi::bcm_field_entry_stat_detach(spec.unit, eid, stat_id);
                        }
                        if let Some(stat_id) = created_stat {
                            let _ = ffi::bcm_field_stat_destroy(spec.unit, stat_id);
                        }
                        if policer_attached {
                            let _ = ffi::bcm_field_entry_policer_detach(spec.unit, eid, 0);
                        }
                        if let Some(policer_id) = created_policer {
                            let _ = ffi::bcm_policer_destroy(spec.unit, policer_id);
                        }
                        let _ = ffi::bcm_field_entry_destroy(spec.unit, eid);
                    } else {
                        if let Some(stat_id) = created_stat {
                            let _ = ffi::bcm_field_stat_destroy(spec.unit, stat_id);
                        }
                        if let Some(policer_id) = created_policer {
                            let _ = ffi::bcm_policer_destroy(spec.unit, policer_id);
                        }
                    }
                }
                self.release_field_ranges(spec.unit, &used_ranges);
                Err(e)
            }
        }
    }

    fn field_entry_destroy(&mut self, unit: i32, eid: i32) -> Result<(), SdkError> {
        unsafe {
            let rv = ffi::bcm_field_entry_remove(unit, eid);
            if rv < 0 && rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new("bcm_field_entry_remove", rv, format!("eid={}", eid)));
            }
            if let Some((stat_id, policer_opt)) = self.field_entries_meta.remove(&eid) {
                let _ = ffi::bcm_field_entry_stat_detach(unit, eid, stat_id);
                let _ = ffi::bcm_field_stat_destroy(unit, stat_id);
                if let Some(policer_id) = policer_opt {
                    let _ = ffi::bcm_field_entry_policer_detach(unit, eid, 0);
                    let _ = ffi::bcm_policer_destroy(unit, policer_id);
                }
            }
            let rv = ffi::bcm_field_entry_destroy(unit, eid);
            if rv < 0 && rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new("bcm_field_entry_destroy", rv, format!("eid={}", eid)));
            }
        }
        if let Some(ranges) = self.field_entry_ranges.remove(&eid) {
            self.release_field_ranges(unit, &ranges);
        }
        Ok(())
    }

    fn field_entry_stat_get(&mut self, unit: i32, eid: i32) -> Result<(u64, u64), SdkError> {
        let Some(&(stat_id, policer_opt)) = self.field_entries_meta.get(&eid) else {
            return Ok((0, 0));
        };
        unsafe {
            if policer_opt.is_some() {
                let mut gp: u64 = 0;
                let mut np: u64 = 0;
                let mut gb: u64 = 0;
                let mut nb: u64 = 0;
                let rv_gp = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatGreenPackets, &mut gp);
                if rv_gp < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_gp, format!("eid={} stat={} green_pkts", eid, stat_id)));
                }
                let rv_np = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatNotGreenPackets, &mut np);
                if rv_np < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_np, format!("eid={} stat={} not_green_pkts", eid, stat_id)));
                }
                let rv_gb = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatGreenBytes, &mut gb);
                if rv_gb < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_gb, format!("eid={} stat={} green_bytes", eid, stat_id)));
                }
                let rv_nb = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatNotGreenBytes, &mut nb);
                if rv_nb < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_nb, format!("eid={} stat={} not_green_bytes", eid, stat_id)));
                }
                Ok((gp.saturating_add(np), gb.saturating_add(nb)))
            } else {
                let mut pkts: u64 = 0;
                let mut bytes: u64 = 0;
                let rv_p = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatPackets, &mut pkts);
                if rv_p < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_p, format!("eid={} stat={} pkts", eid, stat_id)));
                }
                let rv_b = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatBytes, &mut bytes);
                if rv_b < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_b, format!("eid={} stat={} bytes", eid, stat_id)));
                }
                Ok((pkts, bytes))
            }
        }
    }

    fn field_entry_policer_stat_get(&mut self, unit: i32, eid: i32) -> Result<(u64, u64, u64, u64), SdkError> {
        let Some(&(stat_id, policer_opt)) = self.field_entries_meta.get(&eid) else {
            return Ok((0, 0, 0, 0));
        };
        unsafe {
            if policer_opt.is_some() {
                let mut gp: u64 = 0;
                let mut np: u64 = 0;
                let mut gb: u64 = 0;
                let mut nb: u64 = 0;
                let rv_gp = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatGreenPackets, &mut gp);
                if rv_gp < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_gp, format!("eid={} stat={} green_pkts", eid, stat_id)));
                }
                let rv_np = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatNotGreenPackets, &mut np);
                if rv_np < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_np, format!("eid={} stat={} not_green_pkts", eid, stat_id)));
                }
                let rv_gb = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatGreenBytes, &mut gb);
                if rv_gb < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_gb, format!("eid={} stat={} green_bytes", eid, stat_id)));
                }
                let rv_nb = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatNotGreenBytes, &mut nb);
                if rv_nb < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_nb, format!("eid={} stat={} not_green_bytes", eid, stat_id)));
                }
                Ok((gp, np, gb, nb))
            } else {
                let mut pkts: u64 = 0;
                let mut bytes: u64 = 0;
                let rv_p = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatPackets, &mut pkts);
                if rv_p < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_p, format!("eid={} stat={} pkts", eid, stat_id)));
                }
                let rv_b = ffi::bcm_field_stat_get(unit, stat_id, ffi::bcm_field_stat_e_bcmFieldStatBytes, &mut bytes);
                if rv_b < 0 {
                    return Err(SdkError::new("bcm_field_stat_get", rv_b, format!("eid={} stat={} bytes", eid, stat_id)));
                }
                Ok((pkts, 0, bytes, 0))
            }
        }
    }

    fn cpu_cosq_stat_get(&mut self, unit: i32, cosq: i32) -> Result<(u64, u64), SdkError> {
        let mut out_pkts: u64 = 0;
        let rv_out = unsafe {
            ffi::bcm_cosq_stat_get(
                unit,
                CMIC_PORT,
                cosq,
                ffi::bcm_cosq_stat_e_bcmCosqStatOutPackets,
                &mut out_pkts,
            )
        };
        if rv_out == BCM_E_PARAM || rv_out == BCM_E_UNAVAIL {
            return Ok((0, 0));
        }
        if rv_out < 0 {
            return Err(SdkError::new("bcm_cosq_stat_get", rv_out, format!("cosq={} stat=out", cosq)));
        }
        let mut dropped_pkts: u64 = 0;
        let rv_drop = unsafe {
            ffi::bcm_cosq_stat_get(
                unit,
                CMIC_PORT,
                cosq,
                ffi::bcm_cosq_stat_e_bcmCosqStatDroppedPackets,
                &mut dropped_pkts,
            )
        };
        if rv_drop == BCM_E_PARAM || rv_drop == BCM_E_UNAVAIL {
            return Ok((out_pkts, 0));
        }
        if rv_drop < 0 {
            return Err(SdkError::new("bcm_cosq_stat_get", rv_drop, format!("cosq={} stat=drop", cosq)));
        }
        Ok((out_pkts, dropped_pkts))
    }

    fn mirror_init(&mut self, unit: i32) -> Result<(), SdkError> {
        let rv = unsafe { bcm_mirror_init(unit) };
        if rv < 0 {
            return Err(SdkError::new("bcm_mirror_init", rv, format!("unit={}", unit)));
        }
        Ok(())
    }

    fn mirror_session_create(
        &mut self,
        unit: i32,
        src: LogicalPort,
        dst: PortOrCpu,
        rx: bool,
        tx: bool,
    ) -> Result<i32, SdkError> {
        let mut flags: u32 = 0;
        if rx {
            flags |= BCM_MIRROR_PORT_INGRESS;
        }
        if tx {
            flags |= BCM_MIRROR_PORT_EGRESS;
        }
        if flags == 0 {
            return Err(SdkError::new("mirror_session_create", BCM_E_PARAM, "rx or tx must be true"));
        }
        unsafe {
            let mut dst_gport: ffi::bcm_gport_t = 0;
            let rv = ffi::bcm_port_gport_get(unit, dst.as_raw(), &mut dst_gport);
            if rv < 0 {
                return Err(SdkError::new("bcm_port_gport_get", rv, format!("port={:?}", dst)));
            }
            let mut mdest = MaybeUninit::<ffi::bcm_mirror_destination_t>::zeroed();
            ffi::bcm_mirror_destination_t_init(mdest.as_mut_ptr());
            let mut mdest = mdest.assume_init();
            mdest.gport = dst_gport;
            let rv = ffi::bcm_mirror_destination_create(unit, &mut mdest);
            if rv < 0 {
                return Err(SdkError::new("bcm_mirror_destination_create", rv, format!("dst={:?}", dst)));
            }
            let dest_id = mdest.mirror_dest_id;
            let rv = bcm_mirror_port_dest_add(unit, src.as_raw(), flags, dest_id);
            if rv < 0 {
                let _ = bcm_mirror_destination_destroy(unit, dest_id);
                return Err(SdkError::new("bcm_mirror_port_dest_add", rv, format!("src={} flags={:#x} dest={}", src, flags, dest_id)));
            }
            Ok(dest_id)
        }
    }

    fn mirror_session_destroy(
        &mut self,
        unit: i32,
        src: LogicalPort,
        dest_id: i32,
        rx: bool,
        tx: bool,
    ) -> Result<(), SdkError> {
        let mut flags: u32 = 0;
        if rx {
            flags |= BCM_MIRROR_PORT_INGRESS;
        }
        if tx {
            flags |= BCM_MIRROR_PORT_EGRESS;
        }
        unsafe {
            let del_rv = if flags != 0 {
                bcm_mirror_port_dest_delete(unit, src.as_raw(), flags, dest_id)
            } else {
                bcm_mirror_port_dest_delete_all(unit, src.as_raw(), BCM_MIRROR_PORT_INGRESS | BCM_MIRROR_PORT_EGRESS)
            };
            let destroy_rv = bcm_mirror_destination_destroy(unit, dest_id);
            if del_rv < 0 && del_rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new(
                    "bcm_mirror_port_dest_delete",
                    del_rv,
                    format!("src={} dest={}", src, dest_id),
                ));
            }
            if destroy_rv < 0 && destroy_rv != BCM_E_NOT_FOUND {
                return Err(SdkError::new(
                    "bcm_mirror_destination_destroy",
                    destroy_rv,
                    format!("dest={}", dest_id),
                ));
            }
        }
        Ok(())
    }

    fn port_enable_set(&mut self, unit: i32, port: LogicalPort, enable: bool) -> Result<(), SdkError> {
        let rv = unsafe { ffi::bcm_port_enable_set(unit, port.as_raw(), if enable { 1 } else { 0 }) };
        if rv < 0 {
            return Err(SdkError::new("bcm_port_enable_set", rv, format!("port={}", port)));
        }
        self.link_cache_dirty.insert(port);
        Ok(())
    }

    fn stat_get(&mut self, unit: i32, port: LogicalPort, stat_id: u32) -> Result<u64, SdkError> {
        let mut val: u64 = 0;
        let rv = unsafe { ffi::bcm_stat_get(unit, port.as_raw(), stat_id, &mut val) };
        if rv < 0 {
            return Err(SdkError::new("bcm_stat_get", rv, format!("port={}", port)));
        }
        Ok(val)
    }

    fn stat_custom_set(&mut self, unit: i32, port: i32, stat_id: u32, flags: u32) -> Result<bool, SdkError> {
        let rv = unsafe { ffi::bcm_stat_custom_set(unit, port, stat_id, flags) };
        if rv == BCM_E_UNAVAIL {
            return Ok(false);
        }
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_stat_custom_set",
                rv,
                format!("port={} stat={} flags={:#x}", port, stat_id, flags),
            ));
        }
        Ok(true)
    }

    fn stat_custom_delete_all(&mut self, unit: i32, port: i32, stat_id: u32) -> Result<bool, SdkError> {
        let rv = unsafe { bcm_stat_custom_delete_all(unit, port, stat_id) };
        if rv == BCM_E_UNAVAIL || rv == BCM_E_NOT_FOUND {
            return Ok(false);
        }
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_stat_custom_delete_all",
                rv,
                format!("port={} stat={}", port, stat_id),
            ));
        }
        Ok(true)
    }

    fn stat_custom_add(&mut self, unit: i32, port: i32, stat_id: u32, trigger: u32) -> Result<bool, SdkError> {
        let rv = unsafe { bcm_stat_custom_add(unit, port, stat_id, trigger) };
        if rv == BCM_E_PARAM || rv == BCM_E_UNAVAIL {
            return Ok(false);
        }
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_stat_custom_add",
                rv,
                format!("port={} stat={} trigger={}", port, stat_id, trigger),
            ));
        }
        Ok(true)
    }

    fn port_speed_mbps(&mut self, unit: i32, port: LogicalPort) -> Result<u32, SdkError> {
        let mut speed: c_int = 0;
        let rv = unsafe { bcm_port_speed_get(unit, port.as_raw(), &mut speed) };
        if rv < 0 {
            return Err(SdkError::new("bcm_port_speed_get", rv, format!("port={}", port)));
        }
        Ok(speed.max(0) as u32)
    }

    fn port_link_up(&mut self, unit: i32, port: LogicalPort) -> Result<bool, SdkError> {
        let mut status: c_int = 0;
        let rv = unsafe { ffi::bcm_port_link_status_get(unit, port.as_raw(), &mut status) };
        if rv < 0 {
            return Err(SdkError::new("bcm_port_link_status_get", rv, format!("port={}", port)));
        }
        Ok(status != 0)
    }

    fn cached_port_link(&self, port: LogicalPort) -> Option<(bool, u32)> {
        if self.link_cache_dirty.contains(&port) {
            return None;
        }
        match self.link_cache.get(&port)? {
            CachedPortLink::Down => Some((false, 0)),
            CachedPortLink::Up { speed_mbps, .. } => Some((true, *speed_mbps)),
        }
    }

    fn enable_linkscan(&mut self, interval_us: i32, port_map: &[(LogicalPort, String)]) -> Result<(), SdkError> {
        let unit = self.unit;
        if let Ok(mut q) = LINKSCAN_EVENTS.lock() {
            q.clear();
        }
        for (port, _) in port_map {
            self.active_ports.insert(*port);
        }
        let rv = unsafe { bcm_linkscan_register(unit, Some(linkscan_trampoline)) };
        if rv < 0 {
            return Err(SdkError::new("bcm_linkscan_register", rv, format!("unit={}", unit)));
        }
        for (port, ifname) in port_map {
            let mrv = unsafe { bcm_linkscan_mode_set(unit, port.as_raw(), BCM_LINKSCAN_MODE_SW) };
            if mrv < 0 {
                return Err(SdkError::new(
                    "bcm_linkscan_mode_set",
                    mrv,
                    format!("unit={} port={} ifname={}", unit, port, ifname),
                ));
            }
        }
        let rv = unsafe { bcm_linkscan_enable_set(unit, interval_us) };
        if rv < 0 {
            return Err(SdkError::new("bcm_linkscan_enable_set", rv, format!("unit={} us={}", unit, interval_us)));
        }
        Ok(())
    }

    fn l2_age_timer_set(&mut self, unit: i32, age_seconds: i32) -> Result<(), SdkError> {
        let rv = unsafe { bcm_l2_age_timer_set(unit, age_seconds) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_l2_age_timer_set",
                rv,
                format!("unit={} secs={}", unit, age_seconds),
            ));
        }
        eprintln!("INFO: configured L2 hardware age timer={}s", age_seconds);
        Ok(())
    }

    fn drain_linkscan_events(&mut self) -> Vec<(LogicalPort, bool)> {
        let mut drained = Vec::new();
        if let Ok(mut q) = LINKSCAN_EVENTS.lock() {
            drained.extend(q.drain(..));
        }
        drained
    }

    fn port_link_status_apply(
        &mut self,
        unit: i32,
        port: LogicalPort,
        ifname: &str,
        link_up: bool,
    ) -> Result<(), SdkError> {
        let mut an_raw: c_int = 0;
        let an_rv = unsafe { bcm_port_autoneg_get(unit, port.as_raw(), &mut an_raw) };
        let autoneg = an_rv >= 0 && an_raw != 0;
        let mut dup_raw: c_int = 1;
        let dup_rv = unsafe { bcm_port_duplex_get(unit, port.as_raw(), &mut dup_raw) };
        let duplex_full = dup_rv < 0 || dup_raw != 0;
        let next = if link_up {
            let mut speed: c_int = 0;
            let srv = unsafe { bcm_port_speed_get(unit, port.as_raw(), &mut speed) };
            let speed_mbps = if srv >= 0 { speed.max(0) as u32 } else { 0 };
            CachedPortLink::Up {
                speed_mbps,
                autoneg,
                duplex_full,
            }
        } else {
            CachedPortLink::Down
        };
        self.link_cache_dirty.remove(&port);
        if !update_port_link_cache(&mut self.link_cache, port, next) {
            return Ok(());
        }
        match next {
            CachedPortLink::Up {
                speed_mbps,
                autoneg,
                duplex_full,
            } => {
                if let Err(e) = crate::platform::write_knet_link_state(ifname, true) {
                    eprintln!("WARN: write_knet_link_state({}, up): {}", ifname, e);
                }
                if let Err(e) = crate::platform::set_knet_ethtool_link_settings(
                    ifname,
                    speed_mbps,
                    true,
                    autoneg,
                    duplex_full,
                ) {
                    eprintln!("WARN: set_knet_ethtool_link_settings({}, up): {}", ifname, e);
                }
            }
            CachedPortLink::Down => {
                if let Err(e) = crate::platform::write_knet_link_state(ifname, false) {
                    eprintln!("WARN: write_knet_link_state({}, down): {}", ifname, e);
                }
                if let Err(e) = crate::platform::set_knet_ethtool_link_settings(
                    ifname,
                    0,
                    false,
                    autoneg,
                    duplex_full,
                ) {
                    eprintln!("WARN: set_knet_ethtool_link_settings({}, down): {}", ifname, e);
                }
            }
        }
        Ok(())
    }

    fn sync_linkscan_ports(&mut self, unit: i32, port_map: &[(LogicalPort, String)]) -> Result<Vec<LogicalPort>, SdkError> {
        let mut down_ports = Vec::new();
        for (port, ifname) in port_map {
            let mut status: c_int = 0;
            let rv = unsafe { ffi::bcm_port_link_status_get(unit, port.as_raw(), &mut status) };
            if rv >= 0 {
                let link_up = status != 0;
                let cached = self.link_cache.get(port);
                let was_up = matches!(cached, Some(CachedPortLink::Up { .. }));
                if was_up && !link_up {
                    down_ports.push(*port);
                }
                let dirty = self.link_cache_dirty.remove(port);
                if dirty || !link_cache_matches_status(cached, link_up) {
                    self.port_link_status_apply(unit, *port, ifname, link_up)?;
                }
            }
        }
        Ok(down_ports)
    }

    fn stat_sync(&mut self) -> Result<(), SdkError> {
        let unit = self.unit;
        let rv = unsafe { bcm_stat_sync(unit) };
        if rv < 0 {
            return Err(SdkError::new("bcm_stat_sync", rv, format!("unit={}", unit)));
        }
        Ok(())
    }

    fn set_port_sflow(&mut self, port: LogicalPort, ingress_rate: i32) -> Result<(), SdkError> {
        let unit = self.unit;
        let rv = unsafe { bcm_port_sample_rate_set(unit, port.as_raw(), ingress_rate, 0) };
        if rv < 0 {
            return Err(SdkError::new(
                "bcm_port_sample_rate_set",
                rv,
                format!("unit={} port={} rate={}", unit, port, ingress_rate),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct DryRunBackend {
    pub initialized_config: Option<String>,
    pub diag_cmds: Vec<String>,
    pub diag_responses: BTreeMap<String, String>,
    pub rx_started: bool,
    pub switch_controls: BTreeMap<u32, i32>,
    pub vlans: BTreeSet<u16>,
    pub vlan_ports: BTreeMap<u16, (BTreeSet<i32>, BTreeSet<i32>)>,
    pub vlan_controls: BTreeMap<RifVlan, (SeededVrf, RifId)>,
    pub port_stp: BTreeMap<LogicalPort, i32>,
    pub port_untagged_vlan: BTreeMap<LogicalPort, PortPvid>,
    pub port_frame_max: BTreeMap<LogicalPort, i32>,
    pub port_pause: BTreeMap<LogicalPort, (bool, bool)>,
    pub port_autoneg: BTreeMap<LogicalPort, bool>,
    pub port_duplex: BTreeMap<LogicalPort, bool>,
    pub port_phy_controls: BTreeMap<(LogicalPort, u32), u32>,
    pub mock_phy_unavail: BTreeSet<(LogicalPort, u32)>,
    pub mock_phy_err: BTreeMap<(LogicalPort, u32), i32>,
    pub port_untagged_priority: BTreeMap<LogicalPort, i32>,
    pub port_learn: BTreeMap<LogicalPort, u32>,
    pub flood_blocks: BTreeSet<(LogicalPort, LogicalPort, u32)>,
    pub vt_ports: BTreeMap<LogicalPort, VtPortGroupId>,
    pub knet_vlan_xlates: BTreeMap<(String, u16), u16>,
    pub l2_stations: Vec<L2StationSpec>,
    pub l2_station_by_id: BTreeMap<i32, L2StationSpec>,
    pub l2_station_deletes: Vec<i32>,
    pub l2_cache_macs: Vec<UnicastMac>,
    pub l2_cache_indices: BTreeMap<i32, UnicastMac>,
    pub l2_fdb: BTreeMap<(BridgeVid, UnicastMac), LogicalPort>,
    pub vlan_translates: Vec<VlanTranslateSpec>,
    pub l3_intfs: BTreeMap<RifId, L3IntfSpec>,
    pub l3_ingresses: BTreeMap<RifId, L3IngressSpec>,
    pub preallocated_traps: BTreeSet<StaticTrapId>,
    pub l3_egresses: BTreeMap<i32, CreatableEgress>,
    pub l3_egress_destroys: Vec<DynamicEgressId>,
    pub l3_ecmps: BTreeMap<EcmpGroupId, L3EcmpSpec>,
    pub l3_ecmp_destroys: Vec<EcmpGroupId>,
    pub l3_routes: Vec<L3RouteSpec>,
    pub fail_route_adds: bool,
    pub l3_route_deletes: Vec<DeletableRoute>,
    pub l3_hosts: Vec<L3HostSpec>,
    pub l3_host_deletes: Vec<(SeededVrf, IpAddr)>,
    pub knet_netifs: BTreeMap<i32, KnetNetifSpec>,
    pub knet_names: BTreeSet<String>,
    pub knet_filters: BTreeMap<i32, KnetFilterSpec>,
    pub field_groups: BTreeMap<FieldGroupId, FieldGroupSpec>,
    pub field_entries: Vec<FieldEntrySpec>,
    pub field_policers: BTreeMap<i32, PolicerSpec>,
    pub field_stats: BTreeMap<i32, Vec<&'static str>>,
    pub field_ranges: BTreeMap<(bool, u16, u16), u32>,
    pub next_field_eid: i32,
    pub mock_field_entry_stats: BTreeMap<i32, (u64, u64)>,
    pub mock_field_entry_policer_stats: BTreeMap<i32, (u64, u64, u64, u64)>,
    pub mock_cpu_cosq_stats: BTreeMap<i32, (u64, u64)>,
    pub mirror_initialized: bool,
    pub mirror_sessions: BTreeMap<i32, (LogicalPort, PortOrCpu, bool, bool)>,
    pub next_mirror_dest_id: i32,
    pub linkscan_last_up: BTreeMap<LogicalPort, bool>,
    pub l3_route_classes: BTreeMap<(i32, RoutePrefix), u32>,
    pub l3_host_classes: BTreeMap<(i32, IpAddr), u32>,
    pub port_enables: BTreeMap<LogicalPort, bool>,
    pub port_enable_calls: Vec<(LogicalPort, bool)>,
    pub linkscan_interval_us: Option<i32>,
    pub l2_age_timer_secs: Option<i32>,
    pub linkscan_ports: BTreeMap<LogicalPort, String>,
    pub pending_linkscan_events: Vec<(LogicalPort, bool)>,
    pub applied_link_statuses: Vec<(LogicalPort, String, bool)>,
    pub linkscan_sync_count: usize,
    pub stat_sync_count: usize,
    pub port_link_up_calls: usize,
    pub port_speed_mbps_calls: usize,
    pub mock_cached_links: BTreeMap<LogicalPort, (bool, u32)>,
    pub sflow_rates: BTreeMap<LogicalPort, i32>,
    pub sflow_filter_priority: Option<i32>,
    pub sflow_cosq_mapped: Option<i32>,
    pub sflow_rx_registered: bool,
    pub stat_custom_configs: BTreeMap<(i32, u32), u32>,
    pub stat_custom_triggers: BTreeMap<(i32, u32), Vec<u32>>,
    pub mock_stats: BTreeMap<(LogicalPort, u32), u64>,
    pub mock_port_speeds_mbps: BTreeMap<LogicalPort, u32>,
    pub mock_port_link_up: BTreeMap<LogicalPort, bool>,
    pub ops_log: Vec<String>,
}

impl DryRunBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn has_egress_id(&self, id: i32) -> bool {
        self.l3_egresses.contains_key(&id)
            || (id == StaticTrapId::Discard.as_raw() && self.preallocated_traps.contains(&StaticTrapId::Discard))
            || (id == StaticTrapId::Broadcast.as_raw() && self.preallocated_traps.contains(&StaticTrapId::Broadcast))
    }
}

impl DataplaneBackend for DryRunBackend {
    fn init_asic(&mut self, unit: i32, config_file: &str) -> Result<(), SdkError> {
        self.initialized_config = Some(config_file.to_string());
        self.preallocated_traps.insert(StaticTrapId::Discard);
        self.preallocated_traps.insert(StaticTrapId::Broadcast);
        self.ops_log.push(format!("init_asic(unit={}, cfg={})", unit, config_file));
        Ok(())
    }

    fn run_diag_cmd(&mut self, unit: i32, cmd: &str) -> Result<(), SdkError> {
        self.diag_cmds.push(cmd.to_string());
        self.ops_log.push(format!("sh_process_command(unit={}, {})", unit, cmd));
        Ok(())
    }

    fn run_diag_cmd_capture(&mut self, unit: i32, cmd: &str) -> Result<String, SdkError> {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            return Err(SdkError::new("run_diag_cmd_capture", -4, "empty command"));
        }
        if trimmed.len() > 512 {
            return Err(SdkError::new(
                "run_diag_cmd_capture",
                -4,
                "command exceeds 512 bytes",
            ));
        }
        if trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
            return Err(SdkError::new(
                "run_diag_cmd_capture",
                -4,
                "control character in command",
            ));
        }
        self.run_diag_cmd(unit, trimmed)?;
        Ok(self
            .diag_responses
            .get(trimmed)
            .cloned()
            .unwrap_or_else(|| format!("dry-run: {}\n", trimmed)))
    }

    fn rx_start(&mut self, unit: i32) -> Result<(), SdkError> {
        self.rx_started = true;
        self.ops_log.push(format!("rx_start(unit={})", unit));
        Ok(())
    }

    fn switch_control_set(&mut self, _unit: i32, ctrl: u32, arg: i32) -> Result<bool, SdkError> {
        self.switch_controls.insert(ctrl, arg);
        Ok(true)
    }

    fn vlan_create(&mut self, _unit: i32, vid: HwVlan) -> Result<(), SdkError> {
        self.vlans.insert(vid.as_u16());
        Ok(())
    }

    fn vlan_port_add(
        &mut self,
        _unit: i32,
        vid: HwVlan,
        ports: &[PortOrCpu],
        untagged_ports: &[PortOrCpu],
    ) -> Result<(), SdkError> {
        let raw = vid.as_u16();
        self.vlans.insert(raw);
        let entry = self.vlan_ports.entry(raw).or_default();
        for &p in ports {
            entry.0.insert(p.as_raw());
        }
        for &u in untagged_ports {
            entry.1.insert(u.as_raw());
        }
        Ok(())
    }

    fn vlan_port_remove(&mut self, _unit: i32, vid: HwVlan, ports: &[PortOrCpu]) -> Result<(), SdkError> {
        if let Some(entry) = self.vlan_ports.get_mut(&vid.as_u16()) {
            for &p in ports {
                let raw = p.as_raw();
                entry.0.remove(&raw);
                entry.1.remove(&raw);
            }
        }
        Ok(())
    }

    fn vlan_control_vlan_set(
        &mut self,
        _unit: i32,
        vid: RifVlan,
        vrf: SeededVrf,
        ingress_if: RifId,
    ) -> Result<(), SdkError> {
        // Reject two distinct RIFs colliding on the same VLAN, while allowing an
        // existing RIF (same ingress_if) to transition VRF on netlink enslavement.
        if let Some(&prev) = self.vlan_controls.get(&vid)
            && prev.1 != ingress_if
        {
            return Err(SdkError::new(
                "vlan_control_vlan_set",
                -4,
                format!(
                    "VLAN {} VRF/RIF overwrite: ({}, {}) -> ({}, {})",
                    vid.as_u16(),
                    prev.0.as_raw(),
                    prev.1.as_raw(),
                    vrf.as_raw(),
                    ingress_if.as_raw()
                ),
            ));
        }
        self.vlan_controls.insert(vid, (vrf, ingress_if));
        Ok(())
    }

    fn vlan_control_vlan_clear_ingress_if(
        &mut self,
        _unit: i32,
        vid: RifVlan,
    ) -> Result<(), SdkError> {
        self.vlan_controls.remove(&vid);
        self.ops_log.push(format!("vlan_control_vlan_clear_ingress_if(vid={})", vid.as_u16()));
        Ok(())
    }

    fn port_stp_set(&mut self, _unit: i32, port: LogicalPort, state: i32) -> Result<(), SdkError> {
        self.port_stp.insert(port, state);
        Ok(())
    }

    fn port_untagged_vlan_set(&mut self, _unit: i32, port: LogicalPort, pvid: PortPvid) -> Result<(), SdkError> {
        self.port_untagged_vlan.insert(port, pvid);
        Ok(())
    }
    fn port_frame_max_set(&mut self, _unit: i32, port: LogicalPort, size: i32) -> Result<(), SdkError> {
        let clamped = size.clamp(0, HW_FRAME_MAX_BYTES);
        self.port_frame_max.insert(port, clamped);
        self.ops_log.push(format!("port_frame_max_set(port={}, size={})", port, clamped));
        Ok(())
    }

    fn port_pause_set(&mut self, _unit: i32, port: LogicalPort, pause_tx: bool, pause_rx: bool) -> Result<(), SdkError> {
        self.port_pause.insert(port, (pause_tx, pause_rx));
        self.ops_log.push(format!("port_pause_set(port={}, tx={}, rx={})", port, pause_tx, pause_rx));
        Ok(())
    }

    fn port_pause_get(&mut self, _unit: i32, port: LogicalPort) -> Result<(bool, bool), SdkError> {
        Ok(self.port_pause.get(&port).copied().unwrap_or((false, false)))
    }

    fn port_autoneg_set(&mut self, _unit: i32, port: LogicalPort, enable: bool) -> Result<(), SdkError> {
        self.port_autoneg.insert(port, enable);
        self.ops_log.push(format!("port_autoneg_set(port={}, enable={})", port, enable));
        Ok(())
    }

    fn port_autoneg_get(&mut self, _unit: i32, port: LogicalPort) -> Result<bool, SdkError> {
        Ok(self.port_autoneg.get(&port).copied().unwrap_or(false))
    }

    fn port_duplex_set(&mut self, _unit: i32, port: LogicalPort, full: bool) -> Result<(), SdkError> {
        self.port_duplex.insert(port, full);
        self.ops_log.push(format!("port_duplex_set(port={}, full={})", port, full));
        Ok(())
    }

    fn port_duplex_get(&mut self, _unit: i32, port: LogicalPort) -> Result<bool, SdkError> {
        Ok(self.port_duplex.get(&port).copied().unwrap_or(true))
    }

    fn port_phy_control_set(&mut self, _unit: i32, port: LogicalPort, ctrl_type: u32, value: u32) -> Result<(), SdkError> {
        if let Some(&code) = self.mock_phy_err.get(&(port, ctrl_type)) {
            return Err(SdkError::new(
                "bcm_port_phy_control_set",
                code,
                format!("port={} type={} mock error {}", port, ctrl_type, code),
            ));
        }
        if self.mock_phy_unavail.contains(&(port, ctrl_type)) {
            return Err(SdkError::new(
                "bcm_port_phy_control_set",
                BCM_E_UNAVAIL,
                format!("port={} type={} unavailable", port, ctrl_type),
            ));
        }
        self.port_phy_controls.insert((port, ctrl_type), value);
        self.ops_log.push(format!("port_phy_control_set(port={}, type={}, val={})", port, ctrl_type, value));
        Ok(())
    }

    fn port_phy_control_get(&mut self, _unit: i32, port: LogicalPort, ctrl_type: u32) -> Result<u32, SdkError> {
        if let Some(&code) = self.mock_phy_err.get(&(port, ctrl_type)) {
            return Err(SdkError::new(
                "bcm_port_phy_control_get",
                code,
                format!("port={} type={} mock error {}", port, ctrl_type, code),
            ));
        }
        if self.mock_phy_unavail.contains(&(port, ctrl_type)) {
            return Err(SdkError::new(
                "bcm_port_phy_control_get",
                BCM_E_UNAVAIL,
                format!("port={} type={} unavailable", port, ctrl_type),
            ));
        }
        Ok(self.port_phy_controls.get(&(port, ctrl_type)).copied().unwrap_or(0))
    }

    fn port_untagged_priority_set(&mut self, _unit: i32, port: LogicalPort, priority: i32) -> Result<(), SdkError> {
        self.port_untagged_priority.insert(port, priority);
        self.ops_log.push(format!("port_untagged_priority_set(port={}, prio={})", port, priority));
        Ok(())
    }

    fn port_learn_set(&mut self, _unit: i32, port: LogicalPort, flags: u32) -> Result<(), SdkError> {
        self.port_learn.insert(port, flags);
        Ok(())
    }

    fn port_flood_block_set(
        &mut self,
        _unit: i32,
        ing_port: LogicalPort,
        egr_port: LogicalPort,
        flags: u32,
    ) -> Result<(), SdkError> {
        if flags == 0 {
            self.flood_blocks.retain(|&(i, e, _)| !(i == ing_port && e == egr_port));
        } else {
            self.flood_blocks.insert((ing_port, egr_port, flags));
        }
        Ok(())
    }

    fn port_vlan_translate_enable(
        &mut self,
        _unit: i32,
        port: LogicalPort,
        port_group_id: VtPortGroupId,
    ) -> Result<(), SdkError> {
        self.vt_ports.insert(port, port_group_id);
        Ok(())
    }

    fn knet_vlan_xlate_set(&mut self, ifname: &str, mapping: KnetVlanMapping) -> Result<(), SdkError> {
        self.knet_vlan_xlates
            .insert((ifname.to_string(), mapping.internal_vid()), mapping.external_vid());
        self.ops_log.push(format!(
            "knet_vlan_xlate_set(ifname={}, int={}, ext={})",
            ifname,
            mapping.internal_vid(),
            mapping.external_vid()
        ));
        Ok(())
    }

    fn knet_vlan_xlate_del(&mut self, ifname: &str, internal_vid: u16) -> Result<(), SdkError> {
        self.knet_vlan_xlates
            .remove(&(ifname.to_string(), internal_vid));
        self.ops_log.push(format!(
            "knet_vlan_xlate_del(ifname={}, int={})",
            ifname,
            internal_vid
        ));
        Ok(())
    }

    fn l2_station_add(&mut self, spec: &L2StationSpec) -> Result<i32, SdkError> {
        self.l2_stations.push(spec.clone());
        let id = self.l2_stations.len() as i32;
        self.l2_station_by_id.insert(id, spec.clone());
        Ok(id)
    }

    fn l2_station_delete(&mut self, _unit: i32, station_id: i32) -> Result<(), SdkError> {
        self.l2_station_by_id.remove(&station_id);
        self.l2_station_deletes.push(station_id);
        self.ops_log.push(format!("l2_station_delete(id={})", station_id));
        Ok(())
    }

    fn l2_cache_router_mac_add(&mut self, _unit: i32, mac: UnicastMac) -> Result<i32, SdkError> {
        if let Some((&idx, _)) = self.l2_cache_indices.iter().find(|(_, m)| **m == mac) {
            return Ok(idx);
        }
        let idx = self.l2_cache_macs.len() as i32;
        self.l2_cache_macs.push(mac);
        self.l2_cache_indices.insert(idx, mac);
        self.ops_log.push(format!("l2_cache_router_mac_add(mac={}, idx={})", mac, idx));
        Ok(idx)
    }

    fn l2_cache_delete(&mut self, _unit: i32, index: i32) -> Result<(), SdkError> {
        self.l2_cache_indices.remove(&index);
        self.ops_log.push(format!("l2_cache_delete(idx={})", index));
        Ok(())
    }

    fn l2_addr_port_get(
        &mut self,
        _unit: i32,
        mac: UnicastMac,
        vid: BridgeVid,
    ) -> Result<Option<LogicalPort>, SdkError> {
        Ok(self.l2_fdb.get(&(vid, mac)).copied())
    }

    fn l2_addr_delete_by_port(&mut self, _unit: i32, port: LogicalPort) -> Result<(), SdkError> {
        self.l2_fdb.retain(|_, &mut p| p != port);
        self.ops_log.push(format!("l2_addr_delete_by_port(port={})", port));
        Ok(())
    }

    fn l2_addr_delete_by_vlan(&mut self, _unit: i32, vid: HwVlan) -> Result<(), SdkError> {
        if let HwVlan::Bridge(bvid) = vid {
            self.l2_fdb.retain(|&(v, _), _| v != bvid);
        }
        self.ops_log.push(format!("l2_addr_delete_by_vlan(vid={})", vid.as_u16()));
        Ok(())
    }

    fn l2_addr_delete_by_vlan_port(&mut self, _unit: i32, vid: HwVlan, port: LogicalPort) -> Result<(), SdkError> {
        if let HwVlan::Bridge(bvid) = vid {
            self.l2_fdb.retain(|&(v, _), &mut p| !(v == bvid && p == port));
        }
        self.ops_log.push(format!("l2_addr_delete_by_vlan_port(vid={}, port={})", vid.as_u16(), port));
        Ok(())
    }

    fn vlan_translate_add(&mut self, spec: &VlanTranslateSpec) -> Result<(), SdkError> {
        self.vlan_translates.push(spec.clone());
        Ok(())
    }

    fn vlan_translate_delete(
        &mut self,
        unit: i32,
        port: LogicalPort,
        port_group_id: VtPortGroupId,
        outer_vid: ExternalVid,
        internal_vid: SubifInternalVid,
    ) -> Result<(), SdkError> {
        self.vlan_translates.retain(|s| {
            !(s.unit == unit
                && s.logical_port == port
                && s.port_group_id == port_group_id
                && s.outer_vid == outer_vid
                && s.internal_vid == internal_vid)
        });
        self.ops_log.push(format!(
            "vlan_translate_delete(port={}, group={}, outer={}, int={})",
            port,
            port_group_id.as_u32(),
            outer_vid.as_u16(),
            internal_vid.as_u16()
        ));
        Ok(())
    }

    fn l3_intf_create(&mut self, spec: &L3IntfSpec) -> Result<RifId, SdkError> {
        let mut stored = spec.clone();
        stored.mtu = spec.mtu.clamp(0, HW_FRAME_MAX_BYTES);
        self.l3_intfs.insert(spec.intf_id, stored);
        Ok(spec.intf_id)
    }

    fn l3_intf_delete(&mut self, _unit: i32, rif_id: RifId) -> Result<(), SdkError> {
        self.l3_intfs.remove(&rif_id);
        self.vlan_controls.retain(|_, (_, r)| *r != rif_id);
        self.ops_log.push(format!("l3_intf_delete(id={})", rif_id.as_raw()));
        Ok(())
    }

    fn l3_ingress_create(&mut self, spec: &L3IngressSpec) -> Result<RifId, SdkError> {
        let map_mode = self
            .switch_controls
            .get(&ffi::bcm_switch_control_e_bcmSwitchL3IngressInterfaceMapSet)
            .copied()
            .unwrap_or(0);
        if spec.with_id && self.initialized_config.is_some() && map_mode == 0 && spec.ingress_intf_id.as_raw() < 4096 {
            return Err(SdkError::new(
                "l3_ingress_create",
                -4,
                format!(
                    "ingress_intf_id {} < 4096 with bcmSwitchL3IngressInterfaceMapSet=0",
                    spec.ingress_intf_id.as_raw()
                ),
            ));
        }
        self.l3_ingresses.insert(spec.ingress_intf_id, spec.clone());
        Ok(spec.ingress_intf_id)
    }

    fn l3_ingress_destroy(&mut self, _unit: i32, rif_id: RifId) -> Result<(), SdkError> {
        self.l3_ingresses.remove(&rif_id);
        self.vlan_controls.retain(|_, (_, r)| *r != rif_id);
        self.ops_log.push(format!("l3_ingress_destroy(id={})", rif_id.as_raw()));
        Ok(())
    }

    fn l3_egress_create(&mut self, _unit: i32, spec: &CreatableEgress) -> Result<i32, SdkError> {
        let raw_id = spec.raw_id();
        self.l3_egresses.insert(raw_id, spec.clone());
        Ok(raw_id)
    }

    fn l3_egress_destroy(&mut self, _unit: i32, id: DynamicEgressId) -> Result<(), SdkError> {
        self.l3_egresses.remove(&id.as_raw());
        self.l3_egress_destroys.push(id);
        self.ops_log.push(format!("l3_egress_destroy(id={})", id.as_raw()));
        Ok(())
    }

    fn l3_egress_ecmp_create(&mut self, spec: &L3EcmpSpec) -> Result<EcmpGroupId, SdkError> {
        for &path in spec.paths.as_slice() {
            if !self.l3_egresses.contains_key(&path.as_raw()) {
                return Err(SdkError::new(
                    "l3_egress_ecmp_create",
                    -7,
                    format!("missing egress member {}", path.as_raw()),
                ));
            }
        }
        self.l3_ecmps.insert(spec.ecmp_id, spec.clone());
        Ok(spec.ecmp_id)
    }

    fn l3_egress_ecmp_destroy(&mut self, _unit: i32, id: EcmpGroupId) -> Result<(), SdkError> {
        self.l3_ecmps.remove(&id);
        self.l3_ecmp_destroys.push(id);
        self.ops_log.push(format!("l3_egress_ecmp_destroy(id={})", id.as_raw()));
        Ok(())
    }

    fn l3_route_add(&mut self, spec: &L3RouteSpec) -> Result<(), SdkError> {
        if self.fail_route_adds {
            return Err(SdkError::new("l3_route_add", -4, "injected route add failure"));
        }
        match spec.target {
            RouteTarget::Ecmp(ecmp_id) => {
                if !self.l3_ecmps.contains_key(&ecmp_id) {
                    return Err(SdkError::new("l3_route_add", -7, format!("missing ECMP id {}", ecmp_id.as_raw())));
                }
            }
            RouteTarget::Trap(t) => {
                if !self.has_egress_id(t.as_raw()) {
                    return Err(SdkError::new("l3_route_add", -7, format!("missing trap id {}", t.as_raw())));
                }
            }
            RouteTarget::Nexthop(eid) => {
                if !self.l3_egresses.contains_key(&eid.as_raw()) {
                    return Err(SdkError::new("l3_route_add", -7, format!("missing egress id {}", eid.as_raw())));
                }
            }
        }
        // Mirror OpenBCM Tomahawk 1 ALPM Combined Mode (alpm_util_def_check):
        // every VRF (including VRF 0 / BCM_L3_VRF_DEFAULT) must have a /0 root pivot
        // for that IP family before any specific prefix can be inserted.
        if !spec.prefix.is_default() {
            let default_prefix = if spec.prefix.is_v6() {
                RoutePrefix::DefaultV6
            } else {
                RoutePrefix::DefaultV4
            };
            let has_default = self.l3_routes.iter().any(|r| {
                r.unit == spec.unit && r.vrf == spec.vrf && r.prefix == default_prefix
            });
            if !has_default {
                return Err(SdkError::new(
                    "l3_route_add",
                    -4,
                    format!(
                        "ALPM Combined Mode: first route in VRF {} ({}) must be /0 before {:?}",
                        spec.vrf.as_raw(),
                        if spec.prefix.is_v6() { "v6" } else { "v4" },
                        spec.prefix
                    ),
                ));
            }
        }
        self.l3_route_classes
            .insert((spec.vrf.as_raw(), spec.prefix), spec.lookup_class());
        self.l3_routes.push(spec.clone());
        Ok(())
    }

    fn l3_route_delete(&mut self, unit: i32, route: DeletableRoute) -> Result<(), SdkError> {
        let vrf_raw = route.vrf_raw();
        let prefix = route.prefix();
        self.l3_routes
            .retain(|r| !(r.unit == unit && r.vrf.as_raw() == vrf_raw && r.prefix == prefix));
        self.l3_route_deletes.push(route);
        Ok(())
    }

    fn l3_host_add(&mut self, spec: &L3HostSpec) -> Result<(), SdkError> {
        if !self.has_egress_id(spec.target.raw_id()) {
            return Err(SdkError::new("l3_host_add", -7, format!("missing egress id {}", spec.target.raw_id())));
        }
        self.l3_hosts
            .retain(|h| !(h.unit == spec.unit && h.vrf == spec.vrf && h.addr == spec.addr));
        self.l3_host_classes
            .insert((spec.vrf.as_raw(), spec.addr), spec.lookup_class());
        self.l3_hosts.push(spec.clone());
        Ok(())
    }

    fn l3_host_delete(&mut self, unit: i32, vrf: SeededVrf, addr: IpAddr) -> Result<(), SdkError> {
        self.l3_hosts
            .retain(|h| !(h.unit == unit && h.vrf == vrf && h.addr == addr));
        self.l3_host_deletes.push((vrf, addr));
        Ok(())
    }

    fn knet_netif_create(&mut self, spec: &KnetNetifSpec) -> Result<i32, SdkError> {
        if !self.knet_names.insert(spec.name.clone()) {
            return Err(SdkError::new("knet_netif_create", -8, format!("duplicate knet name {}", spec.name)));
        }
        self.knet_netifs.insert(spec.id, spec.clone());
        self.ops_log.push(format!("knet_netif_create(ifname={}, id={})", spec.name, spec.id));
        Ok(spec.id)
    }

    fn knet_filter_create(&mut self, spec: &KnetFilterSpec) -> Result<i32, SdkError> {
        if !self.knet_netifs.contains_key(&spec.dest_netif_id) {
            return Err(SdkError::new(
                "knet_filter_create",
                -7,
                format!("missing knet netif {}", spec.dest_netif_id),
            ));
        }
        self.knet_filters.insert(spec.id, spec.clone());
        Ok(spec.id)
    }

    fn knet_sflow_filter_create(&mut self, _unit: i32, priority: i32) -> Result<i32, SdkError> {
        self.sflow_filter_priority = Some(priority);
        self.sflow_cosq_mapped = Some(SFLOW_RX_COSQ);
        Ok(999)
    }

    fn register_sflow_rx(
        &mut self,
        _unit: i32,
        _sender: mpsc::SyncSender<RawSampledPacket>,
    ) -> Result<(), SdkError> {
        self.sflow_rx_registered = true;
        Ok(())
    }

    fn field_group_create(&mut self, spec: &FieldGroupSpec) -> Result<FieldGroupId, SdkError> {
        self.field_groups.insert(spec.group_id, spec.clone());
        Ok(spec.group_id)
    }

    fn field_entry_create_and_install(&mut self, spec: &FieldEntrySpec) -> Result<i32, SdkError> {
        let gid = spec.rule.group_id();
        if !self.field_groups.contains_key(&gid) {
            return Err(SdkError::new("field_entry_create", -7, format!("missing GID {}", gid.as_raw())));
        }
        let mut record_range = |is_src: bool, m: &Option<L4PortMatch>| {
            if let Some(L4PortMatch::Range { min, max }) = m {
                let next_id = (self.field_ranges.len() as u32) + 1;
                self.field_ranges.entry((is_src, *min, *max)).or_insert(next_id);
            }
        };
        match &spec.rule {
            FieldRule::Ipv4Sec { l4_src_port, l4_dst_port, .. }
            | FieldRule::Ipv6Sec { l4_src_port, l4_dst_port, .. }
            | FieldRule::ControlPlane { l4_src_port, l4_dst_port, .. } => {
                record_range(true, l4_src_port);
                record_range(false, l4_dst_port);
            }
            FieldRule::L2Ebtables { .. } | FieldRule::EgressCpuCopp { .. } => {}
        }
        let is_policed = if let FieldActionKind::Police { policer: p, .. } = spec.rule.action() {
            self.field_policers.insert(spec.entry_id, *p);
            self.ops_log.push(format!(
                "field_entry_policer_attach(eid={}, rate_pps={}, burst_pps={})",
                spec.entry_id,
                p.rate_pps(),
                p.burst_pps()
            ));
            true
        } else {
            false
        };
        let stat_types = if is_policed {
            vec!["GreenBytes", "GreenPackets", "NotGreenBytes", "NotGreenPackets"]
        } else {
            vec!["Bytes", "Packets"]
        };
        let assigned_eid = if spec.entry_id > 0 {
            if spec.entry_id >= self.next_field_eid {
                self.next_field_eid = spec.entry_id + 1;
            }
            spec.entry_id
        } else {
            if self.next_field_eid <= 0 {
                self.next_field_eid = 1000;
            }
            let id = self.next_field_eid;
            self.next_field_eid += 1;
            id
        };
        let mut stored = spec.clone();
        stored.entry_id = assigned_eid;
        if let Some(p) = self.field_policers.remove(&spec.entry_id) {
            self.field_policers.insert(assigned_eid, p);
        }
        self.field_stats.insert(assigned_eid, stat_types);
        self.field_entries.push(stored);
        Ok(assigned_eid)
    }

    fn field_entry_destroy(&mut self, _unit: i32, eid: i32) -> Result<(), SdkError> {
        self.field_entries.retain(|e| e.entry_id != eid);
        self.field_policers.remove(&eid);
        self.field_stats.remove(&eid);
        self.ops_log.push(format!("field_entry_destroy(eid={})", eid));
        Ok(())
    }

    fn field_entry_stat_get(&mut self, _unit: i32, eid: i32) -> Result<(u64, u64), SdkError> {
        Ok(*self.mock_field_entry_stats.get(&eid).unwrap_or(&(0, 0)))
    }

    fn field_entry_policer_stat_get(&mut self, _unit: i32, eid: i32) -> Result<(u64, u64, u64, u64), SdkError> {
        if let Some(&v) = self.mock_field_entry_policer_stats.get(&eid) {
            return Ok(v);
        }
        if let Some(&(p, b)) = self.mock_field_entry_stats.get(&eid) {
            return Ok((p, 0, b, 0));
        }
        Ok((0, 0, 0, 0))
    }

    fn cpu_cosq_stat_get(&mut self, _unit: i32, cosq: i32) -> Result<(u64, u64), SdkError> {
        Ok(*self.mock_cpu_cosq_stats.get(&cosq).unwrap_or(&(0, 0)))
    }

    fn mirror_init(&mut self, _unit: i32) -> Result<(), SdkError> {
        self.mirror_initialized = true;
        self.ops_log.push("mirror_init".to_string());
        Ok(())
    }

    fn mirror_session_create(
        &mut self,
        _unit: i32,
        src: LogicalPort,
        dst: PortOrCpu,
        rx: bool,
        tx: bool,
    ) -> Result<i32, SdkError> {
        if !rx && !tx {
            return Err(SdkError::new("mirror_session_create", BCM_E_PARAM, "rx or tx must be true"));
        }
        if self.next_mirror_dest_id <= 0 {
            self.next_mirror_dest_id = 1;
        }
        let dest_id = self.next_mirror_dest_id;
        self.next_mirror_dest_id += 1;
        self.mirror_sessions.insert(dest_id, (src, dst, rx, tx));
        self.ops_log.push(format!("mirror_session_create(src={}, dst={:?}, rx={}, tx={}, dest={})", src, dst, rx, tx, dest_id));
        Ok(dest_id)
    }

    fn mirror_session_destroy(
        &mut self,
        _unit: i32,
        src: LogicalPort,
        dest_id: i32,
        rx: bool,
        tx: bool,
    ) -> Result<(), SdkError> {
        self.mirror_sessions.remove(&dest_id);
        self.ops_log.push(format!("mirror_session_destroy(src={}, dest={}, rx={}, tx={})", src, dest_id, rx, tx));
        Ok(())
    }

    fn port_enable_set(&mut self, _unit: i32, port: LogicalPort, enable: bool) -> Result<(), SdkError> {
        self.port_enables.insert(port, enable);
        self.port_enable_calls.push((port, enable));
        Ok(())
    }

    fn stat_get(&mut self, _unit: i32, port: LogicalPort, stat_id: u32) -> Result<u64, SdkError> {
        Ok(*self.mock_stats.get(&(port, stat_id)).unwrap_or(&0))
    }

    fn stat_custom_set(&mut self, _unit: i32, port: i32, stat_id: u32, flags: u32) -> Result<bool, SdkError> {
        self.stat_custom_configs.insert((port, stat_id), flags);
        self.ops_log.push(format!("stat_custom_set(port={}, stat={}, flags={:#x})", port, stat_id, flags));
        Ok(true)
    }

    fn stat_custom_delete_all(&mut self, _unit: i32, port: i32, stat_id: u32) -> Result<bool, SdkError> {
        self.stat_custom_triggers.remove(&(port, stat_id));
        self.ops_log.push(format!("stat_custom_delete_all(port={}, stat={})", port, stat_id));
        Ok(true)
    }

    fn stat_custom_add(&mut self, _unit: i32, port: i32, stat_id: u32, trigger: u32) -> Result<bool, SdkError> {
        self.stat_custom_triggers
            .entry((port, stat_id))
            .or_default()
            .push(trigger);
        self.ops_log.push(format!("stat_custom_add(port={}, stat={}, trigger={})", port, stat_id, trigger));
        Ok(true)
    }

    fn port_speed_mbps(&mut self, _unit: i32, port: LogicalPort) -> Result<u32, SdkError> {
        self.port_speed_mbps_calls += 1;
        Ok(*self.mock_port_speeds_mbps.get(&port).unwrap_or(&10_000))
    }

    fn port_link_up(&mut self, _unit: i32, port: LogicalPort) -> Result<bool, SdkError> {
        self.port_link_up_calls += 1;
        Ok(*self.mock_port_link_up.get(&port).unwrap_or(&true))
    }

    fn cached_port_link(&self, port: LogicalPort) -> Option<(bool, u32)> {
        if let Some(&link) = self.mock_cached_links.get(&port) {
            return Some(link);
        }
        // Preserve existing unit tests that mutate mock_port_link_up/mock_port_speeds_mbps
        // directly without re-running sync_linkscan_ports.
        if self.mock_port_link_up.contains_key(&port)
            || self.mock_port_speeds_mbps.contains_key(&port)
        {
            return None;
        }
        let up = *self.linkscan_last_up.get(&port)?;
        let speed = if up {
            *self.mock_port_speeds_mbps.get(&port).unwrap_or(&10_000)
        } else {
            0
        };
        Some((up, speed))
    }

    fn enable_linkscan(&mut self, interval_us: i32, port_map: &[(LogicalPort, String)]) -> Result<(), SdkError> {
        self.linkscan_interval_us = Some(interval_us);
        self.linkscan_ports.clear();
        for (port, ifname) in port_map {
            self.linkscan_ports.insert(*port, ifname.clone());
        }
        self.ops_log.push(format!("enable_linkscan(us={}, ports={})", interval_us, port_map.len()));
        Ok(())
    }

    fn l2_age_timer_set(&mut self, unit: i32, age_seconds: i32) -> Result<(), SdkError> {
        self.l2_age_timer_secs = Some(age_seconds);
        self.ops_log.push(format!("l2_age_timer_set(unit={}, secs={})", unit, age_seconds));
        Ok(())
    }

    fn drain_linkscan_events(&mut self) -> Vec<(LogicalPort, bool)> {
        std::mem::take(&mut self.pending_linkscan_events)
    }

    fn port_link_status_apply(
        &mut self,
        _unit: i32,
        port: LogicalPort,
        ifname: &str,
        link_up: bool,
    ) -> Result<(), SdkError> {
        self.linkscan_last_up.insert(port, link_up);
        self.applied_link_statuses
            .push((port, ifname.to_string(), link_up));
        self.ops_log.push(format!(
            "port_link_status_apply(port={}, ifname={}, up={})",
            port, ifname, link_up
        ));
        Ok(())
    }

    fn sync_linkscan_ports(&mut self, _unit: i32, port_map: &[(LogicalPort, String)]) -> Result<Vec<LogicalPort>, SdkError> {
        self.linkscan_sync_count += 1;
        let mut down_ports = Vec::new();
        for (port, _) in port_map {
            let up = *self.mock_port_link_up.get(port).unwrap_or(&true);
            let was_up = self.linkscan_last_up.insert(*port, up).unwrap_or(false);
            if was_up && !up {
                down_ports.push(*port);
            }
        }
        Ok(down_ports)
    }

    fn stat_sync(&mut self) -> Result<(), SdkError> {
        self.stat_sync_count += 1;
        Ok(())
    }

    fn set_port_sflow(&mut self, port: LogicalPort, ingress_rate: i32) -> Result<(), SdkError> {
        self.sflow_rates.insert(port, ingress_rate);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "openbcm")]
    #[test]
    fn verify_all_sdk_symbols_linked() {
        let syms = BcmBackend::symbol_table();
        assert_eq!(syms.len(), 111);
        for (name, addr) in syms {
            assert_ne!(addr, 0, "SDK symbol {} resolved to 0", name);
        }
    }

    #[test]
    fn soc_knet_vectors_layout() {
        assert_eq!(std::mem::size_of::<kcom_chan_t>(), 32);
        assert_eq!(std::mem::size_of::<soc_knet_vectors_t>(), 48);
        #[cfg(feature = "openbcm")]
        {
            assert_eq!(std::mem::size_of::<ffi::bcm_mirror_destination_t>(), 544);
            assert_eq!(std::mem::align_of::<ffi::bcm_mirror_destination_t>(), 8);
        }
        assert_eq!(BCM_MIRROR_PORT_INGRESS, 0x0000_0002);
        assert_eq!(BCM_MIRROR_PORT_EGRESS, 0x0000_0004);
    }

    #[test]
    fn dry_run_backend_validates_dynamic_invariants() {
        let mut dry = DryRunBackend::new();
        let e1 = DynamicEgressId::try_new(100_004).unwrap();
        let e2 = DynamicEgressId::try_new(100_005).unwrap();
        let ecmp = L3EcmpSpec {
            unit: 0,
            ecmp_id: EcmpGroupId::try_new(200_000).unwrap(),
            with_id: true,
            paths: EcmpPaths::try_new(vec![e1, e2]).unwrap(),
        };
        assert!(dry.l3_egress_ecmp_create(&ecmp).is_err());

        // Mirror TH1 ALPM Combined Mode (alpm_util_def_check): specific route before /0 in VRF 0 fails rv=-4
        dry.l3_egress_create(0, &CreatableEgress::LocalCpuTrap).unwrap();
        dry.l3_egress_create(0, &CreatableEgress::SubnetArpTrap).unwrap();
        let vrf0 = SeededVrf::mint_after_alpm_seed(crate::types::VrfId::Default);
        let fe80 = RoutePrefix::try_new("fe80::".parse().unwrap(), 64).unwrap();
        let err = dry
            .l3_route_add(&L3RouteSpec {
                unit: 0,
                vrf: vrf0,
                prefix: fe80,
                target: RouteTarget::Trap(StaticTrapId::SubnetArp),
            })
            .unwrap_err();
        assert_eq!(err.code, -4);

        // Seeding ::/0 first unblocks fe80::/64
        dry.l3_route_add(&L3RouteSpec {
            unit: 0,
            vrf: vrf0,
            prefix: RoutePrefix::DefaultV6,
            target: RouteTarget::Trap(StaticTrapId::LocalCpu),
        })
        .unwrap();
        dry.l3_route_add(&L3RouteSpec {
            unit: 0,
            vrf: vrf0,
            prefix: fe80,
            target: RouteTarget::Trap(StaticTrapId::SubnetArp),
        })
        .unwrap();
    }

    #[test]
    fn dry_run_backend_bridge_pvid_xlate_and_port_queries() {
        let mut dry = DryRunBackend::new();
        let bridge_vid = BridgeVid::try_new(1121).unwrap();
        dry.knet_vlan_xlate_set("swp31s0", KnetVlanMapping::BridgeUntaggedPvid(bridge_vid))
            .unwrap();
        assert_eq!(
            dry.knet_vlan_xlates.get(&("swp31s0".to_string(), 1121)),
            Some(&0)
        );

        let port = LogicalPort::try_new(1).unwrap();
        assert_eq!(
            dry.stat_get(0, port, ffi::bcm_stat_val_e_snmpIfInOctets).unwrap(),
            0
        );
        assert_eq!(dry.port_speed_mbps(0, port).unwrap(), 10_000);
        assert!(dry.port_link_up(0, port).unwrap());

        dry.mock_port_speeds_mbps.insert(port, 100_000);
        dry.mock_port_link_up.insert(port, false);
        assert_eq!(dry.port_speed_mbps(0, port).unwrap(), 100_000);
        assert!(!dry.port_link_up(0, port).unwrap());
    }

    #[test]
    fn dry_run_backend_records_ifp_policer_attachment() {
        let mut dry = DryRunBackend::new();
        dry.field_group_create(&FieldGroupSpec {
            unit: 0,
            group_id: FieldGroupId::ControlPlane,
            priority: 10,
            name: "copp".to_string(),
        })
        .unwrap();

        let policer = PolicerSpec::new(250, Some(50)).unwrap();
        let eid = dry
            .field_entry_create_and_install(&FieldEntrySpec {
                unit: 0,
                entry_id: 42,
                priority: 100,
                rule: FieldRule::ControlPlane {
                    in_port: None,
                    ip_type: Some(FieldIpType::Ipv4Any),
                    cpu_dest_only: true,
                    dst_class_l3: None,
                    my_station_hit: None,
                    dst_ip: None,
                    ip_proto: Some(1),
                    l4_src_port: None,
                    l4_dst_port: None,
                    icmp_type_code: None,
                    action: FieldActionKind::Police {
                        policer,
                        class_id: Some(3),
                    },
                },
                description: "copp-icmp-police".to_string(),
            })
            .unwrap();
        assert_eq!(eid, 42);
        assert_eq!(dry.field_policers.get(&42), Some(&policer));
        assert_eq!(
            dry.field_stats.get(&42).map(Vec::as_slice),
            Some(["GreenBytes", "GreenPackets", "NotGreenBytes", "NotGreenPackets"].as_slice())
        );
        assert!(dry
            .ops_log
            .iter()
            .any(|s| s == "field_entry_policer_attach(eid=42, rate_pps=250, burst_pps=50)"));
    }

    #[test]
    fn cached_port_link_skips_unchanged_transitions() {
        let mut cache = BTreeMap::new();
        let p = LogicalPort::try_new(5).unwrap();

        assert!(update_port_link_cache(&mut cache, p, CachedPortLink::Down));
        assert!(!update_port_link_cache(&mut cache, p, CachedPortLink::Down));

        assert!(update_port_link_cache(&mut cache, p, CachedPortLink::Up { speed_mbps: 10_000, autoneg: false, duplex_full: true }));
        assert!(!update_port_link_cache(&mut cache, p, CachedPortLink::Up { speed_mbps: 10_000, autoneg: false, duplex_full: true }));

        assert!(update_port_link_cache(&mut cache, p, CachedPortLink::Up { speed_mbps: 100_000, autoneg: false, duplex_full: true }));
        assert!(update_port_link_cache(&mut cache, p, CachedPortLink::Up { speed_mbps: 100_000, autoneg: true, duplex_full: true }));
        assert!(update_port_link_cache(&mut cache, p, CachedPortLink::Down));
    }

    #[test]
    fn link_cache_matches_status_skips_matching_state_only() {
        let up = CachedPortLink::Up {
            speed_mbps: 100_000,
            autoneg: false,
            duplex_full: true,
        };
        let down = CachedPortLink::Down;
        assert!(!link_cache_matches_status(None, true));
        assert!(!link_cache_matches_status(None, false));
        assert!(link_cache_matches_status(Some(&up), true));
        assert!(!link_cache_matches_status(Some(&up), false));
        assert!(!link_cache_matches_status(Some(&down), true));
        assert!(link_cache_matches_status(Some(&down), false));
    }

    #[test]
    fn configure_counter_dma_interval_issues_3s_diag_command() {
        struct MockOps {
            cmds: Vec<String>,
            fail: bool,
        }
        impl SdkInitOps for MockOps {
            fn config_file(&self) -> &str {
                "/etc/lypy-switchd/config.bcm"
            }
            fn system_init(&mut self, _unit: i32) -> Result<(), SdkError> {
                Ok(())
            }
            fn run_diag_cmd(&mut self, _unit: i32, cmd: &str) -> Result<(), SdkError> {
                self.cmds.push(cmd.to_string());
                if self.fail {
                    Err(SdkError::new("sh_process_command", -1, "unavailable"))
                } else {
                    Ok(())
                }
            }
        }
        let mut ops = MockOps {
            cmds: Vec::new(),
            fail: false,
        };
        configure_counter_dma_interval(&mut ops, 0);
        assert_eq!(ops.cmds, vec!["counter Interval=3000000"]);

        let mut failing = MockOps {
            cmds: Vec::new(),
            fail: true,
        };
        configure_counter_dma_interval(&mut failing, 0);
        assert_eq!(failing.cmds, vec!["counter Interval=3000000"]);
    }

    #[test]
    fn sflow_rx_reason_helpers_distinguish_pure_sample_from_dual_reason_control_packets() {
        let mut pbits = [0u32; 4];
        assert!(!rx_reasons_has_sample_source(&pbits));
        assert!(!rx_reasons_has_only_sample_source(&pbits));

        // Pure bcmRxReasonSampleSource (bit 60 -> word 1, bit 28)
        pbits[1] = 1u32 << 28;
        assert!(rx_reasons_has_sample_source(&pbits));
        assert!(rx_reasons_has_only_sample_source(&pbits));

        // Dual-reason control-plane packet (e.g. SampleSource + ARP/L3Slowpath)
        pbits[0] = 1u32 << 3;
        assert!(rx_reasons_has_sample_source(&pbits));
        assert!(!rx_reasons_has_only_sample_source(&pbits));

        // Same-word extra reason bit
        pbits[0] = 0;
        pbits[1] |= 1u32 << 2;
        assert!(rx_reasons_has_sample_source(&pbits));
        assert!(!rx_reasons_has_only_sample_source(&pbits));
    }

    #[test]
    fn sflow_rx_drops_is_cumulative_and_non_resetting() {
        let before = sflow_rx_drops_total();
        SFLOW_RX_DROPS.fetch_add(3, Ordering::Relaxed);
        let after1 = take_sflow_rx_drops();
        let after2 = take_sflow_rx_drops();
        assert_eq!(after1, before.wrapping_add(3));
        assert_eq!(after2, after1);
        assert_eq!(sflow_rx_drops_total(), after1);
    }

    #[test]
    fn diag_tmp_file_uses_0600_mode_and_truncates_over_cap() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = std::env::temp_dir().join(format!("lypy-diag-cap-test-{}.tmp", std::process::id()));
        create_diag_tmp_file_0600(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        std::fs::write(&path, "hello diag\n").unwrap();
        assert_eq!(read_bounded_diag_file(&path, 64).unwrap(), "hello diag\n");

        std::fs::write(&path, vec![b'A'; 100]).unwrap();
        let truncated = read_bounded_diag_file(&path, 32).unwrap();
        assert!(truncated.starts_with(&"A".repeat(32)));
        assert!(truncated.ends_with(DIAG_TRUNCATED_SUFFIX));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mtu_and_frame_max_clamp_to_16383_and_dry_run_supports_new_trait_methods() {
        let mut dry = DryRunBackend::new();
        let lp = LogicalPort::try_new(1).unwrap();
        dry.port_frame_max_set(0, lp, 20_000).unwrap();
        assert_eq!(dry.port_frame_max.get(&lp), Some(&HW_FRAME_MAX_BYTES));

        let vrf0 = SeededVrf::mint_after_alpm_seed(crate::types::VrfId::Default);
        let rif = RifId::try_new(1).unwrap();
        dry.l3_intf_create(&L3IntfSpec {
            unit: 0,
            intf_id: rif,
            vid: RifVlan::UntaggedPort(lp.internal_pvid()),
            vrf: vrf0,
            mac: UnicastMac::try_new([0x02, 0x4c, 0x59, 0x00, 0x00, 0x01]).unwrap(),
            mtu: 65_535,
            with_id: true,
        })
        .unwrap();
        assert_eq!(dry.l3_intfs.get(&rif).unwrap().mtu, HW_FRAME_MAX_BYTES);

        let sid = dry
            .l2_station_add(&L2StationSpec::exact(
                0,
                UnicastMac::try_new([0x02, 0x4c, 0x59, 0x00, 0x00, 0x02]).unwrap(),
                0,
                1,
            ))
            .unwrap();
        dry.l2_station_delete(0, sid).unwrap();
        assert_eq!(dry.l2_station_deletes, vec![sid]);
        assert!(!dry.l2_station_by_id.contains_key(&sid));

        dry.pending_linkscan_events.push((lp, false));
        assert_eq!(dry.drain_linkscan_events(), vec![(lp, false)]);
        assert!(dry.drain_linkscan_events().is_empty());

        dry.port_link_status_apply(0, lp, "swp1", false).unwrap();
        assert_eq!(
            dry.applied_link_statuses,
            vec![(lp, "swp1".to_string(), false)]
        );
        assert_eq!(dry.linkscan_last_up.get(&lp), Some(&false));

        dry.knet_sflow_filter_create(0, 10).unwrap();
        assert_eq!(dry.sflow_cosq_mapped, Some(SFLOW_RX_COSQ));
    }

}

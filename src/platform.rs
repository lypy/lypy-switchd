use std::fs;
#[cfg(target_os = "linux")]
use std::os::raw::c_void;
use std::os::raw::{c_int, c_ulong};
use std::path::Path;
use std::sync::Mutex;

use crate::boards::{ALL_BOARDS, ChassisHwState, SwitchBoard, detect_board_from_sysfs_at};

const ETHTOOL_SLINKSETTINGS: u32 = 0x0000_004d;
const PORT_FIBRE: u8 = 3;
#[cfg(target_os = "linux")]
const AF_INET: c_int = 2;
#[cfg(target_os = "linux")]
const SOCK_DGRAM: c_int = 2;
#[cfg(target_os = "linux")]
const SIOCETHTOOL: c_ulong = 0x8946;

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
}

pub const DEFAULT_FALLBACK_BASE_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0xda];
pub const RUNTIME_ONIE_EEPROM_PATH: &str = "/run/lypy-switchd/i2c/onie-eeprom";
pub const RUNTIME_QSFP_I2C_DIR: &str = "/run/lypy-switchd/i2c";
pub const ENP0S20_ADDR_PATH: &str = "/sys/class/net/enp0s20/address";
pub const ETH0_ADDR_PATH: &str = "/sys/class/net/eth0/address";
pub const KNET_LINK_PROC_PATH: &str = "/proc/bcm/knet/link";

pub(crate) fn deassert_qsfp_cplds(sysfs_root: &Path, cpld_addrs: &[&str]) -> usize {
    let mut qsfp_cplds_deasserted = 0usize;
    for addr in cpld_addrs {
        let dev_dir = sysfs_root.join(format!("bus/i2c/devices/{}", addr));
        if dev_dir.exists() {
            let mut search_dirs = vec![dev_dir.clone()];
            let sub = dev_dir.join("cpld-qsfp28");
            if sub.is_dir() {
                search_dirs.push(sub);
            }
            let mut i = 0;
            while i < search_dirs.len() {
                if let Ok(entries) = fs::read_dir(&search_dirs[i]) {
                    for ent in entries.flatten() {
                        let name = ent.file_name();
                        let s = name.to_string_lossy();
                        if s.starts_with("port-") && ent.path().is_dir() {
                            search_dirs.push(ent.path());
                        }
                    }
                }
                i += 1;
            }
            for d in &search_dirs {
                for attr in ["qsfp_reset", "reset"] {
                    let p = d.join(attr);
                    if p.exists() {
                        let _ = fs::write(&p, b"1\n");
                    }
                }
                for attr in ["qsfp_lpmode", "lpmode", "lp_mode"] {
                    let p = d.join(attr);
                    if p.exists() {
                        let _ = fs::write(&p, b"0\n");
                    }
                }
            }
            qsfp_cplds_deasserted += 1;
        }
    }
    qsfp_cplds_deasserted
}

fn sd_notify_ready_to(sock_path: &str) {
    if sock_path.is_empty() {
        return;
    }
    let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    if let Some(abstract_name) = sock_path.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes()) {
                let _ = sock.send_to_addr(b"READY=1", &addr);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = abstract_name;
        }
    } else {
        let _ = sock.send_to(b"READY=1", sock_path);
    }
}

pub fn sd_notify_ready() {
    let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    sd_notify_ready_to(&sock_path);
}

#[derive(Debug, Clone, PartialEq)]
pub struct QsfpDomReadings {
    pub temp_c: f32,
    pub voltage_v: f32,
    pub rx_power_uw: [f32; 4],
    pub tx_bias_ma: [f32; 4],
    pub tx_power_uw: [f32; 4],
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QsfpChannelFlags {
    pub high_alarm: bool,
    pub low_alarm: bool,
    pub high_warn: bool,
    pub low_warn: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QsfpDomFlags {
    pub rx_los: [bool; 4],
    pub tx_los: [bool; 4],
    pub tx_fault: [bool; 4],
    pub temp: QsfpChannelFlags,
    pub voltage: QsfpChannelFlags,
    pub rx_power: [QsfpChannelFlags; 4],
    pub tx_bias: [QsfpChannelFlags; 4],
    pub tx_power: [QsfpChannelFlags; 4],
}

#[derive(Debug, Clone, PartialEq)]
pub struct QsfpEepromSummary {
    pub cage: u8,
    pub identifier: u8,
    pub connector: u8,
    pub device_tech: u8,
    pub diag_monitoring_type: u8,
    pub vendor_name: String,
    pub part_number: String,
    pub is_qsfp28: bool,
    pub dom: Option<QsfpDomReadings>,
    pub dom_flags: QsfpDomFlags,
}

impl QsfpEepromSummary {
    pub fn is_copper_cable(&self) -> bool {
        matches!(self.connector, 0x21..=0x23) || (self.device_tech & 0xf0) >= 0xa0
    }

    pub fn connector_label(&self) -> &'static str {
        match self.connector {
            0x07 => "LC",
            0x0c => "MPO Parallel Optic",
            0x0d => "MPO 2x16",
            0x21 => "Copper pigtail",
            0x22 => "RJ45",
            0x23 => "No separable connector",
            _ => "Unknown",
        }
    }

    pub fn transmitter_tech_label(&self) -> &'static str {
        match self.device_tech & 0xf0 {
            0x00 => "850 nm VCSEL",
            0x10 => "1310 nm VCSEL",
            0x20 => "1550 nm VCSEL",
            0x30 => "1310 nm FP",
            0x40 => "1310 nm DFB",
            0x50 => "1550 nm DFB",
            0x60 => "1310 nm EML",
            0x70 => "1550 nm EML",
            0x80 => "Other / Undefined",
            0x90 => "1490 nm DFB",
            0xa0 => "Copper cable unequalized",
            0xb0 => "Copper cable passive equalized",
            0xc0 => "Copper cable, near and far end limiting active equalizers",
            0xd0 => "Copper cable, far end limiting active equalizers",
            0xe0 => "Copper cable, near end limiting active equalizers",
            0xf0 => "Copper cable, linear active equalizers",
            _ => "Unknown",
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthtoolLinkSettings {
    pub cmd: u32,
    pub speed: u32,
    pub duplex: u8,
    pub port: u8,
    pub phy_address: u8,
    pub autoneg: u8,
    pub mdio_support: u8,
    pub eth_tp_mdix: u8,
    pub eth_tp_mdix_ctrl: u8,
    pub link_mode_masks_nwords: i8,
    pub transceiver: u8,
    pub master_slave_cfg: u8,
    pub master_slave_state: u8,
    pub rate_matching: u8,
    pub reserved: [u32; 7],
    pub link_mode_masks: [u32; 9],
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformStatus {
    pub gpio_chips_found: usize,
    pub qsfp_power_asserted: bool,
    pub qsfp_cplds_deasserted: usize,
    pub fan_pwm_pct: u8,
    pub max_temp_mc: i32,
    pub watchdog_kicked: bool,
}

pub fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    let trimmed = s.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return None;
        }
        mac[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_onie_tlv_base_mac(bytes: &[u8]) -> Option<[u8; 6]> {
    if bytes.len() < 11 || &bytes[0..8] != b"TlvInfo\0" || bytes[8] != 1 {
        return None;
    }
    let total_len = u16::from_be_bytes([bytes[9], bytes[10]]) as usize;
    let end = 11usize.checked_add(total_len)?;
    if end > bytes.len() {
        return None;
    }
    let mut pos = 11usize;
    while pos + 2 <= end {
        let tlv_type = bytes[pos];
        let tlv_len = bytes[pos + 1] as usize;
        pos += 2;
        if pos + tlv_len > end {
            return None;
        }
        if tlv_type == 0x24 && tlv_len == 6 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&bytes[pos..pos + 6]);
            return Some(mac);
        }
        if tlv_type == 0xfe {
            break;
        }
        pos += tlv_len;
    }
    None
}

pub fn discover_base_mac_from_sysfs_with_runtime(
    sysfs_root: &Path,
    runtime_onie_path: Option<&Path>,
    override_mac: Option<[u8; 6]>,
) -> [u8; 6] {
    if let Some(mac) = override_mac {
        return mac;
    }
    if let Some(rt_path) = runtime_onie_path {
        if rt_path.exists() {
            if let Ok(bytes) = fs::read(rt_path) {
                if let Some(mac) = parse_onie_tlv_base_mac(&bytes) {
                    return mac;
                }
            }
        }
    }
    let detected = detect_board_from_sysfs_at(sysfs_root);
    let mut eeprom_paths = Vec::new();
    for board in std::iter::once(detected).chain(
        ALL_BOARDS
            .iter()
            .copied()
            .filter(|b| b.id() != detected.id()),
    ) {
        for raw_path in board.onie_eeprom_paths() {
            let rel = raw_path.strip_prefix("/sys/").unwrap_or(raw_path);
            let eeprom_path = sysfs_root.join(rel);
            if let Ok(bytes) = fs::read(&eeprom_path) {
                if let Some(mac) = parse_onie_tlv_base_mac(&bytes) {
                    return mac;
                }
            }
            eeprom_paths.push(eeprom_path);
        }
    }
    let net_paths = [
        sysfs_root.join("class/net/enp0s20/address"),
        sysfs_root.join("class/net/eth0/address"),
    ];
    for net_path in &net_paths {
        if let Ok(s) = fs::read_to_string(net_path) {
            if let Some(mac) = parse_mac_str(&s) {
                return mac;
            }
        }
    }
    let eeprom_list: Vec<String> = eeprom_paths
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    eprintln!(
        "WARN: could not discover base MAC from [{}], {}, or {}; using fallback {}",
        eeprom_list.join(", "),
        net_paths[0].display(),
        net_paths[1].display(),
        format_mac(&DEFAULT_FALLBACK_BASE_MAC)
    );
    DEFAULT_FALLBACK_BASE_MAC
}

pub fn discover_base_mac_from_sysfs(sysfs_root: &Path, override_mac: Option<[u8; 6]>) -> [u8; 6] {
    let runtime_onie = (sysfs_root == Path::new("/sys"))
        .then_some(Path::new(RUNTIME_ONIE_EEPROM_PATH));
    discover_base_mac_from_sysfs_with_runtime(sysfs_root, runtime_onie, override_mac)
}

pub fn discover_base_mac(override_mac: Option<[u8; 6]>) -> [u8; 6] {
    discover_base_mac_from_sysfs(Path::new("/sys"), override_mac)
}

pub fn parse_port_cage_and_subport(ifname: &str) -> Option<(u8, u8)> {
    if ifname.contains('.') {
        return None;
    }
    let rest = ["swp", "eno", "ens", "eth", "p"]
        .into_iter()
        .find_map(|prefix| ifname.strip_prefix(prefix))?;
    let (cage, subport) = if let Some((cage_s, sub_s)) = rest.split_once('s') {
        (cage_s.parse::<u8>().ok()?, sub_s.parse::<u8>().ok()?)
    } else {
        (rest.parse::<u8>().ok()?, 0u8)
    };
    if !(1..=32).contains(&cage) || subport > 3 {
        return None;
    }
    Some((cage, subport))
}

pub fn derive_port_mac(base: [u8; 6], ifname: &str) -> Option<[u8; 6]> {
    let (cage, subport) = parse_port_cage_and_subport(ifname)?;
    let offset = ((cage as u64) - 1) * 4 + (subport as u64) + 1;
    let base_u64 = ((base[0] as u64) << 40)
        | ((base[1] as u64) << 32)
        | ((base[2] as u64) << 24)
        | ((base[3] as u64) << 16)
        | ((base[4] as u64) << 8)
        | (base[5] as u64);
    let val = base_u64.wrapping_add(offset) & 0x0000_ffff_ffff_ffff;
    Some([
        ((val >> 40) & 0xff) as u8,
        ((val >> 32) & 0xff) as u8,
        ((val >> 24) & 0xff) as u8,
        ((val >> 16) & 0xff) as u8,
        ((val >> 8) & 0xff) as u8,
        (val & 0xff) as u8,
    ])
}

pub fn parse_hsflowd_sampling(contents: &str) -> u32 {
    for raw_line in contents.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "sampling" {
                let val_str = v.trim().trim_end_matches(';').trim();
                if let Ok(n) = val_str.parse::<u32>() {
                    return n;
                }
            }
        }
    }
    1000
}

pub fn write_knet_link_state(ifname: &str, link_up: bool) -> std::io::Result<()> {
    write_knet_link_state_to(Path::new(KNET_LINK_PROC_PATH), ifname, link_up)
}

pub fn write_knet_link_state_to(path: &Path, ifname: &str, link_up: bool) -> std::io::Result<()> {
    let state = if link_up { "up" } else { "down" };
    fs::write(path, format!("{}={}\n", ifname, state))
}

pub fn build_ethtool_link_settings(
    speed_mbps: u32,
    link_up: bool,
    autoneg: bool,
    duplex_full: bool,
) -> EthtoolLinkSettings {
    EthtoolLinkSettings {
        cmd: ETHTOOL_SLINKSETTINGS,
        speed: if link_up { speed_mbps } else { 0 },
        duplex: if link_up { if duplex_full { 1 } else { 0 } } else { 0xff },
        port: PORT_FIBRE,
        phy_address: 0,
        autoneg: u8::from(autoneg),
        mdio_support: 0,
        eth_tp_mdix: 0,
        eth_tp_mdix_ctrl: 0,
        link_mode_masks_nwords: 3,
        transceiver: 0,
        master_slave_cfg: 0,
        master_slave_state: 0,
        rate_matching: 0,
        reserved: [0; 7],
        link_mode_masks: [0; 9],
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct IfReq {
    ifr_name: [u8; 16],
    ifr_data: *mut c_void,
    _pad: [u8; 16],
}

#[cfg(target_os = "linux")]
pub fn set_knet_ethtool_link_settings(
    ifname: &str,
    speed_mbps: u32,
    link_up: bool,
    autoneg: bool,
    duplex_full: bool,
) -> Result<(), String> {
    if ifname.is_empty() || ifname.len() >= 16 || ifname.as_bytes().contains(&0) {
        return Err(format!("invalid interface name: {:?}", ifname));
    }
    let mut settings = build_ethtool_link_settings(speed_mbps, link_up, autoneg, duplex_full);
    let mut ifr = IfReq {
        ifr_name: [0u8; 16],
        ifr_data: (&mut settings as *mut EthtoolLinkSettings).cast::<c_void>(),
        _pad: [0u8; 16],
    };
    ifr.ifr_name[..ifname.len()].copy_from_slice(ifname.as_bytes());
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(format!(
            "socket(AF_INET, SOCK_DGRAM) for {}: {}",
            ifname,
            std::io::Error::last_os_error()
        ));
    }
    let rc = unsafe { ioctl(fd, SIOCETHTOOL, &mut ifr as *mut IfReq) };
    let err = if rc < 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        close(fd);
    }
    if let Some(e) = err {
        return Err(format!(
            "ioctl SIOCETHTOOL ETHTOOL_SLINKSETTINGS on {} (speed={}, up={}): {}",
            ifname, speed_mbps, link_up, e
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_knet_ethtool_link_settings(
    ifname: &str,
    speed_mbps: u32,
    link_up: bool,
    autoneg: bool,
    duplex_full: bool,
) -> Result<(), String> {
    if ifname.is_empty() || ifname.len() >= 16 || ifname.as_bytes().contains(&0) {
        return Err(format!("invalid interface name: {:?}", ifname));
    }
    let _settings = build_ethtool_link_settings(speed_mbps, link_up, autoneg, duplex_full);
    Ok(())
}

pub fn compute_fan_pwm_pct(max_temp_mc: i32) -> u8 {
    // Direct-attached PWM thermal fan curve:
    // <= 35 C -> 35% PWM, 35..=70 C linear ramp 35%..100%, >= 70 C -> 100%
    let temp_c = max_temp_mc / 1000;
    if temp_c <= 35 {
        35
    } else if temp_c >= 70 {
        100
    } else {
        let pct = 35 + ((temp_c - 35) * 65) / 35;
        pct.clamp(35, 100) as u8
    }
}

fn decode_channel_nibble(nibble: u8) -> QsfpChannelFlags {
    QsfpChannelFlags {
        high_alarm: (nibble & 0x08) != 0,
        low_alarm: (nibble & 0x04) != 0,
        high_warn: (nibble & 0x02) != 0,
        low_warn: (nibble & 0x01) != 0,
    }
}

fn decode_channel_pair(b0: u8, b1: u8) -> [QsfpChannelFlags; 4] {
    [
        decode_channel_nibble(b0 >> 4),
        decode_channel_nibble(b0 & 0x0f),
        decode_channel_nibble(b1 >> 4),
        decode_channel_nibble(b1 & 0x0f),
    ]
}

pub fn parse_sff8436_eeprom(cage: u8, bytes: &[u8]) -> Option<QsfpEepromSummary> {
    if bytes.len() < 185 {
        return None;
    }
    let identifier = bytes[0];
    let connector = bytes[130];
    let device_tech = bytes[147];
    let diag_monitoring_type = if bytes.len() > 220 { bytes[220] } else { 0 };
    let is_qsfp28 = identifier == 0x11;
    let vendor_name = String::from_utf8_lossy(&bytes[148..164])
        .trim_matches(|c: char| c == (0 as char) || c.is_ascii_whitespace())
        .to_string();
    let part_number = String::from_utf8_lossy(&bytes[168..184])
        .trim_matches(|c: char| c == (0 as char) || c.is_ascii_whitespace())
        .to_string();
    let dom_flags = QsfpDomFlags {
        rx_los: [
            (bytes[3] & 0x01) != 0,
            (bytes[3] & 0x02) != 0,
            (bytes[3] & 0x04) != 0,
            (bytes[3] & 0x08) != 0,
        ],
        tx_los: [
            (bytes[3] & 0x10) != 0,
            (bytes[3] & 0x20) != 0,
            (bytes[3] & 0x40) != 0,
            (bytes[3] & 0x80) != 0,
        ],
        tx_fault: [
            (bytes[4] & 0x01) != 0,
            (bytes[4] & 0x02) != 0,
            (bytes[4] & 0x04) != 0,
            (bytes[4] & 0x08) != 0,
        ],
        temp: decode_channel_nibble(bytes[6] >> 4),
        voltage: decode_channel_nibble(bytes[7] >> 4),
        rx_power: decode_channel_pair(bytes[9], bytes[10]),
        tx_bias: decode_channel_pair(bytes[11], bytes[12]),
        tx_power: decode_channel_pair(bytes[13], bytes[14]),
    };
    let dom = if bytes[22..58].iter().any(|&b| b != 0) {
        let temp_c = i16::from_be_bytes([bytes[22], bytes[23]]) as f32 / 256.0;
        let voltage_v = u16::from_be_bytes([bytes[26], bytes[27]]) as f32 * 0.0001;
        let mut rx_power_uw = [0.0f32; 4];
        let mut tx_bias_ma = [0.0f32; 4];
        let mut tx_power_uw = [0.0f32; 4];
        for ch in 0..4 {
            rx_power_uw[ch] =
                u16::from_be_bytes([bytes[34 + ch * 2], bytes[35 + ch * 2]]) as f32 * 0.1;
            tx_bias_ma[ch] =
                u16::from_be_bytes([bytes[42 + ch * 2], bytes[43 + ch * 2]]) as f32 * 0.002;
            tx_power_uw[ch] =
                u16::from_be_bytes([bytes[50 + ch * 2], bytes[51 + ch * 2]]) as f32 * 0.1;
        }
        Some(QsfpDomReadings {
            temp_c,
            voltage_v,
            rx_power_uw,
            tx_bias_ma,
            tx_power_uw,
        })
    } else {
        None
    };
    Some(QsfpEepromSummary {
        cage,
        identifier,
        connector,
        device_tech,
        diag_monitoring_type,
        vendor_name,
        part_number,
        is_qsfp28,
        dom,
        dom_flags,
    })
}

pub struct PlatformManager {
    state: Mutex<ChassisHwState>,
    board: &'static dyn SwitchBoard,
}

pub struct ArmedWatchdog<'a> {
    platform: &'a PlatformManager,
    armed: bool,
}

impl<'a> ArmedWatchdog<'a> {
    pub fn kick(&self) -> Result<bool, String> {
        self.platform.poll_hw()?;
        Ok(self.platform.status().watchdog_kicked)
    }

    pub fn disarm(mut self) -> Result<(), String> {
        if self.armed {
            self.armed = false;
            self.platform.disarm_watchdog()?;
        }
        Ok(())
    }
}

impl Drop for ArmedWatchdog<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            if let Err(e) = self.platform.disarm_watchdog() {
                eprintln!("WARN: failed to disarm chassis watchdog on drop: {}", e);
            }
        }
    }
}

impl PlatformManager {
    pub fn new(sysfs_root: impl AsRef<Path>) -> Self {
        let root = sysfs_root.as_ref();
        let board = detect_board_from_sysfs_at(root);
        Self {
            state: Mutex::new(ChassisHwState::new(root)),
            board,
        }
    }

    pub fn new_with_board(
        sysfs_root: impl AsRef<Path>,
        board: &'static dyn SwitchBoard,
    ) -> Self {
        Self {
            state: Mutex::new(ChassisHwState::new(sysfs_root)),
            board,
        }
    }

    pub fn board(&self) -> &'static dyn SwitchBoard {
        self.board
    }

    pub fn status(&self) -> PlatformStatus {
        self.state
            .lock()
            .expect("chassis hw state lock")
            .status
            .clone()
    }

    pub fn arm_watchdog(&self) -> ArmedWatchdog<'_> {
        ArmedWatchdog {
            platform: self,
            armed: true,
        }
    }

    pub fn init_board(&self) -> Result<PlatformStatus, String> {
        let mut st = self.state.lock().expect("chassis hw state lock");
        self.board.init_chassis_hw(&mut st)?;
        Ok(st.status.clone())
    }

    pub fn poll_hw(&self) -> Result<(), String> {
        let mut st = self.state.lock().expect("chassis hw state lock");
        self.board.poll_chassis_hw(&mut st)
    }

    pub fn disarm_watchdog(&self) -> Result<(), String> {
        let mut st = self.state.lock().expect("chassis hw state lock");
        self.board.disarm_chassis_hw(&mut st)
    }

    pub fn read_qsfp_eeproms(&self) -> Vec<QsfpEepromSummary> {
        let sysfs_root = self
            .state
            .lock()
            .expect("chassis hw state lock")
            .sysfs_root
            .clone();
        let runtime_dir = (sysfs_root == Path::new("/sys")
            && Path::new(RUNTIME_QSFP_I2C_DIR).exists())
        .then_some(Path::new(RUNTIME_QSFP_I2C_DIR));
        self.read_qsfp_eeproms_with_runtime_dir(runtime_dir)
    }

    pub fn read_qsfp_eeproms_with_runtime_dir(
        &self,
        runtime_dir: Option<&Path>,
    ) -> Vec<QsfpEepromSummary> {
        let sysfs_root = self
            .state
            .lock()
            .expect("chassis hw state lock")
            .sysfs_root
            .clone();
        let mut out = Vec::new();
        let cage_count = self.board.cages().len() as u8;
        for cage in 1..=cage_count {
            let p = self
                .board
                .qsfp_eeprom_path_at(&sysfs_root, runtime_dir, cage);
            if let Ok(bytes) = fs::read(&p) {
                if let Some(sum) = parse_sff8436_eeprom(cage, &bytes) {
                    out.push(sum);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fan_curve_ramps_monotonically() {
        assert_eq!(compute_fan_pwm_pct(25_000), 35);
        assert_eq!(compute_fan_pwm_pct(35_000), 35);
        assert_eq!(compute_fan_pwm_pct(52_000), 66);
        assert_eq!(compute_fan_pwm_pct(70_000), 100);
        assert_eq!(compute_fan_pwm_pct(85_000), 100);
    }

    #[test]
    fn parses_sff8436_qsfp28_eeprom() {
        let mut eeprom = vec![0u8; 256];
        eeprom[0] = 0x11; // QSFP28
        eeprom[148..154].copy_from_slice(b"FS.COM");
        eeprom[168..180].copy_from_slice(b"QSFP28-100G-");
        let parsed = parse_sff8436_eeprom(4, &eeprom).unwrap();
        assert_eq!(parsed.cage, 4);
        assert!(parsed.is_qsfp28);
        assert_eq!(parsed.vendor_name, "FS.COM");
        assert_eq!(parsed.part_number, "QSFP28-100G-");
    }

    #[test]
    fn parses_onie_tlv_0x24_base_mac() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"TlvInfo\0");
        buf.push(1); // version
        // TLVs: Product Name (0x21, len 3, "QCT") + Base MAC (0x24, len 6) + CRC (0xfe, len 4)
        let mut tlvs = Vec::new();
        tlvs.extend_from_slice(&[0x21, 3, b'I', b'X', b'1']);
        tlvs.extend_from_slice(&[0x24, 6, 0x02, 0x00, 0x00, 0x00, 0x01, 0xda]);
        tlvs.extend_from_slice(&[0xfe, 4, 0xde, 0xad, 0xbe, 0xef]);
        buf.extend_from_slice(&(tlvs.len() as u16).to_be_bytes());
        buf.extend_from_slice(&tlvs);

        assert_eq!(
            parse_onie_tlv_base_mac(&buf),
            Some([0x02, 0x00, 0x00, 0x00, 0x01, 0xda])
        );
        // Corrupt header
        let mut bad = buf.clone();
        bad[8] = 2;
        assert_eq!(parse_onie_tlv_base_mac(&bad), None);
        assert_eq!(parse_onie_tlv_base_mac(b"short"), None);
    }

    #[test]
    fn derives_port_macs_correctly() {
        let base = [0x02, 0x00, 0x00, 0x00, 0x01, 0xda];
        assert_eq!(derive_port_mac(base, "swp1s0"), Some([0x02, 0x00, 0x00, 0x00, 0x01, 0xdb])); // +1
        assert_eq!(derive_port_mac(base, "swp4"), Some([0x02, 0x00, 0x00, 0x00, 0x01, 0xe7]));   // +13
        assert_eq!(derive_port_mac(base, "swp5"), Some([0x02, 0x00, 0x00, 0x00, 0x01, 0xeb]));   // +17
        assert_eq!(derive_port_mac(base, "swp30s0"), Some([0x02, 0x00, 0x00, 0x00, 0x02, 0x4f])); // +117
        assert_eq!(derive_port_mac(base, "swp32"), Some([0x02, 0x00, 0x00, 0x00, 0x02, 0x57]));  // +125
        assert_eq!(derive_port_mac(base, "swp30s1.10"), None);
        assert_eq!(derive_port_mac(base, "br-wan"), None);
        assert_eq!(derive_port_mac(base, "swp0"), None);

        let syn = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x00];
        assert_eq!(derive_port_mac(syn, "swp1s0"), Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]));
        assert_eq!(derive_port_mac(syn, "swp32"), Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x7d]));
    }

    #[test]
    fn parses_hsflowd_sampling_rate() {
        let absent = "sflow {\n  agent = internet\n  collector { ip=2001:db8::3 udpport=6343 }\n}\n";
        assert_eq!(parse_hsflowd_sampling(absent), 1000);

        let explicit = "sflow {\n  sampling = 2048\n  polling = 30\n}\n";
        assert_eq!(parse_hsflowd_sampling(explicit), 2048);

        let compact = "sflow {\n  # sampling = 999\n  sampling=512\n}\n";
        assert_eq!(parse_hsflowd_sampling(compact), 512);

        let disabled = "sflow {\n  sampling = 0\n}\n";
        assert_eq!(parse_hsflowd_sampling(disabled), 0);
    }

    #[test]
    fn writes_knet_link_state_line() {
        let p = std::env::temp_dir().join(format!("lypy-knet-link-test-{}", std::process::id()));
        write_knet_link_state_to(&p, "swp30s1", true).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "swp30s1=up\n");
        write_knet_link_state_to(&p, "swp30s1", false).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "swp30s1=down\n");
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn parses_port_cage_subport_and_derives_mac_across_prefixes() {
        let base = [0x02, 0x00, 0x00, 0x00, 0x01, 0xda];

        // Valid prefixes: swp, p, eth, ens, eno (with and without subport)
        assert_eq!(parse_port_cage_and_subport("swp1s0"), Some((1, 0)));
        assert_eq!(parse_port_cage_and_subport("swp4"), Some((4, 0)));
        assert_eq!(parse_port_cage_and_subport("p1s3"), Some((1, 3)));
        assert_eq!(parse_port_cage_and_subport("p32"), Some((32, 0)));
        assert_eq!(parse_port_cage_and_subport("eth5s2"), Some((5, 2)));
        assert_eq!(parse_port_cage_and_subport("ens12"), Some((12, 0)));
        assert_eq!(parse_port_cage_and_subport("eno32s3"), Some((32, 3)));

        // Identical MAC derivation across all supported prefixes for the same cage/subport
        let expected_c4_s0 = Some([0x02, 0x00, 0x00, 0x00, 0x01, 0xe7]); // +13
        let expected_c30_s2 = Some([0x02, 0x00, 0x00, 0x00, 0x02, 0x51]); // +119
        for prefix in ["swp", "p", "eth", "ens", "eno"] {
            assert_eq!(derive_port_mac(base, &format!("{}4", prefix)), expected_c4_s0);
            assert_eq!(derive_port_mac(base, &format!("{}4s0", prefix)), expected_c4_s0);
            assert_eq!(derive_port_mac(base, &format!("{}30s2", prefix)), expected_c30_s2);
        }

        // Rejections: VLAN subinterfaces, out-of-range cages, out-of-range subports, invalid prefixes
        for bad in [
            "swp30s1.10",
            "p4.10",
            "eth1.10",
            "ens2.10",
            "eno3.10",
            "swp0",
            "p0",
            "eth0",
            "ens0s0",
            "eno0",
            "swp33",
            "p33",
            "eth33s0",
            "swp1s4",
            "p12s4",
            "eno32s4",
            "swp",
            "p",
            "enp0s20",
            "br-wan",
        ] {
            assert_eq!(parse_port_cage_and_subport(bad), None, "expected None for {}", bad);
            assert_eq!(derive_port_mac(base, bad), None, "expected None MAC for {}", bad);
        }
    }

    #[test]
    fn parses_sff8436_dom_telemetry_and_all_zero_none() {
        // All-zero DOM section -> dom is None
        let mut zero_eeprom = vec![0u8; 256];
        zero_eeprom[0] = 0x11;
        zero_eeprom[148..154].copy_from_slice(b"FS.COM");
        let parsed_zero = parse_sff8436_eeprom(1, &zero_eeprom).unwrap();
        assert_eq!(parsed_zero.dom, None);

        // Negative temp, voltage, 4-lane RX/TX power and TX bias
        let mut eeprom = vec![0u8; 256];
        eeprom[0] = 0x11;
        eeprom[148..154].copy_from_slice(b"FS.COM");
        eeprom[168..178].copy_from_slice(b"QSFP28-SR4");
        // temp: -10.25 C = -2624 / 256
        eeprom[22..24].copy_from_slice(&(-2624i16).to_be_bytes());
        // voltage: 3.3000 V = 33000 * 0.0001
        eeprom[26..28].copy_from_slice(&33000u16.to_be_bytes());
        // rx_power_uw: [100.0, 200.5, 300.0, 400.5] -> raw [1000, 2005, 3000, 4005]
        for (ch, raw) in [1000u16, 2005, 3000, 4005].into_iter().enumerate() {
            eeprom[34 + ch * 2..36 + ch * 2].copy_from_slice(&raw.to_be_bytes());
        }
        // tx_bias_ma: [7.0, 7.2, 7.4, 7.6] -> raw [3500, 3600, 3700, 3800]
        for (ch, raw) in [3500u16, 3600, 3700, 3800].into_iter().enumerate() {
            eeprom[42 + ch * 2..44 + ch * 2].copy_from_slice(&raw.to_be_bytes());
        }
        // tx_power_uw: [500.0, 510.0, 520.0, 530.5] -> raw [5000, 5100, 5200, 5305]
        for (ch, raw) in [5000u16, 5100, 5200, 5305].into_iter().enumerate() {
            eeprom[50 + ch * 2..52 + ch * 2].copy_from_slice(&raw.to_be_bytes());
        }

        let parsed = parse_sff8436_eeprom(8, &eeprom).unwrap();
        let dom = parsed.dom.expect("expected Some(QsfpDomReadings)");
        assert!((dom.temp_c - (-10.25)).abs() < 1e-4, "temp_c={}", dom.temp_c);
        assert!((dom.voltage_v - 3.3).abs() < 1e-4, "voltage_v={}", dom.voltage_v);
        let exp_rx = [100.0f32, 200.5, 300.0, 400.5];
        let exp_bias = [7.0f32, 7.2, 7.4, 7.6];
        let exp_tx = [500.0f32, 510.0, 520.0, 530.5];
        for ch in 0..4 {
            assert!((dom.rx_power_uw[ch] - exp_rx[ch]).abs() < 1e-3);
            assert!((dom.tx_bias_ma[ch] - exp_bias[ch]).abs() < 1e-3);
            assert!((dom.tx_power_uw[ch] - exp_tx[ch]).abs() < 1e-3);
        }
    }

    #[test]
    fn ethtool_link_settings_layout_and_builder() {
        assert_eq!(std::mem::size_of::<EthtoolLinkSettings>(), 84);

        let up = build_ethtool_link_settings(100_000, true, false, true);
        assert_eq!(up.cmd, 0x0000_004d);
        assert_eq!(up.speed, 100_000);
        assert_eq!(up.duplex, 1);
        assert_eq!(up.autoneg, 0);
        assert_eq!(up.port, 3);
        assert_eq!(up.link_mode_masks_nwords, 3);
        assert_eq!(up.reserved, [0; 7]);
        assert_eq!(up.link_mode_masks, [0; 9]);

        let up_an_half = build_ethtool_link_settings(10_000, true, true, false);
        assert_eq!(up_an_half.speed, 10_000);
        assert_eq!(up_an_half.duplex, 0);
        assert_eq!(up_an_half.autoneg, 1);

        let down = build_ethtool_link_settings(100_000, false, false, true);
        assert_eq!(down.cmd, 0x0000_004d);
        assert_eq!(down.speed, 0);
        assert_eq!(down.duplex, 0xff);
        assert_eq!(down.port, 3);
        assert_eq!(down.link_mode_masks_nwords, 3);

        assert!(set_knet_ethtool_link_settings("0123456789abcdef", 100_000, true, false, true).is_err());
        assert!(set_knet_ethtool_link_settings("", 100_000, true, false, true).is_err());
        #[cfg(not(target_os = "linux"))]
        assert!(set_knet_ethtool_link_settings("swp32", 100_000, true, false, true).is_ok());
    }

    #[test]
    fn sd_notify_ready_sends_to_unix_datagram() {
        let sock_path = std::env::temp_dir().join(format!("lypy-sdnotify-test-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let rx = std::os::unix::net::UnixDatagram::bind(&sock_path).unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();

        sd_notify_ready_to(sock_path.to_str().unwrap());
        let mut buf = [0u8; 32];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");

        sd_notify_ready_to("");
        let _ = fs::remove_file(&sock_path);
    }

    #[test]
    fn parses_sff8436_copper_classification_and_labels() {
        assert!(parse_sff8436_eeprom(1, &vec![0u8; 184]).is_none());

        let mut short_eeprom = vec![0u8; 185];
        short_eeprom[0] = 0x0d;
        short_eeprom[130] = 0x07;
        short_eeprom[147] = 0x48; // 1310 nm DFB + low-nibble feature bit
        let short_parsed = parse_sff8436_eeprom(1, &short_eeprom).unwrap();
        assert_eq!(short_parsed.diag_monitoring_type, 0);
        assert!(!short_parsed.is_copper_cable());
        assert_eq!(short_parsed.connector_label(), "LC");
        assert_eq!(short_parsed.transmitter_tech_label(), "1310 nm DFB");

        // 256-byte passive copper DAC
        let mut dac = vec![0u8; 256];
        dac[0] = 0x0d;
        dac[130] = 0x23;
        dac[147] = 0xa0;
        dac[220] = 0x00;
        let parsed_dac = parse_sff8436_eeprom(2, &dac).unwrap();
        assert!(parsed_dac.is_copper_cable());
        assert_eq!(parsed_dac.connector, 0x23);
        assert_eq!(parsed_dac.device_tech, 0xa0);
        assert_eq!(parsed_dac.diag_monitoring_type, 0x00);
        assert_eq!(parsed_dac.connector_label(), "No separable connector");
        assert_eq!(
            parsed_dac.transmitter_tech_label(),
            "Copper cable unequalized"
        );

        // Connector-only copper detection (0x21..=0x23) and tech-only (>= 0xa0)
        for (conn, expected) in [
            (0x07, "LC"),
            (0x0c, "MPO Parallel Optic"),
            (0x0d, "MPO 2x16"),
            (0x21, "Copper pigtail"),
            (0x22, "RJ45"),
            (0x23, "No separable connector"),
            (0xff, "Unknown"),
        ] {
            let mut buf = vec![0u8; 256];
            buf[0] = 0x11;
            buf[130] = conn;
            let p = parse_sff8436_eeprom(3, &buf).unwrap();
            assert_eq!(p.connector_label(), expected);
            assert_eq!(p.is_copper_cable(), matches!(conn, 0x21..=0x23));
        }

        for (tech, expected, copper) in [
            (0x00, "850 nm VCSEL", false),
            (0x10, "1310 nm VCSEL", false),
            (0x20, "1550 nm VCSEL", false),
            (0x30, "1310 nm FP", false),
            (0x40, "1310 nm DFB", false),
            (0x50, "1550 nm DFB", false),
            (0x60, "1310 nm EML", false),
            (0x70, "1550 nm EML", false),
            (0x80, "Other / Undefined", false),
            (0x90, "1490 nm DFB", false),
            (0xa0, "Copper cable unequalized", true),
            (0xb0, "Copper cable passive equalized", true),
            (
                0xc0,
                "Copper cable, near and far end limiting active equalizers",
                true,
            ),
            (
                0xd0,
                "Copper cable, far end limiting active equalizers",
                true,
            ),
            (
                0xe0,
                "Copper cable, near end limiting active equalizers",
                true,
            ),
            (0xf0, "Copper cable, linear active equalizers", true),
        ] {
            let mut buf = vec![0u8; 256];
            buf[0] = 0x11;
            buf[130] = 0x0c;
            buf[147] = tech;
            let p = parse_sff8436_eeprom(4, &buf).unwrap();
            assert_eq!(p.transmitter_tech_label(), expected);
            assert_eq!(p.is_copper_cable(), copper);
        }
    }

    #[test]
    fn parses_sff8436_lower_page_dom_flags_640b() {
        // 640-byte SR4 optical EEPROM with Ch2/Ch3 rx_power high warning set
        let mut sr4 = vec![0u8; 640];
        sr4[0] = 0x0d; // QSFP+
        sr4[130] = 0x0c; // MPO Parallel Optic
        sr4[147] = 0x00; // 850 nm VCSEL
        sr4[220] = 0x08; // Optical power measurement supported
        sr4[9] = 0x02; // Ch2 low nibble bit 1 = high_warn
        sr4[10] = 0x20; // Ch3 high nibble bit 1 = high_warn

        let parsed_sr4 = parse_sff8436_eeprom(32, &sr4).unwrap();
        assert!(!parsed_sr4.is_copper_cable());
        assert_eq!(parsed_sr4.diag_monitoring_type, 0x08);
        assert_eq!(parsed_sr4.dom_flags.rx_power[0], QsfpChannelFlags::default());
        assert_eq!(
            parsed_sr4.dom_flags.rx_power[1],
            QsfpChannelFlags {
                high_alarm: false,
                low_alarm: false,
                high_warn: true,
                low_warn: false,
            }
        );
        assert_eq!(
            parsed_sr4.dom_flags.rx_power[2],
            QsfpChannelFlags {
                high_alarm: false,
                low_alarm: false,
                high_warn: true,
                low_warn: false,
            }
        );
        assert_eq!(parsed_sr4.dom_flags.rx_power[3], QsfpChannelFlags::default());

        // LR4 optical EEPROM with rx_los, tx_los, tx_fault, temp/voltage, tx_bias, tx_power flags
        let mut lr4 = vec![0u8; 640];
        lr4[0] = 0x0d;
        lr4[130] = 0x0c;
        lr4[147] = 0x40; // 1310 nm DFB
        lr4[3] = 0x29; // rx_los ch1+ch4 (0x09), tx_los ch2 (0x20)
        lr4[4] = 0x04; // tx_fault ch3
        lr4[6] = 0x80; // temp high_alarm
        lr4[7] = 0x10; // voltage low_warn
        lr4[11] = 0x40; // tx_bias ch1 low_alarm
        lr4[12] = 0x08; // tx_bias ch4 high_alarm
        lr4[13] = 0x01; // tx_power ch2 low_warn
        lr4[14] = 0x80; // tx_power ch3 high_alarm

        let parsed_lr4 = parse_sff8436_eeprom(30, &lr4).unwrap();
        assert!(!parsed_lr4.is_copper_cable());
        assert_eq!(parsed_lr4.dom_flags.rx_los, [true, false, false, true]);
        assert_eq!(parsed_lr4.dom_flags.tx_los, [false, true, false, false]);
        assert_eq!(parsed_lr4.dom_flags.tx_fault, [false, false, true, false]);
        assert_eq!(
            parsed_lr4.dom_flags.temp,
            QsfpChannelFlags {
                high_alarm: true,
                low_alarm: false,
                high_warn: false,
                low_warn: false,
            }
        );
        assert_eq!(
            parsed_lr4.dom_flags.voltage,
            QsfpChannelFlags {
                high_alarm: false,
                low_alarm: false,
                high_warn: false,
                low_warn: true,
            }
        );
        assert!(parsed_lr4.dom_flags.tx_bias[0].low_alarm);
        assert!(parsed_lr4.dom_flags.tx_bias[3].high_alarm);
        assert!(parsed_lr4.dom_flags.tx_power[1].low_warn);
        assert!(parsed_lr4.dom_flags.tx_power[2].high_alarm);
    }

}

use std::fs;
#[cfg(target_os = "linux")]
use std::os::raw::c_void;
use std::os::raw::{c_int, c_ulong};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub const PCA9555_BASES: [u16; 5] = [100, 116, 132, 148, 164];
pub const QSFP_CPLD_BUS_ADDRS: [&str; 2] = ["14-0038", "14-0039"];
pub const HWMON_CY8C_BUS_ADDR: &str = "0-004e";
pub const WATCHDOG_CPLD_BUS_ADDR: &str = "17-003f";
pub const WATCHDOG_CPLD_I2C_DEV: &str = "/dev/i2c-17";
pub const WATCHDOG_CPLD_I2C_ADDR: u16 = 0x3f;
pub const QSFP_POWER_I2C_ADDR: &str = "20-0023";
pub const QSFP_POWER_PIN_OFFSET: u16 = 5;

const I2C_SLAVE_FORCE: c_ulong = 0x0706;
const I2C_SMBUS: c_ulong = 0x0720;
const I2C_SMBUS_WRITE: u8 = 0;
const I2C_SMBUS_BYTE_DATA: u32 = 2;

const ETHTOOL_SLINKSETTINGS: u32 = 0x0000_004d;
const PORT_FIBRE: u8 = 3;
#[cfg(target_os = "linux")]
const AF_INET: c_int = 2;
#[cfg(target_os = "linux")]
const SOCK_DGRAM: c_int = 2;
#[cfg(target_os = "linux")]
const SIOCETHTOOL: c_ulong = 0x8946;

#[repr(C)]
struct I2cSmbusIoctlData {
    read_write: u8,
    command: u8,
    size: u32,
    data: *mut [u8; 34],
}

unsafe extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
}
pub const QSFP_EEPROM_BUS_START: u16 = 22;
pub const QSFP_EEPROM_BUS_END: u16 = 53;

pub const DEFAULT_FALLBACK_BASE_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0xda];
pub const ONIE_EEPROM_PATH: &str = "/sys/bus/i2c/devices/20-0054/eeprom";
pub const ENP0S20_ADDR_PATH: &str = "/sys/class/net/enp0s20/address";
pub const ETH0_ADDR_PATH: &str = "/sys/class/net/eth0/address";
pub const KNET_LINK_PROC_PATH: &str = "/proc/bcm/knet/link";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardCageWiring {
    pub cage: u8,
    pub phys_lane_base: u16,
    pub lp_base: u16,
    pub rx_pol_4b: u16,
    pub tx_pol_4b: u16,
    pub rx_lane_map: u16,
    pub tx_lane_map: u16,
    pub serdes_if_type: u8,
}

pub const QCT_T7032_IX1_CAGES: [BoardCageWiring; 32] = [
    BoardCageWiring { cage: 1, phys_lane_base: 65, lp_base: 68, rx_pol_4b: 0x000b, tx_pol_4b: 0x000a, rx_lane_map: 0x1230, tx_lane_map: 0x3012, serdes_if_type: 13 },
    BoardCageWiring { cage: 2, phys_lane_base: 69, lp_base: 72, rx_pol_4b: 0x000f, tx_pol_4b: 0x0002, rx_lane_map: 0x2310, tx_lane_map: 0x3120, serdes_if_type: 13 },
    BoardCageWiring { cage: 3, phys_lane_base: 73, lp_base: 76, rx_pol_4b: 0x000e, tx_pol_4b: 0x0002, rx_lane_map: 0x2310, tx_lane_map: 0x0213, serdes_if_type: 13 },
    BoardCageWiring { cage: 4, phys_lane_base: 77, lp_base: 80, rx_pol_4b: 0x0005, tx_pol_4b: 0x0000, rx_lane_map: 0x2130, tx_lane_map: 0x3210, serdes_if_type: 13 },
    BoardCageWiring { cage: 5, phys_lane_base: 45, lp_base: 46, rx_pol_4b: 0x0004, tx_pol_4b: 0x0002, rx_lane_map: 0x0231, tx_lane_map: 0x1032, serdes_if_type: 13 },
    BoardCageWiring { cage: 6, phys_lane_base: 41, lp_base: 42, rx_pol_4b: 0x0004, tx_pol_4b: 0x0002, rx_lane_map: 0x0312, tx_lane_map: 0x3210, serdes_if_type: 13 },
    BoardCageWiring { cage: 7, phys_lane_base: 53, lp_base: 54, rx_pol_4b: 0x0009, tx_pol_4b: 0x000d, rx_lane_map: 0x0123, tx_lane_map: 0x3120, serdes_if_type: 13 },
    BoardCageWiring { cage: 8, phys_lane_base: 49, lp_base: 50, rx_pol_4b: 0x000a, tx_pol_4b: 0x000d, rx_lane_map: 0x3012, tx_lane_map: 0x2103, serdes_if_type: 13 },
    BoardCageWiring { cage: 9, phys_lane_base: 61, lp_base: 62, rx_pol_4b: 0x000a, tx_pol_4b: 0x000e, rx_lane_map: 0x1230, tx_lane_map: 0x0123, serdes_if_type: 13 },
    BoardCageWiring { cage: 10, phys_lane_base: 57, lp_base: 58, rx_pol_4b: 0x0006, tx_pol_4b: 0x0000, rx_lane_map: 0x2310, tx_lane_map: 0x0123, serdes_if_type: 13 },
    BoardCageWiring { cage: 11, phys_lane_base: 37, lp_base: 38, rx_pol_4b: 0x0006, tx_pol_4b: 0x0005, rx_lane_map: 0x2103, tx_lane_map: 0x3120, serdes_if_type: 13 },
    BoardCageWiring { cage: 12, phys_lane_base: 33, lp_base: 34, rx_pol_4b: 0x000a, tx_pol_4b: 0x000f, rx_lane_map: 0x3021, tx_lane_map: 0x3210, serdes_if_type: 13 },
    BoardCageWiring { cage: 13, phys_lane_base: 81, lp_base: 84, rx_pol_4b: 0x000a, tx_pol_4b: 0x0000, rx_lane_map: 0x3210, tx_lane_map: 0x1230, serdes_if_type: 13 },
    BoardCageWiring { cage: 14, phys_lane_base: 85, lp_base: 88, rx_pol_4b: 0x0005, tx_pol_4b: 0x0003, rx_lane_map: 0x0213, tx_lane_map: 0x1320, serdes_if_type: 13 },
    BoardCageWiring { cage: 15, phys_lane_base: 89, lp_base: 92, rx_pol_4b: 0x000e, tx_pol_4b: 0x000c, rx_lane_map: 0x2310, tx_lane_map: 0x2310, serdes_if_type: 13 },
    BoardCageWiring { cage: 16, phys_lane_base: 93, lp_base: 96, rx_pol_4b: 0x0000, tx_pol_4b: 0x0006, rx_lane_map: 0x0321, tx_lane_map: 0x2130, serdes_if_type: 13 },
    BoardCageWiring { cage: 17, phys_lane_base: 97, lp_base: 102, rx_pol_4b: 0x0004, tx_pol_4b: 0x000a, rx_lane_map: 0x1302, tx_lane_map: 0x0123, serdes_if_type: 13 },
    BoardCageWiring { cage: 18, phys_lane_base: 101, lp_base: 106, rx_pol_4b: 0x0000, tx_pol_4b: 0x0008, rx_lane_map: 0x3210, tx_lane_map: 0x2130, serdes_if_type: 13 },
    BoardCageWiring { cage: 19, phys_lane_base: 105, lp_base: 110, rx_pol_4b: 0x000d, tx_pol_4b: 0x0002, rx_lane_map: 0x1302, tx_lane_map: 0x1302, serdes_if_type: 13 },
    BoardCageWiring { cage: 20, phys_lane_base: 109, lp_base: 114, rx_pol_4b: 0x0008, tx_pol_4b: 0x0000, rx_lane_map: 0x1230, tx_lane_map: 0x1320, serdes_if_type: 13 },
    BoardCageWiring { cage: 21, phys_lane_base: 29, lp_base: 29, rx_pol_4b: 0x000f, tx_pol_4b: 0x0002, rx_lane_map: 0x1032, tx_lane_map: 0x3120, serdes_if_type: 13 },
    BoardCageWiring { cage: 22, phys_lane_base: 25, lp_base: 25, rx_pol_4b: 0x0005, tx_pol_4b: 0x0003, rx_lane_map: 0x0123, tx_lane_map: 0x3012, serdes_if_type: 13 },
    BoardCageWiring { cage: 23, phys_lane_base: 5, lp_base: 5, rx_pol_4b: 0x000c, tx_pol_4b: 0x0005, rx_lane_map: 0x3120, tx_lane_map: 0x0213, serdes_if_type: 13 },
    BoardCageWiring { cage: 24, phys_lane_base: 1, lp_base: 1, rx_pol_4b: 0x000a, tx_pol_4b: 0x0007, rx_lane_map: 0x3120, tx_lane_map: 0x1230, serdes_if_type: 13 },
    BoardCageWiring { cage: 25, phys_lane_base: 13, lp_base: 13, rx_pol_4b: 0x000f, tx_pol_4b: 0x0005, rx_lane_map: 0x2103, tx_lane_map: 0x3201, serdes_if_type: 13 },
    BoardCageWiring { cage: 26, phys_lane_base: 9, lp_base: 9, rx_pol_4b: 0x000b, tx_pol_4b: 0x0006, rx_lane_map: 0x2013, tx_lane_map: 0x3120, serdes_if_type: 13 },
    BoardCageWiring { cage: 27, phys_lane_base: 21, lp_base: 21, rx_pol_4b: 0x0003, tx_pol_4b: 0x0002, rx_lane_map: 0x2103, tx_lane_map: 0x3120, serdes_if_type: 13 },
    BoardCageWiring { cage: 28, phys_lane_base: 17, lp_base: 17, rx_pol_4b: 0x0007, tx_pol_4b: 0x0000, rx_lane_map: 0x1032, tx_lane_map: 0x1302, serdes_if_type: 13 },
    BoardCageWiring { cage: 29, phys_lane_base: 113, lp_base: 118, rx_pol_4b: 0x000c, tx_pol_4b: 0x0000, rx_lane_map: 0x3120, tx_lane_map: 0x3120, serdes_if_type: 13 },
    BoardCageWiring { cage: 30, phys_lane_base: 117, lp_base: 122, rx_pol_4b: 0x000a, tx_pol_4b: 0x000f, rx_lane_map: 0x0321, tx_lane_map: 0x1032, serdes_if_type: 16 },
    BoardCageWiring { cage: 31, phys_lane_base: 121, lp_base: 126, rx_pol_4b: 0x000f, tx_pol_4b: 0x0000, rx_lane_map: 0x0321, tx_lane_map: 0x3210, serdes_if_type: 16 },
    BoardCageWiring { cage: 32, phys_lane_base: 125, lp_base: 130, rx_pol_4b: 0x000a, tx_pol_4b: 0x0003, rx_lane_map: 0x0321, tx_lane_map: 0x3021, serdes_if_type: 16 },
];

pub fn qct_t7032_ix1_cage(cage: u8) -> Option<&'static BoardCageWiring> {
    QCT_T7032_IX1_CAGES.iter().find(|c| c.cage == cage)
}

pub fn qct_t7032_ix1_cage_by_phys_lane(phys_lane: u16) -> Option<(&'static BoardCageWiring, u8)> {
    for c in &QCT_T7032_IX1_CAGES {
        if phys_lane >= c.phys_lane_base && phys_lane < c.phys_lane_base + 4 {
            return Some((c, (phys_lane - c.phys_lane_base) as u8));
        }
    }
    None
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

#[derive(Debug, Clone, PartialEq, Eq)]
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

pub fn discover_base_mac(override_mac: Option<[u8; 6]>) -> [u8; 6] {
    if let Some(mac) = override_mac {
        return mac;
    }
    if let Ok(bytes) = fs::read(ONIE_EEPROM_PATH) {
        if let Some(mac) = parse_onie_tlv_base_mac(&bytes) {
            return mac;
        }
    }
    for net_path in [ENP0S20_ADDR_PATH, ETH0_ADDR_PATH] {
        if let Ok(s) = fs::read_to_string(net_path) {
            if let Some(mac) = parse_mac_str(&s) {
                return mac;
            }
        }
    }
    eprintln!(
        "WARN: could not discover base MAC from {}, {}, or {}; using fallback {}",
        ONIE_EEPROM_PATH,
        ENP0S20_ADDR_PATH,
        ETH0_ADDR_PATH,
        format_mac(&DEFAULT_FALLBACK_BASE_MAC)
    );
    DEFAULT_FALLBACK_BASE_MAC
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

pub fn build_ethtool_link_settings(speed_mbps: u32, link_up: bool) -> EthtoolLinkSettings {
    EthtoolLinkSettings {
        cmd: ETHTOOL_SLINKSETTINGS,
        speed: if link_up { speed_mbps } else { 0 },
        duplex: if link_up { 1 } else { 0xff },
        port: PORT_FIBRE,
        phy_address: 0,
        autoneg: 0,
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
) -> Result<(), String> {
    if ifname.is_empty() || ifname.len() >= 16 || ifname.as_bytes().contains(&0) {
        return Err(format!("invalid interface name: {:?}", ifname));
    }
    let mut settings = build_ethtool_link_settings(speed_mbps, link_up);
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
) -> Result<(), String> {
    if ifname.is_empty() || ifname.len() >= 16 || ifname.as_bytes().contains(&0) {
        return Err(format!("invalid interface name: {:?}", ifname));
    }
    let _settings = build_ethtool_link_settings(speed_mbps, link_up);
    Ok(())
}

pub fn compute_fan_pwm_pct(max_temp_mc: i32) -> u8 {
    // Thermal curve for Quanta IX1 Tomahawk:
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
    sysfs_root: PathBuf,
}

pub struct ArmedWatchdog<'a> {
    platform: &'a PlatformManager,
    armed: bool,
}

impl<'a> ArmedWatchdog<'a> {
    pub fn kick(&self) -> Result<bool, String> {
        self.platform.kick_watchdog()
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
                eprintln!("WARN: failed to disarm CPLD watchdog on drop: {}", e);
            }
        }
    }
}

impl PlatformManager {
    pub fn new(sysfs_root: impl AsRef<Path>) -> Self {
        Self {
            sysfs_root: sysfs_root.as_ref().to_path_buf(),
        }
    }

    pub fn arm_watchdog(&self) -> ArmedWatchdog<'_> {
        ArmedWatchdog {
            platform: self,
            armed: true,
        }
    }

    pub fn init_board(&self) -> Result<PlatformStatus, String> {
        let gpio_root = self.sysfs_root.join("class/gpio");
        let mut gpio_chips_found = 0usize;
        for base in PCA9555_BASES {
            if gpio_root.join(format!("gpiochip{}", base)).exists() {
                gpio_chips_found += 1;
            }
        }

        let qsfp_power_asserted = self.assert_qsfp_power(&gpio_root)?;

        let mut qsfp_cplds_deasserted = 0usize;
        for addr in QSFP_CPLD_BUS_ADDRS {
            let dev_dir = self.sysfs_root.join(format!("bus/i2c/devices/{}", addr));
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

        let (max_temp_mc, fan_pwm_pct) = self.update_thermal_fans()?;
        let watchdog_kicked = self.kick_watchdog()?;

        Ok(PlatformStatus {
            gpio_chips_found,
            qsfp_power_asserted,
            qsfp_cplds_deasserted,
            fan_pwm_pct,
            max_temp_mc,
            watchdog_kicked,
        })
    }

    pub fn update_thermal_fans(&self) -> Result<(i32, u8), String> {
        let hwmon_base = self
            .sysfs_root
            .join(format!("bus/i2c/devices/{}/hwmon", HWMON_CY8C_BUS_ADDR));
        let mut max_temp_mc = 35_000i32;
        let mut hwmon_dir: Option<PathBuf> = None;

        if let Ok(entries) = fs::read_dir(&hwmon_base) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    hwmon_dir = Some(p);
                    break;
                }
            }
        }

        if let Some(dir) = hwmon_dir {
            for idx in 1..=8 {
                let tp = dir.join(format!("temp{}_input", idx));
                if let Ok(s) = fs::read_to_string(&tp) {
                    if let Ok(mc) = s.trim().parse::<i32>() {
                        if mc > max_temp_mc {
                            max_temp_mc = mc;
                        }
                    }
                }
            }
            let pwm_pct = compute_fan_pwm_pct(max_temp_mc);
            let pwm_raw = ((pwm_pct as u32) * 255) / 100;
            for idx in 1..=4 {
                let pp = dir.join(format!("pwm{}", idx));
                if pp.exists() {
                    let _ = fs::write(&pp, format!("{}\n", pwm_raw));
                }
            }
            return Ok((max_temp_mc, pwm_pct));
        }

        Ok((max_temp_mc, compute_fan_pwm_pct(max_temp_mc)))
    }

    pub fn assert_qsfp_power(&self, gpio_root: &Path) -> Result<bool, String> {
        let named_val = gpio_root.join("qsfp_power_enable/value");
        if named_val.exists() {
            fs::write(&named_val, b"1\n")
                .map_err(|e| format!("assert qsfp_power_enable: {}", e))?;
            return Ok(true);
        }

        let i2c_gpio_dir = self
            .sysfs_root
            .join(format!("bus/i2c/devices/{}/gpio", QSFP_POWER_I2C_ADDR));
        let mut base_num: Option<u16> = None;
        if let Ok(entries) = fs::read_dir(&i2c_gpio_dir) {
            for ent in entries.flatten() {
                let name = ent.file_name();
                if name.to_string_lossy().starts_with("gpiochip") && ent.path().is_dir() {
                    if let Ok(base_str) = fs::read_to_string(ent.path().join("base")) {
                        if let Ok(b) = base_str.trim().parse::<u16>() {
                            base_num = Some(b);
                            break;
                        }
                    }
                }
            }
        }

        let base = match base_num {
            Some(b) => b,
            None => return Ok(false),
        };
        let pin = base + QSFP_POWER_PIN_OFFSET;
        let pin_dir = gpio_root.join(format!("gpio{}", pin));
        let pin_val = pin_dir.join("value");
        if !pin_val.exists() {
            let export_path = gpio_root.join("export");
            if export_path.exists() {
                let _ = fs::write(&export_path, format!("{}\n", pin));
            }
        }
        if !pin_dir.exists() {
            return Ok(false);
        }
        let dir_path = pin_dir.join("direction");
        if dir_path.exists() && fs::write(&dir_path, b"high\n").is_err() {
            let _ = fs::write(&dir_path, b"out\n");
        }
        if pin_val.exists() {
            fs::write(&pin_val, b"1\n")
                .map_err(|e| format!("assert {}: {}", pin_val.display(), e))?;
        }
        Ok(true)
    }

    fn smbus_write_byte_i2c17(reg: u8, val: u8) -> Result<(), String> {
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(WATCHDOG_CPLD_I2C_DEV)
            .map_err(|e| format!("open {}: {}", WATCHDOG_CPLD_I2C_DEV, e))?;
        let rc_addr = unsafe { ioctl(f.as_raw_fd(), I2C_SLAVE_FORCE, WATCHDOG_CPLD_I2C_ADDR as c_ulong) };
        if rc_addr < 0 {
            return Err(format!(
                "ioctl I2C_SLAVE_FORCE 0x{:02x}: {}",
                WATCHDOG_CPLD_I2C_ADDR,
                std::io::Error::last_os_error()
            ));
        }
        let mut data = [0u8; 34];
        data[0] = val;
        let mut msg = I2cSmbusIoctlData {
            read_write: I2C_SMBUS_WRITE,
            command: reg,
            size: I2C_SMBUS_BYTE_DATA,
            data: &mut data,
        };
        let rc_smbus = unsafe { ioctl(f.as_raw_fd(), I2C_SMBUS, &mut msg as *mut I2cSmbusIoctlData) };
        if rc_smbus < 0 {
            return Err(format!(
                "ioctl I2C_SMBUS reg 0x{:02x}=0x{:02x}: {}",
                reg,
                val,
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub fn kick_watchdog(&self) -> Result<bool, String> {
        let wd_dir = self
            .sysfs_root
            .join(format!("bus/i2c/devices/{}", WATCHDOG_CPLD_BUS_ADDR));
        if !wd_dir.exists() {
            return Ok(false);
        }
        for attr in ["watchdog_keepalive", "wdt_kick", "watchdog", "ix1_mntr_enable"] {
            let p = wd_dir.join(attr);
            if p.exists() {
                let val = if attr == "ix1_mntr_enable" { b"0x1\n".as_slice() } else { b"1\n".as_slice() };
                fs::write(&p, val).map_err(|e| format!("kick {}: {}", p.display(), e))?;
                return Ok(true);
            }
        }
        if self.sysfs_root == Path::new("/sys") && Path::new(WATCHDOG_CPLD_I2C_DEV).exists() {
            match Self::smbus_write_byte_i2c17(0x05, 0x00)
                .and_then(|_| Self::smbus_write_byte_i2c17(0x06, 0x14))
                .and_then(|_| Self::smbus_write_byte_i2c17(0x04, 0x01))
            {
                Ok(()) => return Ok(true),
                Err(e) => {
                    eprintln!("WARN: WDT_CPLD i2c kick failed: {}", e);
                    return Ok(false);
                }
            }
        }
        Ok(false)
    }

    pub fn disarm_watchdog(&self) -> Result<(), String> {
        let wd_dir = self
            .sysfs_root
            .join(format!("bus/i2c/devices/{}", WATCHDOG_CPLD_BUS_ADDR));
        if wd_dir.exists() {
            for attr in ["watchdog_keepalive", "wdt_kick", "watchdog", "ix1_mntr_enable"] {
                let p = wd_dir.join(attr);
                if p.exists() {
                    let val = if attr == "ix1_mntr_enable" {
                        b"0x0\n".as_slice()
                    } else {
                        b"0\n".as_slice()
                    };
                    fs::write(&p, val).map_err(|e| format!("disarm {}: {}", p.display(), e))?;
                    return Ok(());
                }
            }
        }
        if self.sysfs_root == Path::new("/sys") && Path::new(WATCHDOG_CPLD_I2C_DEV).exists() {
            Self::smbus_write_byte_i2c17(0x04, 0x00)?;
        }
        Ok(())
    }

    pub fn read_qsfp_eeproms(&self) -> Vec<QsfpEepromSummary> {
        let mut out = Vec::new();
        for (idx, bus) in (QSFP_EEPROM_BUS_START..=QSFP_EEPROM_BUS_END).enumerate() {
            let p = self
                .sysfs_root
                .join(format!("bus/i2c/devices/{}-0050/eeprom", bus));
            if let Ok(bytes) = fs::read(&p) {
                if let Some(sum) = parse_sff8436_eeprom((idx + 1) as u8, &bytes) {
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
        // TLVs: Product Name (0x21, len 3, "IX1") + Base MAC (0x24, len 6) + CRC (0xfe, len 4)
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
    fn resolves_dynamic_qsfp_power_gpio_and_sysfs_watchdog() {
        let root = std::env::temp_dir().join(format!("lypy-plat-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let chip_dir = root.join("bus/i2c/devices/20-0023/gpio/gpiochip512");
        fs::create_dir_all(&chip_dir).unwrap();
        fs::write(chip_dir.join("base"), b"512\n").unwrap();

        let gpio_root = root.join("class/gpio");
        let pin_dir = gpio_root.join("gpio517");
        fs::create_dir_all(&pin_dir).unwrap();
        fs::write(pin_dir.join("direction"), b"in\n").unwrap();
        fs::write(pin_dir.join("value"), b"0\n").unwrap();

        let wd_dir = root.join("bus/i2c/devices/17-003f");
        fs::create_dir_all(&wd_dir).unwrap();
        fs::write(wd_dir.join("ix1_mntr_enable"), b"0x0\n").unwrap();

        let pm = PlatformManager::new(&root);
        assert!(pm.assert_qsfp_power(&gpio_root).unwrap());
        assert_eq!(fs::read_to_string(pin_dir.join("direction")).unwrap(), "high\n");
        assert_eq!(fs::read_to_string(pin_dir.join("value")).unwrap(), "1\n");
        assert!(pm.kick_watchdog().unwrap());
        assert_eq!(fs::read_to_string(wd_dir.join("ix1_mntr_enable")).unwrap(), "0x1\n");
        pm.disarm_watchdog().unwrap();
        assert_eq!(fs::read_to_string(wd_dir.join("ix1_mntr_enable")).unwrap(), "0x0\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn armed_watchdog_disarms_on_drop_and_explicit_disarm() {
        let root = std::env::temp_dir().join(format!("lypy-wdt-guard-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let wd_dir = root.join("bus/i2c/devices/17-003f");
        fs::create_dir_all(&wd_dir).unwrap();
        let attr = wd_dir.join("ix1_mntr_enable");
        fs::write(&attr, b"0x0\n").unwrap();

        let pm = PlatformManager::new(&root);
        {
            let guard = pm.arm_watchdog();
            assert!(guard.kick().unwrap());
            assert_eq!(fs::read_to_string(&attr).unwrap(), "0x1\n");
        }
        assert_eq!(fs::read_to_string(&attr).unwrap(), "0x0\n");

        let guard2 = pm.arm_watchdog();
        assert!(guard2.kick().unwrap());
        assert_eq!(fs::read_to_string(&attr).unwrap(), "0x1\n");
        guard2.disarm().unwrap();
        assert_eq!(fs::read_to_string(&attr).unwrap(), "0x0\n");

        // Generic watchdog sysfs attr fallback uses 1\n / 0\n
        fs::remove_file(&attr).unwrap();
        let alt = wd_dir.join("wdt_kick");
        fs::write(&alt, b"0\n").unwrap();
        {
            let guard3 = pm.arm_watchdog();
            assert!(guard3.kick().unwrap());
            assert_eq!(fs::read_to_string(&alt).unwrap(), "1\n");
        }
        assert_eq!(fs::read_to_string(&alt).unwrap(), "0\n");

        let _ = fs::remove_dir_all(&root);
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

        let up = build_ethtool_link_settings(100_000, true);
        assert_eq!(up.cmd, 0x0000_004d);
        assert_eq!(up.speed, 100_000);
        assert_eq!(up.duplex, 1);
        assert_eq!(up.port, 3);
        assert_eq!(up.link_mode_masks_nwords, 3);
        assert_eq!(up.reserved, [0; 7]);
        assert_eq!(up.link_mode_masks, [0; 9]);

        let down = build_ethtool_link_settings(100_000, false);
        assert_eq!(down.cmd, 0x0000_004d);
        assert_eq!(down.speed, 0);
        assert_eq!(down.duplex, 0xff);
        assert_eq!(down.port, 3);
        assert_eq!(down.link_mode_masks_nwords, 3);

        assert!(set_knet_ethtool_link_settings("0123456789abcdef", 100_000, true).is_err());
        assert!(set_knet_ethtool_link_settings("", 100_000, true).is_err());
        #[cfg(not(target_os = "linux"))]
        assert!(set_knet_ethtool_link_settings("swp32", 100_000, true).is_ok());
    }

    #[test]
    fn init_board_deasserts_active_low_reset_and_clears_lpmode() {
        let root = std::env::temp_dir().join(format!("lypy-cpld-reset-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let p1 = root.join("bus/i2c/devices/14-0038/cpld-qsfp28/port-1");
        let p32 = root.join("bus/i2c/devices/14-0039/cpld-qsfp28/port-32");
        fs::create_dir_all(&p1).unwrap();
        fs::create_dir_all(&p32).unwrap();
        fs::write(p1.join("reset"), b"0\n").unwrap();
        fs::write(p1.join("lpmode"), b"1\n").unwrap();
        fs::write(p32.join("qsfp_reset"), b"0\n").unwrap();
        fs::write(p32.join("lp_mode"), b"1\n").unwrap();

        let pm = PlatformManager::new(&root);
        let status = pm.init_board().unwrap();
        assert_eq!(status.qsfp_cplds_deasserted, 2);
        assert_eq!(fs::read_to_string(p1.join("reset")).unwrap(), "1\n");
        assert_eq!(fs::read_to_string(p1.join("lpmode")).unwrap(), "0\n");
        assert_eq!(fs::read_to_string(p32.join("qsfp_reset")).unwrap(), "1\n");
        assert_eq!(fs::read_to_string(p32.join("lp_mode")).unwrap(), "0\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn qct_t7032_ix1_wiring_table_lookup() {
        assert_eq!(QCT_T7032_IX1_CAGES.len(), 32);
        let c1 = qct_t7032_ix1_cage(1).unwrap();
        assert_eq!(c1.phys_lane_base, 65);
        assert_eq!(c1.lp_base, 68);
        assert_eq!(c1.serdes_if_type, 13);

        let c32 = qct_t7032_ix1_cage(32).unwrap();
        assert_eq!(c32.phys_lane_base, 125);
        assert_eq!(c32.lp_base, 130);
        assert_eq!(c32.serdes_if_type, 16);

        let (found, off) = qct_t7032_ix1_cage_by_phys_lane(67).unwrap();
        assert_eq!(found.cage, 1);
        assert_eq!(off, 2);

        let (found32, off32) = qct_t7032_ix1_cage_by_phys_lane(125).unwrap();
        assert_eq!(found32.cage, 32);
        assert_eq!(off32, 0);

        assert_eq!(qct_t7032_ix1_cage(0), None);
        assert_eq!(qct_t7032_ix1_cage_by_phys_lane(0), None);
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

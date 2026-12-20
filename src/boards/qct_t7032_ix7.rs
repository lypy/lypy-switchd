use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::boards::{
    BoardCageWiring, ChassisHwState, EcmpAllocatorParams, SdkInitOps, SdkStatOps, SwitchBoard,
    find_broadcom_pci_device_ids,
};
use crate::config::{
    CageConfig, CageSplit, DevlinkConfig, PortEntry, format_pbmp_hex, set_pbmp_bit,
    strip_per_port_bcm_keys, write_port_buffer_config,
};
use crate::platform::{PlatformStatus, deassert_qsfp_cplds, read_qsfp_cpld_presence_mask, reset_qsfp_cpld_cage};
use crate::sdk::{
    BCM_DBG_CNT_TRIG_PDISC, BCM_DBG_CNT_TRIG_RDROP, BCM_DBG_CNT_TRIG_RFILDR,
    BCM_DBG_CNT_TRIG_RIPD4, BCM_DBG_CNT_TRIG_RIPD6, BCM_DBG_CNT_TRIG_RPORTD,
    BCM_DBG_CNT_TRIG_RX_L3_TTL_ERROR,
    BCM_DBG_CNT_TRIG_RX_PRIVATE_VLAN_MISMATCH, BCM_DBG_CNT_TRIG_RX_TPID_MISMATCH,
    BCM_DBG_CNT_TRIG_RX_VLAN_MEMBER_MISMATCH, BCM_DBG_CNT_TRIG_RX_VLAN_MISMATCH, SdkError, ffi,
};
use crate::types::LogicalPort;

pub const QSFP_CPLD_BUS_ADDRS: [&str; 2] = ["14-0038", "15-0038"];
pub const QSFP_EEPROM_BUS_OFFSET: u16 = 30;
pub const NON_PORT_VALID_BITS: [u16; 8] = [0, 64, 65, 66, 128, 129, 130, 131];
pub const ONIE_EEPROM_PATHS: [&str; 1] = ["/sys/bus/i2c/devices/16-0054/eeprom"];
pub const DEFAULT_BCM56870_SDK_PKG_DIR: &str = "/usr/share/lypy-switchd/bcm56870";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bcm56870FirmwarePaths {
    pub cmh: PathBuf,
    pub cch: PathBuf,
    pub ceh: PathBuf,
    pub cih: PathBuf,
    pub linkscan_led_fw: PathBuf,
    pub custom_led: PathBuf,
}

pub fn resolve_bcm56870_firmware_paths(
    config_file: &str,
    extra_dirs: &[&Path],
) -> Result<Bcm56870FirmwarePaths, String> {
    resolve_bcm56870_firmware_paths_with_sdk_dir(
        config_file,
        extra_dirs,
        Path::new(DEFAULT_BCM56870_SDK_PKG_DIR),
    )
}

pub fn resolve_bcm56870_firmware_paths_with_sdk_dir(
    config_file: &str,
    extra_dirs: &[&Path],
    sdk_pkg_dir: &Path,
) -> Result<Bcm56870FirmwarePaths, String> {
    let mut sdk_preferred_dirs: Vec<PathBuf> = Vec::new();
    if !sdk_pkg_dir.as_os_str().is_empty() {
        sdk_preferred_dirs.push(sdk_pkg_dir.to_path_buf());
    }
    if let Some(parent) = Path::new(config_file).parent() {
        if !parent.as_os_str().is_empty() && !sdk_preferred_dirs.iter().any(|s| s == parent) {
            sdk_preferred_dirs.push(parent.to_path_buf());
        }
    }
    for d in extra_dirs {
        if !d.as_os_str().is_empty() && !sdk_preferred_dirs.iter().any(|s| s == d) {
            sdk_preferred_dirs.push((*d).to_path_buf());
        }
    }
    for std_dir in [Path::new("/etc/lypy-switchd"), Path::new("/etc/bcm.d")] {
        if !sdk_preferred_dirs.iter().any(|s| s == std_dir) {
            sdk_preferred_dirs.push(std_dir.to_path_buf());
        }
    }

    let find_in_dirs = |filename: &str, dirs: &[PathBuf]| -> Result<PathBuf, String> {
        for dir in dirs {
            let cand = dir.join(filename);
            if cand.is_file() {
                return Ok(cand);
            }
        }
        let searched: Vec<String> = dirs.iter().map(|d| d.display().to_string()).collect();
        Err(format!(
            "missing BCM56870 firmware '{}' (searched: {})",
            filename,
            searched.join(", ")
        ))
    };

    Ok(Bcm56870FirmwarePaths {
        cmh: find_in_dirs("bcm56870_a0_cmh.pkg", &sdk_preferred_dirs)?,
        cch: find_in_dirs("bcm56870_a0_cch.pkg", &sdk_preferred_dirs)?,
        ceh: find_in_dirs("bcm56870_a0_ceh.pkg", &sdk_preferred_dirs)?,
        cih: find_in_dirs("bcm56870_a0_cih.pkg", &sdk_preferred_dirs)?,
        linkscan_led_fw: find_in_dirs("linkscan_led_fw.bin", &sdk_preferred_dirs)?,
        custom_led: find_in_dirs("custom_led.bin", &sdk_preferred_dirs)?,
    })
}

pub const QCT_T7032_IX7_CAGES: [BoardCageWiring; 32] = [
    BoardCageWiring { cage:  1, phys_lane_base:  29, lp_base:  29, rx_pol_4b: 0x000c, tx_pol_4b: 0x000d, rx_lane_map: 0x1302, tx_lane_map: 0x1230, serdes_if_type: 13 },
    BoardCageWiring { cage:  2, phys_lane_base:  33, lp_base:  33, rx_pol_4b: 0x000a, tx_pol_4b: 0x000f, rx_lane_map: 0x0123, tx_lane_map: 0x3210, serdes_if_type: 13 },
    BoardCageWiring { cage:  3, phys_lane_base:  41, lp_base:  41, rx_pol_4b: 0x0003, tx_pol_4b: 0x0006, rx_lane_map: 0x1302, tx_lane_map: 0x0213, serdes_if_type: 13 },
    BoardCageWiring { cage:  4, phys_lane_base:  45, lp_base:  45, rx_pol_4b: 0x0004, tx_pol_4b: 0x000f, rx_lane_map: 0x2103, tx_lane_map: 0x3210, serdes_if_type: 14 },
    BoardCageWiring { cage:  5, phys_lane_base:   1, lp_base:   1, rx_pol_4b: 0x000c, tx_pol_4b: 0x0006, rx_lane_map: 0x1302, tx_lane_map: 0x0213, serdes_if_type: 14 },
    BoardCageWiring { cage:  6, phys_lane_base:   5, lp_base:   5, rx_pol_4b: 0x000b, tx_pol_4b: 0x000f, rx_lane_map: 0x2103, tx_lane_map: 0x3210, serdes_if_type: 14 },
    BoardCageWiring { cage:  7, phys_lane_base:   9, lp_base:   9, rx_pol_4b: 0x000e, tx_pol_4b: 0x0006, rx_lane_map: 0x1302, tx_lane_map: 0x0213, serdes_if_type: 14 },
    BoardCageWiring { cage:  8, phys_lane_base:  13, lp_base:  13, rx_pol_4b: 0x000d, tx_pol_4b: 0x000f, rx_lane_map: 0x2031, tx_lane_map: 0x3210, serdes_if_type: 14 },
    BoardCageWiring { cage:  9, phys_lane_base:  17, lp_base:  17, rx_pol_4b: 0x000c, tx_pol_4b: 0x000c, rx_lane_map: 0x1302, tx_lane_map: 0x0123, serdes_if_type: 14 },
    BoardCageWiring { cage: 10, phys_lane_base:  21, lp_base:  21, rx_pol_4b: 0x0006, tx_pol_4b: 0x000f, rx_lane_map: 0x1032, tx_lane_map: 0x3210, serdes_if_type: 14 },
    BoardCageWiring { cage: 11, phys_lane_base:  25, lp_base:  25, rx_pol_4b: 0x0003, tx_pol_4b: 0x0009, rx_lane_map: 0x1302, tx_lane_map: 0x0213, serdes_if_type: 14 },
    BoardCageWiring { cage: 12, phys_lane_base:  37, lp_base:  37, rx_pol_4b: 0x0004, tx_pol_4b: 0x000f, rx_lane_map: 0x2103, tx_lane_map: 0x3210, serdes_if_type: 14 },
    BoardCageWiring { cage: 13, phys_lane_base:  49, lp_base:  49, rx_pol_4b: 0x0003, tx_pol_4b: 0x0009, rx_lane_map: 0x1302, tx_lane_map: 0x0213, serdes_if_type: 14 },
    BoardCageWiring { cage: 14, phys_lane_base:  53, lp_base:  53, rx_pol_4b: 0x0004, tx_pol_4b: 0x0000, rx_lane_map: 0x2103, tx_lane_map: 0x3210, serdes_if_type: 14 },
    BoardCageWiring { cage: 15, phys_lane_base:  57, lp_base:  57, rx_pol_4b: 0x0003, tx_pol_4b: 0x0006, rx_lane_map: 0x1302, tx_lane_map: 0x0213, serdes_if_type: 14 },
    BoardCageWiring { cage: 16, phys_lane_base:  61, lp_base:  61, rx_pol_4b: 0x0004, tx_pol_4b: 0x000f, rx_lane_map: 0x2103, tx_lane_map: 0x3210, serdes_if_type: 14 },
    BoardCageWiring { cage: 17, phys_lane_base:  65, lp_base:  67, rx_pol_4b: 0x000c, tx_pol_4b: 0x000c, rx_lane_map: 0x3120, tx_lane_map: 0x3210, serdes_if_type: 14 },
    BoardCageWiring { cage: 18, phys_lane_base:  69, lp_base:  71, rx_pol_4b: 0x0001, tx_pol_4b: 0x0000, rx_lane_map: 0x2301, tx_lane_map: 0x0123, serdes_if_type: 14 },
    BoardCageWiring { cage: 19, phys_lane_base:  73, lp_base:  75, rx_pol_4b: 0x000c, tx_pol_4b: 0x0009, rx_lane_map: 0x3120, tx_lane_map: 0x3120, serdes_if_type: 14 },
    BoardCageWiring { cage: 20, phys_lane_base:  77, lp_base:  79, rx_pol_4b: 0x000b, tx_pol_4b: 0x0009, rx_lane_map: 0x0321, tx_lane_map: 0x0213, serdes_if_type: 14 },
    BoardCageWiring { cage: 21, phys_lane_base:  93, lp_base:  95, rx_pol_4b: 0x0003, tx_pol_4b: 0x0009, rx_lane_map: 0x3120, tx_lane_map: 0x3120, serdes_if_type: 14 },
    BoardCageWiring { cage: 22, phys_lane_base: 101, lp_base: 103, rx_pol_4b: 0x000b, tx_pol_4b: 0x000e, rx_lane_map: 0x0321, tx_lane_map: 0x0321, serdes_if_type: 14 },
    BoardCageWiring { cage: 23, phys_lane_base: 105, lp_base: 107, rx_pol_4b: 0x0003, tx_pol_4b: 0x0009, rx_lane_map: 0x3120, tx_lane_map: 0x3120, serdes_if_type: 14 },
    BoardCageWiring { cage: 24, phys_lane_base: 109, lp_base: 111, rx_pol_4b: 0x0004, tx_pol_4b: 0x000f, rx_lane_map: 0x0321, tx_lane_map: 0x0123, serdes_if_type: 14 },
    BoardCageWiring { cage: 25, phys_lane_base: 113, lp_base: 115, rx_pol_4b: 0x000b, tx_pol_4b: 0x0004, rx_lane_map: 0x3120, tx_lane_map: 0x0312, serdes_if_type: 14 },
    BoardCageWiring { cage: 26, phys_lane_base: 117, lp_base: 119, rx_pol_4b: 0x0007, tx_pol_4b: 0x000f, rx_lane_map: 0x1320, tx_lane_map: 0x0123, serdes_if_type: 14 },
    BoardCageWiring { cage: 27, phys_lane_base: 121, lp_base: 123, rx_pol_4b: 0x000a, tx_pol_4b: 0x0009, rx_lane_map: 0x0123, tx_lane_map: 0x3120, serdes_if_type: 14 },
    BoardCageWiring { cage: 28, phys_lane_base: 125, lp_base: 127, rx_pol_4b: 0x0004, tx_pol_4b: 0x0000, rx_lane_map: 0x0321, tx_lane_map: 0x0123, serdes_if_type: 14 },
    BoardCageWiring { cage: 29, phys_lane_base:  81, lp_base:  83, rx_pol_4b: 0x0004, tx_pol_4b: 0x000e, rx_lane_map: 0x3120, tx_lane_map: 0x3201, serdes_if_type: 14 },
    BoardCageWiring { cage: 30, phys_lane_base:  85, lp_base:  87, rx_pol_4b: 0x000b, tx_pol_4b: 0x000f, rx_lane_map: 0x0321, tx_lane_map: 0x0123, serdes_if_type: 13 },
    BoardCageWiring { cage: 31, phys_lane_base:  89, lp_base:  91, rx_pol_4b: 0x0005, tx_pol_4b: 0x000f, rx_lane_map: 0x0123, tx_lane_map: 0x3210, serdes_if_type: 13 },
    BoardCageWiring { cage: 32, phys_lane_base:  97, lp_base:  99, rx_pol_4b: 0x0005, tx_pol_4b: 0x000c, rx_lane_map: 0x0321, tx_lane_map: 0x0312, serdes_if_type: 14 },
];

pub fn qct_t7032_ix7_cage(cage: u8) -> Option<&'static BoardCageWiring> {
    QCT_T7032_IX7_CAGES.iter().find(|c| c.cage == cage)
}

pub fn qct_t7032_ix7_cage_by_phys_lane(phys_lane: u16) -> Option<(&'static BoardCageWiring, u8)> {
    QctT7032Ix7.cage_by_phys_lane(phys_lane)
}

pub struct QctT7032Ix7;

impl QctT7032Ix7 {
    fn render_cages_internal(
        &self,
        base_bcm_text: &str,
        cages: &[CageConfig],
    ) -> (String, Vec<PortEntry>) {
        let mut out = strip_per_port_bcm_keys(base_bcm_text);

        struct ResolvedIx7Port {
            sdk_intf: String,
            lp: u16,
            phys_lane: u16,
            split: CageSplit,
            subport: u8,
            speed_gbps: u32,
            rx_pol_4b: u16,
            tx_pol_4b: u16,
            rx_lane_map: u16,
            tx_lane_map: u16,
            autoneg: bool,
            duplex_full: bool,
            serdes_if_type: u8,
        }

        let mut resolved = Vec::new();
        let mut porttab = Vec::new();
        let mut xport_words = [0u32; 5];

        for cc in cages {
            let Some(wiring) = self.cage_wiring(cc.cage) else {
                continue;
            };
            let sub_count: u8 = match cc.split {
                CageSplit::Unfanned1x => 1,
                CageSplit::Split2x => 2,
                CageSplit::Split4x => 4,
            };
            for s in 0..sub_count {
                let linux_intf = match cc.split {
                    CageSplit::Unfanned1x => format!("swp{}", cc.cage),
                    CageSplit::Split2x | CageSplit::Split4x => format!("swp{}s{}", cc.cage, s),
                };
                let lp = wiring.lp_base + (s as u16);
                if self.non_port_valid_bits().contains(&lp) {
                    eprintln!(
                        "WARN: skipping IX7 cage {} ({:?}) subport {}: logical port {} collides with NON_PORT_VALID_BITS",
                        cc.cage, cc.split, s, lp
                    );
                    continue;
                }
                let Ok(logical_port) = LogicalPort::try_new(lp as i32) else {
                    eprintln!(
                        "WARN: skipping IX7 cage {} ({:?}) subport {}: invalid logical port {}",
                        cc.cage, cc.split, s, lp
                    );
                    continue;
                };
                let phys_lane = match cc.split {
                    CageSplit::Unfanned1x => wiring.phys_lane_base,
                    CageSplit::Split2x => wiring.phys_lane_base + (s as u16) * 2,
                    CageSplit::Split4x => wiring.phys_lane_base + (s as u16),
                };
                let sdk_intf = if cc.speed_gbps >= 100 {
                    format!("ce{}", lp)
                } else {
                    format!("xe{}", lp)
                };
                let serdes_if_type = if cc.speed_gbps >= 40 { 14 } else { 13 };
                set_pbmp_bit(&mut xport_words, lp as usize);
                porttab.push(PortEntry {
                    linux_intf,
                    sdk_intf: sdk_intf.clone(),
                    unit: 0,
                    is_fabric: false,
                    logical_port,
                    num_ganged_ports: 1,
                    is_loopback: false,
                });
                resolved.push(ResolvedIx7Port {
                    sdk_intf,
                    lp,
                    phys_lane,
                    split: cc.split,
                    subport: s,
                    speed_gbps: cc.speed_gbps,
                    rx_pol_4b: wiring.rx_pol_4b,
                    tx_pol_4b: wiring.tx_pol_4b,
                    rx_lane_map: wiring.rx_lane_map,
                    tx_lane_map: wiring.tx_lane_map,
                    autoneg: cc.subports.get(s as usize).map(|sp| sp.autoneg).unwrap_or(cc.autoneg),
                    duplex_full: cc.subports.get(s as usize).map(|sp| sp.duplex_full).unwrap_or(cc.duplex_full),
                    serdes_if_type,
                });
            }
        }

        let mut valid_words = xport_words;
        for &bit in self.non_port_valid_bits() {
            set_pbmp_bit(&mut valid_words, usize::from(bit));
        }
        let xport_hex = format_pbmp_hex(&xport_words);
        let valid_hex = format_pbmp_hex(&valid_words);

        let _ = writeln!(out, "pbmp_xport_xe.0={}", xport_hex);
        let _ = writeln!(out, "pbmp_valid.0={}", valid_hex);
        let _ = writeln!(out, "pbmp_oversubscribe.0={}", xport_hex);

        for p in &resolved {
            let _ = writeln!(out, "dport_map_port_{}.0={}", p.lp, p.lp);
        }
        for p in &resolved {
            let _ = writeln!(out, "portmap_{}.0={}:{}", p.lp, p.phys_lane, p.speed_gbps);
            let (lanes, base_shift): (u16, u8) = match p.split {
                CageSplit::Unfanned1x => (4, 0),
                CageSplit::Split2x => (2, p.subport * 2),
                CageSplit::Split4x => (1, p.subport),
            };
            for lane_off in 0..lanes {
                let pl = p.phys_lane + lane_off;
                let bit = (p.rx_pol_4b >> (base_shift + lane_off as u8)) & 1;
                let _ = writeln!(
                    out,
                    "phy_chain_rx_polarity_flip_physical{{{}.0}}=0x{:x}",
                    pl, bit
                );
            }
            for lane_off in 0..lanes {
                let pl = p.phys_lane + lane_off;
                let bit = (p.tx_pol_4b >> (base_shift + lane_off as u8)) & 1;
                let _ = writeln!(
                    out,
                    "phy_chain_tx_polarity_flip_physical{{{}.0}}=0x{:x}",
                    pl, bit
                );
            }
            let _ = writeln!(
                out,
                "phy_chain_rx_lane_map_physical{{{}.0}}=0x{:04x}",
                p.phys_lane, p.rx_lane_map
            );
            let _ = writeln!(
                out,
                "phy_chain_tx_lane_map_physical{{{}.0}}=0x{:04x}",
                p.phys_lane, p.tx_lane_map
            );
        }
        for p in &resolved {
            let _ = writeln!(out, "port_init_autoneg_{}={}", p.lp, u8::from(p.autoneg));
            let _ = writeln!(
                out,
                "port_init_duplex_{}={}",
                p.lp,
                u8::from(p.duplex_full)
            );
        }
        for p in &resolved {
            let _ = writeln!(out, "serdes_if_type_{}={}", p.lp, p.serdes_if_type);
        }

        let buf_ports: Vec<(String, u32)> = resolved
            .iter()
            .map(|p| (p.sdk_intf.clone(), p.speed_gbps))
            .collect();
        write_port_buffer_config(&mut out, &buf_ports);

        (out, porttab)
    }

    fn validate_fw_path_for_diag(path: &Path) -> Result<&str, SdkError> {
        let s = path.to_str().ok_or_else(|| {
            SdkError::new(
                "validate_fw_path_for_diag",
                -4,
                format!("non-UTF-8 firmware path: {}", path.display()),
            )
        })?;
        if s.is_empty()
            || !s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ':'))
        {
            return Err(SdkError::new(
                "validate_fw_path_for_diag",
                -4,
                format!(
                    "unsafe characters or whitespace in BCM56870 firmware path: {:?}",
                    s
                ),
            ));
        }
        Ok(s)
    }

    fn assert_qsfp_power(gpio_root: &Path) -> Result<bool, String> {
        for attr in ["qsfp28_power_enable/value", "qsfp_power_enable/value"] {
            let p = gpio_root.join(attr);
            if p.exists() {
                fs::write(&p, b"1\n")
                    .map_err(|e| format!("assert {}: {}", p.display(), e))?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl SwitchBoard for QctT7032Ix7 {
    fn id(&self) -> &'static str {
        "qct-t7032-ix7"
    }

    fn name(&self) -> &'static str {
        "QCT T7032-IX7"
    }

    fn pci_device_id(&self) -> u16 {
        0xb870
    }

    fn matches_sysfs_at(&self, sysfs_root: &Path) -> bool {
        let pci_ids = find_broadcom_pci_device_ids(sysfs_root);
        if pci_ids.contains(&self.pci_device_id()) {
            return true;
        }
        let known_other_asic = crate::boards::ALL_BOARDS
            .iter()
            .any(|b| b.id() != self.id() && pci_ids.contains(&b.pci_device_id()));
        if known_other_asic {
            return false;
        }
        sysfs_root.join("bus/i2c/devices/16-0054").exists()
            && !sysfs_root.join("bus/i2c/devices/20-0054").exists()
    }

    fn matches_config_bcm(&self, raw: &str) -> bool {
        for raw_line in raw.lines() {
            let t = raw_line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = t.split_once('=') {
                let kt = k.trim();
                let vt = v.trim();
                if (kt == "riot_enable" && vt == "1")
                    || (kt == "core_clock_frequency" && vt == "1525")
                    || kt.starts_with("phy_chain_rx_polarity_flip_physical")
                {
                    return true;
                }
            }
        }
        false
    }

    fn cages(&self) -> &'static [BoardCageWiring] {
        &QCT_T7032_IX7_CAGES
    }

    fn non_port_valid_bits(&self) -> &'static [u16] {
        &NON_PORT_VALID_BITS
    }

    fn validate_cages(&self, cages: &[CageConfig]) -> Result<(), String> {
        for cc in cages {
            let Some(wiring) = self.cage_wiring(cc.cage) else {
                return Err(format!("IX7 unknown cage {}", cc.cage));
            };
            let sub_count: u8 = match cc.split {
                CageSplit::Unfanned1x => 1,
                CageSplit::Split2x => 2,
                CageSplit::Split4x => 4,
            };
            for s in 0..sub_count {
                let lp = wiring.lp_base + u16::from(s);
                if self.non_port_valid_bits().contains(&lp) {
                    return Err(format!(
                        "IX7 cage {} ({:?}) subport {} maps to reserved logical port {} (collides with NON_PORT_VALID_BITS)",
                        cc.cage, cc.split, s, lp
                    ));
                }
                LogicalPort::try_new(i32::from(lp)).map_err(|e| {
                    format!("IX7 cage {} ({:?}) subport {}: {}", cc.cage, cc.split, s, e)
                })?;
            }
        }
        Ok(())
    }

    fn render_bcm_config(&self, base_bcm: &str, devlink: &DevlinkConfig) -> Result<String, String> {
        let (rendered, _) = self.render_bcm_config_and_porttab(base_bcm, devlink)?;
        Ok(rendered)
    }

    fn render_bcm_config_and_porttab(
        &self,
        base_bcm: &str,
        devlink: &DevlinkConfig,
    ) -> Result<(String, Vec<PortEntry>), String> {
        let cages = devlink.resolve_cages()?;
        self.validate_cages(&cages)?;
        Ok(self.render_cages_internal(base_bcm, &cages))
    }

    fn init_asic(&self, unit: i32, ops: &mut dyn SdkInitOps) -> Result<(), SdkError> {
        let fw = resolve_bcm56870_firmware_paths(ops.config_file(), &[])
            .map_err(|e| SdkError::new("resolve_bcm56870_firmware_paths", -7, e))?;
        let cmh = Self::validate_fw_path_for_diag(&fw.cmh)?;
        let cch = Self::validate_fw_path_for_diag(&fw.cch)?;
        let ceh = Self::validate_fw_path_for_diag(&fw.ceh)?;
        let cih = Self::validate_fw_path_for_diag(&fw.cih)?;
        let linkscan_led_fw = Self::validate_fw_path_for_diag(&fw.linkscan_led_fw)?;
        let custom_led = Self::validate_fw_path_for_diag(&fw.custom_led)?;
        let cmds = [
            "init soc".to_string(),
            format!("cancun load {}", cmh),
            format!("cancun load {}", cch),
            format!("cancun load {}", ceh),
            format!("m0 load 0 0x0 {}", linkscan_led_fw),
            format!("m0 load 0 0x3800 {}", custom_led),
            "init misc".to_string(),
            format!("cancun load {}", cih),
            "init mmu".to_string(),
            "init bcm".to_string(),
        ];
        for cmd in &cmds {
            ops.run_diag_cmd(unit, cmd)?;
        }
        for cmd in ["led start", "led auto on", "l2mode Interval=3000000"] {
            if let Err(e) = ops.run_diag_cmd(unit, cmd) {
                eprintln!("WARN: {} '{}' failed (non-fatal): {}", self.name(), cmd, e);
            }
        }
        eprintln!(
            "INFO: initialised {} (BCM56870) with Cancun + CMICx M0 firmware",
            self.name()
        );
        Ok(())
    }

    fn install_broadcast_arp_station(&self) -> bool {
        false
    }

    fn needs_underlay_l2_station(&self) -> bool {
        true
    }

    fn l3_ttl_punt_stat_id(&self) -> Option<u32> {
        Some(ffi::bcm_stat_val_e_snmpBcmCustomReceive9)
    }

    fn configure_drop_counters(&self, unit: i32, ops: &mut dyn SdkStatOps) -> Result<(), SdkError> {
        let slots: [(&str, u32, &[u32]); 7] = [
            (
                "RDBGC3:RIPD4",
                ffi::bcm_stat_val_e_snmpBcmCustomReceive3,
                &[BCM_DBG_CNT_TRIG_RIPD4],
            ),
            (
                "RDBGC4:RIPD6",
                ffi::bcm_stat_val_e_snmpBcmCustomReceive4,
                &[BCM_DBG_CNT_TRIG_RIPD6],
            ),
            (
                "RDBGC5:VLANDR",
                ffi::bcm_stat_val_e_snmpBcmCustomReceive5,
                &[
                    BCM_DBG_CNT_TRIG_RX_VLAN_MISMATCH,
                    BCM_DBG_CNT_TRIG_RX_VLAN_MEMBER_MISMATCH,
                    BCM_DBG_CNT_TRIG_RX_TPID_MISMATCH,
                    BCM_DBG_CNT_TRIG_RX_PRIVATE_VLAN_MISMATCH,
                ],
            ),
            (
                "RDBGC6:RDROP",
                ffi::bcm_stat_val_e_snmpBcmCustomReceive6,
                &[BCM_DBG_CNT_TRIG_RDROP],
            ),
            (
                "RDBGC7:RFILDR",
                ffi::bcm_stat_val_e_snmpBcmCustomReceive7,
                &[BCM_DBG_CNT_TRIG_RFILDR],
            ),
            (
                "RDBGC8:RPORTD|PDISC",
                ffi::bcm_stat_val_e_snmpBcmCustomReceive8,
                &[BCM_DBG_CNT_TRIG_RPORTD, BCM_DBG_CNT_TRIG_PDISC],
            ),
            (
                "RDBGC9:RX_L3_TTL_ERROR",
                ffi::bcm_stat_val_e_snmpBcmCustomReceive9,
                &[BCM_DBG_CNT_TRIG_RX_L3_TTL_ERROR],
            ),
        ];
        for (name, stat_id, triggers) in slots {
            let _ = ops.stat_custom_delete_all(unit, 0, stat_id)?;
            for &trigger in triggers {
                let applied = ops.stat_custom_add(unit, 0, stat_id, trigger)?;
                if !applied {
                    eprintln!(
                        "INFO: stat_custom_add {} trigger={} unavailable (skipped)",
                        name, trigger
                    );
                }
            }
        }
        Ok(())
    }

    fn ecmp_allocator_params(&self) -> EcmpAllocatorParams {
        EcmpAllocatorParams {
            base_id: 202_304,
            step: 2,
        }
    }

    fn onie_eeprom_paths(&self) -> &'static [&'static str] {
        &ONIE_EEPROM_PATHS
    }

    fn qsfp_eeprom_path_at(
        &self,
        sysfs_root: &Path,
        runtime_dir: Option<&Path>,
        cage: u8,
    ) -> PathBuf {
        if let Some(dir) = runtime_dir {
            let rt_path = dir.join(format!("qsfp-{}/eeprom", cage));
            if rt_path.exists() {
                return rt_path;
            }
        }
        let bus = QSFP_EEPROM_BUS_OFFSET + u16::from(cage);
        sysfs_root.join(format!("bus/i2c/devices/{}-0050/eeprom", bus))
    }

    fn init_chassis_hw(&self, state: &mut ChassisHwState) -> Result<(), String> {
        let gpio_root = state.sysfs_root.join("class/gpio");
        let qsfp_power_asserted = Self::assert_qsfp_power(&gpio_root)?;
        let qsfp_cplds_deasserted = deassert_qsfp_cplds(&state.sysfs_root, &QSFP_CPLD_BUS_ADDRS);
        state.status = PlatformStatus {
            gpio_chips_found: 0,
            qsfp_power_asserted,
            qsfp_cplds_deasserted,
            fan_pwm_pct: 0,
            max_temp_mc: 35_000,
            watchdog_kicked: false,
        };
        Ok(())
    }

    fn poll_chassis_hw(&self, state: &mut ChassisHwState) -> Result<(), String> {
        state.status.max_temp_mc = 35_000;
        state.status.fan_pwm_pct = 0;
        state.status.watchdog_kicked = false;
        Ok(())
    }

    fn read_qsfp_presence_mask(&self) -> Option<u32> {
        self.read_qsfp_presence_mask_at(Path::new("/sys"))
    }

    fn read_qsfp_presence_mask_at(&self, sysfs_root: &Path) -> Option<u32> {
        read_qsfp_cpld_presence_mask(sysfs_root, &QSFP_CPLD_BUS_ADDRS)
    }

    fn reset_qsfp_cage_hw(&self, cage: u8, pulse: bool) -> Result<String, String> {
        self.reset_qsfp_cage_hw_at(Path::new("/sys"), cage, pulse)
    }

    fn reset_qsfp_cage_hw_at(
        &self,
        sysfs_root: &Path,
        cage: u8,
        pulse: bool,
    ) -> Result<String, String> {
        reset_qsfp_cpld_cage(sysfs_root, &QSFP_CPLD_BUS_ADDRS, cage, pulse)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boards::{
        QctT7032Ix1, detect_board_from_config_bcm, detect_board_from_sysfs_at,
    };
    use crate::config::{
        CageSplit, RefConfig, check_breakout_drift, derive_porttab_from_config_bcm,
        parse_config_bcm, parse_devlink_conf, parse_interfaces_text_with_base,
        parse_running_bcm_cages,
    };
    use crate::platform::{PlatformManager, discover_base_mac_from_sysfs, discover_base_mac_from_sysfs_with_runtime};
    use crate::sdk::DryRunBackend;
    use crate::state::SwitchReconciler;
    use crate::sdk::DataplaneBackend;
    use crate::types::{BridgeVid, CreatableEgress, DynamicEgressId, EcmpPaths, LogicalPort, RifId, RifVlan, UnicastMac};

    #[test]
    fn detects_switch_board_from_pci_and_i2c_sysfs() {
        let root = std::env::temp_dir().join(format!("lypy-detect-board-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        assert_eq!(detect_board_from_sysfs_at(&root).id(), QctT7032Ix1.id());

        fs::create_dir_all(root.join("bus/i2c/devices/16-0054")).unwrap();
        assert_eq!(detect_board_from_sysfs_at(&root).id(), QctT7032Ix7.id());
        assert!(!QctT7032Ix1.matches_sysfs_at(&root));
        assert!(QctT7032Ix7.matches_sysfs_at(&root));

        let pci0 = root.join("bus/pci/devices/0000:02:00.0");
        fs::create_dir_all(&pci0).unwrap();
        fs::write(pci0.join("vendor"), b"0x14e4\n").unwrap();
        fs::write(pci0.join("device"), b"0xb960\n").unwrap();
        assert_eq!(detect_board_from_sysfs_at(&root).id(), QctT7032Ix1.id());
        assert!(QctT7032Ix1.matches_sysfs_at(&root));
        assert!(!QctT7032Ix7.matches_sysfs_at(&root));

        fs::write(pci0.join("device"), b"0xb870\n").unwrap();
        let detected = detect_board_from_sysfs_at(&root);
        assert_eq!(detected.id(), QctT7032Ix7.id());
        assert_eq!(detected.pci_device_id(), 0xb870);
        assert!(detected.qsfp_eeprom_path_at(&root, None, 1).ends_with("bus/i2c/devices/31-0050/eeprom"));
        assert!(detected.qsfp_eeprom_path_at(&root, None, 32).ends_with("bus/i2c/devices/62-0050/eeprom"));
        assert_eq!(detected.onie_eeprom_paths(), ["/sys/bus/i2c/devices/16-0054/eeprom"]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn qct_t7032_ix7_wiring_table_lookup() {
        assert_eq!(QCT_T7032_IX7_CAGES.len(), 32);
        for cage in 1..=32u8 {
            let c = qct_t7032_ix7_cage(cage).unwrap();
            assert_eq!(c.cage, cage);
            assert_eq!(QctT7032Ix7.cage_wiring(cage), Some(c));
        }

        let c1 = qct_t7032_ix7_cage(1).unwrap();
        assert_eq!(c1.phys_lane_base, 29);
        assert_eq!(c1.lp_base, 29);
        assert_eq!(c1.rx_pol_4b, 0x000c);
        assert_eq!(c1.tx_pol_4b, 0x000d);

        let c17 = qct_t7032_ix7_cage(17).unwrap();
        assert_eq!(c17.phys_lane_base, 65);
        assert_eq!(c17.lp_base, 67);

        let c32 = qct_t7032_ix7_cage(32).unwrap();
        assert_eq!(c32.phys_lane_base, 97);
        assert_eq!(c32.lp_base, 99);
        assert_eq!(c32.serdes_if_type, 14);

        let (found1, off1) = qct_t7032_ix7_cage_by_phys_lane(31).unwrap();
        assert_eq!(found1.cage, 1);
        assert_eq!(off1, 2);

        let (found32, off32) = QctT7032Ix7.cage_by_phys_lane(97).unwrap();
        assert_eq!(found32.cage, 32);
        assert_eq!(off32, 0);

        assert_eq!(qct_t7032_ix7_cage(0), None);
        assert_eq!(qct_t7032_ix7_cage(33), None);
        assert_eq!(qct_t7032_ix7_cage_by_phys_lane(0), None);
    }

    #[test]
    fn detects_and_renders_qct_ix7_bcm_config_and_breakout_drift() {
        assert_eq!(detect_board_from_config_bcm("l3_alpm_enable=2\n").id(), QctT7032Ix1.id());
        assert_eq!(detect_board_from_config_bcm("riot_enable=1\n").id(), QctT7032Ix7.id());
        assert_eq!(detect_board_from_config_bcm("core_clock_frequency=1525\n").id(), QctT7032Ix7.id());
        assert_eq!(
            detect_board_from_config_bcm("phy_chain_rx_polarity_flip_physical{29.0}=0x0\n").id(),
            QctT7032Ix7.id()
        );

        let devlink_txt = "port split swp1 count 4\nport split swp2 count 4\nport split swp3 count 4\nport split swp30 count 4\nport split swp31 count 4\n";
        let splits = parse_devlink_conf(devlink_txt).unwrap();
        let intf_txt = "iface swp32 inet manual\n    link-speed 40000\n";
        let intf = parse_interfaces_text_with_base(intf_txt, Path::new("/etc/network")).unwrap();
        let devlink = DevlinkConfig::from_parts(splits, intf);

        let base_ix7 = "mdio_output_delay=15
core_clock_frequency=1525
riot_enable=1
portmap_999.0=1:10
phy_chain_rx_polarity_flip_physical{999.0}=0x1
phy_chain_tx_lane_map_physical{999.0}=0x0123
buf.queue0.guarantee_xe999=2
pbmp_xport_xe.0=0x1
";
        let (generated, porttab) = QctT7032Ix7
            .render_bcm_config_and_porttab(base_ix7, &devlink)
            .unwrap();
        let params = parse_config_bcm(&generated);

        assert!(!params.contains_key("portmap_999.0"));
        assert!(!params.contains_key("phy_chain_rx_polarity_flip_physical{999.0}"));
        assert!(!params.contains_key("phy_chain_tx_lane_map_physical{999.0}"));
        assert!(!params.contains_key("buf.queue0.guarantee_xe999"));

        assert_eq!(
            params.get("pbmp_xport_xe.0").map(String::as_str),
            Some("0x88888888ff88888822223e3fe2222222")
        );
        assert_eq!(
            params.get("pbmp_valid.0").map(String::as_str),
            Some("0xf88888888ff88888f22223e3fe2222223")
        );
        assert_eq!(
            params.get("pbmp_oversubscribe.0").map(String::as_str),
            Some("0x88888888ff88888822223e3fe2222222")
        );

        assert_eq!(porttab.len(), 47);
        assert!(porttab.iter().any(|p| p.linux_intf == "swp1s0" && p.sdk_intf == "xe29" && p.logical_port.as_raw() == 29));
        assert!(porttab.iter().any(|p| p.linux_intf == "swp4" && p.sdk_intf == "ce45" && p.logical_port.as_raw() == 45));
        assert!(porttab.iter().any(|p| p.linux_intf == "swp5" && p.sdk_intf == "ce1" && p.logical_port.as_raw() == 1));
        assert!(porttab.iter().any(|p| p.linux_intf == "swp17" && p.sdk_intf == "ce67" && p.logical_port.as_raw() == 67));
        assert!(porttab.iter().any(|p| p.linux_intf == "swp32" && p.sdk_intf == "xe99" && p.logical_port.as_raw() == 99));

        assert_eq!(params.get("phy_chain_rx_polarity_flip_physical{29.0}").map(String::as_str), Some("0x0"));
        assert_eq!(params.get("phy_chain_rx_polarity_flip_physical{31.0}").map(String::as_str), Some("0x1"));
        assert_eq!(params.get("phy_chain_tx_polarity_flip_physical{30.0}").map(String::as_str), Some("0x0"));
        assert_eq!(params.get("phy_chain_rx_lane_map_physical{29.0}").map(String::as_str), Some("0x1302"));
        assert_eq!(params.get("phy_chain_tx_lane_map_physical{29.0}").map(String::as_str), Some("0x1230"));
        assert_eq!(params.get("serdes_if_type_29").map(String::as_str), Some("13"));

        assert_eq!(params.get("portmap_45.0").map(String::as_str), Some("45:100"));
        assert_eq!(params.get("phy_chain_rx_polarity_flip_physical{47.0}").map(String::as_str), Some("0x1"));
        assert_eq!(params.get("phy_chain_rx_polarity_flip_physical{48.0}").map(String::as_str), Some("0x0"));
        assert_eq!(params.get("phy_chain_rx_lane_map_physical{45.0}").map(String::as_str), Some("0x2103"));
        assert!(!params.contains_key("phy_chain_rx_lane_map_physical{46.0}"));
        assert_eq!(params.get("serdes_if_type_45").map(String::as_str), Some("14"));
        assert_eq!(params.get("serdes_if_type_99").map(String::as_str), Some("14"));
        assert_eq!(params.get("buf.queue0.guarantee_xe99").map(String::as_str), Some("8"));
        assert_eq!(params.get("buf.prigroup0.guarantee_ce45").map(String::as_str), Some("1150"));

        let parsed_cages = parse_running_bcm_cages(&generated);
        assert_eq!(parsed_cages.len(), 32);
        assert_eq!(parsed_cages.get(&1), Some(&(CageSplit::Split4x, 10)));
        assert_eq!(parsed_cages.get(&4), Some(&(CageSplit::Unfanned1x, 100)));
        assert_eq!(parsed_cages.get(&32), Some(&(CageSplit::Unfanned1x, 40)));

        let derived_pt = derive_porttab_from_config_bcm(&params).unwrap();
        assert_eq!(derived_pt.len(), 47);
        assert!(derived_pt.iter().any(|p| p.linux_intf == "swp4" && p.sdk_intf == "ce45" && p.logical_port.as_raw() == 45));
        assert!(derived_pt.iter().any(|p| p.linux_intf == "swp17" && p.sdk_intf == "ce67" && p.logical_port.as_raw() == 67));
        assert!(derived_pt.iter().any(|p| p.linux_intf == "swp32" && p.sdk_intf == "xe99" && p.logical_port.as_raw() == 99));

        let tmp = std::env::temp_dir().join(format!("lypy-ix7-drift-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("etc/network")).unwrap();
        let running_path = tmp.join("running.bcm");
        let devlink_path = tmp.join("etc/devlink.conf");
        let intf_path = tmp.join("etc/network/interfaces");
        fs::write(&running_path, &generated).unwrap();
        fs::write(&devlink_path, devlink_txt).unwrap();
        fs::write(&intf_path, intf_txt).unwrap();
        assert!(check_breakout_drift(&running_path, &devlink_path, &intf_path).unwrap().is_empty());

        fs::write(&intf_path, "iface swp32 inet manual\n    link-speed 100000\n").unwrap();
        let drifts = check_breakout_drift(&running_path, &devlink_path, &intf_path).unwrap();
        assert_eq!(drifts.len(), 1);
        assert_eq!(drifts[0].cage, 32);
        assert_eq!(drifts[0].running, (CageSplit::Unfanned1x, 40));
        assert_eq!(drifts[0].desired, (CageSplit::Unfanned1x, 100));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_interfaces_swp32_without_inet_renders_40g_on_ix7() {
        let tmp = std::env::temp_dir().join(format!("lypy-ix7-swp32-40g-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("etc/lypy-switchd")).unwrap();
        fs::create_dir_all(tmp.join("etc/network")).unwrap();

        fs::write(
            tmp.join("etc/devlink.conf"),
            "port split swp1 count 4\nport split swp2 count 4\nport split swp3 count 4\nport split swp30 count 4\nport split swp31 count 4\n",
        )
        .unwrap();
        fs::write(
            tmp.join("etc/network/interfaces"),
            "auto swp32\niface swp32\n    link-speed 40000\n\nauto swp32.100\niface swp32.100 inet\n    vrf internet\n",
        )
        .unwrap();
        fs::write(
            tmp.join("etc/lypy-switchd/config.bcm"),
            "core_clock_frequency=1525\nriot_enable=1\n",
        )
        .unwrap();

        let cfg = RefConfig::load_from_dir(&tmp).unwrap();
        let _ = fs::remove_dir_all(&tmp);

        let generated = cfg.generated_bcm_text.as_deref().expect("generated_bcm_text present");
        assert_eq!(cfg.bcm_params.get("portmap_99.0").map(String::as_str), Some("97:40"));
        assert_eq!(cfg.bcm_params.get("buf.queue0.guarantee_xe99").map(String::as_str), Some("8"));
        assert_eq!(cfg.bcm_params.get("buf.prigroup0.guarantee_xe99").map(String::as_str), Some("460"));
        assert!(!cfg.bcm_params.contains_key("buf.queue0.guarantee_ce99"));
        assert!(generated.contains("portmap_99.0=97:40"));
        assert!(cfg.porttab.iter().any(|p| p.linux_intf == "swp32" && p.sdk_intf == "xe99" && p.logical_port.as_raw() == 99));
    }

    #[test]
    fn ix7_platform_manager_and_onie_eeprom_16_0054() {
        let root = std::env::temp_dir().join(format!("lypy-ix7-plat-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let pci0 = root.join("bus/pci/devices/0000:02:00.0");
        fs::create_dir_all(&pci0).unwrap();
        fs::write(pci0.join("vendor"), b"0x14e4\n").unwrap();
        fs::write(pci0.join("device"), b"0xb870\n").unwrap();

        // IX1-only 20-0023 GPIO chip must NOT be touched on IX7
        let chip_dir = root.join("bus/i2c/devices/20-0023/gpio/gpiochip512");
        fs::create_dir_all(&chip_dir).unwrap();
        fs::write(chip_dir.join("base"), b"512\n").unwrap();
        let ix1_pin = root.join("class/gpio/gpio517");
        fs::create_dir_all(&ix1_pin).unwrap();
        fs::write(ix1_pin.join("value"), b"0\n").unwrap();

        let pwr_dir = root.join("class/gpio/qsfp28_power_enable");
        fs::create_dir_all(&pwr_dir).unwrap();
        fs::write(pwr_dir.join("value"), b"0\n").unwrap();

        let p1 = root.join("bus/i2c/devices/14-0038/port-1");
        let p17 = root.join("bus/i2c/devices/15-0038/port-17");
        fs::create_dir_all(&p1).unwrap();
        fs::create_dir_all(&p17).unwrap();
        fs::write(p1.join("reset"), b"0\n").unwrap();
        fs::write(p1.join("lpmode"), b"1\n").unwrap();
        fs::write(p17.join("qsfp_reset"), b"0\n").unwrap();
        fs::write(p17.join("qsfp_lpmode"), b"1\n").unwrap();

        let mut eeprom = vec![0u8; 256];
        eeprom[0] = 0x11;
        eeprom[148..154].copy_from_slice(b"FS.COM");
        eeprom[168..180].copy_from_slice(b"QSFP28-100G-");
        let e31 = root.join("bus/i2c/devices/31-0050");
        let e62 = root.join("bus/i2c/devices/62-0050");
        fs::create_dir_all(&e31).unwrap();
        fs::create_dir_all(&e62).unwrap();
        fs::write(e31.join("eeprom"), &eeprom).unwrap();
        fs::write(e62.join("eeprom"), &eeprom).unwrap();

        let mut onie = Vec::new();
        onie.extend_from_slice(b"TlvInfo\0");
        onie.push(1);
        let tlvs = [0x24u8, 6, 0x02, 0x00, 0x00, 0x00, 0x02, 0x78];
        onie.extend_from_slice(&(tlvs.len() as u16).to_be_bytes());
        onie.extend_from_slice(&tlvs);
        let e16 = root.join("bus/i2c/devices/16-0054");
        fs::create_dir_all(&e16).unwrap();
        fs::write(e16.join("eeprom"), &onie).unwrap();

        let pm = PlatformManager::new(&root);
        assert_eq!(pm.board().id(), QctT7032Ix7.id());
        let status = pm.init_board().unwrap();
        assert!(status.qsfp_power_asserted);
        assert_eq!(status.qsfp_cplds_deasserted, 2);
        assert_eq!(status.max_temp_mc, 35_000);
        assert_eq!(status.fan_pwm_pct, 0);
        assert!(!status.watchdog_kicked);
        assert_eq!(fs::read_to_string(pwr_dir.join("value")).unwrap(), "1\n");
        assert_eq!(fs::read_to_string(ix1_pin.join("value")).unwrap(), "0\n");
        assert_eq!(fs::read_to_string(p1.join("reset")).unwrap(), "1\n");
        assert_eq!(fs::read_to_string(p1.join("lpmode")).unwrap(), "0\n");
        assert_eq!(fs::read_to_string(p17.join("qsfp_reset")).unwrap(), "1\n");
        assert_eq!(fs::read_to_string(p17.join("qsfp_lpmode")).unwrap(), "0\n");
        pm.disarm_watchdog().unwrap();

        let qsfps = pm.read_qsfp_eeproms();
        assert_eq!(qsfps.len(), 2);
        assert_eq!(qsfps[0].cage, 1);
        assert_eq!(qsfps[1].cage, 32);

        assert_eq!(
            discover_base_mac_from_sysfs(&root, None),
            [0x02, 0x00, 0x00, 0x00, 0x02, 0x78]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_i2c_symlinks_take_priority_with_sysfs_fallback() {
        let root = std::env::temp_dir().join(format!("lypy-runtime-i2c-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sysfs = root.join("sys");
        let rt = root.join("run_i2c");
        fs::create_dir_all(sysfs.join("bus/pci/devices/0000:02:00.0")).unwrap();
        fs::write(sysfs.join("bus/pci/devices/0000:02:00.0/vendor"), b"0x14e4\n").unwrap();
        fs::write(sysfs.join("bus/pci/devices/0000:02:00.0/device"), b"0xb870\n").unwrap();

        let mut sys_onie = Vec::new();
        sys_onie.extend_from_slice(b"TlvInfo\0");
        sys_onie.push(1);
        let sys_tlvs = [0x24u8, 6, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        sys_onie.extend_from_slice(&(sys_tlvs.len() as u16).to_be_bytes());
        sys_onie.extend_from_slice(&sys_tlvs);
        fs::create_dir_all(sysfs.join("bus/i2c/devices/16-0054")).unwrap();
        fs::write(sysfs.join("bus/i2c/devices/16-0054/eeprom"), &sys_onie).unwrap();

        let mut rt_onie = Vec::new();
        rt_onie.extend_from_slice(b"TlvInfo\0");
        rt_onie.push(1);
        let rt_tlvs = [0x24u8, 6, 0x02, 0x00, 0x00, 0x11, 0x22, 0x33];
        rt_onie.extend_from_slice(&(rt_tlvs.len() as u16).to_be_bytes());
        rt_onie.extend_from_slice(&rt_tlvs);
        fs::create_dir_all(&rt).unwrap();
        let rt_onie_file = rt.join("onie-eeprom");
        fs::write(&rt_onie_file, &rt_onie).unwrap();

        assert_eq!(
            discover_base_mac_from_sysfs_with_runtime(&sysfs, Some(&rt_onie_file), None),
            [0x02, 0x00, 0x00, 0x11, 0x22, 0x33]
        );
        let missing_rt = rt.join("missing-onie");
        assert_eq!(
            discover_base_mac_from_sysfs_with_runtime(&sysfs, Some(&missing_rt), None),
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]
        );

        let mut rt_eeprom = vec![0u8; 256];
        rt_eeprom[0] = 0x11;
        rt_eeprom[148..155].copy_from_slice(b"RUNTIME");
        fs::create_dir_all(rt.join("qsfp-1")).unwrap();
        fs::write(rt.join("qsfp-1/eeprom"), &rt_eeprom).unwrap();

        let mut sys_eeprom = vec![0u8; 256];
        sys_eeprom[0] = 0x11;
        sys_eeprom[148..154].copy_from_slice(b"SYSFS ");
        fs::create_dir_all(sysfs.join("bus/i2c/devices/62-0050")).unwrap();
        fs::write(sysfs.join("bus/i2c/devices/62-0050/eeprom"), &sys_eeprom).unwrap();

        let pm = PlatformManager::new(&sysfs);
        let qsfps = pm.read_qsfp_eeproms_with_runtime_dir(Some(&rt));
        assert_eq!(qsfps.len(), 2);
        assert_eq!(qsfps[0].cage, 1);
        assert_eq!(qsfps[0].vendor_name, "RUNTIME");
        assert_eq!(qsfps[1].cage, 32);
        assert_eq!(qsfps[1].vendor_name, "SYSFS");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_bcm56870_firmware_paths_prefers_sdk_dir_for_all_cancun_and_led_blobs() {
        let root = std::env::temp_dir().join(format!("lypy-ix7-fw-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let cfg_dir = root.join("cfg");
        let sdk_dir = root.join("sdk-bcm56870");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&sdk_dir).unwrap();

        let cfg_file = cfg_dir.join("config.bcm");
        fs::write(&cfg_file, b"").unwrap();

        let missing_dir = root.join("nonexistent");
        let err = resolve_bcm56870_firmware_paths_with_sdk_dir(
            cfg_file.to_str().unwrap(),
            &[],
            &missing_dir,
        )
        .unwrap_err();
        assert!(err.contains("bcm56870_a0_cmh.pkg"), "unexpected error: {}", err);

        for f in [
            "bcm56870_a0_cmh.pkg",
            "bcm56870_a0_cch.pkg",
            "bcm56870_a0_ceh.pkg",
            "bcm56870_a0_cih.pkg",
            "linkscan_led_fw.bin",
            "custom_led.bin",
        ] {
            fs::write(cfg_dir.join(f), b"stale").unwrap();
            fs::write(sdk_dir.join(f), b"ms-sonic-6.5.27").unwrap();
        }

        let fw = resolve_bcm56870_firmware_paths_with_sdk_dir(
            cfg_file.to_str().unwrap(),
            &[],
            &sdk_dir,
        )
        .unwrap();
        assert_eq!(fw.cmh, sdk_dir.join("bcm56870_a0_cmh.pkg"));
        assert_eq!(fw.cch, sdk_dir.join("bcm56870_a0_cch.pkg"));
        assert_eq!(fw.ceh, sdk_dir.join("bcm56870_a0_ceh.pkg"));
        assert_eq!(fw.cih, sdk_dir.join("bcm56870_a0_cih.pkg"));
        assert_eq!(fw.linkscan_led_fw, sdk_dir.join("linkscan_led_fw.bin"));
        assert_eq!(fw.custom_led, sdk_dir.join("custom_led.bin"));

        // Fallback to cfg_dir only if missing in sdk_dir
        fs::remove_file(sdk_dir.join("custom_led.bin")).unwrap();
        let fw_partial = resolve_bcm56870_firmware_paths_with_sdk_dir(
            cfg_file.to_str().unwrap(),
            &[],
            &sdk_dir,
        )
        .unwrap();
        assert_eq!(fw_partial.cmh, sdk_dir.join("bcm56870_a0_cmh.pkg"));
        assert_eq!(fw_partial.custom_led, cfg_dir.join("custom_led.bin"));

        let fw_fb = resolve_bcm56870_firmware_paths_with_sdk_dir(
            cfg_file.to_str().unwrap(),
            &[],
            &missing_dir,
        )
        .unwrap();
        assert_eq!(fw_fb.cmh, cfg_dir.join("bcm56870_a0_cmh.pkg"));
        assert_eq!(fw_fb.cch, cfg_dir.join("bcm56870_a0_cch.pkg"));
        assert_eq!(fw_fb.ceh, cfg_dir.join("bcm56870_a0_ceh.pkg"));
        assert_eq!(fw_fb.cih, cfg_dir.join("bcm56870_a0_cih.pkg"));
        assert_eq!(fw_fb.linkscan_led_fw, cfg_dir.join("linkscan_led_fw.bin"));
        assert_eq!(fw_fb.custom_led, cfg_dir.join("custom_led.bin"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn init_asic_cancun_and_m0_sequence_for_ix7() {
        let root = std::env::temp_dir().join(format!("lypy-ix7-init-seq-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let cfg_file = root.join("config.bcm");
        fs::write(&cfg_file, b"").unwrap();
        for f in [
            "bcm56870_a0_cmh.pkg",
            "bcm56870_a0_cch.pkg",
            "bcm56870_a0_ceh.pkg",
            "bcm56870_a0_cih.pkg",
            "linkscan_led_fw.bin",
            "custom_led.bin",
        ] {
            fs::write(root.join(f), b"blob").unwrap();
        }

        struct MockInitOps {
            cfg: String,
            cmds: Vec<String>,
            system_inits: usize,
        }
        impl SdkInitOps for MockInitOps {
            fn config_file(&self) -> &str {
                &self.cfg
            }
            fn system_init(&mut self, _unit: i32) -> Result<(), SdkError> {
                self.system_inits += 1;
                Ok(())
            }
            fn run_diag_cmd(&mut self, _unit: i32, cmd: &str) -> Result<(), SdkError> {
                self.cmds.push(cmd.to_string());
                Ok(())
            }
        }

        let mut ops = MockInitOps {
            cfg: cfg_file.to_string_lossy().into_owned(),
            cmds: Vec::new(),
            system_inits: 0,
        };
        QctT7032Ix7.init_asic(0, &mut ops).unwrap();
        assert_eq!(ops.system_inits, 0);
        assert_eq!(ops.cmds[0], "init soc");
        assert!(ops.cmds[1].starts_with("cancun load ") && ops.cmds[1].ends_with("bcm56870_a0_cmh.pkg"));
        assert!(ops.cmds[2].starts_with("cancun load ") && ops.cmds[2].ends_with("bcm56870_a0_cch.pkg"));
        assert!(ops.cmds[3].starts_with("cancun load ") && ops.cmds[3].ends_with("bcm56870_a0_ceh.pkg"));
        assert!(ops.cmds[4].starts_with("m0 load 0 0x0 ") && ops.cmds[4].ends_with("linkscan_led_fw.bin"));
        assert!(ops.cmds[5].starts_with("m0 load 0 0x3800 ") && ops.cmds[5].ends_with("custom_led.bin"));
        assert_eq!(ops.cmds[6], "init misc");
        assert!(ops.cmds[7].starts_with("cancun load ") && ops.cmds[7].ends_with("bcm56870_a0_cih.pkg"));
        assert_eq!(ops.cmds[8], "init mmu");
        assert_eq!(ops.cmds[9], "init bcm");
        assert_eq!(ops.cmds[10], "led start");
        assert_eq!(ops.cmds[11], "led auto on");
        assert_eq!(ops.cmds[12], "l2mode Interval=3000000");
        assert!(!QctT7032Ix7.install_broadcast_arp_station());
        assert!(QctT7032Ix7.needs_underlay_l2_station());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bootstrap_ix7_starts_ecmp_at_underlay_offset_and_uses_stat_custom_add() {
        let mut ix7_cfg = RefConfig {
            bcm_params: Default::default(),
            porttab: Vec::new(),
            datapath_cmds: Vec::new(),
            generated_bcm_text: None,
            port_attrs: Default::default(),
        };
        ix7_cfg.bcm_params.insert("riot_enable".to_string(), "1".to_string());
        ix7_cfg.bcm_params.insert("l3_ecmp_levels".to_string(), "2".to_string());

        let mut dry_ix7 = DryRunBackend::new();
        let mut rec_ix7 = SwitchReconciler::new(0);
        rec_ix7
            .bootstrap(&mut dry_ix7, &ix7_cfg, "/etc/lypy-switchd/config.bcm")
            .unwrap();

        assert!(dry_ix7.stat_custom_configs.is_empty());
        assert_eq!(
            dry_ix7
                .stat_custom_triggers
                .get(&(0, ffi::bcm_stat_val_e_snmpBcmCustomReceive3)),
            Some(&vec![BCM_DBG_CNT_TRIG_RIPD4])
        );
        assert_eq!(
            dry_ix7
                .stat_custom_triggers
                .get(&(0, ffi::bcm_stat_val_e_snmpBcmCustomReceive4)),
            Some(&vec![BCM_DBG_CNT_TRIG_RIPD6])
        );
        assert_eq!(
            dry_ix7
                .stat_custom_triggers
                .get(&(0, ffi::bcm_stat_val_e_snmpBcmCustomReceive5)),
            Some(&vec![
                BCM_DBG_CNT_TRIG_RX_VLAN_MISMATCH,
                BCM_DBG_CNT_TRIG_RX_VLAN_MEMBER_MISMATCH,
                BCM_DBG_CNT_TRIG_RX_TPID_MISMATCH,
                BCM_DBG_CNT_TRIG_RX_PRIVATE_VLAN_MISMATCH,
            ])
        );
        assert_eq!(
            dry_ix7
                .stat_custom_triggers
                .get(&(0, ffi::bcm_stat_val_e_snmpBcmCustomReceive6)),
            Some(&vec![BCM_DBG_CNT_TRIG_RDROP])
        );
        assert_eq!(
            dry_ix7
                .stat_custom_triggers
                .get(&(0, ffi::bcm_stat_val_e_snmpBcmCustomReceive7)),
            Some(&vec![BCM_DBG_CNT_TRIG_RFILDR])
        );
        assert_eq!(
            dry_ix7
                .stat_custom_triggers
                .get(&(0, ffi::bcm_stat_val_e_snmpBcmCustomReceive8)),
            Some(&vec![BCM_DBG_CNT_TRIG_RPORTD, BCM_DBG_CNT_TRIG_PDISC])
        );
        assert_eq!(
            dry_ix7
                .stat_custom_triggers
                .get(&(0, ffi::bcm_stat_val_e_snmpBcmCustomReceive9)),
            Some(&vec![BCM_DBG_CNT_TRIG_RX_L3_TTL_ERROR])
        );
        assert_eq!(
            QctT7032Ix7.l3_ttl_punt_stat_id(),
            Some(ffi::bcm_stat_val_e_snmpBcmCustomReceive9)
        );

        assert!(dry_ix7.l2_stations.is_empty(), "IX7 must not install wildcard/broadcast ARP station");
        let rmac = UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x02, 0x7b]).unwrap();
        rec_ix7.ensure_station_mac(&mut dry_ix7, rmac).unwrap();
        assert_eq!(dry_ix7.l2_stations.len(), 2);
        assert_eq!(dry_ix7.l2_stations[0].dst_mac, rmac.as_bytes());
        assert_eq!(dry_ix7.l2_stations[0].dst_mac_mask, [0xff; 6]);
        assert_ne!(dry_ix7.l2_stations[0].flags & ffi::BCM_L2_STATION_UNDERLAY, 0);
        assert_eq!(dry_ix7.l2_stations[1].dst_mac, rmac.as_bytes());
        assert_eq!(dry_ix7.l2_stations[1].dst_mac_mask, [0xff; 6]);
        assert_eq!(dry_ix7.l2_stations[1].flags & ffi::BCM_L2_STATION_UNDERLAY, 0);

        assert_eq!(rec_ix7.ecmp_alloc.next_raw(), 202_304);
        assert_eq!(rec_ix7.ecmp_alloc.step(), 2);
        let e1 = DynamicEgressId::try_new(100_004).unwrap();
        let e2 = DynamicEgressId::try_new(100_005).unwrap();
        let e3 = DynamicEgressId::try_new(100_006).unwrap();
        let e4 = DynamicEgressId::try_new(100_007).unwrap();
        for (idx, eid) in [(0u8, e1), (1u8, e2), (2u8, e3), (3u8, e4)] {
            let eg = CreatableEgress::Dynamic {
                id: eid,
                replace: false,
                rif: RifId::try_new(1).unwrap(),
                port: LogicalPort::try_new(123 + idx as i32).unwrap(),
                vlan: RifVlan::BridgeSvi(BridgeVid::VLAN_1),
                mac: UnicastMac::try_new([0x02, 0x00, 0x00, 0x00, 0x00, 0x10 + idx]).unwrap(),
                class_id: 0,
            };
            dry_ix7.l3_egress_create(0, &eg).unwrap();
        }
        let paths_a = EcmpPaths::try_new(vec![e1, e2]).unwrap();
        let paths_b = EcmpPaths::try_new(vec![e1, e3]).unwrap();
        let paths_c = EcmpPaths::try_new(vec![e1, e4]).unwrap();
        assert_eq!(rec_ix7.ensure_ecmp_group(&mut dry_ix7, paths_a).unwrap().as_raw(), 202_304);
        assert_eq!(rec_ix7.ensure_ecmp_group(&mut dry_ix7, paths_b).unwrap().as_raw(), 202_306);
        assert_eq!(rec_ix7.ensure_ecmp_group(&mut dry_ix7, paths_c).unwrap().as_raw(), 202_308);
    }

    #[test]
    fn ix7_validate_cages_rejects_reserved_port_collisions_on_cages_16_and_28() {
        let intf = parse_interfaces_text_with_base("", Path::new("/etc/network")).unwrap();
        for bad_devlink in [
            "port split swp16 count 4\n",
            "port split swp28 count 2\n",
            "port split swp28 count 4\n",
        ] {
            let splits = parse_devlink_conf(bad_devlink).unwrap();
            let devlink = DevlinkConfig::from_parts(splits, intf.clone());
            let err = QctT7032Ix7
                .render_bcm_config_and_porttab("riot_enable=1\n", &devlink)
                .unwrap_err();
            assert!(
                err.contains("NON_PORT_VALID_BITS"),
                "expected collision error for '{}', got '{}'",
                bad_devlink.trim(),
                err
            );
        }

        // Cage 16 2x (lps 61, 62) and Cage 28 1x (lp 127) remain legal
        let splits_ok = parse_devlink_conf("port split swp16 count 2\n").unwrap();
        let devlink_ok = DevlinkConfig::from_parts(splits_ok, intf);
        let (_, porttab) = QctT7032Ix7
            .render_bcm_config_and_porttab("riot_enable=1\n", &devlink_ok)
            .unwrap();
        assert!(porttab.iter().any(|p| p.linux_intf == "swp16s0" && p.logical_port.as_raw() == 61));
        assert!(porttab.iter().any(|p| p.linux_intf == "swp16s1" && p.logical_port.as_raw() == 62));
        assert!(porttab.iter().any(|p| p.linux_intf == "swp28" && p.logical_port.as_raw() == 127));
    }

    #[test]
    fn ix7_matches_sysfs_ignores_unrelated_broadcom_pci_devices() {
        let root = std::env::temp_dir().join(format!("lypy-ix7-non-asic-pci-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        // Unrelated Broadcom NIC (e.g. BCM5720 0x14e4:0x165f) + IX7 ONIE EEPROM 16-0054
        let nic = root.join("bus/pci/devices/0000:01:00.0");
        fs::create_dir_all(&nic).unwrap();
        fs::write(nic.join("vendor"), b"0x14e4\n").unwrap();
        fs::write(nic.join("device"), b"0x165f\n").unwrap();
        fs::create_dir_all(root.join("bus/i2c/devices/16-0054")).unwrap();

        assert!(QctT7032Ix7.matches_sysfs_at(&root));
        assert!(!QctT7032Ix1.matches_sysfs_at(&root));
        assert_eq!(detect_board_from_sysfs_at(&root).id(), QctT7032Ix7.id());

        // Adding explicit Tomahawk ASIC (0xb960) overrides I2C fallback
        let asic = root.join("bus/pci/devices/0000:02:00.0");
        fs::create_dir_all(&asic).unwrap();
        fs::write(asic.join("vendor"), b"0x14e4\n").unwrap();
        fs::write(asic.join("device"), b"0xb960\n").unwrap();
        assert!(!QctT7032Ix7.matches_sysfs_at(&root));
        assert!(QctT7032Ix1.matches_sysfs_at(&root));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ix7_init_asic_rejects_unsafe_firmware_paths() {
        let root = std::env::temp_dir().join(format!("lypy-ix7-bad fw;path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let cfg_file = root.join("config.bcm");
        fs::write(&cfg_file, b"").unwrap();
        for f in [
            "bcm56870_a0_cmh.pkg",
            "bcm56870_a0_cch.pkg",
            "bcm56870_a0_ceh.pkg",
            "bcm56870_a0_cih.pkg",
            "linkscan_led_fw.bin",
            "custom_led.bin",
        ] {
            fs::write(root.join(f), b"blob").unwrap();
        }

        struct NoopOps(String);
        impl SdkInitOps for NoopOps {
            fn config_file(&self) -> &str {
                &self.0
            }
            fn system_init(&mut self, _unit: i32) -> Result<(), SdkError> {
                Ok(())
            }
            fn run_diag_cmd(&mut self, _unit: i32, _cmd: &str) -> Result<(), SdkError> {
                panic!("run_diag_cmd must not execute on unsafe firmware path");
            }
        }
        let mut ops = NoopOps(cfg_file.to_string_lossy().into_owned());
        let err = QctT7032Ix7.init_asic(0, &mut ops).unwrap_err();
        assert_eq!(err.code, -4);
        assert!(err.detail.contains("unsafe characters"));

        let _ = fs::remove_dir_all(&root);
    }
}

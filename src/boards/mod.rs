use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{DevlinkConfig, PortEntry};
use crate::platform::{PlatformStatus, RUNTIME_QSFP_I2C_DIR};
use crate::sdk::SdkError;

pub mod qct_t7032_ix1;
pub mod qct_t7032_ix7;

pub use qct_t7032_ix1::QctT7032Ix1;
pub use qct_t7032_ix7::QctT7032Ix7;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcmpAllocatorParams {
    pub base_id: i32,
    pub step: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChassisHwState {
    pub sysfs_root: PathBuf,
    pub status: PlatformStatus,
}

impl ChassisHwState {
    pub fn new(sysfs_root: impl AsRef<Path>) -> Self {
        Self {
            sysfs_root: sysfs_root.as_ref().to_path_buf(),
            status: PlatformStatus::default(),
        }
    }
}

pub trait SdkInitOps {
    fn config_file(&self) -> &str;
    fn system_init(&mut self, unit: i32) -> Result<(), SdkError>;
    fn run_diag_cmd(&mut self, unit: i32, cmd: &str) -> Result<(), SdkError>;
}

pub trait SdkStatOps {
    fn stat_custom_set(
        &mut self,
        unit: i32,
        port: i32,
        stat_id: u32,
        flags: u32,
    ) -> Result<bool, SdkError>;
    fn stat_custom_delete_all(
        &mut self,
        unit: i32,
        port: i32,
        stat_id: u32,
    ) -> Result<bool, SdkError>;
    fn stat_custom_add(
        &mut self,
        unit: i32,
        port: i32,
        stat_id: u32,
        trigger: u32,
    ) -> Result<bool, SdkError>;
}

pub trait SwitchBoard: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn pci_device_id(&self) -> u16;
    fn matches_sysfs(&self) -> bool {
        self.matches_sysfs_at(Path::new("/sys"))
    }
    fn matches_sysfs_at(&self, sysfs_root: &Path) -> bool;
    fn matches_config_bcm(&self, raw: &str) -> bool;

    fn cages(&self) -> &'static [BoardCageWiring];
    fn non_port_valid_bits(&self) -> &'static [u16];
    fn render_bcm_config(&self, base_bcm: &str, devlink: &DevlinkConfig) -> Result<String, String>;
    fn render_bcm_config_and_porttab(
        &self,
        base_bcm: &str,
        devlink: &DevlinkConfig,
    ) -> Result<(String, Vec<PortEntry>), String>;

    fn init_asic(&self, unit: i32, ops: &mut dyn SdkInitOps) -> Result<(), SdkError>;
    fn configure_drop_counters(&self, unit: i32, ops: &mut dyn SdkStatOps) -> Result<(), SdkError>;
    /// Optional custom Rx debug counter ID tracking L3 TTL<=1 CPU-punted packets
    /// that hardware also accounts in RIPD4/RIPD6/RDBGC0.
    fn l3_ttl_punt_stat_id(&self) -> Option<u32> {
        None
    }
    fn ecmp_allocator_params(&self) -> EcmpAllocatorParams;
    fn install_broadcast_arp_station(&self) -> bool {
        true
    }
    fn needs_underlay_l2_station(&self) -> bool {
        false
    }

    fn onie_eeprom_paths(&self) -> &'static [&'static str];
    fn qsfp_eeprom_path(&self, cage: u8) -> PathBuf {
        self.qsfp_eeprom_path_at(Path::new("/sys"), Some(Path::new(RUNTIME_QSFP_I2C_DIR)), cage)
    }
    fn qsfp_eeprom_path_at(
        &self,
        sysfs_root: &Path,
        runtime_dir: Option<&Path>,
        cage: u8,
    ) -> PathBuf;
    fn init_chassis_hw(&self, state: &mut ChassisHwState) -> Result<(), String>;
    fn poll_chassis_hw(&self, state: &mut ChassisHwState) -> Result<(), String>;
    fn disarm_chassis_hw(&self, _state: &mut ChassisHwState) -> Result<(), String> {
        Ok(())
    }

    fn cage_wiring(&self, cage: u8) -> Option<&'static BoardCageWiring> {
        self.cages().iter().find(|c| c.cage == cage)
    }

    fn cage_by_phys_lane(&self, phys_lane: u16) -> Option<(&'static BoardCageWiring, u8)> {
        for c in self.cages() {
            if phys_lane >= c.phys_lane_base && phys_lane < c.phys_lane_base + 4 {
                return Some((c, (phys_lane - c.phys_lane_base) as u8));
            }
        }
        None
    }
}

pub static ALL_BOARDS: &[&dyn SwitchBoard] = &[&QctT7032Ix1, &QctT7032Ix7];

pub(crate) fn find_broadcom_pci_device_ids(sysfs_root: &Path) -> Vec<u16> {
    let pci_dir = sysfs_root.join("bus/pci/devices");
    let mut ids = Vec::new();
    if let Ok(entries) = fs::read_dir(&pci_dir) {
        for ent in entries.flatten() {
            let dev_path = ent.path();
            let Ok(vendor) = fs::read_to_string(dev_path.join("vendor")) else {
                continue;
            };
            let Ok(device) = fs::read_to_string(dev_path.join("device")) else {
                continue;
            };
            if vendor.trim().eq_ignore_ascii_case("0x14e4") {
                let raw = device.trim();
                let hex = raw
                    .strip_prefix("0x")
                    .or_else(|| raw.strip_prefix("0X"))
                    .unwrap_or(raw);
                if let Ok(id) = u16::from_str_radix(hex, 16) {
                    ids.push(id);
                }
            }
        }
    }
    ids
}

pub fn detect_board_from_sysfs() -> &'static dyn SwitchBoard {
    detect_board_from_sysfs_at(Path::new("/sys"))
}

pub fn detect_board_from_sysfs_at(sysfs_root: &Path) -> &'static dyn SwitchBoard {
    let pci_ids = find_broadcom_pci_device_ids(sysfs_root);
    for dev_id in &pci_ids {
        if let Some(board) = ALL_BOARDS.iter().copied().find(|b| b.pci_device_id() == *dev_id) {
            return board;
        }
    }
    if let Some(board) = ALL_BOARDS.iter().copied().find(|b| b.matches_sysfs_at(sysfs_root)) {
        return board;
    }
    ALL_BOARDS[0]
}

pub fn find_board_from_config_bcm(raw: &str) -> Option<&'static dyn SwitchBoard> {
    ALL_BOARDS.iter().copied().find(|b| b.matches_config_bcm(raw))
}

pub fn detect_board_from_config_bcm(raw: &str) -> &'static dyn SwitchBoard {
    find_board_from_config_bcm(raw).unwrap_or(ALL_BOARDS[0])
}

pub fn find_board_from_bcm_params(
    bcm_params: &BTreeMap<String, String>,
) -> Option<&'static dyn SwitchBoard> {
    let mut raw = String::new();
    for (k, v) in bcm_params {
        raw.push_str(k);
        raw.push('=');
        raw.push_str(v);
        raw.push('\n');
    }
    find_board_from_config_bcm(&raw)
}

pub fn detect_board_from_bcm_params(
    bcm_params: &BTreeMap<String, String>,
) -> &'static dyn SwitchBoard {
    find_board_from_bcm_params(bcm_params).unwrap_or(ALL_BOARDS[0])
}

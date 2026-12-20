use std::fmt::Write as _;
use std::fs;
use std::os::raw::{c_int, c_ulong};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::boards::{
    BoardCageWiring, ChassisHwState, EcmpAllocatorParams, SdkInitOps, SdkStatOps, SwitchBoard,
    find_broadcom_pci_device_ids,
};
use crate::config::{
    CageConfig, CageSplit, DevlinkConfig, PortEntry, format_pbmp_hex, set_pbmp_bit,
    strip_per_port_bcm_keys, write_port_buffer_config,
};
use crate::platform::{PlatformStatus, compute_fan_pwm_pct, deassert_qsfp_cplds, read_qsfp_cpld_presence_mask, reset_qsfp_cpld_cage};
use crate::sdk::{SdkError, ffi};
use crate::types::LogicalPort;

pub const PCA9555_BASES: [u16; 5] = [100, 116, 132, 148, 164];
pub const QSFP_CPLD_BUS_ADDRS: [&str; 2] = ["14-0038", "14-0039"];
pub const HWMON_CY8C_BUS_ADDR: &str = "0-004e";
pub const WATCHDOG_CPLD_BUS_ADDR: &str = "17-003f";
pub const WATCHDOG_CPLD_I2C_DEV: &str = "/dev/i2c-17";
pub const WATCHDOG_CPLD_I2C_ADDR: u16 = 0x3f;
pub const QSFP_POWER_I2C_ADDR: &str = "20-0023";
pub const QSFP_POWER_PIN_OFFSET: u16 = 5;
pub const QSFP_EEPROM_BUS_OFFSET: u16 = 21;
pub const NON_PORT_VALID_BITS: [u16; 5] = [0, 33, 67, 101, 135];
pub const ONIE_EEPROM_PATHS: [&str; 1] = ["/sys/bus/i2c/devices/20-0054/eeprom"];

const I2C_SLAVE_FORCE: c_ulong = 0x0706;
const I2C_SMBUS: c_ulong = 0x0720;
const I2C_SMBUS_WRITE: u8 = 0;
const I2C_SMBUS_BYTE_DATA: u32 = 2;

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
    QctT7032Ix1.cage_by_phys_lane(phys_lane)
}

pub struct QctT7032Ix1;

impl QctT7032Ix1 {
    fn render_cages_internal(
        &self,
        base_bcm_text: &str,
        cages: &[CageConfig],
    ) -> (String, Vec<PortEntry>) {
        let mut out = strip_per_port_bcm_keys(base_bcm_text);

        struct ResolvedPort {
            sdk_intf: String,
            lp: u16,
            phys_lane: u16,
            speed_gbps: u32,
            rx_pol: u16,
            tx_pol: u16,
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
                let phys_lane = match cc.split {
                    CageSplit::Unfanned1x => wiring.phys_lane_base,
                    CageSplit::Split2x => wiring.phys_lane_base + (s as u16) * 2,
                    CageSplit::Split4x => wiring.phys_lane_base + (s as u16),
                };
                let (rx_pol, tx_pol) = match cc.split {
                    CageSplit::Unfanned1x => (wiring.rx_pol_4b, wiring.tx_pol_4b),
                    CageSplit::Split2x => (
                        (wiring.rx_pol_4b >> (s * 2)) & 0x3,
                        (wiring.tx_pol_4b >> (s * 2)) & 0x3,
                    ),
                    CageSplit::Split4x => {
                        ((wiring.rx_pol_4b >> s) & 1, (wiring.tx_pol_4b >> s) & 1)
                    }
                };
                let sdk_intf = if cc.speed_gbps >= 100 {
                    format!("ce{}", lp)
                } else {
                    format!("xe{}", lp)
                };
                set_pbmp_bit(&mut xport_words, lp as usize);
                if let Ok(logical_port) = LogicalPort::try_new(lp as i32) {
                    porttab.push(PortEntry {
                        linux_intf,
                        sdk_intf: sdk_intf.clone(),
                        unit: 0,
                        is_fabric: false,
                        logical_port,
                        num_ganged_ports: 1,
                        is_loopback: false,
                    });
                }
                resolved.push(ResolvedPort {
                    sdk_intf,
                    lp,
                    phys_lane,
                    speed_gbps: cc.speed_gbps,
                    rx_pol,
                    tx_pol,
                    rx_lane_map: wiring.rx_lane_map,
                    tx_lane_map: wiring.tx_lane_map,
                    autoneg: cc.subports.get(s as usize).map(|sp| sp.autoneg).unwrap_or(cc.autoneg),
                    duplex_full: cc.subports.get(s as usize).map(|sp| sp.duplex_full).unwrap_or(cc.duplex_full),
                    serdes_if_type: wiring.serdes_if_type,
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
            let _ = writeln!(
                out,
                "phy_xaui_rx_polarity_flip_{}.0=0x{:04x}",
                p.lp, p.rx_pol
            );
            let _ = writeln!(
                out,
                "phy_xaui_tx_polarity_flip_{}.0=0x{:04x}",
                p.lp, p.tx_pol
            );
            let _ = writeln!(out, "xgxs_rx_lane_map_{}.0=0x{:04x}", p.lp, p.rx_lane_map);
            let _ = writeln!(out, "xgxs_tx_lane_map_{}.0=0x{:04x}", p.lp, p.tx_lane_map);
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

    fn assert_qsfp_power(sysfs_root: &Path, gpio_root: &Path) -> Result<bool, String> {
        let named_val = gpio_root.join("qsfp_power_enable/value");
        if named_val.exists() {
            fs::write(&named_val, b"1\n")
                .map_err(|e| format!("assert qsfp_power_enable: {}", e))?;
            return Ok(true);
        }

        let i2c_gpio_dir = sysfs_root.join(format!("bus/i2c/devices/{}/gpio", QSFP_POWER_I2C_ADDR));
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

        let Some(base) = base_num else {
            return Ok(false);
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

    fn has_thermal_attrs(dir: &Path) -> bool {
        (1..=8).any(|idx| dir.join(format!("temp{}_input", idx)).exists())
            || (1..=4).any(|idx| dir.join(format!("pwm{}", idx)).exists())
    }

    fn write_fan_pwm(dir: &Path, pwm_raw: u32) -> usize {
        let mut pwm_written = 0usize;
        let val = format!("{}\n", pwm_raw);
        for idx in 1..=4 {
            let pp = dir.join(format!("pwm{}", idx));
            if pp.exists() && fs::write(&pp, &val).is_ok() {
                pwm_written += 1;
            }
        }
        if pwm_written == 0 {
            eprintln!(
                "ERROR: IX1 thermal fan PWM control unavailable (no writable pwm1..4 under {})",
                dir.display()
            );
        }
        pwm_written
    }

    fn update_thermal_fans(sysfs_root: &Path) -> Result<(i32, u8), String> {
        let i2c_dir = sysfs_root.join(format!("bus/i2c/devices/{}", HWMON_CY8C_BUS_ADDR));
        let hwmon_base = i2c_dir.join("hwmon");
        let mut hwmon_dir: Option<PathBuf> = None;

        if let Ok(entries) = fs::read_dir(&hwmon_base) {
            let mut candidates: Vec<PathBuf> = entries
                .flatten()
                .map(|ent| ent.path())
                .filter(|p| {
                    p.is_dir()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("hwmon"))
                })
                .collect();
            candidates.sort();
            for p in candidates {
                if Self::has_thermal_attrs(&p) {
                    hwmon_dir = Some(p);
                    break;
                }
            }
        }

        let dir = hwmon_dir.or_else(|| i2c_dir.is_dir().then_some(i2c_dir));

        let Some(dir) = dir else {
            eprintln!(
                "ERROR: IX1 thermal hwmon directory missing under {}; failing safe to 100% fan PWM",
                hwmon_base.display()
            );
            return Ok((0, 100));
        };

        let mut valid_sensors = 0usize;
        let mut max_temp_mc = i32::MIN;
        for idx in 1..=8 {
            let tp = dir.join(format!("temp{}_input", idx));
            if let Ok(s) = fs::read_to_string(&tp)
                && let Ok(mc) = s.trim().parse::<i32>()
                && mc > 0
                && mc < 150_000
            {
                valid_sensors += 1;
                if mc > max_temp_mc {
                    max_temp_mc = mc;
                }
            }
        }

        if valid_sensors == 0 {
            eprintln!(
                "ERROR: IX1 thermal sensors unreadable under {}; failing safe to 100% fan PWM (255)",
                dir.display()
            );
            Self::write_fan_pwm(&dir, 255);
            return Ok((0, 100));
        }

        let pwm_pct = compute_fan_pwm_pct(max_temp_mc);
        let pwm_raw = ((pwm_pct as u32) * 255) / 100;
        Self::write_fan_pwm(&dir, pwm_raw);
        Ok((max_temp_mc, pwm_pct))
    }

    fn smbus_write_byte_i2c17(reg: u8, val: u8) -> Result<(), String> {
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(WATCHDOG_CPLD_I2C_DEV)
            .map_err(|e| format!("open {}: {}", WATCHDOG_CPLD_I2C_DEV, e))?;
        let rc_addr =
            unsafe { ioctl(f.as_raw_fd(), I2C_SLAVE_FORCE, WATCHDOG_CPLD_I2C_ADDR as c_ulong) };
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
        let rc_smbus =
            unsafe { ioctl(f.as_raw_fd(), I2C_SMBUS, &mut msg as *mut I2cSmbusIoctlData) };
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

    fn kick_watchdog(sysfs_root: &Path) -> Result<bool, String> {
        let wd_dir = sysfs_root.join(format!("bus/i2c/devices/{}", WATCHDOG_CPLD_BUS_ADDR));
        if wd_dir.exists() {
            for attr in ["watchdog_keepalive", "wdt_kick", "watchdog", "ix1_mntr_enable"] {
                let p = wd_dir.join(attr);
                if p.exists() {
                    let val = if attr == "ix1_mntr_enable" {
                        b"0x1\n".as_slice()
                    } else {
                        b"1\n".as_slice()
                    };
                    fs::write(&p, val).map_err(|e| format!("kick {}: {}", p.display(), e))?;
                    return Ok(true);
                }
            }
        }
        if sysfs_root == Path::new("/sys") && Path::new(WATCHDOG_CPLD_I2C_DEV).exists() {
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

    fn disarm_watchdog(sysfs_root: &Path) -> Result<(), String> {
        let wd_dir = sysfs_root.join(format!("bus/i2c/devices/{}", WATCHDOG_CPLD_BUS_ADDR));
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
        if sysfs_root == Path::new("/sys") && Path::new(WATCHDOG_CPLD_I2C_DEV).exists() {
            Self::smbus_write_byte_i2c17(0x04, 0x00)?;
        }
        Ok(())
    }
}

impl SwitchBoard for QctT7032Ix1 {
    fn id(&self) -> &'static str {
        "qct-t7032-ix1"
    }

    fn name(&self) -> &'static str {
        "QCT T7032-IX1"
    }

    fn pci_device_id(&self) -> u16 {
        0xb960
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
        sysfs_root.join("bus/i2c/devices/20-0054").exists()
    }

    fn matches_config_bcm(&self, raw: &str) -> bool {
        if crate::boards::QctT7032Ix7.matches_config_bcm(raw) {
            return false;
        }
        for raw_line in raw.lines() {
            let t = raw_line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some((k, _)) = t.split_once('=') {
                let kt = k.trim();
                if kt == "mdio_output_delay"
                    || kt == "pbmp_xport_xe.0"
                    || kt.starts_with("phy_xaui_")
                {
                    return true;
                }
            }
        }
        false
    }

    fn cages(&self) -> &'static [BoardCageWiring] {
        &QCT_T7032_IX1_CAGES
    }

    fn non_port_valid_bits(&self) -> &'static [u16] {
        &NON_PORT_VALID_BITS
    }

    fn validate_cages(&self, cages: &[CageConfig]) -> Result<(), String> {
        for cc in cages {
            let Some(wiring) = self.cage_wiring(cc.cage) else {
                return Err(format!("IX1 unknown cage {}", cc.cage));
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
                        "IX1 cage {} ({:?}) subport {} collides with reserved logical port {}",
                        cc.cage, cc.split, s, lp
                    ));
                }
                LogicalPort::try_new(i32::from(lp)).map_err(|e| {
                    format!("IX1 cage {} ({:?}) subport {}: {}", cc.cage, cc.split, s, e)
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
        ops.system_init(unit)
    }

    fn configure_drop_counters(&self, unit: i32, ops: &mut dyn SdkStatOps) -> Result<(), SdkError> {
        for (name, stat_id, flags) in [
            ("RDBGC3:RIPD4", ffi::bcm_stat_val_e_snmpBcmCustomReceive3, ffi::BCM_DBG_CNT_RIPD4),
            ("RDBGC4:RIPD6", ffi::bcm_stat_val_e_snmpBcmCustomReceive4, ffi::BCM_DBG_CNT_RIPD6),
            ("RDBGC5:VLANDR", ffi::bcm_stat_val_e_snmpBcmCustomReceive5, ffi::BCM_DBG_CNT_VLANDR),
            ("RDBGC6:RDROP", ffi::bcm_stat_val_e_snmpBcmCustomReceive6, ffi::BCM_DBG_CNT_RDROP),
            ("RDBGC7:RFILDR", ffi::bcm_stat_val_e_snmpBcmCustomReceive7, ffi::BCM_DBG_CNT_RFILDR),
            (
                "RDBGC8:RPORTD|PDISC",
                ffi::bcm_stat_val_e_snmpBcmCustomReceive8,
                ffi::BCM_DBG_CNT_RPORTD | ffi::BCM_DBG_CNT_PDISC,
            ),
        ] {
            let applied = ops.stat_custom_set(unit, -1, stat_id, flags)?;
            if !applied {
                eprintln!("INFO: stat_custom {} unavailable (skipped)", name);
            }
        }
        Ok(())
    }

    fn ecmp_allocator_params(&self) -> EcmpAllocatorParams {
        EcmpAllocatorParams {
            base_id: 200_000,
            step: 1,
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

    fn init_chassis_hw_deferred_wdt(&self, state: &mut ChassisHwState) -> Result<(), String> {
        let gpio_root = state.sysfs_root.join("class/gpio");
        let mut gpio_chips_found = 0usize;
        for base in PCA9555_BASES {
            if gpio_root.join(format!("gpiochip{}", base)).exists() {
                gpio_chips_found += 1;
            }
        }
        let qsfp_power_asserted = Self::assert_qsfp_power(&state.sysfs_root, &gpio_root)?;
        let qsfp_cplds_deasserted = deassert_qsfp_cplds(&state.sysfs_root, &QSFP_CPLD_BUS_ADDRS);
        let (max_temp_mc, fan_pwm_pct) = Self::update_thermal_fans(&state.sysfs_root)?;

        state.status = PlatformStatus {
            gpio_chips_found,
            qsfp_power_asserted,
            qsfp_cplds_deasserted,
            fan_pwm_pct,
            max_temp_mc,
            watchdog_kicked: false,
        };
        Ok(())
    }

    fn init_chassis_hw(&self, state: &mut ChassisHwState) -> Result<(), String> {
        self.init_chassis_hw_deferred_wdt(state)?;
        let watchdog_kicked = Self::kick_watchdog(&state.sysfs_root)?;
        state.status.watchdog_kicked = watchdog_kicked;
        Ok(())
    }

    fn poll_chassis_hw(&self, state: &mut ChassisHwState) -> Result<(), String> {
        let (max_temp_mc, fan_pwm_pct) = Self::update_thermal_fans(&state.sysfs_root)?;
        state.status.max_temp_mc = max_temp_mc;
        state.status.fan_pwm_pct = fan_pwm_pct;
        Ok(())
    }

    fn kick_watchdog_at(&self, sysfs_root: &Path) -> Result<bool, String> {
        Self::kick_watchdog(sysfs_root)
    }

    fn disarm_watchdog_at(&self, sysfs_root: &Path) -> Result<(), String> {
        Self::disarm_watchdog(sysfs_root)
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
    use crate::config::{
        parse_config_bcm, parse_devlink_conf, parse_interfaces_text_with_base,
    };
    use crate::platform::PlatformManager;
    use crate::sdk::DryRunBackend;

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
    fn generates_exact_ix1_bcm_config_and_porttab_from_devlink_and_interfaces() {
        let devlink_txt = "# QCT T7032-IX1 breakout cages
port split swp1 count 4
port split swp2 count 4
port split swp3 count 4
port split swp30 count 4
port split swp31 count 4
";
        let splits = parse_devlink_conf(devlink_txt).unwrap();
        assert_eq!(splits.len(), 5);
        assert!(parse_devlink_conf("port split swp1s0 count 4").is_err());
        assert!(parse_devlink_conf("port split swp1 count 8").is_err());

        let intf_txt = "
auto lo swp2s0 swp30s1.10 swp32.100 swp32.400
iface swp32 inet manual
    link-speed 40000
    link-duplex full
    link-autoneg off
iface swp31s0 inet manual
    link-speed 10000
    link-duplex full
    link-autoneg off
";
        let intf = parse_interfaces_text_with_base(intf_txt, Path::new("/etc/network")).unwrap();
        let devlink = DevlinkConfig::from_parts(splits, intf);
        assert_eq!(devlink.resolve_cages().unwrap().len(), 32);

        let base_bcm = "mdio_output_delay=15
l3_alpm_enable=2
buf.queue0.qgroup_id=-1
buf.mqueue0.guarantee_cpu0=546
buf.prigroup0.guarantee_cpu0=45
buf.map.pri.prigroup_cpu0=0,0,2,0,0,0,0,7,0,0,0,0,0,0,0,0
dport_map_enable=1
phy_ext_rom_boot=0
portmap_999.0=1:10
buf.queue0.guarantee_xe999=2
pbmp_xport_xe.0=0x1
";
        let (generated, porttab) = QctT7032Ix1
            .render_bcm_config_and_porttab(base_bcm, &devlink)
            .unwrap();
        let params = parse_config_bcm(&generated);

        assert!(!params.contains_key("portmap_999.0"));
        assert!(!params.contains_key("buf.queue0.guarantee_xe999"));
        assert_eq!(params.get("l3_alpm_enable").map(String::as_str), Some("2"));
        assert_eq!(params.get("buf.mqueue0.guarantee_cpu0").map(String::as_str), Some("546"));
        assert_eq!(params.get("buf.prigroup0.guarantee_cpu0").map(String::as_str), Some("45"));
        assert_eq!(params.get("dport_map_enable").map(String::as_str), Some("1"));
        assert_eq!(params.get("phy_ext_rom_boot").map(String::as_str), Some("0"));

        assert_eq!(
            params.get("pbmp_xport_xe.0").map(String::as_str),
            Some("0x7fc4444411111fff04444444422222222")
        );
        assert_eq!(
            params.get("pbmp_valid.0").map(String::as_str),
            Some("0x87fc4444611111fff84444444622222223")
        );
        assert_eq!(
            params.get("pbmp_oversubscribe.0").map(String::as_str),
            Some("0x7fc4444411111fff04444444422222222")
        );

        assert_eq!(porttab.len(), 47);
        let expected_ports: &[(&str, &str, i32)] = &[
            ("swp1s0", "xe68", 68), ("swp1s1", "xe69", 69), ("swp1s2", "xe70", 70), ("swp1s3", "xe71", 71),
            ("swp2s0", "xe72", 72), ("swp2s1", "xe73", 73), ("swp2s2", "xe74", 74), ("swp2s3", "xe75", 75),
            ("swp3s0", "xe76", 76), ("swp3s1", "xe77", 77), ("swp3s2", "xe78", 78), ("swp3s3", "xe79", 79),
            ("swp4", "ce80", 80), ("swp5", "ce46", 46), ("swp6", "ce42", 42), ("swp7", "ce54", 54),
            ("swp8", "ce50", 50), ("swp9", "ce62", 62), ("swp10", "ce58", 58), ("swp11", "ce38", 38),
            ("swp12", "ce34", 34), ("swp13", "ce84", 84), ("swp14", "ce88", 88), ("swp15", "ce92", 92),
            ("swp16", "ce96", 96), ("swp17", "ce102", 102), ("swp18", "ce106", 106), ("swp19", "ce110", 110),
            ("swp20", "ce114", 114), ("swp21", "ce29", 29), ("swp22", "ce25", 25), ("swp23", "ce5", 5),
            ("swp24", "ce1", 1), ("swp25", "ce13", 13), ("swp26", "ce9", 9), ("swp27", "ce21", 21),
            ("swp28", "ce17", 17), ("swp29", "ce118", 118),
            ("swp30s0", "xe122", 122), ("swp30s1", "xe123", 123), ("swp30s2", "xe124", 124), ("swp30s3", "xe125", 125),
            ("swp31s0", "xe126", 126), ("swp31s1", "xe127", 127), ("swp31s2", "xe128", 128), ("swp31s3", "xe129", 129),
            ("swp32", "xe130", 130),
        ];
        for (pe, &(li, si, lp)) in porttab.iter().zip(expected_ports.iter()) {
            assert_eq!(pe.linux_intf, li);
            assert_eq!(pe.sdk_intf, si);
            assert_eq!(pe.logical_port.as_raw(), lp);
        }

        assert_eq!(params.get("phy_xaui_rx_polarity_flip_68.0").unwrap(), "0x0001");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_68.0").unwrap(), "0x0000");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_69.0").unwrap(), "0x0001");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_69.0").unwrap(), "0x0001");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_70.0").unwrap(), "0x0000");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_70.0").unwrap(), "0x0000");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_71.0").unwrap(), "0x0001");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_71.0").unwrap(), "0x0001");
        assert_eq!(params.get("xgxs_rx_lane_map_68.0").unwrap(), "0x1230");
        assert_eq!(params.get("xgxs_tx_lane_map_68.0").unwrap(), "0x3012");

        assert_eq!(params.get("portmap_80.0").unwrap(), "77:100");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_80.0").unwrap(), "0x0005");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_80.0").unwrap(), "0x0000");
        assert_eq!(params.get("xgxs_rx_lane_map_80.0").unwrap(), "0x2130");
        assert_eq!(params.get("xgxs_tx_lane_map_80.0").unwrap(), "0x3210");

        assert_eq!(params.get("portmap_1.0").unwrap(), "1:100");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_1.0").unwrap(), "0x000a");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_1.0").unwrap(), "0x0007");
        assert_eq!(params.get("xgxs_rx_lane_map_1.0").unwrap(), "0x3120");
        assert_eq!(params.get("xgxs_tx_lane_map_1.0").unwrap(), "0x1230");

        assert_eq!(params.get("portmap_122.0").unwrap(), "117:10");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_122.0").unwrap(), "0x0000");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_122.0").unwrap(), "0x0001");
        assert_eq!(params.get("serdes_if_type_122").unwrap(), "16");
        assert_eq!(params.get("portmap_130.0").unwrap(), "125:40");
        assert_eq!(params.get("phy_xaui_rx_polarity_flip_130.0").unwrap(), "0x000a");
        assert_eq!(params.get("phy_xaui_tx_polarity_flip_130.0").unwrap(), "0x0003");
        assert_eq!(params.get("xgxs_rx_lane_map_130.0").unwrap(), "0x0321");
        assert_eq!(params.get("xgxs_tx_lane_map_130.0").unwrap(), "0x3021");
        assert_eq!(params.get("serdes_if_type_130").unwrap(), "16");
        assert_eq!(params.get("buf.queue0.guarantee_xe130").unwrap(), "8");
        assert_eq!(params.get("buf.prigroup0.guarantee_xe130").unwrap(), "460");
        assert_eq!(params.get("buf.prigroup0.guarantee_ce80").unwrap(), "1150");
    }

    #[test]
    fn resolves_dynamic_qsfp_power_gpio_and_sysfs_watchdog() {
        let root = std::env::temp_dir().join(format!("lypy-ix1-plat-test-{}", std::process::id()));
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

        let mut state = ChassisHwState::new(&root);
        QctT7032Ix1.init_chassis_hw(&mut state).unwrap();
        assert!(state.status.qsfp_power_asserted);
        assert_eq!(fs::read_to_string(pin_dir.join("direction")).unwrap(), "high\n");
        assert_eq!(fs::read_to_string(pin_dir.join("value")).unwrap(), "1\n");
        assert!(state.status.watchdog_kicked);
        assert_eq!(fs::read_to_string(wd_dir.join("ix1_mntr_enable")).unwrap(), "0x1\n");
        QctT7032Ix1.disarm_chassis_hw(&mut state).unwrap();
        assert_eq!(fs::read_to_string(wd_dir.join("ix1_mntr_enable")).unwrap(), "0x0\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn armed_watchdog_disarms_on_drop_and_explicit_disarm() {
        let root = std::env::temp_dir().join(format!("lypy-ix1-wdt-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let wd_dir = root.join("bus/i2c/devices/17-003f");
        fs::create_dir_all(&wd_dir).unwrap();
        let attr = wd_dir.join("ix1_mntr_enable");
        fs::write(&attr, b"0x0\n").unwrap();

        let pm = PlatformManager::new_with_board(&root, &QctT7032Ix1);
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
    fn init_board_deasserts_active_low_reset_and_clears_lpmode() {
        let root = std::env::temp_dir().join(format!("lypy-ix1-cpld-reset-{}", std::process::id()));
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
    fn init_asic_and_drop_counters_dispatch_for_ix1() {
        struct MockInitOps {
            system_inits: Vec<i32>,
            diag_cmds: Vec<String>,
        }
        impl SdkInitOps for MockInitOps {
            fn config_file(&self) -> &str {
                "/etc/lypy-switchd/config.bcm"
            }
            fn system_init(&mut self, unit: i32) -> Result<(), SdkError> {
                self.system_inits.push(unit);
                Ok(())
            }
            fn run_diag_cmd(&mut self, _unit: i32, cmd: &str) -> Result<(), SdkError> {
                self.diag_cmds.push(cmd.to_string());
                Ok(())
            }
        }

        let mut ops = MockInitOps {
            system_inits: Vec::new(),
            diag_cmds: Vec::new(),
        };
        QctT7032Ix1.init_asic(0, &mut ops).unwrap();
        assert_eq!(ops.system_inits, vec![0]);
        assert!(ops.diag_cmds.is_empty());

        let mut dry = DryRunBackend::new();
        QctT7032Ix1.configure_drop_counters(0, &mut dry).unwrap();
        assert_eq!(dry.stat_custom_configs.len(), 6);
        assert!(dry.stat_custom_triggers.is_empty());
        assert!(QctT7032Ix1.install_broadcast_arp_station());
        assert!(!QctT7032Ix1.needs_underlay_l2_station());
        assert_eq!(QctT7032Ix1.l3_ttl_punt_stat_id(), None);
        assert_eq!(
            QctT7032Ix1.ecmp_allocator_params(),
            EcmpAllocatorParams {
                base_id: 200_000,
                step: 1,
            }
        );
    }

    #[test]
    fn ix1_cage_32_four_way_split_maps_logical_ports_130_through_133() {
        let splits = parse_devlink_conf("port split swp32 count 4\n").unwrap();
        let intf = parse_interfaces_text_with_base("", Path::new("/etc/network")).unwrap();
        let devlink = DevlinkConfig::from_parts(splits, intf);
        let (generated, porttab) = QctT7032Ix1
            .render_bcm_config_and_porttab("mdio_output_delay=15\n", &devlink)
            .unwrap();
        let params = parse_config_bcm(&generated);

        assert_eq!(porttab.len(), 35);
        for (sub, lp) in [(0u8, 130i32), (1, 131), (2, 132), (3, 133)] {
            let name = format!("swp32s{}", sub);
            let pe = porttab
                .iter()
                .find(|p| p.linux_intf == name)
                .unwrap_or_else(|| panic!("missing {} in porttab", name));
            assert_eq!(pe.logical_port.as_raw(), lp);
            assert_eq!(pe.sdk_intf, format!("xe{}", lp));
            assert_eq!(
                params.get(&format!("portmap_{}.0", lp)).map(String::as_str),
                Some(format!("{}:10", 125 + sub).as_str())
            );
        }
    }

    #[test]
    fn ix1_thermal_fails_safe_to_100_percent_pwm_when_sensors_missing_or_unreadable() {
        let root = std::env::temp_dir().join(format!("lypy-ix1-thermal-fs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        // Missing hwmon dir -> fails safe to 100% PWM
        let (temp_missing, pwm_missing) = QctT7032Ix1::update_thermal_fans(&root).unwrap();
        assert_eq!(temp_missing, 0);
        assert_eq!(pwm_missing, 100);

        // Present hwmon dir with unreadable/malformed sensors -> writes 255 to pwm1..4
        let hwmon = root.join("bus/i2c/devices/0-004e/hwmon/hwmon0");
        fs::create_dir_all(&hwmon).unwrap();
        fs::write(hwmon.join("temp1_input"), b"not-a-number\n").unwrap();
        for idx in 1..=4 {
            fs::write(hwmon.join(format!("pwm{}", idx)), b"89\n").unwrap();
        }
        let (temp_bad, pwm_bad) = QctT7032Ix1::update_thermal_fans(&root).unwrap();
        assert_eq!(temp_bad, 0);
        assert_eq!(pwm_bad, 100);
        for idx in 1..=4 {
            assert_eq!(
                fs::read_to_string(hwmon.join(format!("pwm{}", idx))).unwrap(),
                "255\n"
            );
        }

        // Valid sensor restores normal fan curve
        fs::write(hwmon.join("temp1_input"), b"35000\n").unwrap();
        let (temp_ok, pwm_ok) = QctT7032Ix1::update_thermal_fans(&root).unwrap();
        assert_eq!(temp_ok, 35_000);
        assert_eq!(pwm_ok, 35);
        assert_eq!(fs::read_to_string(hwmon.join("pwm1")).unwrap(), "89\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ix1_deferred_wdt_init_does_not_arm_watchdog_until_kick() {
        let root = std::env::temp_dir().join(format!("lypy-ix1-defer-wdt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let wd_dir = root.join("bus/i2c/devices/17-003f");
        fs::create_dir_all(&wd_dir).unwrap();
        let attr = wd_dir.join("ix1_mntr_enable");
        fs::write(&attr, b"0x0\n").unwrap();

        let pm = PlatformManager::new_with_board(&root, &QctT7032Ix1);
        let st = pm.init_board_deferred_wdt().unwrap();
        assert!(!st.watchdog_kicked);
        assert_eq!(fs::read_to_string(&attr).unwrap(), "0x0\n");

        assert!(pm.kick_watchdog().unwrap());
        assert!(pm.status().watchdog_kicked);
        assert_eq!(fs::read_to_string(&attr).unwrap(), "0x1\n");

        pm.disarm_watchdog().unwrap();
        assert!(!pm.status().watchdog_kicked);
        assert_eq!(fs::read_to_string(&attr).unwrap(), "0x0\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ix1_thermal_child_hwmon_layout_ignores_unpopulated_channels() {
        let root = std::env::temp_dir().join(format!("lypy-ix1-thermal-child-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let hwmon = root.join("bus/i2c/devices/0-004e/hwmon/hwmon1");
        fs::create_dir_all(&hwmon).unwrap();
        let temps = [
            (1, "27000\n"),
            (2, "33000\n"),
            (3, "30000\n"),
            (4, "-100000\n"),
            (5, "28000\n"),
            (6, "42000\n"),
            (7, "-100000\n"),
            (8, "-100000\n"),
        ];
        for (idx, val) in temps {
            fs::write(hwmon.join(format!("temp{}_input", idx)), val).unwrap();
        }
        for idx in 1..=4 {
            fs::write(hwmon.join(format!("pwm{}", idx)), b"13\n").unwrap();
        }

        let (max_temp_mc, pwm_pct) = QctT7032Ix1::update_thermal_fans(&root).unwrap();
        assert_eq!(max_temp_mc, 42_000);
        let expected_pct = compute_fan_pwm_pct(42_000);
        let expected_raw = ((expected_pct as u32) * 255) / 100;
        assert_eq!(pwm_pct, expected_pct);
        for idx in 1..=4 {
            assert_eq!(
                fs::read_to_string(hwmon.join(format!("pwm{}", idx))).unwrap(),
                format!("{}\n", expected_raw)
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ix1_thermal_parent_i2c_dir_fallback_for_quanta_hwmon_ix_series() {
        let root = std::env::temp_dir().join(format!("lypy-ix1-thermal-parent-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let i2c_dir = root.join("bus/i2c/devices/0-004e");
        let empty_hwmon = i2c_dir.join("hwmon/hwmon2");
        fs::create_dir_all(&empty_hwmon).unwrap();

        // quanta_hwmon_ix_series exposes temp{1,2,3,5,6}_input and pwm1 on 0-004e directly
        fs::write(i2c_dir.join("temp1_input"), b"-5000\n").unwrap();
        fs::write(i2c_dir.join("temp2_input"), b"45000\n").unwrap();
        fs::write(i2c_dir.join("temp3_input"), b"31000\n").unwrap();
        fs::write(i2c_dir.join("temp5_input"), b"0\n").unwrap();
        fs::write(i2c_dir.join("temp6_input"), b"150000\n").unwrap();
        fs::write(i2c_dir.join("pwm1"), b"13\n").unwrap();

        let (max_temp_mc, pwm_pct) = QctT7032Ix1::update_thermal_fans(&root).unwrap();
        assert_eq!(max_temp_mc, 45_000);
        let expected_pct = compute_fan_pwm_pct(45_000);
        let expected_raw = ((expected_pct as u32) * 255) / 100;
        assert_eq!(pwm_pct, expected_pct);
        assert_eq!(
            fs::read_to_string(i2c_dir.join("pwm1")).unwrap(),
            format!("{}\n", expected_raw)
        );
        assert!(!empty_hwmon.join("pwm1").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ix1_thermal_parent_i2c_dir_fails_safe_when_all_sensors_invalid() {
        let root = std::env::temp_dir().join(format!("lypy-ix1-thermal-parent-fs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let i2c_dir = root.join("bus/i2c/devices/0-004e");
        fs::create_dir_all(i2c_dir.join("hwmon/hwmon2")).unwrap();
        fs::write(i2c_dir.join("temp1_input"), b"-5000\n").unwrap();
        fs::write(i2c_dir.join("temp2_input"), b"-100000\n").unwrap();
        fs::write(i2c_dir.join("temp3_input"), b"0\n").unwrap();
        fs::write(i2c_dir.join("temp5_input"), b"150000\n").unwrap();
        fs::write(i2c_dir.join("temp6_input"), b"bad\n").unwrap();
        fs::write(i2c_dir.join("pwm1"), b"89\n").unwrap();

        let (max_temp_mc, pwm_pct) = QctT7032Ix1::update_thermal_fans(&root).unwrap();
        assert_eq!(max_temp_mc, 0);
        assert_eq!(pwm_pct, 100);
        assert_eq!(fs::read_to_string(i2c_dir.join("pwm1")).unwrap(), "255\n");

        let _ = fs::remove_dir_all(&root);
    }
}

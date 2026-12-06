use std::fs;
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
pub const QSFP_EEPROM_BUS_START: u16 = 22;
pub const QSFP_EEPROM_BUS_END: u16 = 53;

pub const DEFAULT_FALLBACK_BASE_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0xda];
pub const ONIE_EEPROM_PATH: &str = "/sys/bus/i2c/devices/20-0054/eeprom";
pub const ENP0S20_ADDR_PATH: &str = "/sys/class/net/enp0s20/address";
pub const ETH0_ADDR_PATH: &str = "/sys/class/net/eth0/address";
pub const KNET_LINK_PROC_PATH: &str = "/proc/bcm/knet/link";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QsfpEepromSummary {
    pub cage: u8,
    pub identifier: u8,
    pub vendor_name: String,
    pub part_number: String,
    pub is_qsfp28: bool,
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

pub fn derive_port_mac(base: [u8; 6], ifname: &str) -> Option<[u8; 6]> {
    let rest = ifname.strip_prefix("swp")?;
    let (cage, subport) = if let Some((cage_s, sub_s)) = rest.split_once('s') {
        (cage_s.parse::<u64>().ok()?, sub_s.parse::<u64>().ok()?)
    } else {
        (rest.parse::<u64>().ok()?, 0u64)
    };
    if cage == 0 {
        return None;
    }
    let offset = (cage - 1) * 4 + subport + 1;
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

pub fn parse_sff8436_eeprom(cage: u8, bytes: &[u8]) -> Option<QsfpEepromSummary> {
    if bytes.len() < 185 {
        return None;
    }
    let identifier = bytes[0];
    let is_qsfp28 = identifier == 0x11;
    let vendor_name = String::from_utf8_lossy(&bytes[148..164])
        .trim_matches(|c: char| c == (0 as char) || c.is_ascii_whitespace())
        .to_string();
    let part_number = String::from_utf8_lossy(&bytes[168..184])
        .trim_matches(|c: char| c == (0 as char) || c.is_ascii_whitespace())
        .to_string();
    Some(QsfpEepromSummary {
        cage,
        identifier,
        vendor_name,
        part_number,
        is_qsfp28,
    })
}

pub struct PlatformManager {
    sysfs_root: PathBuf,
}

impl PlatformManager {
    pub fn new(sysfs_root: impl AsRef<Path>) -> Self {
        Self {
            sysfs_root: sysfs_root.as_ref().to_path_buf(),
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
                    for attr in ["qsfp_reset", "reset", "qsfp_lpmode", "lpmode", "lp_mode"] {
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

        let _ = fs::remove_dir_all(&root);
    }
}

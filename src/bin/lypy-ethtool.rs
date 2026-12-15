use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::time::Duration;

use lypy_switchd::boards::detect_board_from_sysfs_at;
use lypy_switchd::config::PortFec;
use lypy_switchd::platform::{
    QsfpChannelFlags, QsfpDomFlags, QsfpDomReadings, QsfpEepromSummary, RUNTIME_QSFP_I2C_DIR,
    parse_port_cage_and_subport, parse_sff8436_eeprom,
};

const DEFAULT_PORT_STATS_PATH: &str = "/run/lypy-switchd/port-stats.json";
const DEFAULT_DIAG_SOCK_PATH: &str = "/run/lypy-switchd/diag.sock";
const DEFAULT_SYSFS_ROOT: &str = "/sys";
const DEFAULT_REAL_ETHTOOL: &str = "/usr/sbin/ethtool.distrib";
const MAX_QSFP_EEPROM_BYTES: u64 = 640;

#[derive(Debug, Clone, PartialEq, Eq)]
enum EthtoolAction {
    Stats { ifname: String },
    ModuleInfo { ifname: String, cage: u8 },
    SetPort { ifname: String, cmd: String },
    ShowPause { ifname: String },
    ShowFec { ifname: String },
    Noop,
    Error(String),
    PassThrough,
}

fn classify_args(args: &[String]) -> EthtoolAction {
    if args.len() < 2 {
        return EthtoolAction::PassThrough;
    }
    let flag = args[0].as_str();
    let ifname = args[1].as_str();
    if parse_port_cage_and_subport(ifname).is_none() {
        return EthtoolAction::PassThrough;
    }
    if args.len() == 2 {
        return match flag {
            "-S" | "--statistics" => EthtoolAction::Stats {
                ifname: ifname.to_string(),
            },
            "-m" | "--module-info" | "--dump-module-eeprom" => {
                if let Some((cage, _subport)) = parse_port_cage_and_subport(ifname) {
                    EthtoolAction::ModuleInfo {
                        ifname: ifname.to_string(),
                        cage,
                    }
                } else {
                    EthtoolAction::PassThrough
                }
            }
            "-a" | "--show-pause" => EthtoolAction::ShowPause {
                ifname: ifname.to_string(),
            },
            "--show-fec" => EthtoolAction::ShowFec {
                ifname: ifname.to_string(),
            },
            _ => EthtoolAction::PassThrough,
        };
    }

    match flag {
        "-s" | "--change" => {
            let rest = &args[2..];
            if rest.len() % 2 != 0 {
                return EthtoolAction::Error(format!(
                    "invalid -s arguments for {}: expected key/value pairs",
                    ifname
                ));
            }
            let mut parts: Vec<String> = Vec::new();
            let mut saw_speed = false;
            let mut i = 0;
            while i < rest.len() {
                let k = rest[i].as_str();
                let v = rest[i + 1].as_str();
                match k {
                    "autoneg" => match v {
                        "on" | "off" => parts.push(format!("autoneg {}", v)),
                        _ => {
                            return EthtoolAction::Error(format!(
                                "invalid autoneg '{}' (expected on|off)",
                                v
                            ));
                        }
                    },
                    "duplex" => match v {
                        "full" | "half" => parts.push(format!("duplex {}", v)),
                        _ => {
                            return EthtoolAction::Error(format!(
                                "invalid duplex '{}' (expected full|half)",
                                v
                            ));
                        }
                    },
                    "speed" => {
                        if v.parse::<u32>().is_err() {
                            return EthtoolAction::Error(format!("invalid speed '{}'", v));
                        }
                        saw_speed = true;
                    }
                    _ => return EthtoolAction::PassThrough,
                }
                i += 2;
            }
            if parts.is_empty() {
                if saw_speed {
                    EthtoolAction::Noop
                } else {
                    EthtoolAction::PassThrough
                }
            } else {
                EthtoolAction::SetPort {
                    ifname: ifname.to_string(),
                    cmd: format!("port-set {} {}", ifname, parts.join(" ")),
                }
            }
        }
        "-A" | "--pause" => {
            let rest = &args[2..];
            if rest.len() % 2 != 0 {
                return EthtoolAction::Error(format!(
                    "invalid -A arguments for {}: expected key/value pairs",
                    ifname
                ));
            }
            let mut parts: Vec<String> = Vec::new();
            let mut saw_autoneg = false;
            let mut i = 0;
            while i < rest.len() {
                let k = rest[i].as_str();
                let v = rest[i + 1].as_str();
                match k {
                    "rx" => match v {
                        "on" | "off" => parts.push(format!("pause-rx {}", v)),
                        _ => {
                            return EthtoolAction::Error(format!(
                                "invalid rx pause '{}' (expected on|off)",
                                v
                            ));
                        }
                    },
                    "tx" => match v {
                        "on" | "off" => parts.push(format!("pause-tx {}", v)),
                        _ => {
                            return EthtoolAction::Error(format!(
                                "invalid tx pause '{}' (expected on|off)",
                                v
                            ));
                        }
                    },
                    "autoneg" => match v {
                        "on" | "off" => saw_autoneg = true,
                        _ => {
                            return EthtoolAction::Error(format!(
                                "invalid pause autoneg '{}' (expected on|off)",
                                v
                            ));
                        }
                    },
                    other => {
                        return EthtoolAction::Error(format!(
                            "unsupported -A parameter '{}' for {}",
                            other, ifname
                        ));
                    }
                }
                i += 2;
            }
            if parts.is_empty() {
                if saw_autoneg {
                    EthtoolAction::Noop
                } else {
                    EthtoolAction::Error(format!("no pause parameters specified for {}", ifname))
                }
            } else {
                EthtoolAction::SetPort {
                    ifname: ifname.to_string(),
                    cmd: format!("port-set {} {}", ifname, parts.join(" ")),
                }
            }
        }
        "--set-fec" => {
            if args.len() != 4 || args[2] != "encoding" {
                return EthtoolAction::Error(format!(
                    "usage: ethtool --set-fec {} encoding <off|baser|rs|auto>",
                    ifname
                ));
            }
            match PortFec::parse_str(&args[3]) {
                Ok(fec) => EthtoolAction::SetPort {
                    ifname: ifname.to_string(),
                    cmd: format!("port-set {} fec {}", ifname, fec.as_str()),
                },
                Err(e) => EthtoolAction::Error(e),
            }
        }
        _ => EthtoolAction::PassThrough,
    }
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Option<()> {
        self.skip_ws();
        if self.peek() == Some(expected) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return None;
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).ok()?;
                            let code = u32::from_str_radix(hex, 16).ok()?;
                            let ch = char::from_u32(code)?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        _ => return None,
                    }
                }
                _ => out.push(b as char),
            }
        }
        None
    }

    fn parse_scalar_token(&mut self) -> Option<String> {
        self.skip_ws();
        match self.peek()? {
            b'"' => self.parse_string(),
            b'{' | b'[' => None,
            _ => {
                let start = self.pos;
                while self.pos < self.bytes.len() {
                    let b = self.bytes[self.pos];
                    if b.is_ascii_whitespace() || b == b',' || b == b'}' || b == b']' {
                        break;
                    }
                    self.pos += 1;
                }
                if self.pos == start {
                    return None;
                }
                std::str::from_utf8(&self.bytes[start..self.pos])
                    .ok()
                    .map(|s| s.to_string())
            }
        }
    }

    fn skip_value(&mut self) -> Option<()> {
        self.skip_ws();
        match self.peek()? {
            b'"' => {
                self.parse_string()?;
                Some(())
            }
            b'{' => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        return Some(());
                    }
                    self.parse_string()?;
                    self.expect_byte(b':')?;
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Some(());
                    }
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            _ => {
                self.parse_scalar_token()?;
                Some(())
            }
        }
    }

    fn parse_flat_object(&mut self) -> Option<Vec<(String, String)>> {
        self.expect_byte(b'{')?;
        let mut entries = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Some(entries);
            }
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_scalar_token()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(entries);
                }
                _ => return None,
            }
        }
    }
}

fn parse_port_stats_entry(json: &str, target_ifname: &str) -> Option<Vec<(String, String)>> {
    let mut cur = JsonCursor::new(json);
    cur.expect_byte(b'{')?;
    loop {
        cur.skip_ws();
        if cur.peek() == Some(b'}') {
            return None;
        }
        let key = cur.parse_string()?;
        cur.expect_byte(b':')?;
        if key == target_ifname {
            return cur.parse_flat_object();
        }
        cur.skip_value()?;
        cur.skip_ws();
        match cur.peek()? {
            b',' => cur.pos += 1,
            b'}' => return None,
            _ => return None,
        }
    }
}

fn format_nic_statistics(entries: &[(String, String)]) -> String {
    let mut out = String::from("NIC statistics:\n");
    for (key, value) in entries {
        out.push_str(&format!("     {}: {}\n", key, value));
    }
    out
}

fn read_and_format_stats(stats_path: &Path, ifname: &str) -> Option<String> {
    let text = fs::read_to_string(stats_path).ok()?;
    let entries = parse_port_stats_entry(&text, ifname)?;
    Some(format_nic_statistics(&entries))
}

fn uw_to_dbm(uw: f32) -> f32 {
    if uw <= 0.0 {
        f32::NEG_INFINITY
    } else {
        10.0 * (uw / 1000.0).log10()
    }
}

fn format_dbm(uw: f32) -> String {
    let dbm = uw_to_dbm(uw);
    if dbm.is_finite() {
        format!("{:.2} dBm", dbm)
    } else {
        "-inf dBm".to_string()
    }
}

fn identifier_label(summary: &QsfpEepromSummary) -> &'static str {
    if summary.is_qsfp28 {
        "QSFP28"
    } else {
        match summary.identifier {
            0x0d => "QSFP+",
            0x0c => "QSFP",
            0x18 => "QSFP-DD",
            _ => "Unknown",
        }
    }
}

fn on_off(flag: bool) -> &'static str {
    if flag { "On" } else { "Off" }
}

fn push_kv(out: &mut String, label: &str, value: impl std::fmt::Display) {
    out.push_str(&format!("{:<41} : {}\n", label, value));
}

fn push_module_flags(out: &mut String, prefix: &str, flags: &QsfpChannelFlags) {
    push_kv(
        out,
        &format!("{} high alarm", prefix),
        on_off(flags.high_alarm),
    );
    push_kv(
        out,
        &format!("{} low alarm", prefix),
        on_off(flags.low_alarm),
    );
    push_kv(
        out,
        &format!("{} high warning", prefix),
        on_off(flags.high_warn),
    );
    push_kv(
        out,
        &format!("{} low warning", prefix),
        on_off(flags.low_warn),
    );
}

fn push_channel_flags(
    out: &mut String,
    prefix: &str,
    channel: usize,
    flags: &QsfpChannelFlags,
    suppress: bool,
) {
    push_kv(
        out,
        &format!("{} high alarm (Channel {})", prefix, channel),
        on_off(!suppress && flags.high_alarm),
    );
    push_kv(
        out,
        &format!("{} low alarm (Channel {})", prefix, channel),
        on_off(!suppress && flags.low_alarm),
    );
    push_kv(
        out,
        &format!("{} high warning (Channel {})", prefix, channel),
        on_off(!suppress && flags.high_warn),
    );
    push_kv(
        out,
        &format!("{} low warning (Channel {})", prefix, channel),
        on_off(!suppress && flags.low_warn),
    );
}

fn format_dom_telemetry(
    dom: &QsfpDomReadings,
    flags: &QsfpDomFlags,
    is_copper: bool,
) -> String {
    let mut out = String::new();
    let temp_f = dom.temp_c * 9.0 / 5.0 + 32.0;
    push_kv(
        &mut out,
        "Module temperature",
        format!("{:.2} degrees C / {:.2} degrees F", dom.temp_c, temp_f),
    );
    push_kv(&mut out, "Module voltage", format!("{:.4} V", dom.voltage_v));
    push_kv(&mut out, "Alarm/warning flags implemented", "Yes");
    for ch in 0..4 {
        push_kv(
            &mut out,
            &format!("Laser tx bias current (Channel {})", ch + 1),
            format!("{:.3} mA", dom.tx_bias_ma[ch]),
        );
    }
    for ch in 0..4 {
        let uw = dom.tx_power_uw[ch];
        let mw = uw / 1000.0;
        push_kv(
            &mut out,
            &format!("Transmit avg optical power (Channel {})", ch + 1),
            format!("{:.4} mW / {}", mw, format_dbm(uw)),
        );
    }
    for ch in 0..4 {
        let uw = dom.rx_power_uw[ch];
        let mw = uw / 1000.0;
        push_kv(
            &mut out,
            &format!("Receiver signal average optical power (Channel {})", ch + 1),
            format!("{:.4} mW / {}", mw, format_dbm(uw)),
        );
    }
    for ch in 0..4 {
        push_kv(
            &mut out,
            &format!("Rx loss of signal (Channel {})", ch + 1),
            on_off(!is_copper && flags.rx_los[ch]),
        );
    }
    for ch in 0..4 {
        push_kv(
            &mut out,
            &format!("Tx fault (Channel {})", ch + 1),
            on_off(!is_copper && flags.tx_fault[ch]),
        );
    }
    push_module_flags(&mut out, "Module temperature", &flags.temp);
    push_module_flags(&mut out, "Module voltage", &flags.voltage);
    for ch in 0..4 {
        push_channel_flags(
            &mut out,
            "Laser bias current",
            ch + 1,
            &flags.tx_bias[ch],
            is_copper,
        );
        push_channel_flags(
            &mut out,
            "Laser tx power",
            ch + 1,
            &flags.tx_power[ch],
            is_copper,
        );
        push_channel_flags(
            &mut out,
            "Laser rx power",
            ch + 1,
            &flags.rx_power[ch],
            is_copper,
        );
    }
    out
}

fn format_module_info(ifname: &str, summary: &QsfpEepromSummary) -> String {
    let mut out = String::new();
    push_kv(
        &mut out,
        "Interface",
        format!("{} (cage {})", ifname, summary.cage),
    );
    push_kv(
        &mut out,
        "Identifier",
        format!("0x{:02x} ({})", summary.identifier, identifier_label(summary)),
    );
    push_kv(
        &mut out,
        "Connector",
        format!("0x{:02x} ({})", summary.connector, summary.connector_label()),
    );
    push_kv(
        &mut out,
        "Transmitter technology",
        format!(
            "0x{:02x} ({})",
            summary.device_tech & 0xf0,
            summary.transmitter_tech_label()
        ),
    );
    push_kv(&mut out, "Vendor name", &summary.vendor_name);
    push_kv(&mut out, "Vendor PN", &summary.part_number);
    if let Some(dom) = &summary.dom {
        out.push_str(&format_dom_telemetry(
            dom,
            &summary.dom_flags,
            summary.is_copper_cable(),
        ));
    } else {
        push_kv(&mut out, "DOM telemetry", "not available");
    }
    out
}

fn module_eeprom_path_with_runtime(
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
    detect_board_from_sysfs_at(sysfs_root).qsfp_eeprom_path_at(sysfs_root, None, cage)
}

fn module_eeprom_path(sysfs_root: &Path, cage: u8) -> PathBuf {
    let runtime_dir = (sysfs_root == Path::new("/sys"))
        .then_some(Path::new(RUNTIME_QSFP_I2C_DIR));
    module_eeprom_path_with_runtime(sysfs_root, runtime_dir, cage)
}

fn read_eeprom_bytes(eeprom_path: &Path) -> std::io::Result<Vec<u8>> {
    let file = fs::File::open(eeprom_path)?;
    let mut bytes = Vec::with_capacity(MAX_QSFP_EEPROM_BYTES as usize);
    file.take(MAX_QSFP_EEPROM_BYTES).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_and_format_module(sysfs_root: &Path, ifname: &str, cage: u8) -> Result<String, String> {
    let eeprom_path = module_eeprom_path(sysfs_root, cage);
    let bytes = read_eeprom_bytes(&eeprom_path).map_err(|e| {
        format!(
            "cannot read transceiver EEPROM for {} ({}): {}",
            ifname,
            eeprom_path.display(),
            e
        )
    })?;
    let summary = parse_sff8436_eeprom(cage, &bytes).ok_or_else(|| {
        format!(
            "short or invalid SFF-8436 EEPROM for {} ({}: {} bytes)",
            ifname,
            eeprom_path.display(),
            bytes.len()
        )
    })?;
    Ok(format_module_info(ifname, &summary))
}

fn exec_real_ethtool(args: &[String]) -> ! {
    let real_bin = env::var("LYPY_ETHTOOL_REAL")
        .unwrap_or_else(|_| DEFAULT_REAL_ETHTOOL.to_string());
    let err = Command::new(&real_bin).args(args).exec();
    eprintln!("lypy-ethtool: exec {} failed: {}", real_bin, err);
    process::exit(127);
}

fn diag_sock_path() -> PathBuf {
    env::var_os("LYPY_DIAG_SOCK_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DIAG_SOCK_PATH))
}

fn send_diag_cmd(sock_path: &Path, cmd: &str) -> Result<String, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("connect {}: {}", sock_path.display(), e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    stream
        .write_all(format!("{}\n", cmd).as_bytes())
        .map_err(|e| format!("write {}: {}", sock_path.display(), e))?;
    stream
        .flush()
        .map_err(|e| format!("flush {}: {}", sock_path.display(), e))?;
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("read {}: {}", sock_path.display(), e))?;
    let trimmed = resp.trim();
    if let Some(err) = trimmed.strip_prefix("ERROR:") {
        return Err(err.trim().to_string());
    }
    Ok(trimmed.to_string())
}

fn parse_port_get_kv(line: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for tok in line.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            out.insert(k.to_string(), v.to_string());
        }
    }
    out
}

fn format_show_pause(ifname: &str, kv: &BTreeMap<String, String>) -> String {
    let rx = kv.get("pause_rx").map(String::as_str).unwrap_or("off");
    let tx = kv.get("pause_tx").map(String::as_str).unwrap_or("off");
    format!(
        "Pause parameters for {}:\nAutonegotiate:\toff\nRX:\t\t{}\nTX:\t\t{}\n",
        ifname, rx, tx
    )
}

fn format_show_fec(ifname: &str, kv: &BTreeMap<String, String>) -> Result<String, String> {
    let raw = kv
        .get("fec")
        .map(String::as_str)
        .ok_or_else(|| format!("missing fec in port-get response for {}", ifname))?;
    let fec = PortFec::parse_str(raw)?;
    let label = fec.ethtool_str();
    Ok(format!(
        "FEC parameters for {}:\nConfigured FEC encodings: {}\nActive FEC encoding: {}\n",
        ifname, label, label
    ))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match classify_args(&args) {
        EthtoolAction::Stats { ifname } => {
            let stats_path = env::var_os("LYPY_PORT_STATS_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_PORT_STATS_PATH));
            if let Some(output) = read_and_format_stats(&stats_path, &ifname) {
                print!("{}", output);
                return;
            }
            exec_real_ethtool(&args);
        }
        EthtoolAction::ModuleInfo { ifname, cage } => {
            let sysfs_root = env::var_os("LYPY_SYSFS_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_SYSFS_ROOT));
            match read_and_format_module(&sysfs_root, &ifname, cage) {
                Ok(output) => {
                    print!("{}", output);
                }
                Err(e) => {
                    eprintln!("lypy-ethtool: {}", e);
                    process::exit(1);
                }
            }
        }
        EthtoolAction::SetPort { cmd, .. } => {
            if let Err(e) = send_diag_cmd(&diag_sock_path(), &cmd) {
                eprintln!("lypy-ethtool: {}", e);
                process::exit(1);
            }
        }
        EthtoolAction::ShowPause { ifname } => {
            match send_diag_cmd(&diag_sock_path(), &format!("port-get {}", ifname)) {
                Ok(resp) => {
                    let kv = parse_port_get_kv(&resp);
                    print!("{}", format_show_pause(&ifname, &kv));
                }
                Err(e) => {
                    eprintln!("lypy-ethtool: {}", e);
                    process::exit(1);
                }
            }
        }
        EthtoolAction::ShowFec { ifname } => {
            match send_diag_cmd(&diag_sock_path(), &format!("port-get {}", ifname))
                .and_then(|resp| format_show_fec(&ifname, &parse_port_get_kv(&resp)))
            {
                Ok(out) => print!("{}", out),
                Err(e) => {
                    eprintln!("lypy-ethtool: {}", e);
                    process::exit(1);
                }
            }
        }
        EthtoolAction::Noop => {}
        EthtoolAction::Error(msg) => {
            eprintln!("lypy-ethtool: {}", msg);
            process::exit(1);
        }
        EthtoolAction::PassThrough => {
            exec_real_ethtool(&args);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn classifies_stats_module_and_passthrough_args() {
        assert_eq!(
            classify_args(&svec(&["-S", "swp32"])),
            EthtoolAction::Stats {
                ifname: "swp32".to_string()
            }
        );
        assert_eq!(
            classify_args(&svec(&["--statistics", "swp1s0"])),
            EthtoolAction::Stats {
                ifname: "swp1s0".to_string()
            }
        );
        assert_eq!(
            classify_args(&svec(&["-m", "swp32"])),
            EthtoolAction::ModuleInfo {
                ifname: "swp32".to_string(),
                cage: 32
            }
        );
        assert_eq!(
            classify_args(&svec(&["--module-info", "swp30s1"])),
            EthtoolAction::ModuleInfo {
                ifname: "swp30s1".to_string(),
                cage: 30
            }
        );
        assert_eq!(
            classify_args(&svec(&["--dump-module-eeprom", "swp1s0"])),
            EthtoolAction::ModuleInfo {
                ifname: "swp1s0".to_string(),
                cage: 1
            }
        );

        // Plain `ethtool swp32` passes through to stock bkn_ethtool_ops.
        assert_eq!(classify_args(&svec(&["swp32"])), EthtoolAction::PassThrough);
        // Non-switch NICs always pass through.
        assert_eq!(
            classify_args(&svec(&["-S", "enp0s20"])),
            EthtoolAction::PassThrough
        );
        assert_eq!(
            classify_args(&svec(&["-m", "enp0s20"])),
            EthtoolAction::PassThrough
        );
        // VLAN subinterfaces and extra flags pass through.
        assert_eq!(
            classify_args(&svec(&["-S", "swp32.100"])),
            EthtoolAction::PassThrough
        );
        assert_eq!(
            classify_args(&svec(&["-m", "swp32", "hex", "on"])),
            EthtoolAction::PassThrough
        );
        assert_eq!(classify_args(&svec(&["-i", "swp32"])), EthtoolAction::PassThrough);
    }

    #[test]
    fn formats_nic_statistics_from_port_stats_json() {
        let json = r#"{
  "swp1s0": {"rx_bytes":100,"tx_bytes":200,"rx_packets":1,"tx_packets":2,"rx_multicast":0,"tx_multicast":0,"rx_dropped":0,"tx_dropped":0,"rx_errors":0,"tx_errors":0,"oper_up":false,"speed_mbps":10000},
  "swp32": {"rx_bytes":9876543210,"tx_bytes":1234567890,"rx_packets":100000,"tx_packets":90000,"rx_multicast":42,"tx_multicast":17,"rx_dropped":3,"tx_dropped":1,"rx_errors":0,"tx_errors":2,"oper_up":true,"speed_mbps":40000}
}
"#;
        let entries = parse_port_stats_entry(json, "swp32").expect("swp32 entry");
        let rendered = format_nic_statistics(&entries);
        assert!(rendered.starts_with("NIC statistics:\n"));
        assert!(rendered.contains("     rx_bytes: 9876543210\n"));
        assert!(rendered.contains("     tx_bytes: 1234567890\n"));
        assert!(rendered.contains("     rx_packets: 100000\n"));
        assert!(rendered.contains("     tx_packets: 90000\n"));
        assert!(rendered.contains("     rx_multicast: 42\n"));
        assert!(rendered.contains("     tx_multicast: 17\n"));
        assert!(rendered.contains("     rx_dropped: 3\n"));
        assert!(rendered.contains("     tx_dropped: 1\n"));
        assert!(rendered.contains("     rx_errors: 0\n"));
        assert!(rendered.contains("     tx_errors: 2\n"));
        assert!(rendered.contains("     oper_up: true\n"));
        assert!(rendered.contains("     speed_mbps: 40000\n"));
        assert!(parse_port_stats_entry(json, "enp0s20").is_none());

        let tmp = env::temp_dir().join(format!("lypy-ethtool-stats-test-{}.json", process::id()));
        fs::write(&tmp, json).unwrap();
        let from_file = read_and_format_stats(&tmp, "swp32").unwrap();
        assert_eq!(from_file, rendered);
        assert!(read_and_format_stats(&tmp, "swp99").is_none());
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn converts_microwatts_to_dbm() {
        assert!((uw_to_dbm(1000.0) - 0.0).abs() < 1e-4);
        assert!((uw_to_dbm(100.0) - (-10.0)).abs() < 1e-4);
        assert!((uw_to_dbm(500.0) - (-3.0103)).abs() < 1e-3);
        assert!(uw_to_dbm(0.0).is_infinite() && uw_to_dbm(0.0).is_sign_negative());
        assert!(uw_to_dbm(-5.0).is_infinite() && uw_to_dbm(-5.0).is_sign_negative());
        assert_eq!(format_dbm(1000.0), "0.00 dBm");
        assert_eq!(format_dbm(500.0), "-3.01 dBm");
        assert_eq!(format_dbm(0.0), "-inf dBm");
    }

    #[test]
    fn formats_sff8436_dom_and_passive_module_info() {
        let mut eeprom = vec![0u8; 256];
        eeprom[0] = 0x11; // QSFP28
        eeprom[130] = 0x0c; // MPO Parallel Optic
        eeprom[147] = 0x00; // 850 nm VCSEL
        eeprom[148..154].copy_from_slice(b"FS.COM");
        eeprom[168..183].copy_from_slice(b"QSFP28-100G-SR4");
        // Temp = 35.5 C => 35.5 * 256 = 9088 = 0x2380
        eeprom[22..24].copy_from_slice(&9088i16.to_be_bytes());
        // Voltage = 3.3000 V => 33000 * 100 uV
        eeprom[26..28].copy_from_slice(&33000u16.to_be_bytes());
        // RX power uW (0.1 uW units): 400.0, 500.0, 1000.0, 0.0
        for (ch, raw) in [4000u16, 5000, 10000, 0].iter().enumerate() {
            eeprom[34 + ch * 2..36 + ch * 2].copy_from_slice(&raw.to_be_bytes());
        }
        // TX bias mA (2 uA = 0.002 mA units): 6.500, 6.400, 6.600, 6.550
        for (ch, raw) in [3250u16, 3200, 3300, 3275].iter().enumerate() {
            eeprom[42 + ch * 2..44 + ch * 2].copy_from_slice(&raw.to_be_bytes());
        }
        // TX power uW (0.1 uW units): 500.0 on all 4 lanes
        for ch in 0..4 {
            eeprom[50 + ch * 2..52 + ch * 2].copy_from_slice(&5000u16.to_be_bytes());
        }

        let root = env::temp_dir().join(format!("lypy-ethtool-sysfs-test-{}", process::id()));
        let _ = fs::remove_dir_all(&root);
        let eeprom_file = module_eeprom_path(&root, 32);
        assert!(eeprom_file.ends_with("bus/i2c/devices/53-0050/eeprom"));
        fs::create_dir_all(eeprom_file.parent().unwrap()).unwrap();
        fs::write(&eeprom_file, &eeprom).unwrap();

        let rendered = read_and_format_module(&root, "swp32", 32).unwrap();
        assert!(rendered.contains("Interface                                 : swp32 (cage 32)"));
        assert!(rendered.contains("Identifier                                : 0x11 (QSFP28)"));
        assert!(rendered.contains("Connector                                 : 0x0c (MPO Parallel Optic)"));
        assert!(rendered.contains("Transmitter technology                    : 0x00 (850 nm VCSEL)"));
        assert!(rendered.contains("Vendor name                               : FS.COM"));
        assert!(rendered.contains("Vendor PN                                 : QSFP28-100G-SR4"));
        assert!(rendered.contains(
            "Module temperature                        : 35.50 degrees C / 95.90 degrees F"
        ));
        assert!(rendered.contains("Module voltage                            : 3.3000 V"));
        assert!(rendered.contains("Alarm/warning flags implemented           : Yes"));
        assert!(rendered.contains("Laser tx bias current (Channel 1)         : 6.500 mA"));
        assert!(
            rendered.contains("Transmit avg optical power (Channel 1)    : 0.5000 mW / -3.01 dBm")
        );
        assert!(rendered.contains(
            "Receiver signal average optical power (Channel 1) : 0.4000 mW / -3.98 dBm"
        ));
        assert!(rendered.contains(
            "Receiver signal average optical power (Channel 3) : 1.0000 mW / 0.00 dBm"
        ));
        assert!(rendered.contains(
            "Receiver signal average optical power (Channel 4) : 0.0000 mW / -inf dBm"
        ));

        // Passive QSFP+ DAC with zeroed DOM bytes
        let mut passive = vec![0u8; 256];
        passive[0] = 0x0d; // QSFP+
        passive[130] = 0x23; // No separable connector
        passive[147] = 0xa0; // Copper cable unequalized
        passive[148..154].copy_from_slice(b"ACME  ");
        passive[168..178].copy_from_slice(b"DAC-40G-1M");
        let sum = parse_sff8436_eeprom(4, &passive).unwrap();
        assert!(sum.is_copper_cable());
        let passive_out = format_module_info("swp4", &sum);
        assert!(passive_out.contains("Identifier                                : 0x0d (QSFP+)"));
        assert!(
            passive_out.contains("Connector                                 : 0x23 (No separable connector)")
        );
        assert!(passive_out.contains(
            "Transmitter technology                    : 0xa0 (Copper cable unequalized)"
        ));
        assert!(passive_out.contains("Vendor name                               : ACME"));
        assert!(passive_out.contains("DOM telemetry                             : not available"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn formats_copper_dac_256b_suppressing_optical_laser_alarms() {
        let mut dac = vec![0u8; 256];
        dac[0] = 0x0d; // QSFP+
        dac[130] = 0x23; // No separable connector
        dac[147] = 0xa0; // Copper cable unequalized
        dac[148..154].copy_from_slice(b"FS.COM");
        dac[168..178].copy_from_slice(b"QSFP-PC01M");
        // Non-zero module temp (20.0 C) and bogus optical alarm bits set in lower page 00h
        dac[22..24].copy_from_slice(&(20i16 * 256).to_be_bytes());
        dac[26..28].copy_from_slice(&33000u16.to_be_bytes());
        dac[3] = 0xff; // rx_los & tx_los
        dac[4] = 0x0f; // tx_fault
        dac[9] = 0xff;
        dac[10] = 0xff;
        dac[11] = 0xff;
        dac[12] = 0xff;
        dac[13] = 0xff;
        dac[14] = 0xff;

        let sum = parse_sff8436_eeprom(2, &dac).unwrap();
        assert!(sum.is_copper_cable());
        let out = format_module_info("swp2s0", &sum);
        assert!(out.contains("Identifier                                : 0x0d (QSFP+)"));
        assert!(out.contains("Connector                                 : 0x23 (No separable connector)"));
        assert!(out.contains(
            "Transmitter technology                    : 0xa0 (Copper cable unequalized)"
        ));
        for ch in 1..=4 {
            assert!(out.contains(&format!(
                "Rx loss of signal (Channel {})             : Off",
                ch
            )));
            assert!(out.contains(&format!(
                "Tx fault (Channel {})                      : Off",
                ch
            )));
            assert!(out.contains(&format!(
                "Laser bias current high alarm (Channel {}) : Off",
                ch
            )));
            assert!(out.contains(&format!(
                "Laser tx power high alarm (Channel {})     : Off",
                ch
            )));
            assert!(out.contains(&format!(
                "Laser rx power high alarm (Channel {})     : Off",
                ch
            )));
            assert!(out.contains(&format!(
                "Laser rx power low warning (Channel {})    : Off",
                ch
            )));
        }
        assert!(!out.contains(": On"));
    }

    #[test]
    fn formats_optical_sr4_640b_rx_power_warnings() {
        let mut sr4 = vec![0u8; 640];
        sr4[0] = 0x0d; // QSFP+
        sr4[130] = 0x0c; // MPO Parallel Optic
        sr4[147] = 0x00; // 850 nm VCSEL
        sr4[220] = 0x08;
        sr4[148..154].copy_from_slice(b"FS.COM");
        sr4[168..178].copy_from_slice(b"QSFP-SR4-4");
        // Temp = 27.00 C => 80.60 F
        sr4[22..24].copy_from_slice(&(27i16 * 256).to_be_bytes());
        sr4[26..28].copy_from_slice(&33000u16.to_be_bytes());
        // Active Ch2 and Ch3 rx_power high warning bits
        sr4[9] = 0x02;
        sr4[10] = 0x20;

        let root = env::temp_dir().join(format!("lypy-ethtool-sr4-test-{}", process::id()));
        let _ = fs::remove_dir_all(&root);
        let eeprom_file = module_eeprom_path(&root, 31);
        fs::create_dir_all(eeprom_file.parent().unwrap()).unwrap();
        fs::write(&eeprom_file, &sr4).unwrap();

        let rendered = read_and_format_module(&root, "swp31", 31).unwrap();
        assert!(rendered.contains("Identifier                                : 0x0d (QSFP+)"));
        assert!(rendered.contains("Connector                                 : 0x0c (MPO Parallel Optic)"));
        assert!(rendered.contains("Transmitter technology                    : 0x00 (850 nm VCSEL)"));
        assert!(rendered.contains(
            "Module temperature                        : 27.00 degrees C / 80.60 degrees F"
        ));
        assert!(rendered.contains("Laser rx power high warning (Channel 1)   : Off"));
        assert!(rendered.contains("Laser rx power high warning (Channel 2)   : On"));
        assert!(rendered.contains("Laser rx power high warning (Channel 3)   : On"));
        assert!(rendered.contains("Laser rx power high warning (Channel 4)   : Off"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn formats_optical_lr4_rx_los_tx_fault_and_temp_alarm() {
        let mut lr4 = vec![0u8; 640];
        lr4[0] = 0x0d; // QSFP+
        lr4[130] = 0x0c; // MPO Parallel Optic
        lr4[147] = 0x40; // 1310 nm DFB
        lr4[148..154].copy_from_slice(b"FS.COM");
        lr4[168..178].copy_from_slice(b"QSFP-LR4-4");
        // Temp = 75.00 C, voltage = 3.3000 V
        lr4[22..24].copy_from_slice(&(75i16 * 256).to_be_bytes());
        lr4[26..28].copy_from_slice(&33000u16.to_be_bytes());
        lr4[3] = 0x09; // Rx LOS on Ch1 and Ch4
        lr4[4] = 0x02; // Tx fault on Ch2
        lr4[6] = 0x80; // Module temperature high alarm

        let sum = parse_sff8436_eeprom(30, &lr4).unwrap();
        assert!(!sum.is_copper_cable());
        let out = format_module_info("swp30s1", &sum);
        assert!(out.contains("Identifier                                : 0x0d (QSFP+)"));
        assert!(out.contains("Connector                                 : 0x0c (MPO Parallel Optic)"));
        assert!(out.contains("Transmitter technology                    : 0x40 (1310 nm DFB)"));
        assert!(out.contains("Rx loss of signal (Channel 1)             : On"));
        assert!(out.contains("Rx loss of signal (Channel 2)             : Off"));
        assert!(out.contains("Rx loss of signal (Channel 3)             : Off"));
        assert!(out.contains("Rx loss of signal (Channel 4)             : On"));
        assert!(out.contains("Tx fault (Channel 1)                      : Off"));
        assert!(out.contains("Tx fault (Channel 2)                      : On"));
        assert!(out.contains("Tx fault (Channel 3)                      : Off"));
        assert!(out.contains("Tx fault (Channel 4)                      : Off"));
        assert!(out.contains("Module temperature high alarm             : On"));
        assert!(out.contains("Module temperature low alarm              : Off"));
        assert!(out.contains("Module temperature high warning           : Off"));
        assert!(out.contains("Module temperature low warning            : Off"));
    }

    #[test]
    fn resolves_module_eeprom_paths_for_detected_boards() {
        let root = env::temp_dir().join(format!("lypy-ethtool-plat-paths-{}", process::id()));
        let _ = fs::remove_dir_all(&root);

        // Default / 0xb960 -> buses 22..53
        assert!(module_eeprom_path(&root, 1).ends_with("bus/i2c/devices/22-0050/eeprom"));
        assert!(module_eeprom_path(&root, 32).ends_with("bus/i2c/devices/53-0050/eeprom"));

        // PCI 14e4:b870 -> buses 31..62
        let pci = root.join("bus/pci/devices/0000:02:00.0");
        fs::create_dir_all(&pci).unwrap();
        fs::write(pci.join("vendor"), b"0x14e4\n").unwrap();
        fs::write(pci.join("device"), b"0xb870\n").unwrap();
        assert!(module_eeprom_path(&root, 1).ends_with("bus/i2c/devices/31-0050/eeprom"));
        assert!(module_eeprom_path(&root, 32).ends_with("bus/i2c/devices/62-0050/eeprom"));

        let rt = root.join("run_i2c");
        fs::create_dir_all(rt.join("qsfp-5")).unwrap();
        fs::write(rt.join("qsfp-5/eeprom"), b"dummy").unwrap();
        assert_eq!(
            module_eeprom_path_with_runtime(&root, Some(&rt), 5),
            rt.join("qsfp-5/eeprom")
        );
        assert!(
            module_eeprom_path_with_runtime(&root, Some(&rt), 6)
                .ends_with("bus/i2c/devices/36-0050/eeprom")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn classifies_and_formats_set_pause_and_fec_cli_args() {
        assert_eq!(
            classify_args(&svec(&["-s", "swp1", "autoneg", "on", "duplex", "half", "speed", "10000"])),
            EthtoolAction::SetPort {
                ifname: "swp1".to_string(),
                cmd: "port-set swp1 autoneg on duplex half".to_string(),
            }
        );
        assert_eq!(
            classify_args(&svec(&["-s", "swp1", "speed", "100000"])),
            EthtoolAction::Noop
        );
        assert_eq!(
            classify_args(&svec(&["-s", "enp0s20", "autoneg", "on"])),
            EthtoolAction::PassThrough
        );
        assert!(matches!(
            classify_args(&svec(&["-s", "swp1", "duplex", "bogus"])),
            EthtoolAction::Error(_)
        ));

        assert_eq!(
            classify_args(&svec(&["-A", "swp30s1", "rx", "on", "tx", "off"])),
            EthtoolAction::SetPort {
                ifname: "swp30s1".to_string(),
                cmd: "port-set swp30s1 pause-rx on pause-tx off".to_string(),
            }
        );
        assert_eq!(
            classify_args(&svec(&["--show-pause", "swp30s1"])),
            EthtoolAction::ShowPause {
                ifname: "swp30s1".to_string(),
            }
        );
        assert_eq!(
            classify_args(&svec(&["--set-fec", "swp32", "encoding", "rs"])),
            EthtoolAction::SetPort {
                ifname: "swp32".to_string(),
                cmd: "port-set swp32 fec rs".to_string(),
            }
        );
        assert_eq!(
            classify_args(&svec(&["--show-fec", "swp32"])),
            EthtoolAction::ShowFec {
                ifname: "swp32".to_string(),
            }
        );

        let kv = parse_port_get_kv("port=swp32 lp=128 autoneg=off duplex=full pause_tx=on pause_rx=off fec=rs");
        let pause_txt = format_show_pause("swp32", &kv);
        assert!(pause_txt.contains("Pause parameters for swp32:"));
        assert!(pause_txt.contains("RX:\t\toff"));
        assert!(pause_txt.contains("TX:\t\ton"));

        let fec_txt = format_show_fec("swp32", &kv).unwrap();
        assert!(fec_txt.contains("FEC parameters for swp32:"));
        assert!(fec_txt.contains("Configured FEC encodings: RS"));
        assert!(fec_txt.contains("Active FEC encoding: RS"));
    }
}

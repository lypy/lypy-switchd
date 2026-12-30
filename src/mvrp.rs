//! Dry-run IEEE 802.1Q MVRP (MRPDU) observer with direct FRR `bgpd.vty` diffing.
//!
//! Runs passively inside the `lypy-diag` thread:
//! - Decodes MVRP frames (`01:80:c2:00:00:21`, EtherType `0x88f5`) received over
//!   a best-effort non-blocking `AF_PACKET` raw socket (ignoring `PACKET_OUTGOING`).
//! - Tracks per-port declared VLANs (`New`, `JoinIn`, `JoinMt` declare; `Lv`
//!   withdraws; `In`, `Mt` are no-ops; `LeaveAll` clears stale declarations).
//! - Only queries `/run/frr/bgpd.vty` and `/sys/class/net` when a port's declared
//!   VLAN set changes or the 60-second periodic audit elapses while ports have
//!   declarations.
//! - Logs at `INFO:` level only; never modifies dataplane, Linux, or FRR state.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const MVRP_DST_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x21];
pub const ETH_P_MVRP: u16 = 0x88f5;
pub const MVRP_PROTOCOL_VERSION: u8 = 0x00;
pub const MVRP_ATTR_TYPE_VID: u8 = 0x01;
pub const MVRP_ATTR_LEN_VID: u8 = 0x02;
pub const MIN_ETH_FRAME_LEN: usize = 60;

pub const DEFAULT_BGPD_VTY_PATH: &str = "/run/frr/bgpd.vty";
pub const DEFAULT_SYS_CLASS_NET_PATH: &str = "/sys/class/net";
pub const DEFAULT_BGPD_VTY_TIMEOUT: Duration = Duration::from_secs(1);
pub const DEFAULT_AUDIT_INTERVAL: Duration = Duration::from_secs(60);
const MAX_BGPD_VTY_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 64;
const MAX_MVRP_FRAMES_PER_POLL: usize = 64;
const MVRP_RECV_BUF_LEN: usize = 2048;

const VTY_QUERY_CMD: &[u8] = b"show bgp vrf all summary json\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MvrpEvent {
    New = 0,
    JoinIn = 1,
    In = 2,
    JoinMt = 3,
    Mt = 4,
    Lv = 5,
}

impl MvrpEvent {
    pub fn from_code(code: u8) -> Result<Self, MvrpDecodeError> {
        match code {
            0 => Ok(Self::New),
            1 => Ok(Self::JoinIn),
            2 => Ok(Self::In),
            3 => Ok(Self::JoinMt),
            4 => Ok(Self::Mt),
            5 => Ok(Self::Lv),
            other => Err(MvrpDecodeError::InvalidEventCode(other)),
        }
    }

    pub fn code(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MvrpFrame {
    pub src_mac: [u8; 6],
    pub leave_all: bool,
    pub events: Vec<(u16, MvrpEvent)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MvrpDecodeError {
    TooShort { len: usize, min: usize },
    WrongDstMac([u8; 6]),
    WrongEtherType(u16),
    UnsupportedVersion(u8),
    Truncated,
    UnsupportedAttribute { attr_type: u8, attr_len: u8 },
    InvalidEventCode(u8),
}

impl fmt::Display for MvrpDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len, min } => {
                write!(f, "frame too short: {} bytes (minimum {})", len, min)
            }
            Self::WrongDstMac(mac) => write!(
                f,
                "unexpected dst MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            ),
            Self::WrongEtherType(et) => write!(f, "unexpected ethertype 0x{:04x}", et),
            Self::UnsupportedVersion(v) => write!(f, "unsupported MVRP protocol version {}", v),
            Self::Truncated => write!(f, "truncated MVRP MRPDU"),
            Self::UnsupportedAttribute { attr_type, attr_len } => write!(
                f,
                "unsupported MVRP attribute type={} len={}",
                attr_type, attr_len
            ),
            Self::InvalidEventCode(c) => write!(f, "invalid base-6 MRP event code {}", c),
        }
    }
}

impl std::error::Error for MvrpDecodeError {}

/// Decode an IEEE 802.1Q MVRP Ethernet frame (without FCS).
pub fn decode_mvrp_frame(frame: &[u8]) -> Result<MvrpFrame, MvrpDecodeError> {
    if frame.len() < 17 {
        return Err(MvrpDecodeError::TooShort {
            len: frame.len(),
            min: 17,
        });
    }

    let mut dst_mac = [0u8; 6];
    dst_mac.copy_from_slice(&frame[0..6]);
    if dst_mac != MVRP_DST_MAC {
        return Err(MvrpDecodeError::WrongDstMac(dst_mac));
    }

    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&frame[6..12]);

    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETH_P_MVRP {
        return Err(MvrpDecodeError::WrongEtherType(ethertype));
    }

    let version = frame[14];
    if version != MVRP_PROTOCOL_VERSION {
        return Err(MvrpDecodeError::UnsupportedVersion(version));
    }

    let mut pos = 15usize;
    let mut leave_all = false;
    let mut events = Vec::new();

    // Parse Message list until EndMark (0x00 0x00).
    loop {
        if pos + 2 > frame.len() {
            return Err(MvrpDecodeError::Truncated);
        }
        let attr_type = frame[pos];
        let attr_len = frame[pos + 1];
        if attr_type == 0x00 && attr_len == 0x00 {
            break;
        }
        pos += 2;

        if attr_type != MVRP_ATTR_TYPE_VID || attr_len != MVRP_ATTR_LEN_VID {
            return Err(MvrpDecodeError::UnsupportedAttribute { attr_type, attr_len });
        }

        // Parse VectorAttribute list until EndMark (0x00 0x00).
        loop {
            if pos + 2 > frame.len() {
                return Err(MvrpDecodeError::Truncated);
            }
            let vec_hdr = u16::from_be_bytes([frame[pos], frame[pos + 1]]);
            pos += 2;
            if vec_hdr == 0x0000 {
                break;
            }

            let la = (vec_hdr >> 13) & 0x07;
            let num_values = (vec_hdr & 0x1fff) as usize;
            if la == 1 {
                leave_all = true;
            }

            if pos + 2 > frame.len() {
                return Err(MvrpDecodeError::Truncated);
            }
            let first_value = u16::from_be_bytes([frame[pos], frame[pos + 1]]) & 0x0fff;
            pos += 2;

            let vec_bytes = num_values.div_ceil(3);
            if pos + vec_bytes > frame.len() {
                return Err(MvrpDecodeError::Truncated);
            }

            let mut idx = 0usize;
            for &packed in &frame[pos..pos + vec_bytes] {
                let c0 = packed / 36;
                let rem = packed % 36;
                let c1 = rem / 6;
                let c2 = rem % 6;
                for code in [c0, c1, c2] {
                    if idx >= num_values {
                        break;
                    }
                    let ev = MvrpEvent::from_code(code)?;
                    let vid = first_value.saturating_add(idx as u16);
                    if (1..=4094).contains(&vid) {
                        events.push((vid, ev));
                    }
                    idx += 1;
                }
            }
            pos += vec_bytes;
        }
    }

    Ok(MvrpFrame {
        src_mac,
        leave_all,
        events,
    })
}

/// Encode an IEEE 802.1Q MVRP Ethernet frame (without FCS, zero-padded to 60 bytes).
pub fn encode_mvrp_frame(src_mac: [u8; 6], events: &[(u16, MvrpEvent)]) -> Vec<u8> {
    encode_mvrp_frame_with_leave_all(src_mac, events, false)
}

/// Encode an IEEE 802.1Q MVRP Ethernet frame with optional `LeaveAll` flag.
pub fn encode_mvrp_frame_with_leave_all(
    src_mac: [u8; 6],
    events: &[(u16, MvrpEvent)],
    leave_all: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MIN_ETH_FRAME_LEN);
    out.extend_from_slice(&MVRP_DST_MAC);
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&ETH_P_MVRP.to_be_bytes());
    out.push(MVRP_PROTOCOL_VERSION);

    let mut filtered: Vec<(u16, MvrpEvent)> = events
        .iter()
        .copied()
        .filter(|(vid, _)| (1..=4094).contains(vid))
        .collect();
    filtered.sort_by_key(|(vid, _)| *vid);

    if !filtered.is_empty() || leave_all {
        out.push(MVRP_ATTR_TYPE_VID);
        out.push(MVRP_ATTR_LEN_VID);

        if filtered.is_empty() {
            // Pure LeaveAll VectorAttribute (leave_all=1, num_values=0, first_value=0).
            let vec_hdr: u16 = 1u16 << 13;
            out.extend_from_slice(&vec_hdr.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
        } else {
            let mut la_pending = leave_all;
            let mut start = 0usize;
            while start < filtered.len() {
                let first_vid = filtered[start].0;
                let mut end = start + 1;
                while end < filtered.len()
                    && end - start < 0x1fff
                    && filtered[end].0 == first_vid + (end - start) as u16
                {
                    end += 1;
                }
                let run = &filtered[start..end];
                let la_bits: u16 = if la_pending {
                    la_pending = false;
                    1u16 << 13
                } else {
                    0
                };
                let vec_hdr = la_bits | (run.len() as u16 & 0x1fff);
                out.extend_from_slice(&vec_hdr.to_be_bytes());
                out.extend_from_slice(&(first_vid & 0x0fff).to_be_bytes());

                for chunk in run.chunks(3) {
                    let e0 = chunk[0].1.code();
                    let e1 = chunk.get(1).map(|x| x.1.code()).unwrap_or(0);
                    let e2 = chunk.get(2).map(|x| x.1.code()).unwrap_or(0);
                    let packed = (e0 * 6 + e1) * 6 + e2;
                    out.push(packed);
                }

                start = end;
            }
        }

        // EndMark for AttributeList.
        out.extend_from_slice(&[0x00, 0x00]);
    }

    // EndMark for Message list.
    out.extend_from_slice(&[0x00, 0x00]);

    if out.len() < MIN_ETH_FRAME_LEN {
        out.resize(MIN_ETH_FRAME_LEN, 0x00);
    }
    out
}

/// Split `<ifname>.<vid>` into `(ifname, vid)` when `vid` is in `1..=4094`.
pub fn split_ifname_vid(name: &str) -> Option<(String, u16)> {
    let mut parts = name.split('.');
    let ifname = parts.next()?;
    let vid_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if ifname.is_empty()
        || !ifname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    if vid_str.is_empty() || !vid_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let vid: u16 = vid_str.parse().ok()?;
    if !(1..=4094).contains(&vid) || vid.to_string() != vid_str {
        return None;
    }
    Some((ifname.to_string(), vid))
}

/// Scan a sysfs net directory (default `/sys/class/net`) for `<ifname>.<vid>` subinterfaces.
pub fn scan_linux_vlan_subinterfaces(sys_net_path: &Path) -> BTreeMap<String, BTreeSet<u16>> {
    let mut out: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    let entries = match fs::read_dir(sys_net_path) {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && let Some((ifname, vid)) = split_ifname_vid(name)
        {
            out.entry(ifname).or_default().insert(vid);
        }
    }
    out
}

/// Query FRR `bgpd.vty` directly over `AF_UNIX` using `show bgp vrf all summary json\0`.
///
/// Expects FRR's `\0\0\0<rc>` terminator and caps total response size to 2 MiB.
pub fn query_bgpd_vty_summary_json(vty_path: &Path, timeout: Duration) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    let mut stream = UnixStream::connect(vty_path)
        .map_err(|e| format!("connect {}: {}", vty_path.display(), e))?;
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_read_timeout(Some(timeout));
    stream
        .write_all(VTY_QUERY_CMD)
        .map_err(|e| format!("write {}: {}", vty_path.display(), e))?;
    stream
        .flush()
        .map_err(|e| format!("flush {}: {}", vty_path.display(), e))?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!(
                "bgpd.vty read timed out after {} ms",
                timeout.as_millis()
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));

        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err("bgpd.vty closed before NUL-terminated response".to_string());
            }
            Ok(n) => {
                if raw.len() + n > MAX_BGPD_VTY_RESPONSE_BYTES {
                    return Err(format!(
                        "bgpd.vty response exceeded {} bytes",
                        MAX_BGPD_VTY_RESPONSE_BYTES
                    ));
                }
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() >= 4 && raw[raw.len() - 4..raw.len() - 1] == [0, 0, 0] {
                    let rc = raw[raw.len() - 1];
                    if rc != 0 {
                        return Err(format!("bgpd.vty returned non-zero status {}", rc));
                    }
                    raw.truncate(raw.len() - 4);
                    return String::from_utf8(raw)
                        .map_err(|e| format!("bgpd.vty invalid UTF-8: {}", e));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read {}: {}", vty_path.display(), e)),
        }
    }
}

/// Minimal zero-dependency parser for FRR `show bgp vrf all summary json`.
///
/// Extracts `<ifname>.<vid>` peer names from `root.<vrf>.<afi>.peers.<peer>` into
/// `BTreeMap<ifname, BTreeSet<vid>>`. If a peer object includes `"idType"`, only
/// `"interface"` peers are accepted.
pub fn parse_bgpd_summary_json_vlans(json: &str) -> Result<BTreeMap<String, BTreeSet<u16>>, String> {
    let mut parser = JsonScanner::new(json);
    let mut out: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.parse_object(|p, _vrf_name| {
        p.skip_ws();
        if p.peek_byte() != Some(b'{') {
            p.skip_value(1)?;
            return Ok(());
        }
        p.expect_byte(b'{')?;
        p.parse_object(|p, _afi_name| {
            p.skip_ws();
            if p.peek_byte() != Some(b'{') {
                p.skip_value(2)?;
                return Ok(());
            }
            p.expect_byte(b'{')?;
            p.parse_object(|p, field| {
                if field == "peers" {
                    p.skip_ws();
                    if p.peek_byte() != Some(b'{') {
                        p.skip_value(3)?;
                        return Ok(());
                    }
                    p.expect_byte(b'{')?;
                    p.parse_object(|p, peer_name| {
                        let parsed_iface = split_ifname_vid(&peer_name);
                        let mut id_type: Option<String> = None;
                        p.skip_ws();
                        if p.peek_byte() == Some(b'{') {
                            p.expect_byte(b'{')?;
                            p.parse_object(|p, pfield| {
                                if pfield == "idType" {
                                    p.skip_ws();
                                    if p.peek_byte() == Some(b'"') {
                                        id_type = Some(p.parse_string()?);
                                    } else {
                                        p.skip_value(5)?;
                                    }
                                } else {
                                    p.skip_value(5)?;
                                }
                                Ok(())
                            })?;
                        } else {
                            p.skip_value(4)?;
                        }
                        if let Some((ifname, vid)) = parsed_iface
                            && id_type.as_deref().unwrap_or("interface") == "interface"
                        {
                            out.entry(ifname).or_default().insert(vid);
                        }
                        Ok(())
                    })?;
                } else {
                    p.skip_value(3)?;
                }
                Ok(())
            })?;
            Ok(())
        })?;
        Ok(())
    })?;
    Ok(out)
}

struct JsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "JSON syntax error at byte {}: expected '{}', got '{}'",
                self.pos, expected as char, b as char
            )),
            None => Err(format!(
                "JSON unexpected EOF: expected '{}'",
                expected as char
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut s = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(s),
                b'\\' => {
                    let esc = self
                        .bytes
                        .get(self.pos)
                        .copied()
                        .ok_or_else(|| "JSON truncated escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        b'/' => s.push('/'),
                        b'b' => s.push('\u{0008}'),
                        b'f' => s.push('\u{000c}'),
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("JSON truncated \\u escape".to_string());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "JSON invalid \\u escape".to_string())?;
                            self.pos += 4;
                            let code = u16::from_str_radix(hex, 16)
                                .map_err(|_| "JSON invalid \\u hex".to_string())?;
                            if let Some(ch) = char::from_u32(code as u32) {
                                s.push(ch);
                            }
                        }
                        other => return Err(format!("JSON unknown escape \\{}", other as char)),
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    while let Some(&nb) = self.bytes.get(self.pos) {
                        if nb == b'"' || nb == b'\\' {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "JSON invalid UTF-8 string".to_string())?;
                    s.push_str(slice);
                }
            }
        }
        Err("JSON unterminated string".to_string())
    }

    fn parse_object<F>(&mut self, mut on_pair: F) -> Result<(), String>
    where
        F: FnMut(&mut Self, String) -> Result<(), String>,
    {
        self.skip_ws();
        if self.peek_byte() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            on_pair(self, key)?;
            self.skip_ws();
            match self.bytes.get(self.pos).copied() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(b) => {
                    return Err(format!(
                        "JSON syntax error at byte {}: expected ',' or '}}', got '{}'",
                        self.pos, b as char
                    ));
                }
                None => return Err("JSON unexpected EOF in object".to_string()),
            }
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting too deep".to_string());
        }
        self.skip_ws();
        match self.peek_byte() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.parse_object(|p, _| p.skip_value(depth + 1))
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek_byte() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.bytes.get(self.pos).copied() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        Some(b) => {
                            return Err(format!(
                                "JSON syntax error in array at byte {}: '{}'",
                                self.pos, b as char
                            ));
                        }
                        None => return Err("JSON unexpected EOF in array".to_string()),
                    }
                }
            }
            Some(b't') => self.expect_lit(b"true"),
            Some(b'f') => self.expect_lit(b"false"),
            Some(b'n') => self.expect_lit(b"null"),
            Some(b'-' | b'0'..=b'9') => {
                self.pos += 1;
                while let Some(&b) = self.bytes.get(self.pos) {
                    if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(())
            }
            Some(b) => Err(format!(
                "JSON unexpected byte '{}' at {}",
                b as char, self.pos
            )),
            None => Err("JSON unexpected EOF".to_string()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("JSON invalid literal at byte {}", self.pos))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MvrpPortStatus {
    Match,
    ChangeNeeded,
    BgpdUnavailable,
}

impl MvrpPortStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Match => "MATCH",
            Self::ChangeNeeded => "CHANGE_NEEDED",
            Self::BgpdUnavailable => "BGPD_UNAVAILABLE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortDiff {
    pub status: MvrpPortStatus,
    pub missing_bgp: BTreeSet<u16>,
    pub missing_linux: BTreeSet<u16>,
    pub bgpd_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PortMvrpState {
    pub ifname: String,
    pub declared_vlans: BTreeSet<u16>,
    pub frames_rx: u64,
    pub leave_all_rx: u64,
    pub last_rx: Option<Instant>,
    pub last_diff: Option<PortDiff>,
}

pub struct MvrpObserver {
    enabled: bool,
    vty_path: PathBuf,
    sys_net_path: PathBuf,
    vty_timeout: Duration,
    audit_interval: Duration,
    ports: BTreeMap<i32, PortMvrpState>,
    frames_rx_total: u64,
    bgpd_queries: u64,
    last_audit: Option<Instant>,
}

impl MvrpObserver {
    pub fn new(enabled: bool) -> Self {
        Self::with_paths(
            enabled,
            PathBuf::from(DEFAULT_BGPD_VTY_PATH),
            PathBuf::from(DEFAULT_SYS_CLASS_NET_PATH),
            DEFAULT_BGPD_VTY_TIMEOUT,
            DEFAULT_AUDIT_INTERVAL,
        )
    }

    pub fn with_paths(
        enabled: bool,
        vty_path: PathBuf,
        sys_net_path: PathBuf,
        vty_timeout: Duration,
        audit_interval: Duration,
    ) -> Self {
        Self {
            enabled,
            vty_path,
            sys_net_path,
            vty_timeout,
            audit_interval,
            ports: BTreeMap::new(),
            frames_rx_total: 0,
            bgpd_queries: 0,
            last_audit: None,
        }
    }

    pub fn bgpd_queries(&self) -> u64 {
        self.bgpd_queries
    }

    pub fn frames_rx_total(&self) -> u64 {
        self.frames_rx_total
    }

    pub fn port_state(&self, ifindex: i32) -> Option<&PortMvrpState> {
        self.ports.get(&ifindex)
    }

    /// Apply a decoded MVRP frame for `ifindex`/`ifname`.
    ///
    /// Queries `bgpd.vty` and `/sys/class/net` ONLY if this port's `declared_vlans`
    /// set actually changed.
    pub fn record_frame(&mut self, ifindex: i32, ifname: &str, frame: &MvrpFrame, now: Instant) {
        self.frames_rx_total += 1;
        let state = self.ports.entry(ifindex).or_insert_with(|| PortMvrpState {
            ifname: ifname.to_string(),
            declared_vlans: BTreeSet::new(),
            frames_rx: 0,
            leave_all_rx: 0,
            last_rx: None,
            last_diff: None,
        });
        if !ifname.is_empty() {
            state.ifname = ifname.to_string();
        }
        state.frames_rx += 1;
        state.last_rx = Some(now);

        let prev_declared = state.declared_vlans.clone();
        if frame.leave_all {
            state.leave_all_rx += 1;
            state.declared_vlans.clear();
        }
        for &(vid, ev) in &frame.events {
            match ev {
                MvrpEvent::New | MvrpEvent::JoinIn | MvrpEvent::JoinMt => {
                    state.declared_vlans.insert(vid);
                }
                MvrpEvent::Lv => {
                    state.declared_vlans.remove(&vid);
                }
                MvrpEvent::In | MvrpEvent::Mt => {}
            }
        }

        if state.declared_vlans != prev_declared {
            self.audit_now(now, Some(ifindex));
        }
    }

    /// Run a periodic audit when at least one port has declarations and `audit_interval`
    /// has elapsed since the previous query.
    pub fn maybe_audit(&mut self, now: Instant) -> bool {
        let has_declarations = self.ports.values().any(|p| !p.declared_vlans.is_empty());
        if !has_declarations {
            return false;
        }
        let due = match self.last_audit {
            None => true,
            Some(last) => now.duration_since(last) >= self.audit_interval,
        };
        if !due {
            return false;
        }
        self.audit_now(now, None);
        true
    }

    fn audit_now(&mut self, now: Instant, changed_ifindex: Option<i32>) {
        self.bgpd_queries += 1;
        self.last_audit = Some(now);

        let linux_vlans = scan_linux_vlan_subinterfaces(&self.sys_net_path);
        let bgpd_result = query_bgpd_vty_summary_json(&self.vty_path, self.vty_timeout)
            .and_then(|json| parse_bgpd_summary_json_vlans(&json));

        for (&ifindex, state) in &mut self.ports {
            let should_update = changed_ifindex == Some(ifindex) || !state.declared_vlans.is_empty();
            if !should_update {
                continue;
            }
            let linux_set = linux_vlans.get(&state.ifname);
            let missing_linux: BTreeSet<u16> = state
                .declared_vlans
                .iter()
                .copied()
                .filter(|vid| !linux_set.is_some_and(|s| s.contains(vid)))
                .collect();

            let diff = match bgpd_result {
                Ok(ref bgp_map) => {
                    let bgp_set = bgp_map.get(&state.ifname);
                    let missing_bgp: BTreeSet<u16> = state
                        .declared_vlans
                        .iter()
                        .copied()
                        .filter(|vid| !bgp_set.is_some_and(|s| s.contains(vid)))
                        .collect();
                    let status = if missing_bgp.is_empty() && missing_linux.is_empty() {
                        MvrpPortStatus::Match
                    } else {
                        MvrpPortStatus::ChangeNeeded
                    };
                    PortDiff {
                        status,
                        missing_bgp,
                        missing_linux,
                        bgpd_error: None,
                    }
                }
                Err(ref err) => PortDiff {
                    status: MvrpPortStatus::BgpdUnavailable,
                    missing_bgp: BTreeSet::new(),
                    missing_linux,
                    bgpd_error: Some(err.clone()),
                },
            };

            let decl_str = format_vid_list(&state.declared_vlans);
            let mbgp_str = format_vid_list(&diff.missing_bgp);
            let mlin_str = format_vid_list(&diff.missing_linux);
            match diff.bgpd_error {
                Some(ref err) => {
                    eprintln!(
                        "INFO: mvrp dry-run port={} status={} declared={} missing_bgp={} missing_linux={} err={}",
                        state.ifname,
                        diff.status.as_str(),
                        decl_str,
                        mbgp_str,
                        mlin_str,
                        err
                    );
                }
                None => {
                    eprintln!(
                        "INFO: mvrp dry-run port={} status={} declared={} missing_bgp={} missing_linux={}",
                        state.ifname,
                        diff.status.as_str(),
                        decl_str,
                        mbgp_str,
                        mlin_str
                    );
                }
            }
            state.last_diff = Some(diff);
        }
    }

    /// Format `--diag "mvrp show"` output.
    pub fn format_show(&self) -> String {
        let audit_age = match self.last_audit {
            Some(ts) => ts.elapsed().as_secs().to_string(),
            None => "none".to_string(),
        };
        let mut out = format!(
            "mvrp_observer enabled={} frames_rx={} bgpd_queries={} ports={} last_audit_age_s={}\n",
            self.enabled,
            self.frames_rx_total,
            self.bgpd_queries,
            self.ports.len(),
            audit_age
        );
        for (&ifindex, state) in &self.ports {
            let status = state
                .last_diff
                .as_ref()
                .map(|d| d.status.as_str())
                .unwrap_or("PENDING");
            let missing_bgp = state
                .last_diff
                .as_ref()
                .map(|d| format_vid_list(&d.missing_bgp))
                .unwrap_or_else(|| "[]".to_string());
            let missing_linux = state
                .last_diff
                .as_ref()
                .map(|d| format_vid_list(&d.missing_linux))
                .unwrap_or_else(|| "[]".to_string());
            out.push_str(&format!(
                "port={} ifindex={} status={} declared={} missing_bgp={} missing_linux={} frames_rx={} leave_all_rx={}",
                state.ifname,
                ifindex,
                status,
                format_vid_list(&state.declared_vlans),
                missing_bgp,
                missing_linux,
                state.frames_rx,
                state.leave_all_rx
            ));
            if let Some(ref diff) = state.last_diff
                && let Some(ref err) = diff.bgpd_error
            {
                out.push_str(&format!(" err={}", err));
            }
            out.push('\n');
        }
        out
    }
}

fn format_vid_list(vids: &BTreeSet<u16>) -> String {
    let mut s = String::from("[");
    for (i, vid) in vids.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&vid.to_string());
    }
    s.push(']');
    s
}

#[cfg(target_os = "linux")]
mod sys {
    use super::*;
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    use std::os::raw::{c_char, c_int, c_uint, c_void};

    const AF_PACKET: c_int = 17;
    const SOCK_RAW: c_int = 3;
    const SOCK_NONBLOCK: c_int = 0o4000;
    const SOCK_CLOEXEC: c_int = 0o2000000;
    const PACKET_OUTGOING: u8 = 4;
    const IF_NAMESIZE: usize = 16;

    #[repr(C)]
    struct SockAddrLl {
        sll_family: u16,
        sll_protocol: u16,
        sll_ifindex: c_int,
        sll_hatype: u16,
        sll_pkttype: u8,
        sll_halen: u8,
        sll_addr: [u8; 8],
    }

    unsafe extern "C" {
        fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        fn recvfrom(
            sockfd: c_int,
            buf: *mut c_void,
            len: usize,
            flags: c_int,
            src_addr: *mut SockAddrLl,
            addrlen: *mut u32,
        ) -> isize;
        fn if_indextoname(ifindex: c_uint, ifname: *mut c_char) -> *mut c_char;
    }

    pub fn open_mvrp_packet_socket() -> Result<OwnedFd, io::Error> {
        let fd = unsafe {
            socket(
                AF_PACKET,
                SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                ETH_P_MVRP.to_be() as c_int,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub fn drain_mvrp_socket_with<F>(fd: RawFd, max_frames: usize, mut on_frame: F) -> usize
    where
        F: FnMut(i32, &str, &MvrpFrame),
    {
        let mut buf = [0u8; MVRP_RECV_BUF_LEN];
        let mut processed = 0usize;
        for _ in 0..max_frames {
            let mut sll = SockAddrLl {
                sll_family: 0,
                sll_protocol: 0,
                sll_ifindex: 0,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 0,
                sll_addr: [0u8; 8],
            };
            let mut sll_len = std::mem::size_of::<SockAddrLl>() as u32;
            let n = unsafe {
                recvfrom(
                    fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    &mut sll,
                    &mut sll_len,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if n == 0 || sll.sll_pkttype == PACKET_OUTGOING || sll.sll_ifindex <= 0 {
                continue;
            }
            let mut name_buf = [0u8; IF_NAMESIZE];
            let ptr = unsafe {
                if_indextoname(sll.sll_ifindex as c_uint, name_buf.as_mut_ptr() as *mut c_char)
            };
            if ptr.is_null() {
                continue;
            }
            let name_len = name_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_buf.len());
            let ifname = match std::str::from_utf8(&name_buf[..name_len]) {
                Ok(s) => s,
                Err(_) => continue,
            };
            if let Ok(frame) = decode_mvrp_frame(&buf[..n as usize]) {
                on_frame(sll.sll_ifindex, ifname, &frame);
                processed += 1;
            }
        }
        processed
    }

    pub fn drain_mvrp_socket(fd: RawFd, observer: &mut MvrpObserver) -> usize {
        drain_mvrp_socket_with(fd, MAX_MVRP_FRAMES_PER_POLL, |ifindex, ifname, frame| {
            observer.record_frame(ifindex, ifname, frame, Instant::now());
        })
    }
}

#[cfg(target_os = "linux")]
pub use sys::{drain_mvrp_socket, drain_mvrp_socket_with, open_mvrp_packet_socket};

#[cfg(not(target_os = "linux"))]
pub fn open_mvrp_packet_socket() -> Result<std::os::fd::OwnedFd, io::Error> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AF_PACKET only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn drain_mvrp_socket_with<F>(
    _fd: std::os::fd::RawFd,
    _max_frames: usize,
    _on_frame: F,
) -> usize
where
    F: FnMut(i32, &str, &MvrpFrame),
{
    0
}

#[cfg(not(target_os = "linux"))]
pub fn drain_mvrp_socket(_fd: std::os::fd::RawFd, _observer: &mut MvrpObserver) -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn unique_tmp_dir(prefix: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), id));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    const SRC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];

    #[test]
    fn decode_encode_roundtrip_single_and_multi_vid_vectors() {
        let events = vec![
            (10, MvrpEvent::New),
            (11, MvrpEvent::JoinIn),
            (12, MvrpEvent::In),
            (13, MvrpEvent::JoinMt),
            (14, MvrpEvent::Mt),
            (15, MvrpEvent::Lv),
            (16, MvrpEvent::JoinIn),
            (3999, MvrpEvent::JoinIn),
        ];
        let raw = encode_mvrp_frame(SRC, &events);
        assert!(raw.len() >= MIN_ETH_FRAME_LEN);
        let decoded = decode_mvrp_frame(&raw).unwrap();
        assert_eq!(decoded.src_mac, SRC);
        assert!(!decoded.leave_all);
        assert_eq!(decoded.events, events);
    }

    #[test]
    fn decode_encode_leave_all_pure_and_with_events() {
        let pure = encode_mvrp_frame_with_leave_all(SRC, &[], true);
        let d_pure = decode_mvrp_frame(&pure).unwrap();
        assert!(d_pure.leave_all);
        assert!(d_pure.events.is_empty());

        let combo = encode_mvrp_frame_with_leave_all(SRC, &[(10, MvrpEvent::JoinIn)], true);
        let d_combo = decode_mvrp_frame(&combo).unwrap();
        assert!(d_combo.leave_all);
        assert_eq!(d_combo.events, vec![(10, MvrpEvent::JoinIn)]);
    }

    #[test]
    fn decode_rejects_malformed_and_wrong_headers() {
        assert!(matches!(
            decode_mvrp_frame(&[0u8; 10]),
            Err(MvrpDecodeError::TooShort { .. })
        ));

        let mut bad_dst = encode_mvrp_frame(SRC, &[(10, MvrpEvent::JoinIn)]);
        bad_dst[5] = 0x22;
        assert!(matches!(
            decode_mvrp_frame(&bad_dst),
            Err(MvrpDecodeError::WrongDstMac(_))
        ));

        let mut bad_et = encode_mvrp_frame(SRC, &[(10, MvrpEvent::JoinIn)]);
        bad_et[12] = 0x81;
        bad_et[13] = 0x00;
        assert!(matches!(
            decode_mvrp_frame(&bad_et),
            Err(MvrpDecodeError::WrongEtherType(0x8100))
        ));

        let mut bad_ver = encode_mvrp_frame(SRC, &[(10, MvrpEvent::JoinIn)]);
        bad_ver[14] = 0x01;
        assert!(matches!(
            decode_mvrp_frame(&bad_ver),
            Err(MvrpDecodeError::UnsupportedVersion(1))
        ));

        let mut trunc = Vec::new();
        trunc.extend_from_slice(&MVRP_DST_MAC);
        trunc.extend_from_slice(&SRC);
        trunc.extend_from_slice(&ETH_P_MVRP.to_be_bytes());
        trunc.push(0x00);
        trunc.extend_from_slice(&[MVRP_ATTR_TYPE_VID, MVRP_ATTR_LEN_VID]);
        trunc.extend_from_slice(&1u16.to_be_bytes());
        trunc.extend_from_slice(&10u16.to_be_bytes());
        assert!(matches!(
            decode_mvrp_frame(&trunc),
            Err(MvrpDecodeError::Truncated)
        ));

        let mut bad_ev = Vec::new();
        bad_ev.extend_from_slice(&MVRP_DST_MAC);
        bad_ev.extend_from_slice(&SRC);
        bad_ev.extend_from_slice(&ETH_P_MVRP.to_be_bytes());
        bad_ev.push(0x00);
        bad_ev.extend_from_slice(&[MVRP_ATTR_TYPE_VID, MVRP_ATTR_LEN_VID]);
        bad_ev.extend_from_slice(&1u16.to_be_bytes());
        bad_ev.extend_from_slice(&10u16.to_be_bytes());
        bad_ev.push(6 * 36);
        bad_ev.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        assert!(matches!(
            decode_mvrp_frame(&bad_ev),
            Err(MvrpDecodeError::InvalidEventCode(6))
        ));

        let mut bad_attr = Vec::new();
        bad_attr.extend_from_slice(&MVRP_DST_MAC);
        bad_attr.extend_from_slice(&SRC);
        bad_attr.extend_from_slice(&ETH_P_MVRP.to_be_bytes());
        bad_attr.push(0x00);
        bad_attr.extend_from_slice(&[0x02, 0x02, 0x00, 0x00]);
        assert!(matches!(
            decode_mvrp_frame(&bad_attr),
            Err(MvrpDecodeError::UnsupportedAttribute {
                attr_type: 2,
                attr_len: 2
            })
        ));
    }

    #[test]
    fn parse_frr10_bgpd_summary_json_extracts_interface_vlans() {
        let sample = r#"{
"default":{
"ipv4Unicast":{
  "routerId":"192.0.2.20",
  "peers":{
    "fd00::2":{"idType":"ipv6","state":"Established"},
    "10.255.255.253":{"idType":"ipv4","state":"Established"},
    "swp30s1.10":{"idType":"interface","state":"Established"},
    "swp30s2.12":{"idType":"interface","state":"Established"}
  },
  "bestPath":{"multiPathRelax":"true"}
}
},
"hs":{
"ipv6Unicast":{
  "peers":{
    "swp30s1.10":{"idType":"interface","state":"Established"},
    "br-wan.1211":{"idType":"interface","state":"Connect"}
  }
}
}
}"#;
        let map = parse_bgpd_summary_json_vlans(sample).unwrap();
        assert_eq!(map.get("swp30s1").unwrap(), &BTreeSet::from([10u16]));
        assert_eq!(map.get("swp30s2").unwrap(), &BTreeSet::from([12u16]));
        assert_eq!(map.get("br-wan").unwrap(), &BTreeSet::from([1211u16]));
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn observer_mock_bgpd_vty_match_change_needed_leave_and_suppression() {
        let tmp = unique_tmp_dir("lypy-mvrp-mock");
        let vty_path = tmp.join("bgpd.vty");
        let sys_net = tmp.join("net");
        fs::create_dir_all(sys_net.join("swp30s1")).unwrap();
        fs::create_dir_all(sys_net.join("swp30s1.10")).unwrap();
        fs::create_dir_all(sys_net.join("lo")).unwrap();

        let listener = UnixListener::bind(&vty_path).unwrap();
        let served = Arc::new(AtomicUsize::new(0));
        let served_bg = Arc::clone(&served);
        let server_thread = thread::spawn(move || {
            let json = r#"{"hs":{"ipv6Unicast":{"peers":{"swp30s1.10":{"idType":"interface"}}}}}"#;
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req = Vec::new();
                let mut b = [0u8; 1];
                while stream.read(&mut b).unwrap() == 1 {
                    if b[0] == 0 {
                        break;
                    }
                    req.push(b[0]);
                }
                assert_eq!(req, b"show bgp vrf all summary json");
                let mut resp = json.as_bytes().to_vec();
                resp.extend_from_slice(&[0, 0, 0, 0]);
                stream.write_all(&resp).unwrap();
                stream.flush().unwrap();
                served_bg.fetch_add(1, Ordering::Relaxed);
            }
        });

        let mut obs = MvrpObserver::with_paths(
            true,
            vty_path.clone(),
            sys_net,
            Duration::from_secs(1),
            Duration::from_secs(60),
        );
        let t0 = Instant::now();

        let f_join10 = decode_mvrp_frame(&encode_mvrp_frame(SRC, &[(10, MvrpEvent::JoinIn)])).unwrap();
        obs.record_frame(42, "swp30s1", &f_join10, t0);
        assert_eq!(obs.bgpd_queries(), 1);
        let show1 = obs.format_show();
        assert!(
            show1.contains("port=swp30s1 ifindex=42 status=MATCH declared=[10] missing_bgp=[] missing_linux=[]"),
            "got: {}",
            show1
        );

        obs.record_frame(42, "swp30s1", &f_join10, t0 + Duration::from_secs(1));
        let f_noop = decode_mvrp_frame(&encode_mvrp_frame(SRC, &[(99, MvrpEvent::In), (100, MvrpEvent::Mt)])).unwrap();
        obs.record_frame(42, "swp30s1", &f_noop, t0 + Duration::from_secs(2));
        assert_eq!(obs.bgpd_queries(), 1);
        assert!(!obs.maybe_audit(t0 + Duration::from_secs(10)));
        assert_eq!(obs.bgpd_queries(), 1);

        let f_join3999 = decode_mvrp_frame(&encode_mvrp_frame(SRC, &[(3999, MvrpEvent::JoinIn)])).unwrap();
        obs.record_frame(42, "swp30s1", &f_join3999, t0 + Duration::from_secs(3));
        assert_eq!(obs.bgpd_queries(), 2);
        let show2 = obs.format_show();
        assert!(
            show2.contains("status=CHANGE_NEEDED declared=[10,3999] missing_bgp=[3999] missing_linux=[3999]"),
            "got: {}",
            show2
        );

        let f_lv3999 = decode_mvrp_frame(&encode_mvrp_frame(SRC, &[(3999, MvrpEvent::Lv)])).unwrap();
        obs.record_frame(42, "swp30s1", &f_lv3999, t0 + Duration::from_secs(4));
        assert_eq!(obs.bgpd_queries(), 3);
        let show3 = obs.format_show();
        assert!(
            show3.contains("status=MATCH declared=[10] missing_bgp=[] missing_linux=[]"),
            "got: {}",
            show3
        );

        assert!(obs.maybe_audit(t0 + Duration::from_secs(65)));
        assert_eq!(obs.bgpd_queries(), 4);

        server_thread.join().unwrap();
        assert_eq!(served.load(Ordering::Relaxed), 4);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn observer_handles_missing_and_hanging_bgpd_vty_gracefully() {
        let tmp = unique_tmp_dir("lypy-mvrp-err");
        let missing_vty = tmp.join("missing.vty");
        let sys_net = tmp.join("net");
        fs::create_dir_all(sys_net.join("swp30s1.10")).unwrap();

        let mut obs = MvrpObserver::with_paths(
            true,
            missing_vty,
            sys_net,
            Duration::from_millis(100),
            Duration::from_secs(60),
        );
        let f_join10 = decode_mvrp_frame(&encode_mvrp_frame(SRC, &[(10, MvrpEvent::JoinIn)])).unwrap();
        obs.record_frame(7, "swp30s1", &f_join10, Instant::now());
        let show = obs.format_show();
        assert!(show.contains("status=BGPD_UNAVAILABLE"), "got: {}", show);
        assert!(show.contains("declared=[10]"), "got: {}", show);
        assert!(show.contains("missing_linux=[]"), "got: {}", show);

        let hang_vty = tmp.join("hang.vty");
        let listener = UnixListener::bind(&hang_vty).unwrap();
        let hang_thread = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(400));
        });
        let start = Instant::now();
        let err = query_bgpd_vty_summary_json(&hang_vty, Duration::from_millis(100)).unwrap_err();
        assert!(start.elapsed() < Duration::from_millis(350), "elapsed={:?}", start.elapsed());
        assert!(
            err.contains("timed out")
                || err.contains("Resource temporarily unavailable")
                || err.contains("read"),
            "err={}",
            err
        );
        hang_thread.join().unwrap();

        let f_la = decode_mvrp_frame(&encode_mvrp_frame_with_leave_all(SRC, &[], true)).unwrap();
        obs.record_frame(7, "swp30s1", &f_la, Instant::now());
        assert!(obs.port_state(7).unwrap().declared_vlans.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }
}

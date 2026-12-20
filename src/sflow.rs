//! Native RFC 3176 sFlow v5 exporter for lypy-switchd.
//!
//! Reads `/etc/lypy-switchd/sflow.conf` (falling back to `/etc/hsflowd.conf`),
//! receives hardware-sampled ingress frames from
//! Broadcom KNET (`BCM_KNET_DEST_T_BCM_RX_API` + `bcmRxReasonSampleSource`),
//! pairs them with live Tomahawk 1 ASIC interface counters, and transmits
//! standard sFlow v5 UDP datagrams bound to the configured `agent` VRF
//! (`SO_BINDTODEVICE`).

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::num::NonZeroU32;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Instant;

use crate::types::LogicalPort;

pub const DEFAULT_SFLOW_PORT: u16 = 6343;
pub const DEFAULT_SAMPLING_RATE: u32 = 1000;
pub const DEFAULT_POLLING_SECS: u32 = 30;
pub const DEFAULT_HEADER_BYTES: usize = 128;
pub const MAX_DATAGRAM_BYTES: usize = 1400;

const SFLOW_VERSION_5: u32 = 5;
const ADDR_TYPE_IPV4: u32 = 1;
const ADDR_TYPE_IPV6: u32 = 2;
const SAMPLE_TYPE_FLOW: u32 = 1;
const SAMPLE_TYPE_COUNTER: u32 = 2;
const RECORD_RAW_PACKET_HEADER: u32 = 1;
const RECORD_GENERIC_IF_COUNTERS: u32 = 1;
const HEADER_PROTOCOL_ETHERNET: u32 = 1;
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const ETHERTYPE_8021Q: [u8; 2] = [0x81, 0x00];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SflowConfig {
    pub agent: String,
    pub collectors: Vec<SocketAddr>,
    pub sampling_rate: u32,
    pub polling_secs: u32,
    pub header_bytes: usize,
}

impl Default for SflowConfig {
    fn default() -> Self {
        Self {
            agent: "internet".to_string(),
            collectors: Vec::new(),
            sampling_rate: DEFAULT_SAMPLING_RATE,
            polling_secs: DEFAULT_POLLING_SECS,
            header_bytes: DEFAULT_HEADER_BYTES,
        }
    }
}

impl SflowConfig {
    pub fn try_load_from_disk(path: &Path) -> Result<Option<Self>, String> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse_strict(&text).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read {}: {}", path.display(), e)),
        }
    }

    pub fn load_from_disk(path: &Path) -> Self {
        match Self::try_load_from_disk(path) {
            Ok(Some(cfg)) => cfg,
            Ok(None) => Self::default(),
            Err(e) => {
                eprintln!(
                    "ERROR: malformed sFlow config {}: {} (disabling sFlow)",
                    path.display(),
                    e
                );
                Self::default()
            }
        }
    }

    /// Load sFlow configuration from `/etc/lypy-switchd/sflow.conf`, falling
    /// back to `/etc/hsflowd.conf` if the native path does not exist.
    pub fn load_default_from_root(root: &Path) -> Self {
        let native = root.join("etc/lypy-switchd/sflow.conf");
        if native.exists() {
            return Self::load_from_disk(&native);
        }
        let legacy = root.join("etc/hsflowd.conf");
        Self::load_from_disk(&legacy)
    }

    /// Strictly parse host-sflow `sflow { ... }` configuration syntax with a
    /// brace/semicolon/whitespace tokenizer, failing closed on malformed input.
    pub fn parse_strict(contents: &str) -> Result<Self, String> {
        let tokens = tokenize_sflow_conf(contents);
        let mut cfg = Self::default();
        let mut pos = 0usize;

        while pos < tokens.len() {
            match &tokens[pos] {
                SflowToken::Semicolon => {
                    pos += 1;
                }
                SflowToken::RBrace => {
                    return Err("unexpected '}' at top level".to_string());
                }
                SflowToken::Word(w) if w == "sflow" => {
                    pos += 1;
                    if !matches!(tokens.get(pos), Some(SflowToken::LBrace)) {
                        return Err("expected '{' after 'sflow'".to_string());
                    }
                    pos += 1;
                    parse_sflow_block(&tokens, &mut pos, &mut cfg, true)?;
                }
                SflowToken::Word(_) => {
                    parse_sflow_statement(&tokens, &mut pos, &mut cfg)?;
                }
                other => {
                    return Err(format!("unexpected token {:?} at top level", other));
                }
            }
        }
        Ok(cfg)
    }

    /// Parse host-sflow `sflow { ... }` configuration syntax, returning defaults on error.
    pub fn parse(contents: &str) -> Self {
        match Self::parse_strict(contents) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("WARN: malformed sFlow config: {} (using defaults)", e);
                Self::default()
            }
        }
    }

    pub fn has_collectors(&self) -> bool {
        !self.collectors.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SflowToken {
    LBrace,
    RBrace,
    Equals,
    Semicolon,
    Word(String),
}

fn tokenize_sflow_conf(contents: &str) -> Vec<SflowToken> {
    let mut out = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.split('#').next().unwrap_or("");
        let mut word = String::new();
        let flush_word = |word: &mut String, out: &mut Vec<SflowToken>| {
            if !word.is_empty() {
                out.push(SflowToken::Word(std::mem::take(word)));
            }
        };
        for ch in line.chars() {
            match ch {
                '{' => {
                    flush_word(&mut word, &mut out);
                    out.push(SflowToken::LBrace);
                }
                '}' => {
                    flush_word(&mut word, &mut out);
                    out.push(SflowToken::RBrace);
                }
                '=' => {
                    flush_word(&mut word, &mut out);
                    out.push(SflowToken::Equals);
                }
                ';' => {
                    flush_word(&mut word, &mut out);
                    out.push(SflowToken::Semicolon);
                }
                c if c.is_whitespace() => {
                    flush_word(&mut word, &mut out);
                }
                c => word.push(c),
            }
        }
        flush_word(&mut word, &mut out);
    }
    out
}

fn skip_balanced_block(tokens: &[SflowToken], pos: &mut usize, block_name: &str) -> Result<(), String> {
    let mut depth = 1usize;
    while *pos < tokens.len() {
        match tokens[*pos] {
            SflowToken::LBrace => depth += 1,
            SflowToken::RBrace => {
                depth -= 1;
                *pos += 1;
                if depth == 0 {
                    return Ok(());
                }
                continue;
            }
            _ => {}
        }
        *pos += 1;
    }
    Err(format!("unterminated '{}' block: missing '}}'", block_name))
}

fn parse_collector_block(tokens: &[SflowToken], pos: &mut usize, cfg: &mut SflowConfig) -> Result<(), String> {
    let mut coll_ip: Option<IpAddr> = None;
    let mut coll_port: u16 = DEFAULT_SFLOW_PORT;

    while *pos < tokens.len() {
        match &tokens[*pos] {
            SflowToken::Semicolon => {
                *pos += 1;
            }
            SflowToken::RBrace => {
                *pos += 1;
                let addr = coll_ip.ok_or_else(|| "collector block missing 'ip'".to_string())?;
                cfg.collectors.push(SocketAddr::new(addr, coll_port));
                return Ok(());
            }
            SflowToken::Word(key) => {
                let key = key.clone();
                *pos += 1;
                if !matches!(tokens.get(*pos), Some(SflowToken::Equals)) {
                    return Err(format!("expected '=' after collector key '{}'", key));
                }
                *pos += 1;
                let Some(SflowToken::Word(val)) = tokens.get(*pos) else {
                    return Err(format!("expected value for collector key '{}'", key));
                };
                let val = val.as_str();
                *pos += 1;
                match key.as_str() {
                    "ip" => {
                        let parsed = val
                            .parse::<IpAddr>()
                            .map_err(|_| format!("invalid collector ip '{}'", val))?;
                        coll_ip = Some(parsed);
                    }
                    "udpport" | "port" => {
                        let p = val
                            .parse::<u16>()
                            .map_err(|_| format!("invalid collector port '{}'", val))?;
                        if p == 0 {
                            return Err("collector port must be non-zero".to_string());
                        }
                        coll_port = p;
                    }
                    other => {
                        return Err(format!("unknown collector directive '{}'", other));
                    }
                }
            }
            other => {
                return Err(format!("unexpected token {:?} inside collector block", other));
            }
        }
    }
    Err("unterminated collector block: missing '}'".to_string())
}

fn parse_sflow_statement(
    tokens: &[SflowToken],
    pos: &mut usize,
    cfg: &mut SflowConfig,
) -> Result<(), String> {
    let Some(SflowToken::Word(key)) = tokens.get(*pos) else {
        return Err(format!("expected directive name, got {:?}", tokens.get(*pos)));
    };
    let key = key.clone();
    *pos += 1;

    if key == "collector" {
        if !matches!(tokens.get(*pos), Some(SflowToken::LBrace)) {
            return Err("expected '{' after 'collector'".to_string());
        }
        *pos += 1;
        return parse_collector_block(tokens, pos, cfg);
    }

    match tokens.get(*pos) {
        Some(SflowToken::LBrace) => {
            *pos += 1;
            skip_balanced_block(tokens, pos, &key)
        }
        Some(SflowToken::Equals) => {
            *pos += 1;
            let Some(SflowToken::Word(val)) = tokens.get(*pos) else {
                return Err(format!("expected value after '{} ='", key));
            };
            let val = val.as_str();
            *pos += 1;
            match key.as_str() {
                "agent" => {
                    if val.is_empty() {
                        return Err("agent value must not be empty".to_string());
                    }
                    cfg.agent = val.to_string();
                }
                "sampling" => {
                    cfg.sampling_rate = val
                        .parse::<u32>()
                        .map_err(|_| format!("invalid sampling value '{}'", val))?;
                }
                "polling" => {
                    cfg.polling_secs = val
                        .parse::<u32>()
                        .map_err(|_| format!("invalid polling value '{}'", val))?;
                }
                "header" => {
                    let n = val
                        .parse::<usize>()
                        .map_err(|_| format!("invalid header value '{}'", val))?;
                    cfg.header_bytes = n.clamp(64, 256);
                }
                _ => {}
            }
            Ok(())
        }
        other => Err(format!(
            "expected '=' or '{{' after '{}', got {:?}",
            key, other
        )),
    }
}

fn parse_sflow_block(
    tokens: &[SflowToken],
    pos: &mut usize,
    cfg: &mut SflowConfig,
    expect_closing_brace: bool,
) -> Result<(), String> {
    while *pos < tokens.len() {
        match &tokens[*pos] {
            SflowToken::Semicolon => {
                *pos += 1;
            }
            SflowToken::RBrace => {
                if expect_closing_brace {
                    *pos += 1;
                    return Ok(());
                }
                return Err("unexpected '}'".to_string());
            }
            SflowToken::Word(_) => {
                parse_sflow_statement(tokens, pos, cfg)?;
            }
            other => {
                return Err(format!("unexpected token {:?} inside sflow block", other));
            }
        }
    }
    if expect_closing_brace {
        Err("unterminated sflow block: missing '}'".to_string())
    } else {
        Ok(())
    }
}

/// Raw packet captured from `bcm_rx_register` for `bcmRxReasonSampleSource`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSampledPacket {
    pub rx_port: LogicalPort,
    /// Original on-wire Ethernet frame length (including 4-byte FCS).
    pub wire_len: u32,
    /// Truncated raw Ethernet frame bytes (without 4-byte FCS).
    pub header: Vec<u8>,
}

/// How an internal Broadcom VLAN tag on a sampled frame should be normalised
/// back to the on-wire Ethernet representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlanNormalizeAction {
    /// Rewrite internal translated subinterface VID back to the external VID.
    RewriteToExternal(u16),
    /// Strip the internal per-port PVID tag added on ingress for untagged packets.
    StripInternalPvid,
}

/// Restore the original on-wire Ethernet header by reversing Tomahawk 1 internal
/// VLAN translation or stripping the internal ingress PVID tag.
pub fn normalize_sampled_header(
    rx_port: LogicalPort,
    wire_len: u32,
    header: &mut Vec<u8>,
    vlan_actions: &BTreeMap<(LogicalPort, u16), VlanNormalizeAction>,
) -> u32 {
    if header.len() >= 16 && header[12..14] == ETHERTYPE_8021Q {
        let tci = u16::from_be_bytes([header[14], header[15]]);
        let vid = tci & 0x0fff;
        if let Some(&action) = vlan_actions.get(&(rx_port, vid)) {
            match action {
                VlanNormalizeAction::RewriteToExternal(ext_vid) => {
                    let new_tci = (tci & 0xf000) | (ext_vid & 0x0fff);
                    let bytes = new_tci.to_be_bytes();
                    header[14] = bytes[0];
                    header[15] = bytes[1];
                }
                VlanNormalizeAction::StripInternalPvid => {
                    header.drain(12..16);
                    return wire_len.saturating_sub(4);
                }
            }
        }
    }
    wire_len
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSampleData {
    pub sequence_number: u32,
    pub ifindex: u32,
    pub sampling_rate: u32,
    pub sample_pool: u32,
    pub drops: u32,
    pub input_ifindex: u32,
    pub output_ifindex: u32,
    pub frame_length: u32,
    pub stripped: u32,
    pub header: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortCounterSnapshot {
    pub ifindex: u32,
    pub if_speed: u64,
    pub admin_up: bool,
    pub oper_up: bool,
    pub in_octets: u64,
    pub in_ucast_pkts: u32,
    pub in_multicast_pkts: u32,
    pub in_broadcast_pkts: u32,
    pub in_discards: u32,
    pub in_errors: u32,
    pub out_octets: u64,
    pub out_ucast_pkts: u32,
    pub out_multicast_pkts: u32,
    pub out_broadcast_pkts: u32,
    pub out_discards: u32,
    pub out_errors: u32,
}

impl PortCounterSnapshot {
    pub fn if_status(&self) -> u32 {
        (u32::from(self.admin_up)) | (u32::from(self.oper_up) << 1)
    }

    pub fn if_direction(&self) -> u32 {
        if self.oper_up { 1 } else { 0 }
    }
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

/// Encode a single RFC 3176 Flow Sample (enterprise=0, format=1) containing one
/// Raw Packet Header record (enterprise=0, format=1).
pub fn encode_flow_sample(sample: &FlowSampleData) -> Vec<u8> {
    let hdr_len = sample.header.len();
    let pad = (4 - (hdr_len % 4)) % 4;
    let raw_rec_body_len = 16 + hdr_len + pad;
    let sample_body_len = 32 + 8 + raw_rec_body_len;

    let mut out = Vec::with_capacity(8 + sample_body_len);
    push_u32(&mut out, SAMPLE_TYPE_FLOW);
    push_u32(&mut out, sample_body_len as u32);
    push_u32(&mut out, sample.sequence_number);
    push_u32(&mut out, sample.ifindex & 0x00ff_ffff);
    push_u32(&mut out, sample.sampling_rate);
    push_u32(&mut out, sample.sample_pool);
    push_u32(&mut out, sample.drops);
    push_u32(&mut out, sample.input_ifindex);
    push_u32(&mut out, sample.output_ifindex);
    push_u32(&mut out, 1);

    push_u32(&mut out, RECORD_RAW_PACKET_HEADER);
    push_u32(&mut out, raw_rec_body_len as u32);
    push_u32(&mut out, HEADER_PROTOCOL_ETHERNET);
    push_u32(&mut out, sample.frame_length);
    push_u32(&mut out, sample.stripped);
    push_u32(&mut out, hdr_len as u32);
    out.extend_from_slice(&sample.header);
    out.resize(out.len() + pad, 0);
    out
}

/// Encode a single RFC 3176 Counter Sample (enterprise=0, format=2) containing
/// one Generic Interface Counters record (enterprise=0, format=1, 88 bytes).
pub fn encode_counter_sample(sequence_number: u32, snap: &PortCounterSnapshot) -> Vec<u8> {
    const GENERIC_IF_RECORD_LEN: u32 = 88;
    const SAMPLE_BODY_LEN: u32 = 12 + 8 + GENERIC_IF_RECORD_LEN;

    let mut out = Vec::with_capacity((8 + SAMPLE_BODY_LEN) as usize);
    push_u32(&mut out, SAMPLE_TYPE_COUNTER);
    push_u32(&mut out, SAMPLE_BODY_LEN);
    push_u32(&mut out, sequence_number);
    push_u32(&mut out, snap.ifindex & 0x00ff_ffff);
    push_u32(&mut out, 1);

    push_u32(&mut out, RECORD_GENERIC_IF_COUNTERS);
    push_u32(&mut out, GENERIC_IF_RECORD_LEN);
    push_u32(&mut out, snap.ifindex);
    push_u32(&mut out, IF_TYPE_ETHERNET_CSMACD);
    push_u64(&mut out, snap.if_speed);
    push_u32(&mut out, snap.if_direction());
    push_u32(&mut out, snap.if_status());
    push_u64(&mut out, snap.in_octets);
    push_u32(&mut out, snap.in_ucast_pkts);
    push_u32(&mut out, snap.in_multicast_pkts);
    push_u32(&mut out, snap.in_broadcast_pkts);
    push_u32(&mut out, snap.in_discards);
    push_u32(&mut out, snap.in_errors);
    push_u32(&mut out, 0xffff_ffff);
    push_u64(&mut out, snap.out_octets);
    push_u32(&mut out, snap.out_ucast_pkts);
    push_u32(&mut out, snap.out_multicast_pkts);
    push_u32(&mut out, snap.out_broadcast_pkts);
    push_u32(&mut out, snap.out_discards);
    push_u32(&mut out, snap.out_errors);
    push_u32(&mut out, 0);
    out
}

fn datagram_header_len(agent_ip: IpAddr) -> usize {
    match agent_ip {
        IpAddr::V4(_) => 28,
        IpAddr::V6(_) => 40,
    }
}

/// Encode an RFC 3176 sFlow v5 datagram wrapping pre-encoded sample blocks.
pub fn encode_datagram(
    agent_ip: IpAddr,
    sub_agent_id: u32,
    sequence_number: u32,
    uptime_ms: u32,
    samples: &[Vec<u8>],
) -> Vec<u8> {
    let body_len: usize = samples.iter().map(|s| s.len()).sum();
    let mut out = Vec::with_capacity(datagram_header_len(agent_ip) + body_len);
    push_u32(&mut out, SFLOW_VERSION_5);
    match agent_ip {
        IpAddr::V4(v4) => {
            push_u32(&mut out, ADDR_TYPE_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            push_u32(&mut out, ADDR_TYPE_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    push_u32(&mut out, sub_agent_id);
    push_u32(&mut out, sequence_number);
    push_u32(&mut out, uptime_ms);
    push_u32(&mut out, samples.len() as u32);
    for s in samples {
        out.extend_from_slice(s);
    }
    out
}

/// Pack pre-encoded samples into one or more sFlow v5 datagrams of at most
/// `max_bytes` bytes each.
pub fn batch_datagrams(
    agent_ip: IpAddr,
    sub_agent_id: u32,
    next_seq: &mut u32,
    uptime_ms: u32,
    samples: &[Vec<u8>],
    max_bytes: usize,
) -> Vec<Vec<u8>> {
    if samples.is_empty() {
        return Vec::new();
    }
    let hdr_len = datagram_header_len(agent_ip);
    let mut datagrams = Vec::new();
    let mut batch: Vec<Vec<u8>> = Vec::new();
    let mut cur_len = hdr_len;

    for sample in samples {
        if !batch.is_empty() && cur_len + sample.len() > max_bytes {
            *next_seq = next_seq.wrapping_add(1);
            datagrams.push(encode_datagram(agent_ip, sub_agent_id, *next_seq, uptime_ms, &batch));
            batch.clear();
            cur_len = hdr_len;
        }
        cur_len += sample.len();
        batch.push(sample.clone());
    }
    if !batch.is_empty() {
        *next_seq = next_seq.wrapping_add(1);
        datagrams.push(encode_datagram(agent_ip, sub_agent_id, *next_seq, uptime_ms, &batch));
    }
    datagrams
}

#[cfg(target_os = "linux")]
fn bind_socket_to_device(sock: &UdpSocket, ifname: &str) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::raw::{c_int, c_void};

    const SOL_SOCKET: c_int = 1;
    const SO_BINDTODEVICE: c_int = 25;

    unsafe extern "C" {
        fn setsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
    }

    let c_if = CString::new(ifname).map_err(|_| format!("invalid agent ifname: {}", ifname))?;
    let bytes = c_if.as_bytes_with_nul();
    let rv = unsafe {
        setsockopt(
            sock.as_raw_fd(),
            SOL_SOCKET,
            SO_BINDTODEVICE,
            bytes.as_ptr() as *const c_void,
            bytes.len() as u32,
        )
    };
    if rv < 0 {
        return Err(format!(
            "SO_BINDTODEVICE({}) failed: {}",
            ifname,
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn bind_socket_to_device(_sock: &UdpSocket, _ifname: &str) -> Result<(), String> {
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundVrfDevice {
    pub name: String,
    pub ifindex: NonZeroU32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SflowAgentContext {
    pub agent_ip: IpAddr,
    pub vrf_ifindex: Option<NonZeroU32>,
}

pub struct SflowExporter {
    config: SflowConfig,
    started_at: Instant,
    datagram_seq: u32,
    flow_seq_by_ifindex: BTreeMap<u32, u32>,
    sample_pool_by_ifindex: BTreeMap<u32, u32>,
    cntr_seq_by_ifindex: BTreeMap<u32, u32>,
    sock_v4: Option<UdpSocket>,
    sock_v6: Option<UdpSocket>,
    bound_vrf: Option<BoundVrfDevice>,
    bind_device: fn(&UdpSocket, &str) -> Result<(), String>,
    send_err_count: u64,
}

impl SflowExporter {
    pub fn new(config: SflowConfig) -> Self {
        Self {
            config,
            started_at: Instant::now(),
            datagram_seq: 0,
            flow_seq_by_ifindex: BTreeMap::new(),
            sample_pool_by_ifindex: BTreeMap::new(),
            cntr_seq_by_ifindex: BTreeMap::new(),
            sock_v4: None,
            sock_v6: None,
            bound_vrf: None,
            bind_device: bind_socket_to_device,
            send_err_count: 0,
        }
    }

    pub fn config(&self) -> &SflowConfig {
        &self.config
    }

    pub fn send_error_count(&self) -> u64 {
        self.send_err_count
    }

    pub fn wrap_uptime_ms(elapsed_ms: u128) -> u32 {
        (elapsed_ms & 0xffff_ffff) as u32
    }

    fn uptime_ms(&self) -> u32 {
        Self::wrap_uptime_ms(self.started_at.elapsed().as_millis())
    }

    pub fn ensure_sockets(&mut self, vrf_ifindex: Option<NonZeroU32>) -> Result<(), String> {
        let need_v4 = self.config.collectors.iter().any(|c| c.is_ipv4());
        let need_v6 = self.config.collectors.iter().any(|c| c.is_ipv6());

        if self.config.agent.is_empty() {
            if self.bound_vrf.is_none()
                && (!need_v4 || self.sock_v4.is_some())
                && (!need_v6 || self.sock_v6.is_some())
            {
                return Ok(());
            }
            self.sock_v4 = None;
            self.sock_v6 = None;
            self.bound_vrf = None;
            if need_v4 {
                let s = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("udp4 bind: {}", e))?;
                s.set_nonblocking(true).map_err(|e| format!("udp4 nonblock: {}", e))?;
                self.sock_v4 = Some(s);
            }
            if need_v6 {
                let s = UdpSocket::bind("[::]:0").map_err(|e| format!("udp6 bind: {}", e))?;
                s.set_nonblocking(true).map_err(|e| format!("udp6 nonblock: {}", e))?;
                self.sock_v6 = Some(s);
            }
            return Ok(());
        }

        let Some(ifindex) = vrf_ifindex else {
            self.sock_v4 = None;
            self.sock_v6 = None;
            self.bound_vrf = None;
            return Ok(());
        };

        if self
            .bound_vrf
            .as_ref()
            .is_some_and(|b| b.name == self.config.agent && b.ifindex == ifindex)
            && (!need_v4 || self.sock_v4.is_some())
            && (!need_v6 || self.sock_v6.is_some())
        {
            return Ok(());
        }

        self.sock_v4 = None;
        self.sock_v6 = None;
        self.bound_vrf = None;

        let mut new_v4 = None;
        let mut new_v6 = None;
        if need_v4 {
            let s = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("udp4 bind: {}", e))?;
            s.set_nonblocking(true).map_err(|e| format!("udp4 nonblock: {}", e))?;
            (self.bind_device)(&s, &self.config.agent)?;
            new_v4 = Some(s);
        }
        if need_v6 {
            let s = UdpSocket::bind("[::]:0").map_err(|e| format!("udp6 bind: {}", e))?;
            s.set_nonblocking(true).map_err(|e| format!("udp6 nonblock: {}", e))?;
            (self.bind_device)(&s, &self.config.agent)?;
            new_v6 = Some(s);
        }
        self.sock_v4 = new_v4;
        self.sock_v6 = new_v6;
        self.bound_vrf = Some(BoundVrfDevice {
            name: self.config.agent.clone(),
            ifindex,
        });
        Ok(())
    }

    fn send_datagrams(
        &mut self,
        vrf_ifindex: Option<NonZeroU32>,
        datagrams: &[Vec<u8>],
    ) -> Result<usize, String> {
        if datagrams.is_empty() || self.config.collectors.is_empty() {
            return Ok(0);
        }
        self.ensure_sockets(vrf_ifindex)?;
        let mut sent = 0usize;
        for dgram in datagrams {
            for &collector in &self.config.collectors {
                let sock = match collector {
                    SocketAddr::V4(_) => self.sock_v4.as_ref(),
                    SocketAddr::V6(_) => self.sock_v6.as_ref(),
                };
                if let Some(s) = sock {
                    match s.send_to(dgram, collector) {
                        Ok(_) => sent += 1,
                        Err(e) => {
                            self.send_err_count = self.send_err_count.wrapping_add(1);
                            if self.send_err_count == 1 || self.send_err_count % 1000 == 0 {
                                eprintln!(
                                    "WARN: sFlow send_to({}) failed (total errors={}): {}",
                                    collector, self.send_err_count, e
                                );
                            }
                        }
                    }
                }
            }
        }
        Ok(sent)
    }

    pub fn export_flow_samples(
        &mut self,
        agent: SflowAgentContext,
        packets: Vec<RawSampledPacket>,
        port_ifindex: &BTreeMap<LogicalPort, u32>,
        vlan_actions: &BTreeMap<(LogicalPort, u16), VlanNormalizeAction>,
        drops: u32,
    ) -> Result<usize, String> {
        if packets.is_empty() || !self.config.has_collectors() || self.config.sampling_rate == 0 {
            return Ok(0);
        }
        self.ensure_sockets(agent.vrf_ifindex)?;
        if self.sock_v4.is_none() && self.sock_v6.is_none() {
            return Ok(0);
        }
        let mut encoded = Vec::with_capacity(packets.len());
        for mut pkt in packets {
            let Some(&ifindex) = port_ifindex.get(&pkt.rx_port) else {
                continue;
            };
            let wire_len = normalize_sampled_header(
                pkt.rx_port,
                pkt.wire_len,
                &mut pkt.header,
                vlan_actions,
            );
            if pkt.header.len() > self.config.header_bytes {
                pkt.header.truncate(self.config.header_bytes);
            }
            let seq = self.flow_seq_by_ifindex.entry(ifindex).or_insert(0);
            *seq = seq.wrapping_add(1);
            let pool = self.sample_pool_by_ifindex.entry(ifindex).or_insert(0);
            *pool = pool.wrapping_add(self.config.sampling_rate);
            let sample_pool = *pool;
            encoded.push(encode_flow_sample(&FlowSampleData {
                sequence_number: *seq,
                ifindex,
                sampling_rate: self.config.sampling_rate,
                sample_pool,
                drops,
                input_ifindex: ifindex,
                output_ifindex: 0,
                frame_length: wire_len,
                stripped: 4,
                header: pkt.header,
            }));
        }
        let uptime = self.uptime_ms();
        let dgrams = batch_datagrams(
            agent.agent_ip,
            0,
            &mut self.datagram_seq,
            uptime,
            &encoded,
            MAX_DATAGRAM_BYTES,
        );
        self.send_datagrams(agent.vrf_ifindex, &dgrams)
    }

    pub fn export_counter_samples(
        &mut self,
        agent: SflowAgentContext,
        snapshots: &[PortCounterSnapshot],
    ) -> Result<usize, String> {
        if snapshots.is_empty() || !self.config.has_collectors() || self.config.polling_secs == 0 {
            return Ok(0);
        }
        self.ensure_sockets(agent.vrf_ifindex)?;
        if self.sock_v4.is_none() && self.sock_v6.is_none() {
            return Ok(0);
        }
        let mut encoded = Vec::with_capacity(snapshots.len());
        for snap in snapshots {
            let seq = self.cntr_seq_by_ifindex.entry(snap.ifindex).or_insert(0);
            *seq = seq.wrapping_add(1);
            encoded.push(encode_counter_sample(*seq, snap));
        }
        let uptime = self.uptime_ms();
        let dgrams = batch_datagrams(
            agent.agent_ip,
            0,
            &mut self.datagram_seq,
            uptime,
            &encoded,
            MAX_DATAGRAM_BYTES,
        );
        self.send_datagrams(agent.vrf_ifindex, &dgrams)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_production_hsflowd_conf() {
        let conf = "# sFlow configuration
sflow {
  agent = internet
  collector { ip=2001:db8::3 udpport=6343 }
  collector { ip=2001:db8::6 udpport=6343 }
}
";
        let parsed = SflowConfig::parse(conf);
        assert_eq!(parsed.agent, "internet");
        assert_eq!(parsed.sampling_rate, 1000);
        assert_eq!(parsed.polling_secs, 30);
        assert_eq!(parsed.header_bytes, 128);
        assert_eq!(
            parsed.collectors,
            vec![
                SocketAddr::new(IpAddr::V6("2001:db8::3".parse().unwrap()), 6343),
                SocketAddr::new(IpAddr::V6("2001:db8::6".parse().unwrap()), 6343),
            ]
        );
    }

    #[test]
    fn parses_multiline_collector_and_explicit_tuning() {
        let conf = "sflow {
  agent = hs
  sampling = 400
  polling = 15
  header = 256
  collector {
    ip = 192.0.2.2
    udpport = 6344
  }
}
";
        let parsed = SflowConfig::parse(conf);
        assert_eq!(parsed.agent, "hs");
        assert_eq!(parsed.sampling_rate, 400);
        assert_eq!(parsed.polling_secs, 15);
        assert_eq!(parsed.header_bytes, 256);
        assert_eq!(
            parsed.collectors,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 6344)]
        );
    }

    #[test]
    fn normalizes_internal_subif_and_pvid_vlan_tags() {
        let port = LogicalPort::try_new(119).unwrap();
        let mut actions = BTreeMap::new();
        actions.insert((port, 3742), VlanNormalizeAction::RewriteToExternal(11));
        actions.insert((port, 3725), VlanNormalizeAction::StripInternalPvid);

        let mut subif_hdr = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x81, 0x00, 0x6e, 0x9e,
            0x86, 0xdd,
        ];
        let len = normalize_sampled_header(port, 128, &mut subif_hdr, &actions);
        assert_eq!(len, 128);
        assert_eq!(&subif_hdr[12..16], &[0x81, 0x00, 0x60, 0x0b]);

        let mut pvid_hdr = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x81, 0x00, 0x0e, 0x8d,
            0x08, 0x00,
        ];
        let len = normalize_sampled_header(port, 84, &mut pvid_hdr, &actions);
        assert_eq!(len, 80);
        assert_eq!(&pvid_hdr[12..14], &[0x08, 0x00]);
        assert_eq!(pvid_hdr.len(), 14);

        let mut br_hdr = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x81, 0x00, 0x04, 0x61,
            0x08, 0x00,
        ];
        let len = normalize_sampled_header(port, 174, &mut br_hdr, &actions);
        assert_eq!(len, 174);
        assert_eq!(&br_hdr[12..16], &[0x81, 0x00, 0x04, 0x61]);
    }

    #[test]
    fn encodes_rfc3176_flow_and_counter_datagrams_with_xdr_padding_and_batching() {
        let flow = encode_flow_sample(&FlowSampleData {
            sequence_number: 7,
            ifindex: 50,
            sampling_rate: 1000,
            sample_pool: 7000,
            drops: 0,
            input_ifindex: 50,
            output_ifindex: 0,
            frame_length: 150,
            stripped: 4,
            header: vec![0xaa; 18],
        });
        assert_eq!(flow.len() % 4, 0);
        assert_eq!(u32::from_be_bytes(flow[0..4].try_into().unwrap()), SAMPLE_TYPE_FLOW);
        assert_eq!(u32::from_be_bytes(flow[4..8].try_into().unwrap()) as usize, flow.len() - 8);
        assert_eq!(&flow[flow.len() - 2..], &[0, 0]);

        let snap = PortCounterSnapshot {
            ifindex: 51,
            if_speed: 40_000_000_000,
            admin_up: true,
            oper_up: true,
            in_octets: 521_522,
            in_ucast_pkts: 3_086,
            in_multicast_pkts: 2_218,
            in_broadcast_pkts: 0,
            in_discards: 1,
            in_errors: 0,
            out_octets: 521_955,
            out_ucast_pkts: 4_421,
            out_multicast_pkts: 1_107,
            out_broadcast_pkts: 0,
            out_discards: 0,
            out_errors: 0,
        };
        let cntr = encode_counter_sample(3, &snap);
        assert_eq!(cntr.len(), 116);
        assert_eq!(u32::from_be_bytes(cntr[0..4].try_into().unwrap()), SAMPLE_TYPE_COUNTER);
        assert_eq!(u32::from_be_bytes(cntr[4..8].try_into().unwrap()), 108);
        assert_eq!(u32::from_be_bytes(cntr[24..28].try_into().unwrap()), 88);
        assert_eq!(u32::from_be_bytes(cntr[28..32].try_into().unwrap()), 51);
        assert_eq!(u64::from_be_bytes(cntr[36..44].try_into().unwrap()), 40_000_000_000);
        assert_eq!(u32::from_be_bytes(cntr[48..52].try_into().unwrap()), 3);

        let all_cntrs: Vec<Vec<u8>> = (1..=47)
            .map(|idx| {
                let mut s = snap.clone();
                s.ifindex = idx;
                encode_counter_sample(1, &s)
            })
            .collect();
        let mut seq = 0u32;
        let dgrams = batch_datagrams(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            0,
            &mut seq,
            12_345,
            &all_cntrs,
            MAX_DATAGRAM_BYTES,
        );
        assert!(dgrams.len() >= 4);
        assert_eq!(seq as usize, dgrams.len());
        let mut total_samples = 0u32;
        for (i, dg) in dgrams.iter().enumerate() {
            assert!(dg.len() <= MAX_DATAGRAM_BYTES);
            assert_eq!(u32::from_be_bytes(dg[0..4].try_into().unwrap()), 5);
            assert_eq!(u32::from_be_bytes(dg[4..8].try_into().unwrap()), 1);
            assert_eq!(&dg[8..12], &[192, 0, 2, 10]);
            assert_eq!(u32::from_be_bytes(dg[16..20].try_into().unwrap()), (i + 1) as u32);
            total_samples += u32::from_be_bytes(dg[24..28].try_into().unwrap());
        }
        assert_eq!(total_samples, 47);

        let dg6 = encode_datagram(
            IpAddr::V6(Ipv6Addr::new(0x2a0a, 0x7700, 0, 0, 0, 0, 0, 0x10)),
            0,
            1,
            999,
            &[flow],
        );
        assert_eq!(u32::from_be_bytes(dg6[4..8].try_into().unwrap()), 2);
        assert_eq!(dg6.len(), 40 + (8 + 32 + 8 + 16 + 20));
    }

    #[test]
    fn rebinds_sockets_when_vrf_ifindex_changes_and_drops_on_none() {
        use std::cell::RefCell;

        thread_local! {
            static BIND_CALLS: RefCell<Vec<(u16, String)>> = const { RefCell::new(Vec::new()) };
        }
        fn record_bind(sock: &UdpSocket, ifname: &str) -> Result<(), String> {
            let port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
            BIND_CALLS.with(|c| c.borrow_mut().push((port, ifname.to_string())));
            Ok(())
        }
        BIND_CALLS.with(|c| c.borrow_mut().clear());

        let cfg = SflowConfig {
            agent: "internet".to_string(),
            collectors: vec![SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2a0a, 0x7700, 0, 0, 0, 0, 0, 0x3)),
                6343,
            )],
            ..SflowConfig::default()
        };
        let mut exp = SflowExporter::new(cfg);
        exp.bind_device = record_bind;

        let idx10 = NonZeroU32::new(10).unwrap();
        let idx42 = NonZeroU32::new(42).unwrap();

        // 1. Initial bind on VRF ifindex 10
        exp.ensure_sockets(Some(idx10)).unwrap();
        assert_eq!(
            exp.bound_vrf,
            Some(BoundVrfDevice {
                name: "internet".to_string(),
                ifindex: idx10,
            })
        );
        let p1 = exp.sock_v6.as_ref().unwrap().local_addr().unwrap().port();
        assert_eq!(BIND_CALLS.with(|c| c.borrow().len()), 1);

        // 2. Same (name, ifindex) reuses existing socket without rebinding
        exp.ensure_sockets(Some(idx10)).unwrap();
        assert_eq!(exp.sock_v6.as_ref().unwrap().local_addr().unwrap().port(), p1);
        assert_eq!(BIND_CALLS.with(|c| c.borrow().len()), 1);

        // 3. VRF recreated with new ifindex 42 forces rebind
        exp.ensure_sockets(Some(idx42)).unwrap();
        assert_eq!(
            exp.bound_vrf,
            Some(BoundVrfDevice {
                name: "internet".to_string(),
                ifindex: idx42,
            })
        );
        let p2 = exp.sock_v6.as_ref().unwrap().local_addr().unwrap().port();
        assert_ne!(p1, p2);
        assert_eq!(BIND_CALLS.with(|c| c.borrow().len()), 2);

        // 4. VRF deleted (None) drops stale sockets and clears bound_vrf
        exp.ensure_sockets(None).unwrap();
        assert!(exp.sock_v4.is_none());
        assert!(exp.sock_v6.is_none());
        assert_eq!(exp.bound_vrf, None);
        assert_eq!(BIND_CALLS.with(|c| c.borrow().len()), 2);

        // 5. VRF recreated again rebinds cleanly
        exp.ensure_sockets(Some(idx42)).unwrap();
        assert!(exp.sock_v6.is_some());
        assert_eq!(BIND_CALLS.with(|c| c.borrow().len()), 3);

        // 6. Empty agent (default VRF) keeps unbound sockets without calling bind_device
        let default_cfg = SflowConfig {
            agent: String::new(),
            collectors: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6343)],
            ..SflowConfig::default()
        };
        let mut default_exp = SflowExporter::new(default_cfg);
        default_exp.bind_device = record_bind;
        default_exp.ensure_sockets(None).unwrap();
        assert!(default_exp.sock_v4.is_some());
        assert_eq!(default_exp.bound_vrf, None);
        assert_eq!(BIND_CALLS.with(|c| c.borrow().len()), 3);
    }

    #[test]
    fn tokenizer_handles_semicolons_tabs_single_line_and_rejects_malformed() {
        let single_line =
            "sflow { agent = internet; sampling = 512;\tcollector { ip = 1.2.3.4 }; collector {\tip\t=\t2001:db8::9;\tudpport = 6345; }; collector_foo { ip = 9.9.9.9 }; }";
        let cfg = SflowConfig::parse_strict(single_line).unwrap();
        assert_eq!(cfg.agent, "internet");
        assert_eq!(cfg.sampling_rate, 512);
        assert_eq!(
            cfg.collectors,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 6343),
                SocketAddr::new(IpAddr::V6("2001:db8::9".parse().unwrap()), 6345),
            ]
        );

        // Collector at EOF with no trailing newline
        let eof_conf = "collector { ip = 10.0.0.1 }";
        let eof_cfg = SflowConfig::parse_strict(eof_conf).unwrap();
        assert_eq!(
            eof_cfg.collectors,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 6343)]
        );

        // Malformed configs must fail closed
        for bad in [
            "sflow { collector { ip = 1.2.3.4",
            "sflow { collector { ip = not-an-ip } }",
            "sflow { collector { udpport = 6343 } }",
            "sflow { collector { ip = 1.2.3.4 udpport = 0 } }",
            "sflow { sampling = abc }",
            "sflow { agent = internet } }",
            "sflow { collector = 1.2.3.4 }",
            "sflow { bare_garbage }",
        ] {
            assert!(
                SflowConfig::parse_strict(bad).is_err(),
                "expected parse_strict to reject: {}",
                bad
            );
        }

        // try_load_from_disk returns Ok(None) on NotFound and Err on malformed file
        let root = std::env::temp_dir().join(format!("lypy-sflow-disk-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        assert_eq!(
            SflowConfig::try_load_from_disk(&root.join("missing.conf")).unwrap(),
            None
        );
        let bad_path = root.join("bad.conf");
        fs::write(&bad_path, "sflow { collector { ip = broken } }").unwrap();
        assert!(SflowConfig::try_load_from_disk(&bad_path).is_err());
        assert!(!SflowConfig::load_from_disk(&bad_path).has_collectors());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sample_pool_and_uptime_wrap_modulo_2_to_32() {
        assert_eq!(SflowExporter::wrap_uptime_ms(0), 0);
        assert_eq!(SflowExporter::wrap_uptime_ms(u32::MAX as u128), u32::MAX);
        assert_eq!(SflowExporter::wrap_uptime_ms((u32::MAX as u128) + 1), 0);
        assert_eq!(SflowExporter::wrap_uptime_ms((1u128 << 32) + 42), 42);

        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
        let collector_addr = rx.local_addr().unwrap();

        let cfg = SflowConfig {
            agent: String::new(),
            collectors: vec![collector_addr],
            sampling_rate: 1000,
            ..SflowConfig::default()
        };
        let mut exp = SflowExporter::new(cfg);
        exp.sample_pool_by_ifindex.insert(50, u32::MAX - 500);

        let lp = LogicalPort::try_new(1).unwrap();
        let mut port_ifindex = BTreeMap::new();
        port_ifindex.insert(lp, 50);
        let vlan_actions = BTreeMap::new();

        let agent = SflowAgentContext {
            agent_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            vrf_ifindex: None,
        };
        let sent = exp
            .export_flow_samples(
                agent,
                vec![RawSampledPacket {
                    rx_port: lp,
                    wire_len: 64,
                    header: vec![0xaa; 20],
                }],
                &port_ifindex,
                &vlan_actions,
                0,
            )
            .unwrap();
        assert_eq!(sent, 1);
        // (u32::MAX - 500).wrapping_add(1000) == 499
        assert_eq!(exp.sample_pool_by_ifindex.get(&50), Some(&499));

        let mut buf = [0u8; 512];
        let n = rx.recv(&mut buf).unwrap();
        // IPv4 datagram header is 28 bytes; flow sample header has:
        // [0..4] type=1, [4..8] len, [8..12] seq, [12..16] source_id, [16..20] sampling_rate, [20..24] sample_pool
        assert!(n >= 28 + 24);
        let wire_pool = u32::from_be_bytes(buf[28 + 20..28 + 24].try_into().unwrap());
        assert_eq!(wire_pool, 499);
    }

    #[test]
    fn unbound_sockets_preserve_datagram_and_sample_sequences() {
        let cfg = SflowConfig {
            agent: "internet".to_string(),
            collectors: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6343)],
            sampling_rate: 1000,
            polling_secs: 30,
            ..SflowConfig::default()
        };
        let mut exp = SflowExporter::new(cfg);
        let lp = LogicalPort::try_new(1).unwrap();
        let mut port_ifindex = BTreeMap::new();
        port_ifindex.insert(lp, 50);
        let vlan_actions = BTreeMap::new();

        let unbound_agent = SflowAgentContext {
            agent_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            vrf_ifindex: None,
        };

        let sent_flow = exp
            .export_flow_samples(
                unbound_agent,
                vec![RawSampledPacket {
                    rx_port: lp,
                    wire_len: 64,
                    header: vec![0xaa; 20],
                }],
                &port_ifindex,
                &vlan_actions,
                0,
            )
            .unwrap();
        assert_eq!(sent_flow, 0);
        assert_eq!(exp.datagram_seq, 0);
        assert!(exp.flow_seq_by_ifindex.is_empty());
        assert!(exp.sample_pool_by_ifindex.is_empty());

        let snap = PortCounterSnapshot {
            ifindex: 50,
            if_speed: 10_000_000_000,
            admin_up: true,
            oper_up: true,
            in_octets: 0,
            in_ucast_pkts: 0,
            in_multicast_pkts: 0,
            in_broadcast_pkts: 0,
            in_discards: 0,
            in_errors: 0,
            out_octets: 0,
            out_ucast_pkts: 0,
            out_multicast_pkts: 0,
            out_broadcast_pkts: 0,
            out_discards: 0,
            out_errors: 0,
        };
        let sent_cntr = exp
            .export_counter_samples(unbound_agent, &[snap])
            .unwrap();
        assert_eq!(sent_cntr, 0);
        assert_eq!(exp.datagram_seq, 0);
        assert!(exp.cntr_seq_by_ifindex.is_empty());
    }
}

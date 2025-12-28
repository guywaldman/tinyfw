use anyhow::Result;
use etherparse::{Ipv4Header, TcpHeader, TransportSlice};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::path::PathBuf;
use tracing::{error, info};

use crate::fw::config::FwConfig;
use crate::fw::packet::Packet;
use crate::fw::{Rule, RuleAction};
use crate::tun::setup_tun;

#[derive(Debug)]
pub struct FwPacketHandler {
    config_path: PathBuf,
    should_cache: bool,
    last_loaded_rules: Option<Vec<Rule>>,
    config: Option<FwConfig>,
}

impl FwPacketHandler {
    pub fn new(config_path: PathBuf) -> Self {
        Self {
            config_path,
            should_cache: true,
            last_loaded_rules: None,
            config: None,
        }
    }

    /// Refreshes the configuration and rules. Must be called before any operation that relies on rules.
    fn refresh(&mut self) -> Result<()> {
        if self.last_loaded_rules.is_some() && self.should_cache {
            // Previously loaded and should be cached.
            return Ok(());
        }

        let config_content = std::fs::read_to_string(&self.config_path)?;
        let config = serde_json::from_str::<FwConfig>(&config_content)?;
        self.config = Some(config.clone());
        self.should_cache = config.cache_config;

        let rules: Vec<Rule> = config.rules;
        let sorted_rules = {
            let mut r: Vec<_> = rules
                .into_iter()
                .enumerate()
                .map(|(i, mut rule)| {
                    if rule.priority.is_none() {
                        rule.priority = Some(i as u32);
                    }
                    rule
                })
                .collect();
            r.sort_by_key(|rule| rule.priority.unwrap_or(0));
            r
        };
        self.last_loaded_rules = Some(sorted_rules);

        Ok(())
    }

    pub fn listen(&mut self) -> Result<()> {
        let dev = setup_tun()?;
        info!("tinyfw: Firewall is active (NAT mode)");
        info!("Rules loaded from: {:?} (NOT CACHED)", self.config_path);

        self.refresh()?;

        let rules = self.last_loaded_rules.as_ref().unwrap();

        for rule in rules {
            info!("  Rule: {}", rule);
        }

        // Connection tracking: (client_ip, client_port, server_port) -> TcpStream
        let mut connections: HashMap<(Ipv4Addr, u16, u16), TcpStream> = HashMap::new();

        // Virtual IP that clients connect to
        let virtual_ip: Ipv4Addr = "10.0.0.1".parse().unwrap();

        let mut buf = [0u8; 65535];

        loop {
            let n = dev.recv(&mut buf)?;
            let Some(packet) = Packet::new(&buf[..n]) else {
                continue;
            };

            // TODO: Handle IPv6
            if buf[0] >> 4 == 6 {
                // IPv6
                continue;
            }

            let Some(src_ip) = packet.src_ipv4() else { continue };
            let Some(dest_ip) = packet.dest_ipv4() else { continue };
            let Some(src_port) = packet.src_port() else { continue };
            let Some(dest_port) = packet.dest_port() else { continue };

            // Get TCP flags
            let (syn, ack, fin, rst, payload) = match &packet.sliced().transport {
                Some(TransportSlice::Tcp(t)) => (t.syn(), t.ack(), t.fin(), t.rst(), t.payload()),
                _ => continue,
            };
            let seq = packet.tcp_seq().unwrap_or(0);

            self.refresh()?;

            // Match rules
            let rules = self.last_loaded_rules.as_ref().unwrap();
            let matched = rules.iter().find(|r| packet.matches_rule(r));
            let (action, rule) = match matched {
                Some(r) => (r.action, Some(r)),
                None => (RuleAction::Deny, None),
            };

            if action == RuleAction::Deny {
                info!("DENY {}:{} -> {}:{}", src_ip, src_port, dest_ip, dest_port);
                // Send RST back
                let rst_pkt = build_tcp_packet(dest_ip, src_ip, dest_port, src_port, 0, seq + 1, false, true, false, true, &[]);
                let _ = dev.send(&rst_pkt);
                continue;
            }

            let rule = rule.unwrap();
            let forward_to = match &rule.forward_to {
                Some(addr) => addr.clone(),
                None => {
                    error!("No forward_to in rule");
                    continue;
                }
            };

            let forwarded_port = rule.forward_to_port.unwrap_or(dest_port);

            let conn_key = (src_ip, src_port, dest_port);

            // Handle SYN - new connection
            if syn && !ack {
                info!("SYN {}:{} -> {}:{}", src_ip, src_port, dest_ip, dest_port);

                // Try to connect to backend
                match TcpStream::connect(format!("{}:{}", forward_to, forwarded_port)) {
                    Ok(stream) => {
                        // Set read timeout for response
                        stream.set_read_timeout(Some(std::time::Duration::from_millis(500))).ok();
                        connections.insert(conn_key, stream);

                        // Send SYN-ACK back to client
                        let syn_ack = build_tcp_packet(
                            virtual_ip,
                            src_ip,
                            dest_port,
                            src_port,
                            1000, // Initial seq
                            seq + 1,
                            true,
                            true,
                            false,
                            false,
                            &[],
                        );
                        let _ = dev.send(&syn_ack);
                        info!("  -> SYN-ACK sent, backend connected");
                    }
                    Err(e) => {
                        error!("  Backend connect failed: {}", e);
                        // Send RST
                        let rst_pkt = build_tcp_packet(virtual_ip, src_ip, dest_port, src_port, 0, seq + 1, false, true, false, true, &[]);
                        let _ = dev.send(&rst_pkt);
                    }
                }
                continue;
            }

            // Handle data or ACK
            if ack && !payload.is_empty() {
                info!(
                    "DATA {}:{} -> {}:{} ({} bytes)",
                    src_ip,
                    src_port,
                    dest_ip,
                    dest_port,
                    payload.len()
                );

                if let Some(stream) = connections.get_mut(&conn_key) {
                    // Forward to backend
                    if let Err(e) = stream.write_all(payload) {
                        error!("  Backend write error: {}", e);
                        connections.remove(&conn_key);
                        continue;
                    }

                    // ACK the incoming data first
                    let ack_num = seq + payload.len() as u32;

                    // Read all available response from backend with retries
                    let mut all_response = Vec::new();
                    let mut resp_buf = [0u8; 8192];

                    // Try reading a few times to get complete response
                    for _ in 0..3 {
                        match stream.read(&mut resp_buf) {
                            Ok(0) => break, // Connection closed
                            Ok(n) => {
                                all_response.extend_from_slice(&resp_buf[..n]);
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                                if !all_response.is_empty() {
                                    break; // Got something, stop waiting
                                }
                            }
                            Err(_) => break,
                        }
                    }

                    if all_response.is_empty() {
                        // No response yet, just ACK
                        info!("  (no response yet, sending ACK)");
                        let ack_pkt = build_tcp_packet(
                            virtual_ip,
                            src_ip,
                            dest_port,
                            src_port,
                            1001,
                            ack_num,
                            false,
                            true,
                            false,
                            false,
                            &[],
                        );
                        let _ = dev.send(&ack_pkt);
                    } else {
                        info!("  <- {} bytes from backend", all_response.len());
                        let resp_pkt = build_tcp_packet(
                            virtual_ip,
                            src_ip,
                            dest_port,
                            src_port,
                            1001, // our seq
                            ack_num,
                            false,
                            true,
                            true, // PSH
                            false,
                            &all_response,
                        );
                        let _ = dev.send(&resp_pkt);
                    }
                }
                continue;
            }

            // Handle FIN
            if fin {
                info!("FIN {}:{} -> {}:{}", src_ip, src_port, dest_ip, dest_port);
                connections.remove(&conn_key);
                // Send FIN-ACK
                let fin_ack = build_tcp_packet(
                    virtual_ip,
                    src_ip,
                    dest_port,
                    src_port,
                    1002,
                    seq + 1,
                    false,
                    true,
                    false,
                    false,
                    &[],
                );
                let _ = dev.send(&fin_ack);
                let fin_pkt = build_tcp_packet(
                    virtual_ip,
                    src_ip,
                    dest_port,
                    src_port,
                    1003,
                    seq + 1,
                    false,
                    true,
                    true,
                    false,
                    &[],
                );
                let _ = dev.send(&fin_pkt);
                continue;
            }

            // Handle RST
            if rst {
                info!("RST {}:{} -> {}:{}", src_ip, src_port, dest_ip, dest_port);
                connections.remove(&conn_key);
                continue;
            }

            // Plain ACK (handshake completion)
            if ack && payload.is_empty() {
                info!("ACK {}:{} -> {}:{}", src_ip, src_port, dest_ip, dest_port);
                // Handshake complete - nothing further to do
                continue;
            }
        }
    }
}

/// Build a TCP/IP packet with the given parameters
// TODO: Refactor/DRY - This is used in multiple places and the params can be shared with a parsed packet struct
#[allow(clippy::too_many_arguments)]
fn build_tcp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    syn: bool,
    ack_flag: bool,
    fin: bool,
    rst: bool,
    payload: &[u8],
) -> Vec<u8> {
    // TCP header
    let mut tcp = TcpHeader::new(src_port, dst_port, seq, 65535);
    tcp.acknowledgment_number = ack;
    tcp.syn = syn;
    tcp.ack = ack_flag;
    tcp.fin = fin;
    tcp.rst = rst;
    tcp.psh = !payload.is_empty();

    // IP header
    let tcp_len = tcp.header_len_u16() + payload.len() as u16;
    let ip = Ipv4Header::new(
        tcp_len,
        64, // TTL
        etherparse::IpNumber::TCP,
        src_ip.octets(),
        dst_ip.octets(),
    )
    .unwrap();

    // TCP checksum
    tcp.checksum = tcp.calc_checksum_ipv4(&ip, payload).unwrap_or(0);

    let mut result = Vec::with_capacity(ip.header_len() + tcp.header_len() + payload.len());
    ip.write(&mut result).ok();
    tcp.write(&mut result).ok();
    result.extend_from_slice(payload);

    result
}

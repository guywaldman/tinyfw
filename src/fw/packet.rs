use etherparse::{SlicedPacket, TransportSlice};
use ipnet::Ipv4Net;
use std::net::Ipv4Addr;
use std::str::FromStr;

use crate::fw::{Protocol, Rule};

/// Represents a parsed IP packet with convenient accessors.
// TODO: Support IPv6
pub struct Packet<'a> {
    sliced: SlicedPacket<'a>,
}

impl<'a> Packet<'a> {
    pub fn new(data: &'a [u8]) -> Option<Self> {
        SlicedPacket::from_ip(data).ok().map(|sliced| Self { sliced })
    }

    // TODO: Leaky abstraction, remove
    pub fn sliced(&self) -> &SlicedPacket<'a> {
        &self.sliced
    }

    pub fn src_ipv4(&self) -> Option<Ipv4Addr> {
        self.sliced.net.as_ref()?.ipv4_ref().map(|ip| ip.header().source_addr())
    }

    pub fn dest_ipv4(&self) -> Option<Ipv4Addr> {
        self.sliced.net.as_ref()?.ipv4_ref().map(|ip| ip.header().destination_addr())
    }

    pub fn protocol(&self) -> Option<Protocol> {
        match &self.sliced.transport {
            Some(TransportSlice::Tcp(_)) => Some(Protocol::Tcp),
            Some(TransportSlice::Udp(_)) => Some(Protocol::Udp),
            _ => None,
        }
    }

    pub fn src_port(&self) -> Option<u16> {
        match &self.sliced.transport {
            Some(TransportSlice::Tcp(t)) => Some(t.source_port()),
            Some(TransportSlice::Udp(u)) => Some(u.source_port()),
            _ => None,
        }
    }

    pub fn dest_port(&self) -> Option<u16> {
        match &self.sliced.transport {
            Some(TransportSlice::Tcp(t)) => Some(t.destination_port()),
            Some(TransportSlice::Udp(u)) => Some(u.destination_port()),
            _ => None,
        }
    }

    pub fn tcp_seq(&self) -> Option<u32> {
        match &self.sliced.transport {
            Some(TransportSlice::Tcp(t)) => Some(t.sequence_number()),
            _ => None,
        }
    }

    pub fn matches_rule(&self, rule: &Rule) -> bool {
        let Some(protocol) = self.protocol() else { return false };
        let Some(src_ip) = self.src_ipv4() else { return false };
        let Some(dest_ip) = self.dest_ipv4() else { return false };
        let Some(dest_port) = self.dest_port() else { return false };

        if rule.protocol != Protocol::Any && rule.protocol != protocol {
            return false;
        }
        if let Some(ref cidr) = rule.src_cidr
            && let Ok(net) = Ipv4Net::from_str(cidr)
            && !net.contains(&src_ip)
        {
            return false;
        }
        if let Some(ref cidr) = rule.dest_cidr
            && let Ok(net) = Ipv4Net::from_str(cidr)
            && !net.contains(&dest_ip)
        {
            return false;
        }
        // Match destination port
        if rule.dest_port != dest_port {
            return false;
        }
        true
    }
}

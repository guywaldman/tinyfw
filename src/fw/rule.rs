use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleAction {
    #[serde(rename = "allow")]
    Allow,
    #[serde(rename = "deny")]
    Deny,
}

impl From<RuleAction> for &str {
    fn from(val: RuleAction) -> Self {
        match val {
            RuleAction::Allow => "allow",
            RuleAction::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    #[serde(rename = "tcp")]
    Tcp,
    #[serde(rename = "udp")]
    Udp,
    #[serde(rename = "icmp")]
    Icmp,
    #[serde(rename = "any")]
    Any,
}

impl From<Protocol> for &str {
    fn from(val: Protocol) -> Self {
        match val {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Icmp => "icmp",
            Protocol::Any => "any",
        }
    }
}

/// Represents an L4 firewall rule. Can allow/deny traffic, as well as DNAT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    /// Source CIDR (e.g., "192.168.1.0/24")
    pub src_cidr: Option<String>,
    /// Destination CIDR (e.g., "10.0.0.0/8")
    pub dest_cidr: Option<String>,
    /// L4 protocol
    pub protocol: Protocol,
    /// Source port (optional, for matching packet's source port)
    pub src_port: Option<u16>,
    /// Destination port to match against packet's destination port
    pub dest_port: u16,
    /// Action to take
    pub action: RuleAction,
    /// Priority of the rule (lower number = higher priority)
    pub priority: Option<u32>,
    /// Optional forwarding IP address or hostname (DNAT)
    pub forward_to: Option<String>,
    /// Optional forwarding port (DNAT)
    pub forward_to_port: Option<u16>,
}

impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let src_ip = self.src_cidr.as_deref().unwrap_or("any-ip");
        let dest_ip = self.dest_cidr.as_deref().unwrap_or("any-ip");
        let priority = format!("{:03}", self.priority.unwrap_or(0));
        let src_port = self.src_port.map(|p| p.to_string()).unwrap_or_else(|| "*".to_string());
        let dest_port = self.dest_port;
        let protocol: &str = self.protocol.into();
        let protocol = format!("{:>12}", protocol);
        let action: &str = self.action.into();
        let action = action.to_uppercase();

        write!(
            f,
            "[{priority}] {protocol}: {src_ip}:{src_port} -> {dest_ip}:{dest_port} => {action}",
        )
    }
}

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::Context;
use serde::{Deserialize, Serialize};

pub const SUSPICIOUS_PORTS: &[u16] = &[4444, 5555, 1234, 31337, 6667, 6697];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::Tcp => write!(f, "TCP"),
            Protocol::Udp => write!(f, "UDP"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    Established,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Close,
    CloseWait,
    LastAck,
    Listen,
    Closing,
    Unknown,
}

impl ConnectionState {
    pub fn from_hex(hex: &str) -> Self {
        match hex.trim() {
            "01" => ConnectionState::Established,
            "02" => ConnectionState::SynSent,
            "03" => ConnectionState::SynRecv,
            "04" => ConnectionState::FinWait1,
            "05" => ConnectionState::FinWait2,
            "06" => ConnectionState::TimeWait,
            "07" => ConnectionState::Close,
            "08" => ConnectionState::CloseWait,
            "09" => ConnectionState::LastAck,
            "0A" => ConnectionState::Listen,
            "0B" => ConnectionState::Closing,
            _ => ConnectionState::Unknown,
        }
    }
}

impl fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectionState::Established => write!(f, "ESTABLISHED"),
            ConnectionState::SynSent => write!(f, "SYN_SENT"),
            ConnectionState::SynRecv => write!(f, "SYN_RECV"),
            ConnectionState::FinWait1 => write!(f, "FIN_WAIT1"),
            ConnectionState::FinWait2 => write!(f, "FIN_WAIT2"),
            ConnectionState::TimeWait => write!(f, "TIME_WAIT"),
            ConnectionState::Close => write!(f, "CLOSE"),
            ConnectionState::CloseWait => write!(f, "CLOSE_WAIT"),
            ConnectionState::LastAck => write!(f, "LAST_ACK"),
            ConnectionState::Listen => write!(f, "LISTEN"),
            ConnectionState::Closing => write!(f, "CLOSING"),
            ConnectionState::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    pub protocol: Protocol,
    pub local_address: IpAddr,
    pub local_port: u16,
    pub remote_address: Option<IpAddr>,
    pub remote_port: Option<u16>,
    pub state: ConnectionState,
    pub inode: u64,
    pub uid: u32,
}

impl Connection {
    pub fn is_listening(&self) -> bool {
        match self.protocol {
            Protocol::Tcp => self.state == ConnectionState::Listen,
            Protocol::Udp => {
                self.local_port != 0 && self.remote_address.is_none() && self.remote_port.is_none()
            }
        }
    }

    pub fn is_on(&self, port: u16, protocol: Protocol) -> bool {
        self.local_port == port && self.protocol == protocol
    }

    pub fn is_established(&self) -> bool {
        self.state == ConnectionState::Established
    }

    pub fn is_wildcard_bind(&self) -> bool {
        self.local_address.is_unspecified()
    }

    pub fn is_loopback_bind(&self) -> bool {
        // to_canonical unwraps ::ffff:127.0.0.1, which Ipv6Addr::is_loopback misses
        self.local_address.to_canonical().is_loopback()
    }
}

pub fn gather_all() -> anyhow::Result<Vec<Connection>> {
    let mut connections = Vec::new();

    let sources = [
        ("/proc/net/tcp", Protocol::Tcp, false),
        ("/proc/net/tcp6", Protocol::Tcp, true),
        ("/proc/net/udp", Protocol::Udp, false),
        ("/proc/net/udp6", Protocol::Udp, true),
    ];

    for (path, protocol, is_ipv6) in &sources {
        if let Some(content) = read_source(path, *is_ipv6)? {
            connections.extend(parse_proc_net(&content, *protocol, *is_ipv6)?);
        }
    }

    Ok(connections)
}

/// Returns `None` only when the kernel has no IPv6 support, so the file does not exist.
fn read_source(path: &str, is_ipv6: bool) -> anyhow::Result<Option<String>> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(e) if is_ipv6 && e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {path}")),
    };
    // The kernel always writes a header row; an empty file means it is masked (e.g. by a container)
    if content.is_empty() {
        anyhow::bail!("cannot read {path}: file is empty, expected a header row");
    }
    Ok(Some(content))
}

fn parse_proc_net(
    content: &str,
    protocol: Protocol,
    is_ipv6: bool,
) -> anyhow::Result<Vec<Connection>> {
    let mut connections = Vec::new();

    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }

        let (local_addr, local_port) = parse_address(fields[1], is_ipv6)?;
        let (remote_addr, remote_port) = parse_address(fields[2], is_ipv6)?;
        let state = ConnectionState::from_hex(fields[3]);
        let uid: u32 = fields[7]
            .parse()
            .with_context(|| format!("invalid uid in /proc/net row: {}", line.trim()))?;
        let inode: u64 = fields[9]
            .parse()
            .with_context(|| format!("invalid inode in /proc/net row: {}", line.trim()))?;

        let remote_is_zero = remote_port == 0 && remote_addr.is_unspecified();
        let remote_address = if remote_is_zero {
            None
        } else {
            Some(remote_addr)
        };
        let remote_port_opt = if remote_is_zero {
            None
        } else {
            Some(remote_port)
        };

        connections.push(Connection {
            protocol,
            local_address: local_addr,
            local_port,
            remote_address,
            remote_port: remote_port_opt,
            state,
            inode,
            uid,
        });
    }

    Ok(connections)
}

fn parse_address(addr_str: &str, is_ipv6: bool) -> anyhow::Result<(IpAddr, u16)> {
    let parts: Vec<&str> = addr_str.split(':').collect();
    if parts.len() < 2 {
        anyhow::bail!("invalid address format: {}", addr_str);
    }

    let port_hex = parts.last().unwrap();
    let port = u16::from_str_radix(port_hex, 16)?;

    let addr_hex = if is_ipv6 {
        parts[..parts.len() - 1].join(":")
    } else {
        parts[0].to_string()
    };

    let addr = if is_ipv6 {
        parse_ipv6_hex(&addr_hex.replace(':', ""))?
    } else {
        parse_ipv4_hex(&addr_hex)?
    };

    Ok((addr, port))
}

// /proc/net/tcp stores IPv4 addresses in host byte order (little-endian on x86)
fn parse_ipv4_hex(hex: &str) -> anyhow::Result<IpAddr> {
    let raw = u32::from_str_radix(hex, 16)?;
    Ok(IpAddr::V4(Ipv4Addr::new(
        (raw & 0xFF) as u8,
        ((raw >> 8) & 0xFF) as u8,
        ((raw >> 16) & 0xFF) as u8,
        ((raw >> 24) & 0xFF) as u8,
    )))
}

// /proc/net/tcp6 stores IPv6 as 4 little-endian 32-bit words
fn parse_ipv6_hex(hex: &str) -> anyhow::Result<IpAddr> {
    if hex.len() != 32 {
        anyhow::bail!("invalid IPv6 hex length {}: {}", hex.len(), hex);
    }

    let mut octets = [0u8; 16];
    for group in 0..4 {
        let word = u32::from_str_radix(&hex[group * 8..(group + 1) * 8], 16)?;
        octets[group * 4] = (word & 0xFF) as u8;
        octets[group * 4 + 1] = ((word >> 8) & 0xFF) as u8;
        octets[group * 4 + 2] = ((word >> 16) & 0xFF) as u8;
        octets[group * 4 + 3] = ((word >> 24) & 0xFF) as u8;
    }

    Ok(IpAddr::V6(Ipv6Addr::from(octets)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_source_is_skipped_only_for_ipv6() {
        let missing = "/nonexistent/proc/net/tcp";
        assert!(read_source(missing, true).unwrap().is_none());
        assert!(read_source(missing, false).is_err());
    }

    #[test]
    fn unreadable_or_empty_source_errors() {
        // A directory exists but cannot be read as a file; /dev/null reads as empty
        for path in ["/", "/dev/null"] {
            assert!(read_source(path, false).is_err());
            assert!(read_source(path, true).is_err());
        }
    }

    #[test]
    fn parse_ipv4_loopback() {
        let addr = parse_ipv4_hex("0100007F").unwrap();
        assert_eq!(addr, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    }

    #[test]
    fn parse_ipv4_unspecified() {
        let addr = parse_ipv4_hex("00000000").unwrap();
        assert_eq!(addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn parse_ipv4_private() {
        // 192.168.1.1 -> C0.A8.01.01 -> little-endian: 0101A8C0
        let addr = parse_ipv4_hex("0101A8C0").unwrap();
        assert_eq!(addr, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn parse_ipv6_loopback() {
        let addr = parse_ipv6_hex("00000000000000000000000001000000").unwrap();
        assert_eq!(addr, IpAddr::V6(Ipv6Addr::LOCALHOST));
    }

    #[test]
    fn parse_ipv6_unspecified() {
        let addr = parse_ipv6_hex("00000000000000000000000000000000").unwrap();
        assert_eq!(addr, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    }

    #[test]
    fn parse_port_hex() {
        assert_eq!(u16::from_str_radix("0016", 16).unwrap(), 22);
        assert_eq!(u16::from_str_radix("01BB", 16).unwrap(), 443);
        assert_eq!(u16::from_str_radix("0CEA", 16).unwrap(), 3306);
    }

    #[test]
    fn state_from_hex() {
        assert_eq!(ConnectionState::from_hex("0A"), ConnectionState::Listen);
        assert_eq!(
            ConnectionState::from_hex("01"),
            ConnectionState::Established
        );
        assert_eq!(ConnectionState::from_hex("06"), ConnectionState::TimeWait);
        assert_eq!(ConnectionState::from_hex("FF"), ConnectionState::Unknown);
    }

    #[test]
    fn parse_proc_net_sample() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0400140A:01BB 0E16050A:D7B2 01 00000000:00000000 00:00000000 00000000     0        0 67890 1 0000000000000000 100 0 0 10 0";

        let connections = parse_proc_net(sample, Protocol::Tcp, false).unwrap();
        assert_eq!(connections.len(), 2);

        assert_eq!(
            connections[0].local_address,
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(connections[0].local_port, 3306);
        assert_eq!(connections[0].state, ConnectionState::Listen);
        assert!(connections[0].remote_address.is_none());

        assert_eq!(
            connections[1].local_address,
            IpAddr::V4(Ipv4Addr::new(10, 20, 0, 4))
        );
        assert_eq!(connections[1].local_port, 443);
        assert_eq!(connections[1].state, ConnectionState::Established);
        assert!(connections[1].remote_address.is_some());
    }

    #[test]
    fn invalid_uid_in_proc_net_row_errors() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  nope        0 12345 1 0000000000000000 100 0 0 10 0";

        let err = parse_proc_net(sample, Protocol::Tcp, false).unwrap_err();

        assert!(err.to_string().contains("invalid uid"));
    }

    #[test]
    fn invalid_inode_in_proc_net_row_errors() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 nope 1 0000000000000000 100 0 0 10 0";

        let err = parse_proc_net(sample, Protocol::Tcp, false).unwrap_err();

        assert!(err.to_string().contains("invalid inode"));
    }

    #[test]
    fn udp_bound_socket_is_listening() {
        let conn = Connection {
            protocol: Protocol::Udp,
            local_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_port: 53,
            remote_address: None,
            remote_port: None,
            state: ConnectionState::Close,
            inode: 12345,
            uid: 1000,
        };

        assert!(conn.is_listening());
    }

    #[test]
    fn udp_connected_socket_is_not_listening() {
        let conn = Connection {
            protocol: Protocol::Udp,
            local_address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port: 53000,
            remote_address: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            remote_port: Some(53),
            state: ConnectionState::Established,
            inode: 12345,
            uid: 1000,
        };

        assert!(!conn.is_listening());
    }
}

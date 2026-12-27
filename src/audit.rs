use crate::connection::{self, Connection, Protocol};
use crate::process;

use std::collections::HashMap;

#[derive(Debug)]
enum Severity {
    Warning,
    Ok,
}

#[derive(Debug)]
struct AuditFinding {
    severity: Severity,
    message: String,
    detail: String,
}

const SENSITIVE_PORTS: &[(u16, Protocol, &str)] = &[
    (3306, Protocol::Tcp, "MySQL"),
    (5432, Protocol::Tcp, "PostgreSQL"),
    (6379, Protocol::Tcp, "Redis"),
    (27017, Protocol::Tcp, "MongoDB"),
    (9200, Protocol::Tcp, "Elasticsearch"),
    (11211, Protocol::Tcp, "Memcached"),
    (11211, Protocol::Udp, "Memcached"),
    (2379, Protocol::Tcp, "etcd"),
    (8500, Protocol::Tcp, "Consul"),
];

const SUSPICIOUS_PORTS: &[u16] = &[4444, 5555, 1234, 31337, 6667, 6697];

const LEGACY_SERVICES: &[(u16, Protocol, &str)] = &[
    (21, Protocol::Tcp, "FTP"),
    (23, Protocol::Tcp, "Telnet"),
    (25, Protocol::Tcp, "SMTP (unencrypted)"),
    (69, Protocol::Udp, "TFTP"),
    (110, Protocol::Tcp, "POP3 (unencrypted)"),
    (143, Protocol::Tcp, "IMAP (unencrypted)"),
    (513, Protocol::Tcp, "rlogin"),
    (514, Protocol::Tcp, "rsh"),
];

pub fn run() -> anyhow::Result<()> {
    let connections = connection::gather_all()?;
    let inode_map = process::map_inodes_to_processes();

    println!("\nNETPEEK NETWORK AUDIT\n");

    let mut findings = Vec::new();
    let listeners: Vec<&Connection> = connections.iter().filter(|c| c.is_listening()).collect();
    let established: Vec<&Connection> = connections.iter().filter(|c| c.is_established()).collect();

    check_ssh_exposure(&listeners, &mut findings);
    check_database_exposure(&listeners, &inode_map, &mut findings);
    check_legacy_services(&listeners, &mut findings);
    check_suspicious_remote_ports(&established, &inode_map, &mut findings);
    check_root_owned_sockets(&listeners, &inode_map, &mut findings);
    check_suspicious_listening_ports(&listeners, &inode_map, &mut findings);
    check_absent_legacy(&listeners, &mut findings);

    for finding in &findings {
        match finding.severity {
            Severity::Warning => println!("\x1b[33m\u{26a0} {}\x1b[0m", finding.message),
            Severity::Ok => println!("\x1b[32m\u{2713} {}\x1b[0m", finding.message),
        }
        if !finding.detail.is_empty() {
            println!("  {}\n", finding.detail);
        }
    }

    let warning_count = findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Warning))
        .count();
    let ok_count = findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Ok))
        .count();
    println!(
        "\nSummary: {} warnings, {} checks passed",
        warning_count, ok_count
    );

    Ok(())
}

fn check_ssh_exposure(listeners: &[&Connection], findings: &mut Vec<AuditFinding>) {
    for conn in listeners {
        if conn.is_on(22, Protocol::Tcp) && conn.is_wildcard_bind() {
            findings.push(AuditFinding {
                severity: Severity::Warning,
                message: "SSH listening on all interfaces".to_string(),
                detail: format!("{}:{}", conn.local_address, conn.local_port),
            });
            return;
        }
    }
}

fn check_database_exposure(
    listeners: &[&Connection],
    inode_map: &HashMap<u64, process::ProcessInfo>,
    findings: &mut Vec<AuditFinding>,
) {
    for conn in listeners {
        for (port, protocol, name) in SENSITIVE_PORTS {
            if conn.is_on(*port, *protocol) && !conn.is_loopback_bind() {
                let process_name = inode_map
                    .get(&conn.inode)
                    .map(|p| p.name.as_str())
                    .unwrap_or("unknown");
                findings.push(AuditFinding {
                    severity: Severity::Warning,
                    message: format!("Database exposed beyond localhost: {}", name),
                    detail: format!(
                        "{} -> {}:{}",
                        process_name, conn.local_address, conn.local_port
                    ),
                });
            }
        }
    }
}

fn check_legacy_services(listeners: &[&Connection], findings: &mut Vec<AuditFinding>) {
    for conn in listeners {
        for (port, protocol, name) in LEGACY_SERVICES {
            if conn.is_on(*port, *protocol) {
                findings.push(AuditFinding {
                    severity: Severity::Warning,
                    message: format!("Legacy service detected: {}", name),
                    detail: format!("Port {}/{}", port, conn.protocol),
                });
            }
        }
    }
}

fn check_suspicious_remote_ports(
    established: &[&Connection],
    inode_map: &HashMap<u64, process::ProcessInfo>,
    findings: &mut Vec<AuditFinding>,
) {
    for conn in established {
        if let Some(remote_port) = conn.remote_port
            && SUSPICIOUS_PORTS.contains(&remote_port)
        {
            let process_name = inode_map
                .get(&conn.inode)
                .map(|p| p.name.as_str())
                .unwrap_or("unknown");
            let remote = conn
                .remote_address
                .map(|a| a.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            findings.push(AuditFinding {
                severity: Severity::Warning,
                message: "Connection with unusual remote port".to_string(),
                detail: format!("{} <-> {}:{}", process_name, remote, remote_port),
            });
        }
    }
}

fn check_root_owned_sockets(
    listeners: &[&Connection],
    inode_map: &HashMap<u64, process::ProcessInfo>,
    findings: &mut Vec<AuditFinding>,
) {
    for conn in listeners {
        // conn.uid is the socket's owner; the process may have dropped root after creating it
        if conn.uid == 0 && conn.local_port > 1024 {
            let process_name = inode_map
                .get(&conn.inode)
                .map(|p| p.name.as_str())
                .unwrap_or("unknown");
            findings.push(AuditFinding {
                severity: Severity::Warning,
                message: "Root-owned socket on unprivileged port".to_string(),
                detail: format!("{} -> {}/{}", process_name, conn.protocol, conn.local_port),
            });
        }
    }
}

fn check_suspicious_listening_ports(
    listeners: &[&Connection],
    inode_map: &HashMap<u64, process::ProcessInfo>,
    findings: &mut Vec<AuditFinding>,
) {
    for conn in listeners {
        if SUSPICIOUS_PORTS.contains(&conn.local_port) {
            let process_name = inode_map
                .get(&conn.inode)
                .map(|p| p.name.as_str())
                .unwrap_or("unknown");
            findings.push(AuditFinding {
                severity: Severity::Warning,
                message: format!("Suspicious port listening: {}", conn.local_port),
                detail: format!(
                    "{} on {}:{}",
                    process_name, conn.local_address, conn.local_port
                ),
            });
        }
    }
}

fn check_absent_legacy(listeners: &[&Connection], findings: &mut Vec<AuditFinding>) {
    if !listeners.iter().any(|c| c.is_on(23, Protocol::Tcp)) {
        findings.push(AuditFinding {
            severity: Severity::Ok,
            message: "No listening Telnet service".to_string(),
            detail: String::new(),
        });
    }
    if !listeners.iter().any(|c| c.is_on(21, Protocol::Tcp)) {
        findings.push(AuditFinding {
            severity: Severity::Ok,
            message: "No listening FTP service".to_string(),
            detail: String::new(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::ConnectionState;

    fn listener(address: &str, local_port: u16, protocol: Protocol) -> Connection {
        Connection {
            protocol,
            local_address: address.parse().unwrap(),
            local_port,
            remote_address: None,
            remote_port: None,
            state: match protocol {
                Protocol::Tcp => ConnectionState::Listen,
                Protocol::Udp => ConnectionState::Close,
            },
            inode: 1,
            uid: 1000,
        }
    }

    /// Messages from every rule that matches a listener by port and protocol.
    fn service_messages(port: u16, protocol: Protocol) -> Vec<String> {
        let conn = listener("0.0.0.0", port, protocol);
        let mut findings = Vec::new();
        check_ssh_exposure(&[&conn], &mut findings);
        check_database_exposure(&[&conn], &HashMap::new(), &mut findings);
        check_legacy_services(&[&conn], &mut findings);
        check_absent_legacy(&[&conn], &mut findings);
        findings.into_iter().map(|f| f.message).collect()
    }

    #[test]
    fn service_rules_match_protocol_and_port() {
        use Protocol::{Tcp, Udp};
        let absent = ["No listening Telnet service", "No listening FTP service"];

        // Same port on the wrong protocol: no warning, and absence checks still pass
        for (port, protocol) in [
            (22, Udp),
            (5432, Udp),
            (23, Udp),
            (21, Udp),
            (514, Udp),
            (69, Tcp),
        ] {
            assert_eq!(
                service_messages(port, protocol),
                absent,
                "{port}/{protocol}"
            );
        }

        assert_eq!(
            service_messages(22, Tcp)[0],
            "SSH listening on all interfaces"
        );
        assert_eq!(
            service_messages(23, Tcp),
            [
                "Legacy service detected: Telnet",
                "No listening FTP service"
            ]
        );
        assert_eq!(
            service_messages(69, Udp)[0],
            "Legacy service detected: TFTP"
        );
        for protocol in [Tcp, Udp] {
            assert_eq!(
                service_messages(11211, protocol)[0],
                "Database exposed beyond localhost: Memcached"
            );
        }
    }

    #[test]
    fn root_owned_socket_finding_does_not_claim_process_runs_as_root() {
        let mut conn = listener("0.0.0.0", 8080, Protocol::Tcp);
        conn.uid = 0;
        let mut findings = Vec::new();
        check_root_owned_sockets(&[&conn], &HashMap::new(), &mut findings);

        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "Root-owned socket on unprivileged port"
        );
    }

    fn database_findings(address: &str) -> usize {
        let conn = listener(address, 5432, Protocol::Tcp);
        let mut findings = Vec::new();
        check_database_exposure(&[&conn], &HashMap::new(), &mut findings);
        findings.len()
    }

    #[test]
    fn database_on_non_loopback_address_is_flagged() {
        for address in ["0.0.0.0", "::", "10.0.0.5", "fd00::5", "::ffff:10.0.0.5"] {
            assert_eq!(database_findings(address), 1, "{address}");
        }
    }

    #[test]
    fn database_on_loopback_address_is_not_flagged() {
        for address in ["127.0.0.1", "127.0.0.53", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(database_findings(address), 0, "{address}");
        }
    }

    #[test]
    fn suspicious_remote_port_finding_does_not_claim_direction() {
        // Inbound to local SSH from a client using source port 4444
        let conn = Connection {
            protocol: Protocol::Tcp,
            local_address: "10.0.0.5".parse().unwrap(),
            local_port: 22,
            remote_address: Some("10.0.0.9".parse().unwrap()),
            remote_port: Some(4444),
            state: ConnectionState::Established,
            inode: 1,
            uid: 0,
        };
        let mut findings = Vec::new();
        check_suspicious_remote_ports(&[&conn], &HashMap::new(), &mut findings);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].message, "Connection with unusual remote port");
        assert_eq!(findings[0].detail, "unknown <-> 10.0.0.9:4444");
    }
}

use crate::connection::{self, Connection};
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

const SENSITIVE_PORTS: &[(u16, &str)] = &[
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (27017, "MongoDB"),
    (9200, "Elasticsearch"),
    (11211, "Memcached"),
    (2379, "etcd"),
    (8500, "Consul"),
];

const SUSPICIOUS_PORTS: &[u16] = &[4444, 5555, 1234, 31337, 6667, 6697];

const LEGACY_SERVICES: &[(u16, &str)] = &[
    (21, "FTP"),
    (23, "Telnet"),
    (25, "SMTP (unencrypted)"),
    (69, "TFTP"),
    (110, "POP3 (unencrypted)"),
    (143, "IMAP (unencrypted)"),
    (513, "rlogin"),
    (514, "rsh"),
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
    check_root_network_processes(&listeners, &inode_map, &mut findings);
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
        if conn.local_port == 22 && conn.is_wildcard_bind() {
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
        for (port, name) in SENSITIVE_PORTS {
            if conn.local_port == *port && !conn.is_loopback_bind() {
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
        for (port, name) in LEGACY_SERVICES {
            if conn.local_port == *port {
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

fn check_root_network_processes(
    listeners: &[&Connection],
    inode_map: &HashMap<u64, process::ProcessInfo>,
    findings: &mut Vec<AuditFinding>,
) {
    for conn in listeners {
        if conn.uid == 0 && conn.local_port > 1024 {
            let process_name = inode_map
                .get(&conn.inode)
                .map(|p| p.name.as_str())
                .unwrap_or("unknown");
            findings.push(AuditFinding {
                severity: Severity::Warning,
                message: "Process running as root with network socket on unprivileged port"
                    .to_string(),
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
    let listening_ports: Vec<u16> = listeners.iter().map(|c| c.local_port).collect();

    if !listening_ports.contains(&23) {
        findings.push(AuditFinding {
            severity: Severity::Ok,
            message: "No listening Telnet service".to_string(),
            detail: String::new(),
        });
    }
    if !listening_ports.contains(&21) {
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
    use crate::connection::{ConnectionState, Protocol};

    fn database_findings(address: &str) -> usize {
        let conn = Connection {
            protocol: Protocol::Tcp,
            local_address: address.parse().unwrap(),
            local_port: 5432,
            remote_address: None,
            remote_port: None,
            state: ConnectionState::Listen,
            inode: 1,
            uid: 1000,
        };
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

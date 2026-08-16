use crate::connection::{self, Connection};
use crate::process;

use std::collections::HashSet;
use std::thread;
use std::time::Duration;

const SUSPICIOUS_PORTS: &[u16] = &[4444, 5555, 1234, 31337, 6667, 6697];

pub fn run() -> anyhow::Result<()> {
    println!("NetPeek Watch Mode \u{2014} press Ctrl+C to stop\n");

    let mut known_connections: HashSet<String> = HashSet::new();

    let initial = connection::gather_all()?;
    for conn in &initial {
        known_connections.insert(connection_key(conn));
    }

    println!(
        "{:<12} {:<6} {:<22} {:<22} {:<12}",
        "TIME", "EVENT", "LOCAL", "REMOTE", "PROCESS"
    );
    println!("{}", "-".repeat(76));

    loop {
        thread::sleep(Duration::from_secs(1));

        let current = connection::gather_all()?;
        let inode_map = process::map_inodes_to_processes();
        let mut current_keys: HashSet<String> = HashSet::new();

        for conn in &current {
            let key = connection_key(conn);
            current_keys.insert(key.clone());

            if !known_connections.contains(&key) {
                let process_name = inode_map
                    .get(&conn.inode)
                    .map(|p| p.name.as_str())
                    .unwrap_or("?");

                let remote = format_remote(conn);
                let timestamp = chrono::Local::now().format("%H:%M:%S");
                let flag = if is_suspicious(conn) {
                    " \x1b[33m\u{26a0}\x1b[0m"
                } else {
                    ""
                };

                println!(
                    "{:<12} \x1b[32m{:<6}\x1b[0m {:<22} {:<22} {}{}",
                    timestamp,
                    "NEW",
                    format!("{}:{}", conn.local_address, conn.local_port),
                    remote,
                    process_name,
                    flag,
                );
            }
        }

        for key in &known_connections {
            if !current_keys.contains(key) {
                let timestamp = chrono::Local::now().format("%H:%M:%S");
                println!("{:<12} \x1b[31m{:<6}\x1b[0m {}", timestamp, "END", key);
            }
        }

        known_connections = current_keys;
    }
}

fn connection_key(conn: &Connection) -> String {
    let remote = format_remote(conn);
    format!(
        "{} {}:{} -> {}",
        conn.protocol, conn.local_address, conn.local_port, remote
    )
}

fn format_remote(conn: &Connection) -> String {
    match (&conn.remote_address, conn.remote_port) {
        (Some(addr), Some(port)) => format!("{}:{}", addr, port),
        _ => "*".to_string(),
    }
}

fn is_suspicious(conn: &Connection) -> bool {
    if let Some(port) = conn.remote_port {
        if SUSPICIOUS_PORTS.contains(&port) {
            return true;
        }
    }
    if SUSPICIOUS_PORTS.contains(&conn.local_port) {
        return true;
    }
    false
}

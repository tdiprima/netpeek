use crate::connection::{self, Protocol};
use crate::process;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct BaselineEntry {
    port: u16,
    protocol: Protocol,
    process_name: String,
    local_address: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Baseline {
    timestamp: String,
    hostname: String,
    entries: Vec<BaselineEntry>,
}

fn baseline_path() -> PathBuf {
    let config_dir = dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("/etc"))
        .join("netpeek");
    fs::create_dir_all(&config_dir).ok();
    config_dir.join("baseline.json")
}

/// Replaces `path` only after the new contents are fully on disk.
fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    // Follow a symlinked baseline instead of replacing the link; fails harmlessly on first save
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    // Same directory as the target, because rename is atomic only within one filesystem
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));

    let result = File::create(&tmp).and_then(|mut file| {
        if let Ok(existing) = fs::metadata(&path) {
            file.set_permissions(existing.permissions())?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&tmp, &path)
    });
    if result.is_err() {
        fs::remove_file(&tmp).ok();
    }
    result
}

pub fn save() -> anyhow::Result<()> {
    let connections = connection::gather_all()?;
    let inode_map = process::map_inodes_to_processes();

    let entries: Vec<BaselineEntry> = connections
        .iter()
        .filter(|c| c.is_listening())
        .map(|conn| {
            let process_name = inode_map
                .get(&conn.inode)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "unknown".to_string());
            BaselineEntry {
                port: conn.local_port,
                protocol: conn.protocol,
                process_name,
                local_address: conn.local_address.to_string(),
            }
        })
        .collect();

    let hostname = hostname::get()
        .map(|h| h.to_string_lossy().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let baseline = Baseline {
        timestamp: chrono::Local::now().to_rfc3339(),
        hostname,
        entries,
    };

    let path = baseline_path();
    let json = serde_json::to_string_pretty(&baseline)?;
    write_atomic(&path, json.as_bytes())
        .with_context(|| format!("cannot save baseline to {}", path.display()))?;

    println!("Baseline saved to {}", path.display());
    println!("  {} listening services recorded", baseline.entries.len());

    Ok(())
}

pub fn check() -> anyhow::Result<()> {
    let path = baseline_path();
    let baseline_json = fs::read_to_string(&path)
        .map_err(|_| anyhow::anyhow!("No baseline found. Run 'netpeek baseline save' first."))?;

    let baseline: Baseline = serde_json::from_str(&baseline_json)?;

    let connections = connection::gather_all()?;
    let inode_map = process::map_inodes_to_processes();

    let current_listeners: Vec<BaselineEntry> = connections
        .iter()
        .filter(|c| c.is_listening())
        .map(|conn| {
            let process_name = inode_map
                .get(&conn.inode)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "unknown".to_string());
            BaselineEntry {
                port: conn.local_port,
                protocol: conn.protocol,
                process_name,
                local_address: conn.local_address.to_string(),
            }
        })
        .collect();

    println!("\nNETWORK CHANGES SINCE {}\n", baseline.timestamp);

    let mut changes_found = false;

    for current in &current_listeners {
        let is_new = !baseline.entries.iter().any(|b| same_entry(b, current));
        if is_new {
            changes_found = true;
            println!("\x1b[32mNEW LISTENING SERVICE\x1b[0m");
            println!("  + {}/{}", current.port, current.protocol);
            println!("  process: {}", current.process_name);
            println!("  address: {}\n", current.local_address);
        }
    }

    for saved in &baseline.entries {
        let is_removed = !current_listeners.iter().any(|c| same_entry(saved, c));
        if is_removed {
            changes_found = true;
            println!("\x1b[31mREMOVED\x1b[0m");
            println!("  - {}/{}", saved.port, saved.protocol);
            println!("  was: {}\n", saved.process_name);
        }
    }

    if !changes_found {
        println!("No changes detected. Network matches baseline.");
    }

    Ok(())
}

fn same_entry(left: &BaselineEntry, right: &BaselineEntry) -> bool {
    left == right
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        port: u16,
        protocol: Protocol,
        process_name: &str,
        local_address: &str,
    ) -> BaselineEntry {
        BaselineEntry {
            port,
            protocol,
            process_name: process_name.to_string(),
            local_address: local_address.to_string(),
        }
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("netpeek-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn write_atomic_replaces_contents_and_leaves_no_temp_file() {
        let dir = test_dir("replace");
        let path = dir.join("baseline.json");
        write_atomic(&path, b"old").unwrap();
        write_atomic(&path, b"new").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_atomic_failure_keeps_existing_baseline() {
        let dir = test_dir("failure");
        let path = dir.join("baseline.json");
        fs::write(&path, b"old").unwrap();
        // A directory at the temp path makes the write fail
        fs::create_dir(dir.join(format!("baseline.json.{}.tmp", std::process::id()))).unwrap();

        assert!(write_atomic(&path, b"new").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn baseline_entry_match_includes_local_address() {
        let saved = entry(5432, Protocol::Tcp, "postgres", "127.0.0.1");
        let exposed = entry(5432, Protocol::Tcp, "postgres", "0.0.0.0");

        assert!(!same_entry(&saved, &exposed));
    }

    #[test]
    fn baseline_entry_match_includes_process_name() {
        let saved = entry(8080, Protocol::Tcp, "nginx", "0.0.0.0");
        let replacement = entry(8080, Protocol::Tcp, "python3", "0.0.0.0");

        assert!(!same_entry(&saved, &replacement));
    }
}

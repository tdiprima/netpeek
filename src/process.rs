use std::collections::HashMap;
use std::fs;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub command: String,
    pub user: String,
}

pub fn map_inodes_to_processes() -> HashMap<u64, ProcessInfo> {
    let mut inode_map: HashMap<u64, ProcessInfo> = HashMap::new();

    let proc_dir = match fs::read_dir("/proc") {
        Ok(dir) => dir,
        Err(_) => return inode_map,
    };

    for entry in proc_dir.flatten() {
        let pid_str = entry.file_name();
        let pid_str = pid_str.to_string_lossy();
        let pid: u32 = match pid_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };

        let fd_path = format!("/proc/{}/fd", pid);
        let fd_dir = match fs::read_dir(&fd_path) {
            Ok(dir) => dir,
            Err(_) => continue,
        };

        let mut process_info: Option<ProcessInfo> = None;

        for fd_entry in fd_dir.flatten() {
            let link = match fs::read_link(fd_entry.path()) {
                Ok(l) => l,
                Err(_) => continue,
            };

            let link_str = link.to_string_lossy().to_string();
            if let Some(inode_str) = link_str
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
            {
                if let Ok(inode) = inode_str.parse::<u64>() {
                    let info = process_info.get_or_insert_with(|| read_process_info(pid));
                    inode_map.insert(inode, info.clone());
                }
            }
        }
    }

    inode_map
}

fn read_process_info(pid: u32) -> ProcessInfo {
    let name = fs::read_to_string(format!("/proc/{}/comm", pid))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let command = fs::read_to_string(format!("/proc/{}/cmdline", pid))
        .map(|s| s.replace('\0', " ").trim().to_string())
        .unwrap_or_else(|_| name.clone());

    let user = read_process_user(pid);

    ProcessInfo {
        pid,
        name,
        command,
        user,
    }
}

fn read_process_user(pid: u32) -> String {
    let status = match fs::read_to_string(format!("/proc/{}/status", pid)) {
        Ok(s) => s,
        Err(_) => return "unknown".to_string(),
    };

    for line in status.lines() {
        if let Some(uid_str) = line.strip_prefix("Uid:") {
            let uid: u32 = uid_str
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            return resolve_uid(uid);
        }
    }

    "unknown".to_string()
}

fn resolve_uid(uid: u32) -> String {
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 3 {
                if let Ok(file_uid) = fields[2].parse::<u32>() {
                    if file_uid == uid {
                        return fields[0].to_string();
                    }
                }
            }
        }
    }
    uid.to_string()
}

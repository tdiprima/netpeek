# PortSentry

A security-aware network connection viewer for Linux, built in Rust.

## Investigating a Server Shouldn't Require Five Commands

When something looks wrong on a Linux server, the instinct is to start typing: `ss -tulpn` for listening ports, `lsof -i` to figure out which process owns a connection, `ps aux` to get the full command line, and maybe a trip through `/proc` to trace a socket back to its PID. Each tool gives you one slice of the picture. None of them tell you that PostgreSQL is listening on all interfaces, or that a Python script is talking to an unfamiliar IP on port 4444.

During incident response or routine hardening, the real question is rarely "what connections exist?" It's "which of these connections are unusual, and should I be worried?"

## PortSentry Turns Network State Into Answers

PortSentry reads directly from the Linux `/proc` filesystem to gather every TCP and UDP connection (IPv4 and IPv6), maps each socket to its owning process via inode resolution through `/proc/<pid>/fd`, and presents the result as an interactive terminal dashboard built with [ratatui](https://github.com/ratatui/ratatui).

Instead of raw socket tables, you get a live, searchable view of every connection alongside its process name, owning user, and connection state, color-coded by status. Press `Enter` on any row to drill into PID, full command line, and connection details.

Beyond visibility, PortSentry is opinionated about security:

- **Audit mode** scans for databases bound to any non-loopback address, SSH exposed on all interfaces, legacy services like Telnet and FTP, root-owned sockets on unprivileged ports, and connections whose remote port is commonly abused (4444, 31337, 6667, etc.). It flags findings as unusual and lets you investigate, rather than declaring anything malicious.
- **Baseline diffing** snapshots your listening services to JSON, then compares against the current state on demand. New listener appeared since Monday? Removed service? PortSentry shows exactly what changed and which process is responsible.
- **Watch mode** streams connection changes in real-time, logging new and ended connections with timestamps and flagging suspicious port activity.

## What It Looks Like

Run `netpeek` and you get a live dashboard:

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ NetPeek  host: vulcan01   [All Connections]                                  │
├────────┬───────────────────┬───────────────────┬──────────────┬──────────────┤
│ Proto  │ Local             │ Remote            │ State        │ Process      │
├────────┼───────────────────┼───────────────────┼──────────────┼──────────────┤
│ TCP    │ 0.0.0.0:22        │ *                 │ LISTEN       │ sshd         │
│ TCP    │ 10.20.1.4:443     │ *                 │ LISTEN       │ nginx        │
│ TCP    │ 10.20.1.4:22      │ 10.1.4.22:55132   │ ESTABLISHED  │ sshd         │
│ TCP    │ 10.20.1.4:443     │ 172.18.5.7:49301  │ ESTABLISHED  │ nginx        │
│ UDP    │ 0.0.0.0:53        │ *                 │              │ systemd-reso │
└────────┴───────────────────┴───────────────────┴──────────────┴──────────────┘
│  Connections: 27     Listening: 6     Established: 18     Other: 3           │
└──────────────────────────────────────────────────────────────────────────────┘
 [L] Listen  [E] Established  [/] Search  [R] Refresh  [Enter] Details  [Q] Quit
```

Run `netpeek --audit` for a security scan:

```
NETPEEK NETWORK AUDIT

⚠ SSH listening on all interfaces
  0.0.0.0:22

⚠ Database exposed beyond localhost: PostgreSQL
  postgres -> 0.0.0.0:5432

⚠ Connection with unusual remote port
  python3 <-> 45.83.193.12:4444

✓ No listening Telnet service
✓ No listening FTP service

Summary: 3 warnings, 2 checks passed
```

## Usage

### Install

```bash
git clone https://github.com/tdiprima/PortSentry.git
cd PortSentry
cargo build --release
sudo cp target/release/netpeek /usr/local/bin/
```

Running with `sudo` is recommended for full process visibility across all users.

### Interactive Dashboard

```bash
netpeek
```

Navigate with arrow keys or `j`/`k`. Filter to listening ports with `l`, established connections with `e`. Search by process name, address, or port with `/`. Press `Enter` on any connection to see full process details (PID, command line, user, connection endpoints).

### Security Audit

```bash
netpeek --audit
```

Non-interactive scan that checks for exposed databases (MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, Memcached, etcd, Consul), wildcard-bound SSH, legacy services (FTP, Telnet, rlogin, rsh, unencrypted SMTP/POP3/IMAP), suspicious listening ports, root-owned sockets on unprivileged ports, and connections with unusual remote ports.

### Baseline Diffing

```bash
# Snapshot current listening services
netpeek baseline save

# Later, check what changed
netpeek baseline check
```

Baseline is saved as JSON to `~/.config/netpeek/baseline.json`. The diff shows new listening services (with process name and bind address) and removed services.

### Live Watch

```bash
# Live connection stream
netpeek watch
```

Streams connection events as they happen. New connections print in green, ended connections in red. Connections to commonly abused ports are flagged with a warning marker.

### Requirements

- **Linux** (reads from `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`)
- **Rust 1.85+** (2024 edition)

## License

[MIT](LICENSE) © 2026 Tammy DiPrima

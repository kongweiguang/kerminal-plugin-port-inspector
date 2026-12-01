//! Linux 平台基于 `/proc/net/{tcp,tcp6,udp,udp6}` 与 `/proc/<pid>` 的原生端口采集与解析。
//! @author kongweiguang

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
};

use crate::model::{PortEntry, Protocol};

/// 进程元信息缓存项。
#[derive(Clone, Debug)]
pub struct ProcMeta {
    pub pid: u32,
    pub name: String,
    pub command: Option<String>,
}

/// 解析 `/proc/net/{tcp,tcp6,udp,udp6}` 文本内容；纯函数便于跨平台单测覆盖。
///
/// @author kongweiguang
pub fn parse_proc_net_table(
    content: &str,
    protocol: Protocol,
    inodes: &HashMap<u64, ProcMeta>,
) -> Vec<PortEntry> {
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_addr, local_port)) = parse_hex_addr_port(cols[1], is_v6(protocol)) else {
            continue;
        };
        let remote = parse_hex_addr_port(cols[2], is_v6(protocol)).and_then(|(ip, port)| {
            if port == 0 && (ip == "0.0.0.0" || ip == "::") {
                None
            } else if ip.contains(':') {
                Some(format!("[{ip}]:{port}"))
            } else {
                Some(format!("{ip}:{port}"))
            }
        });
        let state_code = u8::from_str_radix(cols[3], 16).unwrap_or(0);
        let state = if protocol.is_udp() && state_code == 0x07 {
            "UNCONN"
        } else {
            linux_tcp_state(state_code)
        };
        let is_listening = state == "LISTEN" || (protocol.is_udp() && state == "UNCONN");
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        let meta = inodes.get(&inode);
        let pid = meta.map(|m| m.pid);
        let process_name = meta.map(|m| m.name.clone()).unwrap_or_default();
        let command = meta.and_then(|m| m.command.clone());
        let id = PortEntry::stable_id(
            protocol,
            &local_addr,
            local_port,
            remote.as_deref(),
            pid,
            state,
        );
        entries.push(PortEntry {
            id,
            protocol,
            local_addr,
            local_port,
            remote_addr: remote,
            state: state.to_owned(),
            pid,
            process_name,
            command,
            is_listening,
        });
    }
    entries
}

fn is_v6(protocol: Protocol) -> bool {
    matches!(protocol, Protocol::Tcp6 | Protocol::Udp6)
}

fn parse_hex_addr_port(raw: &str, v6: bool) -> Option<(String, u16)> {
    let (addr_hex, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if !v6 {
        let word = u32::from_str_radix(addr_hex, 16).ok()?;
        Ipv4Addr::from(word.swap_bytes()).to_string()
    } else {
        if addr_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = u32::from_str_radix(&addr_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&chunk.to_ne_bytes());
        }
        Ipv6Addr::from(bytes).to_string()
    };
    Some((ip, port))
}

fn linux_tcp_state(code: u8) -> &'static str {
    match code {
        0x01 => "ESTABLISHED",
        0x02 => "SYN_SENT",
        0x03 => "SYN_RECV",
        0x04 => "FIN_WAIT1",
        0x05 => "FIN_WAIT2",
        0x06 => "TIME_WAIT",
        0x07 => "CLOSE",
        0x08 => "CLOSE_WAIT",
        0x09 => "LAST_ACK",
        0x0A => "LISTEN",
        0x0B => "CLOSING",
        _ => "UNKNOWN",
    }
}

#[cfg(target_os = "linux")]
pub fn collect_local_ports() -> Result<Vec<PortEntry>, String> {
    let inodes = scan_proc_inodes();
    let mut entries = Vec::new();
    let files = [
        ("/proc/net/tcp", Protocol::Tcp),
        ("/proc/net/tcp6", Protocol::Tcp6),
        ("/proc/net/udp", Protocol::Udp),
        ("/proc/net/udp6", Protocol::Udp6),
    ];
    for (path, proto) in files {
        if let Ok(content) = std::fs::read_to_string(path) {
            entries.extend(parse_proc_net_table(&content, proto, &inodes));
        }
    }
    Ok(entries)
}

#[cfg(target_os = "linux")]
fn scan_proc_inodes() -> HashMap<u64, ProcMeta> {
    let mut map = HashMap::new();
    let Ok(proc_dir) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in proc_dir.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let pid_dir = entry.path();
        let Ok(fds) = std::fs::read_dir(pid_dir.join("fd")) else {
            continue;
        };
        let name = std::fs::read_to_string(pid_dir.join("comm"))
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|_| format!("PID {pid}"));
        let command = std::fs::read(pid_dir.join("cmdline"))
            .ok()
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|s| !s.is_empty());
        let meta = ProcMeta { pid, name, command };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && let Some(text) = target.to_str()
                && let Some(rest) = text
                    .strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                && let Ok(inode) = rest.parse::<u64>()
            {
                map.insert(inode, meta.clone());
            }
        }
    }
    map
}

#[cfg(target_os = "linux")]
pub fn terminate_process(pid: u32, locale: crate::l10n::Locale) -> Result<(), String> {
    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .map_err(|e| {
            format!(
                "{}: {e}",
                locale.pick("调用 kill 失败", "Failed to invoke kill")
            )
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(locale
            .pick(
                "结束进程失败（可能权限不足或进程已退出）",
                "Failed to terminate process (permission denied or already exited)",
            )
            .to_owned())
    }
}

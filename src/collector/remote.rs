//! 远端 SSH 端口与进程只读探测脚本与 `ss`/`netstat` 统一解析器。
//! @author kongweiguang

use serde_json::{Value, json};

use crate::model::{PortEntry, Protocol};

/// 单条无副作用 POSIX 探测脚本：优先 `ss`（含进程与全状态），缺失时回退 `netstat`。
pub const REMOTE_PROBE_SCRIPT: &str = "if command -v ss >/dev/null 2>&1; then \
  printf '__KERMINAL_MODE=ss__\\n'; \
  ss -tunapH 2>/dev/null || ss -tulnpH 2>/dev/null || ss -tulnH 2>/dev/null; \
elif command -v netstat >/dev/null 2>&1; then \
  printf '__KERMINAL_MODE=netstat__\\n'; \
  netstat -tunap 2>/dev/null || netstat -tulnp 2>/dev/null || netstat -tuln 2>/dev/null; \
else \
  printf '__KERMINAL_MODE=missing__\\n'; \
fi";

/// 从 `hosts.list` Host API 响应中提取 SSH 主机选项，拼接可选地址与分组名以支持宿主下拉多关键词搜索。
///
/// @author kongweiguang
pub fn ssh_hosts_from_response(response: &Value) -> Vec<(String, String)> {
    let Some(hosts) = response.get("hosts").and_then(Value::as_array) else {
        return Vec::new();
    };
    hosts
        .iter()
        .filter_map(|host| {
            let kind = host.get("kind").and_then(Value::as_str)?;
            if !kind.eq_ignore_ascii_case("ssh") {
                return None;
            }
            let id = host.get("id").and_then(Value::as_str)?.trim();
            if id.is_empty() {
                return None;
            }
            let name = host
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or(id);
            let address = host
                .get("host")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty());
            let username = host
                .get("username")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty());
            let port = host.get("port").and_then(Value::as_u64);
            let group_name = host
                .get("group_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty());

            let mut label = name.to_owned();
            if let Some(addr) = address {
                let mut endpoint = match username {
                    Some(user) => format!("{user}@{addr}"),
                    None => addr.to_owned(),
                };
                if let Some(port) = port.filter(|&p| p > 0 && p != 22) {
                    endpoint.push(':');
                    endpoint.push_str(&port.to_string());
                }
                label.push_str(" · ");
                label.push_str(&endpoint);
            }
            if let Some(group) = group_name {
                label.push_str(" [");
                label.push_str(group);
                label.push(']');
            }
            Some((id.to_owned(), label))
        })
        .collect()
}

/// 构造 `ssh.exec` 请求体；显式限制输出大小与超时防止远端连接卡死。
///
/// @author kongweiguang
pub fn build_ssh_exec_params(host_id: &str) -> Value {
    json!({
        "hostId": host_id,
        "command": REMOTE_PROBE_SCRIPT,
        "timeoutMs": 15000,
        "maxOutputBytes": 131072
    })
}

/// 解析远端探测脚本的标准输出为统一 `PortEntry` 列表。
///
/// @author kongweiguang
pub fn parse_remote_probe_output(stdout: &str) -> Result<Vec<PortEntry>, String> {
    let mut lines = stdout.lines().map(str::trim).filter(|l| !l.is_empty());
    let mode_line = lines.next().unwrap_or_default();
    match mode_line {
        "__KERMINAL_MODE=ss__" => Ok(parse_ss_output(lines)),
        "__KERMINAL_MODE=netstat__" => Ok(parse_netstat_output(lines)),
        "__KERMINAL_MODE=missing__" => Err("远端主机未安装 ss 或 netstat，无法采集端口".to_owned()),
        _ => {
            // 兼容直接传入裸输出进行解析或测试的场景。
            let all: Vec<&str> = stdout
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            Ok(parse_ss_output(all.into_iter()))
        }
    }
}

/// 解析 `ss -tunapH` / `ss -tulnpH` 输出行。
///
/// @author kongweiguang
pub fn parse_ss_output<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<PortEntry> {
    let mut entries = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let netid = cols[0].to_ascii_lowercase();
        let state = normalize_state(cols[1]);
        let local_raw = cols[4];
        let peer_raw = cols.get(5).copied().unwrap_or("");
        let Some((local_addr, local_port)) = split_host_port(local_raw) else {
            continue;
        };
        let is_v6 = local_addr.contains(':');
        let protocol = match (netid.starts_with("udp"), is_v6) {
            (false, false) => Protocol::Tcp,
            (false, true) => Protocol::Tcp6,
            (true, false) => Protocol::Udp,
            (true, true) => Protocol::Udp6,
        };
        let remote_addr = if is_wildcard_peer(peer_raw) {
            None
        } else {
            Some(peer_raw.to_owned())
        };
        let proc_tail = if cols.len() > 6 {
            cols[6..].join(" ")
        } else {
            String::new()
        };
        let (process_name, pid) = parse_ss_users(&proc_tail);
        let is_listening = state == "LISTEN" || (protocol.is_udp() && state == "UNCONN");
        let id = PortEntry::stable_id(
            protocol,
            &local_addr,
            local_port,
            remote_addr.as_deref(),
            pid,
            &state,
        );
        entries.push(PortEntry {
            id,
            protocol,
            local_addr,
            local_port,
            remote_addr,
            state,
            pid,
            process_name,
            command: None,
            is_listening,
        });
    }
    entries
}

/// 解析 `netstat -tunap` / `netstat -tulnp` 输出行。
///
/// @author kongweiguang
pub fn parse_netstat_output<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<PortEntry> {
    let mut entries = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let proto_raw = cols[0].to_ascii_lowercase();
        if !proto_raw.starts_with("tcp") && !proto_raw.starts_with("udp") {
            continue;
        }
        let Some((local_addr, local_port)) = split_host_port(cols[3]) else {
            continue;
        };
        let is_v6 = proto_raw.ends_with('6') || local_addr.contains(':');
        let protocol = match (proto_raw.starts_with("udp"), is_v6) {
            (false, false) => Protocol::Tcp,
            (false, true) => Protocol::Tcp6,
            (true, false) => Protocol::Udp,
            (true, true) => Protocol::Udp6,
        };
        let peer_raw = cols.get(4).copied().unwrap_or("");
        let remote_addr = if is_wildcard_peer(peer_raw) {
            None
        } else {
            Some(peer_raw.to_owned())
        };
        // UDP 行在 netstat 中往往省略 State 列，直接跟 PID/Program。
        let (state, pid_prog) = if protocol.is_udp() {
            let candidate = cols.get(5).copied().unwrap_or("");
            if candidate.contains('/') || candidate == "-" {
                ("UNCONN".to_owned(), candidate)
            } else {
                (
                    normalize_state(candidate),
                    cols.get(6).copied().unwrap_or(""),
                )
            }
        } else {
            (
                normalize_state(cols.get(5).copied().unwrap_or("UNKNOWN")),
                cols.get(6).copied().unwrap_or(""),
            )
        };
        let (pid, process_name) = parse_netstat_pid_program(pid_prog);
        let is_listening = state == "LISTEN" || (protocol.is_udp() && state == "UNCONN");
        let id = PortEntry::stable_id(
            protocol,
            &local_addr,
            local_port,
            remote_addr.as_deref(),
            pid,
            &state,
        );
        entries.push(PortEntry {
            id,
            protocol,
            local_addr,
            local_port,
            remote_addr,
            state,
            pid,
            process_name,
            command: None,
            is_listening,
        });
    }
    entries
}

/// 拆分 `ip:port`、`[ipv6]:port`、`*:port` 及带接口后缀的 `127.0.0.1%lo:8080`。
///
/// @author kongweiguang
pub fn split_host_port(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    let (host_part, port_part) = if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = rest[end + 1..].strip_prefix(':')?;
        (host, port)
    } else {
        let sep = trimmed.rfind(':')?;
        (&trimmed[..sep], &trimmed[sep + 1..])
    };
    let port: u16 = port_part.parse().ok()?;
    let clean_host = host_part.split('%').next().unwrap_or(host_part);
    let normalized_host = if clean_host.is_empty() || clean_host == "*" {
        "0.0.0.0"
    } else {
        clean_host
    };
    Some((normalized_host.to_owned(), port))
}

fn is_wildcard_peer(peer: &str) -> bool {
    matches!(
        peer.trim(),
        "" | "*:*" | "0.0.0.0:*" | "0.0.0.0:0" | "[::]:*" | "::*" | ":::*" | "[::]:0"
    )
}

fn normalize_state(raw: &str) -> String {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ESTAB" | "ESTABLISHED" => "ESTABLISHED".to_owned(),
        "LISTEN" => "LISTEN".to_owned(),
        "UNCONN" | "" => "UNCONN".to_owned(),
        "TIME-WAIT" | "TIME_WAIT" => "TIME_WAIT".to_owned(),
        "CLOSE-WAIT" | "CLOSE_WAIT" => "CLOSE_WAIT".to_owned(),
        "SYN-SENT" | "SYN_SENT" => "SYN_SENT".to_owned(),
        "SYN-RECV" | "SYN_RECV" => "SYN_RECV".to_owned(),
        "FIN-WAIT-1" | "FIN_WAIT1" => "FIN_WAIT1".to_owned(),
        "FIN-WAIT-2" | "FIN_WAIT2" => "FIN_WAIT2".to_owned(),
        other => other.to_owned(),
    }
}

/// 解析 `ss` 的 `users:(("nginx",pid=1234,fd=6))` 字段。
fn parse_ss_users(tail: &str) -> (String, Option<u32>) {
    let name = tail
        .split('"')
        .nth(1)
        .map(str::trim)
        .unwrap_or_default()
        .to_owned();
    let pid = tail.find("pid=").and_then(|idx| {
        let digits: String = tail[idx + 4..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits.parse::<u32>().ok()
    });
    (name, pid)
}

/// 解析 `netstat` 的 `1234/nginx` 字段。
fn parse_netstat_pid_program(raw: &str) -> (Option<u32>, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return (None, String::new());
    }
    let Some((pid_str, prog)) = trimmed.split_once('/') else {
        return (None, trimmed.to_owned());
    };
    let pid = pid_str.trim().parse::<u32>().ok();
    let name = prog.trim().trim_end_matches(':').to_owned();
    (pid, name)
}

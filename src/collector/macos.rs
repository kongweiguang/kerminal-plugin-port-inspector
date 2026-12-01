//! macOS 平台 `lsof -nP -iTCP -iUDP -F pcnPTn` 机器格式解析器与本机采集入口。
//! @author kongweiguang

use crate::{
    collector::remote::split_host_port,
    model::{PortEntry, Protocol},
};

/// 解析 `lsof -nP -iTCP -iUDP -F pcnPTn` 逐行字段输出；纯函数便于跨平台单元测试。
///
/// @author kongweiguang
pub fn parse_lsof_machine_output(output: &str) -> Vec<PortEntry> {
    let mut entries = Vec::new();
    let mut cur_pid: Option<u32> = None;
    let mut cur_cmd = String::new();
    let mut cur_proto: Option<String> = None;
    let mut cur_name: Option<String> = None;
    let mut cur_state: Option<String> = None;

    let flush = |entries: &mut Vec<PortEntry>,
                 pid: Option<u32>,
                 cmd: &str,
                 proto: &mut Option<String>,
                 name: &mut Option<String>,
                 state: &mut Option<String>| {
        let Some(name_raw) = name.take() else {
            *proto = None;
            *state = None;
            return;
        };
        let proto_raw = proto.take().unwrap_or_default().to_ascii_uppercase();
        let state_raw = state.take().unwrap_or_default().to_ascii_uppercase();
        let (local_part, remote_part) = match name_raw.split_once("->") {
            Some((l, r)) => (l, Some(r.to_owned())),
            None => (name_raw.as_str(), None),
        };
        let Some((local_addr, local_port)) = split_host_port(local_part) else {
            return;
        };
        let is_v6 = local_addr.contains(':');
        let protocol = match (proto_raw == "UDP", is_v6) {
            (false, false) => Protocol::Tcp,
            (false, true) => Protocol::Tcp6,
            (true, false) => Protocol::Udp,
            (true, true) => Protocol::Udp6,
        };
        let norm_state = if protocol.is_udp() && state_raw.is_empty() {
            "UNCONN".to_owned()
        } else if state_raw.is_empty() {
            "UNKNOWN".to_owned()
        } else {
            state_raw
        };
        let is_listening = norm_state == "LISTEN" || (protocol.is_udp() && norm_state == "UNCONN");
        let id = PortEntry::stable_id(
            protocol,
            &local_addr,
            local_port,
            remote_part.as_deref(),
            pid,
            &norm_state,
        );
        entries.push(PortEntry {
            id,
            protocol,
            local_addr,
            local_port,
            remote_addr: remote_part,
            state: norm_state,
            pid,
            process_name: cmd.to_owned(),
            command: None,
            is_listening,
        });
    };

    for line in output.lines() {
        let mut chars = line.chars();
        let Some(tag) = chars.next() else {
            continue;
        };
        let val = chars.as_str();
        match tag {
            'p' => {
                flush(
                    &mut entries,
                    cur_pid,
                    &cur_cmd,
                    &mut cur_proto,
                    &mut cur_name,
                    &mut cur_state,
                );
                cur_pid = val.parse::<u32>().ok();
                cur_cmd.clear();
            }
            'c' => {
                cur_cmd = val.to_owned();
            }
            'f' => {
                flush(
                    &mut entries,
                    cur_pid,
                    &cur_cmd,
                    &mut cur_proto,
                    &mut cur_name,
                    &mut cur_state,
                );
            }
            'P' => {
                cur_proto = Some(val.to_owned());
            }
            'n' => {
                cur_name = Some(val.to_owned());
            }
            'T' => {
                if let Some(st) = val.strip_prefix("ST=") {
                    cur_state = Some(st.to_owned());
                }
            }
            _ => {}
        }
    }
    flush(
        &mut entries,
        cur_pid,
        &cur_cmd,
        &mut cur_proto,
        &mut cur_name,
        &mut cur_state,
    );
    entries
}

#[cfg(target_os = "macos")]
pub fn collect_local_ports() -> Result<Vec<PortEntry>, String> {
    let output = std::process::Command::new("lsof")
        .args(["-nP", "-iTCP", "-iUDP", "-F", "pcfnPT"])
        .output()
        .map_err(|e| format!("执行 lsof 失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_lsof_machine_output(&stdout))
}

#[cfg(target_os = "macos")]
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

//! Windows 平台基于 Win32 IP Helper API 的原生端口与进程采集，避免依赖本地语言编码的 `netstat` 文本解析。
//! @author kongweiguang

use std::{
    collections::HashMap,
    ffi::OsString,
    net::{Ipv4Addr, Ipv6Addr},
    os::windows::ffi::OsStringExt,
};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
        HANDLE, NO_ERROR,
    },
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess,
    },
};

use crate::{
    l10n::Locale,
    model::{PortEntry, Protocol},
};

/// 采集本机 IPv4/IPv6 的全部 TCP 与 UDP 端口及归属进程信息。
///
/// @author kongweiguang
pub fn collect_local_ports() -> Result<Vec<PortEntry>, String> {
    let mut proc_cache: HashMap<u32, (String, Option<String>)> = HashMap::new();
    let mut entries = Vec::new();

    collect_tcp4(&mut entries, &mut proc_cache)?;
    collect_tcp6(&mut entries, &mut proc_cache)?;
    collect_udp4(&mut entries, &mut proc_cache)?;
    collect_udp6(&mut entries, &mut proc_cache)?;

    Ok(entries)
}

/// 终止指定本机进程，显式区分权限不足与进程已退出。
///
/// @author kongweiguang
pub fn terminate_process(pid: u32, locale: Locale) -> Result<(), String> {
    // SAFETY: OpenProcess 接收纯标量参数，句柄在函数退出前通过 CloseHandle 释放。
    let handle: HANDLE = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
        return Err(match code {
            ERROR_ACCESS_DENIED => locale
                .pick(
                    "权限不足，无法结束该进程（可能需要管理员权限）",
                    "Access denied when terminating process (elevated privileges may be required)",
                )
                .to_owned(),
            ERROR_INVALID_PARAMETER => locale
                .pick("目标进程已不存在", "Target process no longer exists")
                .to_owned(),
            other => format!(
                "{} (Win32 error {other})",
                locale.pick("无法打开目标进程", "Failed to open target process")
            ),
        });
    }
    // SAFETY: handle 非空且拥有 PROCESS_TERMINATE 权限，结束后立即关闭句柄。
    let ok = unsafe { TerminateProcess(handle, 1) };
    let last_err = if ok == 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        CloseHandle(handle);
    }
    if let Some(err) = last_err {
        return Err(format!(
            "{}: {err}",
            locale.pick("结束进程失败", "Failed to terminate process")
        ));
    }
    Ok(())
}

/// 通过 `QueryFullProcessImageNameW` 查询进程名与可执行路径并缓存，避免同 PID 重复系统调用。
fn resolve_process(
    pid: u32,
    cache: &mut HashMap<u32, (String, Option<String>)>,
) -> (String, Option<String>) {
    if let Some(cached) = cache.get(&pid) {
        return cached.clone();
    }
    let resolved = if pid == 0 {
        ("System Idle Process".to_owned(), None)
    } else if pid == 4 {
        ("System".to_owned(), None)
    } else {
        // 无法读取受保护/高权限系统进程镜像名时留空，由模型层统一展示语义名称，避免出现 "PID 5472 (PID 5472)" 重复。
        query_process_image(pid).unwrap_or_else(|| (String::new(), None))
    };
    cache.insert(pid, resolved.clone());
    resolved
}

fn query_process_image(pid: u32) -> Option<(String, Option<String>)> {
    // SAFETY: 仅申请只读信息查询权限，句柄在返回前必然关闭。
    let handle: HANDLE = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    // SAFETY: buf 有效且 size 表示元素个数上限。
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 || size == 0 {
        return None;
    }
    let full = OsString::from_wide(&buf[..size as usize])
        .to_string_lossy()
        .into_owned();
    let name = std::path::Path::new(&full)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&full)
        .to_owned();
    Some((name, Some(full)))
}

fn fetch_table(mut call: impl FnMut(*mut u8, &mut u32) -> u32) -> Result<Vec<u8>, String> {
    let mut size: u32 = 0;
    // 最多重试 4 次以应对两次调用间活跃连接数短暂增长导致的缓冲区不足。
    for _ in 0..4 {
        let mut buf = vec![0u8; size as usize];
        let ptr = if size == 0 {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr()
        };
        let code = call(ptr, &mut size);
        if code == NO_ERROR {
            buf.truncate(size as usize);
            return Ok(buf);
        }
        if code != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!("Win32 IP Helper 查询失败 (code={code})"));
        }
        // 多预留 4 KiB 降低并发波动重试概率。
        size = size.saturating_add(4096);
    }
    Err("Win32 IP Helper 缓冲区反复变化，请稍后重试".to_owned())
}

fn collect_tcp4(
    out: &mut Vec<PortEntry>,
    cache: &mut HashMap<u32, (String, Option<String>)>,
) -> Result<(), String> {
    let buf = fetch_table(|ptr, size| unsafe {
        GetExtendedTcpTable(
            ptr.cast(),
            size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    })?;
    if buf.len() < std::mem::size_of::<u32>() {
        return Ok(());
    }
    // SAFETY: 首字段为 dwNumEntries，随后紧跟 dwNumEntries 个 MIB_TCPROW_OWNER_PID。
    let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let count = unsafe { std::ptr::read_unaligned(&(*table_ptr).dwNumEntries) } as usize;
    let rows_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    for idx in 0..count {
        let offset = rows_offset.saturating_add(idx.saturating_mul(row_size));
        if offset.saturating_add(row_size) > buf.len() {
            break;
        }
        let row = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<MIB_TCPROW_OWNER_PID>())
        };
        let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr)).to_string();
        let local_port = u16::from_be(row.dwLocalPort as u16);
        let state = tcp_state_name(row.dwState);
        let is_listening = state == "LISTEN";
        let remote_addr = if is_listening {
            None
        } else {
            let rip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
            let rport = u16::from_be(row.dwRemotePort as u16);
            if rip.is_unspecified() && rport == 0 {
                None
            } else {
                Some(format!("{rip}:{rport}"))
            }
        };
        let pid = Some(row.dwOwningPid);
        let (process_name, command) = resolve_process(row.dwOwningPid, cache);
        let id = PortEntry::stable_id(
            Protocol::Tcp,
            &local_ip,
            local_port,
            remote_addr.as_deref(),
            pid,
            state,
        );
        out.push(PortEntry {
            id,
            protocol: Protocol::Tcp,
            local_addr: local_ip,
            local_port,
            remote_addr,
            state: state.to_owned(),
            pid,
            process_name,
            command,
            is_listening,
        });
    }
    Ok(())
}

fn collect_tcp6(
    out: &mut Vec<PortEntry>,
    cache: &mut HashMap<u32, (String, Option<String>)>,
) -> Result<(), String> {
    let buf = fetch_table(|ptr, size| unsafe {
        GetExtendedTcpTable(
            ptr.cast(),
            size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    })?;
    if buf.len() < std::mem::size_of::<u32>() {
        return Ok(());
    }
    let table_ptr = buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
    let count = unsafe { std::ptr::read_unaligned(&(*table_ptr).dwNumEntries) } as usize;
    let rows_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    for idx in 0..count {
        let offset = rows_offset.saturating_add(idx.saturating_mul(row_size));
        if offset.saturating_add(row_size) > buf.len() {
            break;
        }
        let row = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<MIB_TCP6ROW_OWNER_PID>())
        };
        let local_ip = Ipv6Addr::from(row.ucLocalAddr).to_string();
        let local_port = u16::from_be(row.dwLocalPort as u16);
        let state = tcp_state_name(row.dwState);
        let is_listening = state == "LISTEN";
        let remote_addr = if is_listening {
            None
        } else {
            let rip = Ipv6Addr::from(row.ucRemoteAddr);
            let rport = u16::from_be(row.dwRemotePort as u16);
            if rip.is_unspecified() && rport == 0 {
                None
            } else {
                Some(format!("[{rip}]:{rport}"))
            }
        };
        let pid = Some(row.dwOwningPid);
        let (process_name, command) = resolve_process(row.dwOwningPid, cache);
        let id = PortEntry::stable_id(
            Protocol::Tcp6,
            &local_ip,
            local_port,
            remote_addr.as_deref(),
            pid,
            state,
        );
        out.push(PortEntry {
            id,
            protocol: Protocol::Tcp6,
            local_addr: local_ip,
            local_port,
            remote_addr,
            state: state.to_owned(),
            pid,
            process_name,
            command,
            is_listening,
        });
    }
    Ok(())
}

fn collect_udp4(
    out: &mut Vec<PortEntry>,
    cache: &mut HashMap<u32, (String, Option<String>)>,
) -> Result<(), String> {
    let buf = fetch_table(|ptr, size| unsafe {
        GetExtendedUdpTable(ptr.cast(), size, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
    })?;
    if buf.len() < std::mem::size_of::<u32>() {
        return Ok(());
    }
    let table_ptr = buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
    let count = unsafe { std::ptr::read_unaligned(&(*table_ptr).dwNumEntries) } as usize;
    let rows_offset = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
    let row_size = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    for idx in 0..count {
        let offset = rows_offset.saturating_add(idx.saturating_mul(row_size));
        if offset.saturating_add(row_size) > buf.len() {
            break;
        }
        let row = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<MIB_UDPROW_OWNER_PID>())
        };
        let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr)).to_string();
        let local_port = u16::from_be(row.dwLocalPort as u16);
        let state = "UNCONN";
        let pid = Some(row.dwOwningPid);
        let (process_name, command) = resolve_process(row.dwOwningPid, cache);
        let id = PortEntry::stable_id(Protocol::Udp, &local_ip, local_port, None, pid, state);
        out.push(PortEntry {
            id,
            protocol: Protocol::Udp,
            local_addr: local_ip,
            local_port,
            remote_addr: None,
            state: state.to_owned(),
            pid,
            process_name,
            command,
            is_listening: true,
        });
    }
    Ok(())
}

fn collect_udp6(
    out: &mut Vec<PortEntry>,
    cache: &mut HashMap<u32, (String, Option<String>)>,
) -> Result<(), String> {
    let buf = fetch_table(|ptr, size| unsafe {
        GetExtendedUdpTable(ptr.cast(), size, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
    })?;
    if buf.len() < std::mem::size_of::<u32>() {
        return Ok(());
    }
    let table_ptr = buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>();
    let count = unsafe { std::ptr::read_unaligned(&(*table_ptr).dwNumEntries) } as usize;
    let rows_offset = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
    let row_size = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
    for idx in 0..count {
        let offset = rows_offset.saturating_add(idx.saturating_mul(row_size));
        if offset.saturating_add(row_size) > buf.len() {
            break;
        }
        let row = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<MIB_UDP6ROW_OWNER_PID>())
        };
        let local_ip = Ipv6Addr::from(row.ucLocalAddr).to_string();
        let local_port = u16::from_be(row.dwLocalPort as u16);
        let state = "UNCONN";
        let pid = Some(row.dwOwningPid);
        let (process_name, command) = resolve_process(row.dwOwningPid, cache);
        let id = PortEntry::stable_id(Protocol::Udp6, &local_ip, local_port, None, pid, state);
        out.push(PortEntry {
            id,
            protocol: Protocol::Udp6,
            local_addr: local_ip,
            local_port,
            remote_addr: None,
            state: state.to_owned(),
            pid,
            process_name,
            command,
            is_listening: true,
        });
    }
    Ok(())
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RECV",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

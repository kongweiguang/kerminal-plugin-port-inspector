//! 跨平台本机与远端端口/进程采集入口。
//! @author kongweiguang

pub mod remote;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

// 在非目标平台上依然编译纯解析函数供跨平台单元测试覆盖。
#[cfg(not(target_os = "linux"))]
pub mod linux;
#[cfg(not(target_os = "macos"))]
pub mod macos;

use crate::{l10n::Locale, model::PortEntry};

/// 采集当前操作系统的开放端口与占用进程。
///
/// @author kongweiguang
pub fn collect_local_ports() -> Result<Vec<PortEntry>, String> {
    #[cfg(target_os = "windows")]
    {
        windows::collect_local_ports()
    }
    #[cfg(target_os = "linux")]
    {
        linux::collect_local_ports()
    }
    #[cfg(target_os = "macos")]
    {
        macos::collect_local_ports()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Err("当前操作系统暂不支持本机端口采集".to_owned())
    }
}

/// 安全终止本机指定 PID 进程（仅限调用方已完成二次确认与关键 PID 保护校验之后调用）。
///
/// @author kongweiguang
pub fn terminate_local_process(pid: u32, locale: Locale) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        windows::terminate_process(pid, locale)
    }
    #[cfg(target_os = "linux")]
    {
        linux::terminate_process(pid, locale)
    }
    #[cfg(target_os = "macos")]
    {
        macos::terminate_process(pid, locale)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (pid, locale);
        Err("Unsupported operating system".to_owned())
    }
}

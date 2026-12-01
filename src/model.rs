//! 端口与进程排查的核心领域模型、过滤排序与安全保护规则。
//! @author kongweiguang

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::l10n::Locale;

pub const PLUGIN_ID: &str = "kongweiguang.port-inspector";
pub const PLUGIN_VERSION: &str = match option_env!("KERMINAL_PLUGIN_VERSION") {
    Some(version) => version,
    None => "0.1.0",
};
pub const VIEW_ID: &str = "port.inspector.panel";
/// 每页展示 12 条，让端口列表与下方详情操作卡在同一视口内清晰可见，点击条目立即有操作反馈。
pub const PAGE_SIZE: usize = 12;

/// 传输层协议。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl Protocol {
    /// 返回简短协议标签。
    ///
    /// @author kongweiguang
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Tcp6 => "TCP6",
            Self::Udp => "UDP",
            Self::Udp6 => "UDP6",
        }
    }

    /// 是否属于 TCP 家族。
    ///
    /// @author kongweiguang
    pub fn is_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Tcp6)
    }

    /// 是否属于 UDP 家族。
    ///
    /// @author kongweiguang
    pub fn is_udp(self) -> bool {
        matches!(self, Self::Udp | Self::Udp6)
    }
}

/// 协议过滤条件。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ProtocolFilter {
    #[default]
    All,
    Tcp,
    Udp,
}

impl ProtocolFilter {
    /// 从视图或 MCP 参数解析协议过滤项。
    ///
    /// @author kongweiguang
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            _ => Self::All,
        }
    }

    /// 判断协议是否匹配当前过滤项。
    ///
    /// @author kongweiguang
    pub fn matches(self, proto: Protocol) -> bool {
        match self {
            Self::All => true,
            Self::Tcp => proto.is_tcp(),
            Self::Udp => proto.is_udp(),
        }
    }
}

/// 采集来源：本机或 Kerminal 管理的 SSH 主机。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataSource {
    Local,
    Ssh { host_id: String, host_name: String },
}

impl DataSource {
    /// 编码为下拉选项使用的稳定值。
    ///
    /// @author kongweiguang
    pub fn option_value(&self) -> String {
        match self {
            Self::Local => "local".to_owned(),
            Self::Ssh { host_id, .. } => format!("ssh:{host_id}"),
        }
    }

    /// 返回界面展示名称。
    ///
    /// @author kongweiguang
    pub fn badge_label(&self, locale: Locale) -> String {
        match self {
            Self::Local => locale.pick("本机", "Local").to_owned(),
            Self::Ssh { host_name, .. } => format!("SSH · {host_name}"),
        }
    }
}

/// 单条端口与进程记录。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PortEntry {
    pub id: String,
    pub protocol: Protocol,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub state: String,
    pub pid: Option<u32>,
    pub process_name: String,
    pub command: Option<String>,
    pub is_listening: bool,
}

impl PortEntry {
    /// 构造稳定去重行键，避免刷新后选中项漂移。
    ///
    /// @author kongweiguang
    pub fn stable_id(
        protocol: Protocol,
        local_addr: &str,
        local_port: u16,
        remote_addr: Option<&str>,
        pid: Option<u32>,
        state: &str,
    ) -> String {
        let remote = remote_addr.unwrap_or("-");
        let pid_text = pid.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
        format!(
            "{}:{}:{}:{}:{}:{}",
            protocol.label(),
            local_addr,
            local_port,
            remote,
            pid_text,
            state
        )
    }

    /// 格式化可复制的本地监听端点文本。
    ///
    /// @author kongweiguang
    pub fn local_endpoint(&self) -> String {
        if self.local_addr.contains(':') && !self.local_addr.starts_with('[') {
            format!("[{}]:{}", self.local_addr, self.local_port)
        } else {
            format!("{}:{}", self.local_addr, self.local_port)
        }
    }

    /// 按端口升序、监听优先、协议、PID 稳定排序。
    ///
    /// @author kongweiguang
    pub fn sort_key(&self) -> (bool, u16, Protocol, u32, &str) {
        (
            !self.is_listening,
            self.local_port,
            self.protocol,
            self.pid.unwrap_or(u32::MAX),
            self.local_addr.as_str(),
        )
    }

    /// 投影为 `flat-copy-list` 行对象；`group` 仅放短协议标识适配宿主 4.5rem 左列，避免文本截断。
    ///
    /// @author kongweiguang
    pub fn to_list_row(&self, locale: Locale) -> Value {
        let proc_display = if self.process_name.is_empty() {
            if self.pid.is_some() {
                locale
                    .pick("系统 / 受保护进程", "Protected process")
                    .to_owned()
            } else {
                locale.pick("未知进程", "Unknown").to_owned()
            }
        } else {
            self.process_name.clone()
        };
        let pid_suffix = self
            .pid
            .map(|pid| format!(" (PID {pid})"))
            .unwrap_or_default();
        let state_suffix = if self.is_listening {
            String::new()
        } else {
            format!(" · {}", self.state)
        };
        let group = self.protocol.label().to_owned();
        let title = format!(
            ":{}  {}{}{}",
            self.local_port, proc_display, pid_suffix, state_suffix
        );
        let mut hint = format!("{} · {}", self.local_endpoint(), self.state);
        if let Some(cmd) = self.command.as_deref().filter(|c| !c.is_empty()) {
            hint.push_str(" · ");
            hint.push_str(cmd);
        }
        json!({
            "id": self.id,
            "group": group,
            "title": title,
            "hint": hint,
        })
    }
}

/// 过滤参数快照。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PortFilter {
    pub query: String,
    pub protocol: ProtocolFilter,
    pub listen_only: bool,
}

impl PortFilter {
    /// 对快照条目执行内存过滤与稳定排序。
    ///
    /// @author kongweiguang
    pub fn apply<'a>(&self, entries: &'a [PortEntry]) -> Vec<&'a PortEntry> {
        let q = self.query.trim().to_ascii_lowercase();
        let mut matched: Vec<&'a PortEntry> = entries
            .iter()
            .filter(|entry| {
                if !self.protocol.matches(entry.protocol) {
                    return false;
                }
                if self.listen_only && !entry.is_listening {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                let port_str = entry.local_port.to_string();
                let pid_str = entry.pid.map(|p| p.to_string()).unwrap_or_default();
                port_str.contains(&q)
                    || entry.local_addr.to_ascii_lowercase().contains(&q)
                    || entry
                        .remote_addr
                        .as_deref()
                        .is_some_and(|r| r.to_ascii_lowercase().contains(&q))
                    || entry.process_name.to_ascii_lowercase().contains(&q)
                    || entry
                        .command
                        .as_deref()
                        .is_some_and(|c| c.to_ascii_lowercase().contains(&q))
                    || pid_str.contains(&q)
                    || entry.state.to_ascii_lowercase().contains(&q)
                    || entry.protocol.label().to_ascii_lowercase().contains(&q)
            })
            .collect();
        matched.sort_by_key(|entry| entry.sort_key());
        matched
    }
}

/// 校验本机进程是否允许终止：显式保护系统关键 PID（0/1/4）与当前插件自身 PID，防止误杀导致系统或插件崩溃。
///
/// @author kongweiguang
pub fn check_local_kill_allowed(pid: u32, self_pid: u32, locale: Locale) -> Result<(), String> {
    if matches!(pid, 0 | 1 | 4) {
        return Err(locale
            .pick(
                "受保护的系统关键进程，不允许终止",
                "Protected system process cannot be terminated",
            )
            .to_owned());
    }
    if pid == self_pid {
        return Err(locale
            .pick(
                "当前插件自身进程，不允许终止",
                "Cannot terminate the plugin sidecar process itself",
            )
            .to_owned());
    }
    Ok(())
}

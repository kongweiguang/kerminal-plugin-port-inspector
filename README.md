<!-- @author kongweiguang -->

# Kerminal 端口与进程排查插件（Port & Process Inspector）

面向 Kerminal 的纯 GPUI 原生外部插件（`kongweiguang.port-inspector`），用于快速排查本机及远端 SSH 主机的开放端口、监听状态与占用进程。

## 核心能力

- **本机原生采集**：Windows 使用 Win32 IP Helper API，Linux 直接读取 `/proc/net` 与 `/proc/<pid>`，macOS 解析 `lsof -F` 机器格式，无本地语言编码乱码问题。
- **远端 SSH 排查**：复用 Kerminal Host API（`hosts.list` + `ssh.exec`）只读探测远端 `ss`/`netstat`，无需在服务器安装任何 Agent。
- **实时过滤与详情**：支持按端口号、进程名、PID、地址实时内存过滤，一键复制监听地址或远端 `kill` 命令。
- **安全二次确认终止**：仅本机模式支持两步确认结束进程，显式保护系统关键 PID（`0`/`1`/`4`）及当前插件自身进程，结束后自动回读验证。
- **MCP 工具桥接**：向内置与外部 AI Agent 暴露只读工具 `plugin.kongweiguang.port-inspector.list_ports` 与 `inspect_port`。

## 开发与打包

```powershell
cargo test
kerminal-plugin build
kerminal-plugin check
kerminal-plugin package
```

## 开源协议

GPL-3.0-or-later，详见 [LICENSE](LICENSE)。

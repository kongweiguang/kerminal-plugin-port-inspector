//! 端口与进程排查插件的视图状态机、Host API 联动与 MCP 工具实现。
//! @author kongweiguang

use std::{collections::HashMap, sync::Arc};

use kerminal_plugin_sdk::{Context, Error, Result};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::{
    collector::{
        collect_local_ports,
        remote::{build_ssh_exec_params, parse_remote_probe_output, ssh_hosts_from_response},
        terminate_local_process,
    },
    l10n::Locale,
    model::{
        DataSource, PAGE_SIZE, PortEntry, PortFilter, ProtocolFilter, VIEW_ID,
        check_local_kill_allowed,
    },
};

const ERR_INSTANCE_INVALID: i32 = -32004;
const ERR_CANCELLED: i32 = -32002;
const ERR_BUSINESS: i32 = -32100;

/// 单个面板实例的独立状态，确保多窗口/重开场景互不串台。
struct InstanceState {
    source: DataSource,
    ssh_hosts: Vec<(String, String)>,
    filter: PortFilter,
    entries: Vec<PortEntry>,
    selected_id: Option<String>,
    copied_id: Option<String>,
    confirm_kill_pid: Option<u32>,
    page: usize,
    error: Option<String>,
    notice: Option<String>,
    generation: u64,
}

impl InstanceState {
    fn new() -> Self {
        Self {
            source: DataSource::Local,
            ssh_hosts: Vec::new(),
            filter: PortFilter {
                query: String::new(),
                protocol: ProtocolFilter::All,
                listen_only: true,
            },
            entries: Vec::new(),
            selected_id: None,
            copied_id: None,
            confirm_kill_pid: None,
            page: 0,
            error: None,
            notice: None,
            generation: 0,
        }
    }

    fn source_options(&self, locale: Locale) -> Vec<Value> {
        let mut options = vec![json!({
            "label": locale.pick("本机 (Local)", "Local machine"),
            "value": "local"
        })];
        for (id, name) in &self.ssh_hosts {
            options.push(json!({
                "label": format!("SSH · {name}"),
                "value": format!("ssh:{id}")
            }));
        }
        options
    }

    fn parse_source_value(&self, raw: &str) -> DataSource {
        let trimmed = raw.trim();
        if let Some(host_id) = trimmed.strip_prefix("ssh:")
            && !host_id.is_empty()
        {
            let host_name = self
                .ssh_hosts
                .iter()
                .find(|(id, _)| id == host_id)
                .map(|(_, name)| name.clone())
                .unwrap_or_else(|| host_id.to_owned());
            return DataSource::Ssh {
                host_id: host_id.to_owned(),
                host_name,
            };
        }
        DataSource::Local
    }

    /// 投影完整视图数据；保持字段结构稳定，避免空态或刷新时布局跳动。
    ///
    /// @author kongweiguang
    fn project(&mut self, locale: Locale) -> Value {
        let filtered = self.filter.apply(&self.entries);
        let total_filtered = filtered.len();
        let total_all = self.entries.len();
        let total_pages = total_filtered.div_ceil(PAGE_SIZE).max(1);
        if self.page >= total_pages {
            self.page = total_pages.saturating_sub(1);
        }
        let start = self.page * PAGE_SIZE;
        let end = (start + PAGE_SIZE).min(total_filtered);
        let rows: Vec<Value> = filtered[start..end]
            .iter()
            .map(|entry| entry.to_list_row(locale))
            .collect();

        // 若选中条目已不在当前全量快照中，清理选中与二次确认状态。
        let selected = self
            .selected_id
            .as_deref()
            .and_then(|id| self.entries.iter().find(|e| e.id == id))
            .cloned();
        if selected.is_none() {
            self.selected_id = None;
            self.confirm_kill_pid = None;
        }

        let summary = if total_filtered == total_all {
            match locale {
                Locale::ZhCn => format!(
                    "共 {total_filtered} 条端口记录（{}）",
                    self.source.badge_label(locale)
                ),
                Locale::En => format!(
                    "{total_filtered} port entries ({})",
                    self.source.badge_label(locale)
                ),
            }
        } else {
            match locale {
                Locale::ZhCn => format!(
                    "匹配 {total_filtered} / 共 {total_all} 条（{}）",
                    self.source.badge_label(locale)
                ),
                Locale::En => format!(
                    "{total_filtered} matching / {total_all} total ({})",
                    self.source.badge_label(locale)
                ),
            }
        };

        let is_empty = rows.is_empty();
        let empty_text = if total_all == 0 {
            locale
                .pick("未发现开放端口或暂无权限读取", "No open ports found")
                .to_owned()
        } else {
            locale
                .pick(
                    "没有符合当前筛选条件的端口",
                    "No ports match the current filter",
                )
                .to_owned()
        };

        let (
            has_selection,
            sel_proto,
            sel_state,
            sel_source,
            sel_local,
            sel_remote,
            has_sel_remote,
            sel_process,
            sel_pid,
            has_sel_pid,
            sel_cmd,
            has_sel_cmd,
            can_request_kill,
            can_copy_remote_kill,
            can_copy_remote_probe,
            kill_blocked_reason,
            confirm_kill,
            confirm_kill_text,
        ) = if let Some(entry) = selected {
            let pid_str = entry.pid.map(|p| p.to_string()).unwrap_or_default();
            let proc_name = if entry.process_name.is_empty() {
                locale.pick("未知进程", "Unknown process").to_owned()
            } else {
                entry.process_name.clone()
            };
            let remote = entry.remote_addr.clone().unwrap_or_default();
            let cmd = entry.command.clone().unwrap_or_default();
            let mut can_req = false;
            let mut can_copy_remote = false;
            let mut can_copy_probe = false;
            let mut blocked = String::new();
            let mut confirming = false;
            let mut confirm_text = String::new();

            match (&self.source, entry.pid) {
                (DataSource::Local, Some(pid)) => {
                    match check_local_kill_allowed(pid, std::process::id(), locale) {
                        Ok(()) => {
                            if self.confirm_kill_pid == Some(pid) {
                                confirming = true;
                                confirm_text = match locale {
                                    Locale::ZhCn => format!(
                                        "确认强制结束本机进程「{proc_name}」(PID {pid})？未保存的工作可能丢失。"
                                    ),
                                    Locale::En => format!(
                                        "Terminate local process \"{proc_name}\" (PID {pid})? Unsaved work may be lost."
                                    ),
                                };
                            } else {
                                can_req = true;
                            }
                        }
                        Err(reason) => {
                            blocked = reason;
                        }
                    }
                }
                (DataSource::Local, None) => {
                    blocked = locale
                        .pick("未能解析归属 PID，无法结束进程", "Process PID unavailable")
                        .to_owned();
                }
                (DataSource::Ssh { .. }, Some(_)) => {
                    can_copy_remote = true;
                }
                (DataSource::Ssh { .. }, None) => {
                    can_copy_probe = true;
                    blocked = locale
                        .pick(
                            "远端未返回 PID（普通用户通常需 sudo 才能看到其他用户进程）",
                            "Remote PID unavailable (sudo is usually needed for other users' processes)",
                        )
                        .to_owned();
                }
            }

            (
                true,
                entry.protocol.label().to_owned(),
                entry.state.clone(),
                self.source.badge_label(locale),
                entry.local_endpoint(),
                remote.clone(),
                !remote.is_empty(),
                proc_name,
                pid_str.clone(),
                !pid_str.is_empty(),
                cmd.clone(),
                !cmd.is_empty(),
                can_req,
                can_copy_remote,
                can_copy_probe,
                blocked,
                confirming,
                confirm_text,
            )
        } else {
            (
                false,
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                false,
                String::new(),
                String::new(),
                false,
                String::new(),
                false,
                false,
                false,
                false,
                String::new(),
                false,
                String::new(),
            )
        };

        let error_value = match self.error.as_deref().filter(|s| !s.is_empty()) {
            Some(msg) => Value::String(msg.to_owned()),
            None => Value::Null,
        };
        let has_error = !error_value.is_null();
        let notice_text = self.notice.clone().unwrap_or_default();
        let has_pagination = total_pages > 1;
        let page_label = match locale {
            Locale::ZhCn => format!("第 {} / {} 页", self.page + 1, total_pages),
            Locale::En => format!("Page {} / {}", self.page + 1, total_pages),
        };

        json!({
            "source": self.source.option_value(),
            "sourceOptions": self.source_options(locale),
            "query": self.filter.query,
            "hasQuery": !self.filter.query.trim().is_empty(),
            "protocol": match self.filter.protocol {
                ProtocolFilter::All => "all",
                ProtocolFilter::Tcp => "tcp",
                ProtocolFilter::Udp => "udp",
            },
            "stateScope": if self.filter.listen_only { "listen" } else { "all" },
            "loading": false,
            "error": error_value,
            "hasError": has_error,
            "notice": notice_text,
            "hasNotice": !notice_text.is_empty(),
            "summary": summary,
            "rows": rows,
            "isEmpty": is_empty,
            "emptyText": empty_text,
            "selectedId": self.selected_id.clone().unwrap_or_default(),
            "copiedId": self.copied_id.clone().unwrap_or_default(),
            "hasSelection": has_selection,
            "selectedProtoBadge": sel_proto,
            "selectedStateBadge": sel_state,
            "selectedSourceBadge": sel_source,
            "selectedLocal": sel_local,
            "selectedRemote": sel_remote,
            "hasSelectedRemote": has_sel_remote,
            "selectedProcess": sel_process,
            "selectedPid": sel_pid,
            "hasSelectedPid": has_sel_pid,
            "selectedCommand": sel_cmd,
            "hasSelectedCommand": has_sel_cmd,
            "canRequestKill": can_request_kill,
            "canCopyRemoteKill": can_copy_remote_kill,
            "canCopyRemoteProbe": can_copy_remote_probe,
            "hasKillBlockedReason": !kill_blocked_reason.is_empty(),
            "killBlockedReason": kill_blocked_reason,
            "confirmKill": confirm_kill,
            "confirmKillText": confirm_kill_text,
            "killing": false,
            "hasPagination": has_pagination,
            "canPrevPage": self.page > 0,
            "canNextPage": self.page + 1 < total_pages,
            "pageLabel": page_label
        })
    }
}

/// 插件核心服务，管理全部视图实例与 MCP 工具请求。
pub struct PortInspectorService {
    locale: Locale,
    instances: Mutex<HashMap<String, InstanceState>>,
}

impl Default for PortInspectorService {
    fn default() -> Self {
        Self::new()
    }
}

impl PortInspectorService {
    /// 创建带系统区域检测的新服务实例。
    ///
    /// @author kongweiguang
    pub fn new() -> Self {
        Self {
            locale: Locale::detect(),
            instances: Mutex::new(HashMap::new()),
        }
    }

    /// 优雅关闭时释放全部实例状态。
    ///
    /// @author kongweiguang
    pub async fn shutdown(&self) {
        self.instances.lock().await.clear();
    }

    /// `view.open`：登记实例、拉取 SSH 主机列表并执行首次本机端口采集。
    ///
    /// @author kongweiguang
    pub async fn view_open(
        self: &Arc<Self>,
        context: &Context,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let instance = require_instance(&params)?;
        let view = params
            .get("view")
            .and_then(Value::as_str)
            .unwrap_or(VIEW_ID);
        if view != VIEW_ID {
            return Err(Error::new(-32602, "unknown view"));
        }
        if cancel.is_cancelled() {
            return Err(Error::new(ERR_CANCELLED, "cancelled"));
        }

        let ssh_hosts = fetch_ssh_hosts(context, cancel.clone()).await;
        let local_result = tokio::task::spawn_blocking(collect_local_ports)
            .await
            .map_err(|_| Error::new(ERR_BUSINESS, "collector task panicked"))?;

        if cancel.is_cancelled() {
            return Err(Error::new(ERR_CANCELLED, "cancelled"));
        }

        let mut state = InstanceState::new();
        state.ssh_hosts = ssh_hosts;
        match local_result {
            Ok(entries) => state.entries = entries,
            Err(err) => state.error = Some(err),
        }
        let data = state.project(self.locale);
        self.instances.lock().await.insert(instance, state);
        Ok(json!({ "data": data }))
    }

    /// `view.action`：响应筛选、切源、刷新、行选择/复制以及两步确认终止进程。
    ///
    /// @author kongweiguang
    pub async fn view_action(
        self: &Arc<Self>,
        context: &Context,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let instance = require_instance(&params)?;
        let action = params
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::new(-32602, "missing action"))?;
        let item_key = params
            .get("item_key")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let form = params.get("data").cloned().unwrap_or(Value::Null);

        let mut guard = self.instances.lock().await;
        let state = guard
            .get_mut(&instance)
            .ok_or_else(|| Error::new(ERR_INSTANCE_INVALID, "unknown view instance"))?;

        // 同步前端控件当前值，避免用户刚输入的筛选词在动作回执中被覆盖。
        sync_form_inputs(state, &form);
        state.notice = None;
        state.copied_id = None;

        match action {
            "filter_changed" => {
                state.page = 0;
                state.error = None;
                let patch = state.project(self.locale);
                Ok(json!({ "patch": patch }))
            }
            "clear_query" => {
                state.filter.query.clear();
                state.page = 0;
                state.error = None;
                let patch = state.project(self.locale);
                Ok(json!({ "patch": patch }))
            }
            "prev_page" => {
                state.page = state.page.saturating_sub(1);
                let patch = state.project(self.locale);
                Ok(json!({ "patch": patch }))
            }
            "next_page" => {
                state.page = state.page.saturating_add(1);
                let patch = state.project(self.locale);
                Ok(json!({ "patch": patch }))
            }
            "select_row" => {
                state.selected_id = item_key;
                state.confirm_kill_pid = None;
                let patch = state.project(self.locale);
                Ok(json!({ "patch": patch }))
            }
            "clear_selection" => {
                state.selected_id = None;
                state.confirm_kill_pid = None;
                let patch = state.project(self.locale);
                Ok(json!({ "patch": patch }))
            }
            "request_kill" => {
                if let Some(pid) = state
                    .selected_id
                    .as_deref()
                    .and_then(|id| state.entries.iter().find(|e| e.id == id))
                    .and_then(|e| e.pid)
                {
                    match check_local_kill_allowed(pid, std::process::id(), self.locale) {
                        Ok(()) => {
                            state.confirm_kill_pid = Some(pid);
                            state.error = None;
                        }
                        Err(msg) => {
                            state.confirm_kill_pid = None;
                            state.error = Some(msg);
                        }
                    }
                }
                let patch = state.project(self.locale);
                Ok(json!({ "patch": patch }))
            }
            "cancel_kill" => {
                state.confirm_kill_pid = None;
                let patch = state.project(self.locale);
                Ok(json!({ "patch": patch }))
            }
            "copy_row" => {
                let copy_target = item_key.as_deref().and_then(|id| {
                    state
                        .entries
                        .iter()
                        .find(|e| e.id == id)
                        .map(|e| (id.to_owned(), e.local_endpoint()))
                });
                drop(guard);
                if let Some((id, text)) = copy_target {
                    write_clipboard(context, &text, cancel).await?;
                    let mut guard = self.instances.lock().await;
                    if let Some(state) = guard.get_mut(&instance) {
                        state.copied_id = Some(id);
                        state.notice = Some(match self.locale {
                            Locale::ZhCn => format!("已复制 {text}"),
                            Locale::En => format!("Copied {text}"),
                        });
                        let patch = state.project(self.locale);
                        return Ok(json!({ "patch": patch }));
                    }
                }
                Ok(json!({}))
            }
            "copy_remote_kill" => {
                let pid = state
                    .selected_id
                    .as_deref()
                    .and_then(|id| state.entries.iter().find(|e| e.id == id))
                    .and_then(|e| e.pid);
                drop(guard);
                if let Some(pid) = pid {
                    let cmd = format!("kill -TERM {pid}");
                    write_clipboard(context, &cmd, cancel).await?;
                    let mut guard = self.instances.lock().await;
                    if let Some(state) = guard.get_mut(&instance) {
                        state.notice = Some(match self.locale {
                            Locale::ZhCn => format!("已复制远端命令：{cmd}"),
                            Locale::En => format!("Copied remote command: {cmd}"),
                        });
                        let patch = state.project(self.locale);
                        return Ok(json!({ "patch": patch }));
                    }
                }
                Ok(json!({}))
            }
            "copy_remote_probe" => {
                let port = state
                    .selected_id
                    .as_deref()
                    .and_then(|id| state.entries.iter().find(|e| e.id == id))
                    .map(|e| e.local_port);
                drop(guard);
                if let Some(port) = port {
                    let cmd = format!("sudo ss -tulnp | grep :{port}");
                    write_clipboard(context, &cmd, cancel).await?;
                    let mut guard = self.instances.lock().await;
                    if let Some(state) = guard.get_mut(&instance) {
                        state.notice = Some(match self.locale {
                            Locale::ZhCn => format!("已复制远端排查命令：{cmd}"),
                            Locale::En => format!("Copied remote probe command: {cmd}"),
                        });
                        let patch = state.project(self.locale);
                        return Ok(json!({ "patch": patch }));
                    }
                }
                Ok(json!({}))
            }
            "change_source" | "refresh" => {
                if let Some(src_val) = form.get("source").and_then(Value::as_str) {
                    let next = state.parse_source_value(src_val);
                    if next != state.source {
                        state.source = next;
                        state.selected_id = None;
                        state.confirm_kill_pid = None;
                        state.page = 0;
                    }
                }
                state.generation = state.generation.wrapping_add(1);
                let expected_gen = state.generation;
                let source = state.source.clone();
                drop(guard);

                let ssh_hosts = fetch_ssh_hosts(context, cancel.clone()).await;
                let fetched = collect_for_source(&source, context, cancel.clone()).await;
                if cancel.is_cancelled() {
                    return Err(Error::new(ERR_CANCELLED, "cancelled"));
                }

                let mut guard = self.instances.lock().await;
                let state = guard
                    .get_mut(&instance)
                    .ok_or_else(|| Error::new(ERR_INSTANCE_INVALID, "unknown view instance"))?;
                if state.generation != expected_gen {
                    return Ok(json!({}));
                }
                state.ssh_hosts = ssh_hosts;
                match fetched {
                    Ok(entries) => {
                        state.entries = entries;
                        state.error = None;
                    }
                    Err(err) => {
                        state.error = Some(err);
                    }
                }
                let patch = state.project(self.locale);
                Ok(json!({ "patch": patch }))
            }
            "confirm_kill" => {
                if state.source != DataSource::Local {
                    state.confirm_kill_pid = None;
                    state.error = Some(
                        self.locale
                            .pick(
                                "仅支持终止本机进程",
                                "Only local process termination is supported",
                            )
                            .to_owned(),
                    );
                    let patch = state.project(self.locale);
                    return Ok(json!({ "patch": patch }));
                }
                let Some(pid) = state.confirm_kill_pid else {
                    let patch = state.project(self.locale);
                    return Ok(json!({ "patch": patch }));
                };
                if let Err(msg) = check_local_kill_allowed(pid, std::process::id(), self.locale) {
                    state.confirm_kill_pid = None;
                    state.error = Some(msg);
                    let patch = state.project(self.locale);
                    return Ok(json!({ "patch": patch }));
                }
                state.generation = state.generation.wrapping_add(1);
                let expected_gen = state.generation;
                let locale = self.locale;
                drop(guard);

                let kill_result =
                    tokio::task::spawn_blocking(move || terminate_local_process(pid, locale))
                        .await
                        .map_err(|_| Error::new(ERR_BUSINESS, "terminate task panicked"))?;
                // 给操作系统短暂回收时间，再重新采集回读验证进程状态。
                if kill_result.is_ok() {
                    tokio::time::sleep(std::time::Duration::from_millis(180)).await;
                }
                let refreshed = tokio::task::spawn_blocking(collect_local_ports)
                    .await
                    .map_err(|_| Error::new(ERR_BUSINESS, "collector task panicked"))?;

                let mut guard = self.instances.lock().await;
                let state = guard
                    .get_mut(&instance)
                    .ok_or_else(|| Error::new(ERR_INSTANCE_INVALID, "unknown view instance"))?;
                if state.generation != expected_gen {
                    return Ok(json!({}));
                }
                state.confirm_kill_pid = None;
                match (kill_result, refreshed) {
                    (Ok(()), Ok(entries)) => {
                        let still_present = entries.iter().any(|e| e.pid == Some(pid));
                        state.entries = entries;
                        if still_present {
                            state.notice = Some(match self.locale {
                                Locale::ZhCn => {
                                    format!("已向 PID {pid} 发送结束信号，进程可能仍在退出中")
                                }
                                Locale::En => format!(
                                    "Termination sent to PID {pid}; process may still be exiting"
                                ),
                            });
                        } else {
                            state.selected_id = None;
                            state.notice = Some(match self.locale {
                                Locale::ZhCn => format!("已结束进程 PID {pid} 并刷新列表"),
                                Locale::En => format!("Terminated PID {pid} and refreshed list"),
                            });
                        }
                        state.error = None;
                    }
                    (Err(err), Ok(entries)) => {
                        state.entries = entries;
                        state.error = Some(err);
                    }
                    (Ok(()), Err(err)) => {
                        state.error = Some(err);
                    }
                    (Err(kill_err), Err(_)) => {
                        state.error = Some(kill_err);
                    }
                }
                let patch = state.project(self.locale);
                Ok(json!({ "patch": patch }))
            }
            _ => Err(Error::new(-32602, format!("unknown action: {action}"))),
        }
    }

    /// `view.snapshot`：侧栏工具无持久化需求，返回基本筛选快照。
    ///
    /// @author kongweiguang
    pub async fn view_snapshot(&self, params: Value) -> Result<Value> {
        let instance = require_instance(&params)?;
        let guard = self.instances.lock().await;
        let state = guard
            .get(&instance)
            .ok_or_else(|| Error::new(ERR_INSTANCE_INVALID, "unknown view instance"))?;
        Ok(json!({
            "state_version": 1,
            "state": {
                "source": state.source.option_value(),
                "listenOnly": state.filter.listen_only,
            }
        }))
    }

    /// `view.close`：释放指定实例状态。
    ///
    /// @author kongweiguang
    pub async fn view_close(&self, params: Value) -> Result<Value> {
        let instance = require_instance(&params)?;
        let removed = self.instances.lock().await.remove(&instance);
        if removed.is_none() {
            return Err(Error::new(ERR_INSTANCE_INVALID, "unknown view instance"));
        }
        Ok(json!({}))
    }

    /// `mcp.call`：面向外部与内置 AI Agent 暴露只读端口排查工具。
    ///
    /// @author kongweiguang
    pub async fn mcp_call(
        &self,
        context: &Context,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let tool = params
            .get("tool")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::new(-32602, "missing tool name"))?;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        match tool {
            "list_ports" => self.mcp_list_ports(context, &args, cancel).await,
            "inspect_port" => self.mcp_inspect_port(context, &args, cancel).await,
            _ => Err(Error::new(-32601, format!("unknown mcp tool: {tool}"))),
        }
    }

    async fn mcp_list_ports(
        &self,
        context: &Context,
        args: &Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let source = parse_mcp_source(args)?;
        let protocol = ProtocolFilter::parse(
            args.get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("all"),
        );
        let listen_only = args
            .get("listen_only")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| (n as usize).clamp(1, 500))
            .unwrap_or(100);

        match collect_for_source(&source, context, cancel).await {
            Ok(entries) => {
                let filter = PortFilter {
                    query,
                    protocol,
                    listen_only,
                };
                let matched = filter.apply(&entries);
                let total_matched = matched.len();
                let items: Vec<PortEntry> = matched.into_iter().take(limit).cloned().collect();
                let summary = format!(
                    "Found {total_matched} matching port(s) on {} (returned {}).",
                    source.badge_label(Locale::En),
                    items.len()
                );
                Ok(json!({
                    "content": [{ "type": "text", "text": summary }],
                    "structured_content": {
                        "source": source.option_value(),
                        "total": entries.len(),
                        "matched": total_matched,
                        "returned": items.len(),
                        "ports": items,
                    },
                    "is_error": false
                }))
            }
            Err(err) => Ok(json!({
                "content": [{ "type": "text", "text": err }],
                "structured_content": { "error": err },
                "is_error": true
            })),
        }
    }

    async fn mcp_inspect_port(
        &self,
        context: &Context,
        args: &Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let port = args
            .get("port")
            .and_then(Value::as_u64)
            .filter(|&p| (1..=65535).contains(&p))
            .ok_or_else(|| Error::new(-32602, "port must be an integer between 1 and 65535"))?
            as u16;
        let protocol = ProtocolFilter::parse(
            args.get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("all"),
        );
        let source = parse_mcp_source(args)?;

        match collect_for_source(&source, context, cancel).await {
            Ok(entries) => {
                let mut matched: Vec<PortEntry> = entries
                    .into_iter()
                    .filter(|e| e.local_port == port && protocol.matches(e.protocol))
                    .collect();
                matched.sort_by_key(|e| (e.protocol, e.pid.unwrap_or(u32::MAX)));
                let occupied = !matched.is_empty();
                let summary = if occupied {
                    format!(
                        "Port {port} on {} is occupied by {} socket(s).",
                        source.badge_label(Locale::En),
                        matched.len()
                    )
                } else {
                    format!(
                        "Port {port} on {} is currently free.",
                        source.badge_label(Locale::En)
                    )
                };
                Ok(json!({
                    "content": [{ "type": "text", "text": summary }],
                    "structured_content": {
                        "source": source.option_value(),
                        "port": port,
                        "occupied": occupied,
                        "sockets": matched,
                    },
                    "is_error": false
                }))
            }
            Err(err) => Ok(json!({
                "content": [{ "type": "text", "text": err }],
                "structured_content": { "error": err },
                "is_error": true
            })),
        }
    }
}

fn require_instance(params: &Value) -> Result<String> {
    params
        .get("instance")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| Error::new(-32602, "missing instance"))
}

fn sync_form_inputs(state: &mut InstanceState, form: &Value) {
    if let Some(q) = form.get("query").and_then(Value::as_str) {
        state.filter.query = q.to_owned();
    }
    if let Some(proto) = form.get("protocol").and_then(Value::as_str) {
        state.filter.protocol = ProtocolFilter::parse(proto);
    }
    if let Some(scope) = form.get("stateScope").and_then(Value::as_str) {
        state.filter.listen_only = scope != "all";
    }
}

fn parse_mcp_source(args: &Value) -> Result<DataSource> {
    let source = args
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("local");
    match source {
        "local" => Ok(DataSource::Local),
        "ssh" => {
            let host_id = args
                .get("host_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Error::new(-32602, "host_id is required when source is ssh"))?;
            Ok(DataSource::Ssh {
                host_id: host_id.to_owned(),
                host_name: host_id.to_owned(),
            })
        }
        other => Err(Error::new(-32602, format!("invalid source: {other}"))),
    }
}

async fn fetch_ssh_hosts(context: &Context, cancel: CancellationToken) -> Vec<(String, String)> {
    match context.request("hosts.list", json!({}), cancel).await {
        Ok(resp) => ssh_hosts_from_response(&resp),
        Err(_) => Vec::new(),
    }
}

async fn write_clipboard(context: &Context, text: &str, cancel: CancellationToken) -> Result<()> {
    context
        .request("clipboard.write", json!({ "text": text }), cancel)
        .await
        .map(|_| ())
}

async fn collect_for_source(
    source: &DataSource,
    context: &Context,
    cancel: CancellationToken,
) -> std::result::Result<Vec<PortEntry>, String> {
    match source {
        DataSource::Local => tokio::task::spawn_blocking(collect_local_ports)
            .await
            .map_err(|_| "本机端口采集任务异常中断".to_owned())?,
        DataSource::Ssh { host_id, .. } => {
            let params = build_ssh_exec_params(host_id);
            let resp = context
                .request("ssh.exec", params, cancel)
                .await
                .map_err(|e| format!("远端 SSH 执行失败：{}", e.message))?;
            let success = resp
                .get("success")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !success {
                let stderr = resp
                    .get("stderr")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim();
                return Err(if stderr.is_empty() {
                    "远端端口采集命令返回非零退出码".to_owned()
                } else {
                    format!("远端端口采集失败：{stderr}")
                });
            }
            let stdout = resp
                .get("stdout")
                .and_then(Value::as_str)
                .unwrap_or_default();
            parse_remote_probe_output(stdout)
        }
    }
}

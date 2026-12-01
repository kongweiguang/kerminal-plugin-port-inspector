//! 端口与进程排查插件的单元、跨平台解析、本机回环采集与 JSON-RPC / MCP 协议契约测试。
//! @author kongweiguang

use std::{collections::HashMap, net::TcpListener, sync::Arc};

use kerminal_plugin_port_inspector::{
    collector::{
        collect_local_ports,
        linux::{ProcMeta, parse_proc_net_table},
        macos::parse_lsof_machine_output,
        remote::{parse_remote_probe_output, split_host_port, ssh_hosts_from_response},
    },
    l10n::Locale,
    model::{
        PLUGIN_ID, PLUGIN_VERSION, PortEntry, PortFilter, Protocol, ProtocolFilter, VIEW_ID,
        check_local_kill_allowed,
    },
    serve,
    service::PortInspectorService,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[test]
fn parses_ss_and_netstat_remote_outputs() {
    let ss_sample = "\
__KERMINAL_MODE=ss__
tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=1024,fd=6))
tcp ESTAB 0 0 10.0.0.2:22 10.0.0.9:51234 users:((\"sshd\",pid=888,fd=3))
udp UNCONN 0 0 [::]:5353 [::]:* users:((\"avahi-daemon\",pid=412,fd=12))
";
    let entries = parse_remote_probe_output(ss_sample).expect("ss output should parse");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].local_port, 80);
    assert_eq!(entries[0].process_name, "nginx");
    assert_eq!(entries[0].pid, Some(1024));
    assert!(entries[0].is_listening);
    assert_eq!(entries[1].state, "ESTABLISHED");
    assert!(!entries[1].is_listening);
    assert_eq!(entries[2].protocol, Protocol::Udp6);
    assert!(entries[2].is_listening);

    let netstat_sample = "\
__KERMINAL_MODE=netstat__
Active Internet connections (servers and established)
Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name
tcp 0 0 127.0.0.1:5432 0.0.0.0:* LISTEN 2048/postgres
udp 0 0 0.0.0.0:68 0.0.0.0:* 512/dhclient
";
    let netstat_entries =
        parse_remote_probe_output(netstat_sample).expect("netstat output should parse");
    assert_eq!(netstat_entries.len(), 2);
    assert_eq!(netstat_entries[0].local_port, 5432);
    assert_eq!(netstat_entries[0].pid, Some(2048));
    assert_eq!(netstat_entries[0].process_name, "postgres");
    assert_eq!(netstat_entries[1].protocol, Protocol::Udp);
    assert_eq!(netstat_entries[1].pid, Some(512));
}

#[test]
fn parses_linux_proc_net_and_macos_lsof_outputs() {
    let proc_tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 998877 1 00000000
";
    let mut inodes = HashMap::new();
    inodes.insert(
        998877,
        ProcMeta {
            pid: 4321,
            name: "python3".into(),
            command: Some("python3 -m http.server 8080".into()),
        },
    );
    let linux_entries = parse_proc_net_table(proc_tcp, Protocol::Tcp, &inodes);
    assert_eq!(linux_entries.len(), 1);
    assert_eq!(linux_entries[0].local_addr, "127.0.0.1");
    assert_eq!(linux_entries[0].local_port, 8080);
    assert_eq!(linux_entries[0].state, "LISTEN");
    assert_eq!(linux_entries[0].pid, Some(4321));
    assert_eq!(linux_entries[0].process_name, "python3");

    let lsof_out = "p777\ncnode\nf12\nPTCP\nn127.0.0.1:3000\nTST=LISTEN\nf15\nPUDP\nn*:5353\n";
    let mac_entries = parse_lsof_machine_output(lsof_out);
    assert_eq!(mac_entries.len(), 2);
    assert_eq!(mac_entries[0].local_port, 3000);
    assert_eq!(mac_entries[0].process_name, "node");
    assert!(mac_entries[0].is_listening);
    assert_eq!(mac_entries[1].protocol, Protocol::Udp);
    assert_eq!(mac_entries[1].local_port, 5353);
}

#[test]
fn filter_and_kill_protection_rules_work() {
    let entries = vec![
        PortEntry {
            id: "1".into(),
            protocol: Protocol::Tcp,
            local_addr: "127.0.0.1".into(),
            local_port: 3000,
            remote_addr: None,
            state: "LISTEN".into(),
            pid: Some(1234),
            process_name: "node.exe".into(),
            command: Some("C:\\node.exe server.js".into()),
            is_listening: true,
        },
        PortEntry {
            id: "2".into(),
            protocol: Protocol::Tcp,
            local_addr: "127.0.0.1".into(),
            local_port: 55111,
            remote_addr: Some("1.1.1.1:443".into()),
            state: "ESTABLISHED".into(),
            pid: Some(2222),
            process_name: "chrome.exe".into(),
            command: None,
            is_listening: false,
        },
    ];

    let filter = PortFilter {
        query: "3000".into(),
        protocol: ProtocolFilter::Tcp,
        listen_only: true,
    };
    let matched = filter.apply(&entries);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].local_port, 3000);

    assert!(check_local_kill_allowed(0, 9999, Locale::En).is_err());
    assert!(check_local_kill_allowed(1, 9999, Locale::En).is_err());
    assert!(check_local_kill_allowed(4, 9999, Locale::En).is_err());
    assert!(check_local_kill_allowed(9999, 9999, Locale::En).is_err());
    assert!(check_local_kill_allowed(1234, 9999, Locale::En).is_ok());
    assert_eq!(split_host_port("[::1]:8443"), Some(("::1".into(), 8443)));
    assert_eq!(
        ssh_hosts_from_response(&json!({
            "hosts": [
                {"id": "h1", "name": "Prod", "kind": "ssh"},
                {
                    "id": "h3",
                    "name": "Gateway",
                    "kind": "ssh",
                    "host": "10.0.1.5",
                    "port": 2222,
                    "username": "ops",
                    "group_name": "生产"
                },
                {"id": "h2", "name": "Win", "kind": "rdp"}
            ]
        })),
        vec![
            ("h1".into(), "Prod".into()),
            ("h3".into(), "Gateway · ops@10.0.1.5:2222 [生产]".into()),
        ]
    );
    let row = entries[0].to_list_row(Locale::ZhCn);
    assert_eq!(row["group"], "TCP");
    assert_eq!(row["title"], ":3000  node.exe (PID 1234)");

    // 受保护系统进程无镜像名时不得输出重复的 "PID 5472 (PID 5472)"。
    let protected = PortEntry {
        id: "3".into(),
        protocol: Protocol::Udp,
        local_addr: "0.0.0.0".into(),
        local_port: 53,
        remote_addr: None,
        state: "UNCONN".into(),
        pid: Some(5472),
        process_name: String::new(),
        command: None,
        is_listening: true,
    };
    assert_eq!(
        protected.to_list_row(Locale::ZhCn)["title"],
        ":53  系统 / 受保护进程 (PID 5472)"
    );
}

#[test]
fn detects_real_local_ephemeral_tcp_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let entries = collect_local_ports().expect("collect local ports");
    let self_pid = std::process::id();
    let found = entries
        .iter()
        .any(|e| e.protocol == Protocol::Tcp && e.local_port == port && e.pid == Some(self_pid));
    assert!(
        found,
        "expected collector to discover ephemeral port {port} owned by PID {self_pid}"
    );
    drop(listener);
}

#[tokio::test]
async fn rpc_lifecycle_and_mcp_inspect_port_contract() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let port = listener.local_addr().expect("local addr").port();

    let (client_in, server_in) = tokio::io::duplex(64 * 1024);
    let (server_out, client_out) = tokio::io::duplex(64 * 1024);

    let service = Arc::new(PortInspectorService::new());
    let server_task = tokio::spawn(async move { serve(service, server_in, server_out).await });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    async fn send_frame(w: &mut tokio::io::DuplexStream, v: &Value) {
        let mut line = serde_json::to_vec(v).expect("serialize frame");
        line.push(b'\n');
        w.write_all(&line).await.expect("write frame");
        w.flush().await.expect("flush frame");
    }

    async fn read_frame(r: &mut BufReader<tokio::io::DuplexStream>) -> Value {
        let mut line = String::new();
        r.read_line(&mut line).await.expect("read frame");
        serde_json::from_str(&line).expect("parse frame json")
    }

    // 1. Handshake
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:1",
            "method": "initialize",
            "params": {
                "protocol": 1,
                "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                "host_api": "1.1.0",
                "locale": "zh-CN",
                "theme": "dark",
                "data_dir": "/tmp/test",
                "generation": 1
            }
        }),
    )
    .await;
    let init_resp = read_frame(&mut reader).await;
    assert_eq!(init_resp["id"], "h:1");
    assert_eq!(init_resp["result"]["plugin"]["id"], PLUGIN_ID);

    send_frame(
        &mut writer,
        &json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
    )
    .await;

    // 2. view.open (respond to plugin's hosts.list Host API call)
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:2",
            "method": "view.open",
            "params": {
                "view": VIEW_ID,
                "instance": "inst-1",
                "scope": { "kind": "tool", "tool": "port-inspector.panel" }
            }
        }),
    )
    .await;
    let open_or_req = read_frame(&mut reader).await;
    let open_resp = if open_or_req.get("method").and_then(Value::as_str) == Some("hosts.list") {
        let req_id = open_or_req["id"].clone();
        send_frame(
            &mut writer,
            &json!({ "jsonrpc": "2.0", "id": req_id, "result": { "hosts": [] } }),
        )
        .await;
        read_frame(&mut reader).await
    } else {
        open_or_req
    };
    assert_eq!(open_resp["id"], "h:2");
    assert!(open_resp["result"]["data"]["rows"].is_array());

    // 3. mcp.call inspect_port on real loopback port
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:3",
            "method": "mcp.call",
            "params": {
                "tool": "inspect_port",
                "arguments": { "port": port, "source": "local" }
            }
        }),
    )
    .await;
    let mcp_resp = read_frame(&mut reader).await;
    assert_eq!(mcp_resp["id"], "h:3");
    assert_eq!(mcp_resp["result"]["is_error"], false);
    assert_eq!(mcp_resp["result"]["structured_content"]["occupied"], true);
    assert_eq!(mcp_resp["result"]["structured_content"]["port"], port);

    // 4. view.close + shutdown
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:4",
            "method": "view.close",
            "params": { "instance": "inst-1" }
        }),
    )
    .await;
    let close_resp = read_frame(&mut reader).await;
    assert_eq!(close_resp["id"], "h:4");

    send_frame(
        &mut writer,
        &json!({ "jsonrpc": "2.0", "id": "h:5", "method": "shutdown", "params": {} }),
    )
    .await;
    let shut_resp = read_frame(&mut reader).await;
    assert_eq!(shut_resp["id"], "h:5");

    drop(writer);
    drop(listener);
    server_task
        .await
        .expect("server join")
        .expect("clean shutdown");
}

#[tokio::test]
async fn rpc_covers_filtering_copy_remote_ssh_and_mcp_list_ports() {
    let (client_in, server_in) = tokio::io::duplex(64 * 1024);
    let (server_out, client_out) = tokio::io::duplex(64 * 1024);

    let service = Arc::new(PortInspectorService::new());
    let server_task = tokio::spawn(async move { serve(service, server_in, server_out).await });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    async fn send_frame(w: &mut tokio::io::DuplexStream, v: &Value) {
        let mut line = serde_json::to_vec(v).expect("serialize frame");
        line.push(b'\n');
        w.write_all(&line).await.expect("write frame");
        w.flush().await.expect("flush frame");
    }

    async fn read_frame(r: &mut BufReader<tokio::io::DuplexStream>) -> Value {
        let mut line = String::new();
        r.read_line(&mut line).await.expect("read frame");
        serde_json::from_str(&line).expect("parse frame json")
    }

    // Handshake
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:1",
            "method": "initialize",
            "params": {
                "protocol": 1,
                "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                "host_api": "1.1.0",
                "locale": "zh-CN",
                "theme": "dark",
                "data_dir": "/tmp/test",
                "generation": 1
            }
        }),
    )
    .await;
    let _ = read_frame(&mut reader).await;
    send_frame(
        &mut writer,
        &json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
    )
    .await;

    // Open view with 1 mocked SSH host
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:2",
            "method": "view.open",
            "params": { "view": VIEW_ID, "instance": "inst-ssh", "scope": { "kind": "tool" } }
        }),
    )
    .await;
    let req = read_frame(&mut reader).await;
    assert_eq!(req["method"], "hosts.list");
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": { "hosts": [{ "id": "prod-1", "name": "Prod Web", "kind": "ssh" }] }
        }),
    )
    .await;
    let open_resp = read_frame(&mut reader).await;
    assert_eq!(
        open_resp["result"]["data"]["sourceOptions"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    // Switch source to SSH host and mock ssh.exec response
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:3",
            "method": "view.action",
            "params": {
                "instance": "inst-ssh",
                "action": "change_source",
                "data": { "source": "ssh:prod-1", "query": "", "protocol": "all", "stateScope": "listen" }
            }
        }),
    )
    .await;
    let req_hosts = read_frame(&mut reader).await;
    assert_eq!(req_hosts["method"], "hosts.list");
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": req_hosts["id"],
            "result": { "hosts": [{ "id": "prod-1", "name": "Prod Web", "kind": "ssh" }] }
        }),
    )
    .await;
    let req_exec = read_frame(&mut reader).await;
    assert_eq!(req_exec["method"], "ssh.exec");
    assert_eq!(req_exec["params"]["hostId"], "prod-1");
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": req_exec["id"],
            "result": {
                "success": true,
                "exitCode": 0,
                "stdout": "__KERMINAL_MODE=ss__\ntcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=4242,fd=6))\n",
                "stderr": ""
            }
        }),
    )
    .await;
    let switch_resp = read_frame(&mut reader).await;
    let rows = switch_resp["result"]["patch"]["rows"]
        .as_array()
        .expect("rows array");
    assert_eq!(rows.len(), 1);
    let row_id = rows[0]["id"].as_str().expect("row id").to_owned();

    // Select remote row -> cannot local-kill, can copy remote kill command
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:4",
            "method": "view.action",
            "params": {
                "instance": "inst-ssh",
                "action": "select_row",
                "item_key": row_id,
                "data": {}
            }
        }),
    )
    .await;
    let sel_resp = read_frame(&mut reader).await;
    assert_eq!(sel_resp["result"]["patch"]["canRequestKill"], false);
    assert_eq!(sel_resp["result"]["patch"]["canCopyRemoteKill"], true);

    // Copy remote kill command -> triggers clipboard.write
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:5",
            "method": "view.action",
            "params": {
                "instance": "inst-ssh",
                "action": "copy_remote_kill",
                "data": {}
            }
        }),
    )
    .await;
    let clip_req = read_frame(&mut reader).await;
    assert_eq!(clip_req["method"], "clipboard.write");
    assert_eq!(clip_req["params"]["text"], "kill -TERM 4242");
    send_frame(
        &mut writer,
        &json!({ "jsonrpc": "2.0", "id": clip_req["id"], "result": {} }),
    )
    .await;
    let _ = read_frame(&mut reader).await;

    // MCP list_ports on local
    send_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:6",
            "method": "mcp.call",
            "params": {
                "tool": "list_ports",
                "arguments": { "source": "local", "limit": 10 }
            }
        }),
    )
    .await;
    let mcp_list = read_frame(&mut reader).await;
    assert_eq!(mcp_list["result"]["is_error"], false);
    assert!(mcp_list["result"]["structured_content"]["ports"].is_array());

    // Shutdown cleanly
    send_frame(
        &mut writer,
        &json!({ "jsonrpc": "2.0", "id": "h:7", "method": "shutdown", "params": {} }),
    )
    .await;
    let _ = read_frame(&mut reader).await;
    drop(writer);
    server_task.await.expect("join").expect("clean exit");
}

#[test]
fn panel_l10n_keys_and_icons_are_consistent() {
    let panel_raw = include_str!("../resources/views/panel.json");
    let zh: serde_json::Map<String, Value> =
        serde_json::from_str(include_str!("../resources/l10n/zh-CN.json")).expect("zh-CN json");
    let en: serde_json::Map<String, Value> =
        serde_json::from_str(include_str!("../resources/l10n/en.json")).expect("en json");
    assert_eq!(zh.len(), en.len());
    for key in zh.keys() {
        assert!(en.contains_key(key), "en.json missing key {key}");
    }
    let panel: Value = serde_json::from_str(panel_raw).expect("panel json");
    let allowed_icons = ["refresh-cw", "search", "x", "octagon-x", "copy", "terminal"];
    fn walk(node: &Value, zh: &serde_json::Map<String, Value>, allowed: &[&str]) {
        match node {
            Value::String(s) if s.starts_with('%') && s.ends_with('%') && s.len() > 2 => {
                let key = &s[1..s.len() - 1];
                assert!(zh.contains_key(key), "missing l10n key {key}");
            }
            Value::Object(map) => {
                if let Some(Value::String(icon)) = map.get("icon") {
                    assert!(
                        allowed.contains(&icon.as_str()),
                        "unverified builtin icon: {icon}"
                    );
                }
                for v in map.values() {
                    walk(v, zh, allowed);
                }
            }
            Value::Array(arr) => {
                for v in arr {
                    walk(v, zh, allowed);
                }
            }
            _ => {}
        }
    }
    walk(&panel["root"], &zh, &allowed_icons);
}

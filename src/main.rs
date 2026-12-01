//! 端口与进程排查插件 Sidecar 入口；标准输出只承载 NDJSON 协议帧，诊断写标准错误。
//! @author kongweiguang

use std::{process::ExitCode, sync::Arc};

use kerminal_plugin_port_inspector::{serve, service::PortInspectorService};

#[tokio::main]
async fn main() -> ExitCode {
    let service = Arc::new(PortInspectorService::new());
    match serve(service, tokio::io::stdin(), tokio::io::stdout()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("port-inspector sidecar stopped: {error}");
            ExitCode::FAILURE
        }
    }
}

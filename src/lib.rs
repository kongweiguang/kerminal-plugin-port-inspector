//! 端口与进程排查插件库入口与 JSON-RPC 路由装配。
//! @author kongweiguang

pub mod collector;
pub mod l10n;
pub mod model;
pub mod service;

use std::{io, sync::Arc};

use kerminal_plugin_sdk::{Context, Error, Router};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::{
    model::{PLUGIN_ID, PLUGIN_VERSION},
    service::PortInspectorService,
};

/// 装配插件协议路由；保留方法 `initialize`/`initialized`/`shutdown` 由 SDK 统一接管。
///
/// @author kongweiguang
pub fn build_router(service: Arc<PortInspectorService>) -> io::Result<Router> {
    let mut router = Router::new(PLUGIN_ID, PLUGIN_VERSION);
    register(
        &mut router,
        Arc::clone(&service),
        "view.open",
        |svc, ctx, params, cancel| async move { svc.view_open(&ctx, params, cancel).await },
    )?;
    register(
        &mut router,
        Arc::clone(&service),
        "view.action",
        |svc, ctx, params, cancel| async move { svc.view_action(&ctx, params, cancel).await },
    )?;
    register(
        &mut router,
        Arc::clone(&service),
        "view.snapshot",
        |svc, _ctx, params, _cancel| async move { svc.view_snapshot(params).await },
    )?;
    register(
        &mut router,
        Arc::clone(&service),
        "view.close",
        |svc, _ctx, params, _cancel| async move { svc.view_close(params).await },
    )?;
    register(
        &mut router,
        service,
        "mcp.call",
        |svc, ctx, params, cancel| async move { svc.mcp_call(&ctx, params, cancel).await },
    )?;
    Ok(router)
}

/// 在给定双向流上运行 Sidecar 协议循环并在退出后彻底回收状态，便于内存管道集成测试。
///
/// @author kongweiguang
pub async fn serve<R, W>(service: Arc<PortInspectorService>, input: R, output: W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let router = build_router(Arc::clone(&service))?;
    let result = router.run_with_io(input, output).await;
    service.shutdown().await;
    result
}

fn register<F, Fut>(
    router: &mut Router,
    service: Arc<PortInspectorService>,
    method: &'static str,
    handler: F,
) -> io::Result<()>
where
    F: Fn(Arc<PortInspectorService>, Context, Value, CancellationToken) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: std::future::Future<Output = Result<Value, Error>> + Send + 'static,
{
    router
        .method(method, move |ctx, params, cancel| {
            handler(Arc::clone(&service), ctx, params, cancel)
        })
        .map_err(|err| io::Error::other(format!("register {method}: {}", err.message)))
}

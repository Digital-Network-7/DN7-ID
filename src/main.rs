mod http_server;
use dn7_id::{Config, State, app, jobs};
use std::{env, net::SocketAddr, path::PathBuf};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "dn7_id=info".into()),
        )
        .init();
    let command = env::args().nth(1).unwrap_or_else(|| "serve".into());
    match command.as_str() {
        "-V" | "--version" => {
            println!("dn7-id {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        "-h" | "--help" => {
            println!(
                "DN7 ID {}\n\n  dn7-id init         生成首次启动所需的身份密钥\n  dn7-id serve        启动服务（默认命令）\n  dn7-id migrate      执行数据库迁移\n  dn7-id healthcheck  检查服务状态\n\n启动前配置 DATABASE_URL_FILE 和 REDIS_URL_FILE。\n详见 https://github.com/Digital-Network-7/DN7-ID/blob/v{}/docs/安装发行包.md",
                env!("CARGO_PKG_VERSION"),
                env!("CARGO_PKG_VERSION")
            );
            return Ok(());
        }
        _ => {}
    }
    if command == "prepare-compose" {
        return dn7_id::deploy::prepare();
    }
    if matches!(command.as_str(), "prepare-signing" | "activate-signing") {
        let file = PathBuf::from(
            env::var("DN7_SECRETS").unwrap_or_else(|_| "secrets/identity.json".into()),
        );
        Config::rotate_signing(&file, command == "activate-signing")?;
        println!("签名密钥配置已更新，请重新加载实例并核对公开密钥。");
        return Ok(());
    }
    if command == "init" {
        let file = PathBuf::from(
            env::var("DN7_SECRETS").unwrap_or_else(|_| "secrets/identity.json".into()),
        );
        Config::initialize(&file)?;
        println!(
            "已生成专用密钥文件 {}。仅在首次设置时使用 bootstrap 字段。",
            file.display()
        );
        return Ok(());
    }
    if command == "healthcheck" {
        let port = bind_addr()?.port();
        reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(5))
            .build()?
            .get(format!("http://127.0.0.1:{port}/healthz"))
            .send()
            .await?
            .error_for_status()?;
        return Ok(());
    }
    anyhow::ensure!(
        matches!(
            command.as_str(),
            "serve" | "migrate" | "system-admin-recovery" | "system-admin-confirm"
        ),
        "unknown command"
    );
    if command == "migrate" {
        return dn7_id::database::migrate().await;
    }
    let cfg = Config::read()?;
    if command == "serve" && !cfg.local {
        let direct = env::var("DN7_DIRECT").as_deref() == Ok("true");
        anyhow::ensure!(
            cfg.trusted_proxy.is_some() != direct,
            "configure exactly one ingress mode: DN7_TRUSTED_PROXY or DN7_DIRECT=true"
        );
        if direct {
            tracing::warn!(
                "DN7_DIRECT=true: using connection peer addresses. Do not run this mode behind Caddy or a shared gateway. Use a trusted reverse proxy in production."
            );
        }
    }
    #[cfg(not(feature = "embedded-ui"))]
    if command == "serve" {
        anyhow::ensure!(
            std::path::Path::new(&cfg.assets)
                .join("index.html")
                .is_file(),
            "build the React assets before serving"
        );
    }
    let local = cfg.local;
    let state = State::connect(cfg).await?;
    match command.as_str() {
        "system-admin-recovery" | "system-admin-confirm" => {
            return dn7_id::recovery::run(&state, command == "system-admin-confirm").await;
        }
        "serve" => {}
        _ => anyhow::bail!("unknown command"),
    }
    let addr = bind_addr()?;
    anyhow::ensure!(
        !local || addr.ip().is_loopback(),
        "development binding must be loopback"
    );
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let job = tokio::spawn(jobs::worker(state.clone()));
    tracing::info!(%addr,"DN7 ID listening");
    http_server::serve(listener, app(state.clone()), state.cfg.trusted_proxy).await;
    job.abort();
    state.pool.close().await;
    Ok(())
}
fn bind_addr() -> anyhow::Result<SocketAddr> {
    Ok(env::var("DN7_BIND")
        .unwrap_or_else(|_| "127.0.0.1:7000".into())
        .parse()?)
}
async fn shutdown() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("termination signal");
        tokio::select! {_=tokio::signal::ctrl_c()=>{},_=term.recv()=>{}}
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

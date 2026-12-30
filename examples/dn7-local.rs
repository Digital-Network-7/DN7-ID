//! Foreground, isolated launcher for this workspace. No installation or external services.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use dn7_id::{Config, State, app, backup::private_file, jobs};
use rand::RngCore;
use sqlx::postgres::PgPoolOptions;
use std::{
    env, fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

fn file_value(dir: &Path, name: &str) -> Result<String> {
    let file = dir.join(name);
    if !file.try_exists()? {
        let mut random = [0_u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        private_file(&file)?.write_all(URL_SAFE_NO_PAD.encode(random).as_bytes())?;
    }
    let value = fs::read_to_string(file)?;
    ensure!(
        value.len() == 43
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "本地配置无效"
    );
    Ok(value)
}
fn local_tool(bin: &Path, dir: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(dir)
        .env("TMPDIR", dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    cmd
}
struct Services {
    pg_ctl: PathBuf,
    dir: PathBuf,
    cache: Option<Child>,
}
impl Drop for Services {
    fn drop(&mut self) {
        // Only stop instances started by this process.
        if let Some(child) = &mut self.cache {
            let _ = child.kill();
            let _ = child.wait();
        }
        let result = local_tool(&self.pg_ctl, &self.dir)
            .args(["-D", "db", "-m", "fast", "-w", "stop"])
            .status();
        if !matches!(result,Ok(code) if code.success()) {
            eprintln!("本地开发数据库未能正常停止，请查看 .local/development/postgres.log");
        }
    }
}
async fn start(root: &Path, dir: &Path) -> Result<(Services, Config)> {
    let runtime = root.join(".local/runtime");
    let pg = env::var_os("DN7_LOCAL_PG")
        .map(PathBuf::from)
        .unwrap_or_else(|| runtime.join("node_modules/@embedded-postgres/darwin-arm64/native/bin"));
    let redis = env::var_os("DN7_LOCAL_REDIS")
        .map(PathBuf::from)
        .unwrap_or_else(|| runtime.join("redis-7.4.7/src/redis-server"));
    ensure!(
        pg.join("initdb").is_file() && pg.join("pg_ctl").is_file() && redis.is_file(),
        "请提供 PostgreSQL 17 的 bin 目录和 Redis 7.4 的服务器程序，详见部署文档"
    );
    for port in [56273_u16, 56274] {
        ensure!(
            std::net::TcpListener::bind(("127.0.0.1", port)).is_ok(),
            "开发端口 {port} 已占用，请勿重复启动"
        );
    }
    let manager = file_value(dir, "pg-maint")?;
    let password = file_value(dir, "pg-service")?;
    let cache_pass = file_value(dir, "redis-password")?;
    let identity = dir.join("identity.json");
    if !dir.join("db/PG_VERSION").is_file() {
        let init = local_tool(&pg.join("initdb"), dir)
            .args([
                "-D",
                "db",
                "--username=dn7_local",
                "--no-locale",
                "--encoding=UTF8",
                "--auth=scram-sha-256",
                "--pwfile=pg-maint",
            ])
            .status()?;
        ensure!(init.success(), "本地 PostgreSQL 初始化失败");
        let mut config = fs::OpenOptions::new()
            .append(true)
            .open(dir.join("db/postgresql.conf"))?;
        writeln!(
            config,
            "\nlisten_addresses='127.0.0.1'\nport=56273\nunix_socket_directories=''\n"
        )?;
    }
    if !dir.join("redis.conf").is_file() {
        writeln!(
            private_file(&dir.join("redis.conf"))?,
            "bind 127.0.0.1\nport 56274\nprotected-mode yes\nrequirepass {cache_pass}\nmaxmemory 128mb\nmaxmemory-policy noeviction\nappendonly no\nsave \"\"\nlogfile redis.log\npidfile redis.pid"
        )?;
    }
    let pg_ctl = pg.join("pg_ctl");
    let started = local_tool(&pg_ctl, dir)
        .args(["-D", "db", "-w", "-l", "postgres.log", "start"])
        .status()?;
    ensure!(started.success(), "本地开发数据库启动失败");
    let mut guard = Services {
        pg_ctl,
        dir: dir.to_owned(),
        cache: None,
    };
    guard.cache = Some(local_tool(&redis, dir).arg("redis.conf").spawn()?);
    let management = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(4))
        .connect(&format!(
            "postgresql://dn7_local:{manager}@127.0.0.1:56273/postgres"
        ))
        .await?;
    let role: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_roles WHERE rolname='dn7_app')")
            .fetch_one(&management)
            .await?;
    if !role {
        // file_value allows only the base64url alphabet.
        sqlx::query(&format!(
            "CREATE ROLE dn7_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{password}'"
        ))
        .execute(&management)
        .await?;
    }
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_database WHERE datname='dn7id')")
            .fetch_one(&management)
            .await?;
    if !exists {
        sqlx::query("CREATE DATABASE dn7id OWNER dn7_app")
            .execute(&management)
            .await?;
    }
    management.close().await;
    if !identity.try_exists()? {
        ensure!(
            !exists || !role,
            "开发库缺少原有身份密钥，已停止，避免生成不匹配的密钥"
        );
        Config::initialize(&identity)?;
    }
    let mut cfg = Config::local_files(
        &identity,
        format!("postgresql://dn7_app:{password}@127.0.0.1:56273/dn7id"),
        format!("redis://:{cache_pass}@127.0.0.1:56274/0"),
        "http://localhost:17170".into(),
    )?;
    cfg.assets = root.join("web/dist").to_string_lossy().into_owned();
    Ok((guard, cfg))
}

#[tokio::main]
async fn main() -> Result<()> {
    let root = env::current_exe()?
        .parent()
        .and_then(Path::parent)
        .filter(|p| p.join("Cargo.toml").is_file())
        .map(Path::to_owned)
        .unwrap_or(env::current_dir()?);
    let dir = root.join(".local/development");
    ensure!(
        root.join("web/dist/index.html").is_file(),
        "请从项目目录执行，并先完成前端构建"
    );
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&dir)?;
    ensure!(fs::symlink_metadata(&dir)?.is_dir(), "开发数据目录无效");
    let check = env::args().nth(1).as_deref() == Some("--check");
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 17170))
        .await
        .context("本机端口 17170 已占用")?;
    let (_services, cfg) = start(&root, &dir).await?;
    let s = tokio::time::timeout(Duration::from_secs(15), State::connect(cfg)).await??;
    let setup = sqlx::query_scalar::<_, bool>("SELECT registrations=0 FROM platform")
        .fetch_one(&s.pool)
        .await?;
    let bootstrap = dir.join("bootstrap.txt");
    if setup && !bootstrap.try_exists()? {
        writeln!(private_file(&bootstrap)?, "{}", s.cfg.bootstrap)?;
    }
    let worker = tokio::spawn(jobs::worker(s.clone()));
    let (shutdown, stop) = tokio::sync::oneshot::channel::<()>();
    let svc = app(s.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let task = tokio::spawn(async move {
        axum::serve(listener, svc)
            .with_graceful_shutdown(async {
                let _ = stop.await;
            })
            .await
    });
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .build()?;
    http.get("http://127.0.0.1:17170/healthz")
        .send()
        .await?
        .error_for_status()?;
    let session = http
        .get("http://127.0.0.1:17170/api/v1/session")
        .send()
        .await?
        .error_for_status()?
        .json::<serde_json::Value>()
        .await?;
    ensure!(session["setup_required"] == setup, "首次设置状态不一致");
    println!("DN7 ID 本地开发版  http://localhost:17170");
    if setup {
        println!("初始凭据位于 {}，请仅在本机查看。", bootstrap.display());
    }
    if !check {
        println!("按 Ctrl+C 停止身份服务和本次启动的数据库。");
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            tokio::select! {_=tokio::signal::ctrl_c()=>{},_=term.recv()=>{}}
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await?;
    }
    let _ = shutdown.send(());
    task.await??;
    worker.abort();
    s.pool.close().await;
    println!("身份服务已停止。");
    Ok(())
}

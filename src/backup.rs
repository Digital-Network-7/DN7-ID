//! Operator-only commands. A backup host only needs a public age recipient.
//! PostgreSQL streams directly into the encryptor. No plaintext file is staged.
use crate::config::secret_env;
use age::{Decryptor, Encryptor, secrecy::ExposeSecret, x25519};
use anyhow::{Context, Result, ensure};
use chrono::{NaiveDate, Utc};
use std::{
    env,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use uuid::Uuid;

fn path(var: &str, default: &str) -> PathBuf {
    env::var_os(var).map_or_else(|| PathBuf::from(default), PathBuf::from)
}

pub fn private_file(dest: &Path) -> io::Result<File> {
    if let Some(p) = dest.parent() {
        fs::create_dir_all(p)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(dest)
}
fn keygen() -> Result<()> {
    let public = path("DN7_BACKUP_RECIPIENT", "secrets/backup.pub");
    let private = path("DN7_BACKUP_KEY", "secrets/offline.agekey");
    create_pair(public, private)
}
pub(crate) fn create_pair(public: PathBuf, private: PathBuf) -> Result<()> {
    ensure!(
        public != private && !public.try_exists()? && !private.try_exists()?,
        "backup key files already exist"
    );
    let identity = x25519::Identity::generate();
    let mut out = private_file(&private)?;
    writeln!(out, "{}", identity.to_string().expose_secret())?;
    out.sync_all()?;
    let mut out = private_file(&public)?;
    writeln!(out, "{}", identity.to_public())?;
    out.sync_all()?;
    println!("备份密钥已生成，请将私钥离线保存。定时任务只需要公钥。");
    Ok(())
}

fn tool(name: &str) -> Command {
    let mut cmd = Command::new(path("DN7_PG_BIN", "").join(name));
    cmd.env_clear()
        .env("PGCONNECT_TIMEOUT", "8")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}
// Supply libpq parameters to the child without putting passwords in process arguments.
fn database(cmd: &mut Command, url: &str) -> Result<String> {
    let parsed = url::Url::parse(url).context("check PostgreSQL address")?;
    ensure!(
        matches!(parsed.scheme(), "postgres" | "postgresql"),
        "PostgreSQL required"
    );
    let decode = |s: &str| {
        percent_encoding::percent_decode_str(s)
            .decode_utf8()
            .map(|v| v.into_owned())
    };
    let db = decode(parsed.path().trim_start_matches('/'))?;
    ensure!(
        !db.is_empty()
            && db
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "simple database name required"
    );
    let hostname = parsed.host_str().context("PostgreSQL host required")?;
    cmd.env("PGHOST", hostname.trim_matches(['[', ']']))
        .env("PGPORT", parsed.port().unwrap_or(5432).to_string())
        .env("PGDATABASE", &db)
        .env("PGUSER", decode(parsed.username())?);
    if let Some(p) = parsed.password() {
        cmd.env("PGPASSWORD", decode(p)?);
    }
    for (key, val) in parsed.query_pairs() {
        match key.as_ref() {
            "sslmode" => {
                cmd.env("PGSSLMODE", val.as_ref());
            }
            "sslrootcert" => {
                cmd.env("PGSSLROOTCERT", val.as_ref());
            }
            _ => anyhow::bail!("unsupported database URL option for backup"),
        }
    }
    Ok(db)
}
fn archive(path: &Path, recipient: &x25519::Recipient, db: &str) -> Result<()> {
    let out = private_file(path)?;
    let encryptor = Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient))?;
    let mut encrypted = encryptor.wrap_output(out)?;
    let mut cmd = tool("pg_dump");
    database(&mut cmd, db)?;
    let mut child = cmd
        .args([
            "--no-password",
            "--format=custom",
            "--no-privileges",
            "--no-owner",
            "--exclude-table-data=public.sessions",
            "--exclude-table-data=public.revoked_sessions",
            "--exclude-table-data=public.access_tokens",
            "--exclude-table-data=public.app_sessions",
            "--exclude-table-data=public.consumed_refresh",
            // A database restore must never revive spent second factors or a consumed release.
            "--exclude-table-data=public.recovery_codes",
            "--exclude-table-data=public.risk_exceptions",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .context("pg_dump unavailable")?;
    let copied = io::copy(
        &mut child.stdout.take().context("pg_dump pipe")?,
        &mut encrypted,
    );
    let status = child.wait()?;
    ensure!(
        status.success() && copied? > 0,
        "pg_dump could not produce a full database snapshot"
    );
    encrypted.finish()?.sync_all()?;
    Ok(())
}
fn expire(dir: &Path) -> Result<()> {
    let today = Utc::now().date_naive();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        if let Some((date, id)) = name
            .to_str()
            .and_then(|s| s.strip_prefix("dn7-id-"))
            .and_then(|s| s.strip_suffix(".dump.age"))
            .and_then(|s| s.split_once('-'))
            && id.len() == 32
            && Uuid::parse_str(id).is_ok()
            && let Ok(created) = NaiveDate::parse_from_str(date, "%Y%m%d")
            && today.signed_duration_since(created).num_days() >= 30
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn recent_copy(dir: &Path, age: Duration) -> Result<Option<PathBuf>> {
    let mut best: Option<(Duration, PathBuf)> = None;
    for entry in fs::read_dir(dir)? {
        let item = entry?;
        if !item.file_type()?.is_file() {
            continue;
        }
        let name = item.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("dn7-id-") || !name.ends_with(".dump.age") {
            continue;
        }
        let m = item.metadata()?;
        let Ok(elapsed) = m.modified()?.elapsed() else {
            continue;
        };
        if m.len() > 0 && elapsed < age && best.as_ref().is_none_or(|(prev, _)| elapsed < *prev) {
            best = Some((elapsed, item.path()));
        }
    }
    Ok(best.map(|(_, path)| path))
}
fn backup_health() -> Result<()> {
    let main = path("DN7_BACKUP_DIR", "backups");
    let replica = PathBuf::from(env::var("DN7_BACKUP_REPLICA")?);
    let last = recent_copy(&main, Duration::from_secs(26 * 3600))?.context("no recent backup")?;
    ensure!(
        main.canonicalize()? != replica.canonicalize()?,
        "a separate replica is required"
    );
    let copy = fs::symlink_metadata(replica.join(last.file_name().context("missing filename")?))?;
    ensure!(
        copy.is_file() && copy.len() == last.metadata()?.len(),
        "latest backup replica unavailable"
    );
    Ok(())
}

fn backup(scheduled: bool) -> Result<()> {
    let db = secret_env("DATABASE_URL")?;
    let recipient: x25519::Recipient =
        fs::read_to_string(path("DN7_BACKUP_RECIPIENT", "secrets/backup.pub"))?
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("backup recipient is invalid"))?;
    let main = path("DN7_BACKUP_DIR", "backups");
    let replica = PathBuf::from(
        env::var("DN7_BACKUP_REPLICA").context("mount a separate backup replica directory")?,
    );
    fs::create_dir_all(&main)?;
    let last = if scheduled {
        recent_copy(&main, Duration::from_secs(23 * 3600))?
    } else {
        None
    };
    let name = last
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|v| v.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "dn7-id-{}-{}.dump.age",
                Utc::now().format("%Y%m%d"),
                Uuid::new_v4().simple()
            )
        });
    let temp = main.join(format!(".{name}.partial"));
    let temp2 = replica.join(format!(".{name}.partial"));
    let result = (|| -> Result<()> {
        if last.is_none() {
            archive(&temp, &recipient, &db)?;
            fs::rename(&temp, main.join(&name))?;
        }
        fs::create_dir_all(&replica)?;
        ensure!(
            main.canonicalize()? != replica.canonicalize()?,
            "replica must use a different location"
        );
        if last.is_some() && backup_health().is_ok() {
            return Ok(());
        }
        let mut out = private_file(&temp2)?;
        let mut input = File::open(main.join(&name))?;
        ensure!(
            io::copy(&mut input, &mut out)? == input.metadata()?.len(),
            "replica was incomplete"
        );
        out.sync_all()?;
        drop(out);
        fs::rename(&temp2, replica.join(&name))?;
        expire(&main)?;
        expire(&replica)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
        let _ = fs::remove_file(temp2);
    }
    result?;
    println!("已写入加密备份及副本 {name}");
    Ok(())
}

// Check full authenticated decryption and the archive reader before connecting to a restore target.
fn read_archive(archive: &Path, db: Option<&str>) -> Result<()> {
    let private = path("DN7_BACKUP_KEY", "secrets/offline.agekey");
    let id: x25519::Identity = fs::read_to_string(private)?
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid backup key"))?;
    let decrypt = Decryptor::new(File::open(archive)?)?;
    let mut data = decrypt.decrypt(std::iter::once(&id as &dyn age::Identity))?;
    let mut cmd = tool("pg_restore");
    cmd.args([
        "--exit-on-error",
        "--no-privileges",
        "--no-owner",
        "--no-password",
    ]);
    if let Some(db) = db {
        let name = database(&mut cmd, db)?;
        cmd.args(["--single-transaction", "--dbname", &name]);
    } else {
        cmd.arg("--file=-");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .spawn()
        .context("pg_restore unavailable")?;
    let copied = io::copy(
        &mut data,
        &mut child.stdin.take().context("pg_restore pipe")?,
    );
    let status = child.wait()?;
    ensure!(
        copied? > 0 && status.success(),
        "restore archive could not be verified or imported"
    );
    Ok(())
}

async fn restore(file: &Path) -> Result<()> {
    let db = secret_env("DN7_RESTORE_DATABASE_URL")?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&db)
        .await
        .context("restore target unavailable")?;
    let empty:bool=sqlx::query_scalar("SELECT NOT EXISTS(SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema') AND NOT EXISTS(SELECT FROM pg_catalog.pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname NOT IN('information_schema','public'))").fetch_one(&pool).await?;
    ensure!(empty, "restore target must be a new empty database");
    read_archive(file, Some(&db))?;
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE users SET auth_version=auth_version+1 WHERE removed_at IS NULL")
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE outbox SET state='failed',payload='',finished_at=now() WHERE kind='mail' AND state IN ('queued','sending')").execute(&mut *tx).await?;
    sqlx::query("INSERT INTO audit(action) VALUES ('maintenance.restored')")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    pool.close().await;
    println!("已恢复到空库。使用独立空 Redis 和配套身份密钥后再启动服务。");
    Ok(())
}
pub async fn run(command: &str) -> Result<()> {
    match command {
        "backup-keygen" => keygen(),
        "backup" => backup(false),
        "backup-health" => backup_health(),
        "backup-loop" => loop {
            let cycle = if let Err(e) = backup(true) {
                tracing::error!("加密备份或副本失败，15 分钟后重试。{e}");
                900
            } else {
                3600
            };
            tokio::time::sleep(Duration::from_secs(cycle)).await;
        },
        "backup-verify" | "restore" => {
            let file = PathBuf::from(
                env::args_os()
                    .nth(2)
                    .context("an encrypted archive path is required")?,
            );
            read_archive(&file, None)?;
            if command == "restore" {
                restore(&file).await?;
            } else {
                println!("已验证加密归档内容和数据库格式。");
            }
            Ok(())
        }
        _ => anyhow::bail!("unknown backup operation"),
    }
}

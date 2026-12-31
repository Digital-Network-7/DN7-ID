//! Recovery is a local maintenance command only. It never authenticates a browser
//! and cannot change the existing password or promote a user.
use crate::{State, backup::private_file, crypto, field};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
};

pub async fn run(state: &State, confirm: bool) -> Result<()> {
    let path = env::var_os("DN7_SYSTEM_ADMIN_FILE").map_or_else(
        || PathBuf::from("secrets/system-admin-recovery.json"),
        PathBuf::from,
    );
    if confirm {
        finish(state, &path).await
    } else {
        start(state, &path).await
    }
}
async fn start(s: &State, path: &Path) -> Result<()> {
    ensure!(
        !path.try_exists()?,
        "use a new private file for each request"
    );
    let selected = env::var_os("DN7_SYSTEM_ADMIN_ID")
        .map(|v| v.to_string_lossy().parse::<i64>())
        .transpose()
        .context("DN7_SYSTEM_ADMIN_ID must be a system administrator ID")?;
    let system_admins = sqlx::query_as::<_,(i64,i64)>(
        "SELECT id,auth_version FROM users WHERE system_admin AND removed_at IS NULL AND deleting_at IS NULL
            AND (banned_until IS NULL OR banned_until<=now()) AND ($1::bigint IS NULL OR id=$1) LIMIT 2")
        .bind(selected).fetch_all(&s.pool).await?;
    let (id, ver) = match system_admins.as_slice() {
        [] => bail!("an active system administrator is required"),
        [account] => *account,
        _ => bail!("multiple system administrators, specify DN7_SYSTEM_ADMIN_ID"),
    };
    let key = crypto::random::<20>();
    let totp = crypto::totp(key.to_vec(), id.to_string())
        .map_err(|_| anyhow::anyhow!("enrollment unavailable"))?;
    let ticket = s
        .ticket(
            "system_admin",
            &json!({"id":id,"ver":ver,"secret":hex::encode(key)}),
            600,
        )
        .await
        .map_err(|_| anyhow::anyhow!("could not create the recovery session"))?;
    let reference = crypto::hash(&ticket);
    s.audit(
        Some(id),
        "maintenance.system_admin_requested",
        Some(&reference),
        "local",
        json!({}),
    )
    .await
    .map_err(|_| anyhow::anyhow!("system administrator recovery was not recorded"))?;
    let mut out = private_file(path)?;
    let data = json!({"ticket":ticket,"id":id,"uri":totp.get_url(),"secret":totp.get_secret_base32(),
        "expires_at":chrono::Utc::now()+chrono::Duration::minutes(10)});
    out.write_all(&serde_json::to_vec_pretty(&data)?)?;
    out.sync_all()?;
    println!(
        "本机维护请求已记录。请在十分钟内绑定文件中的新验证器，执行 system-admin-confirm 验证。原账号暂未变化。"
    );
    Ok(())
}
async fn finish(s: &State, path: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_file(),
        "local private file required"
    );
    let input: Value = serde_json::from_slice(&fs::read(path)?)?;
    let ticket = field(&input, "ticket");
    eprintln!("请输入新验证器当前的 6 位动态验证码。");
    let mut code = String::new();
    io::stdin().lock().take(12).read_line(&mut code)?;
    let record = s
        .take("system_admin", ticket)
        .await
        .map_err(|_| anyhow::anyhow!("invalid or expired recovery request"))?;
    let id = record["id"].as_i64().context("no account")?;
    let ver = record["ver"].as_i64().context("no version")?;
    let reference = crypto::hash(ticket);
    let result = rotate(
        s,
        id,
        ver,
        field(&record, "secret"),
        code.trim(),
        &reference,
    )
    .await;
    if result.is_err() {
        s.audit(
            Some(id),
            "maintenance.system_admin_failed",
            Some(&reference),
            "local",
            json!({}),
        )
        .await
        .map_err(|_| anyhow::anyhow!("could not record unsuccessful verification"))?;
    }
    fs::remove_file(path).context("securely discard the consumed local recovery file")?;
    result?;
    println!("验证器已更换，所有设备会话和旧验证方式已失效。请使用原密码和新的动态验证码登录。");
    Ok(())
}
async fn rotate(
    s: &State,
    id: i64,
    ver: i64,
    secret: &str,
    code: &str,
    reference: &str,
) -> Result<()> {
    let key = hex::decode(secret)?;
    let otp = crypto::totp(key.clone(), id.to_string())
        .map_err(|_| anyhow::anyhow!("enrollment unavailable"))?;
    let step = crypto::timestep(&otp, code)
        .map_err(|_| anyhow::anyhow!("verification failed, start a new request"))?;
    let sealed = s
        .seal(&format!("totp:{id}"), &key)
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;
    let mut tx = s.pool.begin().await?;
    let changed = sqlx::query(
        "UPDATE users SET totp=$1,totp_counter=$2,auth_version=auth_version+1
        WHERE id=$3 AND system_admin AND auth_version=$4 AND removed_at IS NULL AND deleting_at IS NULL",
    )
    .bind(sealed)
    .bind(step)
    .bind(id)
    .bind(ver)
    .execute(&mut *tx)
    .await?;
    if changed.rows_affected() != 1 {
        bail!("system administrator or security settings changed, please restart")
    }
    sqlx::query("DELETE FROM recovery_codes WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM account_history WHERE user_id=$1 AND kind='password'")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM passkeys WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO audit(user_id,action,target,ip,detail) VALUES ($1,'security.recovered',$2,'local',$3)")
       .bind(id).bind(reference).bind(json!({"method":"system-admin-maintenance"})).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

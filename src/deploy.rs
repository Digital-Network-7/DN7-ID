//! Create a single isolated deployment. Nothing here contacts a running service.
use crate::{Config, opaque};
use anyhow::{Result, ensure};
use std::{
    env,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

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

pub fn prepare() -> Result<()> {
    let dir = env::var_os("DN7_DEPLOY_DIR").map_or_else(|| PathBuf::from("secrets"), PathBuf::from);
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    if !dir.try_exists()? {
        builder.create(&dir)?;
    }
    ensure!(
        fs::symlink_metadata(&dir)?.is_dir() && fs::read_dir(&dir)?.next().is_none(),
        "deployment requires an empty private directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            fs::metadata(&dir)?.permissions().mode() & 0o077 == 0,
            "deployment directory requires mode 0700"
        );
    }
    let write = |name: &str, value: &str, container_only: bool| -> Result<()> {
        let mut file = private_file(&dir.join(name))?;
        file.write_all(value.as_bytes())?;
        file.sync_all()?;
        // File bind mounts retain host UIDs on Linux. These individual mounts
        // are read by dedicated container users. The host parent stays 0700.
        #[cfg(unix)]
        if container_only {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o444))?;
        }
        Ok(())
    };
    let app = opaque();
    let runtime = opaque();
    let redis = opaque();
    Config::initialize(&dir.join("identity.json"))?;
    write("pg-root", &opaque(), true)?;
    write("pg-app", &app, true)?;
    write("pg-runtime", &runtime, true)?;
    write("init.sql", include_str!("../deploy/init.sql"), true)?;
    write(
        "redis.conf",
        &format!(
            "bind 0.0.0.0\nprotected-mode yes\nrequirepass {redis}\nmaxmemory 512mb\nmaxmemory-policy noeviction\nsave \"\"\nappendonly no\n"
        ),
        true,
    )?;
    write(
        "redis-url",
        &format!("redis://:{redis}@redis:6379/0"),
        false,
    )?;
    write(
        "database-url",
        &format!("postgresql://dn7_runtime:{runtime}@postgres:5432/dn7id"),
        false,
    )?;
    write(
        "migration-url",
        &format!("postgresql://dn7_app:{app}@postgres:5432/dn7id"),
        false,
    )?;
    write(
        "service.env",
        "# 可选配置见 docs/部署与运维.md，邮件密码使用单独文件。\n",
        false,
    )?;
    write("smtp-password", "", false)?;
    write("blocklist.sha256", "", false)?;
    println!("已准备部署资料。请保管验证密钥，并按部署文档配置反向代理。");
    Ok(())
}

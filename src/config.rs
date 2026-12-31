use crate::crypto::{enc, hash, opaque, random};
use anyhow::{Context, Result, ensure};
use jsonwebtoken::EncodingKey;
use openssl::rsa::Rsa;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, env, fs, path::Path};
#[derive(Serialize, Deserialize)]
struct Secrets {
    bootstrap: String,
    key: [u8; 32],
    signing_key: String,
    #[serde(default)]
    next_signing_key: Option<String>,
    #[serde(default)]
    previous_keys: Vec<RetiredKey>,
}
#[derive(Serialize, Deserialize)]
struct RetiredKey {
    until: i64,
    public_pem: String,
}

fn public_jwk<T: openssl::pkey::HasPublic>(key: &Rsa<T>) -> Result<Value> {
    ensure!(key.size() >= 256, "invalid key length");
    let n = enc(key.n().to_vec());
    Ok(
        json!({"kty":"RSA","use":"sig","alg":"RS256","kid":hash(&n),"n":n,"e":enc(key.e().to_vec())}),
    )
}

impl Secrets {
    // Check the same file descriptor used to read the key, including on rotation.
    fn read(file: &fs::File) -> Result<Self> {
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "expected a regular identity file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                matches!(meta.permissions().mode() & 0o7777, 0o400 | 0o600),
                "identity file requires mode 0400 or 0600 and a private mount"
            );
        }
        Ok(serde_json::from_reader(std::io::BufReader::new(file))?)
    }
    fn create() -> Result<Self> {
        let rsa = Rsa::generate(3072)?;
        Ok(Self {
            bootstrap: opaque(),
            next_signing_key: None,
            previous_keys: Vec::new(),
            key: random(),
            signing_key: String::from_utf8(rsa.private_key_to_pem()?)?,
        })
    }
}

pub struct Config {
    pub database: String,
    pub redis: String,
    pub issuer: String,
    pub namespace: String,
    pub(crate) instance_slot: String,
    pub bootstrap: String,
    pub(crate) key: [u8; 32],
    pub(crate) signing: EncodingKey,
    jwks: Vec<(i64, Value)>,
    pub(crate) kid: String,
    pub local: bool,
    pub deny: HashSet<String>,
    pub trusted_proxy: Option<std::net::IpAddr>,
    pub assets: String,
    pub smtp: Option<Mail>,
    pub contract: String,
}
pub struct Mail {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub from: String,
}
fn val(k: &str, default: &str) -> String {
    env::var(k).unwrap_or_else(|_| default.to_owned())
}
pub(crate) fn secret_env(k: &str) -> Result<String> {
    if let Ok(p) = env::var(format!("{k}_FILE")) {
        Ok(fs::read_to_string(p)?.trim_end().to_string())
    } else {
        env::var(k).with_context(|| format!("{k} not configured"))
    }
}
impl Config {
    pub(crate) fn public_keys(&self) -> Vec<Value> {
        let now = chrono::Utc::now().timestamp();
        self.jwks
            .iter()
            .filter(|(until, _)| *until > now)
            .map(|(_, jwk)| jwk.clone())
            .collect()
    }

    pub fn rotate_signing(path: &Path, activate: bool) -> Result<()> {
        let file = fs::File::open(path)?;
        file.try_lock()
            .context("signing material is being updated")?;
        ensure!(
            fs::symlink_metadata(path)?.is_file(),
            "expected a regular secrets file"
        );
        let mut material = Secrets::read(&file)?;
        let now = chrono::Utc::now().timestamp();
        material.previous_keys.retain(|k| k.until > now);
        if activate {
            let next = material
                .next_signing_key
                .take()
                .context("prepare-signing must run first")?;
            let old = Rsa::private_key_from_pem(material.signing_key.as_bytes())?;
            let replacement = Rsa::private_key_from_pem(next.as_bytes())?;
            public_jwk(&replacement)?;
            EncodingKey::from_rsa_pem(next.as_bytes())?;
            material.previous_keys.push(RetiredKey {
                until: now + 31 * 86400,
                public_pem: String::from_utf8(old.public_key_to_pem()?)?,
            });
            material.signing_key = next;
        } else {
            ensure!(
                material.next_signing_key.is_none(),
                "a successor key is already staged"
            );
            material.next_signing_key = Some(String::from_utf8(
                Rsa::generate(3072)?.private_key_to_pem()?,
            )?);
        }
        let temp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let out = opts.open(&temp)?;
        let save = || -> Result<()> {
            serde_json::to_writer_pretty(&out, &material)?;
            out.sync_all()?;
            fs::rename(&temp, path)?;
            Ok(())
        };
        if let Err(e) = save() {
            let _ = fs::remove_file(temp);
            return Err(e);
        }
        Ok(())
    }

    pub fn initialize(path: &Path) -> Result<()> {
        use std::io::Write;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir)?;
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let material = serde_json::to_vec_pretty(&Secrets::create()?)?;
        let mut out = opts.open(path)?;
        out.write_all(&material)?;
        out.sync_all()?;
        Ok(())
    }
    pub fn local_files(
        path: &Path,
        database: String,
        redis: String,
        issuer: String,
    ) -> Result<Self> {
        let c = Self::new(
            database,
            redis,
            issuer,
            Secrets::read(&fs::File::open(path)?)?,
        )?;
        ensure!(c.local, "local files require localhost");
        Ok(c)
    }
    pub fn development(database: String, redis: String, issuer: String) -> Result<Self> {
        let c = Self::new(database, redis, issuer, Secrets::create()?)?;
        ensure!(c.local, "ephemeral test secrets require a loopback issuer");
        Ok(c)
    }
    fn new(database: String, redis: String, issuer: String, s: Secrets) -> Result<Self> {
        let url = url::Url::parse(&issuer)?;
        let local = url.domain() == Some("localhost");
        ensure!(
            url.origin().ascii_serialization() == issuer
                && (issuer == "https://id.dn7.cn" || local),
            "use https://id.dn7.cn or a localhost development origin with WebAuthn"
        );
        ensure!(
            s.bootstrap.len() >= 32 && s.key != [0u8; 32],
            "invalid secrets"
        );
        let key = Rsa::private_key_from_pem(s.signing_key.as_bytes())?;
        ensure!(key.size() >= 256, "invalid key length");
        let jwk = public_jwk(&key)?;
        let kid = jwk["kid"].as_str().context("missing key ID")?.to_string();
        let mut jwks = vec![(i64::MAX, jwk)];
        if let Some(next) = s.next_signing_key {
            jwks.push((
                i64::MAX,
                public_jwk(&Rsa::private_key_from_pem(next.as_bytes())?)?,
            ));
        }
        for retired in s.previous_keys {
            jwks.push((
                retired.until,
                public_jwk(&Rsa::public_key_from_pem(retired.public_pem.as_bytes())?)?,
            ));
        }
        let signing = EncodingKey::from_rsa_pem(s.signing_key.as_bytes())?;
        let deny = include_str!("../config/blocked-passwords.txt")
            .lines()
            .filter(|s| !s.is_empty())
            .map(|v| hex::encode(Sha256::digest(v.as_bytes())))
            .collect();
        Ok(Self {
            database,
            redis,
            issuer,
            instance_slot: "primary".into(),
            namespace: if local { "dn7dev" } else { "dn7" }.into(),
            bootstrap: s.bootstrap,
            key: s.key,
            signing,
            jwks,
            kid,
            local,
            deny,
            assets: "web/dist".into(),
            trusted_proxy: None,
            smtp: None,
            contract: "2026-12-30".into(),
        })
    }
    pub fn read() -> Result<Self> {
        let file = val("DN7_SECRETS", "secrets/identity.json");
        let keys = Secrets::read(
            &fs::File::open(&file).context("identity secrets missing, run dn7-id init first")?,
        )?;
        let mut c = Self::new(
            secret_env("DATABASE_URL")?,
            secret_env("REDIS_URL")?,
            val("DN7_ISSUER", "https://id.dn7.cn"),
            keys,
        )?;
        c.instance_slot = val("DN7_ID_INSTANCE", "primary");
        ensure!(
            (1..=64).contains(&c.instance_slot.len())
                && c.instance_slot
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
            "invalid DN7_ID_INSTANCE"
        );
        c.assets = val("DN7_ASSETS", "web/dist");
        c.trusted_proxy = env::var("DN7_TRUSTED_PROXY")
            .ok()
            .map(|s| s.parse())
            .transpose()?;
        c.contract = val("DN7_TERMS_VERSION", "2026-12-30");
        if let Ok(file) = env::var("DN7_BLOCKLIST") {
            for line in fs::read_to_string(file)?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                ensure!(
                    line.len() == 64 && line.bytes().all(|b| b.is_ascii_hexdigit()),
                    "invalid local password list"
                );
                c.deny.insert(line.to_ascii_lowercase());
            }
        }
        if let Ok(host) = env::var("SMTP_HOST") {
            let mail = Mail {
                host,
                port: val("SMTP_PORT", "465").parse()?,
                user: env::var("SMTP_USER")?,
                password: secret_env("SMTP_PASSWORD")?,
                from: env::var("SMTP_FROM")?,
            };
            ensure!(
                !mail.host.trim().is_empty()
                    && mail.port > 0
                    && !mail.user.is_empty()
                    && !mail.password.is_empty()
                    && mail.from.parse::<lettre::message::Mailbox>().is_ok(),
                "check SMTP host, credentials and sender"
            );
            c.smtp = Some(mail);
        }
        Ok(c)
    }
}

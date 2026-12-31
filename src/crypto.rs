use crate::{Result, State, bad, busy, incorrect};
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, TOTP};
pub fn random<const N: usize>() -> [u8; N] {
    let mut v = [0; N];
    OsRng.fill_bytes(&mut v);
    v
}
pub fn enc(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}
pub fn opaque() -> String {
    enc(random::<32>())
}
pub fn hash(s: &str) -> String {
    enc(Sha256::digest(s.as_bytes()))
}
pub fn equal(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
pub fn totp(secret: Vec<u8>, label: String) -> Result<TOTP> {
    TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret,
        Some("DN7 ID".into()),
        label,
    )
    .map_err(|_| busy())
}
pub fn timestep(t: &TOTP, code: &str) -> Result<i64> {
    let n = chrono::Utc::now().timestamp() / 30;
    for step in [n, n - 1, n + 1] {
        if equal(&t.generate(step as u64 * 30), code) {
            return Ok(step);
        }
    }
    Err(incorrect())
}
pub fn hash_sync(input: &str) -> Result<String> {
    Argon2::default()
        .hash_password(input.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|v| v.to_string())
        .map_err(|_| busy())
}
impl State {
    pub(crate) fn seal(&self, context: &str, data: &[u8]) -> Result<String> {
        let iv = random::<12>();
        let encrypted = Aes256Gcm::new((&self.cfg.key).into())
            .encrypt(
                (&iv).into(),
                Payload {
                    msg: data,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| busy())?;
        Ok(enc([&iv[..], &encrypted].concat()))
    }
    pub(crate) fn open(&self, context: &str, value: &str) -> Result<Vec<u8>> {
        let data = URL_SAFE_NO_PAD.decode(value).map_err(|_| busy())?;
        if data.len() < 28 {
            return Err(busy());
        }
        Aes256Gcm::new((&self.cfg.key).into())
            .decrypt(
                (&data[..12]).into(),
                Payload {
                    msg: &data[12..],
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| busy())
    }
    async fn password_work<T: Send + 'static>(
        &self,
        source: Option<&str>,
        f: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let slot = self.passwords.reserve(source).await?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            f()
        })
        .await
        .map_err(|_| busy())?
    }
    pub(crate) async fn password_hash(
        &self,
        pw: &str,
        name: &str,
        source: Option<&str>,
    ) -> Result<String> {
        let lower = pw.to_lowercase();
        if !(6..=128).contains(&pw.chars().count())
            || pw.trim().is_empty()
            || lower == name.to_lowercase()
            || lower.chars().all(|c| lower.starts_with(c))
            || [
                "01234567890123456789",
                "1234567890",
                "9876543210",
                "abcdefghijklmnopqrstuvwxyz",
                "qwertyuiop",
                "asdfghjkl",
            ]
            .iter()
            .any(|v| v.contains(&lower))
            || self
                .cfg
                .deny
                .contains(&hex::encode(Sha256::digest(lower.as_bytes())))
            || self
                .cfg
                .deny
                .contains(&hex::encode(Sha256::digest(pw.as_bytes())))
        {
            return Err(bad("密码应为 6 至 128 个字符，请避开常见或泄露的密码"));
        }
        let s = pw.to_owned();
        self.password_work(source, move || hash_sync(&s)).await
    }
    pub(crate) async fn verify_password(&self, pw: &str, encoded: Option<&str>) -> Result<()> {
        self.verify_budget(None, pw, encoded).await
    }
    pub(crate) async fn verify_login_password(
        &self,
        source: &str,
        pw: &str,
        encoded: Option<&str>,
    ) -> Result<()> {
        self.verify_budget(Some(source), pw, encoded).await
    }
    async fn verify_budget(
        &self,
        source: Option<&str>,
        pw: &str,
        encoded: Option<&str>,
    ) -> Result<()> {
        if pw.len() > 512 {
            return Err(incorrect());
        }
        let found = encoded.is_some();
        let stored = encoded.unwrap_or(&self.dummy).to_owned();
        let s = pw.to_string();
        self.password_work(source, move || {
            let parsed = PasswordHash::new(&stored).map_err(|_| busy())?;
            if Argon2::default()
                .verify_password(s.as_bytes(), &parsed)
                .is_ok()
                && found
            {
                Ok(())
            } else {
                Err(incorrect())
            }
        })
        .await
    }
}

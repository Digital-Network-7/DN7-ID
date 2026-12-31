use super::*;
use url::Url;

#[derive(Deserialize, serde::Serialize, PartialEq)]
#[serde(default)]
pub(super) struct Settings {
    pub service_key: String,
    pub login_enabled: bool,
    pub can_call: bool,
    pub can_provide: bool,
    pub api_url: String,
    pub debug_api_url: String,
    pub source_verify_url: String,
    pub debug_verify_url: String,
    pub manual_origins: Vec<String>,
    pub capabilities: Vec<String>,
    pub protocol_version: i32,
    pub min_protocol_version: i32,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            service_key: String::new(),
            login_enabled: true,
            can_call: false,
            can_provide: false,
            api_url: String::new(),
            debug_api_url: String::new(),
            source_verify_url: String::new(),
            debug_verify_url: String::new(),
            manual_origins: vec![],
            capabilities: vec![],
            protocol_version: 1,
            min_protocol_version: 1,
        }
    }
}
pub(crate) fn origin(address: &str) -> Option<String> {
    let url = Url::parse(address).ok()?;
    let host = url.domain()?;
    (url.scheme() == "https"
        && (host == "dn7.cn" || host.ends_with(".dn7.cn"))
        && host != "id.dn7.cn"
        && url.username().is_empty()
        && url.password().is_none()
        && host.len() <= 253
        && host.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then(|| url.origin().ascii_serialization())
}
impl Settings {
    pub fn check_key(&self, key: &str) -> Result<()> {
        if self.service_key != key {
            return Err(conflict("服务标识创建后不可修改"));
        }
        Ok(())
    }
    pub fn normalize(
        &mut self,
        mode: &str,
        local: bool,
        home: &str,
        callbacks: &[String],
    ) -> Result<()> {
        if mode != "internal" {
            if *self != Self::default() {
                return Err(bad("授权应用不支持内部服务配置"));
            }
            return Ok(());
        }
        let k = &self.service_key;
        if !(3..=32).contains(&k.len())
            || !k.as_bytes()[0].is_ascii_lowercase()
            || !k
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(bad(
                "服务标识应为 3 至 32 位小写字母、数字或短横线，以字母开头",
            ));
        }
        if self.manual_origins.len() > 32
            || self
                .manual_origins
                .iter()
                .any(|o| origin(o).as_ref() != Some(o))
        {
            return Err(bad("请填写准确的 DN7 HTTPS 来源地址"));
        }
        if !(1..=65535).contains(&self.protocol_version)
            || !(1..=self.protocol_version).contains(&self.min_protocol_version)
            || self.capabilities.len() > 64
            || self.capabilities.iter().any(|c| {
                c.is_empty()
                    || c.len() > 64
                    || !c.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)
                    })
            })
        {
            return Err(bad("请检查服务能力及协议版本"));
        }
        for (v, verify) in [
            (&self.api_url, false),
            (&self.debug_api_url, false),
            (&self.source_verify_url, true),
            (&self.debug_verify_url, true),
        ] {
            if v.is_empty() {
                continue;
            }
            let address = Url::parse(v).map_err(|_| bad("请检查服务地址"))?;
            if !debug::ordinary_callback(v, local && !verify)
                || address.query().is_some()
                || address.fragment().is_some()
                || verify
                    && (address.scheme() != "https"
                        || address.port_or_known_default() != Some(443)
                        || address.path() != "/api/dn7/session/verify")
            {
                return Err(bad("请检查服务地址"));
            }
        }
        // Compare parsed origins, including the implicit home fallback and
        // default ports. A separate path on a production host is not isolated.
        let production = [home, self.api_url.as_str(), self.source_verify_url.as_str()]
            .into_iter()
            .chain(
                callbacks
                    .iter()
                    .chain(&self.manual_origins)
                    .map(String::as_str),
            )
            .filter_map(|s| Url::parse(s).ok().map(|u| u.origin()))
            .collect::<Vec<_>>();
        for debug in [&self.debug_api_url, &self.debug_verify_url] {
            if !debug.is_empty()
                && Url::parse(debug).is_ok_and(|u| production.contains(&u.origin()))
            {
                return Err(bad("调试地址必须与正式地址分开"));
            }
        }
        self.manual_origins.sort();
        self.manual_origins.dedup();
        self.capabilities.sort();
        self.capabilities.dedup();
        Ok(())
    }
}

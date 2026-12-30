//! OIDC Core 8.1. A sector is the host, never a whole callback URL.
use crate::{Result, bad, rules};
use std::time::Duration;
use url::Url;

fn host(uri: &str) -> Result<String> {
    Url::parse(uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .ok_or_else(|| bad("无法确定标识域"))
}

pub(super) fn identifier(callbacks: &[String], uri: &str) -> Result<String> {
    if !uri.is_empty() {
        if !rules::valid_callback(uri, false)
            || !Url::parse(uri).is_ok_and(|url| url.port_or_known_default() == Some(443))
        {
            return Err(bad("标识域配置文件必须使用 HTTPS 443 地址"));
        }
        return host(uri);
    }
    let (first, rest) = callbacks
        .split_first()
        .ok_or_else(|| bad("需要登录回调地址"))?;
    let site = host(first)?;
    for cb in rest {
        if host(cb)? != site {
            return Err(bad("回调跨多个域名，请提供标识域配置文件地址"));
        }
    }
    Ok(site)
}

fn covers(body: &[u8], callbacks: &[String]) -> bool {
    serde_json::from_slice::<Vec<String>>(body)
        .is_ok_and(|listed| callbacks.iter().all(|cb| listed.contains(cb)))
}

async fn fetch(uri: &str) -> anyhow::Result<Vec<u8>> {
    let url = Url::parse(uri)?;
    let mut response = crate::outbound::client(&url).await?.get(url).send().await?;
    anyhow::ensure!(response.status().is_success());
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(bytes.len() + chunk.len() <= 128 * 1024);
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) async fn verify(uri: &str, callbacks: &[String]) -> Result<()> {
    match tokio::time::timeout(Duration::from_secs(7), fetch(uri)).await {
        Ok(Ok(body)) if covers(&body, callbacks) => Ok(()),
        Ok(Ok(_)) => Err(bad("标识域配置文件须为包含全部登录回调地址的 JSON 数组")),
        _ => Err(bad("无法读取标识域配置文件，请检查域名、HTTPS 和文件大小")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registration_modes_sector_matches_exact_callbacks() {
        let mut list = vec![
            "https://a.example/return".to_owned(),
            "https://A.example/second".to_owned(),
        ];
        assert_eq!(identifier(&list, "").unwrap(), "a.example");
        list.push("https://b.example/finish".to_owned());
        assert!(identifier(&list, "").is_err());
        assert!(identifier(&list, "http://a.example/config").is_err());
        assert_eq!(
            identifier(&list, "https://Example.org/sector.json").unwrap(),
            "example.org"
        );
        let file = serde_json::to_vec(&list).unwrap();
        assert!(covers(&file, &list));
        list[0].push('/');
        assert!(!covers(&file, &list));
    }
}

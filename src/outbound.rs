//! Build a short-lived HTTPS client for a validated, pinned public destination.
use std::time::Duration;

pub(crate) async fn client(url: &url::Url) -> anyhow::Result<reqwest::Client> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("missing delivery host"))?;
    anyhow::ensure!(
        url.scheme() == "https" && url.port_or_known_default() == Some(443),
        "https port required"
    );
    let target = tokio::net::lookup_host((host, 443))
        .await?
        .find(|addr| match addr.ip() {
            std::net::IpAddr::V4(ip) => {
                let [a, b, _, _] = ip.octets();
                !(ip.is_private()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_documentation()
                    || a == 0
                    || a >= 224
                    || a == 100 && (64..128).contains(&b)
                    || a == 192 && b == 0
                    || a == 198 && (18..20).contains(&b))
            }
            std::net::IpAddr::V6(ip) => {
                ip.segments()[0] & 0xe000 == 0x2000
                    && ip.segments()[0] != 0x2002
                    && !(ip.segments()[0] == 0x2001
                        && (ip.segments()[1] < 0x200 || ip.segments()[1] == 0xdb8))
            }
        })
        .ok_or_else(|| anyhow::anyhow!("delivery target unavailable"))?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(host, target)
        .build()?;
    Ok(http)
}

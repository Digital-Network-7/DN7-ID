//! Only the registered source may answer for a service-owned login. The
//! callback has no reusable user credentials and must never call us back.
use super::*;

fn check_response(bytes: &[u8], nonce: &str, generation: i64) -> Result<bool> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| busy())?;
    if v["request_id"] != nonce {
        return Err(busy());
    }
    if v["active"] == false {
        return Ok(false);
    }
    if v["active"] != true {
        return Err(busy());
    }
    Ok(v["session_version"].as_i64().ok_or_else(busy)? == generation)
}
async fn bounded(f: impl std::future::Future<Output = Result<bool>>) -> Result<bool> {
    tokio::time::timeout(Duration::from_secs(2), f)
        .await
        .map_err(|_| busy())?
}
pub(super) async fn verify(s: &State, info: &delegations::Live) -> Result<bool> {
    if info.verify_url.is_empty() {
        // This mode is only for applications whose local login is the
        // ID grant itself. They must end that grant before local sign-out.
        return if info.debug { Err(denied()) } else { Ok(true) };
    }
    bounded(async {
        let url=url::Url::parse(&info.verify_url).map_err(|_|busy())?;
        let client=outbound::client(&url).await.map_err(|_|busy())?;
        let now=Utc::now().timestamp();
        let nonce=opaque();
        let assertion=oidc::sign_service(&s.cfg,json!({
            "iss":s.cfg.issuer,"aud":info.caller_id,"iat":now,"exp":now+20,"jti":nonce,
            "sub":info.user_id.to_string(),"source_session_id":info.session_id,
            "session_version":info.generation,"target_id":info.target_id,"environment":environment(info.debug),
            "htu":url.as_str(),"htm":"POST"
        }),"dn7-session-check+jwt").await?;
        let mut response=client.post(url).header("Content-Type","application/jwt")
            .header("Accept","application/json").body(assertion).send().await.map_err(|_|busy())?;
        if response.status()!=reqwest::StatusCode::OK ||response.content_length().is_some_and(|n|n>2048){return Err(busy());}
        let mut bytes=Vec::new();
        while let Some(part)=response.chunk().await.map_err(|_|busy())? {
            if bytes.len()+part.len()>2048{return Err(busy());}
            bytes.extend_from_slice(&part);
        }
        check_response(&bytes,&nonce,info.generation)
    }).await
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn app14_delegation_deadline_and_binding() {
        let response = br#"{"request_id":"unique","active":true,"session_version":11}"#;
        assert!(matches!(check_response(response, "unique", 11), Ok(true)));
        assert!(matches!(check_response(response, "unique", 12), Ok(false)));
        assert!(check_response(response, "other", 11).is_err());
        assert!(check_response(b"{}", "other", 11).is_err());
        assert!(matches!(
            bounded(std::future::pending()).await,
            Err(Error(StatusCode::SERVICE_UNAVAILABLE, _, _))
        ));
    }
}

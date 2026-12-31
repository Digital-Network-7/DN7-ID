//! Backends POST to the fixed provider endpoints without following redirects.
//! Only an opaque ID-hosted ticket URL may pass into the browser.
use super::*;
use reqwest::{StatusCode, header::LOCATION};

fn ticket_url(issuer: &str, location: &str, path: &str) -> Result<String> {
    if !location
        .strip_prefix(path)
        .and_then(|s| s.strip_prefix("?request="))
        .is_some_and(opaque)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(format!("{issuer}{location}"))
}
impl Client {
    async fn ticket_location(&self, path: &str, fields: &[(&str, String)]) -> Result<String> {
        self.discover().await?;
        let response = self
            .req(Method::POST, path)
            .form(fields)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        if response.headers().contains_key("x-dn7-mock") {
            return Err(Error::InvalidResponse);
        }
        match response.status() {
            StatusCode::SEE_OTHER => (),
            StatusCode::TOO_MANY_REQUESTS => return Err(Error::RateLimited),
            StatusCode::FORBIDDEN => return Err(Error::AccessDenied),
            StatusCode::BAD_REQUEST => return Err(Error::InvalidInput),
            s if s.is_server_error() => return Err(Error::Unavailable),
            _ => return Err(Error::InvalidResponse),
        }
        let mut locations = response.headers().get_all(LOCATION).iter();
        let location = locations
            .next()
            .and_then(|h| h.to_str().ok())
            .ok_or(Error::InvalidResponse)?;
        if locations.next().is_some() || location.len() > 8192 {
            return Err(Error::InvalidResponse);
        }
        Ok(location.into())
    }
    /// Preferred full-page fallback. Send only `url` to the browser after
    /// storing `pending` against the initiating app browser session.
    pub async fn authorization_ticket(
        &self,
        scopes: &[Scope],
        screen: Screen,
    ) -> Result<Authorization> {
        let p = self.pending(false);
        let mut pairs = self.pairs(&p, scopes, screen);
        pairs.push(("client_id", self.client_id().into()));
        let loc = self.ticket_location("/oauth/authorize", &pairs).await?;
        // A rejected authorization can return directly to the exact callback.
        // Classify it locally, without navigating to any supplied Location.
        if let Some(rest) = loc
            .strip_prefix(&p.callback)
            .and_then(|r| r.strip_prefix(if p.callback.contains('?') { '&' } else { '?' }))
        {
            let values = parse_query(rest)?;
            let get = |k: &str| values.get(k).map(|v| v.as_ref()).unwrap_or("");
            if get("iss") == self.issuer()
                && same(get("state"), &p.state)
                && !values.contains_key("code")
            {
                return Err(match get("error") {
                    "access_denied" => Error::AccessDenied,
                    "invalid_request" | "invalid_scope" => Error::InvalidInput,
                    _ => Error::InvalidResponse,
                });
            }
            return Err(Error::InvalidProof);
        }
        Ok(Authorization {
            url: ticket_url(self.issuer(), &loc, "/authorize")?,
            pending: p,
        })
    }

    /// ID-hosted confirmation, bound to this login by a server-to-server ID
    /// token hint. Use only a pre-registered callback from application config.
    pub async fn end_session_ticket(
        &self,
        session: &Session,
        registered_callback: &str,
    ) -> Result<LogoutRedirect> {
        self.check_logout(session)?;
        let pending = LogoutState::new(registered_callback)?;
        let loc = self
            .ticket_location(
                "/logout",
                &[
                    ("client_id", self.client_id().into()),
                    ("post_logout_redirect_uri", registered_callback.to_owned()),
                    ("state", pending.state.clone()),
                    ("id_token_hint", session.id_token.clone()),
                ],
            )
            .await?;
        Ok(LogoutRedirect {
            url: ticket_url(self.issuer(), &loc, "/logout/confirm")?,
            pending,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_fixed_path_and_one_opaque_ticket_are_allowed() {
        let path = "/authorize";
        let id = random();
        let target = format!("{path}?request={id}");
        assert_eq!(
            ticket_url(ISSUER, &target, path),
            Ok(format!("{ISSUER}{target}"))
        );
        for other in [
            format!("/{target}"),
            format!("{ISSUER}{target}"),
            format!("{target}&request={id}"),
            format!("{target}#"),
            format!("/logout/confirm?request={id}"),
        ] {
            assert_eq!(
                ticket_url(ISSUER, &other, path),
                Err(Error::InvalidResponse)
            );
        }
    }
}

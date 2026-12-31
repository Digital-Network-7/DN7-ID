//! Server-side custom sign-in adapter. The web framework must check the exact
//! request Origin and CSRF token, and identify a guest via a host-only cookie.
//! Keep Pending server-side for at most 300 seconds and atomically take it by
//! (guest, request) before completing. Never log request or token bodies.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use reqwest::{Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use uuid::Uuid;

const ISSUER: &str = "https://id.dn7.cn";

pub struct App {
    http: Client,
    client: String,
    secret: String,
    callback: String,
}

pub struct Pending {
    guest: Uuid,
    request: String,
    state: String,
    nonce: String,
    verifier: String,
    started: Instant,
}

#[derive(Serialize, Deserialize)]
pub struct Descriptor {
    request: String,
    origin: String,
    action: String,
    ui: String,
    debug: bool,
    expires_in: u64,
}

#[derive(Deserialize)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    pub id_token: String,
}

fn random() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

impl App {
    pub fn new(client: String, secret: String, callback: String) -> Result<Self> {
        let http = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .timeout(Duration::from_secs(8))
            .build()?;
        ensure!(url::Url::parse(&callback)?.scheme() == "https");
        Ok(Self {
            http,
            client,
            secret,
            callback,
        })
    }

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> Result<Value> {
        let r = self
            .http
            .post(format!("{ISSUER}{path}"))
            .basic_auth(&self.client, Some(&self.secret))
            .form(fields)
            .send()
            .await?;
        ensure!(r.status().is_success(), "ID returned {}", r.status());
        Ok(r.json().await?)
    }

    // POST /auth/dn7/start. The application chooses its own credentials,
    // origin and callback. Only serialize Descriptor to the browser.
    pub async fn start(&self, guest: Uuid, signup: bool) -> Result<(Descriptor, Pending)> {
        let (verifier, state, nonce) = (random(), random(), random());
        let started = Instant::now();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let reply = self
            .post(
                "/api/v1/app/browser",
                &[
                    ("action", "login"),
                    ("ui", "custom"),
                    ("response_type", "code"),
                    ("screen_hint", if signup { "signup" } else { "login" }),
                    ("scope", "openid"),
                    ("state", &state),
                    ("nonce", &nonce),
                    ("redirect_uri", &self.callback),
                    ("code_challenge_method", "S256"),
                    ("code_challenge", &challenge),
                ],
            )
            .await?;
        let desc: Descriptor = serde_json::from_value(reply)?;
        ensure!(
            desc.origin
                == url::Url::parse(&self.callback)?
                    .origin()
                    .ascii_serialization()
        );
        ensure!(desc.ui == "custom" && desc.action == "login" && desc.request.len() == 43);
        let pending = Pending {
            guest,
            request: desc.request.clone(),
            state,
            nonce,
            verifier,
            started,
        };
        Ok((desc, pending))
    }

    // POST /auth/dn7/complete. On success atomically replace the guest with
    // a fresh app session. Store tokens only on the server and return HTTP 204.
    pub async fn complete(
        &self,
        guest: Uuid,
        pending: Pending,
        request: &str,
        receipt: &str,
    ) -> Result<(i64, Tokens)> {
        ensure!(guest == pending.guest && pending.request == request && receipt.len() == 43);
        ensure!(pending.started.elapsed() < Duration::from_secs(300));
        let result = self
            .post(
                "/api/v1/app/browser/result",
                &[("request", request), ("receipt", receipt)],
            )
            .await?;
        ensure!(
            result["action"] == "login"
                && result["iss"] == ISSUER
                && result["state"] == pending.state
        );
        let code = result["code"]
            .as_str()
            .context("Missing authorization code")?;
        let tokens: Tokens = serde_json::from_value(
            self.post(
                "/oauth/token",
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("code_verifier", &pending.verifier),
                    ("redirect_uri", &self.callback),
                ],
            )
            .await?,
        )?;
        let header = decode_header(&tokens.id_token)?;
        ensure!(header.alg == Algorithm::RS256);
        let kid = header.kid.context("Missing kid")?;
        // Cache by issuer and kid in production, refreshing on rotation.
        let keys: JwkSet = self
            .http
            .get(format!("{ISSUER}/oauth/jwks"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let key = DecodingKey::from_jwk(keys.find(&kid).context("Unknown key")?)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[&self.client]);
        validation.set_required_spec_claims(&["exp", "sub", "aud", "iss"]);
        validation.leeway = 10;
        let claims = decode::<Value>(&tokens.id_token, &key, &validation)?.claims;
        ensure!(claims["nonce"] == pending.nonce && claims["aud"] == self.client);
        ensure!(
            claims["iat"]
                .as_i64()
                .is_some_and(|i| i <= chrono::Utc::now().timestamp() + 10)
        );
        let user = claims["sub"]
            .as_str()
            .context("Missing sub")?
            .parse::<i64>()?;
        let active = self
            .post("/oauth/introspect", &[("token", &tokens.access_token)])
            .await?;
        ensure!(
            active["active"] == true
                && active["client_id"] == self.client
                && active["iss"] == ISSUER
        );
        ensure!(
            user > 0
                && active["sub"] == claims["sub"]
                && claims["sid"].is_string()
                && active["sid"] == claims["sid"]
        );
        Ok((user, tokens))
    }
}

fn main() {
    println!("Import App in your backend. See https://id.dn7.cn/docs?type=internal#backend");
}

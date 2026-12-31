//! User-initiated settings only. The destination selects the operation; neither
//! client-supplied levels nor an OIDC authentication timestamp confer access.
use crate::session::Viewer;
use crate::*;
use axum::{extract::State as S, routing::post};
use sqlx::Row;
use webauthn_rs::prelude::{Passkey, PasskeyAuthentication, PublicKeyCredential};

#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Action {
    Username,
    Email,
    Totp,
    TotpRemove,
    Password,
    PasskeyAdd,
    PasskeyRemove,
    PasskeyEnable,
    Codes,
    Delete,
    Compromised,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Basic,
    Strong,
    Fresh,
}

impl Action {
    fn level(self, me: &Viewer) -> Level {
        match self {
            Self::Username => Level::Basic,
            Self::Email if me.email.is_none() => Level::Strong,
            Self::Totp if !me.totp_enabled => Level::Strong,
            _ => Level::Fresh,
        }
    }
    fn target(self, raw: &str) -> Result<String> {
        match self {
            Self::Username => {
                let data = json!({"username":raw});
                Ok(auth::username(&data)?.to_owned())
            }
            Self::Email => mail::valid_mail(raw),
            Self::PasskeyRemove | Self::PasskeyEnable => Ok(Uuid::parse_str(raw)
                .map_err(|_| invalid_ticket())?
                .to_string()),
            _ if raw.is_empty() => Ok(String::new()),
            _ => Err(invalid_ticket()),
        }
    }
}

pub(super) fn context(s: &State, h: &HeaderMap, version: i64) -> String {
    risk::tag(
        s,
        "account-verification",
        &json!([version, risk::device(s, h), ip(h), head(h, "user-agent")]).to_string(),
    )
}

// A risky sign-in invalidates outstanding approvals, even in other tabs.
pub(super) async fn restrict(s: &State, id: i64) -> Result<()> {
    sqlx::query(
        "UPDATE sessions SET proof_epoch=proof_epoch+1,proof_restricted=true,
        verified_at=NULL,strong_at=NULL,proof_context=NULL WHERE user_id=$1",
    )
    .bind(id)
    .execute(&s.pool)
    .await?;
    Ok(())
}

// Read with the normal session lookup. None of these fields are serialized
// into the user profile or included in OIDC tokens.
#[derive(Clone, sqlx::FromRow)]
pub(crate) struct Window {
    pub proof_epoch: i64,
    proof_context: Option<String>,
    proof_restricted: bool,
    verified: bool,
    strong: bool,
}

pub(super) fn setup_binding(s: &State, h: &HeaderMap, me: &Viewer) -> Value {
    json!([
        me.id,
        me.sid,
        me.window.proof_epoch,
        context(s, h, me.auth_version)
    ])
}

struct Operation {
    action: Action,
    target: String,
    level: Level,
    recent: bool,
    context: String,
    epoch: i64,
    restricted: bool,
}
impl Operation {
    fn parse(s: &State, h: &HeaderMap, me: &Viewer, v: &Value) -> Result<Self> {
        let action = serde_json::from_value(v["action"].clone()).map_err(|_| invalid_ticket())?;
        Self::load(s, h, me, action, field(v, "target"))
    }
    fn load(s: &State, h: &HeaderMap, me: &Viewer, action: Action, raw: &str) -> Result<Self> {
        if action == Action::PasskeyEnable {
            security::allow_exemption(me)?;
        }
        let target = action.target(raw)?;
        let level = action.level(me);
        let context = context(s, h, me.auth_version);
        let window = &me.window;
        let restricted = window.proof_restricted;
        let recent = !restricted
            && window.proof_context.as_ref() == Some(&context)
            && match level {
                Level::Basic => window.verified,
                Level::Strong => window.strong,
                Level::Fresh => false,
            };
        Ok(Self {
            action,
            target,
            level,
            context,
            epoch: window.proof_epoch,
            restricted,
            recent,
        })
    }
    fn binding(&self, me: &Viewer) -> Value {
        json!([
            me.id,
            me.sid,
            me.auth_version,
            self.context,
            self.epoch,
            self.action,
            self.target
        ])
    }
    fn exclude(&self) -> Option<Uuid> {
        if self.action == Action::PasskeyRemove {
            Uuid::parse_str(&self.target).ok()
        } else {
            None
        }
    }
    fn methods(&self, me: &Viewer) -> Vec<&'static str> {
        let mut choices = Vec::with_capacity(3);
        if !self.restricted && me.passkeys > i64::from(self.exclude().is_some()) {
            choices.push("passkey");
        }
        if self.level == Level::Basic && !self.restricted {
            if me.totp_enabled {
                choices.push("otp");
            }
            choices.push("password");
        } else if me.totp_enabled {
            choices.push("password_otp");
        } else if !me.system_admin && !me.operator {
            choices.push("password");
        }
        choices
    }
    async fn remember(&self, s: &State, me: &Viewer) -> Result<()> {
        // Reconfirming a basic action cannot renew or transplant a stronger proof.
        let r = sqlx::query(
            "UPDATE sessions se SET verified_at=now(),proof_context=$3,
            strong_at=CASE WHEN $4 THEN now() WHEN proof_context=$3 THEN strong_at END,
            proof_restricted=false
            FROM users u WHERE se.sid=$1 AND se.user_id=$2 AND u.id=se.user_id
            AND u.auth_version=$5 AND se.proof_epoch=$6 AND se.expires_at>now()",
        )
        .bind(&me.sid)
        .bind(me.id)
        .bind(&self.context)
        .bind(self.level != Level::Basic || self.restricted)
        .bind(me.auth_version)
        .bind(self.epoch)
        .execute(&s.pool)
        .await?;
        if r.rows_affected() != 1 {
            return Err(invalid_ticket());
        }
        Ok(())
    }
}

pub(crate) async fn require(
    s: &State,
    h: &HeaderMap,
    me: &Viewer,
    v: &Value,
    action: Action,
    target: &str,
) -> Result<()> {
    // Older open tabs can still submit the full original challenge. Explicit
    // credentials or tickets are never silently replaced by cached approval.
    if v.get("verification").is_none() && (v.get("password").is_some() || v.get("otp").is_some()) {
        return account::fresh(s, h, me, v).await;
    }
    let op = Operation::load(s, h, me, action, target)?;
    if v.get("verification").is_some() {
        let proof = s.take("account-proof", field(v, "verification")).await?;
        if proof == op.binding(me) {
            return Ok(());
        }
    } else if op.recent {
        return Ok(());
    }
    Err(invalid_ticket())
}

async fn start(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let op = Operation::parse(&s, &h, &me, &v)?;
    let methods = if op.recent { vec![] } else { op.methods(&me) };
    Ok(Json(json!({"required":!op.recent,"methods":methods})))
}

async fn challenge(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let op = Operation::parse(&s, &h, &me, &v)?;
    if !op.methods(&me).contains(&"passkey") {
        return Err(invalid_ticket());
    }
    s.rate("account-key", &me.id.to_string(), 20, 300).await?;
    let keys = sqlx::query_scalar::<_, sqlx::types::Json<Passkey>>(
        "SELECT data FROM passkeys WHERE user_id=$1 AND id IS DISTINCT FROM $2 ORDER BY id",
    )
    .bind(me.id)
    .bind(op.exclude())
    .fetch_all(&s.pool)
    .await?
    .into_iter()
    .map(|k| k.0)
    .collect::<Vec<_>>();
    if keys.is_empty() {
        return Err(invalid_ticket());
    }
    let (mut options, state) = s
        .webauthn
        .start_passkey_authentication(&keys)
        .map_err(|_| busy())?;
    options.public_key.timeout = Some(180000);
    let mut revisions = json!({});
    for key in &keys {
        revisions[crypto::enc(key.cred_id())] = json!(hash(&serde_json::to_string(key)?));
    }
    let ticket = s
        .ticket(
            "account-key",
            &json!({"binding":op.binding(&me),"state":state,"keys":revisions}),
            180,
        )
        .await?;
    Ok(Json(json!({"options":options,"ticket":ticket})))
}

fn key_failed() -> Error {
    Error(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "通行密钥验证未完成，请重试或使用其他方式。",
    )
}

async fn confirm_key(s: &State, me: &Viewer, op: &Operation, v: &Value) -> Result<()> {
    let data = s.take("account-key", field(v, "ticket")).await?;
    if data["binding"] != op.binding(me) {
        return Err(invalid_ticket());
    }
    let state: PasskeyAuthentication = serde_json::from_value(data["state"].clone())?;
    let response: PublicKeyCredential =
        serde_json::from_value(v["credential"].clone()).map_err(|_| key_failed())?;
    if response.type_ != "public-key" {
        return Err(key_failed());
    }
    let result = s
        .webauthn
        .finish_passkey_authentication(&response, &state)
        .map_err(|_| key_failed())?;
    if !result.user_verified() || result.cred_id().as_slice() != response.get_credential_id() {
        return Err(key_failed());
    }
    let credential = crypto::enc(result.cred_id());
    let mut tx = s.pool.begin().await?;
    security::lock_account(&mut tx, me).await?;
    let row = sqlx::query(
        "SELECT k.id,k.data,u.handle FROM passkeys k JOIN users u ON u.id=k.user_id
        WHERE k.user_id=$1 AND k.credential=$2 AND k.id IS DISTINCT FROM $3 FOR UPDATE OF k",
    )
    .bind(me.id)
    .bind(&credential)
    .bind(op.exclude())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(key_failed)?;
    let handle: Uuid = row.get("handle");
    if response
        .get_user_unique_id()
        .is_some_and(|id| id != handle.as_bytes())
    {
        return Err(key_failed());
    }
    let mut key: Passkey = serde_json::from_value(row.get("data"))?;
    // The library validated against the challenge snapshot. Do not overwrite
    // a newer counter or backup state committed by a concurrent sign-in.
    if data["keys"][&credential] != hash(&serde_json::to_string(&key)?) {
        return Err(invalid_ticket());
    }
    key.update_credential(&result).ok_or_else(key_failed)?;
    sqlx::query("UPDATE passkeys SET data=$1,last_used_at=now() WHERE id=$2")
        .bind(json!(key))
        .bind(row.get::<Uuid, _>("id"))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn finish(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let me = s.viewer(&h).await?;
    let op = Operation::parse(&s, &h, &me, &v)?;
    let method = field(&v, "method");
    if !op.methods(&me).contains(&method) {
        return Err(invalid_ticket());
    }
    s.rate("sensitive", &me.id.to_string(), 20, 300).await?;
    let attempt =
        protection::window::Attempt::start(&s, me.id, protection::window::Check::Sensitive).await?;
    let result = match method {
        "passkey" => confirm_key(&s, &me, &op, &v).await,
        "otp" | "password" | "password_otp" => {
            account::credentials(&s, &me, &v, method != "otp", method != "password").await
        }
        _ => return Err(invalid_ticket()),
    };
    attempt.finish(&s, &h, "sensitive", result).await?;
    op.remember(&s, &me).await?;
    let proof = s.ticket("account-proof", &op.binding(&me), 120).await?;
    Ok(Json(json!({"verification":proof})))
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/account/verify/start", post(start))
        .route("/account/verify/passkey", post(challenge))
        .route("/account/verify/finish", post(finish))
}

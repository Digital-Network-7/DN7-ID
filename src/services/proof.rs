//! DN7's ES256 DPoP profile for the client credentials endpoint (RFC 9449).
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::Serialize;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublicKey {
    // RFC 7638 lexicographic member order
    crv: String,
    kty: String,
    x: String,
    y: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Protected {
    alg: String,
    typ: String,
    jwk: PublicKey,
}
#[derive(Deserialize)]
struct Claims {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
}

fn invalid() -> Error {
    Error(
        StatusCode::BAD_REQUEST,
        "invalid_dpop_proof",
        "实例持有证明无效或已过期",
    )
}

fn coordinate(value: &str) -> bool {
    value.len() == 43
        && B64
            .decode(value)
            .is_ok_and(|b| b.len() == 32 && B64.encode(b) == value)
}

fn verify(raw: &str, uri: &str) -> Result<(String, String)> {
    let header = raw.split_once('.').ok_or_else(invalid)?.0;
    let Protected { alg, typ, jwk } =
        serde_json::from_slice(&B64.decode(header).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    if typ != "dpop+jwt"
        || alg != "ES256"
        || jwk.kty != "EC"
        || jwk.crv != "P-256"
        || !coordinate(&jwk.x)
        || !coordinate(&jwk.y)
    {
        return Err(invalid());
    }
    let key = DecodingKey::from_ec_components(&jwk.x, &jwk.y).map_err(|_| invalid())?;
    let mut v = Validation::new(Algorithm::ES256);
    v.required_spec_claims.clear();
    v.leeway = 0;
    let proof = decode::<Claims>(raw, &key, &v)
        .map_err(|_| invalid())?
        .claims;
    if proof.htm != "POST"
        || proof.htu != uri
        || proof.iat.abs_diff(Utc::now().timestamp()) > 60
        || !(16..=128).contains(&proof.jti.len())
        || !proof.jti.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(invalid());
    }
    Ok((hash(&serde_json::to_string(&jwk)?), proof.jti))
}
pub(super) async fn accept(s: &State, h: &HeaderMap, path: &str) -> Result<String> {
    let raw = head(h, "dpop");
    if raw.len() > 4096 || h.get_all("dpop").iter().count() != 1 {
        return Err(invalid());
    }
    let (thumb, jti) = verify(raw, &format!("{}/api/v1/app/{path}", s.cfg.issuer))?;
    let key = s.key("service-proof", &format!("{thumb}:{jti}"));
    let stored: Option<String> = redis::cmd("SET")
        .arg(key)
        .arg("1")
        .arg("NX")
        .arg("EX")
        .arg(125)
        .query_async(&mut s.redis.clone())
        .await?;
    if stored.is_none() {
        return Err(invalid());
    }
    Ok(thumb)
}

// The hosted ID is a local, trusted caller only. No HTTP route can select
// this identity. The persisted holder key is encrypted with the deployment identity.
pub(crate) struct Holder {
    epoch: i64,
    header: jsonwebtoken::Header,
    key: jsonwebtoken::EncodingKey,
    thumb: String,
}
impl Holder {
    // Use the configured deployment slot across restarts. Missing installation
    // keys or unreadable ciphertext must never silently re-enroll a new holder.
    async fn restore(s: &State, epoch: i64) -> Result<Self> {
        let slot = &s.cfg.instance_slot;
        let context = format!("managed-instance:{slot}:{epoch}");
        let mut tx = s.pool.begin().await?;
        sqlx::query("SELECT id FROM clients WHERE builtin AND security_version=$1 FOR SHARE")
            .bind(epoch)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(denied)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,14015))")
            .bind(slot)
            .execute(&mut *tx)
            .await?;
        let saved = sqlx::query_scalar::<_, String>(
            "SELECT encrypted FROM managed_instance_keys WHERE slot=$1 AND epoch=$2",
        )
        .bind(slot)
        .bind(epoch)
        .fetch_optional(&mut *tx)
        .await?;
        let pem = if let Some(sealed) = saved {
            s.open(&context, &sealed)?
        } else {
            let pem = Self::generate().map_err(|_| busy())?;
            sqlx::query("INSERT INTO managed_instance_keys(slot,epoch,encrypted) VALUES($1,$2,$3)")
                .bind(slot)
                .bind(epoch)
                .bind(s.seal(&context, &pem)?)
                .execute(&mut *tx)
                .await?;
            pem
        };
        tx.commit().await?;
        Self::parse(epoch, &pem).map_err(|_| busy())
    }
    fn generate() -> anyhow::Result<Vec<u8>> {
        use openssl::{
            ec::{EcGroup, EcKey},
            nid::Nid,
            pkey::PKey,
        };
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        Ok(PKey::from_ec_key(EcKey::generate(&group)?)?.private_key_to_pem_pkcs8()?)
    }
    fn parse(epoch: i64, pem: &[u8]) -> anyhow::Result<Self> {
        use openssl::{bn::BigNumContext, ec::PointConversionForm, nid::Nid, pkey::PKey};
        let ec = PKey::private_key_from_pem(pem)?.ec_key()?;
        anyhow::ensure!(
            ec.group().curve_name() == Some(Nid::X9_62_PRIME256V1),
            "wrong managed curve"
        );
        let mut ctx = BigNumContext::new()?;
        let point =
            ec.public_key()
                .to_bytes(ec.group(), PointConversionForm::UNCOMPRESSED, &mut ctx)?;
        let jwk = PublicKey {
            crv: "P-256".into(),
            kty: "EC".into(),
            x: B64.encode(&point[1..33]),
            y: B64.encode(&point[33..]),
        };
        let thumb = hash(&serde_json::to_string(&jwk)?);
        let mut header = jsonwebtoken::Header::new(Algorithm::ES256);
        header.typ = Some("dpop+jwt".into());
        header.jwk = Some(serde_json::from_value(json!(jwk))?);
        let key = jsonwebtoken::EncodingKey::from_ec_pem(pem)?;
        Ok(Self {
            epoch,
            header,
            key,
            thumb,
        })
    }
}
impl State {
    /// Mint a sender-constrained request for a registered target, on demand.
    /// Callers keep these two headers server-side and must not follow redirects.
    pub async fn managed_service_headers(
        &self,
        target: &str,
        protocol: i32,
        method: &Method,
        uri: &str,
    ) -> Result<HeaderMap> {
        let (epoch,home,api)=sqlx::query_as::<_,(i64,String,String)>("SELECT b.security_version,t.home,t.api_url FROM clients b CROSS JOIN clients t
      WHERE b.builtin AND t.id=$1 AND t.can_provide AND t.enabled AND t.app_type='internal' AND t.debug_parent IS NULL AND NOT t.builtin")
      .bind(target).fetch_optional(&self.pool).await?.ok_or_else(denied)?;
        let base =
            url::Url::parse(if api.is_empty() { &home } else { &api }).map_err(|_| denied())?;
        let mut u = url::Url::parse(uri).map_err(|_| denied())?;
        if u.origin() != base.origin()
            || u.scheme() != "https"
            || !u.username().is_empty()
            || u.password().is_some()
            || (!api.is_empty()
                && u.path() != base.path()
                && !u
                    .path()
                    .starts_with(&format!("{}/", base.path().trim_end_matches('/'))))
        {
            return Err(denied());
        }
        u.set_query(None);
        u.set_fragment(None);
        let holder = {
            let mut slot = self.managed_holder.lock().await;
            if slot.as_ref().is_none_or(|x| x.epoch != epoch) {
                *slot = Some(Arc::new(Holder::restore(self, epoch).await?))
            }
            slot.as_ref().cloned().ok_or_else(busy)?
        };
        let grant = super::tokens::grant(
            self,
            super::tokens::Identity::Managed(epoch),
            target,
            protocol,
            None,
            "DN7-ID",
            &holder.thumb,
        )
        .await?
        .map_err(|_| conflict("协议版本不兼容"))?;
        let token = field(&grant, "access_token");
        let signed = jsonwebtoken::encode(
            &holder.header,
            &json!({"htm":method.as_str(),"htu":u.as_str(),"ath":hash(token),
      "jti":Uuid::new_v4(),"iat":Utc::now().timestamp()}),
            &holder.key,
        )
        .map_err(|_| busy())?;
        let mut h = HeaderMap::new();
        let mut authorization =
            HeaderValue::from_str(&format!("DPoP {token}")).map_err(|_| busy())?;
        authorization.set_sensitive(true);
        h.insert("authorization", authorization);
        let mut proof = HeaderValue::from_str(&signed).map_err(|_| busy())?;
        proof.set_sensitive(true);
        h.insert("dpop", proof);
        Ok(h)
    }
}

//! Account appeals. The contact and the target are bound server side before review.
//! Never expose eligibility, matching answers or internal scores to a claimant.
use crate::*;
use axum::{
    extract::{Query, State as S},
    routing::post,
};
use rand::Rng;
use sqlx::Row;

mod decision;
mod evidence;
mod recovery;
pub(crate) use recovery::{recover, tick};
type Tx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;
fn case_id(v: &Value) -> Result<Uuid> {
    field(v, "id").parse().map_err(|_| bad("请检查申诉编号"))
}
fn reason<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    let text = field(v, key).trim();
    if !(10..=1200).contains(&text.chars().count())
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(bad("请填写 10 至 1200 字的说明，请勿填写密码或验证码"));
    }
    Ok(text)
}
async fn start(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let login = required(&v, "login", 20)?;
    if login.contains('@') {
        return Err(bad("请填写用户名或数字 ID"));
    }
    let contact = mail::valid_mail(field(&v, "contact"))?;
    risk::check(&s, &h, &v, "appeal").await?;
    s.rate("appeal-contact-source", ip(&h), 10, 3600).await?;
    let ticket = mail::proof_mail(&s, &h, "appeal-contact", &contact, login).await?;
    Ok(Json(json!({"email_ticket":ticket})))
}
async fn confirm(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let verified = mail::verify_mail(&s, &h, "appeal-contact", &v).await?;
    let (login, contact) = (field(&verified, "login"), field(&verified, "email"));
    let draft = json!({"login":login,"contact":contact,"language":verified["language"],"bind":risk::binding(&s,&h)?});
    let ticket = s.ticket("appeal-draft", &draft, 1200).await?;
    Ok(Json(json!({"ticket":ticket})))
}
async fn checked(s: &State, h: &HeaderMap, key: &str, token: &str) -> Result<Value> {
    let value = s
        .lookup(key, token, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    if field(&value, "bind") != risk::binding(s, h)? {
        return Err(invalid_ticket());
    }
    Ok(value)
}
async fn check_evidence(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    evidence::validate(&v)?;
    let t = required(&v, "ticket", 90)?;
    let mut draft = checked(&s, &h, "appeal-draft", t).await?;
    let login = field(&draft, "login");
    s.rate("appeal-evidence", ip(&h), 8, 3600).await?;
    s.rate(
        "appeal-evidence-login",
        &login.to_ascii_lowercase(),
        12,
        86400,
    )
    .await?;
    let user = evidence::target(&s, login).await?;
    let scores = evidence::evaluate(&s, &h, &v, user.as_ref()).await?;
    s.take("appeal-draft", t).await?;
    let proof = evidence::proof(&s, &h, &v, user.as_ref(), field(&draft, "contact")).await?;
    let id = user.as_ref().map(|u| u.id);
    let apps = evidence::choices(&s, id, proof.is_some()).await?;
    draft["user_id"] = json!(id);
    draft["version"] = json!(user.map(|u| u.auth_version));
    draft["proof"] = json!(proof);
    draft["evidence"] = scores;
    draft["pool"] = json!(apps);
    let ticket = s.ticket("appeal-questions", &draft, 1200).await?;
    Ok(Json(
        json!({"ticket":ticket,"apps":evidence::public(&apps)}),
    ))
}

async fn submit(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let explanation = reason(&v, "reason")?;
    let t = required(&v, "ticket", 90)?;
    let draft = checked(&s, &h, "appeal-questions", t).await?;
    let card = evidence::finish(draft["evidence"].clone(), &draft["pool"], &v)?;
    let (login, contact) = (field(&draft, "login"), field(&draft, "contact"));
    let (uid, ver) = (draft["user_id"].as_i64(), draft["version"].as_i64());
    let proof = draft["proof"].as_str();
    s.rate("appeal-submit", contact, 6, 86400).await?;
    let mut tx = s.pool.begin().await?;
    let valid = lock_user(&mut tx, uid, ver).await?;
    let recent = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT FROM appeals WHERE lower(contact)=lower($1)
      AND (lower(login)=lower($2) OR user_id=$3) AND (handled_at IS NULL OR
      (state='denied' AND handled_at>now()-interval '24 hours')) AND verified_contact)",
    )
    .bind(contact)
    .bind(login)
    .bind(uid)
    .fetch_one(&mut *tx)
    .await?;
    if recent {
        return Err(conflict(
            "该邮箱已有处理中或刚结束的申诉，请检查来信。未通过后请间隔 24 小时再试",
        ));
    }
    let (state, minutes) = if !valid || !card.passes() {
        (
            "scheduled",
            Some(rand::thread_rng().gen_range(30_i64..=120)),
        )
    } else if proof.is_none() {
        ("supplement", Some(72 * 60))
    } else {
        ("pending", None)
    };
    s.take("appeal-questions", t).await?;
    let id=sqlx::query_scalar::<_,Uuid>("INSERT INTO appeals(login,contact,reason,state,user_id,revision,
        verified_contact,score,possible,evidence,proof,due,contact_language) VALUES($1,$2,$3,$4,$5,$6,true,$7,$8,$9,$10,
        now()+$11::bigint*interval '1 minute',$12) RETURNING id")
        .bind(login).bind(contact).bind(explanation).bind(state).bind(uid).bind(ver)
        .bind(card.score).bind(card.possible).bind(card.details).bind(proof).bind(minutes)
        .bind(draft["language"].as_str().unwrap_or("en")).fetch_one(&mut *tx).await?;
    if state == "supplement" {
        supplement_mail(&s, &mut tx, id, contact).await?;
    }
    if state == "pending"
        && let Some(id) = uid
    {
        pause_other(&mut tx, id).await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"ok":true,"id":id})))
}

// Serialize every approval, objection and credential change on the same account row.
async fn lock_user(tx: &mut Tx<'_>, uid: Option<i64>, ver: Option<i64>) -> Result<bool> {
    let Some(id) = uid else { return Ok(false) };
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT auth_version=$2 AND NOT owner AND removed_at IS NULL AND deleting_at IS NULL
        AND (banned_until IS NULL OR banned_until<=now()) FROM users WHERE id=$1 FOR UPDATE",
    )
    .bind(id)
    .bind(ver.unwrap_or(-1))
    .fetch_optional(&mut **tx)
    .await?
    .unwrap_or(false))
}
pub(crate) async fn ensure_clear(tx: &mut Tx<'_>, uid: i64) -> Result<()> {
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(uid)
        .fetch_one(&mut **tx)
        .await?;
    let locked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM appeals WHERE user_id=$1 AND state IN ('waiting','ready','disputed'))")
        .bind(uid).fetch_one(&mut **tx).await?;
    if locked {
        return Err(conflict(
            "账号申诉处理中，暂不能修改安全设置。若非本人操作，请提出异议",
        ));
    }
    Ok(())
}
async fn pause_other(tx: &mut Tx<'_>, uid: i64) -> Result<()> {
    sqlx::query("UPDATE appeals SET state='disputed',disputed_at=now(),due=NULL,link_tag=NULL WHERE user_id=$1
        AND state IN ('waiting','ready')").bind(uid).execute(&mut **tx).await?;
    Ok(())
}
// The claimant's language follows the verified contact, independent of reviewers
// and of any settings on the account being recovered.
async fn contact_mail(
    s: &State,
    tx: &mut Tx<'_>,
    id: Uuid,
    uid: i64,
    contact: &str,
    template: mail::Template<'_>,
) -> Result<()> {
    let language = sqlx::query_scalar::<_, String>(
        "SELECT contact_language FROM appeals WHERE id=$1 AND contact=$2 AND verified_contact",
    )
    .bind(id)
    .bind(contact)
    .fetch_one(&mut **tx)
    .await?;
    mail::localized(&mut **tx, s, uid, contact, &language, template).await
}
async fn supplement_mail(s: &State, tx: &mut Tx<'_>, id: Uuid, contact: &str) -> Result<()> {
    let token = s
        .ticket(
            "appeal-supplement",
            &json!({"id":id,"contact":contact}),
            72 * 3600,
        )
        .await?;
    let url = format!("{}/appeal#supplement={token}", s.cfg.issuer);
    contact_mail(s, tx, id, 0, contact, mail::Template::Supplement(&url)).await
}

async fn supplement(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let t = required(&v, "ticket", 90)?;
    let token = s
        .lookup("appeal-supplement", t, false)
        .await?
        .ok_or_else(invalid_ticket)?;
    let id = case_id(&token)?;
    let contact = field(&token, "contact");
    let row=sqlx::query("SELECT user_id,revision,proof,disputed_at IS NOT NULL AS disputed FROM appeals WHERE id=$1 AND contact=$2 AND state='supplement'
        AND due>now() AND verified_contact").bind(id).bind(contact).fetch_optional(&s.pool).await?.ok_or_else(invalid_ticket)?;
    let uid: i64 = row.try_get("user_id")?;
    let ver: i64 = row.try_get("revision")?;
    let note = reason(&v, "supplement")?;
    s.rate("appeal-extra", &id.to_string(), 6, 3600).await?;
    let user = evidence::target(&s, &uid.to_string())
        .await?
        .filter(|u| u.auth_version == ver)
        .ok_or_else(invalid_ticket)?;
    let prior: Option<String> = row.get("proof");
    let proof = if flag(&v, "device") {
        let me = s.viewer(&h).await?;
        if me.id != uid || me.auth_version != ver {
            return Err(denied());
        }
        let existing: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM sessions ss JOIN appeals a ON a.user_id=ss.user_id
           WHERE ss.sid=$1 AND a.id=$2 AND ss.created_at<a.created_at)",
        )
        .bind(&me.sid)
        .bind(id)
        .fetch_one(&s.pool)
        .await?;
        if !existing {
            return Err(denied());
        }
        account::fresh(&s, &h, &me, &v).await?;
        Some("device")
    } else {
        let latest = evidence::proof(&s, &h, &v, Some(&user), contact).await?;
        if row.get::<bool, _>("disputed") {
            // Reading the same contact mailbox again cannot resolve an objection.
            latest.filter(|p| *p != "email")
        } else {
            latest.or(prior.as_deref())
        }
    }
    .ok_or_else(|| bad("请使用可核实的原账号凭据完成补充验证"))?;
    let mut tx = s.pool.begin().await?;
    if !lock_user(&mut tx, Some(uid), Some(ver)).await? {
        return Err(invalid_ticket());
    }
    let changed = sqlx::query(
        "UPDATE appeals SET proof=$1,supplement=$2,state='pending',due=NULL WHERE id=$3
        AND state='supplement' AND due>now()",
    )
    .bind(proof)
    .bind(note)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    if changed.rows_affected() != 1 {
        return Err(invalid_ticket());
    }
    s.take("appeal-supplement", t).await?;
    pause_other(&mut tx, uid).await?;
    tx.commit().await?;
    Ok(ok())
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/auth/appeal/start", post(start))
        .route("/auth/appeal/confirm", post(confirm))
        .route("/auth/appeal/evidence", post(check_evidence))
        .route("/auth/appeal", post(submit))
        .route("/auth/appeal/supplement", post(supplement))
        .route("/auth/appeal/object", post(decision::object))
        .route("/auth/appeal/resend", post(recovery::resend))
        .route("/admin/appeals", get(decision::list))
        .route("/admin/appeals/view", post(decision::view))
        .route("/admin/appeals/unlock", post(decision::unlock))
        .route("/admin/appeals/decide", post(decision::decide))
}

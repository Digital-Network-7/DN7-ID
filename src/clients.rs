use crate::*;
#[cfg(test)]
mod controls_tests;
mod debug;
pub(crate) use debug::local_callback;
mod sector;
pub(crate) mod service;
use axum::{
    extract::{Path, State as S},
    routing::post,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::Row;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub(crate) enum AppType {
    Internal,
    Authorized,
}

impl AppType {
    pub(crate) fn issuer(self, cfg: &Config) -> String {
        match self {
            Self::Internal => cfg.issuer.clone(),
            Self::Authorized => format!("{}/oidc", cfg.issuer),
        }
    }
}

#[derive(sqlx::FromRow)]
pub struct Client {
    pub id: String,
    pub debug_parent: Option<String>,
    pub(crate) app_type: AppType,
    pub sector: Option<String>,
    pub required_scopes: Vec<String>,
    pub name: String,
    pub home: String,
    pub description: String,
    pub icon: Option<String>,
    pub accent: String,
    pub enabled: bool,
    pub policy: String,
    pub logout_callbacks: Vec<String>,
    pub callbacks: Vec<String>,
    pub version: i64,
    #[sqlx(flatten)]
    pub credentials: ClientCredentials,
}
#[derive(sqlx::FromRow)]
pub struct ClientCredentials {
    secret_hash: String,
    previous_hash: Option<String>,
    previous_until: Option<DateTime<Utc>>,
}
impl ClientCredentials {
    pub fn verify(&self, secret: &str) -> bool {
        let digest = hash(secret);
        equal(&self.secret_hash, &digest)
            || (self.previous_until.is_some_and(|v| v > Utc::now())
                && self
                    .previous_hash
                    .as_ref()
                    .is_some_and(|s| equal(s, &digest)))
    }
}
impl State {
    pub async fn client(&self, id: &str) -> Result<Client> {
        sqlx::query_as::<_, Client>(
            "SELECT c.id,c.debug_parent,c.app_type,c.sector,c.required_scopes,c.name,c.home,
                    c.description,c.icon,c.accent,c.policy,c.logout_callbacks,
                    c.callbacks,c.version,c.secret_hash,c.previous_hash,c.previous_until,
                    EXISTS(SELECT FROM live_clients live WHERE live.id=c.id) AS enabled
               FROM clients c WHERE c.id=$1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(denied)
    }
    pub async fn admits(&self, c: &Client, uid: i64) -> Result<bool> {
        if !c.enabled || c.policy == "closed" {
            return Ok(false);
        }
        if c.policy == "open" {
            return Ok(true);
        }
        let (required, matched) = sqlx::query_as::<_, (i64, i64)>(
            "SELECT required,matched FROM dn7_admission_counts($1,$2)",
        )
        .bind(&c.id)
        .bind(uid)
        .fetch_one(&self.pool)
        .await?;
        Ok(rules::admit(&c.policy, required, matched))
    }
}
fn uuid(v: &Value) -> Result<Uuid> {
    Uuid::parse_str(field(v, "id")).map_err(|_| bad("无效的身份组"))
}
async fn groups(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    s.admin(&h).await?;
    let items=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',r.id,'name',r.name,'builtin',r.builtin,'created_at',r.created_at,'members',(SELECT count(*) FROM memberships WHERE role_id=r.id AND (expires_at IS NULL OR expires_at>now())),'apps',(SELECT count(*) FROM client_roles WHERE role_id=r.id)) FROM roles r ORDER BY r.builtin DESC,(r.name='系统管理员') DESC,r.created_at,r.id")
       .fetch_all(&s.pool).await?;
    Ok(Json(json!({"items":items})))
}
async fn members(
    S(s): S<State>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    axum::extract::Query(p): axum::extract::Query<List>,
) -> Result<Json<Value>> {
    s.admin(&h).await?;
    let items=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',u.id,'nickname',u.nickname,'username',u.username,'expires_at',m.expires_at,
            'locked',u.system_admin AND r.builtin AND r.name='系统管理员' AND NOT EXISTS(SELECT FROM users WHERE system_admin AND id<>u.id))
        FROM memberships m JOIN users u ON m.user_id=u.id JOIN roles r ON r.id=m.role_id
        WHERE m.role_id=$1 AND u.removed_at IS NULL AND (m.expires_at IS NULL OR m.expires_at>now())
        ORDER BY m.granted_at DESC,m.user_id LIMIT 31 OFFSET $2")
      .bind(id).bind(p.offset()).fetch_all(&s.pool).await?;
    let apps=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',c.id,'name',c.name) FROM client_roles cr JOIN clients c ON c.id=cr.client_id WHERE cr.role_id=$1").bind(id).fetch_all(&s.pool).await?;
    let mut response = page(items, &p);
    response.0["apps"] = json!(apps);
    Ok(response)
}
async fn create_group(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let admin = s.admin(&h).await?;
    let label = required(&v, "name", 48)?;
    let id = if v.get("id").is_some() {
        sqlx::query_scalar::<_, Uuid>(
            "UPDATE roles SET name=$1 WHERE id=$2 AND NOT builtin RETURNING id",
        )
        .bind(label)
        .bind(uuid(&v)?)
        .fetch_optional(&s.pool)
        .await?
        .ok_or_else(|| conflict("内置身份组不能改名或身份组不存在"))?
    } else {
        sqlx::query_scalar::<_, Uuid>("INSERT INTO roles(name) VALUES($1) RETURNING id")
            .bind(label)
            .fetch_one(&s.pool)
            .await?
    };
    s.audit(
        Some(admin.id),
        "admin.group",
        Some(&id.to_string()),
        ip(&h),
        json!({"name":label}),
    )
    .await?;
    Ok(Json(json!({"id":id})))
}
async fn delete_group(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let admin = s.verified_admin(&h).await?;
    let id = uuid(&v)?;
    let changed = sqlx::query("DELETE FROM roles WHERE id=$1 AND NOT builtin AND NOT EXISTS(SELECT FROM client_roles WHERE role_id=$1)")
        .bind(id)
        .execute(&s.pool)
        .await?;
    if changed.rows_affected() == 0 {
        return Err(conflict("内置身份组不可删除，其他组请先解除应用关联"));
    }
    s.audit(
        Some(admin.id),
        "admin.group.deleted",
        Some(&id.to_string()),
        ip(&h),
        json!({}),
    )
    .await?;
    Ok(ok())
}
async fn change_member(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let admin = s.admin(&h).await?;
    let id = uuid(&v)?;
    let uid = number(&v, "user_id")?;
    let expiry: Option<DateTime<Utc>> = serde_json::from_value(v["expires_at"].clone())?;
    let remove = flag(&v, "remove");
    let (name, builtin): (String, bool) =
        sqlx::query_as("SELECT name,builtin FROM roles WHERE id=$1")
            .bind(id)
            .fetch_optional(&s.pool)
            .await?
            .ok_or_else(|| conflict("身份组不存在"))?;
    let system = builtin && name == "系统管理员";
    if system && expiry.is_some() {
        return Err(conflict("系统管理员必须永久有效"));
    }
    if !remove && expiry.is_some_and(|e| e <= Utc::now()) {
        return Err(bad("到期时间应晚于当前时间"));
    }
    // Never hold transaction locks across password verification.
    let reason = if builtin {
        let reason = required(&v, "reason", 200)?;
        account::fresh(&s, &h, &admin, &v).await?;
        Some(reason)
    } else {
        admin::require_verified(&s, &h, &admin)?;
        None
    };
    let mut tx = s.pool.begin().await?;
    // Serialize opposing changes in a consistent order, then read a fresh
    // snapshot. A revoked operator or system administrator cannot finish a queued mutation.
    sqlx::query("SELECT id FROM users WHERE id IN ($1,$2) ORDER BY id FOR UPDATE")
        .bind(admin.id)
        .bind(uid)
        .fetch_all(&mut *tx)
        .await?;
    s.lock_staff(&mut tx, &admin).await?;
    let (system_admin, eligible, operator): (bool, bool, bool) = sqlx::query_as(
        "SELECT system_admin, nullif(totp,'') IS NOT NULL AND deleting_at IS NULL
          AND (banned_until IS NULL OR banned_until<=now()), dn7_operator(id)
         FROM users WHERE id=$1 AND removed_at IS NULL",
    )
    .bind(uid)
    .fetch_one(&mut *tx)
    .await?;
    if builtin && !remove {
        if !eligible {
            return Err(conflict("请先启用验证器并确认账号状态正常"));
        }
        appeals::ensure_clear(&mut tx, uid).await?;
    }
    if system {
        if system_admin != remove {
            return Err(conflict(if system_admin {
                "该用户已是系统管理员"
            } else {
                "该用户不在此身份组中"
            }));
        }
        if remove {
            sqlx::query("SELECT id FROM roles WHERE id=$1 FOR UPDATE")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
            let another: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM users WHERE system_admin AND id<>$1)",
            )
            .bind(uid)
            .fetch_one(&mut *tx)
            .await?;
            if !another {
                return Err(conflict("请至少保留一名系统管理员"));
            }
        }
        // The system administrator trigger maintains the corresponding permanent grant.
        sqlx::query("UPDATE users SET system_admin=$2,auth_version=auth_version+1 WHERE id=$1")
            .bind(uid)
            .bind(!remove)
            .execute(&mut *tx)
            .await?;
    } else if remove {
        let result = sqlx::query("DELETE FROM memberships WHERE role_id=$1 AND user_id=$2")
            .bind(id)
            .bind(uid)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            return Err(conflict("该用户不在此身份组中"));
        }
    } else {
        sqlx::query("INSERT INTO memberships(role_id,user_id,expires_at) SELECT $1,id,$3 FROM users WHERE id=$2 AND removed_at IS NULL AND deleting_at IS NULL
          ON CONFLICT(role_id,user_id) DO UPDATE SET expires_at=excluded.expires_at, granted_at=now() RETURNING user_id")
            .bind(id).bind(uid).bind(expiry).fetch_one(&mut *tx).await?;
    }
    if builtin && !system && operator == remove {
        sqlx::query("UPDATE users SET auth_version=auth_version+1 WHERE id=$1")
            .bind(uid)
            .execute(&mut *tx)
            .await?;
        let changed =
            sqlx::query("UPDATE passkeys SET skip_second=false WHERE user_id=$1 AND skip_second")
                .bind(uid)
                .execute(&mut *tx)
                .await?;
        if changed.rows_affected() > 0 {
            sqlx::query("DELETE FROM sessions WHERE user_id=$1 AND passkey_skipped")
                .bind(uid)
                .execute(&mut *tx)
                .await?;
            sqlx::query("INSERT INTO audit(user_id,action) VALUES($1,'security.passkey_disabled')")
                .bind(uid)
                .execute(&mut *tx)
                .await?;
        }
    }
    if builtin && !remove && (system || (!operator && !system_admin)) {
        // A pre-promotion login must not silently acquire console privileges.
        sqlx::query("DELETE FROM sessions WHERE user_id=$1")
            .bind(uid)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "INSERT INTO audit(user_id,action,target,ip,detail) VALUES($1,'admin.membership',$2,$3,$4)",
    )
    .bind(admin.id)
    .bind(id.to_string())
    .bind(ip(&h))
    .bind(json!({"user_id":uid,"expires_at":expiry,"removed":remove,"reason":reason}))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ok())
}

#[derive(Deserialize, serde::Serialize)]
#[serde(default)]
struct ClientForm {
    id: String,
    app_type: String,
    required_scopes: Vec<String>,
    sector_identifier_uri: String,
    #[serde(skip_deserializing)]
    sector: Option<String>,
    #[serde(flatten)]
    service: service::Settings,
    name: String,
    home: String,
    callbacks: Vec<String>,
    icon: String,
    accent: String,
    description: String,
    webhook: String,
    policy: String,
    enabled: bool,
    logout_callbacks: Vec<String>,
    backchannel_logout_uri: String,
    groups: Vec<Uuid>,
    preview: String,
}
impl Default for ClientForm {
    fn default() -> Self {
        Self {
            id: String::new(),
            app_type: "authorized".into(),
            required_scopes: vec![],
            sector_identifier_uri: String::new(),
            sector: None,
            service: service::Settings::default(),
            name: String::new(),
            home: String::new(),
            callbacks: vec![],
            icon: String::new(),
            accent: "blue".into(),
            description: String::new(),
            webhook: String::new(),
            policy: "closed".into(),
            enabled: false,
            logout_callbacks: vec![],
            backchannel_logout_uri: String::new(),
            groups: vec![],
            preview: String::new(),
        }
    }
}
impl ClientForm {
    fn parse(input: Value) -> Result<Self> {
        if input.get("migration_from").is_some() {
            return Err(bad("请重新创建应用"));
        }
        Ok(serde_json::from_value(input)?)
    }

    fn normalize(&mut self, local: bool) -> Result<()> {
        self.name = self.name.trim().to_owned();
        self.service
            .normalize(&self.app_type, local, &self.home, &self.callbacks)?;
        if self.name.is_empty()
            || self.name.chars().any(char::is_control)
            || self.name.chars().count() > 64
            || self.description.chars().count() > 400
        {
            return Err(bad("请检查应用名称及说明"));
        }
        if !matches!(self.accent.as_str(), "blue" | "violet" | "teal") {
            return Err(bad("请选择可用的认证页配色"));
        }
        // Never carry legacy access restrictions into an internal application.
        if self.app_type == "internal" {
            self.policy = "open".into();
            self.groups.clear();
        }
        if !matches!(self.policy.as_str(), "closed" | "open" | "any" | "all") {
            return Err(bad("准入模式无效"));
        }
        self.groups.sort();
        self.groups.dedup();
        if matches!(self.policy.as_str(), "closed" | "open") {
            self.groups.clear();
        }
        if self.groups.len() > 100
            || self.enabled
                && (self.policy == "closed" || self.policy != "open" && self.groups.is_empty())
        {
            return Err(bad("需明确配置准入规则后才能启用"));
        }
        if self.service.login_enabled && self.callbacks.is_empty()
            || self.callbacks.len() > 32
            || self.callbacks.iter().any(|v| {
                if self.app_type == "internal" {
                    !debug::ordinary_callback(v, local)
                } else {
                    !rules::valid_callback(v, local)
                }
            })
            || !rules::valid_callback(&self.home, local)
            || !self.icon.is_empty() && !rules::valid_callback(&self.icon, local)
            || !self.webhook.is_empty() && !debug::ordinary_callback(&self.webhook, false)
        {
            return Err(bad("请登记完整、精确的 HTTPS 地址"));
        }
        if self.logout_callbacks.len() > 32
            || self
                .logout_callbacks
                .iter()
                .any(|uri| !debug::ordinary_callback(uri, local))
        {
            return Err(bad("请登记准确的退出回调地址"));
        }
        if !self.backchannel_logout_uri.is_empty()
            && (!debug::ordinary_callback(&self.backchannel_logout_uri, false)
                || !url::Url::parse(&self.backchannel_logout_uri)
                    .is_ok_and(|u| u.port_or_known_default() == Some(443)))
        {
            return Err(bad("退出通知需要使用 HTTPS 443 地址"));
        }
        self.required_scopes.sort();
        self.required_scopes.dedup();
        self.callbacks.sort();
        self.callbacks.dedup();
        match self.app_type.as_str() {
            "internal" => {
                if !self.required_scopes.is_empty() || !self.sector_identifier_uri.is_empty() {
                    return Err(bad("内部应用不配置用户授权项或独立标识域"));
                }
            }
            "authorized" => {
                if !self.logout_callbacks.is_empty()
                    || !self.backchannel_logout_uri.is_empty()
                    || !self.webhook.is_empty()
                {
                    return Err(bad("授权应用仅在网站本地退出，不能登记内部事件与退出地址"));
                }
                if self
                    .required_scopes
                    .iter()
                    .any(|v| !matches!(v.as_str(), "profile" | "email" | "registered"))
                {
                    return Err(bad("必需资料仅支持昵称和头像、已验证邮箱及注册时间"));
                }
                self.sector = Some(sector::identifier(
                    &self.callbacks,
                    &self.sector_identifier_uri,
                )?);
            }
            _ => return Err(bad("应用类型无效")),
        }
        self.logout_callbacks.sort();
        self.logout_callbacks.dedup();
        Ok(())
    }
    fn ensure_identity(&self, previous: &str, sector: Option<&str>) -> Result<()> {
        if self.app_type != previous || self.sector.as_deref() != sector {
            return Err(conflict("不能更改应用类型或用户标识域，请另建应用"));
        }
        Ok(())
    }
    async fn check_registration(&self) -> Result<()> {
        if !self.sector_identifier_uri.is_empty() {
            sector::verify(&self.sector_identifier_uri, &self.callbacks).await?;
        }
        Ok(())
    }
    fn fingerprint(&self) -> String {
        let mut form = json!(self);
        form["preview"] = Value::Null;
        hash(&form.to_string())
    }
}
async fn apps(S(s): S<State>, h: HeaderMap) -> Result<Json<Value>> {
    s.admin(&h).await?;
    let items = sqlx::query_scalar::<_, Value>(
        "SELECT to_jsonb(public_client) FROM (
          SELECT c.id,c.app_type,c.required_scopes,c.sector,
                 coalesce(c.sector_identifier_uri,'') AS sector_identifier_uri,
                 c.name,coalesce(c.service_key,'') AS service_key,c.builtin,c.login_enabled,c.can_call,c.can_provide,
                 c.api_url,c.debug_api_url,c.manual_origins,c.capabilities,c.source_verify_url,c.debug_verify_url,
                 c.protocol_version,c.min_protocol_version,c.security_version,c.accent,c.policy,c.logout_callbacks,
                 coalesce(c.backchannel_logout_uri,'') AS backchannel_logout_uri,
                 c.home,c.description,c.callbacks,coalesce(c.icon,'') AS icon,
                 coalesce(c.webhook,'') AS webhook,c.enabled,c.version,c.created_at,c.previous_until,
                 (SELECT count(DISTINCT user_id) FROM grants
                  WHERE client_id IN (c.id,d.id) AND revoked_at IS NULL) AS users,
                 ARRAY(SELECT role_id FROM client_roles WHERE client_id=c.id) AS groups,
                 CASE WHEN d.id IS NOT NULL THEN jsonb_build_object(
                     'id',d.id,'enabled',d.enabled,'callbacks',d.callbacks,'expires_at',d.debug_until)
                 END AS debug
          FROM clients c LEFT JOIN clients d ON d.debug_parent=c.id
          WHERE c.debug_parent IS NULL ORDER BY c.builtin,c.created_at DESC,c.id
        ) public_client",
    )
    .fetch_all(&s.pool)
    .await?;
    Ok(Json(json!({"items":items,"issuer":s.cfg.issuer})))
}
async fn preview(S(s): S<State>, h: HeaderMap, Json(input): Json<Value>) -> Result<Json<Value>> {
    let admin = s.admin(&h).await?;
    let mut f = ClientForm::parse(input)?;
    f.normalize(s.cfg.local)?;
    if f.id == "dn7_identity" {
        return Err(denied());
    }
    let (version, old_policy, enabled, old_groups) = if f.id.is_empty() {
        (0, "closed".to_string(), false, vec![])
    } else {
        let (version,policy,enabled,groups,app_type,sector,key)=sqlx::query_as::<_,(i64,String,bool,Vec<Uuid>,String,Option<String>,String)>("SELECT version,policy,enabled AND login_enabled,ARRAY(SELECT role_id FROM client_roles WHERE client_id=$1),app_type,sector,coalesce(service_key,'') FROM clients WHERE id=$1 AND debug_parent IS NULL")
          .bind(&f.id).fetch_one(&s.pool).await?;
        f.ensure_identity(&app_type, sector.as_deref())?;
        f.service.check_key(&key)?;
        (version, policy, enabled, groups)
    };
    f.check_registration().await?;
    let r = if f.app_type == "internal" {
        sqlx::query(
            "WITH population AS (
                SELECT count(*) AS n FROM users WHERE removed_at IS NULL AND deleting_at IS NULL
                AND (banned_until IS NULL OR banned_until<=now())
            ) SELECT CASE WHEN $1 AND NOT $2 THEN n ELSE 0 END AS lost,
                     CASE WHEN NOT $1 AND $2 THEN n ELSE 0 END AS gained,
                     CASE WHEN $2 THEN n ELSE 0 END AS eligible FROM population",
        )
        .bind(enabled)
        .bind(f.enabled && f.service.login_enabled)
        .fetch_one(&s.pool)
        .await?
    } else {
        sqlx::query("WITH totals AS (
      SELECT u.id, count(m.role_id) FILTER(WHERE m.role_id=ANY($1)) AS before_count,
        count(m.role_id) FILTER(WHERE m.role_id=ANY($2)) AS after_count
      FROM users u LEFT JOIN memberships m ON u.id=m.user_id AND (m.expires_at IS NULL OR m.expires_at>now())
      WHERE u.removed_at IS NULL AND u.deleting_at IS NULL AND (u.banned_until IS NULL OR u.banned_until<=now()) GROUP BY u.id
    ), access AS (SELECT
      $5::bool AND ($3='open' OR ($3='any' AND before_count>0) OR ($3='all' AND before_count>0 AND before_count=cardinality($1))) AS old_access,
      $6::bool AND ($4='open' OR ($4='any' AND after_count>0) OR ($4='all' AND after_count>0 AND after_count=cardinality($2))) AS new_access FROM totals)
    SELECT count(*) FILTER (WHERE old_access AND NOT new_access) AS lost,count(*) FILTER (WHERE NOT old_access AND new_access) AS gained,
      count(*) FILTER (WHERE new_access) AS eligible FROM access")
       .bind(&old_groups).bind(&f.groups).bind(&old_policy).bind(&f.policy).bind(enabled).bind(f.enabled).fetch_one(&s.pool).await?
    };
    let preview = s
        .ticket(
            "preview",
            &json!({"sid":admin.sid,"key":f.fingerprint(),"version":version}),
            300,
        )
        .await?;
    Ok(Json(
        json!({"preview":preview,"lost":r.get::<i64,_>("lost"),"gained":r.get::<i64,_>("gained"),"eligible":r.get::<i64,_>("eligible")}),
    ))
}
async fn notify_access_changed(db: &mut sqlx::PgConnection, id: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO outbox(client_id,user_id,kind,payload,state)
         SELECT c.id,g.user_id,'access.changed','{}',
                CASE WHEN c.enabled AND c.webhook IS NOT NULL THEN 'queued' ELSE 'waiting' END
         FROM clients c JOIN grants g ON c.id=g.client_id
         WHERE c.id=$1 AND c.app_type='internal' AND g.revoked_at IS NULL",
    )
    .bind(id)
    .execute(db)
    .await?;
    Ok(())
}
async fn save(S(s): S<State>, h: HeaderMap, Json(input): Json<Value>) -> Result<Json<Value>> {
    let admin = s.verified_admin(&h).await?;
    let mut f = ClientForm::parse(input)?;
    f.normalize(s.cfg.local)?;
    if f.id == "dn7_identity" {
        return Err(denied());
    }
    let new = f.id.is_empty();
    let id = if new {
        format!("dn7_{}", Uuid::new_v4().simple())
    } else {
        f.id.clone()
    };
    f.check_registration().await?;
    let mut output = json!({"id":id,"app_type":f.app_type});
    let mut tx = s.pool.begin().await?;
    s.lock_staff(&mut tx, &admin).await?;
    let (groups_changed, access_changed, invalidate) = if new {
        let secret = opaque();
        sqlx::query("INSERT INTO clients(id,service_key,name,secret_hash,home,callbacks,app_type,sector,policy,version) VALUES($1,NULLIF($2,''),$3,$4,$5,$6,$7,$8,$9,0)")
          .bind(&id).bind(&f.service.service_key).bind(&f.name).bind(hash(&secret)).bind(&f.home).bind(&f.callbacks).bind(&f.app_type).bind(&f.sector).bind(&f.policy).execute(&mut *tx).await?;
        output["secret"] = json!(secret);
        (!f.groups.is_empty(), false, false)
    } else {
        let p = s.take("preview", &f.preview).await?;
        if field(&p, "key") != f.fingerprint() || field(&p, "sid") != admin.sid {
            return Err(invalid_ticket());
        }
        let previous = sqlx::query(
            "SELECT version,app_type,sector,policy,enabled,login_enabled,coalesce(service_key,'') AS service_key,
                    ARRAY(SELECT role_id FROM client_roles WHERE client_id=$1 ORDER BY role_id) AS groups,
                    callbacks<>$2 OR required_scopes<>$3 AS invalidate
             FROM clients WHERE id=$1 AND debug_parent IS NULL FOR UPDATE",
        )
        .bind(&id)
        .bind(&f.callbacks)
        .bind(&f.required_scopes)
        .fetch_one(&mut *tx)
        .await?;
        f.ensure_identity(previous.get("app_type"), previous.get("sector"))?;
        f.service.check_key(previous.get("service_key"))?;
        if previous.get::<i64, _>("version") != number(&p, "version")? {
            return Err(conflict("应用已变更，请重新预览"));
        }
        // normalize() sorts and deduplicates the submitted role IDs.
        let groups_changed = previous.get::<Vec<Uuid>, _>("groups") != f.groups;
        let access_changed = groups_changed
            || previous.get::<bool, _>("login_enabled") != f.service.login_enabled
            || previous.get::<&str, _>("policy") != f.policy
            || previous.get::<bool, _>("enabled") != f.enabled;
        let invalidate =
            !f.enabled || !f.service.login_enabled || previous.get::<bool, _>("invalidate");
        (groups_changed, access_changed, invalidate)
    };
    if !f.webhook.is_empty() {
        let prev =
            sqlx::query_scalar::<_, Option<String>>("SELECT webhook FROM clients WHERE id=$1")
                .bind(&id)
                .fetch_one(&mut *tx)
                .await?;
        if prev.as_deref() != Some(&f.webhook) {
            let key = opaque();
            sqlx::query("UPDATE clients SET hook_key=$1 WHERE id=$2")
                .bind(s.seal(&id, key.as_bytes())?)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            output["webhook_secret"] = json!(key);
        }
    }
    sqlx::query("UPDATE clients SET login_enabled=$2,name=$3,home=$4,callbacks=$5,icon=NULLIF($6,''),description=$7,
            webhook=NULLIF($8,''),policy=$9,enabled=$10,logout_callbacks=$11,accent=$12,
            backchannel_logout_uri=NULLIF($13,''),required_scopes=$14,sector_identifier_uri=NULLIF($15,''),
            can_call=$16,can_provide=$17,api_url=$18,debug_api_url=$19,manual_origins=$20,
            capabilities=$21,protocol_version=$22,min_protocol_version=$23,source_verify_url=$24,debug_verify_url=$25,
            version=version+1 WHERE id=$1 AND debug_parent IS NULL")
        .bind(&id).bind(f.service.login_enabled).bind(&f.name).bind(&f.home).bind(&f.callbacks)
        .bind(&f.icon).bind(&f.description).bind(&f.webhook).bind(&f.policy).bind(f.enabled).bind(&f.logout_callbacks)
        .bind(&f.accent).bind(&f.backchannel_logout_uri).bind(&f.required_scopes).bind(&f.sector_identifier_uri)
        .bind(f.service.can_call).bind(f.service.can_provide).bind(&f.service.api_url).bind(&f.service.debug_api_url)
        .bind(&f.service.manual_origins).bind(&f.service.capabilities).bind(f.service.protocol_version)
        .bind(f.service.min_protocol_version).bind(&f.service.source_verify_url).bind(&f.service.debug_verify_url)
        .execute(&mut *tx).await?;
    if groups_changed {
        if !new {
            sqlx::query("DELETE FROM client_roles WHERE client_id=$1")
                .bind(&id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("INSERT INTO client_roles(client_id,role_id) SELECT $1,unnest($2::uuid[])")
            .bind(&id)
            .bind(&f.groups)
            .execute(&mut *tx)
            .await?;
    }
    if invalidate {
        sqlx::query("DELETE FROM access_tokens WHERE client_id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        // Keep the SID binding until logout. Revoked tokens and versioned
        // authorization codes cannot reuse it to sign in.
    }
    if access_changed {
        notify_access_changed(&mut tx, &id).await?;
    }
    sqlx::query(
        "INSERT INTO audit(user_id,action,target,ip,detail) VALUES($1,'admin.client',$2,$3,$4)",
    )
    .bind(admin.id)
    .bind(&id)
    .bind(ip(&h))
    .bind(json!({"app_type":f.app_type,"required_scopes":f.required_scopes,"service_key":f.service.service_key,"login_enabled":f.service.login_enabled,"can_call":f.service.can_call,"can_provide":f.service.can_provide}))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(output))
}
async fn change(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Json<Value>> {
    let admin = s.verified_admin(&h).await?;
    let id = required(&v, "id", 80)?;
    let action = field(&v, "action");
    if id == "dn7_identity" && action != "emergency" {
        return Err(denied());
    }
    let mut tx = s.pool.begin().await?;
    s.lock_staff(&mut tx, &admin).await?;
    let row=sqlx::query("SELECT name,enabled,policy,EXISTS(SELECT 1 FROM client_roles WHERE client_id=$1) AS configured FROM clients WHERE id=$1 AND debug_parent IS NULL FOR UPDATE")
        .bind(id).fetch_one(&mut *tx).await?;
    let mut out = json!({"ok":true});
    match action {
        "pause" | "resume" => {
            let policy: String = row.get("policy");
            let enabled = action == "resume";
            if enabled
                && (policy == "closed" || policy != "open" && !row.get::<bool, _>("configured"))
            {
                return Err(bad("请先配置应用准入条件"));
            }
            sqlx::query("UPDATE clients SET enabled=$1,version=version+1 WHERE id=$2")
                .bind(enabled)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM access_tokens WHERE client_id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            if enabled != row.get::<bool, _>("enabled") {
                notify_access_changed(&mut tx, id).await?;
            }
        }
        "rotate" => {
            let secret = opaque();
            sqlx::query("UPDATE clients SET previous_hash=secret_hash,previous_until=now()+interval '1 hour',secret_hash=$2 WHERE id=$1")
              .bind(id).bind(hash(&secret)).execute(&mut *tx).await?;
            out["secret"] = json!(secret)
        }
        "emergency" if flag(&v, "confirm") => {
            if id == "dn7_identity" {
                sqlx::query("UPDATE clients SET security_version=security_version+1,version=version+1 WHERE id=$1")
                    .bind(id).execute(&mut *tx).await?;
            } else {
                let secret = opaque();
                sqlx::query(
                    "UPDATE clients SET previous_hash=NULL,previous_until=NULL,secret_hash=$2,
                    security_version=security_version+1, version=version+1 WHERE id=$1",
                )
                .bind(id)
                .bind(hash(&secret))
                .execute(&mut *tx)
                .await?;
                if let Some(child) = sqlx::query_scalar::<_, String>(
                    "SELECT id FROM clients WHERE debug_parent=$1 FOR UPDATE",
                )
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                {
                    let replacement = opaque();
                    sqlx::query("UPDATE clients SET enabled=false,secret_hash=$2,debug_secret=$3,security_version=security_version+1,version=version+1
                     WHERE id=$1").bind(&child).bind(hash(&replacement)).bind(s.seal(&format!("debug:{child}"),replacement.as_bytes())?).execute(&mut *tx).await?;
                }
                sqlx::query("DELETE FROM access_tokens WHERE client_id IN (SELECT id FROM clients WHERE id=$1 OR debug_parent=$1)")
                    .bind(id).execute(&mut *tx).await?;
                sqlx::query(
                    "UPDATE grants SET revoked_at=now(),revision=revision+1 WHERE client_id IN
                   (SELECT id FROM clients WHERE id=$1 OR debug_parent=$1) AND revoked_at IS NULL",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
                out["secret"] = json!(secret);
            }
        }
        "revoke" => {
            sqlx::query("UPDATE clients SET previous_hash=NULL,previous_until=NULL WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        "delete" => {
            if !flag(&v, "confirm") || field(&v, "name") != row.get::<String, _>("name") {
                return Err(bad("请再次确认应用名称"));
            }
            sqlx::query("DELETE FROM clients WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        _ => return Err(bad("请选择操作")),
    }
    sqlx::query("INSERT INTO audit(user_id,action,target,ip) VALUES($1,$2,$3,$4)")
        .bind(admin.id)
        .bind(format!("admin.client.{action}"))
        .bind(id)
        .bind(ip(&h))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(out))
}
pub fn routes() -> Router<State> {
    Router::new()
        .route("/admin/groups", get(groups).post(create_group))
        .route("/admin/groups/{id}", get(members))
        .route("/admin/groups/delete", post(delete_group))
        .route("/admin/groups/member", post(change_member))
        .route("/admin/apps", get(apps).post(save))
        .route("/admin/apps/preview", post(preview))
        .route("/admin/apps/change", post(change))
        .route("/admin/apps/debug", post(debug::manage))
}

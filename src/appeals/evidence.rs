//! Score only facts the service can verify. Never send the answer key to the browser.
use super::*;
use chrono::{DateTime, Datelike, Utc};
use rand::seq::SliceRandom;
use std::collections::HashSet;

#[derive(sqlx::FromRow)]
pub(super) struct Target {
    pub id: i64,
    pub auth_version: i64,
    pub email: Option<String>,
    pub totp: Option<String>,
    pub created_at: DateTime<Utc>,
}
pub(super) async fn target(s: &State, login: &str) -> Result<Option<Target>> {
    Ok(sqlx::query_as("SELECT id,auth_version,email,totp,created_at
        FROM users u WHERE (id=$1 OR lower(username)=lower($2)) AND NOT system_admin AND removed_at IS NULL
        AND deleting_at IS NULL AND (banned_until IS NULL OR banned_until<=now()) ORDER BY (id=$1) DESC LIMIT 1")
        .bind(login.parse::<i64>().unwrap_or(-1)).bind(login).fetch_optional(&s.pool).await?)
}
pub(super) fn strings<'a>(v: &'a Value, key: &str, len: usize) -> Result<Vec<&'a str>> {
    let list = match v.get(key) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) if a.len() <= 3 => a,
        _ => return Err(bad("请检查资料，单项最多填写三条")),
    };
    list.iter()
        .map(|item| {
            item.as_str()
                .filter(|p| !p.is_empty() && p.chars().count() <= len)
                .ok_or_else(|| bad("请检查填写的资料长度"))
        })
        .collect()
}

fn month_index(input: &str) -> Option<i32> {
    if input.len() != 7 || !input.is_ascii() {
        return None;
    }
    let (y, m) = input.split_once('-')?;
    let y = y.parse::<i32>().ok()?;
    let m = m.parse::<i32>().ok()?;
    ((1970..=9999).contains(&y) && (1..=12).contains(&m)).then_some(y * 12 + m)
}

pub(super) fn validate(v: &Value) -> Result<()> {
    strings(v, "passwords", 128)?;
    strings(v, "names", 20)?;
    if !field(v, "month").is_empty() && month_index(field(v, "month")).is_none() {
        return Err(bad("请填写注册年月或留空"));
    }
    if !field(v, "prior_email").trim().is_empty() {
        mail::valid_mail(field(v, "prior_email"))?;
    }
    if field(v, "recovery_code").len() > 72 || field(v, "otp").len() > 6 {
        return Err(bad("请检查验证信息"));
    }
    Ok(())
}

fn matched(r: Result<()>) -> Result<bool> {
    match r {
        Ok(()) => Ok(true),
        Err(e) if e.0 == StatusCode::UNAUTHORIZED => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) async fn proof(
    s: &State,
    h: &HeaderMap,
    v: &Value,
    who: Option<&Target>,
    contact: &str,
) -> Result<Option<&'static str>> {
    let Some(user) = who else { return Ok(None) };
    let code = field(v, "recovery_code").trim();
    if !code.is_empty() && codes::consume(s, user.id, user.auth_version, code, ip(h)).await? {
        return Ok(Some("code"));
    }
    let otp = field(v, "otp").trim();
    if !otp.is_empty()
        && let Some(secret) = user.totp.as_deref()
    {
        // Independent from sign-in: an appeal cannot consume the account's login budget.
        // Initial and supplemental evidence share this one account allowance.
        let key = user.id.to_string();
        for (bucket, max, seconds) in [("appeal-otp", 3, 900), ("appeal-otp-day", 5, 86400)] {
            match s.rate(bucket, &key, max, seconds).await {
                Ok(_) => {}
                Err(e) if e.0 == StatusCode::TOO_MANY_REQUESTS => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        if matched(auth::check_otp(s, user.id, user.auth_version, secret, otp).await)? {
            return Ok(Some("otp"));
        }
        s.audit(
            Some(user.id),
            "security.appeal_failed",
            None,
            ip(h),
            json!({}),
        )
        .await?;
    }
    if user.email.as_deref() == Some(contact) && user.totp.is_none() {
        return Ok(Some("email"));
    }
    Ok(None)
}

fn add(v: &mut Value, key: &str, available: bool, max: i64, score: i64) {
    let possible = if available { max } else { 0 };
    v[key] = json!({"score":score.min(possible),"possible":possible});
}
type Record = (String, String);

async fn password_match(
    s: &State,
    h: &HeaderMap,
    uid: i64,
    history: &[Record],
    inputs: &[&str],
) -> Result<bool> {
    if inputs.is_empty() {
        return Ok(false);
    }
    // At most two simultaneous history checks. Keep authentication slots available.
    let _slot = s
        .appeal_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| slow())?;
    let hashes = history
        .iter()
        .filter(|(k, _)| k == "password")
        .take(5)
        .map(|(_, sealed)| {
            String::from_utf8(s.open(&format!("previous:{uid}"), sealed)?).map_err(|_| busy())
        })
        .collect::<Result<Vec<_>>>()?;
    let mut ok = false;
    // A fixed number of comparisons for the same input size, also for unknown accounts.
    for n in 0..5 {
        for pw in inputs {
            ok |= matched(
                s.verify_login_password(network(h), pw, hashes.get(n).map(String::as_str))
                    .await,
            )?;
        }
    }
    Ok(ok)
}
pub(super) async fn evaluate(
    s: &State,
    h: &HeaderMap,
    v: &Value,
    user: Option<&Target>,
) -> Result<Value> {
    let id = user.map(|u| u.id).unwrap_or(-1);
    let history=sqlx::query_as::<_,Record>("SELECT kind,value FROM account_history WHERE user_id=$1
       AND at>now()-interval '365 days' AND (kind NOT IN ('network','device') OR at>now()-interval '90 days') ORDER BY at DESC,id DESC")
       .bind(id).fetch_all(&s.pool).await?;
    let exists = |k: &str| history.iter().any(|(kind, _)| kind == k);
    let check = |k: &str, value: &str| {
        let digest = history::digest(s, id, k, value);
        !value.is_empty()
            && history
                .iter()
                .any(|(kind, d)| kind == k && equal(&digest, d))
    };
    let mut out = json!({});
    let pass = password_match(s, h, id, &history, &strings(v, "passwords", 128)?).await?;
    add(
        &mut out,
        "password",
        exists("password"),
        30,
        if pass { 30 } else { 0 },
    );
    let email = field(v, "prior_email").trim().to_ascii_lowercase();
    let current = user.and_then(|u| u.email.as_deref());
    add(
        &mut out,
        "email",
        current.is_some() || exists("email"),
        15,
        if current == Some(email.as_str()) || check("email", &email) {
            15
        } else {
            0
        },
    );
    let names = strings(v, "names", 20)?;
    add(
        &mut out,
        "username",
        exists("username"),
        10,
        if names
            .iter()
            .any(|x| check("username", &x.trim().to_ascii_lowercase()))
        {
            10
        } else {
            0
        },
    );
    let month = month_index(field(v, "month"))
        .zip(user)
        .map(|(claimed, u)| {
            let local = u.created_at + chrono::Duration::hours(8);
            match (claimed - local.year() * 12 - local.month() as i32).abs() {
                0 => 10,
                1 => 5,
                _ => 0,
            }
        })
        .unwrap_or(0);
    add(&mut out, "month", user.is_some(), 10, month);
    add(
        &mut out,
        "device",
        exists("device"),
        10,
        if risk::device(s, h).is_some_and(|d| check("device", &d)) {
            10
        } else {
            0
        },
    );
    add(
        &mut out,
        "network",
        exists("network"),
        5,
        if check("network", ip(h)) { 5 } else { 0 },
    );
    Ok(out)
}

#[derive(serde::Serialize, serde::Deserialize, sqlx::FromRow)]
pub(super) struct App {
    id: String,
    name: String,
    used: bool,
}
pub(super) async fn choices(s: &State, id: Option<i64>, verified: bool) -> Result<Vec<App>> {
    // One question per registered application. Registration mode, historic
    // policy and the number of credentials never change the score.
    let mut apps = sqlx::query_as::<_, App>(
        "SELECT c.id,c.name,
           EXISTS(SELECT FROM grants WHERE user_id=$1 AND client_id IN (c.id,d.id))
           OR EXISTS(SELECT FROM audit WHERE user_id=$1 AND action='authorization'
                     AND target IN (c.id,d.id)) AS used
         FROM clients c LEFT JOIN clients d ON d.debug_parent=c.id
         WHERE c.debug_parent IS NULL AND NOT c.builtin AND c.login_enabled",
    )
    .bind(id.unwrap_or(-1))
    .fetch_all(&s.pool)
    .await?;
    select(&mut apps, verified);
    Ok(apps)
}
fn select(apps: &mut Vec<App>, verified: bool) {
    let mut rng = rand::thread_rng();
    apps.shuffle(&mut rng);
    // Do not let an unverified requester sample another user's app history.
    if apps.len() > 3
        && verified
        && let Some(i) = apps.iter().position(|a| a.used)
    {
        apps.swap(0, i);
    }
    apps.truncate(3);
    apps.shuffle(&mut rng);
}
pub(super) fn public(apps: &[App]) -> Vec<Value> {
    apps.iter()
        .map(|a| json!({"id":a.id,"name":a.name}))
        .collect()
}

pub(super) struct ResultCard {
    pub score: i16,
    pub possible: i16,
    pub details: Value,
}
impl ResultCard {
    pub fn passes(&self) -> bool {
        self.possible > 0 && self.score * 100 >= self.possible * 60
    }
}
pub(super) fn finish(mut details: Value, choices: &Value, v: &Value) -> Result<ResultCard> {
    let apps: Vec<App> = serde_json::from_value(choices.clone())?;
    let selected = strings(v, "apps", 160)?;
    let answers = selected.iter().copied().collect::<HashSet<_>>();
    let none = flag(v, "none");
    if answers.len() != selected.len()
        || answers.iter().any(|id| !apps.iter().any(|a| &a.id == id))
        || (!answers.is_empty() && none)
    {
        return Err(bad("请选择列表内的应用，或选择不记得"));
    }
    let exact = apps
        .iter()
        .all(|a| answers.contains(a.id.as_str()) == a.used);
    add(
        &mut details,
        "apps",
        apps.iter().any(|a| a.used),
        20,
        if exact && !answers.is_empty() { 20 } else { 0 },
    );
    let total = |field: &str| {
        details
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(|item| item[field].as_i64())
            .sum::<i64>() as i16
    };
    let (score, possible) = (total("score"), total("possible"));
    details["apps"]["selected"] = json!(
        apps.iter()
            .filter(|a| answers.contains(a.id.as_str()))
            .map(|a| &a.name)
            .collect::<Vec<_>>()
    );
    details["apps"]["none"] = json!(none);
    Ok(ResultCard {
        score,
        possible,
        details,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn questions_respect_pool_size_privacy_and_usage() {
        for count in 0..=8 {
            for _ in 0..10 {
                let mut pool = (0..count)
                    .map(|i| App {
                        id: format!("app-{i}"),
                        name: format!("Test {i}"),
                        used: i == 0,
                    })
                    .collect();
                select(&mut pool, true);
                assert_eq!(pool.len(), count.min(3));
                if count > 0 {
                    assert!(pool.iter().any(|a| a.used));
                }
                let ids = pool.iter().map(|a| &a.id).collect::<HashSet<_>>();
                assert_eq!(ids.len(), pool.len());
                assert!(public(&pool).iter().all(|a| a.get("used").is_none()));
            }
        }
    }
    #[test]
    fn only_missing_server_facts_reduce_the_denominator() {
        let pool =
            json!([{"id":"one","name":"one","used":true},{"id":"two","name":"two","used":false}]);
        let records =
            json!({"email":{"possible":0,"score":0},"password":{"possible":30,"score":30}});
        let empty = finish(records.clone(), &pool, &json!({"apps":[]})).unwrap();
        assert_eq!((empty.score, empty.possible), (30, 50));
        assert!(empty.passes());
        let wrong = finish(records.clone(), &pool, &json!({"apps":["two"]})).unwrap();
        assert_eq!(wrong.score, 30);
        let both = finish(records.clone(), &pool, &json!({"apps":["one","two"]})).unwrap();
        assert_eq!(both.score, 30);
        let exact = finish(records.clone(), &pool, &json!({"apps":["one"]})).unwrap();
        assert_eq!(exact.score, 50);
        assert!(finish(records.clone(), &pool, &json!({"apps":["one","one"]})).is_err());
        assert!(finish(records.clone(), &pool, &json!({"apps":["other"]})).is_err());
        assert!(validate(&json!({"passwords":["a","b","c","d"]})).is_err());
        assert!(validate(&json!({"month":"2026-13"})).is_err());
    }
}

//! Browser language and time zone affect presentation and mail only.
use crate::*;
pub(crate) mod email;

const LANGUAGES: [&str; 10] = [
    "zh-CN", "zh-TW", "en", "ja", "ko", "fr", "de", "es", "pt", "ru",
];

fn match_tag(tag: &str) -> Option<&'static str> {
    let mut subtags = tag.trim().split('-');
    let base = subtags.next()?;
    if base.eq_ignore_ascii_case("zh") {
        let mut traditional = false;
        for tag in subtags {
            if tag.eq_ignore_ascii_case("hant") {
                return Some("zh-TW");
            }
            if tag.eq_ignore_ascii_case("hans") {
                return Some("zh-CN");
            }
            traditional |= ["tw", "hk", "mo"]
                .iter()
                .any(|region| tag.eq_ignore_ascii_case(region));
        }
        return Some(if traditional { "zh-TW" } else { "zh-CN" });
    }
    LANGUAGES
        .iter()
        .copied()
        .find(|code| code.eq_ignore_ascii_case(base))
}

fn browser(h: &HeaderMap) -> Option<&'static str> {
    if let Some(language) = match_tag(head(h, "x-dn7-language")) {
        return Some(language);
    }
    let mut best = None;
    let mut weight = 0.0;
    for item in head(h, "accept-language").split(',') {
        let mut fields = item.trim().split(';');
        let Some(lang) = fields.next().and_then(match_tag) else {
            continue;
        };
        let q = fields
            .next()
            .map(|p| {
                p.trim()
                    .strip_prefix("q=")
                    .and_then(|n| n.parse::<f32>().ok())
                    .unwrap_or(0.0)
            })
            .unwrap_or(1.0);
        if q > weight && q <= 1.0 {
            best = Some(lang);
            weight = q;
        }
    }
    best
}

pub(crate) fn language(h: &HeaderMap) -> &'static str {
    browser(h).unwrap_or("en")
}

// Keep the fallback within the successful sign-in transaction, before the login notice.
pub(crate) async fn remember_login(
    db: &mut sqlx::PgConnection,
    h: &HeaderMap,
    id: i64,
) -> Result<()> {
    if let Some(lang) = browser(h) {
        sqlx::query(
            "UPDATE users SET last_language=$2 WHERE id=$1 AND last_language IS DISTINCT FROM $2",
        )
        .bind(id)
        .bind(lang)
        .execute(db)
        .await?;
    }
    Ok(())
}

pub(crate) async fn remember_device(s: &State, h: &HeaderMap, me: &session::Viewer) -> Result<()> {
    // Only a signed-in app request can update the mail fallback. Ignore implicit browser headers on navigations.
    if let Some(lang) = match_tag(head(h, "x-dn7-language"))
        && me.last_language.as_deref() != Some(lang)
    {
        sqlx::query("UPDATE users SET last_language=$2 WHERE id=$1 AND removed_at IS NULL AND last_language IS DISTINCT FROM $2
            AND EXISTS (SELECT 1 FROM sessions WHERE sid=$3 AND user_id=$1)")
            .bind(me.id).bind(lang).bind(&me.sid).execute(&s.pool).await?;
    }
    Ok(())
}

// PostgreSQL uses the same tzdata for validation and for local calendar boundaries.
// Restrict names to its IANA catalog, excluding arbitrary POSIX offset expressions.
async fn valid_zone(s: &State, zone: &str) -> Result<bool> {
    if zone.is_empty()
        || zone.len() > 96
        || zone.starts_with("posix/")
        || zone.starts_with("right/")
        || !zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
    {
        return Ok(false);
    }
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_timezone_names WHERE name=$1)")
            .bind(zone)
            .fetch_one(&s.pool)
            .await?,
    )
}

pub(crate) async fn timezone<'a>(s: &State, h: &'a HeaderMap) -> Result<&'a str> {
    let zone = head(h, "x-dn7-timezone");
    Ok(if valid_zone(s, zone).await? {
        zone
    } else {
        "UTC"
    })
}

#[test]
fn supported_languages_follow_script_and_browser_priority() {
    let mut h = HeaderMap::new();
    assert_eq!(language(&h), "en");
    h.insert(
        "accept-language",
        HeaderValue::from_static("zz, pt-BR;q=0.4, zh-HK;q=0.9, de;q=0.9, fr;q=0"),
    );
    assert_eq!(language(&h), "zh-TW");
    h.insert("x-dn7-language", HeaderValue::from_static("zh-Hans-HK"));
    assert_eq!(language(&h), "zh-CN");
    assert_eq!(match_tag("zh-Hant-CN"), Some("zh-TW"));
    assert_eq!(match_tag("pt-BR"), Some("pt"));
    for code in LANGUAGES {
        assert_eq!(match_tag(code), Some(code));
    }
}

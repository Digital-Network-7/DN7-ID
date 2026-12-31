use super::*;
use rand::seq::SliceRandom;

pub(crate) async fn start(S(s): S<State>, h: HeaderMap, Json(v): Json<Value>) -> Result<Response> {
    let action = field(&v, "action");
    if !matches!(action, "login" | "register" | "forgot" | "appeal") {
        return Err(bad("验证用途无效"));
    }
    let existing = read_token(&s, &h);
    let cookie = existing.map(str::to_owned).unwrap_or_else(|| token(&s));
    let dev = tag(&s, "device", &cookie);
    let cfg = policy(&s).await?;
    let network = s.key("verify-network", network(&h));
    let peer = cohort(&s, &h);
    let client = s.key("verify-device", &dev);
    // Batch the network and device checks before charging the IPv6 parent.
    let mut counters = redis::pipe();
    counters
        .atomic()
        .cmd("INCR")
        .arg(&network)
        .cmd("EXPIRE")
        .arg(&network)
        .arg(600_i64)
        .arg("NX")
        .ignore();
    let (volume, recent, locked, forced): (i64, i64, bool, bool) = if existing.is_some() {
        counters
            .cmd("INCR")
            .arg(&client)
            .cmd("EXPIRE")
            .arg(&client)
            .arg(600_i64)
            .arg("NX")
            .ignore()
            .cmd("EXISTS")
            .arg(s.key("verify-lock", &dev))
            .cmd("EXISTS")
            .arg(s.key("verify-force", &dev))
            .query_async(&mut s.redis.clone())
            .await?
    } else {
        // Allocate a per-device counter only when the signed cookie comes back.
        // The cohort delay is short and never locks an established browser.
        let (volume, cooling): (i64, bool) = counters
            .cmd("EXISTS")
            .arg(s.key("verify-new-cooldown", &peer))
            .query_async(&mut s.redis.clone())
            .await?;
        (volume, 1, cooling, false)
    };
    // Shared exits escalate to an interactive check. A single device still
    // has its own strict limit and the aggregate retains a hard ceiling.
    let hard = cfg.block * 4;
    if volume > hard || recent > cfg.block {
        // Log once per window. A busy network must not flood the audit database.
        if volume == hard + 1 || recent == cfg.block + 1 {
            let key = if volume > hard { network } else { client };
            let ttl = s.redis.clone().ttl::<_, i64>(key).await?.max(1);
            event(&s, &h, &dev, action, "network", "blocked", Some(ttl)).await?;
        }
        return Err(blocked(action));
    }
    if locked {
        return Err(blocked(action));
    }
    let mut volume = volume;
    if let Some(parent) = protection::ipv6_parent(crate::network(&h)) {
        let scale = protection::IPV6_SCALE;
        let total = s
            .rate_exact("verify-network", &parent, i64::MAX, 600)
            .await?;
        if total > hard * scale {
            if total == hard * scale + 1 {
                let key = s.key("verify-network", &parent);
                let ttl = s.redis.clone().ttl::<_, i64>(key).await?.max(1);
                event(&s, &h, &dev, action, "network", "blocked", Some(ttl)).await?;
            }
            return Err(blocked(action));
        }
        volume = volume.max(total / scale);
    }
    let mut level = 0;
    let mut reason = "ordinary";
    if volume >= cfg.click || recent >= cfg.click || head(&h, "user-agent").is_empty() {
        reason = "frequency";
        level = 1;
    }
    if volume >= cfg.puzzle || recent >= cfg.puzzle || forced {
        reason = "elevated";
        level = 2;
    }
    let mut email = false;
    if action == "register" {
        let q = registration::quota(&s.pool, &s, &h, &dev, &cfg).await?;
        if let Some(wait) = q.blocked {
            event(&s, &h, &dev, action, "quota", "blocked", Some(wait)).await?;
            return Err(blocked(action));
        }
        email = q.email;
        if email {
            reason = "registration";
            level = 2
        } else if q.similar {
            level = 2;
            reason = "similar";
        }
    }
    let mut proof = json!({"bind":bind(&s,&h,&dev),"action":action,"email":email,"reason":reason});
    if action == "login" && flag(&v, "conditional") {
        proof["conditional"] = json!(true);
    }
    let reply = match level {
        0 => pass(&s, &h, &dev, proof, false).await?,
        1 => {
            proof["step"] = json!("click");
            s.human_budget(&h, "human-step", action).await?;
            event(&s, &h, &dev, action, reason, "click", None).await?;
            json!({"stage":"click","ticket":s.ticket("human-step",&proof,300).await?,"email_required":email})
        }
        _ => challenge(&s, &h, &dev, &cfg, proof, false).await?,
    };
    let mut response = Json(reply).into_response();
    if existing.is_none() {
        session::set_cookie(&s, response.headers_mut(), "device", &cookie, 90 * 86400)
    }
    Ok(response)
}

pub(super) async fn unlocked(s: &State, dev: &str, action: &str) -> Result<()> {
    if s.redis
        .clone()
        .exists::<_, bool>(s.key("verify-lock", dev))
        .await?
    {
        return Err(blocked(action));
    }
    Ok(())
}

async fn pass(
    s: &State,
    h: &HeaderMap,
    dev: &str,
    mut proof: Value,
    interactive: bool,
) -> Result<Value> {
    proof["interactive"] = json!(interactive);
    proof.as_object_mut().unwrap().remove("answer");
    let action = field(&proof, "action");
    let reason = field(&proof, "reason");
    s.human_budget(h, "human", action).await?;
    if reason != "ordinary" || action == "register" {
        event(s, h, dev, action, reason, "passed", None).await?
    }
    let mut reply = json!({"stage":"passed","email_required":flag(&proof,"email"),"ttl":300});
    // An optional suggestion must never prevent a password login. Keep the
    // same 5-minute proof even when the WebAuthn challenge expires earlier.
    if action == "login"
        && flag(&proof, "conditional")
        && let Ok((options, state)) = security::login_challenge(s).await
    {
        proof["passkey"] = state;
        reply["passkey"] = options;
    }
    reply["ticket"] = json!(s.ticket("human", &proof, 300).await?);
    Ok(reply)
}

async fn challenge(
    s: &State,
    h: &HeaderMap,
    dev: &str,
    cfg: &Policy,
    mut proof: Value,
    accessible: bool,
) -> Result<Value> {
    let method = if accessible {
        "audio".into()
    } else {
        cfg.methods
            .choose(&mut rand::thread_rng())
            .cloned()
            .ok_or_else(busy)?
    };
    if accessible {
        s.rate("verify-audio-device", dev, 3, 600).await?;
        s.rate("verify-audio-network", network(h), 24, 600).await?;
    }
    s.human_budget(h, "human-step", field(&proof, "action"))
        .await?;
    let slot = s
        .media_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| slow())?;
    let (mut data, solution) = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        challenge::new(&method)
    })
    .await
    .map_err(|_| busy())??;
    proof["step"] = data["method"].clone();
    proof["answer"] = solution;
    data["stage"] = json!("challenge");
    data["ticket"] = json!(s.ticket("human-step", &proof, 300).await?);
    data["email_required"] = proof["email"].clone();
    event(
        s,
        h,
        dev,
        field(&proof, "action"),
        field(&proof, "reason"),
        "challenge",
        None,
    )
    .await?;
    Ok(data)
}

pub(crate) async fn solve(
    S(s): S<State>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let dev = device(&s, &h).ok_or_else(needed)?;
    s.rate("verify-solve", &dev, 60, 600).await?;
    let proof = s.take("human-step", field(&v, "ticket")).await?;
    let action = field(&proof, "action");
    if field(&proof, "bind") != bind(&s, &h, &dev) || action != field(&v, "action") {
        return Err(needed());
    }
    unlocked(&s, &dev, action).await?;
    let cfg = policy(&s).await?;
    let method = field(&proof, "step");
    if method == "click" {
        let hits = s.rate("verify-click", &dev, 30, 300).await?;
        let requests = s.network_count("verify-network", network(&h)).await?;
        if hits >= cfg.retries
            || requests >= cfg.puzzle
            || head(&h, "user-agent").is_empty()
            || s.redis
                .clone()
                .exists::<_, bool>(s.key("verify-force", &dev))
                .await?
        {
            return Ok(Json(challenge(&s, &h, &dev, &cfg, proof, false).await?));
        }
        return Ok(Json(pass(&s, &h, &dev, proof, false).await?));
    }
    if !matches!(method, "audio" | "pick" | "rotate" | "slide") {
        return Err(needed());
    }
    if flag(&v, "alternative") {
        s.rate("verify-switch-device", &dev, 6, 600).await?;
        s.rate("verify-switch", network(&h), cfg.block.min(24), 600)
            .await?;
        let audio = method != "audio";
        return Ok(Json(challenge(&s, &h, &dev, &cfg, proof, audio).await?));
    }
    if challenge::matches(method, &proof["answer"], &v["answer"]) {
        s.redis
            .clone()
            .del::<_, ()>(s.key("verify-errors", &dev))
            .await?;
        return Ok(Json(pass(&s, &h, &dev, proof, true).await?));
    }
    let fails = s.rate("verify-errors", &dev, 40, 3600).await?;
    // Count errors even when a new first-party cookie was issued between
    // attempts. The shared cooldown cannot be extended by rejected requests.
    let peer = cohort(&s, &h);
    let peer_errors = s.rate("verify-cohort-errors", &peer, i64::MAX, 600).await?;
    if peer_errors % cfg.retries == 0 || fails % cfg.retries == 0 {
        redis::cmd("SET")
            .arg(s.key("verify-new-cooldown", &peer))
            .arg(1)
            .arg("EX")
            .arg(60)
            .arg("NX")
            .query_async::<Option<String>>(&mut s.redis.clone())
            .await?;
    }
    if fails % cfg.retries == 0 {
        let seconds = (60_i64 * 3_i64.pow((fails / cfg.retries - 1).min(4) as u32)).min(3600);
        s.redis
            .clone()
            .set_ex::<_, _, ()>(s.key("verify-lock", &dev), true, seconds as u64)
            .await?;
        event(&s, &h, &dev, action, "cooldown", "blocked", Some(seconds)).await?;
        return Err(blocked(action));
    }
    event(&s, &h, &dev, action, "answer", "failed", None).await?;
    let accessible = method == "audio";
    let mut next = challenge(&s, &h, &dev, &cfg, proof, accessible).await?;
    next["retry"] = json!(true);
    Ok(Json(next))
}

pub(crate) async fn require_challenge(s: &State, h: &HeaderMap) -> Result<Error> {
    let dev = device(s, h).ok_or_else(needed)?;
    s.redis
        .clone()
        .set_ex::<_, _, ()>(s.key("verify-force", &dev), true, 600)
        .await?;
    Ok(needed())
}
pub(crate) async fn check(s: &State, h: &HeaderMap, v: &Value, action: &str) -> Result<Value> {
    let dev = device(s, h).ok_or_else(needed)?;
    unlocked(s, &dev, action).await?;
    let proof = s
        .take("human", field(v, "human_ticket"))
        .await
        .map_err(|e| if e.0.is_server_error() { e } else { needed() })?;
    if field(&proof, "action") != action || field(&proof, "bind") != bind(s, h, &dev) {
        return Err(needed());
    }
    if !flag(&proof, "interactive")
        && s.redis
            .clone()
            .exists::<_, bool>(s.key("verify-force", &dev))
            .await?
    {
        return Err(needed());
    }
    Ok(proof)
}

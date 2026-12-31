use super::*;

async fn login(app: &Site, f: &Instance, user: &mut Browser) -> Value {
    let code = app.approve(user, "openid", None).await;
    app.exchange(f, &code, 200).await
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn internal_flags_are_live_and_private() {
    let (f, mut system_admin, mut user, own, other) = sites().await;
    let admin = roles::create(&mut system_admin, "业务管理").await;
    let a = login(&own, &f, &mut system_admin).await;
    let b = login(&own, &f, &mut user).await;
    let uid = user.get("session", 200).await["user"]["id"]
        .as_i64()
        .unwrap();
    for r in [own.inspect(&f, &a).await, own.info(&f, &a).await] {
        assert_eq!(r["is_system_admin"], true);
        assert!(r.get("admin").is_none() && r.get("super_admin").is_none());
    }
    for r in [own.inspect(&f, &b).await, own.info(&f, &b).await] {
        assert_eq!(r["is_system_admin"], false);
        assert!(r.get("admin").is_none() && r.get("super_admin").is_none());
    }
    let code = other.approve(&mut user, "openid", Some(&[])).await;
    let ext = other.exchange(&f, &code, 200).await;
    for r in [
        other.inspect(&f, &ext).await,
        other.info(&f, &ext).await,
        claims(&a),
    ] {
        for k in ["admin", "super_admin", "groups", "is_system_admin"] {
            assert!(r.get(k).is_none())
        }
    }
    system_admin
        .post(
            "admin/groups/member",
            json!({"id":admin["id"],"user_id":uid}),
            200,
        )
        .await;
    assert_eq!(own.inspect(&f, &b).await["groups"][0]["id"], admin["id"]);
    assert_eq!(own.info(&f, &b).await["is_system_admin"], false);
    sqlx::query("UPDATE memberships SET expires_at=now()-interval '1 second' WHERE user_id=$1")
        .bind(uid)
        .execute(&f.state.pool)
        .await
        .unwrap();
    assert_eq!(own.info(&f, &b).await["groups"], json!([]));
    assert_eq!(own.inspect(&f, &b).await["active"], true);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn internal_debug_credentials_are_separate_and_expire() {
    let (f, mut admin, mut b, own, ext) = sites().await;
    let callback = "https://localhost:8443/admin/oidc/callback";
    let enable = json!({"id":own.id,"action":"enable","callbacks":[callback]});
    let mut wrong = enable.clone();
    wrong["id"] = json!(ext.id);
    assert!(
        !admin
            .request("POST", "/api/v1/admin/apps/debug", wrong)
            .await
            .0
            .is_success()
    );
    let d = admin.post("admin/apps/debug", enable.clone(), 200).await;
    let id = d["id"].as_str().unwrap().to_string();
    let secret = d["secret"].as_str().unwrap();
    let debug = Site {
        id: id.clone(),
        auth: format!("Basic {}", STANDARD.encode(format!("{id}:{secret}"))),
        endpoint: "/oauth",
        verifier: own.verifier.clone(),
        callback: callback.into(),
    };
    let list = admin.get("admin/apps", 200).await;
    assert_eq!(
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["builtin"] == false)
            .count(),
        2
    );
    assert!(!list.to_string().contains(secret));
    let revealed = admin
        .post(
            "admin/apps/debug",
            json!({"id":own.id,"action":"reveal"}),
            200,
        )
        .await;
    assert!(revealed["secret"] == secret);
    assert_ne!(id, own.id);
    for restricted in [
        "logout",
        "profile.write",
        "email",
        "registered",
        "contacts.read",
    ] {
        let bad = debug
            .start(&b, &format!("openid {restricted}"), "none", false)
            .await;
        assert_eq!(param(&bad, "error"), "invalid_scope");
    }
    let silent = debug.start(&b, "openid", "none", false).await;
    assert_eq!(param(&silent, "error"), "interaction_required");
    let t = login(&debug, &f, &mut b).await;
    let real = login(&own, &f, &mut b).await;
    assert_eq!(t["scope"], "openid profile groups");
    assert_eq!(debug.inspect(&f, &t).await["active"], true);
    assert_eq!(own.inspect(&f, &t).await["active"], false);
    assert_eq!(debug.inspect(&f, &real).await["active"], false);
    let data = debug.info(&f, &t).await;
    assert!(data.get("email").is_none());
    assert_eq!(data["is_system_admin"], false);
    assert!(data.get("admin").is_none() && data.get("super_admin").is_none());
    for path in [
        "/api/v1/app/groups",
        "/api/v1/app/users/10001/access",
        "/oauth/events",
    ] {
        protocol(&f.router, path, &debug.auth, &[], 401).await;
    }
    for path in [
        "/api/v1/app/logout",
        "/api/v1/app/profile",
        "/api/v1/app/account-link",
    ] {
        let request = Request::post(path)
            .header("authorization", bearer(&t))
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(
            f.router.clone().oneshot(request).await.unwrap().status(),
            403
        );
    }
    let reply = navigate(&b, "/logout", false, &[("client_id", &id)]).await;
    assert!(reply.status().is_client_error());
    let rotated = protocol(
        &f.router,
        "/oauth/token",
        &debug.auth,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", t["refresh_token"].as_str().unwrap()),
        ],
        200,
    )
    .await;
    assert_eq!(rotated["scope"], "openid profile groups");
    sqlx::query("UPDATE clients SET debug_until=now()-interval '1 second' WHERE id=$1")
        .bind(&id)
        .execute(&f.state.pool)
        .await
        .unwrap();
    protocol(&f.router, "/oauth/userinfo", &bearer(&rotated), &[], 401).await;
    admin
        .post(
            "admin/apps/debug",
            json!({"id":own.id,"action":"renew"}),
            200,
        )
        .await;
    assert_eq!(debug.inspect(&f, &rotated).await["active"], false);
    let fresh = login(&debug, &f, &mut b).await;
    admin
        .post(
            "admin/apps/debug",
            json!({"id":own.id,"action":"disable"}),
            200,
        )
        .await;
    assert_eq!(own.inspect(&f, &real).await["active"], true);
    protocol(&f.router, "/oauth/userinfo", &bearer(&fresh), &[], 401).await;
    admin.post("admin/apps/debug", enable, 200).await;
    let final_token = login(&debug, &f, &mut b).await;
    for action in ["pause", "resume"] {
        admin
            .post(
                "admin/apps/change",
                json!({"id":own.id,"action":action}),
                200,
            )
            .await;
    }
    assert_eq!(debug.inspect(&f, &final_token).await["active"], false);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn system_grant_and_demotion_notify_each_affected_user_once() {
    let (f, mut system_admin, mut user, own, _) = sites().await;
    let uid = user.get("session", 200).await["user"]["id"]
        .as_i64()
        .unwrap();
    let before = login(&own, &f, &mut system_admin).await;
    let after = login(&own, &f, &mut user).await;
    let mut tx = f.state.pool.begin().await.unwrap();
    sqlx::query("UPDATE users SET system_admin=true,totp='fixture' WHERE id=$1")
        .bind(uid)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET system_admin=false WHERE id=10001")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let sent: Vec<(i64,String)>=sqlx::query_as("SELECT user_id,kind FROM outbox WHERE client_id=$1 AND kind IN ('groups.changed','access.changed') ORDER BY user_id")
        .bind(&own.id).fetch_all(&f.state.pool).await.unwrap();
    assert_eq!(
        sent,
        vec![
            (10001, "groups.changed".into()),
            (uid, "groups.changed".into())
        ]
    );
    for (t, system) in [(&before, false), (&after, true)] {
        for v in [own.info(&f, t).await, own.inspect(&f, t).await] {
            assert!(v.get("admin").is_none());
            assert_eq!(v["is_system_admin"], system);
            assert_eq!(
                v["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|g| g["name"] == "系统管理员"),
                system
            );
        }
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn debug_client_has_one_association_and_no_ordinary_admin_entry() {
    let (f, mut admin, mut user, app, _) = sites().await;
    let cb = "https://10.0.0.5:7443/cb";
    let endpoint = "admin/apps/debug";
    let enable = json!({"id":app.id,"action":"enable","callbacks":[cb]});
    user.post(endpoint, enable.clone(), 403).await;
    let d = admin.post(endpoint, enable.clone(), 200).await;
    let same = admin.post(endpoint, enable, 200).await;
    assert_eq!(same["id"], d["id"]);
    assert!(same["secret"] == d["secret"]);
    let id = d["id"].as_str().unwrap();
    let mut debug = Site {
        id: id.into(),
        auth: format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", id, d["secret"].as_str().unwrap()))
        ),
        endpoint: "/oauth",
        verifier: app.verifier.clone(),
        callback: cb.into(),
    };
    let initial = login(&debug, &f, &mut user).await;
    let list = user.get("account/grants?view=internal", 200).await;
    assert_eq!(list["items"][0]["id"], app.id);
    assert_eq!(list["items"][0]["active"], true);
    assert!(!list.to_string().contains(cb));
    assert!(
        !admin
            .request(
                "POST",
                "/api/v1/admin/apps/change",
                json!({"id":id,"action":"rotate"})
            )
            .await
            .0
            .is_success()
    );
    admin
        .post(endpoint, json!({"id":app.id,"action":"disable"}), 200)
        .await;
    assert_eq!(
        user.get("account/grants?view=internal", 200).await["items"][0]["active"],
        false
    );
    admin
        .post(endpoint, json!({"id":app.id,"action":"enable"}), 200)
        .await;
    assert_eq!(debug.inspect(&f, &initial).await["active"], false);
    let real = login(&app, &f, &mut user).await;
    let fresh = login(&debug, &f, &mut user).await;
    let cb2 = "https://[::1]:7443/cb";
    admin
        .post(
            endpoint,
            json!({"id":app.id,"action":"save","callbacks":[cb2]}),
            200,
        )
        .await;
    assert_eq!(debug.inspect(&f, &fresh).await["active"], false);
    debug.callback = cb2.into();
    let fresh = login(&debug, &f, &mut user).await;
    let changed = admin
        .post(endpoint, json!({"id":app.id,"action":"rotate"}), 200)
        .await;
    assert!(changed["secret"] != d["secret"]);
    assert_eq!(changed["id"], id);
    protocol(
        &f.router,
        "/oauth/introspect",
        &debug.auth,
        &[("token", fresh["access_token"].as_str().unwrap())],
        401,
    )
    .await;
    debug.auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", id, changed["secret"].as_str().unwrap()))
    );
    assert_eq!(debug.inspect(&f, &fresh).await["active"], false);
    let fresh = login(&debug, &f, &mut user).await;
    let revoke = Request::post("/oauth/revoke")
        .header("authorization", &debug.auth)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}",
            fresh["access_token"].as_str().unwrap()
        )))
        .unwrap();
    assert_eq!(
        f.router.clone().oneshot(revoke).await.unwrap().status(),
        200
    );
    assert_eq!(debug.inspect(&f, &fresh).await["active"], false);
    assert_eq!(app.inspect(&f, &real).await["active"], true);
    let list = user.get("account/grants?view=internal", 200).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["id"], app.id);
    assert_eq!(list["items"][0]["active"], true);
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated local PostgreSQL and Redis"]
async fn upgrade_preserves_duplicate_names_and_external_rules() {
    let f = Instance::start().await;
    let mut tx = f.state.pool.begin().await.unwrap();
    sqlx::raw_sql("CREATE SCHEMA previous; SET LOCAL search_path TO previous")
        .execute(&mut *tx)
        .await
        .unwrap();
    let migrations = sqlx::migrate!("./migrations");
    for m in migrations.iter().filter(|m| m.version < 21) {
        sqlx::raw_sql(&m.sql).execute(&mut *tx).await.unwrap();
    }
    sqlx::raw_sql("INSERT INTO clients(id,product,name,environment,app_type,sector,secret_hash,home,callbacks,policy,enabled)
        SELECT env,'DN7','Dist',env,CASE WHEN env='test' THEN 'authorized' ELSE 'internal' END,
            CASE WHEN env='test' THEN 's.example.org' END, 'hash-'||env,'https://s.example.org',ARRAY['https://s.example.org/login'],'any',env<>'development'
        FROM unnest(ARRAY['production','development','test']) env;
        INSERT INTO client_roles SELECT c.id,r.id FROM clients c CROSS JOIN roles r WHERE r.code='admin';")
        .execute(&mut *tx).await.unwrap();
    let preflight = include_str!("../../deploy/check_admission.sql");
    assert!(
        sqlx::query_scalar::<_, bool>(preflight)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    );
    let ddl = &migrations.iter().find(|m| m.version == 21).unwrap().sql;
    sqlx::raw_sql(ddl).execute(&mut *tx).await.unwrap();
    assert!(
        !sqlx::query_scalar::<_, bool>(preflight)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    );
    let valid: bool = sqlx::query_scalar(
        "SELECT count(DISTINCT name)=3 AND bool_and(secret_hash='hash-'||id) AND
        bool_and(enabled=(id<>'development')) AND bool_and(id<>'production' OR name='Dist') AND
        bool_and(policy=CASE WHEN id='test' THEN 'any' ELSE 'open' END) AND
        (SELECT array_agg(client_id) FROM client_roles)=ARRAY['test'] FROM clients",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(valid);
    tx.rollback().await.unwrap();
    f.close().await;
}

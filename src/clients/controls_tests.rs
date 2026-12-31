use super::*;

#[test]
fn obsolete_registration_fields_do_not_survive_into_previews() {
    let input = json!({"environment":"production","name":"Dist","product":"DN7"});
    let form: ClientForm = serde_json::from_value(input).unwrap();
    let serialized = serde_json::to_value(form).unwrap();
    assert!(serialized.get("environment").is_none());
    assert!(serialized.get("product").is_none());
    assert!(serialized.get("migration_from").is_none());
}

fn form(mode: &str) -> ClientForm {
    ClientForm {
        name: "Console".into(),
        service: service::Settings {
            service_key: if mode == "internal" {
                "console".into()
            } else {
                String::new()
            },
            ..Default::default()
        },
        app_type: mode.into(),
        home: "https://dist.example.org/".into(),
        callbacks: vec!["https://dist.example.org/return".into()],
        enabled: true,
        ..ClientForm::default()
    }
}

#[test]
fn internal_apps_drop_old_rules_while_authorized_apps_remain_restricted() {
    let role = Uuid::new_v4();
    let mut internal = form("internal");
    internal.policy = "all".into();
    internal.groups = vec![role];
    internal.normalize(false).unwrap();
    assert_eq!(internal.policy, "open");
    assert!(internal.groups.is_empty());
    form("internal").normalize(false).unwrap();
    let mut authorized = form("authorized");
    assert!(authorized.normalize(false).is_err());
    authorized.policy = "any".into();
    authorized.groups = vec![role];
    authorized.normalize(false).unwrap();
    assert_eq!(authorized.policy, "any");
    assert_eq!(authorized.groups, [role]);
    assert!(authorized.ensure_identity("internal", None).is_err());
    assert!(
        authorized
            .ensure_identity("authorized", Some("elsewhere.example.org"))
            .is_err()
    );
}

#[test]
fn migration_requests_are_explicitly_rejected() {
    assert!(ClientForm::parse(json!({"migration_from":"other"})).is_err());
}

#[test]
fn debug_addresses_require_https_and_literal_local_hosts() {
    for host in [
        "localhost",
        "127.0.0.1",
        "127.0.0.2",
        "10.0.0.1",
        "192.168.10.2",
        "172.16.0.1",
        "172.31.255.254",
        "[::1]",
        "[fd10:1234::1]",
        "[fc00::1]",
    ] {
        let uri = format!("https://{host}:8443/callback?dev=1");
        let urls = debug::callbacks(Some(vec![uri.clone(), uri.clone()])).unwrap();
        assert_eq!(urls.as_slice(), std::slice::from_ref(&uri));
        let mut ordinary = form("internal");
        ordinary.callbacks = vec![uri];
        assert!(ordinary.normalize(false).is_err(), "{host}");
    }
    for uri in [
        "http://localhost/cb",
        "https://localhost.example.org/cb",
        "https://demo.localhost/cb",
        "https://172.15.255.255/cb",
        "https://172.32.0.0/cb",
        "https://169.254.1.2/cb",
        "https://[fe80::1]/cb",
        "https://[::ffff:127.0.0.1]/cb",
        "https://0.0.0.0/cb",
        "https://[::]/cb",
        "https://localhost:0/cb",
        "https://user@localhost/cb",
        "https://127.0.0.1/cb#extra",
        "https://localhost/*",
        "https://127.1/cb",
        "https://127.0.0.1\\@example.org/cb",
        "https://www.example.org/cb",
    ] {
        assert!(debug::callbacks(Some(vec![uri.into()])).is_err(), "{uri}");
    }
    assert!(debug::callbacks(None).is_err());
    assert!(debug::callbacks(Some(vec![])).is_err());
    assert!(debug::callbacks(Some(vec!["https://localhost/cb".into(); 33])).is_err());
    let mut local = form("internal");
    local.callbacks = vec!["http://localhost:18999/cb".into()];
    local.normalize(true).unwrap();
    assert!(local.normalize(false).is_err());
}

#[test]
fn authorized_clients_keep_existing_https_callbacks_after_environment_removal() {
    let mut client = form("authorized");
    client.policy = "open".into();
    client.callbacks = vec!["https://192.168.20.10:8443/auth/return".into()];
    client.normalize(false).unwrap();
    assert_eq!(client.sector.as_deref(), Some("192.168.20.10"));
}

use std::process::Command;

#[test]
fn informational_commands_work_before_initialization() {
    for (option, expected) in [
        ("--version", concat!("dn7-id ", env!("CARGO_PKG_VERSION"))),
        ("--help", "dn7-id init"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_dn7-id"))
            .arg(option)
            .env_remove("DATABASE_URL")
            .env_remove("REDIS_URL")
            .env("DN7_SECRETS", "missing/identity.json")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{option} should work without a database"
        );
        assert!(String::from_utf8(output.stdout).unwrap().contains(expected));
    }
}

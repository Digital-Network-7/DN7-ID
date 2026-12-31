use std::{env, fs, path::PathBuf};

fn main() {
    embed_registry();
    println!("cargo:rerun-if-changed=migrations");
    println!("cargo:rerun-if-changed=config/blocked-passwords.txt");
    println!("cargo:rerun-if-changed=deploy/init.sql");
    println!("cargo:rerun-if-changed=deploy/check_admission.sql");
    if env::var_os("CARGO_FEATURE_EMBEDDED_UI").is_some() {
        embed_frontend();
    }
}

// Only Vite's runtime assets belong in a release, never source maps or local files.
fn embed_frontend() {
    println!("cargo:rerun-if-changed=web/dist");
    let assets = fs::read_dir("web/dist/assets")
        .expect("run npm --prefix web run build before compiling the embedded UI");
    let mut names = Vec::new();
    for asset in assets {
        let asset = asset.expect("read Vite asset");
        let Ok(name) = asset.file_name().into_string() else {
            continue;
        };
        if asset.file_type().unwrap().is_file()
            && (name.ends_with(".js") || name.ends_with(".css"))
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            names.push(name);
        }
    }
    names.sort();
    assert!(
        names.iter().any(|n| n.ends_with(".js")) && names.iter().any(|n| n.ends_with(".css")),
        "missing Vite JavaScript or stylesheet"
    );
    let mut table = String::from("match path {\n");
    for name in names {
        let mime = if name.ends_with(".js") {
            "text/javascript"
        } else {
            "text/css"
        };
        table.push_str(&format!(
            r#"  "/assets/{name}" => ("{mime}; charset=utf-8", include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/web/dist/assets/{name}")) as &[u8]),
"#
        ));
    }
    table.push_str("_ => return StatusCode::NOT_FOUND.into_response(),\n}");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("embedded_assets.rs"), table).expect("write Vite resource lookup");
}

fn embed_registry() {
    println!("cargo:rerun-if-changed=sdk/registry");
    println!("cargo:rerun-if-changed=sdk/browser/dn7-id.d.ts");
    println!("cargo:rerun-if-changed=sdk/check-browser.mjs");
    let mut versions = Vec::new();
    for file in fs::read_dir("sdk/registry").expect("missing SDK registry") {
        let file = file.expect("read SDK archive");
        let name = file.file_name().into_string().expect("UTF-8 filename");
        if name == "index" {
            continue;
        }
        let version = name
            .strip_prefix("dn7-id-sdk-")
            .and_then(|n| n.strip_suffix(".crate"))
            .expect("invalid package name");
        assert!(
            file.file_type().unwrap().is_file()
                && version.split('.').count() == 3
                && version
                    .split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        );
        versions.push(version.to_string());
    }
    versions.sort();
    assert!(
        versions.iter().any(|s| s == env!("CARGO_PKG_VERSION")),
        "freeze the current SDK before building"
    );
    let mut table = String::from("&[\n");
    for v in versions {
        table.push_str(&format!(r#"("{v}",include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/sdk/registry/dn7-id-sdk-{v}.crate")) as &[u8]),
"#));
    }
    table.push_str("]\n");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("sdk_packages.rs"), table).expect("write SDK package lookup");
}

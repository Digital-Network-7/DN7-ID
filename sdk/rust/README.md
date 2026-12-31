# DN7 ID SDK for Rust

Optional backend for DN7 internal applications. Rust 1.90+. Use the public, read-only Cargo registry at `sparse+https://id.dn7.cn/sdk/cargo/`. All version numbers follow DN7 ID. Existing versions remain available.

```toml
# .cargo/config.toml
[registries.dn7]
index = "sparse+https://id.dn7.cn/sdk/cargo/"
```

```toml
# Cargo.toml
[dependencies]
dn7-id-sdk = { version = "=0.1.11", registry = "dn7", features = ["axum"] }
```

The `axum` feature is optional. Construct one `Client` per app, store each pending transaction privately against the initiating browser session, consume it once and issue your own opaque HttpOnly app session. Recheck `client.request(&session, Activity::Passive).identity().await` for each protected request. Never log or return serialized SDK sessions to the browser. Only send the browser descriptor and accept the one-time receipt from the official browser SDK. For custom sign-out, give the signed-in view the independent marker from `Stored::logout_tag()` before confirmation. Use it as the official SDK's `logoutTag`. Authenticate the app cookie, validate CSRF and submit `client.suspend_logout(&store, key, logout_tag, retry)`. The marker can only be compared with the authenticated record. Never use it to find or authenticate the record. Respond with `{"status":"session_changed"}` on `Error::SessionChanged`. Bind each pending transaction to the original cookie and use `complete_logout` only on that record. Retain a short-lived completion result to acknowledge lost responses.

See [the integration guide](https://id.dn7.cn/docs?type=internal) for confirmation, refresh, revocation and event handling.

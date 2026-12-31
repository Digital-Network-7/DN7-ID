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
dn7-id-sdk = { version = "=0.1.14", registry = "dn7", features = ["axum"] }
```

## App setup

Call `client.preflight(Preflight::production()).await?` with the registered login callback on the client. Use `Preflight::debug()` for local credentials. Set `post_logout_redirect_uri`, `webhook` or `backchannel_logout_uri` to `Some(url)` for an exact comparison, `Some("")` to require an empty setting, or `None` to skip. Check `is_match()`. This read-only check does not sign a user in or contact notification endpoints.

## Login and fallback

Reuse a single `Client` for each internal application. Optional startup call `client.discover().await?` verifies the pinned internal issuer, endpoints and required capabilities. Credentialed calls and ticket requests do this automatically. Only public discovery results and JWKS are cached for five minutes. After an emergency key withdrawal, call `client.clear_jwks_cache().await` on each instance. Do not expose that operation publicly.

1. Check your app's request origin and CSRF token at start and completion. Generate an independent, random 32-byte secret for each guest session and keep it server-side. Resolve it using an opaque HttpOnly app cookie. Never derive it from the public request, state or receipt.
2. For the hosted SDK, call `start_login` and `bind_login` before returning only the descriptor. Implement `LoginStore::insert` with an atomic insert-if-absent expiring at `Pending::expires_at()` and `take` as a single read-and-delete across replicas. Call `finish_bound_login` with the initiating session's secret, request and receipt.
3. Full-page fallback uses `authorization_ticket`, the same `bind_login` and `finish_bound_redirect` with the raw query. Send only the returned URL to the browser. The direct URL builder `authorization` remains available if a public client ID in the URL is acceptable. Low-level `finish_login` and `finish_redirect` require your own equivalent browser binding and single consumption.
4. Verify the returned identity with a fresh `client.request(&session, Activity::Passive).identity().await?` before atomically replacing the original guest session. Do not replace a newer login. Rotate the cookie. Use a new request scope for every protected operation.
5. Save `Stored::expiring(session, app_deadline)` encrypted, with an absolute Unix deadline in seconds. Set the storage TTL to `expires_at()`. Use `Store::replace` with a revision check and `managed` before each live identity check. `cleanup_expired` safely removes an expired key. Schedule a sweep or use native TTLs for abandoned sessions.

## Outcomes and logout

`AccessDenied` maps to 403, including an explicit DN7 denial inside `invalid_grant`. `Inactive` maps to 401. Discovery and key service failures produce `Unavailable` (503). Stop the protected request on errors. Do not discard an otherwise valid session on temporary failure or repeat a credential with an ambiguous outcome. A lost refresh response fences the old refresh token. A remaining access token still requires introspection. When it expires, `Uncertain` requires a fresh login.

For ID-hosted sign-out, first verify the view and local session, suspend that login and call `end_session_ticket(&session, &registered_callback)`. Bind `pending` to that login revision with a five-minute TTL, then redirect to `url`. Atomically consume the matching state and use `verify_query` before completing only the intended local sign-out. The ID hint stays in the server POST. For custom sign-out, give the signed-in view the independent marker from `Stored::logout_tag()` as `logoutTag`. Authenticate the app cookie, validate origin and CSRF, then submit `client.suspend_logout(&store, key, logout_tag, retry)`. Never find or authenticate a record using the marker. Respond with `{"status":"session_changed"}` on `Error::SessionChanged`. Bind the pending transaction to the original cookie, use `complete_logout` only on that record and cache a short-lived result to acknowledge lost responses.

Use a CSRF-protected POST for sign-out initiation. A paused login can switch to official confirmation with `fallback_logout(&store, &key, original_tag, &registered_callback)`. Return only the hosted URL. Save the pending record once in the originating browser session. Resolve the raw callback with `complete_fallback_logout(&store, &key, pending, raw_query)`. Keep it paused on errors. `LogoutState`, `PendingReturn` and `PendingFallback` expose `state()` and `expires_at()` (Unix seconds). Serialize refreshes across replicas per session. Reusing a rotated refresh token revokes the family.

The browser client can read the app backend's confirmed state with `syncSession()` after a hosted return. This updates UI hints only. The SDK uses AWS-LC for JWT operations.

Never log or return serialized SDK credentials, pending records or bindings to clients. See the [integration guide](https://id.dn7.cn/docs?type=internal) and [HTTP contract test](https://github.com/Digital-Network-7/DN7-ID/blob/main/sdk/contract/tests/service.rs).

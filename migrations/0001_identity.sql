CREATE TABLE platform (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    registrations bigint NOT NULL DEFAULT 0 CHECK (registrations >= 0),
    settings jsonb NOT NULL DEFAULT '{}'
);
INSERT INTO platform DEFAULT VALUES;

CREATE TABLE users (
    id bigint PRIMARY KEY CHECK (id=10001 OR id BETWEEN 10100 AND 99999 OR id BETWEEN 100001 AND 9999999999),
    handle uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    username text,
    nickname text NOT NULL,
    email text,
    avatar text,
    password_hash text,
    owner boolean NOT NULL DEFAULT false,
    totp text,
    totp_counter bigint NOT NULL DEFAULT -1,
    auth_version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    renamed_at timestamptz,
    accepted_at timestamptz NOT NULL DEFAULT now(),
    terms text NOT NULL,
    privacy text NOT NULL,
    banned_until timestamptz,
    ban_reason text,
    deleting_at timestamptz,
    removed_at timestamptz,
    CHECK (removed_at IS NOT NULL OR (username IS NOT NULL AND password_hash IS NOT NULL))
);
CREATE UNIQUE INDEX current_name ON users (lower(username));
CREATE UNIQUE INDEX verified_mail ON users (lower(email));
CREATE UNIQUE INDEX one_owner ON users (owner) WHERE owner;
CREATE INDEX users_newest ON users (created_at DESC,id);
CREATE INDEX users_pending ON users (deleting_at) WHERE deleting_at IS NOT NULL;
CREATE TABLE names (
    normalized text PRIMARY KEY,
    user_id bigint REFERENCES users,
    expires_at timestamptz
);
CREATE INDEX names_reap ON names(expires_at) WHERE expires_at IS NOT NULL;
CREATE TABLE security_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    credential text UNIQUE NOT NULL,
    user_id bigint NOT NULL REFERENCES users,
    label text NOT NULL,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX security_keys_user ON security_keys(user_id);
CREATE TABLE sessions (
    sid text PRIMARY KEY,
    ref uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(),
    user_id bigint NOT NULL REFERENCES users,
    device text NOT NULL,
    remembered boolean NOT NULL,
    ip text NOT NULL,
    region text NOT NULL DEFAULT '',
    browser text NOT NULL,
    os text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    UNIQUE(user_id,device)
);
CREATE INDEX sessions_expiry ON sessions (expires_at);
CREATE TABLE audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id bigint REFERENCES users,
    action text NOT NULL,
    target text,
    ip text,
    detail jsonb NOT NULL DEFAULT '{}',
    at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_user_recent ON audit(user_id,at DESC);
CREATE INDEX audit_activity ON audit(action,at DESC);
CREATE INDEX audit_recent ON audit(at DESC);
CREATE TABLE appeals (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    login text NOT NULL, contact text NOT NULL, reason text NOT NULL,
    state text NOT NULL DEFAULT 'pending', created_at timestamptz NOT NULL DEFAULT now(),
    handled_at timestamptz, handled_by bigint REFERENCES users
);
CREATE TABLE roles (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), code text UNIQUE NOT NULL,
    name text UNIQUE NOT NULL, builtin boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO roles (code,name,builtin) VALUES ('admin','管理员',true),('maintenance','网站维护',true);
CREATE TABLE memberships (
    role_id uuid NOT NULL REFERENCES roles ON DELETE CASCADE,
    user_id bigint NOT NULL REFERENCES users,
    expires_at timestamptz, granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (role_id,user_id)
);
CREATE INDEX memberships_user ON memberships(user_id,role_id);
CREATE INDEX memberships_expire ON memberships(expires_at) WHERE expires_at IS NOT NULL;
CREATE TABLE clients (
    id text PRIMARY KEY,
    product text NOT NULL, name text NOT NULL,
    environment text NOT NULL CHECK (environment IN ('development','test','production')),
    secret_hash text NOT NULL, previous_hash text, previous_until timestamptz,
    callbacks text[] NOT NULL, home text NOT NULL, icon text, description text NOT NULL DEFAULT '',
    webhook text, hook_key text, permissions text[] NOT NULL DEFAULT '{}',
    policy text NOT NULL DEFAULT 'closed' CHECK (policy IN ('closed','open','any','all')),
    enabled boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    version bigint NOT NULL DEFAULT 1,
    UNIQUE(product,name,environment)
);
CREATE TABLE client_roles (
    client_id text REFERENCES clients ON DELETE CASCADE, role_id uuid REFERENCES roles ON DELETE RESTRICT,
    PRIMARY KEY(client_id,role_id)
);
CREATE INDEX client_roles_role ON client_roles(role_id);
CREATE TABLE grants (
    client_id text REFERENCES clients ON DELETE CASCADE, user_id bigint REFERENCES users,
    approved text[] NOT NULL DEFAULT '{}', decided text[] NOT NULL DEFAULT '{}',
    since timestamptz NOT NULL DEFAULT now(), changed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(client_id,user_id)
);
CREATE INDEX grants_user ON grants(user_id);
CREATE TABLE access_tokens (
    digest text PRIMARY KEY, sid text NOT NULL REFERENCES sessions ON DELETE CASCADE,
    client_id text NOT NULL REFERENCES clients ON DELETE CASCADE,
    scopes text[] NOT NULL, expires_at timestamptz NOT NULL
);
CREATE INDEX access_by_session ON access_tokens(sid);
CREATE INDEX access_by_client ON access_tokens(client_id);
CREATE INDEX access_expiry ON access_tokens(expires_at);
CREATE TABLE outbox (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id text REFERENCES clients ON DELETE CASCADE, user_id bigint REFERENCES users,
    kind text NOT NULL, payload text NOT NULL,
    attempt integer NOT NULL DEFAULT 0, due timestamptz NOT NULL DEFAULT now(),
    state text NOT NULL DEFAULT 'queued', created_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);
CREATE INDEX delivery_order ON outbox(due) WHERE state='queued';
CREATE INDEX delivery_cleanup ON outbox(finished_at) WHERE finished_at IS NOT NULL;
CREATE INDEX delivery_client ON outbox(client_id);

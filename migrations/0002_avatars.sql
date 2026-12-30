CREATE TABLE avatars (
    user_id bigint PRIMARY KEY REFERENCES users, ref uuid NOT NULL UNIQUE, image bytea NOT NULL
);

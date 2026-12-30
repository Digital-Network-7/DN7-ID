-- Rotated atomically with each access token. Deleting the session removes both.
ALTER TABLE access_tokens ADD COLUMN refresh_digest text UNIQUE;

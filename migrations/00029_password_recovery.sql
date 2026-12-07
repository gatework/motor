-- +goose Up
CREATE TABLE password_recovery_requests (
    id            uuid PRIMARY KEY,
    user_id       bigint REFERENCES users (id) ON DELETE CASCADE,
    email         text NOT NULL DEFAULT '',
    auth_version  bigint NOT NULL DEFAULT 0,
    account_updated_at timestamptz,
    token_digest  bytea NOT NULL UNIQUE,
    expires_at    timestamptz NOT NULL,
    sent_at       timestamptz
);
CREATE INDEX password_recovery_expiry ON password_recovery_requests (expires_at);
CREATE INDEX users_recovery_mail ON users (lower(email)) WHERE deleted_at IS NULL AND email <> '';

-- +goose Down
DROP INDEX users_recovery_mail;
DROP TABLE password_recovery_requests;

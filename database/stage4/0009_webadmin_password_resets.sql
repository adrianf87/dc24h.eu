CREATE TABLE IF NOT EXISTS dc24h_password_resets (
    token BINARY(32) NOT NULL PRIMARY KEY,
    account_id BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    mailbox_digest BINARY(32) NOT NULL,
    verified_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    delivered BOOLEAN NOT NULL DEFAULT FALSE,
    KEY (expires_at),
    FOREIGN KEY (account_id) REFERENCES dc24h_accounts(id),
    CHECK (expires_at > created_at AND expires_at - created_at <= 900000)
) ENGINE=InnoDB

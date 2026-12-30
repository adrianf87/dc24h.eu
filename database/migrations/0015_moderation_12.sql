CREATE TABLE dc24h_moderation_duties (
    account_id BIGINT NOT NULL,
    starts_at BIGINT NOT NULL,
    ends_at BIGINT NOT NULL,
    max_seconds BIGINT NOT NULL,
    channels VARBINARY(8) NOT NULL,
    scope VARBINARY(16) NOT NULL,
    revoked_at BIGINT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (account_id),
    CONSTRAINT dc24h_moderation_duties_account FOREIGN KEY (account_id) REFERENCES dc24h_accounts(id) ON DELETE CASCADE
) ENGINE=InnoDB

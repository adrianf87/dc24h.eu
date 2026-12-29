CREATE TABLE dc24h_account_restrictions (
    id BIGINT NOT NULL AUTO_INCREMENT,
    account_id BIGINT NOT NULL,
    actor_id BIGINT NOT NULL,
    ban_id BIGINT NULL,
    scope VARBINARY(16) NOT NULL,
    reason VARBINARY(256) NOT NULL,
    starts_at BIGINT NOT NULL,
    ends_at BIGINT NOT NULL,
    shortened_until BIGINT NULL,
    revoked_at BIGINT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    KEY dc24h_account_restrictions_active (ends_at,id),
    KEY dc24h_account_restrictions_subject (account_id,id),
    CONSTRAINT dc24h_account_restrictions_account FOREIGN KEY (account_id) REFERENCES dc24h_accounts(id) ON DELETE RESTRICT,
    CONSTRAINT dc24h_account_restrictions_ban FOREIGN KEY (ban_id) REFERENCES dc24h_bans(id) ON DELETE RESTRICT,
    CONSTRAINT dc24h_account_restrictions_period CHECK (starts_at < ends_at)
) ENGINE=InnoDB

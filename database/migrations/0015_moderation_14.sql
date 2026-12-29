CREATE TABLE dc24h_moderation_mail_preferences (
    account_id BIGINT NOT NULL,
    enabled TINYINT NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id),
    CONSTRAINT dc24h_moderation_mail_account FOREIGN KEY (account_id) REFERENCES dc24h_accounts(id) ON DELETE CASCADE
) ENGINE=InnoDB

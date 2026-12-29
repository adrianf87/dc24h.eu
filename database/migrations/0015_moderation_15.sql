CREATE TABLE dc24h_moderation_mail (
    id BIGINT NOT NULL AUTO_INCREMENT,
    account_id BIGINT NOT NULL,
    ban_id BIGINT NOT NULL,
    ban_revision BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    state VARBINARY(16) NOT NULL DEFAULT 'pending',
    attempted_at BIGINT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY dc24h_moderation_mail_decision (ban_id,ban_revision),
    KEY dc24h_moderation_mail_queue (state,id),
    CONSTRAINT dc24h_moderation_mail_ban FOREIGN KEY (ban_id) REFERENCES dc24h_bans(id) ON DELETE CASCADE,
    CONSTRAINT dc24h_moderation_mail_recipient FOREIGN KEY (account_id) REFERENCES dc24h_accounts(id) ON DELETE CASCADE
) ENGINE=InnoDB

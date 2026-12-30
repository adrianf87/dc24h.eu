CREATE TABLE dc24h_ban_ip_exceptions (
    id BIGINT NOT NULL AUTO_INCREMENT,
    ban_id BIGINT NOT NULL,
    account_id BIGINT NOT NULL,
    created_by BIGINT NOT NULL,
    reason VARBINARY(256) NOT NULL,
    ends_at BIGINT NOT NULL,
    revoked_at BIGINT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    KEY dc24h_ban_exceptions_live (ends_at,id),
    CONSTRAINT dc24h_ban_exceptions_rule FOREIGN KEY (ban_id) REFERENCES dc24h_bans(id) ON DELETE CASCADE,
    CONSTRAINT dc24h_ban_exceptions_subject FOREIGN KEY (account_id) REFERENCES dc24h_accounts(id) ON DELETE RESTRICT
) ENGINE=InnoDB

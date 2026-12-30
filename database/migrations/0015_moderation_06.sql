CREATE TABLE dc24h_ban_reviews (
    ban_id BIGINT NOT NULL,
    assignee_id BIGINT NOT NULL,
    written_by BIGINT NOT NULL,
    due_at BIGINT NOT NULL,
    note VARBINARY(512) NOT NULL,
    reviewed_at BIGINT NULL,
    PRIMARY KEY (ban_id),
    KEY dc24h_ban_reviews_due (due_at,ban_id),
    CONSTRAINT dc24h_ban_reviews_ban FOREIGN KEY (ban_id) REFERENCES dc24h_bans(id) ON DELETE CASCADE,
    CONSTRAINT dc24h_ban_reviews_assignee FOREIGN KEY (assignee_id) REFERENCES dc24h_accounts(id) ON DELETE RESTRICT
) ENGINE=InnoDB

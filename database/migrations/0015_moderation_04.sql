CREATE TABLE dc24h_ban_replacements (
    old_id BIGINT NOT NULL,
    new_id BIGINT NOT NULL,
    PRIMARY KEY (old_id),
    UNIQUE KEY dc24h_ban_replacements_successor (new_id),
    CONSTRAINT dc24h_ban_replacements_old FOREIGN KEY (old_id) REFERENCES dc24h_bans(id) ON DELETE CASCADE,
    CONSTRAINT dc24h_ban_replacements_new FOREIGN KEY (new_id) REFERENCES dc24h_bans(id) ON DELETE CASCADE
) ENGINE=InnoDB

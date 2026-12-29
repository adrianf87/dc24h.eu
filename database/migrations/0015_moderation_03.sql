CREATE TABLE dc24h_ban_requests (
    actor_id BIGINT NOT NULL,
    operation_id VARBINARY(36) NOT NULL,
    position INT NOT NULL,
    intent VARBINARY(1024) NOT NULL,
    ban_id BIGINT NOT NULL,
    PRIMARY KEY (actor_id,operation_id,position),
    CONSTRAINT dc24h_ban_request_actor FOREIGN KEY (actor_id)
        REFERENCES dc24h_accounts(id) ON DELETE RESTRICT,
    CONSTRAINT dc24h_ban_request_result FOREIGN KEY (ban_id)
        REFERENCES dc24h_bans(id) ON DELETE CASCADE
) ENGINE=InnoDB

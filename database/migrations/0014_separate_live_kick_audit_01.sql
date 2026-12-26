CREATE TABLE dc24h_live_kick_audit (
    id BIGINT NOT NULL AUTO_INCREMENT,
    occurred_at BIGINT NOT NULL,
    actor_id BIGINT NOT NULL,
    target_id BIGINT NOT NULL,
    outcome VARBINARY(16) NOT NULL,
    PRIMARY KEY (id),
    KEY dc24h_live_kick_audit_actor (actor_id, id),
    CONSTRAINT dc24h_live_kick_audit_time CHECK (occurred_at BETWEEN 0 AND 253402300799),
    CONSTRAINT dc24h_live_kick_audit_target CHECK (target_id > 0),
    CONSTRAINT dc24h_live_kick_audit_outcome CHECK (outcome IN ('started','succeeded','failed')),
    CONSTRAINT dc24h_live_kick_audit_actor FOREIGN KEY (actor_id) REFERENCES dc24h_accounts(id) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB

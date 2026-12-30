CREATE TABLE dc24h_live_kick_details (
    kick_id BIGINT NOT NULL,
    actor_id BIGINT NOT NULL,
    operation_id VARBINARY(36) NULL,
    instance VARBINARY(32) NOT NULL,
    source VARBINARY(8) NOT NULL,
    category VARBINARY(24) NOT NULL,
    public_reason VARBINARY(256) NOT NULL,
    staff_note VARBINARY(512) NOT NULL,
    target_kind VARBINARY(16) NOT NULL DEFAULT '',
    target_subject VARBINARY(64) NOT NULL DEFAULT '',
    rule_version VARBINARY(32) NOT NULL DEFAULT '',
    rule_reference VARBINARY(64) NOT NULL DEFAULT '',
    operation_kind VARBINARY(16) NOT NULL DEFAULT '',
    operation_reference VARBINARY(104) NOT NULL DEFAULT '',
    result VARBINARY(24) NULL,
    resolved_at BIGINT NULL,
    PRIMARY KEY (kick_id),
    UNIQUE KEY dc24h_kick_operation (actor_id,operation_id),
    KEY dc24h_kick_batches (actor_id,operation_kind,operation_reference),
    CONSTRAINT dc24h_kick_details_event FOREIGN KEY (kick_id)
        REFERENCES dc24h_live_kick_audit(id) ON DELETE CASCADE
) ENGINE=InnoDB

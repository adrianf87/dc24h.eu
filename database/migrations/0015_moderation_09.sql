CREATE TABLE dc24h_moderation_case_events (
    id BIGINT NOT NULL AUTO_INCREMENT,
    case_id BIGINT NOT NULL,
    actor_id BIGINT NULL,
    event_type VARBINARY(24) NOT NULL,
    record_id BIGINT NULL,
    message VARBINARY(512) NOT NULL,
    occurred_at BIGINT NOT NULL,
    PRIMARY KEY (id),
    KEY dc24h_case_events_timeline (case_id,id),
    KEY dc24h_case_events_lookup (event_type,record_id),
    CONSTRAINT dc24h_case_events_parent FOREIGN KEY (case_id) REFERENCES dc24h_moderation_cases(id) ON DELETE CASCADE
) ENGINE=InnoDB

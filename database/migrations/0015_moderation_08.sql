CREATE TABLE dc24h_moderation_cases (
    id BIGINT NOT NULL AUTO_INCREMENT,
    reference VARBINARY(32) NOT NULL,
    subject_kind VARBINARY(16) NOT NULL,
    subject VARBINARY(64) NOT NULL,
    title VARBINARY(256) NOT NULL,
    assigned_to BIGINT NOT NULL,
    created_by BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    state VARBINARY(16) NOT NULL DEFAULT 'open',
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    UNIQUE KEY dc24h_moderation_cases_ref (reference),
    KEY dc24h_moderation_cases_subject (subject_kind,subject,id)
) ENGINE=InnoDB

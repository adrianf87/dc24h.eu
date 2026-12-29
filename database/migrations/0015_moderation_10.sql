CREATE TABLE dc24h_moderation_settings (
    id INT NOT NULL,
    require_approval TINYINT NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    CONSTRAINT dc24h_moderation_settings_singleton CHECK (id=1)
) ENGINE=InnoDB

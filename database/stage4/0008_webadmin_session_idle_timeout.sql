CREATE TABLE IF NOT EXISTS dc24h_webadmin_settings (
    id TINYINT UNSIGNED NOT NULL PRIMARY KEY CHECK (id = 1),
    session_idle_seconds INT UNSIGNED NOT NULL CHECK (session_idle_seconds BETWEEN 1 AND 86400)
) ENGINE=InnoDB
@@
INSERT INTO dc24h_webadmin_settings(id, session_idle_seconds) VALUES (1, 1800)
ON DUPLICATE KEY UPDATE id = VALUES(id)

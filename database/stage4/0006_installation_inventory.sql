CREATE TABLE IF NOT EXISTS dc24h_installed_releases (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    installation_id CHAR(64) CHARACTER SET ascii NOT NULL,
    release_name VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    hub_version VARCHAR(64) CHARACTER SET ascii NOT NULL,
    webadmin_version VARCHAR(64) CHARACTER SET ascii NOT NULL,
    db_schema_version VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    native_migration_version INT UNSIGNED NOT NULL,
    webadmin_migration_version INT UNSIGNED NOT NULL,
    git_commit CHAR(40) CHARACTER SET ascii NULL,
    action ENUM('install','upgrade') NOT NULL,
    installed_at BIGINT NOT NULL,
    is_current BOOLEAN NOT NULL DEFAULT TRUE,
    KEY (installation_id, installed_at),
    KEY (is_current),
    CHECK (installed_at >= 0)
) ENGINE=InnoDB
@@
CREATE TABLE IF NOT EXISTS dc24h_schema_versions (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    schema_version VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    hub_version VARCHAR(64) CHARACTER SET ascii NOT NULL,
    webadmin_version VARCHAR(64) CHARACTER SET ascii NOT NULL,
    native_migration_version INT UNSIGNED NOT NULL,
    webadmin_migration_version INT UNSIGNED NOT NULL,
    previous_schema_version VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    applied_at BIGINT NOT NULL,
    is_current BOOLEAN NOT NULL DEFAULT TRUE,
    KEY (schema_version),
    KEY (is_current),
    CHECK (applied_at >= 0)
) ENGINE=InnoDB
@@
CREATE TABLE IF NOT EXISTS dc24h_installed_files (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    release_id BIGINT UNSIGNED NOT NULL,
    component ENUM('hub','webadmin','database','systemd','apache','config','script','runtime') NOT NULL,
    installed_path VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    source_path VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    sha256 CHAR(64) CHARACTER SET ascii NULL,
    file_size BIGINT UNSIGNED NOT NULL,
    file_mode VARCHAR(8) CHARACTER SET ascii NOT NULL,
    owner_user VARCHAR(64) CHARACTER SET ascii NOT NULL,
    owner_group VARCHAR(64) CHARACTER SET ascii NOT NULL,
    is_secret BOOLEAN NOT NULL DEFAULT FALSE,
    installed_at BIGINT NOT NULL,
    UNIQUE KEY dc24h_installed_files_release_path (release_id, installed_path),
    KEY (installed_path(191)),
    KEY (component),
    FOREIGN KEY (release_id) REFERENCES dc24h_installed_releases(id) ON DELETE CASCADE,
    CHECK (installed_at >= 0)
) ENGINE=InnoDB

UPDATE dc24h_webadmin_settings SET session_idle_seconds = 43200 WHERE session_idle_seconds > 43200
@@
UPDATE dc24h_sessions SET expires_at = seen_at + 43200000 WHERE expires_at > seen_at + 43200000
@@
ALTER TABLE dc24h_webadmin_settings
    ADD CONSTRAINT IF NOT EXISTS dc24h_webadmin_session_idle_max CHECK (session_idle_seconds <= 43200)

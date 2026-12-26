INSERT INTO dc24h_live_kick_audit (id, occurred_at, actor_id, target_id, outcome)
SELECT id, occurred_at, actor_id, target_id, outcome
FROM dc24h_audit_events WHERE action = 'users.kick'

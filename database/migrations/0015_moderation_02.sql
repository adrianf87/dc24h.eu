ALTER TABLE dc24h_audit_events
    ADD INDEX dc24h_audit_ban_policy (target_kind,id),
    ADD INDEX dc24h_audit_ban_record (target_kind,target_id,id)

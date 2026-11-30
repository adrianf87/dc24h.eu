CREATE OR REPLACE PROCEDURE stage4_confirm_owner(IN aid BIGINT, IN expected BIGINT, IN now_ms BIGINT)
SQL SECURITY DEFINER
MODIFIES SQL DATA
BEGIN
    UPDATE dc24h_accounts a JOIN dc24h_emails e ON e.account_id=a.id
       SET a.status='active', a.revision=a.revision+1,
           a.updated_at=GREATEST(a.updated_at,now_ms DIV 1000), e.verified_at=now_ms
     WHERE a.id=aid AND a.name='Owner' AND a.role='owner' AND a.status='disabled'
       AND a.revision=expected AND e.initial_owner=1 AND e.verified_at IS NULL;
    IF ROW_COUNT() <> 2 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Owner enrollment refused';
    END IF;
END

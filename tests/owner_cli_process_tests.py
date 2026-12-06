"""Real owner CLI against the parent's disposable MariaDB, never production."""
from pathlib import Path
import re
import subprocess


def exercise(binary, config, folder, sql):
    proof = folder / 'owner-account.password'
    proof.write_text('Owner CLI private password 42!\n')
    proof.chmod(0o600)
    wrong = folder / 'owner-wrong.password'
    wrong.write_text('Wrong CLI private password 42!\n')
    wrong.chmod(0o600)

    def call(*args, success=False):
        result = subprocess.run([binary, '--config', str(config), *map(str, args)],
                                text=True, capture_output=True, timeout=20)
        assert (result.returncode == 0) == success, result.stderr
        for secret in ('Owner CLI private password', 'Wrong CLI private password', '$dc24h-scrypt$', str(proof)):
            assert secret not in result.stdout + result.stderr
        return result

    flags = ['--bootstrap', 'HubOwnerCLI', '--password-file', proof]
    call(*flags)  # Explicit stopped-hub acknowledgement is mandatory.
    proof.chmod(0o644)
    call(*flags, '--confirm-stopped')
    proof.chmod(0o600)
    link = folder / 'owner-linked.password'
    link.symlink_to(proof)
    call('--bootstrap', 'HubOwnerCLI', '--password-file', link, '--confirm-stopped')
    call(*flags, '--confirm-stopped', '--revision', '1')  # Unknown combination.
    assert sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner'") == '0'
    result = call(*flags, '--confirm-stopped', success=True)
    owner = re.search(r'owner_id=(\d+) owner_revision=1', result.stdout)[1]
    call(*flags, '--confirm-stopped')
    assert sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner'") == '1'
    # The hub Owner enrolls its chosen login/CID with its own hub password (AES-GCM sealed copy).
    key = folder / 'adc.key'
    key.write_text('0123456789abcdef' * 4 + '\n')
    key.chmod(0o600)
    cid = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFA'
    enroll = ['--hub-enroll-owner', 'HubOwnerCLI', '--nickname', 'HubOwnerCLI', '--cid', cid,
              '--adc-key-file', key, '--password-file', proof]
    call(*enroll)  # Stopped-hub acknowledgement is mandatory.
    call(*enroll[:1], 'OwnerCLISuccessor', *enroll[2:], '--confirm-stopped')  # Non-owner refused.
    call(*enroll[:-1], wrong, '--confirm-stopped')  # Wrong password proof.
    key.chmod(0o644)
    call(*enroll, '--confirm-stopped')  # Key must be private.
    key.chmod(0o600)
    assert sql('SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials') == '0'
    result = call(*enroll, '--confirm-stopped', success=True)
    assert f'owner_id={owner} owner_revision=1' in result.stdout
    assert sql('SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials') == '1'
    assert sql(f"SELECT CONCAT(nickname,':',cid) FROM dc24h.dc24h_account_identities WHERE account_id={owner}") == f'HubOwnerCLI:{cid}'
    assert sql(f"SELECT LEFT(secret,9) FROM dc24h.dc24h_account_adc_credentials WHERE account_id={owner}") == 'DC24HADC1'
    call(*enroll, '--confirm-stopped')  # Never overwrite an existing credential.
    sql("INSERT INTO dc24h.dc24h_accounts(name,role,status,created_at,updated_at) "
        f"SELECT 'OwnerCLISuccessor','administrator','active',created_at,updated_at FROM dc24h.dc24h_accounts WHERE id={owner};")
    target = sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='OwnerCLISuccessor'")
    sql("INSERT INTO dc24h.dc24h_account_credentials(account_id,verifier,created_at) "
        f"SELECT {target},verifier,created_at FROM dc24h.dc24h_account_credentials WHERE account_id={owner};")
    flags = ['--transfer', owner, '--revision', '1', '--to', target, '--to-revision', '1',
             '--password-file', proof, '--target-password-file', wrong, '--confirm-stopped']
    call(*flags)
    assert sql(f"SELECT role FROM dc24h.dc24h_accounts WHERE id={owner}") == 'owner'
    flags[-2] = proof
    result = call(*flags, success=True)
    assert f'former_owner_id={owner} former_owner_revision=2' in result.stdout
    assert f'owner_id={target} owner_revision=2' in result.stdout
    assert sql(f"SELECT CONCAT(role,':',status) FROM dc24h.dc24h_accounts WHERE id={owner}") == 'administrator:disabled'
    assert sql(f"SELECT CONCAT(role,':',status) FROM dc24h.dc24h_accounts WHERE id={target}") == 'owner:active'
    call(*flags)  # Stale IDs/revisions never replay a successful write.
    assert sql('SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials') == '0'  # Transfer revokes hub credentials.
    assert sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner' AND status='active'") == '1'
    # With Stage IV emails present, a separate WebAdmin Owner (chosen login + separate password) coexists with
    # the hub Owner, cannot be bootstrapped twice, and cannot be enrolled for hub ADC login.
    sql("""CREATE TABLE dc24h.dc24h_emails (
        account_id BIGINT NOT NULL PRIMARY KEY,
        email VARCHAR(254) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
        initial_owner TINYINT NULL UNIQUE,
        verified_at BIGINT NULL,
        FOREIGN KEY (account_id) REFERENCES dc24h.dc24h_accounts(id)
    ) ENGINE=InnoDB""")
    try:
        web_proof = folder / 'web-owner.password'
        web_proof.write_text('WebAdmin Owner separate password 99!\n')
        web_proof.chmod(0o600)
        web_email = folder / 'web-owner.email'
        web_email.write_text('webowner@example.test\n')
        web_email.chmod(0o600)
        web_res = call('--stage4-bootstrap', 'WebPanelOwner', '--password-file', web_proof,
                       '--email-file', web_email, '--confirm-stopped', success=True)
        web_owner = re.search(r'owner_id=(\d+) owner_revision=1', web_res.stdout)[1]
        assert sql(f"SELECT CONCAT(name,':',role,':',status) FROM dc24h.dc24h_accounts WHERE id={web_owner}") == 'WebPanelOwner:owner:disabled'
        assert sql(f"SELECT CONCAT(email,':',initial_owner) FROM dc24h.dc24h_emails WHERE account_id={web_owner}") == 'webowner@example.test:1'
        call('--stage4-bootstrap', 'SecondWebOwner', '--password-file', web_proof,
             '--email-file', web_email, '--confirm-stopped')  # Second WebAdmin Owner refused.
        call('--bootstrap', 'SecondHubOwner', '--password-file', proof, '--confirm-stopped')  # Second hub Owner refused.
        cid2 = 'BBCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFI'
        call('--hub-enroll-owner', 'WebPanelOwner', '--nickname', 'WebPanelOwner', '--cid', cid2,
             '--adc-key-file', key, '--password-file', web_proof, '--confirm-stopped')  # WebAdmin Owner refused on hub.
        call('--hub-enroll-owner', 'OwnerCLISuccessor', '--nickname', 'OwnerCLISuccessor', '--cid', cid2,
             '--adc-key-file', key, '--password-file', web_proof, '--confirm-stopped')  # WebAdmin password refused on hub.
        call('--hub-enroll-owner', 'OwnerCLISuccessor', '--nickname', 'OwnerCLISuccessor', '--cid', cid2,
             '--adc-key-file', key, '--password-file', proof, '--confirm-stopped', success=True)
        assert sql('SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials') == '1'
        assert sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner'") == '2'
        # Shared enrollment activates hub access with the existing password.
        # The WebAdmin mailbox still awaits its first code.
        session = ['--hub-enroll-owner', 'WebPanelOwner', '--session-cid',
                   '--adc-key-file', key, '--password-file', web_proof]
        call(*session, '--confirm-stopped')  # Shared Owner opt-in required.
        call(*session[:-1], wrong, '--share-webadmin-owner', '--confirm-stopped')
        assert sql(f"SELECT COUNT(*) FROM dc24h.dc24h_account_identities WHERE account_id={web_owner}") == '0'
        assert sql(f"SELECT CONCAT(status,':',revision) FROM dc24h.dc24h_accounts WHERE id={web_owner}") == 'disabled:1'
        result = call(*session, '--share-webadmin-owner', '--confirm-stopped', success=True)
        assert f'owner_id={web_owner} owner_revision=2' in result.stdout
        assert sql(f"SELECT LEFT(secret,9) FROM dc24h.dc24h_account_adc_credentials WHERE account_id={web_owner}") == 'DC24HADC2'
        assert sql(f"SELECT COUNT(*) FROM dc24h.dc24h_account_identities WHERE account_id={web_owner}") == '0'
        assert sql(f"SELECT CONCAT(status,':',revision) FROM dc24h.dc24h_accounts WHERE id={web_owner}") == 'active:2'
        assert sql(f"SELECT verified_at IS NULL FROM dc24h.dc24h_emails WHERE account_id={web_owner}") == '1'
        call(*session, '--share-webadmin-owner', '--confirm-stopped')  # Cannot overwrite.
        call('--hub-enroll-owner', 'WebPanelOwner', '--nickname', 'WebPanelOwner', '--cid', cid2,
             '--adc-key-file', key, '--password-file', web_proof, '--share-webadmin-owner', '--confirm-stopped')
        assert sql(f"SELECT COUNT(*) FROM dc24h.dc24h_account_identities WHERE account_id={web_owner}") == '0'

        # Run the migration on a Build 27 bootstrap row with its original credential.
        migration = Path(__file__).resolve().parents[1] / 'database/stage4/0007_shared_owner_hub_login.sql'
        procedure, backfill = migration.read_text(encoding='utf-8').strip().split('\n@@\n')
        sql('USE dc24h;\nDELIMITER //\n' + procedure + '//\nDELIMITER ;\n')
        backfill = 'USE dc24h;\n' + backfill + ';'
        sql(f"UPDATE dc24h.dc24h_accounts SET status='disabled' WHERE id={web_owner}")
        sql(backfill)
        assert sql(f"SELECT CONCAT(status,':',revision) FROM dc24h.dc24h_accounts WHERE id={web_owner}") == 'disabled:2'
        sql(f"UPDATE dc24h.dc24h_accounts SET revision=1,updated_at=created_at WHERE id={web_owner}")
        sql(backfill)
        sql(backfill)  # Migration replay must leave the activated revision alone.
        assert sql(f"SELECT CONCAT(status,':',revision) FROM dc24h.dc24h_accounts WHERE id={web_owner}") == 'active:2'
        assert sql(f"SELECT verified_at IS NULL FROM dc24h.dc24h_emails WHERE account_id={web_owner}") == '1'
        assert sql(f"SELECT LEFT(secret,9) FROM dc24h.dc24h_account_adc_credentials WHERE account_id={web_owner}") == 'DC24HADC2'
        sql(f"CALL dc24h.stage4_confirm_owner({web_owner},2,UNIX_TIMESTAMP() * 1000)")
        assert sql(f"SELECT CONCAT(status,':',revision) FROM dc24h.dc24h_accounts WHERE id={web_owner}") == 'active:3'
        assert sql(f"SELECT verified_at IS NOT NULL FROM dc24h.dc24h_emails WHERE account_id={web_owner}") == '1'
    finally:
        sql('DROP TABLE IF EXISTS dc24h.dc24h_emails')
    sql("INSERT INTO dc24h.dc24h_accounts(name,role,status,created_at,updated_at) "
        f"SELECT 'MonitorCLI','pinger','active',created_at,updated_at FROM dc24h.dc24h_accounts WHERE id={owner};")
    pinger = sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='MonitorCLI'")
    sql("INSERT INTO dc24h.dc24h_account_credentials(account_id,verifier,created_at) "
        f"SELECT {pinger},verifier,created_at FROM dc24h.dc24h_account_credentials WHERE account_id={owner};")
    flags = ['--hub-enroll-pinger', 'MonitorCLI', '--adc-key-file', key, '--password-file', proof,
             '--adc-password-file', wrong]
    call(*flags)
    call(*flags[:1], 'OwnerCLISuccessor', *flags[2:], '--confirm-stopped')
    enrolled = call(*flags, '--confirm-stopped', success=True)
    assert f'pinger_id={pinger} pinger_revision=1' in enrolled.stdout
    assert sql(f"SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials WHERE account_id={pinger}") == '1'
    # Empty/current migration history and serving config must not be altered.
    assert sql('SELECT COUNT(*) FROM dc24h.dc24h_schema_migrations') == '13'

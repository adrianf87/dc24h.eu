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

    flags = ['--bootstrap', 'Owner', '--password-file', proof]
    call(*flags)  # Explicit stopped-hub acknowledgement is mandatory.
    proof.chmod(0o644)
    call(*flags, '--confirm-stopped')
    proof.chmod(0o600)
    link = folder / 'owner-linked.password'
    link.symlink_to(proof)
    call('--bootstrap', 'Owner', '--password-file', link, '--confirm-stopped')
    call(*flags, '--confirm-stopped', '--revision', '1')  # Unknown combination.
    assert sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner'") == '0'
    result = call(*flags, '--confirm-stopped', success=True)
    owner = re.search(r'owner_id=(\d+) owner_revision=1', result.stdout)[1]
    call(*flags, '--confirm-stopped')
    assert sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner'") == '1'
    # The hub signs Owner in with the same password as WebAdmin: nickname/CID plus an AES-GCM sealed copy.
    key = folder / 'adc.key'
    key.write_text('0123456789abcdef' * 4 + '\n')
    key.chmod(0o600)
    cid = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFA'
    enroll = ['--hub-enroll-owner', 'Owner', '--nickname', 'OwnerADC', '--cid', cid,
              '--adc-key-file', key, '--password-file', proof]
    call(*enroll)  # Stopped-hub acknowledgement is mandatory.
    call(*enroll[:1], 'OwnerCLISuccessor', *enroll[2:], '--confirm-stopped')  # Only Owner shares its password.
    call(*enroll[:-1], wrong, '--confirm-stopped')  # Wrong password proof.
    key.chmod(0o644)
    call(*enroll, '--confirm-stopped')  # Key must be private.
    key.chmod(0o600)
    assert sql('SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials') == '0'
    result = call(*enroll, '--confirm-stopped', success=True)
    assert f'owner_id={owner} owner_revision=1' in result.stdout
    assert sql('SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials') == '1'
    assert sql(f"SELECT CONCAT(nickname,':',cid) FROM dc24h.dc24h_account_identities WHERE account_id={owner}") == f'OwnerADC:{cid}'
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
    # Empty/current migration history and serving config must not be altered.
    assert sql('SELECT COUNT(*) FROM dc24h.dc24h_schema_migrations') == '11'

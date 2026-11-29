#!/usr/bin/env bash
# Non-privileged, side-effect-free contract checks for the Bash installer.
set -euo pipefail
root=$(dirname -- "$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")")
# shellcheck source=../scripts/install_dc24h.sh
source "$root/scripts/install_dc24h.sh"

pass_count=0
expect_valid() {
    if ! "$@"; then
        printf 'Expected valid: %s\n' "$*" >&2
        exit 1
    fi
    ((++pass_count))
}
expect_invalid() {
    if "$@"; then
        printf 'Expected invalid: %s\n' "$*" >&2
        exit 1
    fi
    ((++pass_count))
}

expect_valid valid_dns dc24h.eu
expect_valid valid_dns EXAMPLE.COM
expect_valid valid_dns a-b.example
expect_invalid valid_dns local
expect_invalid valid_dns -bad.example
expect_invalid valid_dns example..com
expect_invalid valid_dns example.com.
expect_invalid valid_dns example.123
expect_valid valid_ipv4 127.0.0.1
expect_valid valid_ipv4 192.0.2.1
expect_invalid valid_ipv4 0.0.0.0
expect_invalid valid_ipv4 224.0.0.1
expect_invalid valid_ipv4 240.1.1.1
expect_invalid valid_ipv4 192.168.001.1
expect_invalid valid_ipv4 256.0.0.1
expect_valid valid_port 443
expect_valid valid_port 65535
expect_invalid valid_port 0
expect_invalid valid_port 65536
expect_invalid valid_port 00443
expect_invalid valid_listener_port 3306
expect_invalid valid_listener_port 4278
expect_valid valid_listener_port 1512
expect_valid valid_database dc24h
expect_invalid valid_database mysql
expect_invalid valid_database DC24H
expect_valid valid_db_user dc24h_hub
expect_invalid valid_db_user root
HUB_USER=dc24h_hub
expect_invalid valid_root_user dc24h_hub
expect_valid valid_root_user root
expect_valid valid_db_socket /run/mysqld/mysqld.sock
expect_invalid valid_db_socket /tmp/mysql.sock
expect_valid valid_email admin@dc24h.eu
expect_valid valid_email AdMiN@DC24H.EU
expect_invalid valid_email a..b@example.com
expect_invalid valid_email admin@-example
expect_valid valid_smtp_host mail.example.org
expect_invalid valid_smtp_host mail@server
expect_valid valid_smtp_user admin+out@example.com
expect_invalid valid_smtp_user 'a b@example.com'
expect_valid valid_jobs 16
expect_invalid valid_jobs 0
expect_valid valid_password 'aB4!eF9?23ghijK' 15
expect_invalid valid_password 'password123!' 10
expect_invalid valid_password 'abcdefghijklmno ' 15
expect_invalid valid_password 'short' 15
expect_invalid valid_password $'abc\tdefghijklmnop' 12

# Verify that the plan has the same shape as the original Python dataclass plan.
declare -A WEB=(
    [domain]=example.com [public_ipv4]=192.0.2.1 [bind_ipv4]=127.0.0.1
    [port]=7178 [fullchain]=/tmp/fullchain.pem [private_key]=/tmp/privkey.pem
)
declare -A HUB=(
    [domain]=example.com [public_ipv4]=192.0.2.1 [bind_ipv4]=127.0.0.1
    [port]=1512 [fullchain]=/tmp/fullchain.pem [private_key]=/tmp/privkey.pem
)
DATABASE=dc24h HUB_USER=dc24h_hub DB_SOCKET=/run/mysqld/mysqld.sock
plan=$(make_plan)
printf '%s' "$plan" | jq -e \
    '.webadmin.domain == "example.com" and .hub.port == "1512" and
     .database == "dc24h" and .hub_user == "dc24h_hub" and
     .socket == "/run/mysqld/mysqld.sock" and (.webadmin|keys|length)==6' >/dev/null
((++pass_count))

# Repeated publication must be idempotent and reject altered bytes, wrong mode,
# and symlinks without modifying any existing path.
tmp_dir=$(mktemp -d)
trap 'cleanup; rm -rf -- "$tmp_dir"' EXIT
uid=$(id -u)
gid=$(id -g)
directory "$tmp_dir/state" 700 "$uid" "$gid"
publish "$tmp_dir/state/token" 'secret-data' 600 "$uid" "$gid"
publish "$tmp_dir/state/token" 'secret-data' 600 "$uid" "$gid"
[[ $(stat -c %a "$tmp_dir/state/token") == 600 ]]
[[ $(<"$tmp_dir/state/token") == secret-data ]]
((++pass_count))
if (publish "$tmp_dir/state/token" 'different-data' 600 "$uid" "$gid") 2>/dev/null; then
    printf 'Modified existing file was accepted.\n' >&2
    exit 1
fi
((++pass_count))
ln -s token "$tmp_dir/state/symlink"
if (publish "$tmp_dir/state/symlink" 'secret-data' 600 "$uid" "$gid") 2>/dev/null; then
    printf 'Symlink was accepted.\n' >&2
    exit 1
fi
((++pass_count))

printf 'Bash installer checks passed: %s\n' "$pass_count"

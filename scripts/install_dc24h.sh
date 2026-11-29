#!/usr/bin/env bash
# Build and provision a fresh dc24h.eu ADCS hub and WebAdmin on Debian/Ubuntu.
# This is an interactive, fresh-install-only installer. It never activates services.

set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8
unset CDPATH ENV BASH_ENV GLOBIGNORE
umask 077

SOURCE=$(dirname -- "$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")")
CONFIG=/etc/dc24h
INSTALL_RECORD=$CONFIG/installer.json
HUB_CONFIG=/etc/dc24h-stage3
HUB_STATE=/var/lib/dc24h-stage3
HUB_UNIT=/etc/systemd/system/dc24h-stage3-adcs.service
APACHE_SITE=/etc/apache2/sites-available/dc24h-stage4-webadmin.conf
APACHE_ENABLED=/etc/apache2/sites-enabled/dc24h-stage4-webadmin.conf
STAGE4_SERVICES=(dc24h-stage4-webadmin.service dc24h-stage4-bridge.service dc24h-stage4-auth.service)
LEGACY_SERVICES=(dc24h.service dc24h-twilight.service dc24h-twilight-stage3-adcs.service
    dc24h-twilight-stage4-webadmin.service dc24h-twilight-stage4-bridge.service
    dc24h-twilight-stage4-auth.service)
PACKAGES_TO_INSTALL=()
PACKAGES_DECLINED=()
PUBLISH_TEMP=
BUILD_DIR=
READ_PRESENT=0
ASK_RESULT=
PASSWORD_RESULT=
INSTALL_ID=
WEB_PASSWORD=
HUB_TOKEN=
declare -A WEB=() HUB=() SMTP=() CREDENTIALS=()

fail() {
    printf 'Installation failed: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [[ -n $PUBLISH_TEMP ]]; then
        rm -f -- "$PUBLISH_TEMP"
    fi
    if [[ -n $BUILD_DIR && $BUILD_DIR == /var/tmp/dc24h-build-* ]]; then
        rm -rf -- "$BUILD_DIR"
    fi
}
trap cleanup EXIT
trap 'fail "Installation interrupted."' INT TERM HUP

# All commands run with an explicit, minimal environment, as in the Python installer.
clean() { /usr/bin/env -i PATH="$PATH" LANG="$LANG" "$@"; }
run() {
    local status=0
    clean "$@" || status=$?
    (( status == 0 )) || fail "Command ${1##*/} exited with status $status."
}

trim() {
    ASK_RESULT=$1
    ASK_RESULT=${ASK_RESULT#"${ASK_RESULT%%[![:space:]]*}"}
    ASK_RESULT=${ASK_RESULT%"${ASK_RESULT##*[![:space:]]}"}
}

# Validators are kept separately callable for the non-privileged test suite.
valid_dns() {
    local value=${1,,} label
    local -a labels
    ((${#value} <= 253)) || return 1
    IFS=. read -r -a labels <<< "$value"
    ((${#labels[@]} >= 2)) || return 1
    [[ ${labels[${#labels[@]}-1]} =~ ^[a-z] ]] || return 1
    for label in "${labels[@]}"; do
        [[ $label =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || return 1
    done
    [[ $value != *. ]]
}

valid_ipv4() {
    local value=$1 a b c d octet
    [[ $value =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -r a b c d <<< "$value"
    for octet in "$a" "$b" "$c" "$d"; do
        (( octet <= 255 )) || return 1
    done
    # Reject unspecified, multicast and IANA reserved 240.0.0.0/4.
    [[ $value != 0.0.0.0 ]] && (( a < 224 ))
}

valid_port() {
    [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$1 <= 65535 ))
}

valid_listener_port() {
    valid_port "$1" && [[ $1 != 3306 && $1 != 4278 ]]
}

valid_tls_path() {
    [[ $1 =~ ^/[a-zA-Z0-9._/-]+$ && -f $1 ]]
}

valid_sql_identifier() {
    [[ $1 =~ ^[a-z][a-z0-9_]{0,26}$ ]]
}

valid_database() {
    valid_sql_identifier "$1" || return 1
    case $1 in mysql|sys|information_schema|performance_schema|dc24h_stage4_test) return 1;; esac
}

valid_db_user() {
    valid_sql_identifier "$1" || return 1
    case $1 in root|mysql|mariadb|admin) return 1;; esac
}

valid_root_user() {
    valid_sql_identifier "$1" && [[ $1 != "${HUB_USER:-}" ]]
}

valid_db_socket() {
    [[ $1 =~ ^/run/([a-z0-9_-]+/)+[a-z0-9_.-]+\.sock$ ]]
}

valid_email() {
    local value=${1,,}
    local regex="^[a-z0-9.!#\$%&'*+/=?^_\`{|}~-]+@[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$"
    ((${#value} <= 254)) && [[ $value != *..* && $value =~ $regex ]]
}

valid_smtp_host() {
    [[ $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$ ]]
}

valid_smtp_user() {
    [[ $1 =~ ^[a-zA-Z0-9@._+%-]{1,254}$ ]]
}

valid_jobs() {
    [[ $1 =~ ^[1-9][0-9]{0,8}$ ]]
}

valid_node() {
    [[ $1 == /* && -f $1/bin/node && -f $1/bin/npm ]]
}

ask() {
    local label=$1 validator=$2 default=${3-} has_default=${4:-no} value suffix=
    [[ $has_default == yes ]] && suffix=" [$default]"
    while true; do
        IFS= read -r -p "$label$suffix: " value || fail 'Interactive input ended.'
        trim "$value"
        value=$ASK_RESULT
        [[ -n $value || $has_default != yes ]] || value=$default
        if "$validator" "$value"; then
            ASK_RESULT=$value
            return
        fi
        printf 'Invalid value. Try again.\n' >&2
    done
}

valid_yes_no() { [[ ${1,,} == y || ${1,,} == n ]]; }
confirm() {
    local default=N
    [[ ${2:-no} == yes ]] && default=Y
    ask "$1" valid_yes_no "$default" yes
    [[ ${ASK_RESULT,,} == y ]]
}

password_printable() {
    local bytes
    bytes=$(printf '%s' "$1" | wc -c)
    (( bytes <= 1024 )) || return 1
    if printf '%s' "$1" | LC_ALL=C grep -q '[[:cntrl:]]'; then return 1; fi
    printf '%s' "$1" | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1
}

valid_password() {
    local value=$1 minimum=$2 distinct
    password_printable "$value" || return 1
    (( minimum > 0 )) || return 0
    ((${#value} >= minimum)) || return 1
    [[ $value == "${value#"${value%%[![:space:]]*}"}" &&
       $value == "${value%"${value##*[![:space:]]}"}" ]] || return 1
    distinct=$(printf '%s' "$value" | grep -o . | sort -u | wc -l)
    (( distinct >= 8 )) || return 1
    local regex='^(password|administrator|admin|root|changeme|replace|secret|example|placeholder|1234|qwerty|test)[0-9!@#$._-]*$'
    [[ ! ${value,,} =~ $regex ]]
}

password() {
    local label=$1 minimum=${2:-0} repeat=${3:-no} value second
    while true; do
        IFS= read -r -s -p "$label: " value || fail 'Password input ended.'
        printf '\n' >&2
        if ! valid_password "$value" "$minimum"; then
            printf 'Use a single-line password with at least %s characters. New passwords need eight distinct characters and no surrounding whitespace.\n' "$minimum" >&2
            continue
        fi
        if [[ $repeat == yes ]]; then
            IFS= read -r -s -p 'Confirm password: ' second || fail 'Password confirmation ended.'
            printf '\n' >&2
            if [[ $value != "$second" ]]; then
                printf 'Passwords differ. Try again.\n' >&2
                continue
            fi
        fi
        PASSWORD_RESULT=$value
        return
    done
}

check_group() {
    local group=$1 package status
    local -a missing=()
    shift
    for package in "$@"; do
        status=$(clean dpkg-query -W '-f=${db:Status-Status}' "$package" 2>/dev/null) || status=
        [[ $status == installed ]] || missing+=("$package")
    done
    if ((${#missing[@]} == 0)); then
        printf 'Required packages for %s are installed.\n' "$group"
        return
    fi
    local joined
    joined=$(printf '%s, ' "${missing[@]}")
    printf 'Missing packages for %s (%s)\n' "$group" "${joined%, }"
    if confirm 'Install these packages'; then
        PACKAGES_TO_INSTALL+=("${missing[@]}")
    else
        PACKAGES_DECLINED+=("${missing[@]}")
    fi
}

missing_packages() {
    check_group Apache2 apache2
    check_group MariaDB mariadb-server mariadb-client
    check_group 'Build and runtime dependencies' \
        build-essential cmake libssl-dev libgcrypt20-dev libutf8proc-dev libmariadb-dev \
        msmtp ca-certificates openssl iproute2 jq socat libc-bin
    ((${#PACKAGES_DECLINED[@]} == 0)) || fail "Required packages were declined: ${PACKAGES_DECLINED[*]}"
}

endpoint() {
    local -n selected=$1
    local label=$2 default_port=$3 shared=${4:-} certdir
    printf 'Enter the %s endpoint. For NAT, enter the IPv4 assigned to this server as the local bind address.\n' "$label"
    if [[ -n $shared ]]; then
        local -n reused=$shared
        selected[domain]=${reused[domain]}
        selected[public_ipv4]=${reused[public_ipv4]}
    else
        ask "$label DNS domain" valid_dns
        selected[domain]=${ASK_RESULT,,}
        ask "$label public IPv4" valid_ipv4
        selected[public_ipv4]=$ASK_RESULT
    fi
    local address=${selected[public_ipv4]}
    [[ -z $shared ]] || address=${reused[bind_ipv4]}
    ask "$label local bind IPv4" valid_ipv4 "$address" yes
    selected[bind_ipv4]=$ASK_RESULT
    ask "$label TCP port (1-65535, except 3306 and 4278)" valid_listener_port "$default_port" yes
    selected[port]=$ASK_RESULT
    if [[ -n $shared ]]; then
        selected[fullchain]=${reused[fullchain]}
        selected[private_key]=${reused[private_key]}
    else
        certdir="/etc/letsencrypt/live/${selected[domain]}"
        ask "$label TLS full chain (absolute path)" valid_tls_path "$certdir/fullchain.pem" yes
        selected[fullchain]=$ASK_RESULT
        ask "$label TLS private key (absolute path)" valid_tls_path "$certdir/privkey.pem" yes
        selected[private_key]=$ASK_RESULT
    fi
}

probe_listener() {
    local address=$1 port=$2 status=0
    # timeout 124 means socat successfully held a real TCP4 bind for two seconds.
    clean timeout 2s socat "TCP4-LISTEN:$port,bind=$address" - </dev/null >/dev/null 2>&1 || status=$?
    (( status == 124 ))
}

verify_endpoints() {
    local selected_name selected_label ip_assigned san cert_public key_public
    if [[ ${WEB[port]} == "${HUB[port]}" ]] &&
        { [[ ${WEB[port]} == 443 ]] ||
          [[ ${WEB[public_ipv4]} == "${HUB[public_ipv4]}" ||
             ${WEB[public_ipv4]} == "${HUB[bind_ipv4]}" ||
             ${WEB[bind_ipv4]} == "${HUB[public_ipv4]}" ||
             ${WEB[bind_ipv4]} == "${HUB[bind_ipv4]}" ]]; }; then
        fail 'Select distinct HTTPS and ADCS listener addresses or ports.'
    fi
    for selected_name in WEB HUB; do
        local -n selected=$selected_name
        selected_label=Hub
        [[ $selected_name != WEB ]] || selected_label=WebAdmin
        if ! clean ip -j -4 address show | clean jq -e --arg address "${selected[bind_ipv4]}" \
            'any(.[]?.addr_info[]?; .local == $address)' >/dev/null; then
            fail "$selected_label bind address ${selected[bind_ipv4]} is absent from local interfaces."
        fi
        if [[ $selected_name == HUB || ${selected[port]} != 443 ]]; then
            probe_listener "${selected[bind_ipv4]}" "${selected[port]}" ||
                fail "$selected_label listener ${selected[bind_ipv4]}:${selected[port]} is unavailable."
        fi
        san=$(clean openssl x509 -in "${selected[fullchain]}" -noout -ext subjectAltName 2>/dev/null) ||
            fail "$selected_label requires a readable trusted TLS certificate."
        clean openssl verify -purpose sslserver -verify_hostname "${selected[domain]}" \
            -untrusted "${selected[fullchain]}" "${selected[fullchain]}" >/dev/null 2>&1 ||
            fail "$selected_label requires a trusted TLS certificate for ${selected[domain]}."
        cert_public=$(clean openssl x509 -in "${selected[fullchain]}" -noout -pubkey 2>/dev/null) ||
            fail "$selected_label TLS public key could not be read."
        key_public=$(clean openssl pkey -in "${selected[private_key]}" -passin pass: -pubout 2>/dev/null) ||
            fail "$selected_label TLS private key could not be read."
        [[ $san == *DNS:* && $cert_public == "$key_public" ]] ||
            fail "$selected_label TLS files need a DNS SAN and a matching private key."
    done
}

# Verify metadata without dereferencing a symlink. Parent directories must not be
# writable by untrusted users; publish() uses a no-clobber hard link to create files.
read_owned() {
    local path=$1 mode=${2:-600} uid=${3:-0} gid=${4:-0} metadata
    READ_PRESENT=0
    [[ -e $path || -L $path ]] || return 0
    metadata=$(clean stat -c '%F:%h:%u:%g:%a:%s' -- "$path") || fail "Cannot inspect $path"
    local type links actual_uid actual_gid actual_mode size
    IFS=: read -r type links actual_uid actual_gid actual_mode size <<< "$metadata"
    [[ $type == 'regular file' && $links == 1 && $actual_uid == "$uid" &&
       $actual_gid == "$gid" && $actual_mode == "$mode" && $size -le 65536 ]] ||
        fail "Unexpected ownership or permissions on $path"
    READ_PRESENT=1
}

publish() {
    local path=$1 data=$2 mode=${3:-600} uid=${4:-0} gid=${5:-0}
    read_owned "$path" "$mode" "$uid" "$gid"
    if (( READ_PRESENT )); then
        clean dd if="$path" iflag=nofollow status=none | clean cmp -s - <(printf '%s' "$data") ||
            fail "Existing file differs from the installation plan: $path"
        return
    fi
    PUBLISH_TEMP=$(clean mktemp -p "$(dirname -- "$path")" .dc24h-install-XXXXXXXX) ||
        fail "Cannot create temporary file for $path"
    printf '%s' "$data" > "$PUBLISH_TEMP"
    run chown "$uid:$gid" "$PUBLISH_TEMP"
    run chmod "$mode" "$PUBLISH_TEMP"
    run sync -f "$PUBLISH_TEMP"
    run ln -- "$PUBLISH_TEMP" "$path"
    run rm -- "$PUBLISH_TEMP"
    PUBLISH_TEMP=
}

directory() {
    local path=$1 mode=$2 uid=${3:-0} gid=${4:-0} metadata type actual_uid actual_gid actual_mode
    if [[ ! -e $path && ! -L $path ]]; then
        run mkdir -m "$mode" -- "$path"
        run chown "$uid:$gid" "$path"
        run chmod "$mode" "$path"
    fi
    metadata=$(clean stat -c '%F:%u:%g:%a' -- "$path") || fail "Cannot inspect $path"
    IFS=: read -r type actual_uid actual_gid actual_mode <<< "$metadata"
    [[ $type == directory && $actual_uid == "$uid" && $actual_gid == "$gid" &&
       $actual_mode == "$mode" ]] || fail "Unexpected ownership or permissions on $path"
}

make_plan() {
    clean jq -cn \
        --arg wd "${WEB[domain]}" --arg wp "${WEB[public_ipv4]}" \
        --arg wb "${WEB[bind_ipv4]}" --arg wport "${WEB[port]}" \
        --arg wc "${WEB[fullchain]}" --arg wk "${WEB[private_key]}" \
        --arg hd "${HUB[domain]}" --arg hp "${HUB[public_ipv4]}" \
        --arg hb "${HUB[bind_ipv4]}" --arg hport "${HUB[port]}" \
        --arg hc "${HUB[fullchain]}" --arg hk "${HUB[private_key]}" \
        --arg db "$DATABASE" --arg hu "$HUB_USER" --arg sock "$DB_SOCKET" \
        '{webadmin:{domain:$wd,public_ipv4:$wp,bind_ipv4:$wb,port:$wport,fullchain:$wc,private_key:$wk},
          hub:{domain:$hd,public_ipv4:$hp,bind_ipv4:$hb,port:$hport,fullchain:$hc,private_key:$hk},
          database:$db,hub_user:$hu,socket:$sock}'
}

installation_record() {
    local plan=$1 saved=0 saved_json record path unit properties
    directory "$CONFIG" 700
    read_owned "$INSTALL_RECORD"
    saved=$READ_PRESENT
    if (( saved )); then
        saved_json=$(clean dd if="$INSTALL_RECORD" iflag=nofollow status=none) ||
            fail 'Could not safely read the installation record.'
        clean jq -e --argjson plan "$plan" '.plan == $plan' <<< "$saved_json" >/dev/null ||
            fail "Use the original settings to resume the installation recorded in $INSTALL_RECORD."
        INSTALL_ID=$(clean jq -er '.id' <<< "$saved_json") || fail 'Invalid installation ID.'
        WEB_PASSWORD=$(clean jq -er '.web_password' <<< "$saved_json") || fail 'Invalid saved WebAdmin password.'
        HUB_TOKEN=$(clean jq -er '.hub_token' <<< "$saved_json") || fail 'Invalid saved hub token.'
        [[ $INSTALL_ID =~ ^[a-f0-9]{64}$ && $WEB_PASSWORD =~ ^[a-f0-9]{64}$ &&
           $HUB_TOKEN =~ ^[a-f0-9]{64}$ ]] || fail 'Invalid installation record secret format.'
    else
        [[ -z $(clean find "$CONFIG" -mindepth 1 -maxdepth 1 -print -quit) ]] ||
            fail 'The /etc/dc24h directory is not empty; use the upgrade procedure.'
        for path in "$APACHE_SITE" /opt/dc24h /opt/dc24h-stage3 "$HUB_CONFIG" "$HUB_STATE" \
            /var/lib/dc24h-stage4 /var/lib/dc24h-stage4-auth /usr/local/share/dc24h/stage4 \
            /usr/local/sbin/dc24h-stage4-init; do
            [[ ! -e $path && ! -L $path ]] ||
                fail 'An existing hub or WebAdmin installation needs the documented upgrade procedure.'
        done
        INSTALL_ID=$(clean openssl rand -hex 32)
        WEB_PASSWORD=$(clean openssl rand -hex 32)
        HUB_TOKEN=$(clean openssl rand -hex 32)
    fi
    [[ ! -e $APACHE_ENABLED && ! -L $APACHE_ENABLED ]] ||
        fail 'The Stage IV Apache site is enabled. Review it before attempting installation.'
    for unit in dc24h-stage3-adcs.service "${STAGE4_SERVICES[@]}" "${LEGACY_SERVICES[@]}"; do
        properties=$(run systemctl show --property=LoadState,ActiveState,DropInPaths "$unit")
        grep -Fxq 'ActiveState=inactive' <<< "$properties" &&
            grep -Fxq 'DropInPaths=' <<< "$properties" ||
            fail "Review the state and drop-ins of $unit before installation."
        if (( ! saved )) || [[ " ${LEGACY_SERVICES[*]} " == *" $unit "* ]]; then
            grep -Fxq 'LoadState=not-found' <<< "$properties" ||
                fail "An existing unit needs the documented upgrade procedure: $unit"
        fi
    done
    # Secrets are generated in-process and serialized as fixed-length hex; never
    # put them in jq command arguments or a process environment.
    if (( ! saved )); then
        record=$(printf '{"plan":%s,"id":"%s","web_password":"%s","hub_token":"%s"}' \
            "$plan" "$INSTALL_ID" "$WEB_PASSWORD" "$HUB_TOKEN" | clean jq .)
        publish "$INSTALL_RECORD" "${record}"$'\n'
    fi
}

bootstrap() {
    local template=$SOURCE/config/stage4-webadmin-bootstrap.env.example field value
    local -a field_order=()
    local -A fields=()
    [[ -f $template ]] || fail "Missing template: $template"
    while IFS= read -r field || [[ -n $field ]]; do
        [[ -n $field && $field != \#* ]] || continue
        [[ $field == *=* ]] || fail 'Invalid Stage IV bootstrap template.'
        value=${field#*=}
        field=${field%%=*}
        [[ $field =~ ^[A-Z_][A-Z0-9_]*$ ]] || fail 'Invalid Stage IV bootstrap field.'
        [[ -v fields[$field] ]] || field_order+=("$field")
        fields[$field]=$value
    done < "$template"

    local -A overrides=(
        [STAGE4_ENVIRONMENT]=production [MARIADB_DATABASE]="$DATABASE"
        [MARIADB_APPROVED_DATABASE]="$DATABASE" [MARIADB_ROOT_USERNAME]="$ROOT_USER"
        [MARIADB_SOCKET]="$DB_SOCKET" [MARIADB_ROOT_PASSWORD]="${CREDENTIALS[root]}"
        [MARIADB_APP_USERNAME]="dc24h_${INSTALL_ID:0:8}_production"
        [MARIADB_APP_PASSWORD]="$WEB_PASSWORD" [MARIADB_HUB_USERNAME]="$HUB_USER"
        [MARIADB_HUB_PASSWORD]="${CREDENTIALS[hub]}" [ADMIN_EMAIL]="$ADMIN_EMAIL"
        [ADMIN_INITIAL_PASSWORD]="${CREDENTIALS[admin]}" [SMTP_PASSWORD]="${CREDENTIALS[smtp]}"
        [WEBADMIN_HOST]="${WEB[domain]}" [WEBADMIN_PUBLIC_PORT]="${WEB[port]}"
        [WEBADMIN_BIND_IPV4]="${WEB[bind_ipv4]}" [INSTALLATION_ID]="$INSTALL_ID"
        [SMTP_HOST]="${SMTP[SMTP_HOST]}" [SMTP_PORT]="${SMTP[SMTP_PORT]}"
        [SMTP_USERNAME]="${SMTP[SMTP_USERNAME]}" [SMTP_STARTTLS]="${SMTP[SMTP_STARTTLS]}"
    )
    for field in "${!overrides[@]}"; do
        [[ -v fields[$field] ]] || field_order+=("$field")
        fields[$field]=${overrides[$field]}
    done
    {
        for field in "${field_order[@]}"; do
            printf '%s=%s\n' "$field" "${fields[$field]}"
        done
    } | run /usr/local/sbin/dc24h-stage4-init --stdin
}

install_hub() {
    local uid gid config unit help_text capability
    uid=$(run id -u dc24h-stage3)
    gid=$(run id -g dc24h-stage3)
    [[ $uid =~ ^[1-9][0-9]*$ && $gid =~ ^[1-9][0-9]*$ ]] ||
        fail 'A dedicated non-root hub identity is required.'
    directory "$HUB_CONFIG" 750 0 "$gid"
    directory "$HUB_STATE" 700 "$uid" "$gid"
    publish "$HUB_STATE/database.password" "${CREDENTIALS[hub]}" 600 "$uid" "$gid"
    publish "$HUB_STATE/api.token" "$HUB_TOKEN" 600 "$uid" "$gid"
    config=$(printf '[network]\nlisten = none\nadcs_listen = %s:%s\n\n[tls]\ncertificate = /run/credentials/%s/adcs-chain.pem\nprivate_key = /run/credentials/%s/adcs-key.pem\n\n[database]\nenabled = on\nsocket = %s\nname = %s\nuser = %s\npassword_file = %s/database.password\n\n[api]\nenabled = on\nsocket = /run/dc24h-stage3-api/hub.sock\ntoken_file = %s/api.token\n' \
        "${HUB[bind_ipv4]}" "${HUB[port]}" "${HUB_UNIT##*/}" "${HUB_UNIT##*/}" \
        "$DB_SOCKET" "$DATABASE" "$HUB_USER" "$HUB_STATE" "$HUB_STATE")
    publish "$HUB_CONFIG/dc24h.ini" "${config}"$'\n' 640 0 "$gid"
    [[ -f $SOURCE/config/dc24h-stage3-adcs.service.example ]] ||
        fail 'Missing ADCS systemd unit template.'
    unit=
    IFS= read -r -d '' unit < "$SOURCE/config/dc24h-stage3-adcs.service.example" || true
    capability=
    (( 10#${HUB[port]} >= 1024 )) || capability=CAP_NET_BIND_SERVICE
    unit=${unit//@HUB_HOSTNAME@/${HUB[domain]}}
    unit=${unit//@HUB_FULLCHAIN@/${HUB[fullchain]}}
    unit=${unit//@HUB_KEY@/${HUB[private_key]}}
    unit=${unit//@HUB_CAPABILITY@/$capability}
    publish "$HUB_UNIT" "$unit" 644
    help_text=$(run systemd-analyze --help)
    if [[ $help_text == *--recursive-errors=* ]]; then
        run systemd-analyze --recursive-errors=no verify "$HUB_UNIT"
    else
        run systemd-analyze verify "$HUB_UNIT"
    fi
    run runuser -u dc24h-stage3 -- /opt/dc24h/bin/dc24h \
        --config "$HUB_CONFIG/dc24h.ini" --database-status
    run systemctl daemon-reload
}

platform_id() {
    local value
    value=$(sed -n 's/^ID=//p' /etc/os-release | head -n 1)
    value=${value#\"}
    printf '%s' "${value%\"}"
}

install() {
    local node_dir version detected jobs origin plan
    (( EUID == 0 )) && [[ -t 0 ]] || fail 'Run the installer as root from an interactive terminal.'
    case $(platform_id) in debian|ubuntu) ;; *) fail 'The installer requires Debian or Ubuntu with systemd.';; esac

    missing_packages
    ask 'Verified Node.js 24 LTS installation directory' valid_node /opt/node24-release yes
    node_dir=$(run realpath -- "$ASK_RESULT")
    version=$(run "$node_dir/bin/node" --version)
    [[ $version == v24.* ]] || fail 'Node.js 24 LTS with npm is required.'
    detected=$(run nproc)
    ask 'Parallel CMake build jobs (positive integer, detected CPUs shown)' valid_jobs "$detected" yes
    jobs=$ASK_RESULT

    endpoint WEB WebAdmin 7178
    if confirm 'Use the WebAdmin domain and public IPv4 for the hub' yes; then
        endpoint HUB 'ADCS hub' 1512 WEB
    else
        endpoint HUB 'ADCS hub' 1512
    fi
    ask 'Hub MariaDB database name (lowercase letters, digits and underscores)' valid_database dc24h yes
    DATABASE=$ASK_RESULT
    ask 'Hub MariaDB login' valid_db_user dc24h_hub yes
    HUB_USER=$ASK_RESULT
    ask 'MariaDB administrator login' valid_root_user root yes
    ROOT_USER=$ASK_RESULT
    ask 'MariaDB Unix socket' valid_db_socket /run/mysqld/mysqld.sock yes
    DB_SOCKET=$ASK_RESULT
    ask 'Administrator email for WebAdmin login codes' valid_email admin@dc24h.eu yes
    ADMIN_EMAIL=${ASK_RESULT,,}
    ask 'SMTP server for Administrator email codes' valid_smtp_host
    SMTP[SMTP_HOST]=$ASK_RESULT
    ask 'SMTP port' valid_port 587 yes
    SMTP[SMTP_PORT]=$ASK_RESULT
    ask 'SMTP login' valid_smtp_user admin@dc24h.eu yes
    SMTP[SMTP_USERNAME]=$ASK_RESULT
    SMTP[SMTP_STARTTLS]=false
    if confirm 'Use SMTP STARTTLS' yes; then SMTP[SMTP_STARTTLS]=true; fi

    password 'Initial Administrator password' 15 yes
    CREDENTIALS[admin]=$PASSWORD_RESULT
    password 'Hub MariaDB password' 20 yes
    CREDENTIALS[hub]=$PASSWORD_RESULT
    password 'MariaDB administrator password (Enter for local socket authentication)'
    CREDENTIALS[root]=$PASSWORD_RESULT
    password 'SMTP password' 12
    CREDENTIALS[smtp]=$PASSWORD_RESULT
    [[ ${CREDENTIALS[admin]} != "${CREDENTIALS[hub]}" &&
       ${CREDENTIALS[admin]} != "${CREDENTIALS[smtp]}" &&
       ${CREDENTIALS[hub]} != "${CREDENTIALS[smtp]}" ]] ||
        fail 'Use distinct Administrator, hub database and SMTP passwords.'

    origin="https://${WEB[domain]}"
    [[ ${WEB[port]} == 443 ]] || origin+=":${WEB[port]}"
    printf 'WebAdmin %s (%s, bind %s)\n' "$origin" "${WEB[public_ipv4]}" "${WEB[bind_ipv4]}"
    printf 'ADCS hub adcs://%s:%s (%s, bind %s)\n' "${HUB[domain]}" "${HUB[port]}" "${HUB[public_ipv4]}" "${HUB[bind_ipv4]}"
    printf 'Hub database %s, login %s, build jobs %s.\n' "$DATABASE" "$HUB_USER" "$jobs"
    printf 'The installer builds the hub and npm packages, starts local MariaDB if needed, and prepares both services.\n'
    if ! confirm 'Proceed with installation'; then
        printf 'Installation cancelled.\n'
        return
    fi

    # The lock file is in root-owned /run. Refuse links before opening it.
    [[ ! -L /run/dc24h-install.lock ]] || fail 'Installer lock is a symbolic link.'
    exec {lock_fd}>>/run/dc24h-install.lock
    run chmod 600 /run/dc24h-install.lock
    clean flock -n "$lock_fd" || fail 'Another dc24h installer is running.'
    if ((${#PACKAGES_TO_INSTALL[@]})); then
        (umask 022; run apt-get update)
        (umask 022; run apt-get install -y --no-install-recommends "${PACKAGES_TO_INSTALL[@]}")
    fi
    verify_endpoints
    plan=$(make_plan)
    installation_record "$plan"
    run systemctl start mariadb.service
    run systemd-sysusers --inline 'u dc24h-stage3 - "dc24h ADCS hub" /var/lib/dc24h-stage3 /usr/sbin/nologin'
    BUILD_DIR=$(clean mktemp -d -p /var/tmp dc24h-build-XXXXXXXX)
    run cmake -S "$SOURCE" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
    run cmake --build "$BUILD_DIR" --parallel "$jobs" --target dc24h dc24h-owner dc24h-account-admin
    (umask 022; run "$SOURCE/scripts/stage4_install.sh" "$node_dir" "$BUILD_DIR" \
        "${WEB[port]}" "${WEB[domain]}" "${WEB[bind_ipv4]}" \
        "${WEB[fullchain]}" "${WEB[private_key]}")
    run rm -rf -- "$BUILD_DIR"
    BUILD_DIR=
    bootstrap
    install_hub
    printf 'Installation prepared. Review DNS, routing, SMTP and the service activation steps in doc/us/INSTALLATION.md.\n'
}

main() {
    case $# in
        0) ;;
        1) if [[ $1 == --help || $1 == -h ]]; then
               printf 'Build and provision a fresh dc24h.eu hub and WebAdmin on Debian or Ubuntu.\nUsage: %s [--help]\n' "$0"
               return
           fi ;;
    esac
    (($# == 0)) || fail "Unrecognized arguments: $*"
    install
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi

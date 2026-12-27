#!/usr/bin/env bash
set -Eeuo pipefail

if (( $# == 0 )); then
  echo "Usage: $0 PACKAGE..." >&2
  exit 2
fi

# GitHub-hosted Ubuntu VMs use sudo; Debian CI containers execute as root.
# Do not grant passwordless elevation or require sudo inside a disposable image.
if (( EUID == 0 )); then
  as_root=()
else
  as_root=(sudo -n)
fi

apt_network_options=(
  -o Acquire::Retries=1
  -o Acquire::http::Timeout=15
  -o Acquire::https::Timeout=15
)

ubuntu_has_package_indexes() {
  ubuntu_apt_options=(
    -o "Dir::Etc::sourcelist=${ubuntu_apt_source}"
    -o "Dir::Etc::sourceparts=-"
  )
  local targets status
  # APT can successfully update an empty or disabled source list without
  # fetching anything. Check for binary targets even on a cold runner.
  if targets=$("${as_root[@]}" timeout --signal=TERM --kill-after=5s 30s \
      apt-get "${apt_network_options[@]}" "${ubuntu_apt_options[@]}" \
      indextargets --no-release-info --format '$(IDENTIFIER)'); then
    grep -Fxq Packages <<< "$targets"
  else
    status=$?
    echo "Could not inspect Ubuntu APT index targets (exit ${status})" >&2
    exit "$status"
  fi
}

# GitHub-hosted Ubuntu images sometimes include unrelated third-party APT feeds.
# A failure of one of those feeds (for example, Microsoft returning HTTP 403)
# must not block installation of packages that come from Ubuntu itself.
# Use a temporary copy of the runner's signed Ubuntu sources for both commands.
# Some images try an unreachable HTTP mirror before HTTPS for every index.
# Use HTTPS directly while preserving suites, components and signing keys.
if [[ "${GITHUB_ACTIONS:-}" == "true" && "${RUNNER_ENVIRONMENT:-}" == "github-hosted" ]]; then
  . /etc/os-release
  if [[ "${ID:-}" == "ubuntu" ]]; then
    runner_apt_source=
    ubuntu_apt_source=
    trap 'if [[ -n "$ubuntu_apt_source" ]]; then rm -f -- "$ubuntu_apt_source"; fi' EXIT
    if [[ -s /etc/apt/sources.list.d/ubuntu.sources ]]; then
      runner_apt_source=/etc/apt/sources.list.d/ubuntu.sources
    elif [[ -s /etc/apt/sources.list ]]; then
      runner_apt_source=/etc/apt/sources.list
    fi
    if [[ -n "$runner_apt_source" ]]; then
      ubuntu_apt_source=$(mktemp --suffix=".${runner_apt_source##*.}")
      sed -E \
        -e 's#mirror\+file:/+etc/apt/apt-mirrors\.txt([[:space:]]|$)#https://archive.ubuntu.com/ubuntu/\1#g' \
        -e 's#https?://([[:alnum:].-]+\.)?archive\.ubuntu\.com/ubuntu/?([[:space:]]|$)#https://archive.ubuntu.com/ubuntu/\2#g' \
        -e 's#http://security\.ubuntu\.com/ubuntu/?([[:space:]]|$)#https://security.ubuntu.com/ubuntu/\1#g' \
        "$runner_apt_source" > "$ubuntu_apt_source"
      chmod 0644 "$ubuntu_apt_source"
    fi
    if [[ -z "$ubuntu_apt_source" ]] || ! ubuntu_has_package_indexes; then
      codename=${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}
      if [[ ! "$codename" =~ ^[a-z][a-z0-9-]*$ ]]; then
        echo "Cannot select the hosted runner's Ubuntu archive without a release codename" >&2
        exit 1
      fi
      echo "Runner APT sources have no binary indexes. Using the signed Ubuntu archive for ${codename}." >&2
      if [[ -n "$ubuntu_apt_source" ]]; then rm -f -- "$ubuntu_apt_source"; fi
      ubuntu_apt_source=$(mktemp --suffix=.sources)
      cat > "$ubuntu_apt_source" <<EOF
Types: deb
URIs: https://archive.ubuntu.com/ubuntu/
Suites: ${codename} ${codename}-updates ${codename}-backports ${codename}-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
      chmod 0644 "$ubuntu_apt_source"
      if ! ubuntu_has_package_indexes; then
        echo "The signed Ubuntu archive has no binary index targets. Refusing package installation." >&2
        exit 1
      fi
    fi
    apt_network_options+=("${ubuntu_apt_options[@]}")
  fi
fi

# Retry a failed index refresh once, with a separate bounded deadline.
# APT can otherwise return success after using stale indexes for a failed
# source. Require every selected signed source to refresh before installation.
# Do not retry a partially completed package installation or weaken trust.
update_status=0
for attempt in 1 2; do
  echo "APT index refresh: attempt ${attempt}/2 (300s deadline)" >&2
  if "${as_root[@]}" timeout --signal=TERM --kill-after=10s 300s \
      apt-get "${apt_network_options[@]}" -o APT::Update::Error-Mode=any update; then
    update_status=0
    break
  else
    update_status=$?
  fi
  echo "APT index refresh attempt ${attempt}/2 failed (exit ${update_status})" >&2
  if (( attempt == 1 )); then
    sleep 5
  fi
done
if (( update_status != 0 )); then
  echo "APT index refresh exhausted both attempts; refusing package installation" >&2
  exit "$update_status"
fi

# In Debian, separate network acquisition from the dpkg transaction.
# A connection reset must not cause a retry of partially executed maintainer
# scripts. Use the same signed indexes and package request on every attempt.
if (
  . /etc/os-release
  [[ "$ID" == debian && ( "$VERSION_ID" == 11 || "$VERSION_ID" == 12 || "$VERSION_ID" == 13 ) ]]
); then
  download_status=0
  for attempt in 1 2 3; do
    echo "Debian APT archive download: attempt $attempt/3 (600s deadline)" >&2
    if "${as_root[@]}" env DEBIAN_FRONTEND=noninteractive \
        timeout --signal=TERM --kill-after=10s 600s \
        apt-get "${apt_network_options[@]}" --download-only install -y --no-install-recommends "$@"; then
      download_status=0
      break
    else
      download_status=$?
    fi
    echo "APT archive acquisition failed (exit $download_status)" >&2
    if (( attempt < 3 )); then sleep "$((attempt * 5))"; fi
  done
  if (( download_status != 0 )); then
    echo "APT archive download attempts exhausted; refusing installation" >&2
    exit "$download_status"
  fi
  # Acquisition is complete; dpkg must run only from the verified cache.
  apt_network_options+=(--no-download)
fi
"${as_root[@]}" env DEBIAN_FRONTEND=noninteractive \
  timeout --signal=TERM --kill-after=10s 1200s \
  apt-get "${apt_network_options[@]}" install -y --no-install-recommends "$@"

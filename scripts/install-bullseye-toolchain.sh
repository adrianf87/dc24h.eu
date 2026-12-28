#!/usr/bin/env bash
# Install the native Debian 11 amd64 build profile without replacing OS libraries.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

if (( EUID != 0 )); then
  echo "Run the Bullseye toolchain installer as root." >&2
  exit 1
fi
. /etc/os-release
if [[ "$ID:$VERSION_ID:$(uname -m)" != debian:11:x86_64 ]]; then
  echo "This toolchain requires Debian 11 amd64." >&2
  exit 1
fi

source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
prefix=/opt/dc24h-bullseye
cmake_archive=cmake-3.31.11-linux-x86_64.tar.gz
openssl_version=3.5.10
llvm_version='1:19.1.7-3~deb11u1'

exec 9>/opt/.dc24h-bullseye.lock
flock 9
if [[ -e "$prefix" || -L "$prefix" ]]; then
  if [[ ! -L "$prefix" && -x "$prefix/bin/cmake" && -x "$prefix/bin/openssl" ]] &&
      [[ "$("$prefix/bin/cmake" --version | sed -n '1p')" == 'cmake version 3.31.11' ]] &&
      [[ "$("$prefix/bin/openssl" version)" == "OpenSSL $openssl_version "* ]] &&
      cmp -s "$source_root/cmake/toolchains/bullseye.cmake" "$prefix/share/dc24h/cmake/bullseye.cmake"; then
    exit 0
  fi
  echo "The existing toolchain in $prefix differs from the pinned Bullseye profile." >&2
  exit 1
fi

bash "$source_root/.github/scripts/install-ci-deps.sh" ca-certificates curl xz-utils make perl build-essential \
  "clang-19=$llvm_version" "libclang-rt-19-dev=$llvm_version" \
  "libc++-19-dev=$llvm_version" "libc++abi-19-dev=$llvm_version"

work=$(mktemp -d /opt/.dc24h-bullseye.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
staged="$work/staging$prefix"
mkdir -p "$staged" openssl json

fetch() {
  local url=$1 archive=$2 sha256=$3
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 2 --connect-timeout 20 --max-time 300 --output "$archive" "$url"
  printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check --strict
}

fetch "https://github.com/Kitware/CMake/releases/download/v3.31.11/$cmake_archive" "$cmake_archive" \
  d815c10cf54e8e122088b3bb25ea6b4010fb96b7ad6e1ad3fdef75be3d996b0b
fetch "https://github.com/openssl/openssl/releases/download/openssl-$openssl_version/openssl-$openssl_version.tar.gz" openssl.tar.gz \
  809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
fetch https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz json.tar.xz \
  42f6e95cad6ec532fd372391373363b62a14af6d771056dbfc86160e6dfff7aa

tar -xzf "$cmake_archive" -C "$staged" --strip-components=1 --no-same-owner
tar -xzf openssl.tar.gz -C openssl --strip-components=1 --no-same-owner
tar -xJf json.tar.xz -C json --strip-components=1 --no-same-owner
(
  cd openssl
  ./Configure linux-x86_64 --prefix="$prefix" --libdir=lib --openssldir=/etc/ssl \
    shared no-tests "-Wl,-rpath,$prefix/lib"
  make -j"$(nproc)" > "$work/openssl-build.log" 2>&1 || { tail -n 40 "$work/openssl-build.log" >&2; exit 1; }
  make DESTDIR="$work/staging" install_sw > "$work/openssl-install.log" 2>&1 ||
    { tail -n 40 "$work/openssl-install.log" >&2; exit 1; }
)
"$staged/bin/cmake" -S json -B json-build -DJSON_BuildTests=OFF -DCMAKE_INSTALL_PREFIX="$prefix"
DESTDIR="$work/staging" "$staged/bin/cmake" --install json-build
install -D -m 0644 "$source_root/cmake/toolchains/bullseye.cmake" "$staged/share/dc24h/cmake/bullseye.cmake"
"$staged/bin/cmake" --version
LD_LIBRARY_PATH="$staged/lib" "$staged/bin/openssl" version
mv -T -- "$staged" "$prefix"

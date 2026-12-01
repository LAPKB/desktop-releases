#!/usr/bin/env bash
set -euo pipefail
umask 077

target="${1:?Specify the signed broker build target}"
package_root="${2:?Specify a private destination directory}"
case "$target" in
  aarch64-apple-darwin) binary=lapkb-licensing-broker ;;
  x86_64-pc-windows-msvc) binary=lapkb-licensing-broker.exe ;;
  *) printf 'No signed broker package for %s\n' "$target" >&2; exit 2 ;;
esac
test -d "$package_root" && test ! -L "$package_root"
commit=0c664d0b77d3237e6a29df00edbdf3831cc522f2
public_key='BzTUoJJEvRCaz8cxLihyZ7al2eYzVloe3TVG3Ikb7vg='
scratch="$(mktemp -d "$package_root/.broker-fetch.XXXXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
git init -q --bare "$scratch/source"
git -C "$scratch/source" fetch --quiet --depth=1 --no-tags ssh://git@github.com/LAPKB/Launcher.git "$commit"
test "$(git -C "$scratch/source" rev-parse FETCH_HEAD)" = "$commit"
profile="public-staging/$target"
git -C "$scratch/source" archive "$commit" "$profile/package.json" "$profile/package.sig" "$profile/$binary" |
  tar -xf - -C "$package_root"
printf 'LAPKB_BROKER_PACKAGE_DIR=%s\nLAPKB_BROKER_PUBLIC_KEY=%s\n' "$package_root" "$public_key" >> "${GITHUB_ENV:?GITHUB_ENV is required}"

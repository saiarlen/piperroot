#!/bin/sh
set -eu

assets=https://github.com/saiarlen/piperroot/releases/latest/download
install_dir=/opt/piperroot
case "${1:-}" in
  --assets)
    if [ "$#" -lt 2 ]; then echo "Provide a release asset URL." >&2; exit 1; fi
    assets=$2
    shift 2
    ;;
esac
case "$assets" in
  https://*|file:///*) ;;
  *) echo "Use an HTTPS release URL or an absolute file URL." >&2; exit 1 ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  echo "Run the installer with sudo." >&2
  exit 1
fi
if [ "$(uname -s)" != Linux ]; then
  echo "PiperRoot requires Linux." >&2
  exit 1
fi
case "$(uname -m)" in
  x86_64) asset=piperroot-amd64 ;;
  aarch64|arm64) asset=piperroot-arm64 ;;
  *) echo "This Linux architecture is unsupported." >&2; exit 1 ;;
esac

umask 077
if [ -L "$install_dir" ] || { [ -e "$install_dir" ] && [ "$(stat -c %u "$install_dir")" != 0 ]; }; then
  echo "Install directory must be owned by root and must not be a symlink." >&2
  exit 1
fi
install -d -m 700 "$install_dir"
work=$(mktemp -d "$install_dir/.install.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
echo "Downloading PiperRoot for $(uname -m)…"
curl -fsSL --max-time 180 --proto '=https,file' --proto-redir '=https' \
  "$assets/$asset" -o "$work/$asset"
curl -fsSL --max-time 30 --proto '=https,file' --proto-redir '=https' \
  "$assets/SHA256SUMS" -o "$work/SHA256SUMS"
(
  cd "$work"
  awk -v asset="$asset" '$2 == asset { print }' SHA256SUMS | sha256sum -c -
)
chmod 700 "$work/$asset"
mv -fT -- "$work/$asset" "$install_dir/piperroot"
rm -rf -- "$work"
trap - EXIT

if [ -t 1 ] && ( : </dev/tty ) 2>/dev/null; then
  exec "$install_dir/piperroot" "$@" </dev/tty
fi
if [ "$#" -gt 0 ]; then
  exec "$install_dir/piperroot" "$@" --non-interactive
fi
echo "Installed. Open a terminal and run sudo $install_dir/piperroot."

#!/usr/bin/env bash
# usagewatch installer for RHEL 9 / Ubuntu 24.04 (x86_64 Linux).
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
SYSCONFDIR="${SYSCONFDIR:-/etc}"
LOCALSTATEDIR="${LOCALSTATEDIR:-/var}"

need_root() { [ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }; }

build() {
  echo "==> building usagewatch (release, x86_64-unknown-linux-gnu)"
  rustup target add x86_64-unknown-linux-gnu >/dev/null 2>&1 || true
  cargo build --release --target x86_64-unknown-linux-gnu
  BIN=target/x86_64-unknown-linux-gnu/release/usagewatch
}

install_deps() {
  echo "==> installing build/runtime deps"
  if command -v dnf >/dev/null 2>&1; then          # RHEL 9
    dnf -y install gcc make sqlite-devel audit policycoreutils || true
  elif command -v apt-get >/dev/null 2>&1; then     # Ubuntu 24.04
    apt-get update
    apt-get -y install build-essential pkg-config libsqlite3-dev auditd || true
  fi
}

main() {
  need_root
  install_deps
  build

  echo "==> installing binary to $PREFIX/bin"
  install -Dm0755 "$BIN" "$PREFIX/bin/usagewatch"

  echo "==> creating group + dirs"
  getent group usagewatch >/dev/null || groupadd -f usagewatch || true

  "$PREFIX/bin/usagewatch" install \
    --bin-prefix "$PREFIX/bin" \
    --sysconfdir "$SYSCONFDIR" \
    --localstatedir "$LOCALSTATEDIR"

  echo "==> enabling systemd + auditd"
  systemctl daemon-reload || true
  systemctl enable --now auditd || true
  if command -v augenrules >/dev/null 2>&1; then augenrules --load || true; fi
  systemctl enable --now usagewatch || true

  echo "==> running doctor"
  "$PREFIX/bin/usagewatch" doctor || true

  echo "done. Start a new login shell, or: . /etc/profile.d/usagewatch.sh"
}

main "$@"

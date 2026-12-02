#!/bin/bash
# Install SecureWorx by MK hub (+ full ModSec+Fail2Ban stack).
# SecureWorx-only download is enough: companions auto-fetch from GitHub Releases.
#
# Usage:
#   ./install.sh [plugin-only|stack|fresh|adopt]
set -euo pipefail
if [[ $(id -u) -ne 0 ]]; then echo "Run as root" >&2; exit 1; fi

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLUGIN_SRC="$ROOT_DIR/plugin"
PLUGIN_DST="/usr/local/interworx/plugins/secureworx"
MODE="${1:-plugin-only}"

if [[ ! -d /usr/local/interworx ]]; then echo "InterWorx not found" >&2; exit 1; fi
if [[ ! -d "$PLUGIN_SRC" ]]; then
  if [[ -f "$ROOT_DIR/plugin.ini" ]]; then
    PLUGIN_SRC="$ROOT_DIR"
  else
    echo "Missing plugin/ next to install.sh" >&2
    exit 1
  fi
fi

echo "==> Installing SecureWorx by MK to $PLUGIN_DST"
mkdir -p "$PLUGIN_DST"
rsync -a --delete --exclude '.git' --exclude 'var/*' "$PLUGIN_SRC/" "$PLUGIN_DST/"
mkdir -p "$PLUGIN_DST/var" /var/lib/iworx-secureworx/{state,staging,cache,cve}
touch "$PLUGIN_DST/var/.gitkeep"
chown -R iworx:iworx "$PLUGIN_DST" /var/lib/iworx-secureworx
chown root:root "$PLUGIN_DST/bin/swx-priv" "$PLUGIN_DST/bin/swx-cve.py"
chmod 755 "$PLUGIN_DST/bin/swx-priv" "$PLUGIN_DST/bin/swx-ctl" "$PLUGIN_DST/bin/swx-cve.py"
"$PLUGIN_DST/bin/swx-priv" apply-setup || true

echo "==> Installing MK branded security blocked page (403/406/429/503)"
bash "$ROOT_DIR/share/install-blocked-page.sh" "$ROOT_DIR/share/blocked.html"

if [[ -x /home/interworx/bin/nodeworx.pex ]]; then
  /home/interworx/bin/nodeworx.pex -u -n -c Plugins -a edit --plugin_name secureworx --status 1 || true
fi

echo "SecureWorx plugin installed. Open NodeWorx → Server → SecureWorx by MK"

if [[ "$MODE" == "stack" || "$MODE" == "fresh" || "$MODE" == "adopt" ]]; then
  STACK_MODE="fresh"
  [[ "$MODE" == "adopt" ]] && STACK_MODE="adopt"
  echo "==> Fetching ModSecurity + Fail2Ban from GitHub (if needed), then stack ($STACK_MODE)"
  "$PLUGIN_DST/bin/swx-priv" fetch-companions || true
  php "$PLUGIN_DST/bin/swx-ctl" stack "$STACK_MODE"
fi

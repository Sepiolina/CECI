#!/usr/bin/env bash
# Install a locally built CECI binary as a service.
#   make && sudo deploy/install.sh [systemd|pm2]
set -euo pipefail
MODE="${1:-systemd}"
BIN="${BIN:-bin/ceci}"
DATA=/var/lib/ceci
CONF=/etc/ceci

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
[ -x "$BIN" ] || { echo "binary $BIN not found; run 'make' first"; exit 1; }

install -m 0755 "$BIN" /usr/local/bin/ceci
id ceci >/dev/null 2>&1 || useradd --system --home "$DATA" --shell /usr/sbin/nologin ceci
install -d -m 0700 -o ceci -g ceci "$DATA"
install -d -m 0750 -o root -g ceci "$CONF"

if [ ! -f "$CONF/ceci.yaml" ]; then
  # init creates the master key, the database, the first owner (password printed once) and the config.
  sudo -u ceci /usr/local/bin/ceci init --data-dir "$DATA" --config-out "$DATA/ceci.yaml"
  mv "$DATA/ceci.yaml" "$CONF/ceci.yaml"
  chown root:ceci "$CONF/ceci.yaml" && chmod 0640 "$CONF/ceci.yaml"
fi

case "$MODE" in
  systemd)
    install -m 0644 deploy/ceci.service /etc/systemd/system/ceci.service
    systemctl daemon-reload
    systemctl enable --now ceci
    systemctl --no-pager status ceci | head -5
    ;;
  pm2)
    echo "Start it with:  sudo -u ceci pm2 start $(pwd)/deploy/ecosystem.config.js && sudo -u ceci pm2 save"
    ;;
  *) echo "unknown mode $MODE (systemd|pm2)"; exit 1 ;;
esac
echo "CECI installed. Config: $CONF/ceci.yaml  Data: $DATA (back up $DATA/master.key separately!)"

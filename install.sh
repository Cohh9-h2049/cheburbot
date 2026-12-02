#!/usr/bin/env bash
# Установка / обновление cheburbot на VPS.
# Использование:  curl -fsSL https://raw.githubusercontent.com/Cohh9-h2049/cheburbot/main/install.sh | sudo bash
# Повторный запуск = обновление до последнего релиза (конфиг не трогается).
set -euo pipefail

REPO="${REPO:-Cohh9-h2049/cheburbot}"   # <-- замени Cohh9-h2049 на свой GitHub-логин
BIN=/usr/local/bin/cheburbot
ENV_FILE=/etc/cheburbot.env
UNIT=/etc/systemd/system/cheburbot.service

[ "$(id -u)" -eq 0 ] || { echo "Запусти от root (sudo)"; exit 1; }

case "$(uname -m)" in
  x86_64|amd64)  ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Неподдерживаемая архитектура: $(uname -m)"; exit 1 ;;
esac

echo ">> Скачиваю cheburbot (linux-$ARCH) из $REPO..."
curl -fsSL "https://github.com/$REPO/releases/latest/download/cheburbot-linux-$ARCH" -o "$BIN.new"
chmod 755 "$BIN.new"
mv "$BIN.new" "$BIN"

if [ -f "$ENV_FILE" ]; then
  echo ">> $ENV_FILE уже существует — оставляю как есть"
else
  BOT_TOKEN="${BOT_TOKEN:-}"
  CHAT_ID="${CHAT_ID:-}"
  CHEBURCHECK_TOKEN="${CHEBURCHECK_TOKEN:-}"

  if [ -z "$BOT_TOKEN" ]; then
    read -rsp "Токен бота (от @BotFather): " BOT_TOKEN </dev/tty; echo
  fi
  if [ -z "$CHAT_ID" ]; then
    read -rp  "ID группы (например -1001234567890; узнать: добавь бота в группу и отправь /id): " CHAT_ID </dev/tty
  fi
  [ -n "$BOT_TOKEN" ] && [ -n "$CHAT_ID" ] || { echo "BOT_TOKEN и CHAT_ID обязательны"; exit 1; }

  umask 077
  cat > "$ENV_FILE" <<EOT
BOT_TOKEN=$BOT_TOKEN
CHAT_ID=$CHAT_ID
CHEBURCHECK_TOKEN=$CHEBURCHECK_TOKEN
CHECK_INTERVAL=${CHECK_INTERVAL:-1h}
EOT
  chmod 600 "$ENV_FILE"
  echo ">> Конфиг записан в $ENV_FILE"
fi

cat > "$UNIT" <<'EOT'
[Unit]
Description=Cheburcheck Telegram bot
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/cheburbot.env
Environment=STATE_FILE=/var/lib/cheburbot/state.json
StateDirectory=cheburbot
ExecStart=/usr/local/bin/cheburbot
Restart=always
RestartSec=5
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
EOT

systemctl daemon-reload
systemctl enable cheburbot >/dev/null 2>&1
systemctl restart cheburbot
sleep 1
systemctl --no-pager --lines=5 status cheburbot || true
echo ">> Готово. Логи: journalctl -u cheburbot -f"

# cheburbot

Telegram-бот: по команде определяет внешний IPv4 сервера и проверяет его через API cheburcheck.ru.

## Команды
- `/check` — проверить внешний IP сервера (`/check <домен|ip>` — любую цель)
- `/probe` — то же + сетевые сканеры (нужен `CHEBURCHECK_TOKEN`)
- `/ip` — показать внешний IP
- `/id` — ID текущего чата (работает в любом чате)

Команды принимаются только из группы с ID = `CHAT_ID`.

## Автомониторинг
Раз в `CHECK_INTERVAL` (по умолчанию `1h`, минимум `5m`, `off` — выключить) бот проверяет внешний IP
и пишет в группу только при изменениях: смена IP, попадание в блокировку, выход из блокировки.
Состояние хранится в `/var/lib/cheburbot/state.json`, поэтому перезапуски не дают ложных срабатываний.

## Установка на VPS
```bash
curl -fsSL https://raw.githubusercontent.com/Cohh9-h2049/cheburbot/main/install.sh | sudo bash
```
Скрипт спросит токен бота и ID группы. Можно без вопросов:
```bash
curl -fsSL https://raw.githubusercontent.com/Cohh9-h2049/cheburbot/main/install.sh | sudo BOT_TOKEN=... CHAT_ID=-100... bash
```
Обновление — тот же one-liner (конфиг `/etc/cheburbot.env` сохраняется).
Смена токенов: правь `/etc/cheburbot.env` и `systemctl restart cheburbot`.

## Выпуск версии
```bash
git tag v1.0.0 && git push origin v1.0.0
```
GitHub Actions соберёт бинарники (amd64/arm64) и опубликует релиз.

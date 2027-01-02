#!/data/data/com.termux/files/usr/bin/bash
set -e

REPO_DIR="$HOME/vless-auto-subscriptions"
cd "$REPO_DIR"

if [ ! -f "$REPO_DIR/sources.local.json" ]; then
  echo "Ошибка: не найден файл $REPO_DIR/sources.local.json"
  exit 1
fi

git pull --rebase --autostash

ONLY_TYPE=Mobile XRAY_BIN="$HOME/xray/xray" node scripts/update.js || true

git add mobile_subscription.txt geo-cache.json
if git diff --staged --quiet; then
  echo "Изменений нет."
else
  git commit -m "Update mobile nodes ($(date -u +'%Y-%m-%d %H:%M UTC'))"
  git pull --rebase --autostash
  git push
  echo "Подписка обновлена и отправлена в GitHub."
fi

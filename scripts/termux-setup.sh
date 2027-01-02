#!/data/data/com.termux/files/usr/bin/bash
set -e

echo "=== Установка зависимостей для Termux ==="
pkg update -y
pkg install -y nodejs git openssh curl unzip

ARCH=$(uname -m)
case "$ARCH" in
  aarch64|arm64) XRAY_ZIP="Xray-android-arm64-v8a.zip" ;;
  armv7l|arm)    XRAY_ZIP="Xray-android-arm32-v7a.zip" ;;
  x86_64)        XRAY_ZIP="Xray-android-64.zip" ;;
  *) echo "Неизвестная архитектура: $ARCH"; exit 1 ;;
esac

echo "=== Установка xray-core ($XRAY_ZIP) ==="
mkdir -p "$HOME/xray"
curl -fsSL "https://github.com/XTLS/Xray-core/releases/latest/download/${XRAY_ZIP}" -o "$HOME/xray/xray.zip"
unzip -qo "$HOME/xray/xray.zip" -d "$HOME/xray"
rm -f "$HOME/xray/xray.zip"
chmod +x "$HOME/xray/xray"

echo "=== Проверка SSH-ключа ==="
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
if [ ! -f "$HOME/.ssh/id_ed25519" ]; then
  ssh-keygen -t ed25519 -C "termux" -f "$HOME/.ssh/id_ed25519" -N ""
  echo ""
  echo "Добавьте этот публичный ключ в GitHub (Settings -> SSH and GPG keys):"
  cat "$HOME/.ssh/id_ed25519.pub"
  echo ""
fi

if ! grep -q "Host github.com" "$HOME/.ssh/config" 2>/dev/null; then
  cat >> "$HOME/.ssh/config" <<'EOF'
Host github.com
  HostName github.com
  User git
  IdentityFile ~/.ssh/id_ed25519
  IdentitiesOnly yes
EOF
  chmod 600 "$HOME/.ssh/config"
fi

REPO_DIR="$HOME/vless-auto-subscriptions"
if [ ! -d "$REPO_DIR/.git" ]; then
  echo "=== Клонирование репозитория ==="
  git clone git@github.com:assadushka/vless-auto-subscriptions.git "$REPO_DIR"
fi

cd "$REPO_DIR"
git config user.name "assadushka"
git config user.email "assadushka@users.noreply.github.com"

if [ ! -f "$REPO_DIR/sources.local.json" ]; then
  echo ""
  echo "Создайте файл $REPO_DIR/sources.local.json со списком источников,"
  echo "затем запускайте: bash $REPO_DIR/scripts/termux-update.sh"
fi

echo "Готово."

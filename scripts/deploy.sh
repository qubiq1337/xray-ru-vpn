#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEYS_DIR="$ROOT_DIR/keys"
OUT_DIR="$ROOT_DIR/output"
SSH_PORT="${SSH_PORT:-55}"
ADMIN_USER="${ADMIN_USER:-vpnadmin}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
chmod 700 "$TMP_DIR"

log() { printf '\n==> %s\n' "$*"; }
err() { printf '\n[ERROR] %s\n' "$*" >&2; }

parse_host_port() {
  local raw="$1"
  local host="$raw"
  local port="22"
  if [[ "$raw" == *:* ]]; then
    host="${raw%%:*}"
    port="${raw##*:}"
  fi
  printf '%s %s' "$host" "$port"
}

prompt_server() {
  local title="$1"
  local prefix="$2"
  local raw_ip user pass host port

  echo ""
  echo "=== ${title} ==="
  while true; do
    read -r -p "IP (или IP:PORT, по умолчанию 22): " raw_ip
    raw_ip="${raw_ip//[[:space:]]/}"
    read -r host port <<< "$(parse_host_port "$raw_ip")"
    if [[ "$host" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ && "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ]]; then
      break
    fi
    echo "Некорректный формат. Пример: 1.2.3.4 или 1.2.3.4:2222"
  done

  read -r -p "User [root]: " user
  user="${user:-root}"

  while true; do
    read -r -s -p "Password: " pass
    echo ""
    if [[ -n "$pass" ]]; then
      break
    fi
    echo "Пароль не может быть пустым."
  done

  export "${prefix}_HOST=$host"
  export "${prefix}_PORT=$port"
  export "${prefix}_USER=$user"
  export "${prefix}_PASS=$pass"
}

# Interactive fallback when launched directly on macOS/Linux without deploy.ps1
if [[ -z "${RU_HOST:-}" || -z "${EU_HOST:-}" ]]; then
  echo "============================================================"
  echo "  Xray Reality RU Geo-Split VPN — автоматический деплой"
  echo "============================================================"
  prompt_server "1/2. Российский сервер (RU relay)" "RU"
  prompt_server "2/2. Зарубежный сервер (EU egress)" "EU"

  echo ""
  echo "Проверьте параметры:"
  echo "  RU relay:  ${RU_USER}@${RU_HOST}:${RU_PORT}"
  echo "  EU egress: ${EU_USER}@${EU_HOST}:${EU_PORT}"
  read -r -p "Начать установку? [y/N]: " yn
  if [[ ! "$yn" =~ ^[YyДд]$ ]]; then
    echo "Отменено."
    exit 0
  fi
fi

RU_PORT="${RU_PORT:-22}"
EU_PORT="${EU_PORT:-22}"
RU_USER="${RU_USER:-root}"
EU_USER="${EU_USER:-root}"

if [[ "$RU_HOST" == "$EU_HOST" ]]; then
  err "IP российского и зарубежного серверов совпадают ($RU_HOST). Нужны два разных VPS."
  exit 1
fi

log "Проверка зависимостей (sshpass, python3, ansible-core)..."
MISSING_SYS=()
for cmd in ssh ssh-keygen sshpass python3; do
  command -v "$cmd" >/dev/null 2>&1 || MISSING_SYS+=("$cmd")
done

if (( ${#MISSING_SYS[@]} > 0 )); then
  if command -v apt-get >/dev/null 2>&1; then
    log "Устанавливаю недостающие системные пакеты (${MISSING_SYS[*]})..."
    SUDO_CMD=""
    [[ "$(id -u)" -ne 0 ]] && SUDO_CMD="sudo"
    $SUDO_CMD apt-get update -qq
    $SUDO_CMD apt-get install -y -qq python3 python3-venv python3-pip sshpass openssh-client ca-certificates
  else
    err "Не найдены утилиты: ${MISSING_SYS[*]}. Установите их и запустите скрипт снова."
    exit 1
  fi
fi

if ! command -v ansible-playbook >/dev/null 2>&1 || ! python3 -c "import segno" >/dev/null 2>&1; then
  VENV_DIR="${HOME}/.cache/xray-ru-vpn-venv"
  if [[ ! -x "${VENV_DIR}/bin/ansible-playbook" ]] || ! "${VENV_DIR}/bin/python" -c "import segno" >/dev/null 2>&1; then
    log "Создаю изолированное окружение Python (ansible-core + segno)..."
    mkdir -p "$(dirname "$VENV_DIR")"
    python3 -m venv "$VENV_DIR"
    "${VENV_DIR}/bin/pip" install --quiet --upgrade pip
    "${VENV_DIR}/bin/pip" install --quiet ansible-core segno
  fi
  export PATH="${VENV_DIR}/bin:${PATH}"
fi

log "Подготовка SSH-ключа..."
mkdir -p "$KEYS_DIR" "$OUT_DIR"
if [[ ! -f "$KEYS_DIR/id_ed25519" || ! -f "$KEYS_DIR/id_ed25519.pub" ]]; then
  ssh-keygen -t ed25519 -N "" -C "xray-ru-vpn" -f "$TMP_DIR/id_ed25519" >/dev/null
  cp "$TMP_DIR/id_ed25519" "$KEYS_DIR/id_ed25519"
  cp "$TMP_DIR/id_ed25519.pub" "$KEYS_DIR/id_ed25519.pub"
  chmod 600 "$KEYS_DIR/id_ed25519" 2>/dev/null || true
else
  cp "$KEYS_DIR/id_ed25519" "$TMP_DIR/id_ed25519"
  cp "$KEYS_DIR/id_ed25519.pub" "$TMP_DIR/id_ed25519.pub"
fi
# Always use a native-filesystem copy with strict 0600 (Windows /mnt/c & Docker mounts often show 0777).
chmod 600 "$TMP_DIR/id_ed25519"

check_hardened_ssh() {
  local host="$1"
  ssh -o BatchMode=yes \
      -o ConnectTimeout=5 \
      -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null \
      -o LogLevel=ERROR \
      -i "$TMP_DIR/id_ed25519" \
      -p "$SSH_PORT" \
      "${ADMIN_USER}@${host}" true >/dev/null 2>&1
}

BOOTSTRAP_TARGETS=()
if check_hardened_ssh "$EU_HOST"; then
  echo "  [OK] EU egress ($EU_HOST) уже переведён на ключ + порт $SSH_PORT — пропускаю Phase 1."
else
  BOOTSTRAP_TARGETS+=("eu_egress")
fi

if check_hardened_ssh "$RU_HOST"; then
  echo "  [OK] RU relay  ($RU_HOST) уже переведён на ключ + порт $SSH_PORT — пропускаю Phase 1."
else
  BOOTSTRAP_TARGETS+=("ru_relay")
fi

# Generate temporary JSON inventories (handles any special characters in passwords cleanly).
python3 - "$TMP_DIR" "$SSH_PORT" "$ADMIN_USER" <<'PY'
import json, os, sys

tmp_dir, ssh_port, admin_user = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ru_host = os.environ["RU_HOST"]
ru_port = int(os.environ.get("RU_PORT", "22"))
ru_user = os.environ.get("RU_USER", "root")
ru_pass = os.environ.get("RU_PASS", "")

eu_host = os.environ["EU_HOST"]
eu_port = int(os.environ.get("EU_PORT", "22"))
eu_user = os.environ.get("EU_USER", "root")
eu_pass = os.environ.get("EU_PASS", "")

key_path = os.path.join(tmp_dir, "id_ed25519")
pubkey_path = os.path.join(tmp_dir, "id_ed25519.pub")

def bootstrap_host(ip, port, user, password, peer_ip):
    data = {
        "ansible_host": ip,
        "ansible_port": port,
        "ansible_user": user,
        "ansible_ssh_pass": password,
        "ansible_ssh_common_args": "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null",
        "ssh_pubkey_file": pubkey_path,
        "admin_user": admin_user,
        "ssh_port": ssh_port,
        "fail2ban_ignoreip": [peer_ip],
    }
    if user == "root":
        data["ansible_become"] = False
    else:
        data["ansible_become"] = True
        data["ansible_become_pass"] = password
    return data

inv_bootstrap = {
    "all": {
        "children": {
            "egress": {"hosts": {"eu_egress": bootstrap_host(eu_host, eu_port, eu_user, eu_pass, ru_host)}},
            "relays": {"hosts": {"ru_relay": bootstrap_host(ru_host, ru_port, ru_user, ru_pass, eu_host)}},
        }
    }
}

def hardened_host(ip, initial_port, peer_ip, cover_env):
    data = {
        "ansible_host": ip,
        "ansible_port": ssh_port,
        "ansible_user": admin_user,
        "ansible_ssh_private_key_file": key_path,
        "ansible_ssh_common_args": "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null",
        "ssh_pubkey_file": pubkey_path,
        "admin_user": admin_user,
        "ssh_port": ssh_port,
        "initial_ssh_port": initial_port,
        "fail2ban_ignoreip": [peer_ip],
    }
    override = os.environ.get(cover_env, "").strip()
    if override:
        key = "egress_cover_override" if cover_env == "EGRESS_COVER" else "relay_cover_override"
        data[key] = override
    return data

inv_hardened = {
    "all": {
        "children": {
            "egress": {"hosts": {"eu_egress": hardened_host(eu_host, eu_port, ru_host, "EGRESS_COVER")}},
            "relays": {"hosts": {"ru_relay": hardened_host(ru_host, ru_port, eu_host, "RELAY_COVER")}},
        }
    }
}

for name, obj in (("inv_bootstrap.json", inv_bootstrap), ("inv_hardened.json", inv_hardened)):
    p = os.path.join(tmp_dir, name)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
    os.chmod(p, 0o600)
PY

export ANSIBLE_CONFIG="$ROOT_DIR/ansible/ansible.cfg"

if (( ${#BOOTSTRAP_TARGETS[@]} > 0 )); then
  LIMIT_CSV="$(IFS=,; echo "${BOOTSTRAP_TARGETS[*]}")"
  log "Фаза 1/2: Базовая защита серверов (UFW, SSH порт ${SSH_PORT} по ключу, fail2ban, BBR) [${LIMIT_CSV}]..."
  ansible-playbook -i "$TMP_DIR/inv_bootstrap.json" "$ROOT_DIR/ansible/bootstrap.yml" -l "$LIMIT_CSV"

  log "Ожидание готовности SSH на порту ${SSH_PORT} по ключу..."
  for target_ip in "$EU_HOST" "$RU_HOST"; do
    ok=0
    for _ in $(seq 1 15); do
      if check_hardened_ssh "$target_ip"; then
        ok=1
        break
      fi
      sleep 2
    done
    if [[ "$ok" -ne 1 ]]; then
      err "Не удалось подключиться к ${ADMIN_USER}@${target_ip}:${SSH_PORT} по SSH-ключу после hardening."
      exit 1
    fi
  done
fi

# Clear password env vars before Phase 2 (no longer needed).
unset RU_PASS EU_PASS

log "Фаза 2/2: Установка Xray Reality (EU egress -> RU geo-split relay), автоподбор cover-доменов и проверка..."
ansible-playbook -i "$TMP_DIR/inv_hardened.json" "$ROOT_DIR/ansible/deploy_vpn.yml"

echo ""
echo "============================================================"
echo "  ГОТОВО! Ваш Xray Reality VPN развёрнут и проверен."
echo "============================================================"
echo ""
if [[ -f "$OUT_DIR/vless-qr.txt" ]]; then
  echo "QR-код для телефона (Hiddify / Streisand / v2RayTun / v2rayN):"
  cat "$OUT_DIR/vless-qr.txt"
fi
if [[ -f "$OUT_DIR/vless-link.txt" ]]; then
  echo "VLESS-ссылка:"
  cat "$OUT_DIR/vless-link.txt"
fi
echo ""
echo "Все файлы сохранены в папке output/:"
echo "  - output/vless-link.txt     (VLESS-ссылка)"
echo "  - output/vless-qr.png       (QR-код картинкой)"
echo "  - output/clash-profile.yaml (профиль для Clash Verge Rev / Clash Mi / FlClash)"
echo "  - output/servers-info.txt   (памятка по SSH-доступу и диагностике)"
echo ""
echo "ВАЖНО: сохраните папку keys/ — в ней лежит SSH-ключ для доступа к серверам."

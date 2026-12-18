#!/bin/sh
# Установка на РЕД ОС 8.0c с проверенного ISO.
# sh install.sh --iso /path/redos.iso --domain access.example.org --tls-cert chain.pem --tls-key key.pem
set -eu

DOMAIN=""
KEY=""
REPO_ROOT=""
ISO=""
ORG=""
LAB_VPN=""
KIT_NAME=""
KIT_DIR=""
TLS_CERT=""
TLS_KEY=""

usage() {
    cat >&2 <<'USAGE'
Использование:
  install.sh --domain <имя> [параметры]

Обязательные:
  --domain <имя>            адрес службы
  --iso <путь>              файл сертифицированного образа РЕД ОС 8.0c
  --tls-cert <файл> --tls-key <файл>    цепочка TLS и закрытый ключ в PEM

Необязательные:
  --revocation-key <файл>   взять готовый закрытый ключ отзыва вместо нового
                            (нужно только при переносе сервера: носители носят
                            в себе открытую часть старого ключа)
  --repo-root <каталог>     раздавать этот каталог как /repo (репозиторий пакетов)
  --lab-vpn                 создать ключи OpenVPN для отдельного тестового шлюза
  --org <название>          название организации в УЦ стенда (по умолчанию домен)
  --gateway-kit <имя> <каталог>
                            выпустить комплект для тестового шлюза и выйти.
                            Сначала установите сервер с --lab-vpn

USAGE
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --domain) DOMAIN=$2; shift 2 ;;
        --revocation-key) KEY=$2; shift 2 ;;
        --repo-root) REPO_ROOT=$2; shift 2 ;;
        --lab-vpn) LAB_VPN=1; shift ;;
        --iso) ISO=$2; shift 2 ;;
        --tls-cert) TLS_CERT=$2; shift 2 ;;
        --tls-key) TLS_KEY=$2; shift 2 ;;
        --db) [ "$2" = postgresql ] || { echo "Поддерживается только PostgreSQL с ISO" >&2; exit 2; }; shift 2 ;;
        --cluster-*|--node) echo "На штатном ISO нет Patroni и etcd. Автоустановка этого кластера отключена." >&2; exit 2 ;;
        --org) ORG=$2; shift 2 ;;
        --gateway-kit) KIT_NAME=$2; KIT_DIR=$3; shift 3 ;;
        -h|--help) usage ;;
        *) echo "неизвестный параметр: $1" >&2; usage ;;
    esac
done

LIB=/usr/local/lib/poa-access
KEYS=/etc/poa-revocation

if [ -n "$KIT_NAME" ]; then
    [ "$(id -u)" = "0" ] || { echo "нужны права root" >&2; exit 1; }
    [ -d "$LIB/poa_access" ] || { echo "сервер не установлен" >&2; exit 1; }
    if [ ! -f "$KEYS/ca-key" ] || [ ! -f "$KEYS/ca-cert" ]; then
        echo "Для комплекта шлюза установите сервер с --lab-vpn" >&2
        exit 1
    fi
    [ ! -e "$KIT_DIR" ] || { echo "каталог $KIT_DIR уже существует" >&2; exit 1; }
    cd "$LIB" && python3 -m poa_access.tool gateway-kit "$KEYS" "$KIT_NAME" "$KIT_DIR"
    echo "Перенесите каталог на шлюз, запустите там gateway-install.sh и удалите его."
    exit 0
fi

[ -n "$DOMAIN" ] || usage
[ -n "$ORG" ] || ORG=$DOMAIN
[ -z "$KEY" ] || [ -f "$KEY" ] || { echo "нет файла ключа: $KEY" >&2; exit 1; }
[ -f "$TLS_CERT" ] && [ -f "$TLS_KEY" ] && [ -f "$ISO" ] || usage
[ "$(id -u)" = 0 ] || { echo "Нужны права root" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
profile=server
if [ -n "$LAB_VPN" ] || [ -f "$KEYS/tls-crypt-v2" ]; then profile=server-vpn; fi
sh "$HERE/iso-packages.sh" "$profile" "$ISO"
[ -f /var/lib/pgsql/data/PG_VERSION ] || postgresql-setup --initdb

echo "== служба"
# Скрипт и пакет v3 -- вместе в одном каталоге: скрипт ищет пакет рядом с собой.
mkdir -p "$LIB/poa_access"
install -m 755 "$HERE/poa-revocation-server.py" "$LIB/poa-revocation-server.py"
install -m 644 "$HERE"/poa_access/*.py "$LIB/poa_access/"
ln -sf "$LIB/poa-revocation-server.py" /usr/local/sbin/poa-revocation-server.py
install -m 644 "$HERE/poa-revocation.service" /etc/systemd/system/poa-revocation.service

echo "== ключ отзыва"
mkdir -p /etc/poa-revocation
if [ -n "$KEY" ]; then
    install -m 600 "$KEY" /etc/poa-revocation/revocation-key.pem
    echo "взят готовый ключ"
elif [ -f /etc/poa-revocation/revocation-key.pem ]; then
    # Ключ уже есть -- перевыпуск сделал бы бесполезными все выпущенные
    # носители: они проверяют подпись прежним открытым ключом.
    echo "ключ уже есть, оставляю как есть"
else
    umask 077
    openssl genpkey -algorithm ed25519 -out /etc/poa-revocation/revocation-key.pem
    chmod 600 /etc/poa-revocation/revocation-key.pem
    echo "создан новый ключ"
fi

echo "== ключи сервера доступа v3"
if [ -n "$LAB_VPN" ]; then
    (cd "$LIB" && umask 077 && python3 -m poa_access.tool init-keys "$KEYS" "$ORG")
else
    (cd "$LIB" && umask 077 && python3 -m poa_access.tool init-keys "$KEYS")
fi
SERVICE_DROPINS=/etc/systemd/system/poa-revocation.service.d
mkdir -p "$SERVICE_DROPINS"
if [ -f "$KEYS/ca-key" ] && [ -f "$KEYS/ca-cert" ]; then
    # Сохраняем доступ с ранее установленными ключами стенда.
    {
        printf '[Service]\n'
        for credential in ca-key ca-cert tls-crypt-v2; do
            if [ -f "$KEYS/$credential" ]; then
                printf 'LoadCredential=%s:%s/%s\n' "$credential" "$KEYS" "$credential"
            fi
        done
    } > "$SERVICE_DROPINS/lab-vpn.conf"
else
    rm -f "$SERVICE_DROPINS/lab-vpn.conf"
fi

echo "== база"
# PostgreSQL на этой же машине, вход службы -- по unix-сокету без пароля
# (peer): у службы DynamicUser с именем юнита, ему и принадлежит роль. Пароля
# нет ни в юните, ни на диске. Старая база sqlite переносится один раз.
PGURL="postgresql://poa-revocation@/poa_access?host=/run/postgresql"
MIGRATE_URL="postgresql:///poa_access?host=/run/postgresql"   # вход как postgres
systemctl enable --now postgresql >/dev/null 2>&1 || systemctl enable --now postgresql.service
PSQL="runuser -u postgres -- psql -qtA"
$PSQL -c "SELECT 1 FROM pg_roles WHERE rolname = 'poa-revocation'" | grep -q 1 \
    || $PSQL -c 'CREATE ROLE "poa-revocation" LOGIN'
$PSQL -c "SELECT 1 FROM pg_database WHERE datname = 'poa_access'" | grep -q 1 \
    || runuser -u postgres -- createdb -O poa-revocation poa_access
for OLD in /var/lib/private/poa-revocation/media.sqlite /var/lib/poa-revocation/media.sqlite; do
    [ -f "$OLD" ] || continue
    systemctl stop poa-revocation.service 2>/dev/null || true
    TMP=$(mktemp -d)
    # Атомарный снимок включает завершённые транзакции из WAL.
    python3 - "$OLD" "$TMP/media.sqlite" <<'PY'
from pathlib import Path
from contextlib import closing
import sqlite3, sys
with closing(sqlite3.connect(Path(sys.argv[1]).resolve().as_uri() + "?mode=ro", uri=True)) as src:
    with closing(sqlite3.connect(sys.argv[2])) as dst:
        src.backup(dst)
PY
    chown -R postgres "$TMP"
    (cd "$LIB" && runuser -u postgres -- python3 -m poa_access.migrate "$TMP/media.sqlite" \
        "$MIGRATE_URL" --role poa-revocation)
    rm -rf "$TMP"
    [ ! -e "$OLD.migrated" ] || { echo "Архив переноса уже существует" >&2; exit 1; }
    mv "$OLD" "$OLD.migrated"
    for ext in -wal -shm; do
        if [ -f "$OLD$ext" ]; then mv "$OLD$ext" "$OLD.migrated$ext"; fi
    done
    echo "база sqlite перенесена в PostgreSQL ($OLD.migrated оставлен как копия)"
    break
done
printf '[Service]\nEnvironment="POA_DB=%s"\n' "$PGURL" \
    > "$SERVICE_DROPINS/db.conf"

echo "== приём и TLS"
SITE=/etc/nginx/conf.d/poa-revocation.conf
mkdir -p /etc/nginx/conf.d
port80() {
    echo "server {"
    echo "    listen 80;"
    echo "    server_name $DOMAIN;"
    echo "    # Проба портала -- только по HTTP и без перенаправления."
    echo "    location = /v3/probe { proxy_pass http://127.0.0.1:8081; }"
    echo "    location / { return 301 https://\$host\$request_uri; }"
    echo "}"
}
port443() {
    echo "server {"
    echo "    listen 443 ssl;"
    echo "    server_name $DOMAIN;"
    echo "    ssl_certificate $1;"
    echo "    ssl_certificate_key $2;"
    echo "    ssl_protocols TLSv1.2 TLSv1.3;"
    echo "    # Прежние носители требуют перевыпуска."
    echo "    location = /v2/state { return 403; }"
    echo "    location = /state { return 403; }"
    echo "    location /pubkey { proxy_pass http://127.0.0.1:8081; }"
    echo "    location /admin/enroll { proxy_pass http://127.0.0.1:8081; }"
    echo "    location /admin/media/ { proxy_pass http://127.0.0.1:8081; }"
    echo "    # Протокол v3: носители, шлюз (CRL), выпуски образа, команды администратора."
    echo "    location /v3/ { proxy_pass http://127.0.0.1:8081; }"
    echo "    location /admin/v3/ { proxy_pass http://127.0.0.1:8081; client_max_body_size 2m; }"
    echo "    location /admin/v3/upload/ {"
    echo "        client_max_body_size 8g;"
    echo "        proxy_request_buffering off;"
    echo "        proxy_pass http://127.0.0.1:8081;"
    echo "    }"
    if [ -n "$REPO_ROOT" ]; then
        echo "    # Репозиторий пакетов на той же машине: просто статика."
        echo "    location /repo/ { alias $REPO_ROOT/; autoindex on; }"
    fi
    echo "    location / { return 404; }"
    echo "}"
}
mkdir -p /etc/poa-revocation/tls
install -m 644 "$TLS_CERT" /etc/poa-revocation/tls/fullchain.pem
install -m 600 "$TLS_KEY" /etc/poa-revocation/tls/privkey.pem
{ port80; port443 /etc/poa-revocation/tls/fullchain.pem /etc/poa-revocation/tls/privkey.pem; } > "$SITE"
nginx -t -q
systemctl enable --now nginx
systemctl reload nginx
grep -q "listen 443" "$SITE" || { echo "TLS не настроен: в $SITE нет 443" >&2; exit 1; }

echo "== запуск"
systemctl daemon-reload
systemctl enable --now poa-revocation.service >/dev/null
systemctl restart poa-revocation.service
sleep 2
systemctl is-active poa-revocation.service

# Код знакомства служба создаёт сама при первом старте: каталог состояния
# принадлежит ей, а не root, и писать туда снаружи -- лишняя возня с правами.
CODE_FILE=/var/lib/poa-revocation/enrollment-code
CODE=""
[ -f "$CODE_FILE" ] && CODE=$(cat "$CODE_FILE")

echo
echo "Готово."
echo "Адрес для приложения:  https://$DOMAIN"
if [ -n "$CODE" ]; then
    echo "Код знакомства:        $CODE"
    echo
    echo "Введите их в приложении при первом запуске. Код одноразовый: приложение"
    echo "по нему отправит свой открытый ключ, и сервер его сожжёт."
else
    echo
    echo "Администраторы уже заведены, новый код не создавался."
fi
echo
echo "Код для следующего администратора выписывается одной строкой:"
echo "  openssl rand -hex 16 | tee $CODE_FILE"

#!/bin/bash
# Два выделенных экрана. Последняя проверка прошивки выполняется в accept_guest.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin
export POA_STAND_USER=token-vm
export PYTHONPATH=$PWD/src:$PWD/tools/stand
test -d bridge && test -d lab
test ! -e /run/accept-poa
test ! -e /home/poa-qa-second
! id poa-qa-second >/dev/null 2>&1 || exit 1
! systemctl is-active --quiet accept-guest || exit 1
test ! -e /tmp/.X11-unix/X175
test ! -e stop
run=/run/accept-poa
mkdir -m 711 "$run"
mkdir -m 700 "$run/home" "$run/inputs"
chown token-vm "$run/home"
auth=$run/home/qa.auth
touch "$auth"
xauth -f "$auth" add :175 . "$(mcookie)"
chown token-vm "$auth"
Xvfb :175 -auth "$auth" -screen 0 1440x960x24 -nolisten tcp > screen.log 2>&1 &
screen=$!
socat UNIX-LISTEN:"$PWD/bridge/rdp",mode=0600,fork TCP:127.0.0.1:3389 > target-bridge.log 2>&1 &
proxy=$!
account=no
cleanup() {
  set +e
  systemctl stop accept-guest >/dev/null 2>&1
  kill "$proxy" "$screen" >/dev/null 2>&1
  if [ "$account" = yes ]; then
    usermod -L poa-qa-second
    loginctl terminate-user poa-qa-second >/dev/null 2>&1 || true
    for _i in {1..15}; do pgrep -u poa-qa-second >/dev/null || break; sleep 1; done
    userdel -r poa-qa-second || echo "Нужна проверка удаления тестовой записи"
  fi
  rm -f -- "$PWD/bridge/rdp" "$auth" "$run/inputs/"{usb.activation,usb.factor,usb.pass,second.pass}
  rmdir "$run/inputs" "$run/home" "$run" 2>/dev/null || true
  echo "test services stopped"
}
trap cleanup EXIT
useradd --create-home --expiredate "$(date -d tomorrow +%F)" --shell /bin/sh poa-qa-second
account=yes
openssl rand -hex 16 |tr -d '\n' > "$run/inputs/second.pass"
(printf 'poa-qa-second:'; cat "$run/inputs/second.pass"; echo) |chpasswd
home=/home/poa-qa-second
install -m 755 tools/stand/desktop-exchange.py "$home/target.py"
printf '#!/bin/sh\nexec /usr/bin/python3 -u "$HOME/target.py" target >"$HOME/target.log" 2>&1\n' > "$home/startwm.sh"
chmod 755 "$home/startwm.sh"
for name in usb.activation usb.pass usb.factor; do
    ln -s "$run/inputs/$name" "lab/$name"
done
ln -s "$run/inputs/second.pass" exchange/second.pass
echo "target ready"
for i in {1..1800}; do
    if test -f stop; then exit 0; fi
    if test -f start; then break; fi
    sleep 1
done
test -f start
export POA_PUBLIC_HANDOFF=$(cat start)
test "${#POA_PUBLIC_HANDOFF}" = 64
unshare --mount --net --propagation private bash -e <<'INSIDE'
mount -t sysfs sysfs /sys
ip link set lo up
ip addr add 10.0.2.2/32 dev lo
socat TCP-LISTEN:14443,bind=10.0.2.2,reuseaddr,fork UNIX-CONNECT:"$PWD/bridge/tls" > tls.log 2>&1 &
tls=$!
socat TCP-LISTEN:443,bind=10.0.2.2,reuseaddr,fork UNIX-CONNECT:"$PWD/bridge/vpn" > vpn.log 2>&1 &
vpn=$!
trap 'kill "$tls" "$vpn" 2>/dev/null || true' EXIT
sleep 1
kill -0 "$tls" && kill -0 "$vpn"
python3 -u tools/stand/accept_guest.py boot
echo "QEMU started"
for _ in {1..4800}; do
    if test -f stop; then break; fi
    systemctl is-active --quiet accept-guest || break
    sleep 1
done
INSIDE

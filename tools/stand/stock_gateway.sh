#!/bin/bash
# Только в выделенном пространстве тестовой службы .21.
set -euo pipefail
umask 077
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
test "$(ls /sys/class/net)" = lo
test -f e2e/active
test ! -e e2e/stop-gateway
if test -f e2e/windows.enabled; then ip addr add 10.99.0.2/32 dev lo; fi
if ! test -d e2e/kit; then python3 -m poa_access.tool gateway-kit lab/keys gw.stand e2e/kit; fi
out=/run/poa-stock-crl
mkdir -m 755 "$out"
vpn=
finish() {
    if [ -n "$vpn" ]; then
        kill "$vpn" 2>/dev/null || true
        wait "$vpn" || true
    fi
    rm -f "$out/crl.pem" "$out/next"
    rmdir "$out"
}
trap finish EXIT
fetch() {
    curl -fsS --max-time 8 https://10.0.2.2:14443/v3/crl -o "$out/next"
    openssl crl -noout -verify -CAfile e2e/kit/ca.crt -in "$out/next" >/dev/null 2>&1
    chmod 644 "$out/next"
    mv "$out/next" "$out/crl.pem"
}
fetch
cat >e2e/gateway.conf <<CONF
dev tun-poa-e2e
proto tcp-server
local 10.0.2.2
port 443
topology subnet
server 10.9.0.0 255.255.255.0
push "route 10.99.0.0 255.255.255.0"
ca e2e/kit/ca.crt
cert e2e/kit/gateway.crt
key e2e/kit/gateway.key
dh none
tls-crypt-v2 e2e/kit/tls-crypt-v2-server.key
crl-verify $out/crl.pem
remote-cert-tls client
verify-client-cert require
tls-version-min 1.3
data-ciphers AES-256-GCM:CHACHA20-POLY1305
reneg-sec 900
tran-window 60
keepalive 10 60
persist-key
persist-tun
user nobody
group nobody
verb 3
CONF
openvpn --config e2e/gateway.conf >e2e/vpn.log 2>&1 &
vpn=$!
sleep 2
kill -0 "$vpn"
python3 -u ../code/tools/stand/stock_gateway.py >e2e/bridge.log 2>&1 &
bridge=$!
while ! test -e e2e/stop-gateway; do
    kill -0 "$bridge" && kill -0 "$vpn" || exit 1
    sleep 12
    fetch
done
wait "$bridge"

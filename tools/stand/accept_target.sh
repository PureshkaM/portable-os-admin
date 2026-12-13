#!/bin/sh
# Только тестовые пользователи, созданные accept_exchange.py split.
set -eu
case "$1" in first|second) user=poa-qa-$1 ;; *) exit 2 ;; esac
session=$(loginctl list-sessions --no-legend | awk -v u="$user" '$3==u && $1~/^c[0-9]+$/ {print $1}')
test "$(loginctl show-session "$session" -p Service --value)" = xrdp-sesman
display=$(loginctl show-session "$session" -p Display --value)
test -S "/tmp/.X11-unix/X${display#:}"
echo "$1 $session $display"
systemd-run --collect --unit="accept-target-$1" --uid="$user" -E DISPLAY="$display" \
    -E XAUTHORITY="/home/$user/.Xauthority" -p StandardOutput="append:$PWD/target.log" \
    /usr/bin/python3 -u /run/accept-poa/target.py target

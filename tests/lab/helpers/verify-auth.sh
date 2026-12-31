#!/bin/sh
# OpenVPN auth-user-pass-verify script (via-file) for the offline lab.
# OpenVPN passes a temp file: line 1 = username, line 2 = password.
# Accepts test/test and vpn/vpn. Logs every attempt with a UTC timestamp to
# $LAB_AUTH_LOG. The password is never logged. Exit 0 = accept, 1 = reject.
LOG="${LAB_AUTH_LOG:-/dev/null}"
SRV="${LAB_SERVER:-unknown}"
CREDS="$1"
user=$(sed -n '1p' "$CREDS" 2>/dev/null)
pass=$(sed -n '2p' "$CREDS" 2>/dev/null)
ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
result=fail
case "$user:$pass" in
  test:test|vpn:vpn) result=ok ;;
esac
printf '%s server=%s user=%s result=%s peer=%s\n' \
  "$ts" "$SRV" "$user" "$result" "${untrusted_ip:-unknown}" >>"$LOG"
[ "$result" = ok ]

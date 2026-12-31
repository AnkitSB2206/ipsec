#!/usr/bin/env bash
# Runs the app and the tunnel together. Do not start this yourself: web/start-public.sh starts it as
# the user ipsec-web, who has no rights. For any other user the check below fails.
set -euo pipefail
cd "$(dirname "$0")/.."

port=${PORT:-8101} # not 8100, so that a local copy of the app can keep running
python=.venv/bin/python
tunnel_log=$(mktemp)
tunnel='' app=''

stop() {
  trap - EXIT INT TERM HUP
  echo "Stopping..."
  # The tunnel first, so that nobody can reach the app any more.
  for process in $tunnel $app; do
    kill "$process" 2>/dev/null || true
    wait "$process" 2>/dev/null || true
  done
  rm -f "$tunnel_log"
  echo "The tunnel and the app are stopped. The public address no longer works."
}
trap stop EXIT
trap 'exit 0' INT TERM HUP

fail() {
  echo "$1" >&2
  exit 1
}

web/check-user.sh || fail "Not safe to go online. Start it with web/start-public.sh."

# Wait up to 30 seconds until a command succeeds. Give up early if a program has ended.
wait_for() {
  for _ in $(seq 150); do
    if "$@"; then return 0; fi
    for process in $tunnel $app; do kill -0 "$process" 2>/dev/null || return 1; done
    sleep 0.2
  done
  return 1
}

port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; }
find_name() {
  name=$(grep -oE 'https://[a-z0-9]+(-[a-z0-9]+)+\.trycloudflare\.com' "$tunnel_log" | head -1)
  name=${name#https://}
  [ -n "$name" ]
}
# Ask Cloudflare directly, without looking up the new name. A lookup that comes too early makes
# this computer remember "not found" for a while.
reachable() {
  [ "$(curl -s -m 10 -o /dev/null -w '%{http_code}' \
    --connect-to "$name:443:trycloudflare.com:443" "https://$name/")" = 200 ]
}

command -v cloudflared >/dev/null || fail "cloudflared is not installed. See README.md."
command -v curl >/dev/null || fail "curl is not installed: sudo apt install curl"
[ -x "$python" ] || fail "The Python environment is missing. See README.md."
# Otherwise the tunnel would put that other program online.
if port_open; then
  fail "Another program uses port $port. Choose another: PORT=8200 web/start-public.sh"
fi

echo "Starting the tunnel..."
# setpriv: if this script is killed, the tunnel and the app are stopped too.
# http2: with the default (QUIC), uploads through the tunnel often got stuck on this VM.
setpriv --pdeathsig TERM cloudflared tunnel --no-autoupdate --protocol http2 --grace-period 5s \
  --url "http://127.0.0.1:$port" >"$tunnel_log" 2>&1 &
tunnel=$!
wait_for find_name || { cat "$tunnel_log" >&2; fail "The tunnel did not start."; }

setpriv --pdeathsig TERM "$python" -m web.app --port "$port" --tunnel-host "$name" &
app=$!
wait_for port_open || fail "The app did not start."
wait_for grep -q "Registered tunnel connection" "$tunnel_log" ||
  { cat "$tunnel_log" >&2; fail "The tunnel has no connection."; }

echo "Waiting until Cloudflare has published the address. This can take 20 minutes. Do not open it"
echo "before that, and do not restart: a new start gets a new address and waits again."
until reachable; do
  for process in $tunnel $app; do
    kill -0 "$process" 2>/dev/null ||
      { tail -5 "$tunnel_log" >&2; fail "The tunnel or the app ended by itself."; }
  done
  sleep 5
done

echo
echo "  Ready. Public address: https://$name"
echo "  Anyone with this address can use the app. Press Ctrl+C to stop it when you are done."
echo
wait -n "$tunnel" "$app" || true
tail -5 "$tunnel_log" >&2
fail "The tunnel or the app ended by itself."

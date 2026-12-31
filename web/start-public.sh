#!/usr/bin/env bash
# Put the web app online through a Cloudflare quick tunnel, until you press Ctrl+C:
#     web/start-public.sh
# Only check the protections, without going online:
#     web/start-public.sh --check
#
# Anyone who has the printed address can use the app. It is a new random address at each start.
#
# The app and the tunnel run as the user ipsec-web, who has no rights, from a read-only copy of the
# code in /opt/ipsec-web. This script needs sudo to switch to that user. The setup is described in
# README.md. What this exposes, and how it is limited: docs/THREAT_MODEL.md.
set -euo pipefail
cd "$(dirname "$0")/.."

user=ipsec-web
folder=/opt/ipsec-web

fail() {
  echo "$1" >&2
  exit 1
}

case "${1:-}" in
  '') program=web/run-public.sh ;;
  --check) program=web/check-user.sh ;;
  *) fail "Usage: web/start-public.sh [--check]" ;;
esac
[ "$(id -u)" != 0 ] || fail "Start this as your normal user. It asks for sudo itself."
[ -t 0 ] || fail "Start this in a terminal, so that Ctrl+C can stop it."
getent passwd $user >/dev/null || fail "The user $user does not exist. See the setup in README.md."
[ -x $folder/.venv/bin/python ] || fail "$folder is not set up. See the setup in README.md."
cmp -s requirements.txt $folder/requirements.txt ||
  fail "The libraries in $folder are outdated. Repeat the last two setup commands in README.md."

echo "Copying the app to $folder (needs sudo)..."
tar --create --exclude=__pycache__ analyzer web data/samples/weak.pcap data/samples/strong.pcap |
  sudo tar --extract --directory=$folder --no-same-owner --no-same-permissions --recursive-unlink

# --pty: Ctrl+C reaches the app, and closing this terminal stops everything.
# If memory runs out, only the biggest process is stopped, normally the parser of one upload.
exec sudo systemd-run --pty --wait --collect --quiet --unit=ipsec-web \
  --uid=$user --gid=$user --working-directory=$folder --setenv=PORT="${PORT:-8101}" \
  --property=NoNewPrivileges=yes \
  --property=ProtectHome=yes \
  --property=ProtectSystem=strict \
  --property=PrivateTmp=yes \
  --property=MemoryMax=2G \
  --property=MemorySwapMax=0 \
  --property=OOMPolicy=continue \
  --property=TasksMax=256 \
  $folder/$program

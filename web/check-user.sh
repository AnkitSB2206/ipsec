#!/usr/bin/env bash
# Check that the current user is as powerless as the public app needs. Used by run-public.sh.
set -uo pipefail
cd "$(dirname "$0")/.."

failed=0
check() {
  if "${@:2}" >/dev/null 2>&1; then echo "  ok      $1"; else
    echo "  FAILED  $1"
    failed=1
  fi
}

no_homes() {
  for folder in /root /home/*; do
    if [ -r "$folder" ] || [ -x "$folder" ]; then return 1; fi
  done
}
no_docker() {
  for socket in /run/docker.sock /run/containerd/containerd.sock; do
    if [ -r "$socket" ] || [ -w "$socket" ]; then return 1; fi
  done
}
# Also fails if something cannot be looked at.
read_only() { [ -z "$(find . \( -type f -o -type d \) -writable -print -quit 2>&1)" ]; }
no_new_rights() { grep -qx 'NoNewPrivs:[[:space:]]*1' /proc/self/status; }
memory_limit() {
  limit=$(cat "/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)/memory.max")
  [ "$limit" != max ] && [ "$limit" -le $((2 * 1024 ** 3)) ]
}
sandbox() {
  .venv/bin/python -c 'import asyncio; from web import sandbox; asyncio.run(sandbox.check())'
}

echo "Checking what the app is allowed to do:"
check "runs as the user ipsec-web" [ "$(id -un)" = ipsec-web ]
check "is in no other group, such as docker or sudo" [ "$(id -Gn)" = ipsec-web ]
check "cannot open home folders (with SSH keys and GitHub login)" no_homes
check "cannot use Docker" no_docker
check "cannot change its own code" read_only
check "cannot gain rights, for example with sudo" no_new_rights
check "has a memory limit of 2 GB or less" memory_limit
check "the sandbox for uploads works" sandbox
exit $failed

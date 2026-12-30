#!/bin/sh
# Starts one lab gateway. Settings come from environment variables in docker-compose.yml.
set -e

# The "inner" address stands in for a protected network behind this gateway.
ip addr add "${INNER_IP}/32" dev lo
ip -6 addr add "${INNER_IP6}/128" dev lo

# Send traffic for the peer's inner address to the peer gateway.
# The IPsec policy then encrypts it, because it matches the tunnel's traffic selectors.
ip route add "${PEER_INNER}/32" via "${PEER_OUTER}" dev eth0 src "${INNER_IP}"
ip -6 route add "${PEER_INNER6}/128" via "${PEER_OUTER6}" dev eth0 src "${INNER_IP6}"

# Folder for exported keys (used only when save-keys is enabled, i.e. on gw-a).
mkdir -p /captures/keys

# Start the IKE daemon in the background (its log goes to the container log).
/usr/lib/ipsec/charon &

# Wait for the control socket, then load the connection and secrets.
i=0
while [ ! -S /var/run/charon.vici ] && [ "$i" -lt 30 ]; do
  sleep 0.5
  i=$((i + 1))
done
swanctl --load-all

# Keep the container running.
exec tail -f /dev/null

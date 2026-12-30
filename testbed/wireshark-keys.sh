#!/bin/sh
# LAB ONLY. Install the keys exported by gw-a (data/raw/keys/) into a Wireshark
# profile called "ipsec-lab", so Wireshark can decrypt IKE_AUTH and ESP.
# Usage: ./wireshark-keys.sh [keys folder]   (default: ../data/raw/keys)
# Then:  wireshark -C ipsec-lab <file>.pcap
set -e

KEYS="${1:-$(dirname "$0")/../data/raw/keys}"
PROFILE="${XDG_CONFIG_HOME:-$HOME/.config}/wireshark/profiles/ipsec-lab"

[ -f "$KEYS/esp_sa" ] || { echo "No keys in $KEYS. Bring the tunnel up first." >&2; exit 1; }
mkdir -p "$PROFILE"

# IKE keys can be used as written.
cp "$KEYS/ikev2_decryption_table" "$PROFILE/"

# ESP keys need two fixes for current Wireshark (strongSwan 5.9 uses older names):
#  - name the AES-GCM variant by its ICV length (our proposal is aes256gcm16 = 16 octets)
#  - AES-GCM checks integrity itself, so the separate authentication field must be NULL
sed -e 's/"AES-GCM \[RFC4106\]"/"AES-GCM with 16 octet ICV [RFC4106]"/' \
    -e '/AES-GCM/s/"ANY 128 bit authentication \[no checking\]"/"NULL"/' \
    "$KEYS/esp_sa" > "$PROFILE/esp_sa"

# Turn on ESP payload decryption in this profile only.
echo "esp.enable_encryption_decode: TRUE" > "$PROFILE/preferences"

echo "Keys installed in Wireshark profile: $PROFILE"

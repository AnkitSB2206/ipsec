# Lab 1 testbed

Two strongSwan gateways in Docker with one IKEv2 tunnel between them. **Lab only:** the pre-shared key is in the config files on purpose.

| | gw-a | gw-b |
|---|---|---|
| Outer address (Docker net 172.30.0.0/24) | 172.30.0.10 | 172.30.0.20 |
| Inner address (protected side) | 10.1.0.1 | 10.2.0.1 |

- IKE: IKEv2, `aes256-sha256-modp2048`, PSK auth
- ESP: tunnel mode, `aes256gcm16-modp2048` (the DH group is used for PFS on rekey)
- Captures go to `../data/raw/` (mounted as `/captures`, git-ignored)
- strongSwan 5.9.14 is built from source (pinned by SHA-256) because Ubuntu's package lacks the
  `save-keys` plugin. The first build takes a few minutes.
- **Key export (LAB ONLY):** gw-a writes its IKE and ESP keys to `../data/raw/keys/` in Wireshark's
  format (`gw-a/save-keys.conf`). Never enable this on a real gateway.

## Commands

Run from this folder (`testbed/`).

```sh
# 1. Build and start both gateways
docker compose up -d --build
docker logs gw-a                     # should end with "loaded connection 'lab'"

# 2. Start a capture on gw-a's outer interface (IKE + ESP only)
docker exec -d gw-a tcpdump -i eth0 -n -U -w /captures/lab1.pcap \
  'udp port 500 or udp port 4500 or esp'

# 3. Bring up the tunnel (gw-a initiates) and check it
docker exec gw-a swanctl --initiate --child net
docker exec gw-a swanctl --list-sas  # ESTABLISHED + INSTALLED, TUNNEL

# 4. Ping inner to inner, through the tunnel
docker exec gw-a ping -c 5 -I 10.1.0.1 10.2.0.1
docker exec gw-a swanctl --list-sas  # in/out packet counters should now be > 0

# 5. Stop the capture and read it
docker exec gw-a pkill -INT tcpdump
docker exec gw-a tcpdump -n -r /captures/lab1.pcap
wireshark ../data/raw/lab1.pcap      # optional, encrypted view

# 6. Decrypt in Wireshark (installs keys into a separate "ipsec-lab" profile)
./wireshark-keys.sh
wireshark -C ipsec-lab ../data/raw/lab1.pcap

# 7. Tear down (key files are root-owned, so delete them from inside the container)
docker exec gw-a swanctl --terminate --ike lab
docker exec gw-a sh -c 'rm -f /captures/keys/*'
docker compose down
```

The keys change with every new tunnel or rekey, so run `./wireshark-keys.sh` again after
each new capture. `wireshark-keys.sh` also fixes two field names that strongSwan 5.9 writes
in an older format (the AES-GCM ICV length, and NULL authentication for AES-GCM).

## What to expect in the capture

1. `IKE_SA_INIT` request and response on UDP 500, in the clear (proposals, DH key exchange, nonces).
2. `IKE_AUTH` request and response on UDP 4500, encrypted (identities, PSK proof, traffic selectors).
3. ESP packets (IP protocol 50): only the SPI and sequence number are readable. The inner 10.x packets are encrypted.

With the `ipsec-lab` profile, IKE_AUTH shows its decrypted payloads (IDs `gw-a`/`gw-b`, AUTH,
traffic selectors) and each ESP packet shows the inner ICMP packet between 10.1.0.1 and 10.2.0.1.

Never commit `.pcap` files. `data/raw/` and `*.pcap` are in `.gitignore`.

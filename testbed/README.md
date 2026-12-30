# Lab testbed

Two strongSwan gateways in Docker with one IKEv2 tunnel between them. By default it runs the
Lab 1 tunnel described here. It can also run [generated configs](#run-a-generated-config). **Lab only:** the pre-shared key is in the config files on purpose.

| | gw-a | gw-b |
|---|---|---|
| Outer address (Docker net 172.30.0.0/24) | 172.30.0.10 | 172.30.0.20 |
| Inner address (protected side) | 10.1.0.1 | 10.2.0.1 |
| Outer IPv6 address (Docker net fd00:172:30::/64) | fd00:172:30::10 | fd00:172:30::20 |
| Inner IPv6 address | fd00:10:1::1 | fd00:10:2::1 |

Lab 1 settings:

- IKE: IKEv2, `aes256-sha256-modp2048`, PSK auth
- ESP: tunnel mode, `aes256gcm16-modp2048` (the DH group is used for PFS on rekey)
- Captures go to `../data/raw/` (mounted as `/captures`, git-ignored)
- strongSwan 5.9.14 is built from source (pinned by SHA-256) because Ubuntu's package lacks the
  `save-keys` plugin. The first build takes a few minutes.
- **Key export (LAB ONLY):** gw-a writes its IKE and ESP keys to `../data/raw/keys/` in Wireshark's
  format (`gw-a/save-keys.conf`). Never enable this on a real gateway.

## Commands (Lab 1)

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

## Run a generated config

`generate_config.py` writes configs for other settings into `configs/<name>/` (git-ignored).
`LAB_CONFIG` tells Docker Compose which folder to use. Without it, you get Lab 1.

```sh
# 1. See the presets, then generate one
python3 generate_config.py --list
python3 generate_config.py --preset weak

# 2. Start the lab with it (use --build the first time after updating the repo)
LAB_CONFIG=configs/weak docker compose up -d --build --force-recreate

# 3. Bring up the tunnel and check which algorithms are in use
docker exec gw-a swanctl --initiate --child net
docker exec gw-a swanctl --list-sas

# 4. Ping through it (pick the line that matches the config)
docker exec gw-a ping -c 3 -I 10.1.0.1 10.2.0.1              # tunnel mode, IPv4
docker exec gw-a ping -c 3 172.30.0.20                       # transport mode, IPv4
docker exec gw-a ping -c 3 -I fd00:10:1::1 fd00:10:2::1      # tunnel mode, IPv6
docker exec gw-a ping -c 3 fd00:172:30::20                   # transport mode, IPv6

# 5. Go back to Lab 1
docker compose up -d --force-recreate
```

- Set `LAB_CONFIG` on every `docker compose up`. If you leave it out, you are back on Lab 1.
- `--force-recreate` makes the gateways read the config again, even if only its contents changed.
- If Compose says `bind source path does not exist`, check the folder name in `LAB_CONFIG`.

## Make a labelled capture with one command

`capture.py` takes a preset (or a config you made with `generate_config.py`) and a traffic type:

```sh
docker compose down                  # the lab must not be running already
python3 capture.py weak icmp         # ping
python3 capture.py strong http       # web page requests
```

It generates the config, starts the lab, captures the tunnel while the traffic runs, waits for a
rekey, and shuts the lab down again. Each run gets its own git-ignored folder,
`../data/raw/<config>-<traffic>-<time>/`:

| File | What it is |
|---|---|
| `capture.pcap` | The IKE and ESP packets |
| `labels.json` | The true settings, traffic type, start time (UTC) and number of rekeys captured |
| `keys/` | The keys to decrypt this capture (lab only) |

A folder without `labels.json` is a failed run. Do not use it.

**Timing check:** each capture is compared with the traffic that was sent and with a hardware timer.
If the VM's clock jumped or ran at the wrong speed, you get a warning and the labels say
`"timing": {"ok": false, ...}`. Do not use the packet times of such a capture.

To decrypt a capture in Wireshark:

```sh
./wireshark-keys.sh ../data/raw/<folder>/keys
wireshark -C ipsec-lab ../data/raw/<folder>/capture.pcap
```

**Rekeys:** generated configs replace the data keys every 20 seconds and the IKE keys every
60 seconds, unless you set `--child-lifetime` or `--ike-lifetime`. `capture.py` runs just past the
first data-key rekey, so by default a capture does not contain an IKE rekey. If the child lifetime
is over 5 minutes, it does not wait for a rekey at all.

**New traffic types:** add a function to `TRAFFIC` in `capture.py`.

## Make many captures unattended

`run_matrix.py` runs `capture.py` for every combination in a matrix file:

```sh
python3 run_matrix.py matrices/first-batch.json
```

| Matrix file | What it is for |
|---|---|
| `first-batch.json` | 16 captures with good algorithms, with and without PFS |
| `weak-batch.json` | 24 captures that are weak on purpose: 3DES, SHA-1, MD5 and DH groups 1, 2 and 5 |
| `long-lifetime.json` | 2 short captures of a tunnel that keeps its keys for 24 hours. They contain no rekey, so PFS and the key lifetime cannot be checked |
| `held-out-*.json` | 28 captures to test PFS detection (D-033). Never use them to tune it |

The matrix file lists the modes, proposals, DH groups, PFS settings, IP versions, traffic types and
the number of `repeats`. The help text at the top of `run_matrix.py` explains the format. Allow
about 35 seconds per capture.

Everything goes into `../data/raw/<matrix file name>/` (git-ignored):

- one folder per capture, as described above
- `manifest.jsonl`: the index of the dataset, one line of JSON per capture with its folder and labels
- `run.log`: what was captured, skipped (invalid combination) or failed

One failed capture does not stop the run. To stop it yourself, press Ctrl+C. Run the same command
again to continue: finished captures are kept, and missing or failed ones are made.

## What to expect in the capture

1. `IKE_SA_INIT` request and response on UDP 500, in the clear (proposals, DH key exchange, nonces).
2. `IKE_AUTH` request and response on UDP 4500, encrypted (identities, PSK proof, traffic selectors).
3. ESP packets (IP protocol 50): only the SPI and sequence number are readable. The inner 10.x packets are encrypted.

You may also see an extra encrypted `INFORMATIONAL` pair (`inf2` in tcpdump) after IKE_AUTH. It
comes from MOBIKE, which tells the peer about a gateway's other addresses. Each gateway now has
both an IPv4 and an IPv6 address, so captures made before IPv6 was added do not show it. Generated configs turn MOBIKE off, unless
you use `--mobike on`.

With the `ipsec-lab` profile, IKE_AUTH shows its decrypted payloads (IDs `gw-a`/`gw-b`, AUTH,
traffic selectors) and each ESP packet shows the inner ICMP packet between 10.1.0.1 and 10.2.0.1.

Never commit `.pcap` files. `data/raw/` and `*.pcap` are in `.gitignore`.

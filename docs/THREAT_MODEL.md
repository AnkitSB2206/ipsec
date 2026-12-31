# Threat model of the web app

**Last updated:** 31 December 2026
**Covers:** `web/` and the parser it calls, as it runs now: on the developer's own VM. Normally it runs locally: only that VM can reach it, at `http://127.0.0.1:8100` (D-041). With `web/start-public.sh`, which is optional, it is on the internet through a Cloudflare quick tunnel, until the script is stopped (D-039). Review it again before an always-on deployment.

## What we protect
1. **The computer** that runs the app, and the files on it.
2. **The captures** people upload. They show who talks to whom, and when.
3. **The reports.** They contain addresses and weaknesses of real networks.
4. **The service itself:** it should stay up and give correct results.

## How data flows

```mermaid
flowchart LR
  B[Browser] -- HTTPS --> C[Cloudflare] -- encrypted tunnel --> T[cloudflared on the VM]
  T -- upload --> W[Web app: checks, limits]
  subgraph Sandbox: no network, no files
    P[Parser and rules]
  end
  W -- capture, by pipe --> P
  P -- findings as JSON --> W
  W -- results page and two reports, 15 minutes in memory --> T
```

There are two borders where we trust nothing that comes across: from the browser to the web app, and from the sandbox back to the web app.

## Online from our own VM

A rented server holds only the app. Our VM holds much more, so a break-in here costs more. That is why the app and `cloudflared` run as a separate Linux user, `ipsec-web`, and not as ours.

**What the tunnel exposes:** one thing, the web app on port 8101 of the VM. `cloudflared` makes an outgoing connection to Cloudflare. No port is opened on the VM or the router, other programs on the VM are not reachable, and visitors do not learn our IP address.

**What is at risk if someone breaks out:**
| How far they get | What they reach | What limits it |
|---|---|---|
| Into the parser, with a crafted capture | Only their own upload | The sandbox: no network, no user files, 30 seconds, 1 GB |
| Out of the sandbox, or into the web app or `cloudflared` | What `ipsec-web` can reach: uploads and reports in memory at that moment, files on the VM that every user may read, and the network, including programs that listen only locally | They need a hole in bubblewrap, the Linux kernel or a library. The second wall is the user itself, see below |
| From there to our own files, or the whole VM | SSH and GitHub logins, this repo, all captures and keys in `data/raw/` | They need another hole, in Linux itself. `ipsec-web` cannot open home folders, use Docker or `sudo`, or change its own code. A hole in the Linux kernel could break both walls at once, so install updates |
| From the VM to the home network | Other devices the VM can reach | Not limited by us. It depends on the network settings of VMware |

**The user `ipsec-web`:**
- It has no password, no login, no home folder, and is in no other group.
- Home folders are closed to it twice: by their permissions, and because `systemd` hides them (`ProtectHome`).
- It runs a copy of the app in `/opt/ipsec-web` that belongs to root. The whole system is read-only for it, except its own temporary folder.
- It cannot gain rights through programs like `sudo` (`NoNewPrivileges`).
- App, tunnel and parsers together get at most 2 GB of memory and 256 processes and threads. If memory runs out, Linux stops the biggest process, normally the parser of one upload.
- `web/check-user.sh` checks the main points at each start: user, groups, home folders, Docker, code, rights, memory and sandbox. If one check fails, the tunnel is not started.

`web/start-public.sh` needs `sudo` to switch to this user and to copy the app. The app never gets those rights.

**What limits it overall:**
- **Time.** The tunnel is meant for demos and tests. This is the strongest protection: **stop it with Ctrl+C when it is not in use.** The address then stops working, and the next start gets a new one.
- The address is random, but it is no password. Anyone who gets it can use the app and pass it on.
- The script stops the tunnel if the app ends, and both if the terminal is closed or the script is killed. It refuses to start if another program already uses the port, because the tunnel would put that program online.
- Heavy use can slow the VM down, but not fill its memory: 2 analyses at a time, each with at most 1 GB, and 2 GB for everything.

**What Cloudflare can see:** everything, including uploads and reports, because HTTPS ends at its computers. The start page and the privacy page say so. Do not upload sensitive captures of real networks through the tunnel.

**Before going online:** install system updates, and take a VM snapshot. Safer still, not done: a separate VM only for the app.

## Threats and defences (STRIDE)

STRIDE is a checklist of six kinds of attack. "Tested" means that an automated test in `tests/test_web.py` covers it.

### S: Spoofing (pretending to be someone else)
| Attack | Defence | Status |
|---|---|---|
| Another website makes a visitor's browser send uploads to the app | Requests that the browser marks as coming from another site are refused (`Sec-Fetch-Site`) | Tested |
| A client fakes its address to escape the rate limit | The app ignores `X-Forwarded-For`, except from the proxy named with `--trusted-proxy`. It refuses to trust everyone (`*`) | Tested |
| A website points its own name at the app, to reach it through a visitor's browser (DNS rebinding) | Only known host names are answered: this computer, and names given with `--allowed-host`. For the tunnel that is its exact random name, not every `trycloudflare.com` address | Tested |
| A visitor through the tunnel fakes an address, to escape the rate limit | The app uses the address that Cloudflare sets (`CF-Connecting-IP`), and only if the request comes from this computer and under the name of the tunnel. `X-Forwarded-For` is ignored, because visitors can add to it | Tested |
| Someone uploads a capture they have no right to | Clear notice, and a confirmation that the server checks. We cannot verify the answer | Accepted risk |

### T: Tampering (changing data or behaviour)
| Attack | Defence | Status |
|---|---|---|
| A crafted capture takes over the parser | It runs in a sandbox (bubblewrap): no network, no user files, read-only system, no privileges, a new process for each upload | Tested |
| A capture or file name smuggles HTML or scripts into a report | Everything is escaped by the templates, and the browser is told to run no scripts in reports (Content-Security-Policy). Only the start page runs a script, our own `web/upload.js`. It shows server messages and file names as plain text | Tested |
| A taken-over parser sends back harmful output | Only JSON of at most 256 kB is accepted, and it is escaped like any other text. It could still contain false findings, but only for that one upload | Partly tested |
| Someone changes a library we depend on | Every library has a fixed version and checksum, so a changed file is not installed. GitHub checks them every week for known holes | Checked by pip and `audit.yml` |

### R: Repudiation (denying what was done)
| Attack | Defence | Status |
|---|---|---|
| Someone abuses the app and leaves no trace | The log has the time, size and duration of each analysis, and each refusal. It leaves out addresses, file names and results on purpose, to protect visitors | Accepted risk |

### I: Information disclosure (leaking data)
| Attack | Defence | Status |
|---|---|---|
| Uploaded captures are stolen from the server | They are never written to disk, and are dropped from memory after the analysis | Tested |
| Someone opens another person's report | Report addresses contain 192 random bits, are never logged or passed to other sites, and work for 15 minutes. Anyone who gets the address can read the report | Tested |
| A crafted capture reads files on the server | The sandbox sees only system libraries, Python and the parser. No home folder, no `.env`, no environment variables | Tested |
| Error messages reveal internals | Only our own fixed messages are shown | Tested |
| Someone on the network reads the traffic | The tunnel gives HTTPS up to Cloudflare, and is encrypted from there to the VM. The app tells browsers to use only HTTPS (HSTS). Cloudflare itself can read the traffic | HSTS tested, Cloudflare is an accepted risk |

### D: Denial of service (making it unusable)
| Attack | Defence | Status |
|---|---|---|
| Huge upload | Refused above 20 MB, before it is processed. The rest of the upload is thrown away as it arrives | Tested |
| A capture that takes forever, or eats all memory | 30 seconds, 1 GB of memory, 2 analyses at a time | Time limit tested |
| A small file that unpacks to a huge one (Scapy reads gzip) | Only files that start like a pcap or pcapng are accepted | Tested |
| A capture with thousands of fake tunnels, which makes a giant report | Output limit of 256 kB. Without it, a 2 MB file gave 50 MB of findings | Tested |
| Many requests | For each client and minute: 10 analyses and 120 requests. At most 32 connections. IPv6 clients are counted by /64 network | Tested |
| Many clients at once, or many very slow connections | Uploads must finish in 60 seconds, with at most 8 at a time and 2 for each client. The tunnel passes on at most 200 requests at a time. This is no protection against a large attack: then stop the tunnel | Limits tested |

### E: Elevation of privilege (gaining more rights)
| Attack | Defence | Status |
|---|---|---|
| Break out of the sandbox | It has no privileges and cannot create new sandboxes. A bug in the Linux kernel could still allow it, so keep the system updated | Remaining risk |
| The sandbox is missing or broken, and nobody notices | The app tests it when it starts, and does not run without it | Tested |
| The app itself has too many rights | It refuses to run as root. Online it runs as the user `ipsec-web`, without rights | Root and wrong user tested, the rest checked at each start |

## Before an always-on launch

The quick tunnel is for short use, and Cloudflare offers it only for testing. This list is for a permanent host.

Done in the app:
- [x] Fixed versions and checksums of all libraries, and a weekly check for known holes
- [x] Only known host names are answered
- [x] The real client address can come from our own proxy, and from nobody else
- [x] It refuses to run as root
- [x] One server process, even if the host asks for more: rate limits and reports are kept in its memory
- [x] A privacy page, with the GitHub issues page as contact for now

Left, because it depends on that host:
- [ ] Check that bubblewrap works there. Many hosts do not allow it. Do this first
- [ ] HTTPS, through a reverse proxy that also limits slow connections and large bodies
- [ ] Set `--allowed-host` and `--trusted-proxy`, and check that two visitors get separate rate limits
- [ ] Run as its own user without rights, with a memory limit for the whole service, as on our VM
- [ ] A private contact for reports of abuse and security holes. GitHub issues are public
- [ ] Add the host's own records of visitors to the privacy page

## What we do not defend against
- A person who controls the server, or the visitor's computer.
- Wrong conclusions from a capture that was faked on purpose. The report describes the file, not the network.

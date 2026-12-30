# Threat model of the web app

**Last updated:** 30 December 2026
**Covers:** `web/` and the parser it calls, as it runs now: on one computer, reachable only from that computer. It is prepared for a server, but not online. Review it again when the host is chosen.

## What we protect
1. **The computer** that runs the app, and the files on it.
2. **The captures** people upload. They show who talks to whom, and when.
3. **The reports.** They contain addresses and weaknesses of real networks.
4. **The service itself:** it should stay up and give correct results.

## How data flows

```mermaid
flowchart LR
  B[Browser] -- upload --> W[Web app: checks, limits]
  subgraph Sandbox: no network, no files
    P[Parser and rules]
  end
  W -- capture, by pipe --> P
  P -- findings as JSON --> W
  W -- two reports, 15 minutes in memory --> B
```

There are two borders where we trust nothing that comes across: from the browser to the web app, and from the sandbox back to the web app.

## Threats and defences (STRIDE)

STRIDE is a checklist of six kinds of attack. "Tested" means that an automated test in `tests/test_web.py` covers it.

### S: Spoofing (pretending to be someone else)
| Attack | Defence | Status |
|---|---|---|
| Another website makes a visitor's browser send uploads to the app | Requests that the browser marks as coming from another site are refused (`Sec-Fetch-Site`) | Tested |
| A client fakes its address to escape the rate limit | The app ignores `X-Forwarded-For`, except from the proxy named with `--trusted-proxy`. It refuses to trust everyone (`*`) | Tested |
| A website points its own name at the app, to reach it through a visitor's browser (DNS rebinding) | Only known host names are answered: this computer, and names given with `--allowed-host` | Tested |
| Someone uploads a capture they have no right to | Clear notice, and a confirmation that the server checks. We cannot verify the answer | Accepted risk |

### T: Tampering (changing data or behaviour)
| Attack | Defence | Status |
|---|---|---|
| A crafted capture takes over the parser | It runs in a sandbox (bubblewrap): no network, no user files, read-only system, no privileges, a new process for each upload | Tested |
| A capture or file name smuggles HTML or scripts into a report | Everything is escaped by the templates, and the browser is told to run no scripts at all (Content-Security-Policy) | Tested |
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
| Someone on the network reads the traffic | Not possible while the app is local. Online it needs HTTPS. The app then tells browsers to use only HTTPS (HSTS) | HSTS tested, HTTPS **before launch** |

### D: Denial of service (making it unusable)
| Attack | Defence | Status |
|---|---|---|
| Huge upload | Refused above 20 MB, before it is processed. The rest of the upload is thrown away as it arrives | Tested |
| A capture that takes forever, or eats all memory | 30 seconds, 1 GB of memory, 2 analyses at a time | Time limit tested |
| A small file that unpacks to a huge one (Scapy reads gzip) | Only files that start like a pcap or pcapng are accepted | Tested |
| A capture with thousands of fake tunnels, which makes a giant report | Output limit of 256 kB. Without it, a 2 MB file gave 50 MB of findings | Tested |
| Many requests | For each client and minute: 10 analyses and 120 requests. At most 32 connections. IPv6 clients are counted by /64 network | Tested |
| Many clients at once, or many very slow connections | Uploads must finish in 60 seconds, with at most 8 at a time and 2 for each client. This is no protection against a large attack | Limits tested, proxy **before launch** |

### E: Elevation of privilege (gaining more rights)
| Attack | Defence | Status |
|---|---|---|
| Break out of the sandbox | It has no privileges and cannot create new sandboxes. A bug in the Linux kernel could still allow it, so keep the system updated | Remaining risk |
| The sandbox is missing or broken, and nobody notices | The app tests it when it starts, and does not run without it | Tested |
| The app itself has too many rights | It refuses to run as root | Tested. Own user **before launch** |

## Before the public launch
Done in the app:
- [x] Fixed versions and checksums of all libraries, and a weekly check for known holes
- [x] Only known host names are answered
- [x] The real client address can come from our own proxy, and from nobody else
- [x] It refuses to run as root
- [x] One server process, even if the host asks for more: rate limits and reports are kept in its memory
- [x] A privacy page, with the GitHub issues page as contact for now

Left, because it depends on the host:
- [ ] Check that bubblewrap works there. Many hosts do not allow it. Do this first
- [ ] HTTPS, through a reverse proxy that also limits slow connections and large bodies
- [ ] Set `--allowed-host` and `--trusted-proxy`, and check that two visitors get separate rate limits
- [ ] Run as its own user without rights, with a memory limit for the whole service
- [ ] A private contact for reports of abuse and security holes. GitHub issues are public
- [ ] Add the host's own records of visitors to the privacy page

## What we do not defend against
- A person who controls the server, or the visitor's computer.
- Wrong conclusions from a capture that was faked on purpose. The report describes the file, not the network.

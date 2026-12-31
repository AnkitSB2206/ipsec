# TASKS

**Last updated:** 31 December 2026
**Plan:** see [PROJECT_PLAN.md](PROJECT_PLAN.md) v0.5 (12 weeks: 10 build + 2 buffer, starting 28 Dec 2026)
**How to use:** plan the week on Monday, tick items as you finish them, demo to yourself on Friday, then update this file, `PROJECT_PLAN.md` and `DECISIONS.md`. Keep only the current week in detail.

**Definition of done (every task)**
- [ ] Works when run from a clean checkout
- [ ] Tests pass (or a test was added where it makes sense)
- [ ] You can explain how it works in your own words
- [ ] Docs updated (README, this file, glossary if a new term appeared)
- [ ] Committed with a clear message

---

## Current week: Week 1 (28 Dec to 3 Jan): foundations and setup

**Goal:** you can show an IKE handshake and ESP packets in Wireshark and explain each part.

### Done
- [x] Planning documents written (project plan, tasks, decisions, glossary, README).
- [x] Ubuntu VM running on VMware
- [x] Docker, Git, Python, `tcpdump` and Wireshark installed
- [x] GitHub account, Git identity configured, SSH key added
- [x] Repo made public, with an MIT licence
- [x] `main` protected by a GitHub ruleset: every change needs a pull request
- [x] Claude Code set up: rules in `CLAUDE.md`, permissions in `.claude/settings.json`

### To do
- [x] **Environment check:**
  - [x] Verify the tools: `docker run --rm hello-world` works without `sudo`, plus `git`, `python3` and `tcpdump` versions
  - [x] VMware snapshots taken (clean install, tools installed)
- [x] **Git setup (finish):**
  - [x] New repository created on GitHub and cloned into the VM (private at first, now public)
  - [x] `.gitignore` added (virtual environments, caches, large captures)
  - [x] Add `README.md` and the `docs/` folder (plan, tasks, decisions, glossary) and make the first commit
  - [x] Small smoke test (for example one passing `pytest`) pushed to confirm the whole chain works
- [ ] Learn the basics, using the glossary as your notes:
  - [ ] Packets, IP addresses, TCP vs UDP, ports
  - [ ] Encryption basics: symmetric vs asymmetric, keys, hashing, why a key exchange exists
  - [ ] IPsec core: IKE vs ESP, tunnel vs transport, SA, PFS, lifetime, replay protection
  - [ ] Rewrite five glossary terms in your own words
- [x] **First lab:** two strongSwan containers, one IPsec tunnel, and a successful `ping` through it
- [ ] Capture the tunnel traffic with `tcpdump` and open it in Wireshark. Find the IKE_SA_INIT exchange, the encrypted IKE_AUTH, and the ESP packets.
- [ ] Write down, in your own words, what you can and cannot read in the capture
- [ ] Work through the **Verify early** checklist (section 8 of the plan):
  - [x] IPsec works between two containers in the VM (fallback: two VMs)
  - [x] Scapy parses IKE_SA_INIT well enough (fallback: `tshark`/pyshark)
  - [ ] Which IKEv1 modes current strongSwan supports
  - [ ] A PDF library works here (fallback: browser print-to-PDF)
  - [x] How to export IKE and ESP keys from strongSwan for lab-only decryption
- [ ] CI skeleton: a lint step and a placeholder test that runs on every push
- [ ] Take a VM snapshot once the lab works (for example `lab-v1-working`)

### Blocked or questions
- (none yet)

---

## Backlog (rough, in order)

### Week 2 (4 to 10 Jan): testbed v1
- [x] Config generator for strongSwan variants (mode, cipher, DH group, PFS): `testbed/generate_config.py`
- [x] Traffic scripts: ping and web first (in `testbed/capture.py`)
- [x] One command that captures a labelled pcap for a chosen configuration: `testbed/capture.py`

### Week 3 (11 to 17 Jan): first dataset runs and parser start
- [x] Start using branches and pull requests (done early, in week 1; now required on `main`)
- [ ] Try CodeRabbit (PR reviews are possible now that the repo is public)
- [x] 10 or more labelled configurations captured (first batch of 16, made with `testbed/run_matrix.py`)
- [x] Start the parser: print the IKE-level fields of a capture (`analyzer/parser.py`)

### Week 4 (18 to 24 Jan): parser and rules
- [ ] Finish the IKEv2 and ESP parser (findings JSON)
- [x] Rules engine with about 8 to 12 rules, each with a unit test (`analyzer/rules.py`, 15 rules)
- [ ] Write `DATA_AND_ML_PLAN.md` before any training

### Week 5 (25 to 31 Jan): MVP
- [x] Reports (executive and technical): `analyzer/report.py`, samples in `docs/samples/`
- [x] Web upload and results page, running locally: `web/app.py`. Threats and defences: `docs/THREAT_MODEL.md`
  - [x] New design: start page with drop zone, results page with score, findings and timeline (D-042). Space is left for the config file upload
  - [x] Follow-ups: careful claims and score words (D-043), download and print button, page on how to record a capture. The reports show the score word too (D-044)
- [ ] Public access with built-in sample captures, interim: Cloudflare quick tunnel from the VM, `web/start-public.sh` (D-039). Built, but optional: the app runs locally for now (D-041)
  - [x] Samples in the repo (D-037), libraries pinned (D-038), app ready for a proxy
  - [x] Tunnel script, separate user `ipsec-web`, security checks passed
  - [ ] **Open:** check that uploads through the tunnel no longer get stuck (`--protocol http2` is set, not tried through a real tunnel yet)
  - [ ] **Open:** phone test on mobile data: both samples and both uploads, and separate rate limits for phone and VM

### Later
- [ ] Always-on public deployment (Fly.io is the leading candidate, pending a payment card). First test bubblewrap there, then finish the list in `docs/THREAT_MODEL.md`.
- [ ] One capture of more than 8 hours, for example overnight, to test the `esp-long-key-use` rule on real traffic. `capture.py` first needs an option to set the duration.

See section 8 of the plan for weeks 6 to 12.

---

## Done log

- 30 Nov to 6 Dec 2026: PROJECT_PLAN.md v0.1 and v0.2 written; GLOSSARY.md, TASKS.md, DECISIONS.md and README.md created (not yet in a repo)
- 6 Dec 2026: Ubuntu VM and tools installed; Git identity and SSH key set up
- 20 Dec 2026: schedule re-baselined to start 21 Dec (plan v0.3)
- 27 Dec 2026: schedule re-baselined to start 28 Dec (plan v0.4)
- 30 Dec 2026: repo public, `main` protected, MIT licence added, Claude Code replaces the OpenCode plan (D-021 to D-024)

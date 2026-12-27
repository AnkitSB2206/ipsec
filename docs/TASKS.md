# TASKS

**Last updated:** 27 December 2026
**Plan:** see [PROJECT_PLAN.md](PROJECT_PLAN.md) v0.4 (12 weeks: 10 build + 2 buffer, starting 28 Dec 2026)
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
- [x] Planning documents written (project plan, tasks, decisions, glossary, README). They are not in a repo yet.
- [x] Ubuntu VM running on VMware
- [x] Docker, Git, Python, `tcpdump` and Wireshark installed
- [x] GitHub account, Git identity configured, SSH key added

### To do
- [ ] **Environment check:**
  - [ ] Verify the tools: `docker run --rm hello-world` works without `sudo`, plus `git`, `python3` and `tcpdump` versions
  - [ ] VMware snapshots taken (clean install, tools installed)
- [ ] **Git setup (finish):**
  - [ ] New private repository created on GitHub and cloned into the VM
  - [ ] `.gitignore` added (virtual environments, caches, large captures)
  - [ ] Add `README.md` and the `docs/` folder (plan, tasks, decisions, glossary) and make the first commit
  - [ ] Small smoke test (for example one passing `pytest`) pushed to confirm the whole chain works
- [ ] Learn the basics, using the glossary as your notes:
  - [ ] Packets, IP addresses, TCP vs UDP, ports
  - [ ] Encryption basics: symmetric vs asymmetric, keys, hashing, why a key exchange exists
  - [ ] IPsec core: IKE vs ESP, tunnel vs transport, SA, PFS, lifetime, replay protection
  - [ ] Rewrite five glossary terms in your own words
- [ ] **First lab:** two strongSwan containers, one IPsec tunnel, and a successful `ping` through it
- [ ] Capture the tunnel traffic with `tcpdump` and open it in Wireshark. Find the IKE_SA_INIT exchange, the encrypted IKE_AUTH, and the ESP packets.
- [ ] Write down, in your own words, what you can and cannot read in the capture
- [ ] Work through the **Verify early** checklist (section 8 of the plan):
  - [ ] IPsec works between two containers in the VM (fallback: two VMs)
  - [ ] Scapy parses IKE_SA_INIT well enough (fallback: `tshark`/pyshark)
  - [ ] Which IKEv1 modes current strongSwan supports
  - [ ] A PDF library works here (fallback: browser print-to-PDF)
  - [ ] How to export IKE and ESP keys from strongSwan for lab-only decryption
- [ ] CI skeleton: a lint step and a placeholder test that runs on every push
- [ ] Take a VM snapshot once the lab works (for example `lab-v1-working`)

### Blocked or questions
- (none yet)

---

## Backlog (rough, in order)

### Week 2 (4 to 10 Jan): testbed v1
- [ ] Install OpenCode, add the free-model API keys (as environment variables), turn on approval mode, write `AGENTS.md`, and run the short model bake-off (see `DECISIONS.md`)
- [ ] Config generator for strongSwan variants (mode, cipher, DH group, PFS)
- [ ] Traffic scripts: ping and web first
- [ ] One command that captures a labelled pcap for a chosen configuration

### Week 3 (11 to 17 Jan): first dataset runs and parser start
- [ ] Start using branches and pull requests; try CodeRabbit (CLI, or PR reviews if the repo is public)
- [ ] 10 or more labelled configurations captured
- [ ] Start the parser: print the IKE-level fields of a capture

### Week 4 (18 to 24 Jan): parser and rules
- [ ] Finish the IKEv2 and ESP parser (findings JSON)
- [ ] Rules engine with about 8 to 12 rules, each with a unit test
- [ ] Write `DATA_AND_ML_PLAN.md` before any training

### Week 5 (25 to 31 Jan): MVP
- [ ] Reports (executive and technical)
- [ ] Web upload and results page
- [ ] Public deployment with built-in sample captures

### Later
See section 8 of the plan for weeks 6 to 12.

---

## Done log

- 30 Nov to 6 Dec 2026: PROJECT_PLAN.md v0.1 and v0.2 written; GLOSSARY.md, TASKS.md, DECISIONS.md and README.md created (not yet in a repo)
- 6 Dec 2026: Ubuntu VM and tools installed; Git identity and SSH key set up
- 20 Dec 2026: schedule re-baselined to start 21 Dec (plan v0.3)
- 27 Dec 2026: schedule re-baselined to start 28 Dec (plan v0.4)

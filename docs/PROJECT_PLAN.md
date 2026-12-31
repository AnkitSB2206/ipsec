# PROJECT_PLAN: IPsec VPN Analyzer and Security Assessment Platform

**Last updated:** 31 December 2026
**Status:** Draft v0.13 (score words in the reports; see Changelog at the end)
**Owner:** (your name)
**How to use this file:** This is the master reference. Check it before starting any task. If a decision changes, edit this file and update the date above. Sections 5, 6 and 7 are deliberately short and will move to their own files later (see section 12).

**Legend used below**
- **[Estimate]** a number or date I guessed. Revise it once you have real measurements.
- **[Unverified]** something I believe is true but has not been checked in your lab yet.
- **Effort:** S = up to 1 day, M = 2 to 4 days, L = about a week or more (beginner pace).

---

## 1. Overview

### The problem
Companies use **IPsec** to build secure tunnels between offices, remote workers and cloud networks. IPsec has many settings (encryption type, key exchange method, key lifetime, and more). A badly configured IPsec VPN still works, so nobody notices that it is weak. Checking one today needs an expert reading packets by hand in a tool like Wireshark.

### Target users
| User | Why they care |
|---|---|
| **Primary:** IT admins at small and mid-size companies, managed service providers | Have IPsec VPNs, no network-security expert |
| **Secondary:** security auditors and pentesters (on systems they are authorised to test) | Need fast, evidence-backed findings |
| **Secondary:** students and learners | Want to see what a VPN really looks like on the wire |
| **Later:** home and small-office router users | Check a basic setup (not a v1.0 focus) |
| **Demo audience:** judges, professors, interviewers | Need to understand it in minutes |

### The solution in plain language
Upload a recording of a VPN's traffic (a **pcap** file), and the tool tells you what the VPN is using, how strong that is, what an eavesdropper can still learn, and what to fix. Every finding links to its evidence, and the report separates **verified facts** (read straight from the packets) from **AI guesses** (with a confidence value).

**One-line pitch:** *The SSL Labs for IPsec: upload, understand, fix.*

### How this differs from existing tools
| Existing tools | This product |
|---|---|
| Command-line scanners (ike-scan, iker) or paid enterprise auditors | Free, public, easy web app |
| Look at one input at a time | Cross-checks config, handshake and encrypted traffic |
| "Weak cipher found" | Hardened config with a plain-language explanation |
| Say whether the crypto is strong | Also say what an observer can still learn from encrypted traffic |
| Datasets that answer "is this a VPN?" | A labelled dataset where every capture has its true IPsec settings |

*This comes from a quick survey, not a full market scan. **[Unverified]** Re-check for new tools before launch.*

### Terms you will see (simple definitions)
| Term | Meaning |
|---|---|
| **VPN** | A private, secure connection over the public internet |
| **IPsec** | One specific VPN technology, a suite of standard rules, used mostly by organisations |
| **IKE** | The handshake at the start where both sides agree on algorithms and keys (mostly readable by an observer) |
| **ESP** | The encrypted data packets that carry the real traffic |
| **Tunnel / transport mode** | Whole original packet inside the box / only the contents inside the box |
| **DH group** | The method used to agree on a secret key while someone is listening |
| **PFS** | Perfect Forward Secrecy: a fresh key each time, so one stolen key cannot unlock old traffic |
| **SA** | Security Association: the agreement of "these algorithms, these keys, this long" |
| **pcap** | A file containing recorded network packets |

---

## 2. Scope

### In scope for the full project (v1.0)
- A lab that builds real IPsec VPNs with different settings and records their traffic
- A parser that reads IKE and ESP packets and extracts the negotiated settings
- A rules engine that scores a deployment against published standards
- A config analyzer for strongSwan configs (static check, no traffic needed)
- An ML engine that infers what the handshake cannot show (mode, cipher family, traffic type) with confidence scores
- Executive and technical reports, risk score, threat matrix, AI confidence score
- A public web app with an interactive dashboard
- A labelled dataset, documentation, and a demo video

### Out of scope for v1.0 (possible later)
- WireGuard and OpenVPN analysis
- Vendor config parsers beyond strongSwan (Cisco, FortiGate and others)
- User accounts, billing, multi-user teams
- A gateway-installed sensor or continuous monitoring
- Analysis that runs entirely in the browser

**Also out of scope, by design (safety and honesty):**
- Breaking or decrypting other people's VPN traffic. We analyse what is visible, or what the user supplies keys for.
- Attack or exploit tools, and scanning gateways the user does not own.
- Claiming a compliance certification. The report is an aid, not an audit.
- Mobile apps, user accounts and payments.

### MVP versus later
| Stage | When | What it contains |
|---|---|---|
| **MVP** | End of week 5 | Lab + IKE-level parser + rules + score + report + public web upload, **no ML** |
| **v1.0** | End of week 10 | MVP + config analysis + ML classifiers + confidence + threat matrix + polished reports + one standout extra |
| **Later** | After week 12 | Everything in the out-of-scope list, plus any nice-to-have features left over |

### The MVP in detail
**Goal:** a stranger can open the public URL, upload an IPsec capture, and get a correct, evidence-backed security report in under 30 seconds. **[Estimate]**

**Inputs**
- One `.pcap` or `.pcapng` file, size limit proposed at 20 MB **[Estimate]**
- IKEv2 over IPv4, with the readable first IKE exchange (IKE_SA_INIT) included in the capture
- One-click sample captures for people without a file

**What the MVP does**
1. Validates the file (size, type) and parses it in an isolated process
2. Extracts **only IKE-level facts** from the readable first exchange (IKE_SA_INIT): IKE version, proposed and selected IKE encryption, integrity and PRF algorithms, DH group, vendor hints, NAT traversal. These describe the IKE channel itself, not the data tunnel.
3. Reads ESP packet headers: SPIs, sequence numbers, packet sizes and timing, and rekey timing (a new SPI appearing)
4. Runs about 8 to 12 rules **[Estimate]** on what is visible, for example: IKEv1 in use, weak DH group (1, 2, 5), DES or 3DES at IKE level, MD5 or SHA-1 for IKE integrity or PRF, missing PFS where it is determinable, very long observed rekey interval
5. Computes a score out of 100 (start at 100, subtract weighted penalties; weights written down in `DECISIONS.md`)
6. Marks as **"Not determinable from this capture"** what an encrypted exchange hides, instead of guessing: authentication method, ESP cipher, tunnel vs transport mode, and child-SA lifetime. PFS usually belongs here too: it is only sometimes inferable (see section 3). In IKEv2 these live in the encrypted exchanges. They come later from the config (F14), from ML inference (F10), or from lab-only decryption with keys. **[Unverified]** how to export keys from strongSwan for the last option.

**Outputs**
- Security score and per-category grades
- List of findings, each with severity, plain-language explanation, standard reference, and **evidence** (packet numbers and the raw field value)
- A downloadable report (HTML at minimum; PDF if time allows) with an executive summary and a technical section
- A JSON file with the same findings (this is also the contract between components)

**MVP "done" checklist**
- [ ] At least 10 different lab configurations captured and labelled
- [ ] Parser output matches the true IKE-level settings (known from the lab config) on every MVP test capture
- [ ] Every rule has a unit test using a good and a bad example
- [ ] Every finding shows its evidence
- [ ] Public URL works for a person who is not you
- [x] Uploaded files are never stored. The reports are deleted after 15 minutes (D-035)
- [ ] README explains how to run it locally in under 10 minutes
- [ ] A backup demo video exists

---

## 3. Core working

### Input, process, output, next
| Stage | What happens |
|---|---|
| **Input** | A pcap (MVP). Later: a pasted config, and a probe of a gateway the user owns (with ownership verification). |
| **Process** | Parse the handshake for **facts**. Extract traffic features and run ML for **inferences**. Cross-check sources against each other. Apply rules and score. Attach evidence. |
| **Output** | Score, risk list, threat matrix, AI confidence, executive and technical reports, hardened config suggestion (later). |
| **What happens next** | The admin applies the fixes, uploads a new capture, and the score should rise. Later: history shows score changes over time. |
| **Conclusion** | A task that needed an expert becomes a few minutes of work for anyone, and each conclusion can be checked rather than trusted. |

### Flow diagram
```mermaid
flowchart LR
  A[Input: pcap / config / gateway probe] --> B[Parser: IKE + ESP, config reader]
  B --> C[Verified facts]
  B --> D[Traffic features]
  D --> E[ML: inferred mode, cipher family, traffic type]
  E --> F[Inferred findings + confidence]
  C --> G[Cross-check sources]
  F --> G
  G --> H[Rules engine + score vs standards]
  H --> I[Outputs: score, evidence, threat matrix, reports, fix]
```

### What can and cannot be seen in a capture
In IKEv2, only the first exchange (**IKE_SA_INIT**) is readable. The exchange that sets up the data tunnel (**IKE_AUTH**) and later rekeys (**CREATE_CHILD_SA**) are **encrypted**. In IKEv1, the second phase is encrypted in the same way. So a plain capture cannot show everything.

| Item | Visible without keys? | How we get it |
|---|---|---|
| IKE version, IKE-level cipher, integrity, PRF, DH group, vendor hints, NAT traversal | **Yes** | Parser: **Verified** |
| ESP SPIs, sequence numbers, packet sizes, timing | **Yes** | Parser: **Verified** |
| Rekey timing (a new SPI appears) | **Yes** | Parser: **Verified** estimate of lifetime |
| Authentication method | **No** (inside encrypted IKE_AUTH) | **Config-stated** (F14), or lab-only decryption with keys |
| ESP cipher, tunnel vs transport mode, child-SA lifetime | **No** | **Config-stated** (F14), **Inferred** by ML (F10), or lab-only decryption with keys |
| PFS | **Sometimes, indirectly.** Without a rekey in the capture, PFS on and off look the same, because the first child keys always come from the initial handshake (IKE_AUTH). | **Inferred** by comparing the sizes of child rekey messages with the size expected from the IKE handshake. **Not determinable** if they do not fit, or without a rekey (D-025, D-033). Otherwise **Config-stated** (F14), or lab-only decryption with keys. |

**PFS:** tested in the lab. It is sometimes inferable from child rekey sizes, but not always: for example not if PFS uses another DH group than IKE (D-033). Tested with strongSwan only. **[Unverified]** How well the ESP cipher can be inferred from packet sizes and rekey patterns. Treat it as a research question to test in week 7. This makes the ML and config parts more valuable, but every claim must carry an evidence label.

### Evidence labels
- **Verified:** read directly from the packets. Not a guess.
- **Config-stated:** read from a config the user supplied. It shows what is configured, not proof of what is running.
- **Inferred:** concluded from indirect evidence, by ML or by a measured pattern such as rekey sizes, always shown with a confidence value.
- **Not determinable:** the capture and config do not contain enough to say.

### Three-way consistency check (after the MVP)
Compare **config**, **handshake** and **data-plane traffic** pairwise. A disagreement is itself a finding. Example: the config offers a strong IKE proposal, but the capture shows a weaker one was negotiated, or the config says tunnel mode while the traffic pattern looks like transport mode. The inputs must belong to the same tunnel, so the user confirms this and the tool matches on peer addresses and SPIs where possible.

---

## 4. Features

**MVP?** marks features included in the MVP.

### Must-have (needed for v1.0 and the original problem statement)
| ID | Feature | Effort | MVP? |
|---|---|---|---|
| F1 | Testbed: config generator for strongSwan variants (mode, cipher, DH group, PFS) | M | Yes |
| F2 | Traffic generators and automated capture (ICMP, web, file transfer first) | M | Yes |
| F3 | Dataset manifest with ground-truth labels per capture | S | Yes |
| F4 | IKEv2 and ESP parser outputting JSON | L | Yes |
| F5 | Rules engine and score | M | Yes |
| F6 | Evidence links on every finding | M | Yes |
| F7 | Executive and technical reports | M | Yes (basic) |
| F8 | Web upload and results dashboard | M | Yes |
| F9 | Public deployment with sample captures. For now the app runs locally only (D-041). A quick tunnel from the VM is built, but not fully tested (D-039). Always-on: future work, section 14 | M | Yes |
| F14 | Config analysis for strongSwan (static check, no traffic needed). Gives config-stated ESP cipher, PFS and lifetime. Scheduled after the MVP and before the ML work. | M | No |
| F10 | ML classifiers: tunnel vs transport, cipher family, traffic type | L | No |
| F11 | AI confidence score on every inference | S | No |
| F12 | Threat matrix (likelihood times impact from the findings) | S | No |
| F13 | Dataset documentation and release | S | No |

### Should-have (strong value, include if on schedule)
| ID | Feature | Effort |
|---|---|---|
| F15 | Fix generator: hardened strongSwan config with explanations | M |
| F16 | Post-quantum readiness check (detect hybrid key exchange in proposals, RFC 9370) | S to M |
| F17 | IKEv1 parsing | M |
| F18 | IPv6 captures | S |
| F19 | Explainable AI: feature importance first, SHAP later (why the model decided this) | S |
| F20 | Three-way consistency check | M |

### Nice-to-have (flagship extras)
| ID | Feature | Effort |
|---|---|---|
| F21 | **Metadata leakage simulator** (apply padding or dummy traffic, watch classifier accuracy drop). Most novel, so first pick if time allows. | M to L |
| F22 | Live Lab: one-click ephemeral two-gateway lab (needs a VPS and abuse protection) | L |
| F23 | Live gateway probe with ownership verification | M |
| F24 | Verified fixes (test the proposed config in a throwaway lab) | L |
| F25 | Scan history and accounts | M |
| F26 | REST API and CI action for config linting | M |
| F27 | Other vendors' configs, other VPN types | L |

**Cut order if behind schedule (drop from the top):** F27, F25, F26, F24, F23, F22, F21, F19, F20, F18, F17, F16, F15. F1 to F14 are protected.

**Never cut:** evidence links (F6), the evaluation (section 7), and deployment (F9). Even when far behind, these stay.

---

## 5. Architecture (short)

### Components
1. **Testbed:** two strongSwan gateways in Docker, a config generator, traffic scripts, `tcpdump` capture. Produces labelled pcaps. Used offline to build the dataset and for the demo.
2. **Parser:** reads pcaps, outputs facts as JSON. No ML, no scoring.
3. **Feature extractor and ML engine:** turns flows into features, outputs inferences with confidence.
4. **Config analyzer (v1.0, F14):** reads a strongSwan config and outputs config-stated facts.
5. **Rules and scoring engine:** takes facts, config-stated facts and inferences, applies rules, produces score and findings with evidence.
6. **Report generator:** turns findings JSON into HTML and PDF.
7. **API (FastAPI):** accepts uploads, runs the pipeline, returns results.
8. **Dashboard:** displays results and reports.
9. **Storage:** SQLite at first, uploads auto-deleted.

### Diagram
```mermaid
flowchart TB
  subgraph Offline
    T[Testbed: strongSwan + traffic + tcpdump] --> DS[Labelled dataset]
    DS --> M[Trained models]
  end
  subgraph Online
    U[User] --> UI[Dashboard]
    UI --> API[FastAPI]
    API --> P[Sandboxed parser]
    API --> CFG[Config analyzer]
    P --> FE[Feature extractor]
    FE --> ML[ML engine]
    P --> R[Rules + score]
    ML --> R
    CFG --> R
    R --> REP[Report generator]
    REP --> UI
  end
  M --> ML
```

### Design rules
- **One findings JSON format** connects every component. Agree on it early and version it. Each finding has these fields:
  - `id`: a stable identifier for the rule or check
  - `severity`: for example info, low, medium, high, critical
  - `title`: a short plain-language name
  - `source`: the evidence label (verified, config-stated, inferred, not determinable)
  - `evidence`: packet numbers and raw field values, or config lines
  - `standard_reference`: the NIST or RFC section the rule comes from
  - `confidence`: 1.0 for verified and config-stated, a calibrated probability for inferred
  - `recommendation`: what to change, in plain language
- **Parser, ML and rules are separate modules,** so each can be tested alone and another VPN type can plug in later.
- **Parse uploads in a sandbox:** a separate process or container, no network, size and time limits. Untrusted pcaps are an attack surface.

---

## 6. Tech stack (short)

| Area | Choice | Why |
|---|---|---|
| OS | Ubuntu VM | IPsec needs Linux kernel features |
| VPN software | strongSwan in Docker Compose | Open source, widely used, easy to vary settings |
| Traffic generation | `ping`, `iperf3`, `curl`; later `swaks` (email), SIPp (VoIP), `ffmpeg` (video) | Free, scriptable |
| Capture | `tcpdump`, Wireshark for inspection | Standard tools |
| Parsing | Scapy (Python), GPL-2.0-only, kept behind `analyzer/packets.py` (D-028) | Easy to script IKE and ESP. `tshark` is a cross-check, not the core. |
| ML | scikit-learn first, XGBoost optional | Small data, runs on CPU. The 8 GB GPU is not needed for v1.0. |
| Explainability | Feature importance first, SHAP later | Shows why a prediction was made |
| Backend | FastAPI | Simple, fast, good docs |
| Web pages | FastAPI with Jinja2 templates, plain HTML and CSS, light and dark. No JavaScript except on the start page, for the drop zone and the upload progress (D-034, D-040, D-042) | Serves our HTML reports as they are, with full control over limits |
| Reports | Jinja2 templates to HTML, PDF via a library **[Unverified: pick and test one]** | Templates keep wording consistent |
| Storage | SQLite, then Postgres if needed | Zero setup at first |
| Tests | pytest | Standard |
| Code quality | ruff (lint and format) | Fast, one tool |
| Version control and CI | Git, GitHub, GitHub Actions | Free for typical use **[verify current limits]** |
| Repository | Public on GitHub since 30 December 2026 (D-021) | The project is meant to be open source |
| Code licence | MIT (D-023). The dataset licence is still open, see section 11. | Short, widely understood and permissive |
| AI coding tool | Claude Code with a Claude Pro subscription (D-024) | One tool with project rules (`CLAUDE.md`) and permissions |
| Hosting | For now local only, at `http://127.0.0.1:8100` (D-041). Optional: a Cloudflare quick tunnel from the local VM, online only while the VM runs (D-039). Always-on hosting is future work (section 14). A small VPS only when you build the Live Lab or probe. | Spend nothing until needed |

**Free tools only, with one exception:** the project uses free tools (D-010), except for the Claude Pro subscription, which is paid (D-024).

*D-numbers refer to entries in [DECISIONS.md](DECISIONS.md).*

**Standards the rules map to:** NIST SP 800-77 Rev. 1 (IPsec guide), NIST SP 800-131A (approved algorithms), RFC 8247 (IKEv2 algorithm guidance), RFC 7296 (IKEv2), RFC 4303 (ESP), RFC 9370 (multiple key exchanges in IKEv2). Each rule cites its source.

---

## 7. Data and ML plan (short)

### Decide these before training
Metrics, split method and target numbers are fixed first and written in `DECISIONS.md`. The test set is used once at the end.

### Dataset
- **Factors varied:** mode (tunnel/transport), encryption (AES-128/256), AES-GCM vs AES-CBC plus HMAC, DH group, PFS on/off, IKE version, IPv4/IPv6, lifetime.
- **Traffic types:** ICMP, web browsing, file transfer first. Add email, video streaming and simulated VoIP later.
- **The full grid is about 96 configurations** **[Estimate]**: mode (2) × cipher options (4: AES-128-GCM, AES-256-GCM, AES-128-CBC + SHA-2, AES-256-CBC + SHA-2) × DH groups (about 3) × PFS on/off (2) × IPv4/IPv6 (2). **Start with a subset of 30 to 50**, 3 to 6 traffic types, 3 to 5 repeated runs each, which gives roughly 300 to 1,500 captures **[Estimate]**. Automate it and run it overnight.
- **Short key lifetimes are required:** every dataset capture must be long enough, with key lifetimes short enough, to contain at least one rekey. Otherwise PFS on and off look the same, and the PFS label cannot be learned (D-025).
- **Labels:** generated automatically from the config used, saved beside each pcap. No hand labelling.
- **Limits to state openly:** scripted traffic is cleaner than real traffic, and real WhatsApp traffic cannot be faithfully reproduced in a lab. Approximate it, or use a public dataset for that class, and say so.

### Features
Packet-length statistics, inter-arrival times, direction, burst patterns, and ESP-specific clues such as packet length modulo the cipher block size and fixed overhead. **[Unverified]** Whether ESP-only traffic reliably reveals cipher family or mode is a hypothesis to test early with a quick experiment.

### Models
Random Forest or gradient boosting first. A small neural network only if time allows. Three tasks: mode, cipher family, traffic type.

### Splitting (to avoid fooling yourself)
- Split **by capture session**, never by individual packet.
- Also hold out **whole configurations** the model never saw, to measure generalisation.
- If possible, test on a capture from another implementation or a public dataset, and report that number separately.

### Metrics
Accuracy, macro-F1, confusion matrix, and calibration (does "90 percent confident" mean right about 90 percent of the time). Report lab results and out-of-lab results separately.

---

## 8. Phases

**Assumption:** work starts Monday 28 December 2026 and continues steadily at about 10 to 15 hours per week **[Estimate]**. The plan is **12 weeks: 10 build weeks plus 2 buffer weeks**. Adjust the dates for exams and holidays. Each phase ends with something you can demonstrate.

| Week | Dates (approx.) | Focus | Demo-able result at the end |
|---|---|---|---|
| **1** | 28 Dec to 3 Jan | Foundations and setup. Learn networking and IPsec basics. Repo, `docs/`, `CLAUDE.md`/README, CI skeleton. First lab: two strongSwan containers, one tunnel, a capture opened in Wireshark. Work through the "Verify early" checklist below. | You can show an IKE handshake and ESP packets in Wireshark and explain each part. |
| **2** | 4 to 10 Jan | Testbed v1 (F1, F2). Config generator, ping and web traffic, automated capture. | One command captures a labelled pcap for a chosen configuration. |
| **3** | 11 to 17 Jan | First dataset runs (F3). Start the parser (F4). | 10 or more labelled configurations; parser prints the IKE-level fields of a capture. |
| **4** | 18 to 24 Jan | Finish the parser and the rules engine (F4, F5, F6). Write `DATA_AND_ML_PLAN.md` before any training. | Command-line tool: pcap in, scored findings with evidence out. |
| **5** | 25 to 31 Jan | Reports, web app, public deployment (F7, F8, F9). | **MVP milestone:** a public URL where a stranger uploads a pcap and gets a report. For now the app runs locally only (D-041), so the public URL is still open. |
| **6** | 1 to 7 Feb | Config analysis (F14): read strongSwan configs into config-stated facts (ESP cipher, PFS, lifetime) and add config rules. | Paste a config and get config-stated findings with config-line evidence. |
| **7** | 8 to 14 Feb | Dataset at scale (500+ labelled captures), feature extraction, and the ESP-only hypothesis test. | Dataset README with session-based splits, and a quick experiment showing whether ESP-only features separate mode and cipher family. |
| **8** | 15 to 21 Feb | ML baseline classifiers (F10, F11) and evaluation. | A confusion matrix and calibrated confidence on held-out sessions. |
| **9** | 22 to 28 Feb | Integrate ML into the app. Threat matrix (F12). Polish reports. Three-way cross-check (F20) if on schedule. | Dashboard shows verified, config-stated and inferred results with confidence, plus the threat matrix. |
| **10** | 1 to 7 Mar | Fix generator (F15). One standout extra (F21 leakage simulator first, else F16). Dataset documentation (F13). Demo script and demo video. | **v1.0 milestone:** the full demo runs end to end. |
| **11 to 12** | 8 to 21 Mar | **Buffer.** Bug fixes, hardening, rehearsal, final documentation. No new features beyond finishing partly built should-haves. | Three clean demo runs in a row (one with the internet off), and backup recordings saved. |

**Spend rule:** do not pay for a VPS before week 10. If you build the Live Lab (F22) or probe (F23), rent one then, with a billing alert and strict rate limits.

**Weekly rhythm:** Monday plan the week in `TASKS.md`. Friday demo to yourself, update this document and `DECISIONS.md`. If a week slips, cut from the order in section 4 instead of extending the deadline.

### Verify early (week 1)
Several assumptions in this plan are unchecked. Test them in week 1 so a surprise costs days, not weeks.
- [ ] An IPsec tunnel works between two strongSwan containers inside the Ubuntu VM (fallback: two VMs) **[Unverified]**
- [ ] Scapy parses IKEv2 IKE_SA_INIT well enough for our needs (fallback: `tshark` or pyshark as the parsing layer) **[Unverified]**
- [ ] Which IKEv1 modes current strongSwan supports, which decides whether IKEv1 is feasible **[Unverified]**
- [ ] A PDF library works in your environment (WeasyPrint needs system libraries; fallback: browser print-to-PDF) **[Unverified]**
- [ ] How to export IKE and ESP keys from strongSwan for lab-only decryption in Wireshark **[Unverified]**

---

## 9. Risks and how to handle them

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| ML does not generalise beyond the lab | High | Medium | Hold out whole configs, test on outside data, report honestly. Rules and parser carry the product; ML is supporting. |
| ESP-only inference turns out weak | Medium | Medium | Test the hypothesis in week 7 and reduce the claimed scope if needed. |
| Beginner pace slower than planned | High | High | Protect the MVP, follow the cut order, keep the two buffer weeks. |
| Public uploads abused or exploited | Medium | High | Size and time limits, sandboxed parsing, rate limits, auto-delete. |
| Hosting cost or abuse (Live Lab) | Medium | Medium | Delay the VPS, set billing alerts, 1 to 2 concurrent labs, a queue. |
| Parser bugs on unusual captures | High | Medium | Unit tests, cross-check against `tshark`, return "not determinable" instead of guessing. |
| IPsec rules wrong or outdated | Medium | High | Cite a standard per rule, review with a knowledgeable person if possible. |
| Legal or ethical misuse (probing) | Low to medium | High | Probe only with ownership verification, add a responsible-use notice. |
| Demo fails live | Medium | High | Pre-recorded captures, a recorded backup video, rehearsal. |
| Dependence on AI-written code you do not understand | Medium | High | Read and explain each module. Keep your own glossary. |
| Scope creep from the long feature list | High | High | MVP gate, feature tiers, the cut order and the "never cut" rule in section 4. Stretch items only after v1.0. |
| Less is visible in a capture than assumed | Medium | High | Evidence labels on every finding, "not determinable" instead of guessing, config analysis as a must-have, and the visibility check in weeks 1 to 3. |
| Container and kernel problems for IPsec in the VM | Medium | High | Verify in week 1; fallback to two VMs. |
| Privacy: uploaded captures may be sensitive | Medium | High | Uploads are never stored, clear notice, sandboxed parsing, no sharing of uploads. |
| Dataset leakage or poor splits | Medium | Medium | Evaluation plan fixed first, split by capture session, hold out whole configurations. |
| Licensing of reused data or code | Low | Medium | Check licences and credit sources. |

---

## 10. Success criteria

All targets are **[Estimate]** and will be revised after the first real measurements.

| Area | Target |
|---|---|
| Parser | Correct on 100 percent of the IKE-level fields in the lab's IKEv2 test captures (ground truth from configs). Agrees with `tshark` on a sample of captures. |
| Rules | Catches every planted flaw in a set of deliberately bad configs and captures; no false alarm on a known-good one. |
| Config analysis | Reads ESP cipher, PFS and lifetime correctly from 100 percent of the lab's strongSwan configs and catches planted config flaws |
| Evidence labels | Every finding is labelled Verified, Config-stated, Inferred or Not determinable, and shows its evidence |
| ML: mode and cipher family | At least 90 percent accuracy on held-out sessions |
| ML: traffic type | At least 80 percent macro-F1 on held-out sessions |
| Generalisation | Held-out-configuration and outside-data results reported, even if lower |
| Performance | Report for a 20 MB capture in under 30 seconds |
| Deployment | Public URL up and used by at least 3 people other than you |
| Demo | Full demo runs 3 times in a row without failure, including once with the internet off (built-in sample captures) |
| Documentation | Anyone can run the project from the README in under 10 minutes |
| Deliverables | Prototype, classifier, dashboard, sample reports, demo video, technical docs, dataset all present |
| Schedule | MVP public by end of week 5 (31 Jan 2027), v1.0 by end of week 10 (7 Mar 2027), weeks 11 and 12 kept as buffer (to 21 Mar 2027) |

---

## 11. Open questions and decisions

| # | Question | Suggested default |
|---|---|---|
| 2 | Is there a fixed demo or deadline date I should plan around? | Assume 21 March 2027 (end of week 12) until told otherwise |
| 3 | Real application traffic such as WhatsApp: approximate it or use a public dataset? | Use lab traffic types first; state the limit |
| 4 | Project name and public URL | Pick before week 5 |
| 5 | Licence for the dataset | Check dataset licence rules before publishing |
| 6 | PDF generation library | Test one in week 5 |
| 7 | IKEv1: include in v1.0? | Only after IKEv2 is solid (F17) |
| 8 | Which extra to build in week 10: leakage simulator or post-quantum check? | Leakage simulator first |
| 9 | Can a real network admin review the report wording? | Ask your college network admin if possible |
| 12 | Hours per week available | Assumed 10 to 15 **[Estimate]** |
| 13 | Live Lab: public or demo-only? | Demo-only at first |
| 14 | LLM summaries in reports? | No, use templates. Optional local summaries via Ollama from structured findings only. |
| 17 | Dataset publication | Publish with a README once cleaned, after checking licences |

*Numbers 1, 10, 11, 15 and 16 are decided (see section 6, D-035 and D-039). The other numbers are unchanged, so older references still work.*

---

## Assumptions

- You are a beginner and will learn the basics in week 1 while setting up.
- You have an Ubuntu VM with Docker, Git and Python, or will have one by the end of week 1.
- Only free tools are used until week 10, except the Claude Pro subscription (D-024); a VPS is optional.
- The laptop GPU is not needed for v1.0, since the datasets and models are small.
- Work is steady at roughly 10 to 15 hours per week **[Estimate]**.
- The timeline is 12 weeks: 10 build weeks plus 2 buffer weeks.
- A chat assistant and Claude Code help with code; you run, test and understand everything.
- The problem statement's deliverables (prototype, AI engine, dashboard, report, demo video, documentation, dataset) all stay required.
- Pricing, free-tier limits and library behaviour change often and must be checked at the time you use them.

---

## 12. Next documents to create

| File | Create when | Contains |
|---|---|---|
| `README.md` (repo root) | Week 1 | What the project is, how to run it |
| `CLAUDE.md` (repo root, if you use an AI coding agent) | Week 1 | Layout, commands, rules for the agent |
| `docs/TASKS.md` | Week 1 | Current backlog and weekly plan. Changes often. |
| `docs/DECISIONS.md` | Week 1 | Dated log of decisions and reasons, including score weights and metrics |
| `docs/GLOSSARY.md` | Created in v0.2 | Seeded from the blueprint's glossary. Add your own plain-language wording (also your viva cheat sheet). |
| `docs/DATA_AND_ML_PLAN.md` | Week 4, before training | Section 7 expanded: dataset design, split, metrics, targets |
| `docs/ARCHITECTURE.md` | When section 5 passes about one screen or the findings JSON format is defined | Components, diagrams, findings schema, why each tool was chosen |
| `docs/THREAT_MODEL.md` | Before the public launch (week 5) | How your own product could be attacked and the defences |
| `docs/EVALUATION.md` | Week 8 | Results, confusion matrices, limits |

**Rule of thumb:** split a section into its own file when it grows past about two screens, or when you start editing it on a different schedule from the rest.

---

## 13. Demo plan

A 6 to 7 minute story that anyone can follow. It uses built-in sample captures, so it does not depend on the internet or a live lab.

| Step | Time | What you do |
|---|---|---|
| 1. Set the scene | 30 s | "A company links two offices with IPsec. Nobody has checked it in years." |
| 2. Upload a weak capture | 30 s | Use a built-in sample. |
| 3. Show the report | 2 min | The score (for example 38/100), what is verified, config-stated and inferred, one evidence link, and the AI's confidence. |
| 4. What an eavesdropper still learns | 1 min | Mode and traffic type, inferred from encrypted data. |
| 5. Fix it | 1 min | Paste the weak config, show the hardened config, upload the new capture, and watch the score rise. If the fix generator (F15) is not built, use a prepared example and say so. |
| 6. Finale | 1 min | The leakage simulator (F21), or the Live Lab if built. Skip it if neither exists. |
| 7. "How can we trust it?" | 1 min | Evidence links, the four evidence labels, and measured accuracy including the failures. |

**No-internet safety net**
- Built-in sample captures and a copy of the app running locally (Docker) on your laptop
- A screen-recorded video of the full demo and screenshots of every step
- A sample report saved as a PDF
- No dependence on the Live Lab or any live service during the demo
- One full rehearsal with the internet turned off

---

## 14. Future work

*This section goes into the final project report.*

- **Always-on public deployment.** Today the app runs locally only (D-041). An optional Cloudflare quick tunnel can put it online while the developer's VM runs, with an address that changes at each start (D-039). It still needs two tests: uploads through the tunnel, and a phone. The next step is a permanent host with a fixed address. Fly.io is the leading candidate, pending a payment card, and only if the bubblewrap sandbox works there. What must be done first is listed in `THREAT_MODEL.md`.

---

## Changelog

- **v0.13 (31 December 2026):** both reports show the score word, and the claim on DH group 1 names RFC 8247 (D-044).
- **v0.12 (31 December 2026):** new score words, and no claim stronger than the cited standard (D-043). A page explains how to record a capture.
- **v0.11 (31 December 2026):** new start page, and a results page beside the two reports (D-042).
- **v0.10 (31 December 2026):** the app runs locally only for now. The public tunnel stays available as an option (D-041).
- **v0.9 (30 December 2026):** interim hosting is a Cloudflare quick tunnel from the local VM (D-039). Always-on deployment moves to the new section 14, "Future work".
- **v0.8 (30 December 2026):** the web app uses FastAPI pages instead of Streamlit (D-034), and uploads are never stored (D-035).
- **v0.7 (30 December 2026):** PFS is inferred by comparing rekey sizes with the size expected from the handshake, instead of with fixed ranges (D-033).
- **v0.6 (30 December 2026):**
  - PFS is now described as sometimes inferable from child rekey sizes, within the ranges we measured, and not determinable outside them (D-027, D-029). The missing-PFS rule removed in v0.2 is back for those cases.
  - Scapy stays, behind one module (D-028). Score weights are set (D-030).
  - The findings field `standard reference` is spelled `standard_reference`, like the other JSON keys.
- **v0.5 (30 December 2026):**
  - Moved three decided questions from section 11 to section 6: MIT code licence (D-023), public repo (D-021), and Claude Code with a Pro subscription (D-024). The dataset licence stays open.
  - Noted the Claude Pro subscription as the one exception to "free tools only" (D-010).
  - Scope, phases and dates are unchanged.
- **v0.4 (27 December 2026):**
  - Re-baselined the schedule again to start Monday 28 December 2026, because the 21 December week was ending. All week dates moved by one week: MVP now 31 Jan 2027, v1.0 7 Mar 2027, buffer to 21 Mar 2027. Scope, order of work and week numbers are unchanged.
  - Updated the assumed demo date (open decision 2) to 21 March 2027.
- **v0.3 (20 December 2026):**
  - Re-baselined the schedule to start Monday 21 December 2026 (the earlier start dates had passed with nothing built). All week dates moved: MVP now 24 Jan 2027, v1.0 28 Feb 2027, buffer to 14 Mar 2027. The scope, order of work and week numbers are unchanged.
  - Updated the assumed demo date (open decision 2) to 14 March 2027, and the AI tooling default (open decision 15).
- **v0.2 (1 December 2026):**
  - Added the capture-visibility table and evidence labels (section 3). The MVP now extracts IKE-level facts only, and authentication method, ESP cipher, mode, PFS and child-SA lifetime are "not determinable" in the MVP.
  - Removed the "no PFS from rekey" rule.
  - Defined the findings JSON fields (section 5) and added the config analyzer to the architecture.
  - Moved config analysis (F14) to must-have, scheduled after the MVP and before ML.
  - Extended the timeline to 12 weeks (10 build plus 2 buffer) and updated phases, success criteria, risks and open decisions.
  - Added the "How this differs" table, stronger out-of-scope items, the "never cut" rule, the "Verify early (week 1)" checklist, new risks, the 96-config grid, and the Demo plan (section 13).
  - Created `docs/GLOSSARY.md` from the blueprint.
  - Follow-on fixes: the cross-check example no longer uses PFS (not visible in a capture), and the VPS and EVALUATION.md timings match the new schedule.
- **v0.1 (30 November 2026):** first full version.

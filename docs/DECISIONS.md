# DECISIONS

**Last updated:** 31 December 2026
**How to use:** add an entry whenever you choose something that would be hard to remember or defend later (a tool, a number, a trade-off). Never delete an entry. If a decision changes, add a new one that supersedes it.

**Status values:** **Decided** (agreed), **Default** (a suggested default, not yet confirmed), **TBD** (still open).

---

## Decision log

| ID | Date | Decision | Why | Alternatives considered | Status |
|---|---|---|---|---|---|
| D-001 | 30 Nov 2026 | Focus the project on **IPsec** (not WireGuard or OpenVPN). | IPsec is widely used by organisations and has many settings, so there is much to assess. WireGuard has fixed crypto and OpenVPN overlaps with TLS tooling. | WireGuard, OpenVPN | Decided |
| D-002 | 30 Nov 2026 | Treat this as a personal flagship product, deployed publicly, not a hackathon entry. | Goal is a real, usable product with a strong live demo. | Hackathon-level prototype | Decided |
| D-003 | 30 Nov 2026 | **Hybrid design:** read facts deterministically with a parser, and use ML only where the capture cannot show the answer. | Parsed facts are exact. ML adds value only for encrypted details. It also makes confidence scores meaningful. | ML-only classification | Decided |
| D-004 | 30 Nov 2026 | Build the three-source cross-check (config, handshake, traffic) **after the MVP**. | Config vs handshake is deterministic and easiest. Traffic-based checks need the ML first. | Build all three at once | Decided |
| D-005 | 30 Nov 2026 | The MVP **has no ML**. MVP is a public pcap-upload tool at the end of week 5. | A working public product early, and protection if ML takes longer. | ML in the MVP | Decided |
| D-006 | 1 Dec 2026 | **Evidence labels** on every finding: Verified, Config-stated, Inferred, Not determinable. | Lets a reader tell facts from guesses, and answers "how can we trust the report?" | Single confidence number | Decided |
| D-007 | 1 Dec 2026 | **Capture-visibility fix:** in IKEv2 only IKE_SA_INIT is readable. The MVP extracts IKE-level facts only. Authentication method, ESP cipher, mode, PFS and child-SA lifetime are "not determinable" without the config, ML, or lab-only keys. | IKE_AUTH and CREATE_CHILD_SA are encrypted, so an earlier plan assumption was wrong. | Parse these from the handshake (not possible without keys) | Decided |
| D-008 | 1 Dec 2026 | Move **config analysis (F14)** to must-have, scheduled after the MVP and before the ML work (week 6). | It is the main reliable source for ESP-level settings. | Keep it as should-have | Decided |
| D-009 | 1 Dec 2026 | **Timeline: 12 weeks** (10 build + 2 buffer), starting 30 Nov 2026. MVP stays at the end of week 5. | More realistic for a beginner at about 10 to 15 hours per week. | 9 weeks | Decided |
| D-010 | 1 Dec 2026 | Use **free tools only** and no paid VPS before week 10. | Budget is zero until needed. | Early VPS | Default |
| D-011 | 1 Dec 2026 | **Streamlit** for the MVP dashboard, revisit after week 5. | Fastest option for a beginner. | Custom web front end | Default |
| D-012 | 1 Dec 2026 | Reports use **templates, not an LLM**. Optional local summaries only from structured findings. | No hosting cost, no abuse risk, no invented facts. | LLM-written reports | Default |
| D-013 | 1 Dec 2026 | Uploaded captures are **deleted after about 1 hour**. | Captures can be sensitive. | Longer retention | Default |
| D-014 | 1 Dec 2026 | **Never cut:** evidence links, the evaluation, and deployment. | They are what make the product credible. | None | Decided |
| D-015 | 1 Dec 2026 | Dataset split by **capture session**, and hold out whole configurations. | Avoids inflated accuracy from leakage. | Random split by packet | Decided |
| D-016 | 20 Dec 2026 | **Re-baseline the schedule** to start Monday 21 Dec 2026. MVP 24 Jan 2027, v1.0 28 Feb 2027, buffer to 14 Mar 2027. Week numbers and scope unchanged. Supersedes the dates in D-009. | The original start dates passed before the repo and lab existed. | Compress the plan into the old end dates (not realistic) | Decided |
| D-017 | 20 Dec 2026 | **AI setup:** chat for design and for the critical logic (parsing, scoring, ML evaluation); **OpenCode** with free models for boilerplate, scripts and tests; approval mode on; keys in environment variables; no real third-party captures through hosted models. | Free, no single-provider lock-in, and keeps understanding with the student. | Claude Code with a local model (weak on an 8 GB GPU inside a VM) | Default |
| D-018 | 20 Dec 2026 | **Model choice by bake-off** at the start of week 2: compare NVIDIA `nemotron-3-super-120b-a12b`, `nemotron-3-ultra-550b-a55b` and `minimax-m3.1-flash` on 3 project tasks. Keep one default and one backup from a different provider. | Free offers and limits change often, so choose by results. | Pick by reputation | Default |
| D-019 | 20 Dec 2026 | **CodeRabbit** as a second-opinion reviewer from week 3 (CLI while the repo is private). Start with 0 to 2 OpenCode add-ons only. | Adds review without cost, and keeps the setup small. | Many plugins and MCP servers at once | Default |
| D-020 | 27 Dec 2026 | **Re-baseline the schedule again** to start Monday 28 Dec 2026. MVP 31 Jan 2027, v1.0 7 Mar 2027, buffer to 21 Mar 2027. Week numbers and scope unchanged. Supersedes the dates in D-016. | The 21 December start was ending, and the plan dates should match the real calendar. | Keep the 21 Dec start | Decided |
| D-021 | 30 Dec 2026 | **The repo is public now**, earlier than the suggested default of waiting for the MVP. | The project is meant to be open source. Captures, keys and `.env` files must never be committed, because anything pushed is visible to everyone. | Stay private until the MVP works | Decided |
| D-022 | 30 Dec 2026 | **`main` is protected** by a GitHub ruleset: changes need a pull request, and force pushes and deleting the branch are blocked. No approving review is required. | Every change is visible in a pull request before it reaches `main`. Requiring an approval would block a one-person project. | Rely on a written rule only | Decided |
| D-023 | 30 Dec 2026 | **MIT licence** for the code. The dataset licence is still open. | Short, widely understood and permissive, as the plan suggested. | None recorded | Decided |
| D-024 | 30 Dec 2026 | **Claude Code with a Pro subscription** is the AI coding tool. Supersedes the OpenCode parts of D-017 and D-019, and the model bake-off in D-018. The Pro subscription is a paid exception to D-010 (free tools only). | One tool with project rules (`CLAUDE.md`) and permissions, and no free-model keys or limits to manage. | OpenCode with free models (D-017) | Decided |
| D-025 | 30 Dec 2026 | **PFS leaves no trace in a capture unless the capture spans a rekey.** So PFS is config-stated only, unless a rekey is captured. Dataset captures must use short key lifetimes so that a rekey happens. | The first child SA is always created in the IKE_AUTH exchange, and its keys come from the IKE handshake, so PFS on and off look the same. The extra DH exchange only happens in a later CREATE_CHILD_SA rekey. That exchange is encrypted, so even then PFS can only be inferred (for example from message size), not read. Seen in the lab: the DH group appeared in strongSwan's status only after a rekey. | Label PFS on every capture (a model could not learn it from captures without a rekey) | Decided |
| D-026 | 30 Dec 2026 | **Evidence for: PFS can be inferred from the size of a captured child rekey.** Findings based on it are labelled Inferred, never Verified. | Controlled lab test: two captures with the same settings, differing only in PFS (tunnel, IPv4, IKE `aes256-sha256-modp2048`, ESP `aes256gcm16`, ping). The CREATE_CHILD_SA request grew from 208 to 480 bytes and the response from 192 to 464, so 272 bytes each. IKE_SA_INIT and IKE_AUTH did not change. A batch of 8 more on/off pairs (2 modes, 2 cipher sets, 2 DH groups) gave exactly +272 bytes for `modp2048` and +80 for `ecp256` every time. That fits the extra DH data: the public key plus 16 bytes of headers. The sizes are readable without keys. **Limits:** strongSwan 5.9.14 to itself, PSK, one proposal, IPv4 and ping only. An IKE rekey uses the same message type and always contains DH data, so it must be told apart first (a child rekey is followed by new ESP SPIs). All sizes: see [Evidence for D-026](#evidence-for-d-026-pfs-and-rekey-message-sizes). | Treat PFS as config-stated only, even with a rekey (D-025) | Decided |
| D-027 | 30 Dec 2026 | **Rekey size alone does not always reveal PFS.** This limits D-026. The parser says "on" only if both rekey messages have 272 bytes or more, "off" only if both have 224 or less, and otherwise "not determinable". | Four extra captures with settings outside the D-026 test (request / response in bytes): IPv6 tunnel without PFS 256 / 240, IPv6 transport without PFS 272 / 256, IPv4 `curve25519` with PFS 256 / 240, IPv6 `ecp256` with PFS 317 / 305. The first and third are identical although PFS differs, because IPv6 addresses take more room and a `curve25519` key is short. The parser called none of the four wrongly, but could decide only the last. | Set one threshold between the two groups (would give wrong answers for these captures) | Decided |
| D-028 | 30 Dec 2026 | **We keep Scapy** as the packet library, although it is GPL-2.0-only and our code is MIT (D-023). All Scapy calls stay in one thin module, `analyzer/packets.py`, so that it can be swapped. **Revisit if we ever distribute a Docker image or a bundled binary**, including pushing an image that contains Scapy to a public registry. | The obligations of GPL-2.0 attach to distribution. We declare Scapy as a dependency in `requirements.txt` and do not ship it. GPL-2.0 has no network-use clause (the AGPL does), so hosting the service does not trigger it. This is our reading, not legal advice. | Write our own capture and IKE reader now (more code to get wrong), or `tshark` (also GPL, and a separate program to install) | Decided |
| D-029 | 30 Dec 2026 | **PFS is inferred only from rekey sizes inside the ranges measured in D-026** (192 to 224 bytes: off; 272 to 304 and 464 to 496: on). Any other size is "not determinable". This tightens D-027, under which the parser also answered for sizes beyond those ranges, with a confidence of 0.7. | The 0.7 was a judgement and not a measurement. A finding about missing PFS should not rest on it. The cost: the IPv6 captures of D-027 with PFS on (317 / 305 and 517 / 505 bytes) are now undecided, although "on" was correct. | Keep answering outside the ranges with a lower confidence | Decided |
| D-030 | 30 Dec 2026 | **Score weights:** start at 100 and subtract once per finding: critical 40, high 25, medium 10, low 5, info 0. Never below 0. Rules, severities and reasoning: see [Score weights](#score-weights-for-d-030). | The weight depends only on the severity, and the severity follows the wording of the standard, so nobody has to argue about points rule by rule. | A separate weight for each rule (looks more precise than it is) | Decided |
| D-031 | 30 Dec 2026 | **The score is always shown with its coverage:** how many of all rules could be checked (for example 13 of 15), and beside it the rules that could not, each with the reason. Coverage does not change the score. | A score of 100 with unchecked rules is weaker than a 100 where everything was checked. Example: two IPv6 lab captures without PFS score 100, because PFS cannot be determined there. | Subtract points for unchecked rules (punishes the capture, not the VPN), or treat unknown as good without saying so (misleading) | Decided |
| D-032 | 30 Dec 2026 | **Four more rules:** DH groups 22, 23 and 24, and NULL encryption for IKE. The dataset also gets weak and long-lifetime captures. | RFC 8247 forbids or advises against all four, and before this they cost no points. The first batch scored only 90 or 100. | Leave them out, as they are rare in practice | Decided |
| D-033 | 30 Dec 2026 | **PFS is inferred by calculating the expected rekey size from the DH group in IKE_SA_INIT, not from fixed size ranges.** If the sizes fit neither PFS on nor off, it is "not determinable". Supersedes D-029. | On 28 held-out captures the calculation got 24 right, 4 undecided and 0 wrong. The widened ranges got 12 right, 12 undecided and 4 wrong. See [Evidence for D-033](#evidence-for-d-033-two-ways-to-detect-pfs). | Fixed ranges, widened with the weak batch to 180 to 224 bytes (off) and 272 to 496 (on) | Decided |
| D-034 | 30 Dec 2026 | **FastAPI also serves the web pages**, with Jinja2 templates and no JavaScript. Supersedes D-011 (Streamlit). | Our reports are finished HTML pages, which FastAPI can serve as they are. We also need control over upload limits, rate limits and security headers, which Streamlit gives little of. One program instead of two. | Streamlit for the page plus FastAPI behind it | Decided |
| D-035 | 30 Dec 2026 | **Uploads are never stored.** They stay in memory while they are analysed and are then gone. Only the two finished reports are kept, in memory, for 15 minutes. Supersedes D-013 (delete after 1 hour). | Captures can be sensitive, and what is not stored cannot leak. The reports must live for a moment, so that people can switch between them. | Store uploads for an hour | Decided |
| D-036 | 30 Dec 2026 | **Uploads are parsed in a bubblewrap sandbox:** no network, no user files, 30 seconds, 1 GB of memory. Without a working sandbox the app does not start. | A parser that reads untrusted files is the most likely way in. The slowest 20 MB capture we could build took 17 seconds and 160 MB. | One Docker container per upload (slow to start, and the app would need control over Docker, which is close to root) | Decided |
| D-037 | 30 Dec 2026 | **Two captures are in the repo:** `data/samples/weak.pcap` and `data/samples/strong.pcap`, for the sample buttons. A narrow exception to the rule that captures are never committed. `.gitignore` allows exactly these two, and a test checks it. | They are safe to publish. Both contain only 112 packets of our own lab: pings between two private addresses (172.30.0.10 and 172.30.0.20). No key files are included. The PSK in this repo is public, but it cannot decrypt a capture: in IKEv2 it only proves who is there, and the session keys come from the Diffie-Hellman exchange, whose secrets are not in the capture. The weak sample uses the old 768-bit group 1, which a strong attacker could break. They would find only pings. | Create the samples during deployment (needs the lab), or store them outside the repo | Decided |
| D-038 | 30 Dec 2026 | **All libraries are pinned** to an exact version and checksum, including the ones our libraries need. A weekly GitHub job checks them for known holes. | The same versions everywhere, and a changed package is refused. Pinning alone would keep old holes, hence the check. | Pin only direct libraries | Decided |
| D-039 | 30 Dec 2026 | **Interim hosting: a Cloudflare quick tunnel from the local VM.** The app is online only while the VM and `web/start-public.sh` run, at a new random address each time. An always-on public deployment is planned future work. Fly.io is the leading candidate, pending a payment card. | It needs no account, no domain and no money, and bubblewrap already works here. The price: the app runs on the same VM as our own files (as a separate user without rights, `ipsec-web`), Cloudflare can read the traffic, and there is no uptime guarantee. See `THREAT_MODEL.md`. | Fly.io now (needs a card for more than a short test), Google Cloud Run, Oracle Always Free, a rented server | Decided (interim) |
| D-040 | 31 Dec 2026 | **One small script on the start page,** `web/upload.js`. It shows "Uploading..." and a clear message if an upload fails. All other pages, above all the reports, still run no scripts. Changes D-034. | Without it, a stuck upload looked like nothing happened. Plain HTML cannot show this. The forms still work without JavaScript. | Keep no JavaScript, and leave stuck uploads unexplained | Decided |
| D-041 | 31 Dec 2026 | **Local only for now.** The app runs at `http://127.0.0.1:8100`, and only this computer can reach it. The public tunnel (D-039) stays available, but is optional and not used by default. | The tunnel is built and passed its security checks: the 8 checks at its start, and tests through a public address (size limit, rate limit, faked addresses, requests from other sites). **Not verified yet:** (1) the fix for uploads that got stuck in the tunnel (`--protocol http2`), (2) the phone test, including that two visitors get separate rate limits. | Use the tunnel by default before these two are tested | Decided (for now) |
| D-042 | 31 Dec 2026 | **An analysis opens on a results page** with the score, findings, handshake timeline and what stays hidden. The two reports stay, for printing and sending. **The score gets a word and a colour:** up to 60 is weak, 61 to 79 needs work, 80 and more is good. Hatching always means encrypted or hidden. | A page can show more than a report on paper. The limits are our judgement and follow the weights in D-030: one critical finding alone gives 60, one high finding 75, two medium ones 80. The page runs no script. Nothing is loaded from elsewhere. | Restyle the executive report instead (it should stay one page for a manager), or show the score without a word (a number alone says little to a beginner) | Decided |
| D-043 | 31 Dec 2026 | **New score words, and careful claims.** Critical if there is any critical finding. Otherwise up to 60 is Weak, 61 to 79 Needs work, 80 or more Good, and any high finding caps it at Needs work. "(limited evidence)" is added if fewer than 80% of the checks ran. **No text for users says more than the standard it cites, and it may say less.** Changes the words in D-042. | One critical finding gave a score of 60, which only read "Weak". The cap changes nothing today, because a high finding already costs 25 points, but it keeps holding if the weights change. A "Good" from few checks must not look like a "Good" from all. All 15 texts were compared with the standards again, see "Wording of the claims" below. | Change the weights or the score itself (the standards behind them did not change), or show the word only with full coverage | Decided |
| D-044 | 31 Dec 2026 | **DH group 1: name the RFC and use its words.** The finding says "RFC 8247 states this group can be broken within hours using cheap off-the-shelf hardware." **Both reports show the score word** next to the number, as the results page does. Changes the wording for group 1 in D-043. | The claim is strong, but it is the RFC's own (section 2.4). With the source named, a reader can check it and sees that it is not our estimate. A manager who only reads the report needs the word too. | Keep the milder wording from D-043 | Decided |

### Evidence for D-026: PFS and rekey message sizes

Measured on 30 Dec 2026. Each row is a pair of captures that differ only in PFS. Sizes are the length in bytes of the CREATE_CHILD_SA request / response, as written in the unencrypted IKE header. All pairs use IPv4 and ping. Pair 1 is the controlled test, and pairs 2 to 9 are the first batch.

| Pair | Mode | IKE cipher | ESP cipher | DH group | PFS off | PFS on | Difference |
|---|---|---|---|---|---|---|---|
| 1 | tunnel | AES-256-CBC | AES-256-GCM | modp2048 (14) | 208 / 192 | 480 / 464 | +272 / +272 |
| 2 | tunnel | AES-256-CBC | AES-256-GCM | modp2048 (14) | 208 / 192 | 480 / 464 | +272 / +272 |
| 3 | tunnel | AES-128-CBC | AES-128-CBC | modp2048 (14) | 208 / 208 | 480 / 480 | +272 / +272 |
| 4 | transport | AES-256-CBC | AES-256-GCM | modp2048 (14) | 208 / 208 | 480 / 480 | +272 / +272 |
| 5 | transport | AES-128-CBC | AES-128-CBC | modp2048 (14) | 224 / 208 | 496 / 480 | +272 / +272 |
| 6 | tunnel | AES-256-CBC | AES-256-GCM | ecp256 (19) | 208 / 192 | 288 / 272 | +80 / +80 |
| 7 | tunnel | AES-128-CBC | AES-128-CBC | ecp256 (19) | 208 / 208 | 288 / 288 | +80 / +80 |
| 8 | transport | AES-256-CBC | AES-256-GCM | ecp256 (19) | 208 / 208 | 288 / 288 | +80 / +80 |
| 9 | transport | AES-128-CBC | AES-128-CBC | ecp256 (19) | 224 / 208 | 304 / 288 | +80 / +80 |

**Is PFS detectable from the sizes alone?** Yes, in all 18 captures of this lab. PFS off gave 192 to 224 bytes and PFS on gave 272 to 496, with no overlap. **These sizes are measured in our testbed only (strongSwan 5.9.14 on both ends), so a threshold taken from them may not hold for other implementations.** It is also not yet shown for several proposals at once, IPv6 or other DH groups. The gap is smallest for groups with short keys: `curve25519` should add only about 48 bytes (calculated, not measured).

**Does the size also identify the DH group?** Only partly. It shows the size of the DH public key, which was enough to tell `modp2048` from `ecp256` here. Groups with equally long keys cannot be told apart, for example `modp768` and `ecp384` (96 bytes each), and encryption padding can hide small differences. Only two groups were tested, and the PFS group was always the same as the IKE group, which is readable in IKE_SA_INIT anyway.

### Evidence for D-033: two ways to detect PFS

Measured on 30 Dec 2026 with `analyzer/pfs.py`. Both methods were committed (`fed7542`) before the held-out captures were made, and were not changed until the comparison was done.

- **Ranges:** the smallest and largest sizes of the first batch and the weak batch.
- **DH group:** the expected size is the sum of the payloads in RFC 7296, plus the overhead of the IKE cipher and integrity algorithm. With PFS, 16 bytes and one public key of the IKE DH group come on top. The handshake shows all of these.

| Held-out captures | Number | Ranges: right / undecided / wrong | DH group: right / undecided / wrong |
|---|---|---|---|
| IPv4 (`held-out-ipv4.json`) | 16 | 6 / 10 / 0 | 16 / 0 / 0 |
| IPv6 (`held-out-ipv6.json`) | 8 | 4 / 0 / 4 | 8 / 0 / 0 |
| PFS with another DH group than IKE (`held-out-mixed-groups.json`) | 4 | 2 / 2 / 0 | 0 / 4 / 0 |
| **All** | **28** | **12 / 12 / 4** | **24 / 4 / 0** |

The ranges failed on IPv6: with IKE `aes128-sha512`, a rekey without PFS has 272 to 288 bytes, which IPv4 only reaches with PFS. Ranges were better only where PFS used a different group than IKE.

**Limits of the DH group method:**
- strongSwan 5.9.14 on both ends only. It assumes one ESP proposal, a 32-byte nonce and one address range per side. Another VPN product may differ, and could then be undecided or wrong.
- It assumes that the tunnel carries the same IP version that the gateways use between them.
- It needs the handshake in the capture, and PFS with the same DH group as IKE.
- The held-out captures come from the same lab, so they test new settings, not new software.

### Score weights for D-030

**The weights are our judgement [Estimate].** No standard gives points. The standards decide the severity, and the severity decides the points:

| Severity | Points | When we use it | Why this many points |
|---|---|---|---|
| critical | 40 | The standard forbids it, and says or implies that it gives no meaningful security | One such finding alone brings the score to 60 |
| high | 25 | NIST or the RFC forbids or does not approve it, or the IETF has deprecated it | Two of them halve the score |
| medium | 10 | Still allowed, but the standard recommends something better | Several together matter, one alone does not |
| low | 5 | Outside a recommended value, with a small effect | Visible in the score, but never decisive |
| info | 0 | The standard accepts it. Worth knowing only | An accepted choice must not cost points |

The 15 rules. Every reference was looked up in the text of the document on 30 Dec 2026.

| Rule | Severity | What the standard says |
|---|---|---|
| `ike-v1` IKEv1 in use | high | RFC 9395, section 3: IKEv1 is deprecated, and systems running it should be upgraded. SP 800-77r1, section 3.9: upgrading to IKEv2 is recommended |
| `ike-dh-group-1` | critical | RFC 8247, section 2.4: MUST NOT, "provides no security whatsoever". SP 800-77r1, section 7.2.4.2: not NIST-approved |
| `ike-dh-group-2` | high | RFC 8247, section 2.4: SHOULD NOT, weak against well-funded attackers. SP 800-77r1, section 7.2.4.2: not NIST-approved |
| `ike-dh-group-5` | high | RFC 8247, section 2.4: SHOULD NOT, security margin too narrow. SP 800-77r1, section 7.2.4.2: not NIST-approved |
| `ike-dh-group-22` | high | RFC 8247, section 2.4: "This has resulted in group 22 to be demoted to MUST NOT." Not critical, because the RFC says breaking it takes the resources of academia. SP 800-77r1, section 7.2.4.2: not NIST-approved |
| `ike-dh-group-23` | medium | RFC 8247, section 2.4: "Groups 23 and 24 have been demoted to SHOULD NOT and are expected to be further downgraded in the near future to MUST NOT." Not high, because SP 800-131A Rev. 2, table 4, still accepts this kind of group |
| `ike-dh-group-24` | medium | The same as for group 23 |
| `ike-null` NULL encryption | critical | RFC 8247, section 2.1: "This was fixed and this document now lists ENCR_NULL as MUST NOT." |
| `ike-des` | critical | RFC 8247, section 2.1: MUST NOT, provides no meaningful security |
| `ike-3des` | high | SP 800-131A Rev. 2, section 2, table 1: encryption disallowed after 2023. RFC 8247, section 2.1, is milder (MAY) and older |
| `ike-md5` MD5 for integrity or PRF | high | RFC 8247, sections 2.2 and 2.3: MUST NOT. SP 800-77r1, section 7.2.3: shall not be used |
| `ike-sha1` SHA-1 for integrity or PRF | medium | SP 800-77r1, section 7.2.3: still approved, but SHA-2 is recommended. RFC 8247, sections 2.2 and 2.3: MUST-, being phased out |
| `ike-aes-128` | info | SP 800-131A Rev. 2, section 2, table 1: AES-128 is acceptable. SP 800-77r1, section 7.2.3: 256-bit keys leave more margin against a future quantum computer |
| `pfs-missing` | medium | SP 800-77r1, section 7.2.6: PFS should be used unless the extra computing is a problem |
| `esp-long-key-use` | low | SP 800-77r1, table 1: a lifetime of 8 hours for IPsec keys |

Choices worth remembering:
- **One finding per weakness, not per place.** SHA-1 as both integrity and PRF is one finding, because it is normally one setting.
- **An inferred finding (PFS) costs the full points.** The parser only answers where its confidence is 0.96 (D-033). Decide again when ML adds findings with lower confidence.
- **No handshake, no score.** If the IKE algorithms cannot be read (no IKE_SA_INIT in the capture, or IKEv1), the score is empty. A 100 would then only mean that we saw nothing.
- **The score covers only what is visible.** Its coverage and the rules that could not be checked are shown next to it (D-031). A score of 100 does not mean the ESP cipher or the authentication is good.
- **SP 800-131A Rev. 2 (March 2019) is the version we cite.** Revision 3 was only a draft when we looked.

### Wording of the claims (D-043)

Checked on 31 Dec 2026 against the text of RFC 8247, RFC 9395, SP 800-77r1 and SP 800-131A Rev. 2.

| Rule | We said | Problem | We say now |
|---|---|---|---|
| `ike-dh-group-1` | Keys can be worked out within hours, with cheap hardware | The claim is from RFC 8247, section 2.4, but we made it sound like our own | RFC 8247 states this group can be broken within hours using cheap off-the-shelf hardware (D-044) |
| `ike-dh-group-5` | Too weak today | The RFC only calls the safety margin too narrow | Too little safety margin. A state-level attacker may become able to break it |
| `ike-dh-group-22` | Researchers have the means to undermine it | Unclear. The RFC says that they can make weak numbers of this size, not that this group has them | Must not be used, and numbers with a hidden weakness can be made at this size |
| `ike-dh-group-23`, `-24` | Experts do not trust it, a flaw cannot be ruled out | The RFC says "reduced trust" | Less trusted, and no longer recommended |
| `ike-md5` | A broken method | The known attacks are not on MD5 as IPsec uses it (HMAC) | Must no longer be used. Attacks on MD5 are known |
| `ike-3des` | Not allowed for new traffic | SP 800-131A allows special exceptions | Not allowed for encryption since the end of 2023, apart from special exceptions |
| `ike-v1` | Weaknesses may never be fixed | True for some products only | Some products no longer fix weaknesses |
| `ike-sha1` | Phased out everywhere | "Everywhere" goes too far | Being phased out, and SHA-2 is stronger |
| `pfs-missing` | Keys are derived from old ones | Not exact | Keys come from the first key exchange, instead of a fresh one |
| `esp-long-key-use` | Used for too long | 8 hours is a recommendation | Longer than the recommended 8 hours |

`ike-des`, `ike-null`, `ike-dh-group-2` and `ike-aes-128` were supported. We only made them simpler or more exact.

---

## Still to decide

| Topic | Needed by | Notes |
|---|---|---|
| **ML metrics and target numbers** | Week 4, before any training | Accuracy, macro-F1, calibration. Targets are estimates in the plan. |
| Project name and public URL | Week 5 | |
| Licence for the dataset | Before publishing the dataset | Code is MIT (D-023). Check dataset licence rules. |
| PDF library | Week 5 | Tested in the week 1 checklist. |
| Always-on hosting | Before a permanent public launch | Local only for now (D-041). Fly.io is the leading candidate (D-039). |
| IKEv1 in v1.0? | After IKEv2 is solid | Depends on the week 1 check. |
| Which extra in week 10: leakage simulator or post-quantum check | Week 9 | Default: leakage simulator. |
| Live Lab public or demo-only | Week 9 | Default: demo-only. |
| Dataset publication | After week 10 | Publish with a README after checking licences. |
| Real admin review of report wording | Week 8 | Ask a college network admin if possible. |

See section 11 of [PROJECT_PLAN.md](PROJECT_PLAN.md) for the full open-questions table.

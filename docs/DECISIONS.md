# DECISIONS

**Last updated:** 30 December 2026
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

---

## Still to decide

| Topic | Needed by | Notes |
|---|---|---|
| **Score weights** (how much each finding subtracts from 100) | Week 4 | Write the weights here before building the score. |
| **ML metrics and target numbers** | Week 4, before any training | Accuracy, macro-F1, calibration. Targets are estimates in the plan. |
| Project name and public URL | Week 5 | |
| Licence for the dataset | Before publishing the dataset | Code is MIT (D-023). Check dataset licence rules. |
| PDF library | Week 5 | Tested in the week 1 checklist. |
| Hosting for the MVP | Week 4 | Compare current free-tier limits. |
| IKEv1 in v1.0? | After IKEv2 is solid | Depends on the week 1 check. |
| Which extra in week 10: leakage simulator or post-quantum check | Week 9 | Default: leakage simulator. |
| Live Lab public or demo-only | Week 9 | Default: demo-only. |
| Dataset publication | After week 10 | Publish with a README after checking licences. |
| Real admin review of report wording | Week 8 | Ask a college network admin if possible. |

See section 11 of [PROJECT_PLAN.md](PROJECT_PLAN.md) for the full open-questions table.

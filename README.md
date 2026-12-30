# IPsec VPN Analyzer

**Status:** early development (week 1 of 12). Nothing here is production-ready yet.

An open-source tool that checks the security of **IPsec VPNs**. Upload a capture, paste a config, or (later) test a gateway you own, and get a score, an explanation of what an eavesdropper can still learn, and a hardened config.

> The SSL Labs for IPsec: upload, understand, fix.

## The problem

IPsec VPNs have many settings (encryption, key exchange, key lifetime and more). A badly configured one still works, so nobody notices it is weak. Checking one today takes an expert reading packets by hand.

## What it will do

- Read a packet capture (pcap) and extract what is visible: IKE version, IKE-level algorithms, DH group, ESP sizes and timing
- Analyse a strongSwan config for the settings a capture cannot show (ESP cipher, PFS, lifetimes)
- Use machine learning to infer what encryption hides (mode, cipher family, traffic type), with a confidence score
- Score the result against published standards (NIST, IETF RFCs)
- Produce an executive report, a technical report, a risk score and a threat matrix
- Label every finding as **Verified**, **Config-stated**, **Inferred** or **Not determinable**, with the evidence behind it

## Why trust the output

Every finding links to its evidence (packet numbers or config lines). Facts read from packets are kept separate from AI predictions, and predictions carry a calibrated confidence. Accuracy is measured on held-out lab data, and the limits are reported, not hidden.

## Project layout

*Planned layout. Adjust it to match the repository as it grows.*

```
README.md
docs/            plan, tasks, decisions, glossary
testbed/         strongSwan configs, docker-compose, traffic and capture scripts
analyzer/        parser, feature extraction, rules, ML
app/             API and dashboard
data/            captures and labels (large files are git-ignored)
tests/
```

## Getting started

*To be filled in after the first working lab. Do not add commands here until they have been run and checked.*

- Requirements: Linux (developed in an Ubuntu VM), Docker, Git, Python
- Setup: TODO
- Run the testbed: TODO
- Analyse a capture: the first version prints what a capture reveals, as JSON. It needs no keys:

  ```sh
  python3 -m venv .venv
  .venv/bin/pip install --require-hashes -r requirements.txt
  .venv/bin/python -m analyzer.parser capture.pcap
  ```

  Each fact is labelled verified, inferred or not determinable, and points to the packets it comes
  from.

  For the security findings and a score out of 100, run
  `.venv/bin/python -m analyzer.rules capture.pcap`. The score covers only what is visible in the
  capture, so it comes with its coverage: how many rules could be checked, and which could not. The rules and weights are explained in [docs/DECISIONS.md](docs/DECISIONS.md) (D-030).

  For two HTML reports, one for a manager and one with all the evidence, run
  `.venv/bin/python -m analyzer.report capture.pcap --output my-report`, and open the files in a
  browser. Samples are in [docs/samples/](docs/samples/).

  **Web app:** the same reports in the browser, on your own computer. It needs bubblewrap
  (`sudo apt install bubblewrap`) to parse uploads in a sandbox.

  ```sh
  .venv/bin/python -m web.app
  ```

  Then open <http://127.0.0.1:8000>. The two sample buttons use lab captures in `data/samples/`, the
  only captures in this repo (D-037). Security: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

  On a server, the app needs a proxy in front of it that provides HTTPS, and three options:
  `--allowed-host` (its public name), `--trusted-proxy` (the address of the proxy) and, if the proxy
  is on another machine, `--host`. `python -m web.app --help` explains them.

  To compare the parser with labelled lab captures, run
  `.venv/bin/python -m analyzer.validate <dataset folder>`.

## Updating the libraries

`requirements.in` and `requirements-dev.in` list the libraries we use directly. The matching `.txt`
files are made from them. They fix the exact version and checksum of every library, for Python 3.14.
Every Monday, GitHub checks them for known security holes (`.github/workflows/audit.yml`).

To move to newer versions, run this and then all tests:

```sh
python3 -m venv .venv-tools
.venv-tools/bin/pip install pip-tools
for name in requirements requirements-dev; do
  .venv-tools/bin/pip-compile --upgrade --generate-hashes --strip-extras --no-annotate \
    --no-emit-index-url --output-file $name.txt $name.in
done
.venv/bin/pip install --require-hashes -r requirements-dev.txt
```

## Documentation

- [Project plan](docs/PROJECT_PLAN.md): scope, features, architecture, phases, risks
- [Tasks](docs/TASKS.md): the current weekly plan and backlog
- [Decisions](docs/DECISIONS.md): what was decided, when, and why
- [Glossary](docs/GLOSSARY.md): plain-language definitions

## Responsible use

This tool is for analysing VPNs you own or are authorised to test. It does not break or decrypt other people's traffic, and it must not be used to scan systems without permission. Uploaded captures can contain sensitive data and are deleted after a short time.

## Licence

The code is released under the [MIT License](LICENSE). The licence for the dataset is still to be decided.

## Origin

The problem statement comes from the Smart India Hackathon problem statements. This project is being built as a personal, long-term product, not as a hackathon entry.

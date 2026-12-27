# GLOSSARY

**Last updated:** 1 December 2026
**Source:** seeded from the "IPsec Analyzer — Project Blueprint" glossary, with a few project-specific terms added (marked *new*).
**How to use:** add your own plain-language wording as you learn each term. If you can explain an entry in one sentence without looking, you are ready for questions about it.

---

- **AES** — a widely used encryption algorithm. AES-128 and AES-256 refer to the key length; longer is stronger.
- **AH (Authentication Header)** — an IPsec part that proves packets are genuine but does not encrypt them. Optional in this project.
- **API** — a way for programs to talk to each other, for example the web page asking the backend to analyse a file.
- **Calibration** — whether a stated confidence matches reality (90% confident should be right about 90% of the time).
- **CBC + HMAC** — an older way to build encryption: encrypt with CBC, then add a separate tamper check (HMAC).
- **CI (continuous integration)** — automatic tests that run every time you save code to the repository.
- **Cipher suite** — the set of algorithms two sides agree to use together.
- **Config-stated** *(new)* — an evidence label: read from a config the user supplied. It shows what is configured, not proof of what is running.
- **Confusion matrix** — a table showing what the model predicted against the truth, so you can see which classes it mixes up.
- **Container / Docker** — a lightweight, isolated mini-computer, used here to run the two VPN gateways.
- **DH (Diffie-Hellman) group** — the method two sides use to agree on a secret key while others listen. Weak groups can be cracked.
- **ESP (Encapsulating Security Payload)** — the IPsec part that carries the encrypted data.
- **Evidence labels** *(new)* — the four tags on every finding: **Verified** (read from packets), **Config-stated** (read from a config), **Inferred** (predicted by ML, with confidence), **Not determinable** (not enough information).
- **FastAPI / Streamlit** — Python tools for building the backend and the dashboard.
- **Feature (ML)** — a measurable property used by a model, such as packet size.
- **Finding** *(new)* — one result in a report, with id, severity, title, source, evidence, standard reference, confidence and recommendation.
- **GCM (AES-GCM)** — a modern mode that encrypts and checks for tampering in one step.
- **Gateway** — the device or software at the edge of a network that runs the VPN.
- **Ground truth** *(new)* — the true configuration of a lab capture, known because we created it. It is how labels and accuracy are produced.
- **Harvest now, decrypt later** — recording encrypted traffic today in order to break it once quantum computers exist.
- **Header** — the label at the front of a packet holding addresses and other control information.
- **HMAC** — a tamper check built from a hash function and a secret key.
- **IKE / IKEv1 / IKEv2** — the handshake where two sides agree on algorithms and keys. IKEv2 is the newer version.
- **IKE_SA_INIT / IKE_AUTH / CREATE_CHILD_SA** — the IKEv2 steps. The first is readable in a capture; the later ones are encrypted. The third is used for rekeying.
- **IPsec** — a standard set of rules for building encrypted tunnels at the network level.
- **Key lifetime** — how long a key is used before it is replaced. Shorter is safer.
- **Metadata** — information about traffic (sizes, timing, who talks to whom) rather than its content.
- **ML-KEM / hybrid key exchange** — a post-quantum key exchange method, and the practice of combining it with a classical one.
- **MoSCoW / MVP** — must/should/could/won't prioritising. MVP is the smallest version that is useful.
- **NAT-T (NAT traversal)** — wrapping ESP inside UDP port 4500 so it can pass through home or office routers.
- **NIST / RFC** — NIST publishes US security guidance. RFCs are the internet's official technical standards.
- **Not determinable** *(new)* — an evidence label: the capture and config do not contain enough to say, so the tool does not guess.
- **Overfitting** — a model memorising its training data and failing on new data.
- **Packet** — a small unit of data sent across a network.
- **Padding (ESP)** — extra bytes added to hide the true size of a packet. It can reduce leakage.
- **Pcap** — a file that records network packets. Wireshark and tcpdump create and read them.
- **PFS (Perfect Forward Secrecy)** — using fresh keys each time, so a stolen key cannot unlock old recordings.
- **Post-quantum** — cryptography designed to resist future quantum computers.
- **Precision / recall** — how many of the model's positive calls were right, and how many real positives it found.
- **Random Forest** — an ML method that combines many decision trees.
- **Rate limiting** — restricting how often one user can call a service, to prevent abuse.
- **Replay protection** — a defence that rejects a recorded packet sent a second time.
- **SA (Security Association)** — the agreement between two sides: which algorithms, keys and lifetime to use.
- **SHAP** — a technique that shows which features drove a prediction.
- **SPI (Security Parameter Index)** — a number in each ESP packet that says which SA it belongs to.
- **STRIDE** — a checklist for finding security threats in a system.
- **strongSwan** — free software that implements IPsec on Linux.
- **Tcpdump / Wireshark** — tools that capture and display network traffic.
- **Train/test split** — dividing data so a model is tested on examples it has never seen.
- **Transport mode** — only the contents of a packet are protected. The original addresses remain visible.
- **Tunnel mode** — the whole original packet is wrapped and protected inside a new one. Typical between offices.
- **Verified** *(new)* — an evidence label: read directly from the packets. Not a guess.
- **VM (virtual machine)** — a full computer running inside your computer, here Ubuntu in VirtualBox.
- **VPN** — a private, encrypted connection over a public network.
- **VPS** — a rented virtual server on the internet where the public app runs.
- **XFRM** — the Linux kernel feature that does the actual IPsec work.

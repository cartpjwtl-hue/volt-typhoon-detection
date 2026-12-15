# Research & references

Academic grounding for the detection pack. This file exists so every design decision that leans on
published research is traceable to its source, and so the reading list stays current.

**Honest split.** Only **one** paper directly shaped code in this repo (`arXiv:2108.10422`, which
motivated the behavioral LSASS rule `05c` and its documented blind spot). Everything else is
**supporting literature** — it corroborates an approach the pack already takes (multi-phase
correlation, ATT&CK coverage scoring, persistence detection) but was not a source for a specific
query. Each entry says which it is, and which repo asset it maps to.

> Primary (non-academic) sources — CISA AA24-038A, Microsoft Threat Intelligence, Lumen Black Lotus
> Labs, Palo Alto Unit 42, Elastic — are credited in the root [`README.md`](../README.md#acknowledgments).
> This file tracks the peer-reviewed / arXiv literature.

---

## 1. Directly informed the pack

### An Empirical Assessment of Endpoint Security Systems Against APT Attack Vectors
`arXiv:2108.10422` · Karantzas & Patsakis · *J. Cybersecur. Priv.* 2021 · https://arxiv.org/abs/2108.10422
Red-team assessment demonstrating that EDRs are evadable: LSASS dumped via **direct syscalls**
(`NtReadVirtualMemory`), **ETW-Ti telemetry patching** (`EtwTiLogReadWriteVm`), Outflank **Dumpert**,
and early-bird injection into `WerFault.exe`.
**Maps to →** `kql/v1-endpoint/05c_lsass_handle_access.kql` (behavioral handle-access + unbacked
`CallTrace` tell), the honest "a blinded sensor can still suppress this" limitation in that header,
and the defense-in-depth pointer to `05f` (RunAsPPL / Credential Guard as the real mitigation). Also
referenced by `sigma/procaccess_lsass_handle.yml`.

---

## 2. Supporting literature (corroborates an approach; not a code source)

### Accurate and Scalable Detection and Investigation of Cyber Persistence Threats
`arXiv:2407.18832` · *IEEE TDSC* 2026 · https://arxiv.org/abs/2407.18832
Introduces a Cyber Persistence Detector dedicated to registry/service/task/WMI persistence.
**Maps to →** the v4 persistence rules (`06_service_install`, `07_autorun_keys`,
`08_scheduled_task_registry`), the v5 event-log equivalents, and `v5-eventlog/08_wmi_event_subscription`.

### ProvAgent: Threat Detection Based on Identity-Behavior Binding
`arXiv:2603.09358` · https://arxiv.org/abs/2603.09358
Provenance-graph APT detection that binds **identity to behavior** and resists mimicry/evasion.
**Maps to →** the correlation design of the capstones: account-based cross-device (`v2/04`) and the
weighted registry/event-log kill-chains (`v4/11`, `v5/09`) — same "correlate by identity across
phases" premise.

### Decoding the MITRE Engenuity ATT&CK Enterprise Evaluation
`arXiv:2401.15878` · *AsiaCCS* 2024 · https://arxiv.org/abs/2401.15878
Analysis of real-world EDR performance in the ATT&CK evaluations, including OS Credential Dumping.
**Maps to →** the coverage-scoring methodology in `mitre/`, the "native Defender overlap" reasoning,
and the *Honest about limitations* section of the README.

### Multi-Source Cybersecurity Logs: An ATT&CK-Labeled Dataset and SLM Evaluation
`arXiv:2606.18190` · https://arxiv.org/abs/2606.18190
Windows-endpoint dataset with system/network/browser events labeled by ATT&CK technique ID.
**Maps to →** a validation/testing resource, and support for the multi-source (process + registry +
event-log) correlation the capstones rely on.

### Synthetic APTs: the Collapse of TTP-Based Attribution
`arXiv:2606.07158` · https://arxiv.org/abs/2606.07158
Shows emulated APTs can faithfully reproduce documented TTPs, weakening TTP-based attribution.
**Maps to →** context for `v3-edge/` emulation coverage and the honest caveat that the pack catches
the *documented playbook*, not novel/attributed tradecraft.

### Further reading (peripheral)
- `arXiv:2509.05698` — KnowHow: applying high-level CTI knowledge to provenance detection.
- `arXiv:2306.00934` — Interpreting GNN-based IDS detections using provenance graphs.
- `arXiv:2508.21323` — LLM-driven provenance forensics for threat investigation.
- `arXiv:2407.16928` — Causality-preserving cyberattack modeling (credential dumping as an action).

---

## 3. Maintenance

This file is **continuously monitored**. A scheduled GitHub Action
([`.github/workflows/research-monitor.yml`](../.github/workflows/research-monitor.yml)) runs
[`scripts/research_monitor.py`](../scripts/research_monitor.py) weekly, queries the arXiv API for the
pack's topic set, and refreshes the auto-managed block below:

- **Adds** — new candidate papers not already listed here are appended for human review.
- **Removals** — any arXiv ID cited above that arXiv no longer resolves (withdrawn/replaced) is
  flagged for review.

Sections 1 and 2 are **curated** (human-reviewed); promote a candidate into them by hand. The block
between the markers is machine-managed — do not edit it by hand.

<!-- RESEARCH-MONITOR:BEGIN -->
### Candidate papers (auto-discovered, pending review)

| arXiv | Published | Title |
|---|---|---|
| [2612.18032](https://arxiv.org/abs/2612.18032) | 2026-12-11 | MalAgent: Explainable Fileless Malware Detection Without Labeled Training Data |
| [2612.17683](https://arxiv.org/abs/2612.17683) | 2026-12-10 | Beyond Detection: How Reliable Are LLMs in Android Malware Analysis? |
| [2612.12073](https://arxiv.org/abs/2612.12073) | 2026-12-07 | Toward Realistic Cybersecurity Evaluation in IEC 61850 Digital Substations: A Benchmark Dataset |
| [2612.12181](https://arxiv.org/abs/2612.12181) | 2026-12-07 | PIDSBench: Towards Solid Ground for Evaluating Provenance-based Intrusion Detection |
| [2612.03557](https://arxiv.org/abs/2612.03557) | 2026-12-02 | Living-off-the-Agent: Enforcing MCP-to-Kernel Capability Boundaries |
| [2611.25086](https://arxiv.org/abs/2611.25086) | 2026-11-18 | Living off the Local Model: Abusing Browser-Embedded Language Models for Post-Exploitation |
| [2611.22589](https://arxiv.org/abs/2611.22589) | 2026-11-17 | Adaptive LLM-Driven Honeypots vs. LLM-Driven Attackers: Does Narrative Coherence Improve Deception? |
| [2611.21497](https://arxiv.org/abs/2611.21497) | 2026-11-16 | The CYBER-BRIDGE project: An AI-Powered Platform for Cross-Border Cybersecurity, Compliance and Forensics in the EU |
| [2611.20699](https://arxiv.org/abs/2611.20699) | 2026-11-16 | A First Look at System One Decision Models for Malware Detection |
| [2611.13960](https://arxiv.org/abs/2611.13960) | 2026-11-10 | From Attack Surface to Defense Architecture: Compositional Security for Agentic Coding Harnesses |
| [2611.13684](https://arxiv.org/abs/2611.13684) | 2026-11-10 | BypassGym: A Benchmark for Evaluating AI Agents' Endpoint Defense Evasion Capabilities |
| [2611.08745](https://arxiv.org/abs/2611.08745) | 2026-11-05 | I Don't Care How You Hide It, I Care What You Do: Runtime Detection of Malicious ML Models |
| [2611.03774](https://arxiv.org/abs/2611.03774) | 2026-11-02 | What Malware Actually Does: An Empirical Analysis of Post-Infection Behavior Across Malware Families |
| [2610.32226](https://arxiv.org/abs/2610.32226) | 2026-10-23 | Democratic Accountability for Autonomous Systems: A Legislative Notification Framework and Comparative Institutional Design |
| [2609.32424](https://arxiv.org/abs/2609.32424) | 2026-09-26 | CyberClear: A Benchmark for LLM Agent Systems on APT Attack Chain Provenance |
| [2609.21303](https://arxiv.org/abs/2609.21303) | 2026-09-18 | Identifying Security Platform Product Abuse with Machine Learning |
| [2609.16462](https://arxiv.org/abs/2609.16462) | 2026-09-15 | Not All Relations Are Equal: Relation-Balanced and Calibrated Graph Learning for Provenance-Based Intrusion Detection |
| [2609.14593](https://arxiv.org/abs/2609.14593) | 2026-09-13 | SENTINEL: A Multi-Pathway Architecture for Detecting Living-Off-the-Land APT Attacks on Windows Command Lines |
| [2609.07280](https://arxiv.org/abs/2609.07280) | 2026-09-07 | Merging Cyber Threat Intelligence Through Retrieval-Augmented Generation and Small Language Models for Rich Threat Representation |
| [2608.31062](https://arxiv.org/abs/2608.31062) | 2026-08-31 | The Exclusion Ratchet: False-Positive Suppression Accumulates and Persists in Detection Rule Repositories |
| [2609.00259](https://arxiv.org/abs/2609.00259) | 2026-08-31 | DUPIN: Attack Learning Is Still Needed! Demonstrating Few-Shot after Unsupervised Pretraining Is A Nimble Forensics Learner |
| [2608.19750](https://arxiv.org/abs/2608.19750) | 2026-08-20 | TGL-APT: Temporal Graph Learning with Graph Distillation for Efficient APT Investigation |
| [2608.19011](https://arxiv.org/abs/2608.19011) | 2026-08-19 | From Threat Intelligence to Detection: Knowledge-driven Enrichment and Template-based Rule Grounding for Automated Sigma Rule Generation |
| [2608.16187](https://arxiv.org/abs/2608.16187) | 2026-08-17 | Securing AI-Generated Code: A Just-in-Time Vulnerability Detection and Remediation Pipeline |
| [2608.12444](https://arxiv.org/abs/2608.12444) | 2026-08-12 | Non-Degenerate Risk Certification for Automated Security Decisions: A Decision-Contract Theory with ATT\&CK-Aligned Triage as a Worked Instance |
| [2608.01639](https://arxiv.org/abs/2608.01639) | 2026-08-03 | Mutate to Bypass: Autonomous Endpoint Evasion via Knowledge-Driven Multi-Agent Orchestration |
| [2608.00901](https://arxiv.org/abs/2608.00901) | 2026-08-02 | A Decade of Healthcare Cyber Threats: Empirical Analysis, Evidence-Based Prioritisation, and AI Threat Model |
| [2608.00895](https://arxiv.org/abs/2608.00895) | 2026-08-01 | Multi-LLM Consensus Framework for Evaluating Banking-Sector NIDS Dataset Coverage of MITRE ATT&CK Techniques |
| [2607.24348](https://arxiv.org/abs/2607.24348) | 2026-07-27 | DeepFaith: Evidence-Grounded LLMs for Faithful Incident Reporting in Multi-Stage APT Defense |
| [2607.00440](https://arxiv.org/abs/2607.00440) | 2026-07-01 | Minos: A Multi-Agent Collaborative Framework for Provenance-Based Backward Tracking |
| [2606.30586](https://arxiv.org/abs/2606.30586) | 2026-06-29 | A Hybrid Framework For Crypto-Ransomware Detection In Enterprise Shared Storage |
| [2605.29269](https://arxiv.org/abs/2605.29269) | 2026-05-28 | HunterAgent: Neuro-Symbolic Attack Trace Reconstruction under Anti-Forensics |
| [2605.18624](https://arxiv.org/abs/2605.18624) | 2026-05-18 | Learning to Look Benign: Targeted Evasion of Malware Detectors via API Import Injection |
| [2605.07812](https://arxiv.org/abs/2605.07812) | 2026-05-08 | GRASP -- Graph-Based Anomaly Detection Through Self-Supervised Classification |
| [2604.06148](https://arxiv.org/abs/2604.06148) | 2026-04-07 | Who Governs the Machine? A Machine Identity Governance Taxonomy (MIGT) for AI Systems Operating Across Enterprise and Geopolitical Boundaries |
| [2604.04442](https://arxiv.org/abs/2604.04442) | 2026-04-06 | Explainable Autonomous Cyber Defense using Adversarial Multi-Agent Reinforcement Learning |
| [2603.22982](https://arxiv.org/abs/2603.22982) | 2026-03-24 | How Far Should We Need to Go : Evaluate Provenance-based Intrusion Detection Systems in Industrial Scenarios |
| [2603.21296](https://arxiv.org/abs/2603.21296) | 2026-03-22 | DeepXplain: XAI-Guided Autonomous Defense Against Multi-Stage APT Campaigns |
| [2603.19658](https://arxiv.org/abs/2603.19658) | 2026-03-20 | ProHunter: A Comprehensive APT Hunting System Based on Whole-System Provenance |
| [2603.16969](https://arxiv.org/abs/2603.16969) | 2026-03-17 | DeepStage: Learning Autonomous Defense Policies Against Multi-Stage APT Campaigns |

### ⚠ Cited IDs that no longer resolve on arXiv (review — withdrawn/replaced?)

- `arXiv:2108.10422`
- `arXiv:2306.00934`
- `arXiv:2401.15878`
- `arXiv:2407.16928`
- `arXiv:2407.18832`
- `arXiv:2508.21323`
- `arXiv:2509.05698`
- `arXiv:2603.09358`
- `arXiv:2606.07158`
- `arXiv:2606.18190`

_Last run: 2026-12-15 · 56 candidate(s), 10 removal flag(s)._
<!-- RESEARCH-MONITOR:END -->

# 03 — Systematic Literature Review & Prior-Art Positioning

> **Status:** Initial verified review (`2026-12-29`). Every paper and standard below was verified against primary arXiv or official institutional pages. No citations or metrics are invented.

## 1. Core Verified Literature

| # | Work & Year | Identifier / Official URL | Core Contribution | Key Limitation / Gap Addressed by BIT-DI |
|---|---|---|---|---|
| 1 | **Greshake et al. (2023)** — *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* | [arXiv:2302.12173](https://arxiv.org/abs/2302.12173) | Establishes the indirect prompt injection threat model where untrusted retrieved content hijacks tool-using LLM agents. | Demonstrates the vulnerability; does not prescribe a full SOC governance + cryptographic evidence architecture. |
| 2 | **Yi et al. (2023/2025)** — *Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models (BIPIA)* | [arXiv:2312.14197](https://arxiv.org/abs/2312.14197) | First dedicated benchmark measuring indirect prompt injection across QA, table, summarization, and code tasks. | Focused on English general tasks; does not evaluate multilingual (Marathi/Hindi/Hinglish) SOC logs or taint-enforced L2/L3 defense. |
| 3 | **Debenedetti et al. (2024)** — *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* | [arXiv:2406.13352](https://arxiv.org/abs/2406.13352) | Extensible agentic benchmark (97 tasks, 629 security test cases) evaluating adaptive attacks and defenses. | Targets consumer/office tool domains (email/banking/travel) rather than defensive SOC incident response and evidence verification. |
| 4 | **Chen et al. (2024/2025)** — *SecAlign: Defending Against Prompt Injection with Preference Optimization* | [arXiv:2410.05451](https://arxiv.org/abs/2410.05451) *(ACM CCS 2025)* | Model-level alignment defense optimizing LLMs to follow trusted instructions over injected data. | Requires fine-tuning the model weights; BIT-DI must remain model-agnostic and protect arbitrary local/remote LLMs at the system boundary. |
| 5 | **Debenedetti et al. (2025)** — *Defeating Prompt Injections by Design (CaMeL)* | [arXiv:2503.18813](https://arxiv.org/abs/2503.18813) | Separates control and data flows and enforces capability/information-flow policies without modifying the LLM. | Higher token overhead and some utility loss; does not address semantic claim-evidence verification or hash-chained forensic logs. |
| 6 | **AgentSOC (2026)** — *AgentSOC: A Multi-Layer Agentic AI Framework for Security Operations* | [arXiv:2604.20134](https://arxiv.org/html/2604.20134v1) | Explores multi-layer agentic orchestration for SOC automation challenges and attack modeling. | Full independent evaluation of adaptive prompt injection inside SOC telemetry remains an open need. |
| 7 | **Saju & Azim (2026)** — *Toward Autonomous SOC Operations: End-to-End LLM Framework for Threat Detection, Query Generation, and Resolution* | [arXiv:2604.27321](https://arxiv.org/html/2604.27321v1) | Combines SIEM log detection, documentation-grounded query generation (SQM), and resolution recommendations. | Highlights value of grounded evidence collection; BIT-DI adds fail-closed `L1/L2/L3` governance, taint tracking, and deterministic semantic claim verification. |
| 8 | **AI-Driven Security Alert Screening and Alert Fatigue Mitigation Survey (2026)** | [arXiv:2605.08316](https://arxiv.org/html/2605.08316v2) | Comprehensive survey covering alert screening, prioritization, correlation, LLM/GenAI, prompt injection, and adversarial robustness. | Survey taxonomy; motivates combining provenance graphs with adversarial robustness testing. |

## 2. Official Standards & Reference Architectures

- **NIST SP 800-61 Rev. 3** (Apr 2025): [csrc.nist.gov/pubs/sp/800/61/r3/final](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- **NIST AI RMF 1.0 (AI 100-1)** (Jan 2023): [nist.gov/itl/ai-risk-management-framework/nist-ai-rmf-playbook](https://www.nist.gov/itl/ai-risk-management-framework/nist-ai-rmf-playbook)
- **CISA Zero Trust Maturity Model v2.0** (Apr 2023): [cisa.gov/zero-trust-maturity-model](https://www.cisa.gov/zero-trust-maturity-model)
- **MITRE ATT&CK®**: [attack.mitre.org](https://attack.mitre.org/) | **MITRE ATLAS™**: [atlas.mitre.org](https://atlas.mitre.org/)
- **OWASP Top 10 for LLM Applications v2025**: [owasp-top-10-for-llm-applications-2025](https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/)
- **BaaRai/ARTEX** (clean-room architectural reference, AGPL-3.0): [github.com/BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)

## 3. Honest Novelty Assessment

BIT-DI does **not** claim to invent dual-graphs, prompt-injection defense, taint tracking, or SHA-256 hash chaining individually. Its **candidate research contribution** (still requiring larger public-dataset validation in Phase 7) is the **integrated, reproducible, model-agnostic defensive stack** combining:
1. Deterministic **structural + semantic claim–evidence verification** (`src/bitdi/verifier.py`) rejecting hallucinated IPs, assets, and exaggerated counts even when cited blob hashes are valid.
2. **CaMeL-inspired taint tracking** (`src/bitdi/taint.py`) guaranteeing untrusted telemetry cannot steer `L2`/`L3` actions even when regex/classifier screening (`M7`) is bypassed by obfuscated or Devanagari attacks.
3. **Multilingual (EN/MR/HI/Devanagari) adaptive prompt-injection benchmarking** with honest bypass reporting, Wilson 95% CIs, and McNemar's test (`src/bitdi/benchmark_v2.py`, `src/bitdi/stats.py`).

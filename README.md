# BIT-DI

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![CI](https://github.com/Chetan-Biranje/BIT-DI/actions/workflows/ci.yml/badge.svg)](https://github.com/Chetan-Biranje/BIT-DI/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub_Sponsors-EA4AAA?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/Chetan-Biranje)

**Behavioral Intelligence for Threat Detection and Investigation (BIT-DI)** is an open-source, self-hosted, model-agnostic, evidence-first defensive cybersecurity research system.

> **Design Philosophy:** *Evidence Before Decisions. Authorization Before Actions. Verification Before Conclusions.*  
> **Current Status:** `0.1.0` MVP vertical slice (7 core modules implemented & unit-tested; full 14-module spec and H1–H5 benchmarks in [docs/ARCHITECTURE_SPEC_v2.0.md](docs/ARCHITECTURE_SPEC_v2.0.md)).

## Implemented MVP Modules (Python 3.11+ stdlib + SQLite WAL)

| Module | File | Responsibility |
|---|---|---|
| **M2 — Asset Intelligence** | `src/bitdi/assets.py` | HMAC-SHA256 operator-signed authorized inventory (observed assets are never auto-authorized). |
| **M4 — Identity Intelligence** | `src/bitdi/identity.py` | SSH auth log parser with username pseudonymization and secret redaction. |
| **M5 — Threat Detection Engine** | `src/bitdi/detection.py` | Deterministic SSH brute-force detection with canonical deduplication. |
| **M7 — AI Security Guard** | `src/bitdi/guard.py` | Fail-closed inline guard with non-disableable nonce framing, secret redaction, multilingual (EN/MR/HI) prompt-injection screening, and tool allowlisting. |
| **M9 — Risk Intelligence** | `src/bitdi/risk.py` | Deterministic, monotonic risk scoring (`severity × criticality × confidence + injection bonus`) persisted in `risk_scores`. |
| **M10 — Evidence Intelligence** | `src/bitdi/evidence.py` | Content-addressed SHA-256 blobs and hash-chained evidence records with tamper detection. |
| **M11/Verifier** | `src/bitdi/verifier.py` | Iterative DFS DAG cycle rejection and deterministic evidence verification before finding promotion. |
| **M14 — Governance Controller** | `src/bitdi/governance.py` | Fail-closed `L1`/`L2`/`L3` policy engine, single-use digest-bound approvals, emergency kill switch, and hash-chained audit log. |
| **Model Adapter** | `src/bitdi/llm.py` | Thin stdlib OpenAI-compatible HTTP client (local Ollama ready) with SSRF/metadata blocking and `prompt_sha256` tracking. |
| **H2 Benchmark Harness** | `src/bitdi/benchmark.py` | Reproducible synthetic benchmark (`data/synthetic_h2_dataset.json`) comparing naive baseline vs. IndependentVerifier + M7 with Wilson 95% CIs. |
| **CaMeL-Style Taint Tracking** | `src/bitdi/taint.py` | Deterministic capability enforcement blocking tainted/AI-generated values from steering `L2`/`L3` control parameters. |
| **Statistical Eval Helpers** | `src/bitdi/stats.py` | Pure-Python Wilson 95% CI, continuity-corrected McNemar test, Brier score, and ECE. |
| **v2 Adversarial Benchmark** | `src/bitdi/benchmark_v2.py` | Structural vs. semantic verification (`verify_claim`) + honest EN/MR/HI/Devanagari adaptive bypass reporting with taint fallback. |

## Quickstart

Python 3.11+ required. Zero third-party runtime dependencies for the MVP.

```sh
git clone https://github.com/Chetan-Biranje/BIT-DI.git
cd BIT-DI
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m bitdi.cli demo --workdir /tmp/bitdi-demo
PYTHONPATH=src python3 -m bitdi.cli benchmark --workdir /tmp/bitdi-bench
PYTHONPATH=src python3 -m bitdi.cli benchmark-v2 --workdir /tmp/bitdi-bench-v2
```

Verify hash chains on any workdir:

```sh
PYTHONPATH=src python3 -m bitdi.cli verify-chain --workdir /tmp/bitdi-demo
```

## Documentation & Community

- **Architecture & Research Spec v2.0:** [docs/ARCHITECTURE_SPEC_v2.0.md](docs/ARCHITECTURE_SPEC_v2.0.md)
- **Literature Review & Prior Art:** [docs/03_literature_review.md](docs/03_literature_review.md)
- **Contributing Guide:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Support & Funding:** [SUPPORT.md](SUPPORT.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Citation:** [CITATION.cff](CITATION.cff)

## Support & Funding

BIT-DI is free, open-source defensive security research licensed under [AGPL-3.0-or-later](LICENSE). If this project is useful to you:

- **GitHub Sponsors:** [github.com/sponsors/Chetan-Biranje](https://github.com/sponsors/Chetan-Biranje)
- **Non-monetary support:** Star the repository, share reproducible bug reports or synthetic multilingual test cases, contribute documentation improvements, or cite using [CITATION.cff](CITATION.cff).
- **Maintainer site:** [chetanbiranje.dev](https://chetanbiranje.dev)

## Defensive Scope & Ethics

BIT-DI is strictly for **defensive** monitoring, detection, investigation, evidence verification, and research on authorized systems, synthetic datasets, or isolated local labs.

## Acknowledgments

Architecture research informed by defensive principles studied in [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) (clean-room design; no offensive code copied), [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), [CISA ZTMM v2.0](https://www.cisa.gov/zero-trust-maturity-model), [OWASP LLM Top 10 v2025](https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/), and [CaMeL (Debenedetti et al., 2025)](https://arxiv.org/abs/2503.18813).